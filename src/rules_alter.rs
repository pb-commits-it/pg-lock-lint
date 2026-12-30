use crate::ast_span::ParsedStatement;
use crate::catalog::CatalogTracker;
use crate::expr_types::{parse_col_type, type_cast_rewrites_heap};
use crate::ident::RelIdent;
use crate::recipes::{
    recipe_expand_contract_type, recipe_set_not_null, recipe_split_not_valid_and_validate,
    recipe_wrap_lock_timeout,
};
use crate::rules_add_col::eval_add_column;
use crate::rules_constraints::{eval_constraint, eval_partition_cmd};
use crate::{PgLockMode, StatementHazard, SubcmdLockDetail};
use pg_query::protobuf::{
    node::Node as NodeEnum, AlterTableCmd, AlterTableStmt, AlterTableType, ConstrType,
};

pub struct AlterOutcome {
    pub max_lock: PgLockMode,
    pub rewrites_heap: bool,
    pub hazards: Vec<StatementHazard>,
    pub subcmd_locks: Vec<SubcmdLockDetail>,
}

pub fn analyze_alter_table(
    file: &str,
    stmt: &ParsedStatement<'_>,
    at: &AlterTableStmt,
    rel: &RelIdent,
    is_new: bool,
    catalog: &mut CatalogTracker,
) -> AlterOutcome {
    let mut max_lock: Option<PgLockMode> = None;
    let mut rewrites_heap = false;
    let mut hazards = Vec::new();
    let mut subcmd_locks = Vec::with_capacity(at.cmds.len());
    let mut validate_cmds: Vec<(usize, String)> = Vec::new();
    let timeout_set = catalog.lock_timeout_active();
    let rkey = rel.canonical_key();
    let rdisp = rel.display_unquoted_or_quoted();

    for (idx, cmd_node) in at.cmds.iter().enumerate() {
        let Some(NodeEnum::AlterTableCmd(cmd)) = cmd_node.node.as_ref() else {
            continue;
        };
        let subtype = AlterTableType::try_from(cmd.subtype).unwrap_or(AlterTableType::Undefined);
        let detail_idx = subcmd_locks.len();
        let (cmd_lock, cmd_rewrites, cmd_scans) = eval_subcmd(
            file,
            stmt,
            at,
            idx,
            cmd,
            subtype,
            rel,
            is_new,
            timeout_set,
            catalog,
            &mut hazards,
        );
        if subtype == AlterTableType::AtValidateConstraint {
            validate_cmds.push((detail_idx, cmd.name.clone()));
        }
        subcmd_locks.push(SubcmdLockDetail {
            subtype: format!("{subtype:?}"),
            lock_mode: cmd_lock,
            rewrites_heap: cmd_rewrites,
            scans_table: cmd_scans,
        });
        max_lock = Some(max_lock.map_or(cmd_lock, |cur| cur.max(cmd_lock)));
        rewrites_heap |= cmd_rewrites;
    }

    let final_lock = max_lock.unwrap_or(PgLockMode::AccessExclusive);
    let held_prior = catalog.tx_graph.held_mode(&rkey);

    for (v_idx, con_name) in validate_cmds {
        let same_stmt = catalog.constraint_added_in_same_stmt(&rkey, &con_name);
        let same_tx = catalog.in_tx()
            && (held_prior.is_some_and(|m| m >= PgLockMode::ShareRowExclusive)
                || catalog.constraint_added_in_same_tx(&rkey, &con_name));
        let sibling_blocking = subcmd_locks
            .iter()
            .enumerate()
            .any(|(i, d)| i != v_idx && d.lock_mode >= PgLockMode::ShareRowExclusive);

        if !is_new && (same_stmt || same_tx || sibling_blocking) {
            let escalated_lock = held_prior.map_or(final_lock, |h| h.max(final_lock));
            let reason = if same_stmt {
                format!(
                    "VALIDATE CONSTRAINT `{con_name}` on `{rdisp}` is collapsed into the same ALTER TABLE as NOT VALID, running the full table scan under {}",
                    escalated_lock.pg_name()
                )
            } else if sibling_blocking {
                format!(
                    "Compound ALTER TABLE on `{rdisp}` combines VALIDATE CONSTRAINT `{con_name}` with a stronger sibling subcommand, escalating validation scan lock to {}",
                    escalated_lock.pg_name()
                )
            } else {
                format!(
                    "VALIDATE CONSTRAINT `{con_name}` on `{rdisp}` runs inside a transaction already holding {}, negating ShareUpdateExclusiveLock online validation",
                    escalated_lock.pg_name()
                )
            };
            hazards.push(StatementHazard {
                rule_id: "PGL017",
                file: file.to_string(),
                statement_sql: stmt.sql.to_string(),
                target_relation: rdisp.clone(),
                message: reason,
                max_lock: escalated_lock,
                rewrites_heap,
                lock_timeout_set: timeout_set,
                simulated_blocked_queries: 0,
                safe_recipe_sql: recipe_split_not_valid_and_validate(at, rel, &con_name),
                span: stmt.span,
                fingerprint: String::new(),
            });
        } else {
            catalog.validate_constraint(&rkey, &con_name);
        }
    }

    // Post-pass supremum lifting: every hazard in a compound ALTER TABLE inherits
    // the statement-wide AlterTableGetLockLevel supremum and rewrite flag.
    for h in &mut hazards {
        h.max_lock = h.max_lock.max(final_lock);
        h.rewrites_heap |= rewrites_heap;
    }

    if !is_new && hazards.is_empty() && final_lock == PgLockMode::AccessExclusive && !timeout_set {
        hazards.push(StatementHazard {
            rule_id: "PGL008",
            file: file.to_string(),
            statement_sql: stmt.sql.to_string(),
            target_relation: rdisp,
            message: format!(
                "ALTER TABLE `{}` acquires AccessExclusiveLock without SET [LOCAL] lock_timeout",
                rel.display_unquoted_or_quoted()
            ),
            max_lock: final_lock,
            rewrites_heap,
            lock_timeout_set: false,
            simulated_blocked_queries: 0,
            safe_recipe_sql: recipe_wrap_lock_timeout(stmt.sql),
            span: stmt.span,
            fingerprint: String::new(),
        });
    }

    AlterOutcome {
        max_lock: final_lock,
        rewrites_heap,
        hazards,
        subcmd_locks,
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_subcmd(
    file: &str,
    stmt: &ParsedStatement<'_>,
    at: &AlterTableStmt,
    cmd_idx: usize,
    cmd: &AlterTableCmd,
    subtype: AlterTableType,
    rel: &RelIdent,
    is_new: bool,
    timeout_set: bool,
    catalog: &mut CatalogTracker,
    hazards: &mut Vec<StatementHazard>,
) -> (PgLockMode, bool, bool) {
    let rkey = rel.canonical_key();
    let rdisp = rel.display_unquoted_or_quoted();
    match subtype {
        AlterTableType::AtAddColumn => {
            if let Some(NodeEnum::ColumnDef(cdef)) =
                cmd.def.as_deref().and_then(|d| d.node.as_ref())
            {
                let (lock, rewrites) = eval_add_column(
                    file,
                    stmt,
                    at,
                    cmd_idx,
                    cmd,
                    cdef,
                    rel,
                    is_new,
                    timeout_set,
                    catalog,
                    hazards,
                );
                return (lock, rewrites, rewrites);
            }
            (PgLockMode::AccessExclusive, false, false)
        }
        AlterTableType::AtAddConstraint | AlterTableType::AtAddIndexConstraint => {
            if let Some(NodeEnum::Constraint(con)) =
                cmd.def.as_deref().and_then(|d| d.node.as_ref())
            {
                let scans = match ConstrType::try_from(con.contype).unwrap_or(ConstrType::Undefined)
                {
                    ConstrType::ConstrForeign | ConstrType::ConstrCheck => !con.skip_validation,
                    ConstrType::ConstrUnique | ConstrType::ConstrPrimary => {
                        subtype != AlterTableType::AtAddIndexConstraint && con.indexname.is_empty()
                    }
                    _ => false,
                };
                let (lock, rewrites) = eval_constraint(
                    file,
                    stmt,
                    at,
                    cmd,
                    con,
                    subtype,
                    rel,
                    is_new,
                    timeout_set,
                    &[],
                    catalog,
                    hazards,
                );
                return (lock, rewrites, scans);
            }
            (PgLockMode::AccessExclusive, false, false)
        }
        AlterTableType::AtValidateConstraint => (PgLockMode::ShareUpdateExclusive, false, true),
        AlterTableType::AtSetNotNull => {
            let needs_scan = !catalog.has_validated_not_null(&rkey, &cmd.name);
            if !is_new && needs_scan {
                hazards.push(StatementHazard {
                    rule_id: "PGL006",
                    file: file.to_string(),
                    statement_sql: stmt.sql.to_string(),
                    target_relation: rdisp,
                    message: format!(
                        "SET NOT NULL on `{}.{}` scans table under AccessExclusiveLock without pre-validated CHECK",
                        rel.display_unquoted_or_quoted(),
                        cmd.name
                    ),
                    max_lock: PgLockMode::AccessExclusive,
                    rewrites_heap: false,
                    lock_timeout_set: timeout_set,
                    simulated_blocked_queries: 0,
                    safe_recipe_sql: recipe_set_not_null(rel, &cmd.name),
                    span: stmt.span,
                    fingerprint: String::new(),
                });
            }
            (PgLockMode::AccessExclusive, false, needs_scan)
        }
        AlterTableType::AtAlterColumnType => {
            if let Some(NodeEnum::ColumnDef(cdef)) =
                cmd.def.as_deref().and_then(|d| d.node.as_ref())
            {
                if let Some(tn) = &cdef.type_name {
                    let rewrites = type_cast_rewrites_heap(
                        catalog.column_type(&rkey, &cmd.name),
                        tn,
                        cdef.raw_default.is_some(),
                        catalog.tz_is_utc(),
                    );
                    catalog.set_column_type(&rkey, &cmd.name, parse_col_type(tn));
                    if !is_new && rewrites {
                        hazards.push(StatementHazard {
                            rule_id: "PGL007",
                            file: file.to_string(),
                            statement_sql: stmt.sql.to_string(),
                            target_relation: rdisp,
                            message: format!(
                                "ALTER COLUMN `{}` TYPE rewrites heap (or prior type is unproven) under AccessExclusiveLock",
                                cmd.name
                            ),
                            max_lock: PgLockMode::AccessExclusive,
                            rewrites_heap: true,
                            lock_timeout_set: timeout_set,
                            simulated_blocked_queries: 0,
                            safe_recipe_sql: recipe_expand_contract_type(
                                at, cmd, &cmd.name, cdef, rel,
                            ),
                            span: stmt.span,
                            fingerprint: String::new(),
                        });
                    }
                    return (PgLockMode::AccessExclusive, rewrites, rewrites);
                }
            }
            (PgLockMode::AccessExclusive, true, true)
        }
        AlterTableType::AtSetStatistics
        | AlterTableType::AtSetOptions
        | AlterTableType::AtResetOptions
        | AlterTableType::AtClusterOn
        | AlterTableType::AtDropCluster
        | AlterTableType::AtDetachPartitionFinalize => {
            (PgLockMode::ShareUpdateExclusive, false, false)
        }
        AlterTableType::AtSetRelOptions | AlterTableType::AtResetRelOptions => {
            (reloptions_lock_mode(cmd), false, false)
        }
        AlterTableType::AtEnableTrig
        | AlterTableType::AtDisableTrig
        | AlterTableType::AtEnableAlwaysTrig
        | AlterTableType::AtEnableReplicaTrig
        | AlterTableType::AtEnableTrigAll
        | AlterTableType::AtDisableTrigAll
        | AlterTableType::AtEnableTrigUser
        | AlterTableType::AtDisableTrigUser => (PgLockMode::ShareRowExclusive, false, false),
        AlterTableType::AtSetLogged
        | AlterTableType::AtSetUnLogged
        | AlterTableType::AtSetAccessMethod
        | AlterTableType::AtSetTableSpace
        | AlterTableType::AtSetExpression => (PgLockMode::AccessExclusive, true, true),
        AlterTableType::AtAttachPartition | AlterTableType::AtDetachPartition => {
            let (lock, rewrites) = eval_partition_cmd(
                file,
                stmt,
                cmd,
                subtype,
                rel,
                is_new,
                timeout_set,
                catalog,
                hazards,
            );
            (lock, rewrites, lock == PgLockMode::AccessExclusive)
        }
        _ => (PgLockMode::AccessExclusive, false, false),
    }
}

fn reloptions_lock_mode(cmd: &AlterTableCmd) -> PgLockMode {
    let Some(NodeEnum::List(list)) = cmd.def.as_deref().and_then(|d| d.node.as_ref()) else {
        return PgLockMode::AccessExclusive;
    };
    if list.items.is_empty() {
        return PgLockMode::AccessExclusive;
    }
    let all_sue = list.items.iter().all(|item| {
        let Some(NodeEnum::DefElem(de)) = item.node.as_ref() else {
            return false;
        };
        let full = if de.defnamespace.is_empty() {
            de.defname.to_ascii_lowercase()
        } else {
            format!(
                "{}.{}",
                de.defnamespace.to_ascii_lowercase(),
                de.defname.to_ascii_lowercase()
            )
        };
        is_sue_reloption(&full)
    });
    if all_sue {
        PgLockMode::ShareUpdateExclusive
    } else {
        PgLockMode::AccessExclusive
    }
}

fn is_sue_reloption(opt: &str) -> bool {
    let base = opt.strip_prefix("toast.").unwrap_or(opt);
    matches!(
        base,
        "fillfactor" | "toast_tuple_target" | "parallel_workers" | "log_autovacuum_min_duration"
    ) || base.starts_with("autovacuum_")
        || base.starts_with("vacuum_")
        || base.starts_with("analyze_")
}
