use crate::ast_span::ParsedStatement;
use crate::catalog::CatalogTracker;
use crate::expr_types::{parse_col_type, type_cast_rewrites_heap};
use crate::ident::RelIdent;
use crate::recipes::{recipe_expand_contract_type, recipe_set_not_null, recipe_wrap_lock_timeout};
use crate::rules_add_col::eval_add_column;
use crate::rules_constraints::{eval_constraint, eval_partition_cmd};
use crate::{PgLockMode, StatementHazard};
use pg_query::protobuf::{node::Node as NodeEnum, AlterTableCmd, AlterTableStmt, AlterTableType};

pub struct AlterOutcome {
    pub max_lock: PgLockMode,
    pub rewrites_heap: bool,
    pub hazards: Vec<StatementHazard>,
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
    let timeout_set = catalog.lock_timeout_active();

    for (idx, cmd_node) in at.cmds.iter().enumerate() {
        let Some(NodeEnum::AlterTableCmd(cmd)) = cmd_node.node.as_ref() else {
            continue;
        };
        let (cmd_lock, cmd_rewrites) = eval_subcmd(
            file,
            stmt,
            at,
            idx,
            cmd,
            rel,
            is_new,
            timeout_set,
            catalog,
            &mut hazards,
        );
        max_lock = Some(max_lock.map_or(cmd_lock, |cur| cur.max(cmd_lock)));
        rewrites_heap |= cmd_rewrites;
    }

    let final_lock = max_lock.unwrap_or(PgLockMode::AccessExclusive);
    let rdisp = rel.display_unquoted_or_quoted();
    if !is_new && hazards.is_empty() && final_lock == PgLockMode::AccessExclusive && !timeout_set {
        hazards.push(StatementHazard {
            rule_id: "PGL008",
            file: file.to_string(),
            statement_sql: stmt.sql.to_string(),
            target_relation: rdisp.clone(),
            message: format!(
                "ALTER TABLE `{rdisp}` acquires AccessExclusiveLock without SET [LOCAL] lock_timeout"
            ),
            max_lock: final_lock,
            rewrites_heap,
            lock_timeout_set: false,
            simulated_blocked_queries: 0,
            safe_recipe_sql: recipe_wrap_lock_timeout(stmt.sql),
            span: stmt.span,
        });
    }

    AlterOutcome {
        max_lock: final_lock,
        rewrites_heap,
        hazards,
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_subcmd(
    file: &str,
    stmt: &ParsedStatement<'_>,
    at: &AlterTableStmt,
    cmd_idx: usize,
    cmd: &AlterTableCmd,
    rel: &RelIdent,
    is_new: bool,
    timeout_set: bool,
    catalog: &mut CatalogTracker,
    hazards: &mut Vec<StatementHazard>,
) -> (PgLockMode, bool) {
    let rkey = rel.canonical_key();
    let rdisp = rel.display_unquoted_or_quoted();
    let subtype = AlterTableType::try_from(cmd.subtype).unwrap_or(AlterTableType::Undefined);
    match subtype {
        AlterTableType::AtAddColumn => {
            if let Some(NodeEnum::ColumnDef(cdef)) =
                cmd.def.as_deref().and_then(|d| d.node.as_ref())
            {
                return eval_add_column(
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
            }
            (PgLockMode::AccessExclusive, false)
        }
        AlterTableType::AtAddConstraint | AlterTableType::AtAddIndexConstraint => {
            if let Some(NodeEnum::Constraint(con)) =
                cmd.def.as_deref().and_then(|d| d.node.as_ref())
            {
                return eval_constraint(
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
            }
            (PgLockMode::AccessExclusive, false)
        }
        AlterTableType::AtValidateConstraint => {
            catalog.validate_constraint(&rkey, &cmd.name);
            (PgLockMode::ShareUpdateExclusive, false)
        }
        AlterTableType::AtSetNotNull => {
            if !is_new && !catalog.has_validated_not_null(&rkey, &cmd.name) {
                hazards.push(StatementHazard {
                    rule_id: "PGL006",
                    file: file.to_string(),
                    statement_sql: stmt.sql.to_string(),
                    target_relation: rdisp.clone(),
                    message: format!(
                        "SET NOT NULL on `{rdisp}.{}` scans table under AccessExclusiveLock without pre-validated CHECK",
                        cmd.name
                    ),
                    max_lock: PgLockMode::AccessExclusive,
                    rewrites_heap: false,
                    lock_timeout_set: timeout_set,
                    simulated_blocked_queries: 0,
                    safe_recipe_sql: recipe_set_not_null(rel, &cmd.name),
                    span: stmt.span,
                });
            }
            (PgLockMode::AccessExclusive, false)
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
                        });
                    }
                    return (PgLockMode::AccessExclusive, rewrites);
                }
            }
            (PgLockMode::AccessExclusive, true)
        }
        AlterTableType::AtSetStatistics
        | AlterTableType::AtSetOptions
        | AlterTableType::AtResetOptions
        | AlterTableType::AtSetRelOptions
        | AlterTableType::AtResetRelOptions
        | AlterTableType::AtClusterOn
        | AlterTableType::AtDropCluster => (PgLockMode::ShareUpdateExclusive, false),
        AlterTableType::AtEnableTrig
        | AlterTableType::AtDisableTrig
        | AlterTableType::AtEnableAlwaysTrig
        | AlterTableType::AtEnableReplicaTrig => (PgLockMode::ShareRowExclusive, false),
        AlterTableType::AtSetLogged
        | AlterTableType::AtSetUnLogged
        | AlterTableType::AtSetAccessMethod
        | AlterTableType::AtSetTableSpace => (PgLockMode::AccessExclusive, true),
        AlterTableType::AtAttachPartition | AlterTableType::AtDetachPartition => {
            eval_partition_cmd(
                file,
                stmt,
                cmd,
                subtype,
                rel,
                is_new,
                timeout_set,
                catalog,
                hazards,
            )
        }
        _ => (PgLockMode::AccessExclusive, false),
    }
}
