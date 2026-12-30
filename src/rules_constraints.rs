use crate::ast_span::ParsedStatement;
use crate::catalog::{rel_ident, CatalogTracker};
use crate::expr_types::{extract_not_null_col, extract_referenced_cols};
use crate::ident::RelIdent;
use crate::recipes::recipe_constraint_not_valid;
use crate::recipes_maint::{recipe_attach_partition, recipe_unique_using_index};
use crate::{PgLockMode, StatementHazard};
use pg_query::protobuf::{
    node::Node as NodeEnum, AlterTableCmd, AlterTableStmt, AlterTableType, ConstrType, Constraint,
    PartitionCmd,
};

#[allow(clippy::too_many_arguments)]
pub fn eval_constraint(
    file: &str,
    stmt: &ParsedStatement<'_>,
    at: &AlterTableStmt,
    cmd: &AlterTableCmd,
    con: &Constraint,
    subtype: AlterTableType,
    rel: &RelIdent,
    is_new: bool,
    timeout_set: bool,
    prefix_steps: &[String],
    catalog: &mut CatalogTracker,
    hazards: &mut Vec<StatementHazard>,
) -> (PgLockMode, bool) {
    let rkey = rel.canonical_key();
    let rdisp = rel.display_unquoted_or_quoted();
    match ConstrType::try_from(con.contype).unwrap_or(ConstrType::Undefined) {
        ConstrType::ConstrForeign => {
            if let Some(pk) = &con.pktable {
                catalog.register_fk_reference(&rel_ident(pk).canonical_key());
            }
            if con.skip_validation {
                catalog.record_unvalidated_constraint(&rkey, &con.conname);
            }
            if !is_new && !con.skip_validation {
                let mut steps = prefix_steps.to_vec();
                steps.extend(recipe_constraint_not_valid(at, cmd, con, rel));
                hazards.push(StatementHazard {
                    rule_id: "PGL004",
                    file: file.to_string(),
                    statement_sql: stmt.sql.to_string(),
                    target_relation: rdisp.clone(),
                    message: format!(
                        "ADD FOREIGN KEY on `{rdisp}` without NOT VALID scans table under ShareRowExclusiveLock"
                    ),
                    max_lock: PgLockMode::ShareRowExclusive,
                    rewrites_heap: false,
                    lock_timeout_set: timeout_set,
                    simulated_blocked_queries: 0,
                    safe_recipe_sql: steps,
                    span: stmt.span,
                    fingerprint: String::new(),
                });
            }
            (PgLockMode::ShareRowExclusive, false)
        }
        ConstrType::ConstrCheck => {
            let expr = con.raw_expr.as_deref().and_then(|n| n.node.as_ref());
            let nn_col = expr.and_then(extract_not_null_col);
            let ref_cols = expr.map(extract_referenced_cols).unwrap_or_default();
            catalog.record_check_constraint(
                &rkey,
                &con.conname,
                nn_col.as_deref(),
                ref_cols,
                con.skip_validation,
            );
            if con.skip_validation {
                catalog.record_unvalidated_constraint(&rkey, &con.conname);
            }
            if !is_new && !con.skip_validation {
                let mut steps = prefix_steps.to_vec();
                steps.extend(recipe_constraint_not_valid(at, cmd, con, rel));
                hazards.push(StatementHazard {
                    rule_id: "PGL005",
                    file: file.to_string(),
                    statement_sql: stmt.sql.to_string(),
                    target_relation: rdisp.clone(),
                    message: format!(
                        "ADD CHECK on `{rdisp}` without NOT VALID scans table under AccessExclusiveLock"
                    ),
                    max_lock: PgLockMode::AccessExclusive,
                    rewrites_heap: false,
                    lock_timeout_set: timeout_set,
                    simulated_blocked_queries: 0,
                    safe_recipe_sql: steps,
                    span: stmt.span,
                    fingerprint: String::new(),
                });
            }
            (PgLockMode::AccessExclusive, false)
        }
        ConstrType::ConstrUnique | ConstrType::ConstrPrimary => {
            let is_pk = ConstrType::try_from(con.contype) == Ok(ConstrType::ConstrPrimary);
            let using_idx =
                subtype == AlterTableType::AtAddIndexConstraint || !con.indexname.is_empty();
            if !is_new && !using_idx {
                let cols: Vec<String> = con
                    .keys
                    .iter()
                    .filter_map(|k| match k.node.as_ref() {
                        Some(NodeEnum::String(s)) => Some(s.sval.clone()),
                        _ => None,
                    })
                    .collect();
                let mut steps = prefix_steps.to_vec();
                steps.extend(recipe_unique_using_index(rel, &con.conname, &cols, is_pk));
                hazards.push(StatementHazard {
                    rule_id: "PGL009",
                    file: file.to_string(),
                    statement_sql: stmt.sql.to_string(),
                    target_relation: rdisp.clone(),
                    message: format!(
                        "ADD CONSTRAINT {} on `{rdisp}` without USING INDEX builds index under AccessExclusiveLock",
                        if is_pk { "PRIMARY KEY" } else { "UNIQUE" }
                    ),
                    max_lock: PgLockMode::AccessExclusive,
                    rewrites_heap: false,
                    lock_timeout_set: timeout_set,
                    simulated_blocked_queries: 0,
                    safe_recipe_sql: steps,
                    span: stmt.span,
                    fingerprint: String::new(),
                });
            }
            (PgLockMode::AccessExclusive, false)
        }
        _ => (PgLockMode::AccessExclusive, false),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn eval_partition_cmd(
    file: &str,
    stmt: &ParsedStatement<'_>,
    cmd: &AlterTableCmd,
    subtype: AlterTableType,
    rel: &RelIdent,
    is_new: bool,
    timeout_set: bool,
    catalog: &CatalogTracker,
    hazards: &mut Vec<StatementHazard>,
) -> (PgLockMode, bool) {
    let pcmd = match cmd.def.as_deref().and_then(|d| d.node.as_ref()) {
        Some(NodeEnum::PartitionCmd(p)) => p.clone(),
        _ => PartitionCmd::default(),
    };
    let Some(child_rv) = pcmd.name.as_ref() else {
        return (PgLockMode::AccessExclusive, false);
    };
    let child = rel_ident(child_rv);
    let qrel = rel.display_unquoted_or_quoted();
    let qchild = child.display_unquoted_or_quoted();

    if subtype == AlterTableType::AtAttachPartition {
        let is_default = pcmd.bound.as_ref().is_some_and(|b| b.is_default);
        let pkeys = catalog.partition_keys(&rel.canonical_key());
        let check_ok =
            !is_default && catalog.has_validated_partition_check(&child.canonical_key(), pkeys);
        if !is_new && !catalog.is_new_table(&child.canonical_key()) && !check_ok {
            hazards.push(StatementHazard {
                rule_id: "PGL013",
                file: file.to_string(),
                statement_sql: stmt.sql.to_string(),
                target_relation: qchild.clone(),
                message: format!(
                    "ATTACH PARTITION `{qchild}` to `{qrel}` acquires AccessExclusiveLock on `{qchild}` without matching validated CHECK"
                ),
                max_lock: PgLockMode::AccessExclusive,
                rewrites_heap: false,
                lock_timeout_set: timeout_set,
                simulated_blocked_queries: 0,
                safe_recipe_sql: recipe_attach_partition(&child, pkeys, pcmd.bound.as_ref(), stmt.sql),
                span: stmt.span,
                fingerprint: String::new(),
            });
        }
        return (PgLockMode::AccessExclusive, false);
    }

    let detach_sql = format!("ALTER TABLE {qrel} DETACH PARTITION {qchild} CONCURRENTLY;");
    if pcmd.concurrent {
        if catalog.in_tx() {
            hazards.push(StatementHazard {
                rule_id: "PGL013",
                file: file.to_string(),
                statement_sql: stmt.sql.to_string(),
                target_relation: qrel.clone(),
                message: format!(
                    "DETACH PARTITION CONCURRENTLY on `{qrel}` cannot run inside a transaction"
                ),
                max_lock: PgLockMode::ShareUpdateExclusive,
                rewrites_heap: false,
                lock_timeout_set: timeout_set,
                simulated_blocked_queries: 0,
                safe_recipe_sql: vec![detach_sql],
                span: stmt.span,
                fingerprint: String::new(),
            });
        }
        (PgLockMode::ShareUpdateExclusive, false)
    } else {
        if !is_new {
            hazards.push(StatementHazard {
                rule_id: "PGL013",
                file: file.to_string(),
                statement_sql: stmt.sql.to_string(),
                target_relation: qrel,
                message: format!(
                    "DETACH PARTITION `{qchild}` without CONCURRENTLY acquires AccessExclusiveLock"
                ),
                max_lock: PgLockMode::AccessExclusive,
                rewrites_heap: false,
                lock_timeout_set: timeout_set,
                simulated_blocked_queries: 0,
                safe_recipe_sql: vec![detach_sql],
                span: stmt.span,
                fingerprint: String::new(),
            });
        }
        (PgLockMode::AccessExclusive, false)
    }
}
