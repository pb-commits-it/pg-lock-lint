use crate::ast_span::{parse_statements, ParsedStatement};
use crate::catalog::{rel_ident, CatalogTracker};
use crate::expr_types::parse_col_type;
use crate::ident::RelIdent;
use crate::queue_sim::estimate_hazard_blocked_queries;
use crate::recipes_maint::{
    recipe_cluster_metadata_only, recipe_create_index_concurrently, recipe_truncate_batched_delete,
};
use crate::rules_alter::analyze_alter_table;
use crate::rules_maint::{eval_drop, eval_reindex, eval_vacuum};
use crate::{
    LintError, LintReport, PgLockMode, PgVersion, StatementHazard, StatementLockObservation,
    TrafficProfile,
};
use pg_query::protobuf::{node::Node as NodeEnum, CreateStmt};

pub fn analyze_sql_with_catalog(
    file: &str,
    sql: &str,
    pg_version: PgVersion,
    traffic: TrafficProfile,
    catalog: &mut CatalogTracker,
) -> Result<LintReport, LintError> {
    let parsed = parse_statements(file, sql)?;
    let mut statements = Vec::with_capacity(parsed.len());
    let mut hazards = Vec::new();
    for stmt in parsed {
        eval_stmt(
            file,
            &stmt,
            pg_version,
            traffic,
            catalog,
            &mut statements,
            &mut hazards,
        );
    }
    Ok(LintReport {
        pg_version: Some(pg_version),
        statements,
        hazards,
        parse_errors: Vec::new(),
        warnings: Vec::new(),
    })
}

#[allow(clippy::too_many_arguments)]
fn eval_stmt(
    file: &str,
    stmt: &ParsedStatement<'_>,
    _pg_version: PgVersion,
    traffic: TrafficProfile,
    catalog: &mut CatalogTracker,
    statements: &mut Vec<StatementLockObservation>,
    hazards: &mut Vec<StatementHazard>,
) {
    let mut rel = String::new();
    let mut max_lock = None;
    let mut rewrites_heap = false;
    let mut is_new = false;
    let timeout_ms = catalog.lock_timeout_ms();
    let timeout_set = timeout_ms.is_some();
    let in_tx = catalog.in_tx();
    let prev_hazards = hazards.len();

    match &stmt.node {
        NodeEnum::TransactionStmt(tx) => catalog.apply_tx_stmt(tx),
        NodeEnum::VariableSetStmt(vs) => catalog.apply_variable_set(vs),
        NodeEnum::CreateStmt(cs) => {
            register_create_stmt(cs, catalog, &mut rel);
            max_lock = Some(PgLockMode::AccessExclusive);
            is_new = true;
        }
        NodeEnum::IndexStmt(ix) => {
            let (rkey, rdisp) = ix
                .relation
                .as_ref()
                .map(|rv| {
                    let ri = rel_ident(rv);
                    (ri.canonical_key(), ri.display_unquoted_or_quoted())
                })
                .unwrap_or_default();
            is_new = catalog.is_new_table(&rkey);
            let mode = if ix.concurrent {
                PgLockMode::ShareUpdateExclusive
            } else {
                PgLockMode::Share
            };
            max_lock = Some(mode);
            catalog.register_index(&ix.idxname, &rkey);
            if ix.concurrent && in_tx {
                hazards.push(make_hazard(
                    "PGL001",
                    file,
                    stmt,
                    &rdisp,
                    mode,
                    false,
                    timeout_set,
                    "CREATE INDEX CONCURRENTLY cannot run inside a transaction block".to_string(),
                    recipe_create_index_concurrently(ix),
                ));
            } else if !is_new && !ix.concurrent {
                hazards.push(make_hazard(
                    "PGL001",
                    file,
                    stmt,
                    &rdisp,
                    mode,
                    false,
                    timeout_set,
                    format!(
                        "CREATE INDEX on `{rdisp}` without CONCURRENTLY acquires ShareLock and blocks writes"
                    ),
                    recipe_create_index_concurrently(ix),
                ));
            }
            rel = rdisp;
        }
        NodeEnum::DropStmt(ds) => {
            eval_drop(
                file,
                stmt,
                ds,
                in_tx,
                timeout_set,
                catalog,
                &mut rel,
                &mut max_lock,
                &mut is_new,
                hazards,
            );
        }
        NodeEnum::AlterTableStmt(at) => {
            let ri = at.relation.as_ref().map(rel_ident).unwrap_or(RelIdent {
                schema: None,
                name: String::new(),
            });
            rel = ri.display_unquoted_or_quoted();
            is_new = catalog.is_new_table(&ri.canonical_key());
            let out = analyze_alter_table(file, stmt, at, &ri, is_new, catalog);
            max_lock = Some(out.max_lock);
            rewrites_heap = out.rewrites_heap;
            hazards.extend(out.hazards);
        }
        NodeEnum::VacuumStmt(vs) => {
            eval_vacuum(
                file,
                stmt,
                vs,
                timeout_set,
                &mut rel,
                &mut max_lock,
                &mut rewrites_heap,
                hazards,
            );
        }
        NodeEnum::ReindexStmt(rs) => {
            eval_reindex(
                file,
                stmt,
                rs,
                in_tx,
                timeout_set,
                catalog,
                &mut rel,
                &mut max_lock,
                hazards,
            );
        }
        NodeEnum::ClusterStmt(cls) => {
            if let Some(rv) = &cls.relation {
                let ri = rel_ident(rv);
                rel = ri.display_unquoted_or_quoted();
                is_new = catalog.is_new_table(&ri.canonical_key());
                max_lock = Some(PgLockMode::AccessExclusive);
                rewrites_heap = true;
                if !is_new {
                    hazards.push(make_hazard(
                        "PGL012",
                        file,
                        stmt,
                        &rel,
                        PgLockMode::AccessExclusive,
                        true,
                        timeout_set,
                        format!("CLUSTER on `{rel}` rewrites the entire table heap under AccessExclusiveLock"),
                        recipe_cluster_metadata_only(&ri, &cls.indexname),
                    ));
                }
            }
        }
        NodeEnum::TruncateStmt(tr) => {
            let r_idents: Vec<RelIdent> = tr
                .relations
                .iter()
                .filter_map(|n| match n.node.as_ref() {
                    Some(NodeEnum::RangeVar(rv)) => Some(rel_ident(rv)),
                    _ => None,
                })
                .collect();
            rel = r_idents
                .first()
                .map(RelIdent::display_unquoted_or_quoted)
                .unwrap_or_default();
            is_new = !r_idents.is_empty()
                && r_idents
                    .iter()
                    .all(|r| catalog.is_new_table(&r.canonical_key()));
            max_lock = Some(PgLockMode::AccessExclusive);
            rewrites_heap = true;
            if !is_new {
                hazards.push(make_hazard(
                    "PGL014",
                    file,
                    stmt,
                    &rel,
                    PgLockMode::AccessExclusive,
                    true,
                    timeout_set,
                    format!(
                        "TRUNCATE on `{rel}` acquires AccessExclusiveLock and rotates relfilenode"
                    ),
                    recipe_truncate_batched_delete(&r_idents, tr.restart_seqs, tr.behavior),
                ));
            }
        }
        _ => {}
    }

    for h in &mut hazards[prev_hazards..] {
        h.simulated_blocked_queries =
            estimate_hazard_blocked_queries(h.max_lock, h.rewrites_heap, timeout_ms, traffic);
    }

    statements.push(StatementLockObservation {
        statement_sql: stmt.sql.to_string(),
        target_relation: rel,
        max_lock,
        rewrites_heap,
        lock_timeout_set: catalog.lock_timeout_active(),
        in_transaction: catalog.in_tx(),
        is_new_table: is_new,
        span: Some(stmt.span),
    });
}

fn register_create_stmt(cs: &CreateStmt, catalog: &mut CatalogTracker, rel_out: &mut String) {
    let Some(rv) = &cs.relation else { return };
    let ri = rel_ident(rv);
    let rkey = ri.canonical_key();
    *rel_out = ri.display_unquoted_or_quoted();
    catalog.register_table(&rkey);
    for elt in &cs.table_elts {
        if let Some(NodeEnum::ColumnDef(cdef)) = elt.node.as_ref() {
            if let Some(tn) = &cdef.type_name {
                catalog.set_column_type(&rkey, &cdef.colname, parse_col_type(tn));
            }
        }
    }
    if let Some(pspec) = &cs.partspec {
        let pkeys: Vec<String> = pspec
            .part_params
            .iter()
            .filter_map(|p| match p.node.as_ref() {
                Some(NodeEnum::PartitionElem(pe)) if !pe.name.is_empty() => Some(pe.name.clone()),
                _ => None,
            })
            .collect();
        catalog.set_partition_keys(&rkey, pkeys);
    }
}

#[allow(clippy::too_many_arguments)]
pub fn make_hazard(
    rule_id: &'static str,
    file: &str,
    stmt: &ParsedStatement<'_>,
    rel: &str,
    max_lock: PgLockMode,
    rewrites_heap: bool,
    lock_timeout_set: bool,
    message: String,
    safe_recipe_sql: Vec<String>,
) -> StatementHazard {
    StatementHazard {
        rule_id,
        file: file.to_string(),
        statement_sql: stmt.sql.to_string(),
        target_relation: rel.to_string(),
        message,
        max_lock,
        rewrites_heap,
        lock_timeout_set,
        simulated_blocked_queries: 0,
        safe_recipe_sql,
        span: stmt.span,
    }
}
