use crate::ast_span::{parse_statements, ParsedStatement};
use crate::baseline::compute_hazard_fingerprint;
use crate::catalog::{rel_ident, CatalogTracker};
use crate::expr_types::parse_col_type;
use crate::ident::{quote_qualified_parts, RelIdent};
use crate::queue_sim::{
    estimate_hazard_blocked_queries, estimate_hazard_blocked_queries_with_exec,
};
use crate::recipes::{recipe_split_tx_ddl_and_dml, recipe_wrap_lock_timeout};
use crate::recipes_maint::{
    recipe_cluster_metadata_only, recipe_create_index_concurrently, recipe_truncate_batched_delete,
};
use crate::rules_alter::analyze_alter_table;
use crate::rules_maint::{eval_drop, eval_reindex, eval_vacuum};
use crate::tx_graph::{extract_non_ddl_relation_locks, StmtLockRole};
use crate::{
    LintError, LintReport, PgLockMode, PgVersion, StatementHazard, StatementLockObservation,
    TrafficProfile,
};
use pg_query::protobuf::{
    node::Node as NodeEnum, AlterTableStmt, AlterTableType, ConstrType, CreateStmt, DropStmt,
    ObjectType, ReindexObjectType, RenameStmt,
};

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
    let tx_lock_graphs = catalog.take_completed_tx_graphs();
    Ok(LintReport {
        pg_version: Some(pg_version),
        statements,
        hazards,
        parse_errors: Vec::new(),
        warnings: Vec::new(),
        tx_lock_graphs,
        suppressed_hazards: Vec::new(),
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
    let mut subcmd_locks = Vec::new();
    let _stmt_seq = catalog.advance_stmt_seq();
    let timeout_ms = catalog.lock_timeout_ms();
    let timeout_set = timeout_ms.is_some();
    let in_tx = catalog.in_tx();
    let prev_hazards = hazards.len();
    let stmt_index = statements.len();
    let mut stmt_rel_locks: Vec<(RelIdent, PgLockMode, StmtLockRole)> = Vec::new();
    let mut opaque_do = false;
    let mut stmt_nowait = false;
    let mut is_tx_or_guc = false;

    match &stmt.node {
        NodeEnum::TransactionStmt(tx) => {
            catalog.apply_tx_stmt(tx);
            is_tx_or_guc = true;
        }
        NodeEnum::VariableSetStmt(vs) => {
            let _ = catalog.apply_variable_set(vs);
            is_tx_or_guc = true;
        }
        NodeEnum::CreateStmt(cs) => {
            register_create_stmt(cs, catalog, &mut rel, &mut stmt_rel_locks);
            max_lock = Some(PgLockMode::AccessExclusive);
            is_new = true;
        }
        NodeEnum::IndexStmt(ix) => {
            let ri = ix.relation.as_ref().map(rel_ident);
            let (rkey, rdisp) = ri
                .as_ref()
                .map(|r| (r.canonical_key(), r.display_unquoted_or_quoted()))
                .unwrap_or_default();
            is_new = catalog.is_new_table(&rkey);
            let mode = if ix.concurrent {
                PgLockMode::ShareUpdateExclusive
            } else {
                PgLockMode::Share
            };
            max_lock = Some(mode);
            catalog.register_index(&ix.idxname, &rkey);
            if let Some(r) = ri {
                catalog.register_table_display(&rkey, &rdisp);
                stmt_rel_locks.push((r, mode, StmtLockRole::Ddl));
            }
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
            collect_drop_rel_locks(ds, catalog, &mut stmt_rel_locks);
        }
        NodeEnum::AlterTableStmt(at) => {
            let ri = at.relation.as_ref().map(rel_ident).unwrap_or(RelIdent {
                schema: None,
                name: String::new(),
            });
            rel = ri.display_unquoted_or_quoted();
            catalog.register_table_display(&ri.canonical_key(), &rel);
            is_new = catalog.is_new_table(&ri.canonical_key());
            let out = analyze_alter_table(file, stmt, at, &ri, is_new, catalog);
            max_lock = Some(out.max_lock);
            rewrites_heap = out.rewrites_heap;
            subcmd_locks = out.subcmd_locks;
            hazards.extend(out.hazards);
            collect_alter_rel_locks(at, &ri, out.max_lock, &mut stmt_rel_locks);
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
            if let Some(mode) = max_lock {
                for r in &vs.rels {
                    if let Some(NodeEnum::VacuumRelation(vr)) = r.node.as_ref() {
                        if let Some(rv) = &vr.relation {
                            stmt_rel_locks.push((rel_ident(rv), mode, StmtLockRole::Ddl));
                        }
                    }
                }
            }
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
            if let Some(mode) = max_lock {
                let kind =
                    ReindexObjectType::try_from(rs.kind).unwrap_or(ReindexObjectType::Undefined);
                if let Some(rv) = &rs.relation {
                    let ri = rel_ident(rv);
                    if kind == ReindexObjectType::ReindexObjectIndex {
                        if let Some(parent_key) = catalog.table_for_index(&ri.canonical_key()) {
                            stmt_rel_locks.push((
                                rel_ident_from_key(parent_key),
                                mode,
                                StmtLockRole::Ddl,
                            ));
                        } else {
                            stmt_rel_locks.push((ri, mode, StmtLockRole::Ddl));
                        }
                    } else {
                        stmt_rel_locks.push((ri, mode, StmtLockRole::Ddl));
                    }
                }
            }
        }
        NodeEnum::ClusterStmt(cls) => {
            if let Some(rv) = &cls.relation {
                let ri = rel_ident(rv);
                rel = ri.display_unquoted_or_quoted();
                is_new = catalog.is_new_table(&ri.canonical_key());
                max_lock = Some(PgLockMode::AccessExclusive);
                rewrites_heap = true;
                stmt_rel_locks.push((ri.clone(), PgLockMode::AccessExclusive, StmtLockRole::Ddl));
                if !is_new {
                    hazards.push(make_hazard(
                        "PGL012",
                        file,
                        stmt,
                        &rel,
                        PgLockMode::AccessExclusive,
                        true,
                        timeout_set,
                        format!(
                            "CLUSTER on `{rel}` rewrites the entire table heap under AccessExclusiveLock"
                        ),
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
            for r in &r_idents {
                stmt_rel_locks.push((r.clone(), PgLockMode::AccessExclusive, StmtLockRole::Ddl));
            }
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
        NodeEnum::RenameStmt(rn) => {
            eval_rename_stmt(
                rn,
                catalog,
                &mut rel,
                &mut max_lock,
                &mut is_new,
                &mut stmt_rel_locks,
            );
        }
        other => {
            let extracted = extract_non_ddl_relation_locks(other);
            opaque_do = extracted.opaque_do;
            stmt_nowait = extracted.nowait;
            if matches!(
                other,
                NodeEnum::LockStmt(_) | NodeEnum::RefreshMatViewStmt(_)
            ) {
                if let Some((first_ri, first_mode, _)) = extracted.locks.first() {
                    rel = first_ri.display_unquoted_or_quoted();
                    max_lock = Some(*first_mode);
                    is_new = extracted
                        .locks
                        .iter()
                        .all(|(r, _, _)| catalog.is_new_table(&r.canonical_key()));
                }
            }
            stmt_rel_locks = extracted.locks;
        }
    }

    let hazards_added_by_stmt = hazards.len() - prev_hazards;

    if !is_tx_or_guc && in_tx && catalog.tx_graph.active {
        eval_tx_graph_rules(
            file,
            stmt,
            stmt_index,
            &stmt_rel_locks,
            opaque_do,
            stmt_nowait,
            is_new,
            rewrites_heap,
            timeout_set,
            hazards_added_by_stmt,
            catalog,
            hazards,
        );
    }

    let pgl015_hold_ms = traffic.slow_reader_ms.max(1);
    for h in &mut hazards[prev_hazards..] {
        h.simulated_blocked_queries = if h.rule_id == "PGL015" {
            estimate_hazard_blocked_queries_with_exec(
                h.max_lock,
                h.rewrites_heap,
                timeout_ms,
                traffic,
                Some(pgl015_hold_ms),
            )
        } else {
            estimate_hazard_blocked_queries(h.max_lock, h.rewrites_heap, timeout_ms, traffic)
        };
        if let Ok(fp) =
            compute_hazard_fingerprint(&h.file, h.rule_id, &h.target_relation, h.max_lock)
        {
            h.fingerprint = fp;
        }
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
        subcmd_locks,
    });
}

#[allow(clippy::too_many_arguments)]
fn eval_tx_graph_rules(
    file: &str,
    stmt: &ParsedStatement<'_>,
    stmt_index: usize,
    stmt_rel_locks: &[(RelIdent, PgLockMode, StmtLockRole)],
    opaque_do: bool,
    stmt_nowait: bool,
    stmt_is_new: bool,
    stmt_rewrites_heap: bool,
    timeout_set: bool,
    hazards_added_by_stmt: usize,
    catalog: &mut CatalogTracker,
    hazards: &mut Vec<StatementHazard>,
) {
    // 1. PGL015 (a): Post-DDL DML / query / function-SELECT / DO while existing table holds >= ShareLock.
    let is_workload = opaque_do
        || stmt_rel_locks.iter().any(|(_, _, role)| {
            matches!(
                role,
                StmtLockRole::Dml | StmtLockRole::Query | StmtLockRole::OpaqueDo
            )
        });
    if is_workload {
        let held_blocking = catalog.tx_graph.existing_blocking_locks();
        if !held_blocking.is_empty() {
            catalog.tx_graph.post_ddl_dml_amplified = true;
            for held in held_blocking {
                if catalog
                    .tx_graph
                    .pgl015_flagged_rels
                    .insert(held.rel_key.clone())
                {
                    let amplified_mode = stmt_rel_locks
                        .iter()
                        .filter(|(ri, _, _)| ri.canonical_key() == held.rel_key)
                        .map(|(_, m, _)| *m)
                        .fold(held.mode, PgLockMode::max);
                    hazards.push(make_hazard(
                        "PGL015",
                        file,
                        stmt,
                        &held.display,
                        amplified_mode,
                        false,
                        timeout_set,
                        format!(
                            "Transaction holds {} on `{}` across subsequent DML/query, amplifying FIFO wait-queue duration",
                            amplified_mode.pg_name(),
                            held.display
                        ),
                        recipe_split_tx_ddl_and_dml(
                            &held.display,
                            &held.first_stmt_sql,
                            stmt.sql,
                            false,
                        ),
                    ));
                }
            }
        }
    }

    // 2. PGL015 (b): In-tx lock upgrade on the same existing relation (< Share -> >= Share).
    for (ri, req_mode, role) in stmt_rel_locks {
        let rkey = ri.canonical_key();
        if catalog.is_new_table(&rkey) || *req_mode < PgLockMode::Share {
            continue;
        }
        let upgrade_info = catalog
            .tx_graph
            .held_locks
            .get(&rkey)
            .filter(|h| {
                !h.is_new_table && h.first_stmt_index < stmt_index && h.mode < PgLockMode::Share
            })
            .map(|h| (h.mode, h.first_stmt_sql.clone()));
        if let Some((prior_mode, first_sql)) = upgrade_info {
            let rdisp = ri.display_unquoted_or_quoted();
            catalog.tx_graph.push_escalated(&rdisp);
            if catalog.tx_graph.pgl015_flagged_rels.insert(rkey) {
                let amplified = prior_mode.max(*req_mode);
                let wrap_second = matches!(role, StmtLockRole::Ddl | StmtLockRole::ExplicitLock);
                hazards.push(make_hazard(
                    "PGL015",
                    file,
                    stmt,
                    &rdisp,
                    amplified,
                    stmt_rewrites_heap,
                    timeout_set,
                    format!(
                        "In-transaction lock upgrade on `{rdisp}` from {} to {} risks 40P01 deadlock and extends lock hold",
                        prior_mode.pg_name(),
                        req_mode.pg_name()
                    ),
                    recipe_split_tx_ddl_and_dml(&rdisp, &first_sql, stmt.sql, wrap_second),
                ));
            }
        }
    }

    // 3. PGL015 (c): Cross-table blocking DDL chaining (>= Share) across separate statements.
    let prior_blocking = catalog.tx_graph.existing_blocking_locks();
    for (ri, req_mode, role) in stmt_rel_locks {
        if !matches!(role, StmtLockRole::Ddl | StmtLockRole::ExplicitLock)
            || *req_mode < PgLockMode::Share
        {
            continue;
        }
        let rkey = ri.canonical_key();
        if catalog.is_new_table(&rkey) {
            continue;
        }
        if let Some(other) = prior_blocking
            .iter()
            .find(|h| h.rel_key != rkey && h.first_stmt_index < stmt_index)
        {
            let rdisp = ri.display_unquoted_or_quoted();
            catalog.tx_graph.push_cross_table(&other.display);
            catalog.tx_graph.push_cross_table(&rdisp);
            if catalog.tx_graph.pgl015_flagged_rels.insert(rkey) {
                let amplified = other.mode.max(*req_mode);
                hazards.push(make_hazard(
                    "PGL015",
                    file,
                    stmt,
                    &rdisp,
                    amplified,
                    stmt_rewrites_heap,
                    timeout_set,
                    format!(
                        "Cross-table blocking DDL on `{rdisp}` ({}) chained while `{}` still holds {} in the same transaction",
                        req_mode.pg_name(),
                        other.display,
                        other.mode.pg_name()
                    ),
                    recipe_split_tx_ddl_and_dml(&rdisp, &other.first_stmt_sql, stmt.sql, true),
                ));
            }
        }
    }

    // 4. PGL016: Evaluated AFTER statement-level DDL rules inside a transaction.
    if !timeout_set && !stmt_nowait {
        let strongest_existing_blocking = stmt_rel_locks
            .iter()
            .filter(|(ri, mode, role)| {
                !catalog.is_new_table(&ri.canonical_key())
                    && *mode >= PgLockMode::Share
                    && matches!(role, StmtLockRole::Ddl | StmtLockRole::ExplicitLock)
            })
            .max_by_key(|(_, mode, _)| *mode);

        if let Some((target_ri, target_mode, target_role)) = strongest_existing_blocking {
            let tdisp = target_ri.display_unquoted_or_quoted();
            if catalog.tx_graph.timeout_reset_in_tx {
                hazards.push(make_hazard(
                    "PGL016",
                    file,
                    stmt,
                    &tdisp,
                    *target_mode,
                    false,
                    false,
                    format!(
                        "lock_timeout was reset or disabled earlier in this transaction before {} on `{tdisp}`",
                        target_mode.pg_name()
                    ),
                    recipe_wrap_lock_timeout(stmt.sql),
                ));
            } else if !stmt_is_new && hazards_added_by_stmt == 0 {
                let qualifies_b = *target_role == StmtLockRole::ExplicitLock
                    || matches!(
                        *target_mode,
                        PgLockMode::Share | PgLockMode::ShareRowExclusive | PgLockMode::Exclusive
                    )
                    || matches!(stmt.node, NodeEnum::RefreshMatViewStmt(_));
                if qualifies_b {
                    hazards.push(make_hazard(
                        "PGL016",
                        file,
                        stmt,
                        &tdisp,
                        *target_mode,
                        false,
                        false,
                        format!(
                            "Transaction acquires {} on `{tdisp}` without an active SET [LOCAL] lock_timeout",
                            target_mode.pg_name()
                        ),
                        recipe_wrap_lock_timeout(stmt.sql),
                    ));
                }
            }
        }
    }

    // 5. Record this statement's locks into TxLockGraph.
    for (ri, mode, role) in stmt_rel_locks {
        let rel_is_new = catalog.is_new_table(&ri.canonical_key());
        catalog
            .tx_graph
            .record_lock(stmt_index, stmt.sql, ri, *mode, *role, rel_is_new);
    }
}

fn eval_rename_stmt(
    rn: &RenameStmt,
    catalog: &mut CatalogTracker,
    rel: &mut String,
    max_lock: &mut Option<PgLockMode>,
    is_new: &mut bool,
    stmt_rel_locks: &mut Vec<(RelIdent, PgLockMode, StmtLockRole)>,
) {
    let rtype = ObjectType::try_from(rn.rename_type).unwrap_or(ObjectType::Undefined);
    let Some(rv) = &rn.relation else {
        return;
    };
    let ri = rel_ident(rv);
    let rkey = ri.canonical_key();
    let rdisp = ri.display_unquoted_or_quoted();
    if rtype == ObjectType::ObjectIndex {
        // PostgreSQL 12+ ALTER INDEX ... RENAME acquires ShareUpdateExclusiveLock on the index only.
        *rel = rdisp;
        *max_lock = Some(PgLockMode::ShareUpdateExclusive);
        *is_new = catalog
            .table_for_index(&rkey)
            .is_some_and(|t| catalog.is_new_table(t));
        if !rn.newname.is_empty() {
            let new_ri = RelIdent {
                schema: ri.schema.clone(),
                name: rn.newname.clone(),
            };
            catalog.rename_index(&rkey, &new_ri.canonical_key());
        }
        stmt_rel_locks.push((ri, PgLockMode::ShareUpdateExclusive, StmtLockRole::Ddl));
    } else if matches!(
        rtype,
        ObjectType::ObjectTable
            | ObjectType::ObjectColumn
            | ObjectType::ObjectTabconstraint
            | ObjectType::ObjectTrigger
            | ObjectType::ObjectRule
            | ObjectType::ObjectPolicy
    ) {
        *rel = rdisp;
        *max_lock = Some(PgLockMode::AccessExclusive);
        *is_new = catalog.is_new_table(&rkey);
        stmt_rel_locks.push((ri, PgLockMode::AccessExclusive, StmtLockRole::Ddl));
    }
}

fn collect_alter_rel_locks(
    at: &AlterTableStmt,
    rel: &RelIdent,
    stmt_max_lock: PgLockMode,
    out: &mut Vec<(RelIdent, PgLockMode, StmtLockRole)>,
) {
    let mut only_attach = !at.cmds.is_empty();
    let mut extra_locks: Vec<(RelIdent, PgLockMode)> = Vec::new();

    for cmd_node in &at.cmds {
        let Some(NodeEnum::AlterTableCmd(cmd)) = cmd_node.node.as_ref() else {
            continue;
        };
        let subtype = AlterTableType::try_from(cmd.subtype).unwrap_or(AlterTableType::Undefined);
        if subtype != AlterTableType::AtAttachPartition {
            only_attach = false;
        }
        match subtype {
            AlterTableType::AtAttachPartition => {
                if let Some(NodeEnum::PartitionCmd(pcmd)) =
                    cmd.def.as_deref().and_then(|d| d.node.as_ref())
                {
                    if let Some(child_rv) = &pcmd.name {
                        extra_locks.push((rel_ident(child_rv), PgLockMode::AccessExclusive));
                    }
                }
            }
            AlterTableType::AtAddConstraint | AlterTableType::AtAddIndexConstraint => {
                if let Some(NodeEnum::Constraint(con)) =
                    cmd.def.as_deref().and_then(|d| d.node.as_ref())
                {
                    if ConstrType::try_from(con.contype) == Ok(ConstrType::ConstrForeign) {
                        if let Some(pk) = &con.pktable {
                            extra_locks.push((rel_ident(pk), PgLockMode::ShareRowExclusive));
                        }
                    }
                }
            }
            AlterTableType::AtAddColumn => {
                if let Some(NodeEnum::ColumnDef(cdef)) =
                    cmd.def.as_deref().and_then(|d| d.node.as_ref())
                {
                    for cn in &cdef.constraints {
                        if let Some(NodeEnum::Constraint(con)) = cn.node.as_ref() {
                            if ConstrType::try_from(con.contype) == Ok(ConstrType::ConstrForeign) {
                                if let Some(pk) = &con.pktable {
                                    extra_locks
                                        .push((rel_ident(pk), PgLockMode::ShareRowExclusive));
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let primary_mode = if only_attach {
        PgLockMode::ShareUpdateExclusive
    } else {
        stmt_max_lock
    };
    out.push((rel.clone(), primary_mode, StmtLockRole::Ddl));
    for (ri, mode) in extra_locks {
        out.push((ri, mode, StmtLockRole::Ddl));
    }
}

fn collect_drop_rel_locks(
    ds: &DropStmt,
    catalog: &CatalogTracker,
    out: &mut Vec<(RelIdent, PgLockMode, StmtLockRole)>,
) {
    let rtype = ObjectType::try_from(ds.remove_type).unwrap_or(ObjectType::Undefined);
    let mode = if rtype == ObjectType::ObjectIndex && ds.concurrent {
        PgLockMode::ShareUpdateExclusive
    } else {
        PgLockMode::AccessExclusive
    };
    for o in &ds.objects {
        let parts: Vec<String> = match o.node.as_ref() {
            Some(NodeEnum::List(list)) => list
                .items
                .iter()
                .filter_map(|i| match i.node.as_ref() {
                    Some(NodeEnum::String(s)) => Some(s.sval.clone()),
                    _ => None,
                })
                .collect(),
            Some(NodeEnum::String(s)) => vec![s.sval.clone()],
            _ => Vec::new(),
        };
        if parts.is_empty() {
            continue;
        }
        let ri = rel_ident_from_parts(&parts);
        match rtype {
            ObjectType::ObjectTable => {
                out.push((ri, mode, StmtLockRole::Ddl));
            }
            ObjectType::ObjectIndex => {
                if let Some(parent_key) = catalog.table_for_index(&ri.canonical_key()) {
                    out.push((rel_ident_from_key(parent_key), mode, StmtLockRole::Ddl));
                } else {
                    out.push((ri, mode, StmtLockRole::Ddl));
                }
            }
            _ => {}
        }
    }
}

fn rel_ident_from_parts(parts: &[String]) -> RelIdent {
    match parts {
        [s, r] if s == "public" => RelIdent {
            schema: None,
            name: r.clone(),
        },
        [s, r] => RelIdent {
            schema: Some(s.clone()),
            name: r.clone(),
        },
        [r] => RelIdent {
            schema: None,
            name: r.clone(),
        },
        other => RelIdent {
            schema: None,
            name: quote_qualified_parts(other),
        },
    }
}

fn rel_ident_from_key(key: &str) -> RelIdent {
    if let Some((s, r)) = key.split_once('\x1f') {
        RelIdent {
            schema: Some(s.to_string()),
            name: r.to_string(),
        }
    } else {
        RelIdent {
            schema: None,
            name: key.to_string(),
        }
    }
}

fn register_create_stmt(
    cs: &CreateStmt,
    catalog: &mut CatalogTracker,
    rel_out: &mut String,
    stmt_rel_locks: &mut Vec<(RelIdent, PgLockMode, StmtLockRole)>,
) {
    let Some(rv) = &cs.relation else { return };
    let ri = rel_ident(rv);
    let rkey = ri.canonical_key();
    let rdisp = ri.display_unquoted_or_quoted();
    *rel_out = rdisp.clone();
    catalog.register_table(&rkey);
    catalog.register_table_display(&rkey, &rdisp);
    stmt_rel_locks.push((ri, PgLockMode::AccessExclusive, StmtLockRole::Ddl));

    for elt in &cs.table_elts {
        match elt.node.as_ref() {
            Some(NodeEnum::ColumnDef(cdef)) => {
                if let Some(tn) = &cdef.type_name {
                    catalog.set_column_type(&rkey, &cdef.colname, parse_col_type(tn));
                }
                for cn in &cdef.constraints {
                    if let Some(NodeEnum::Constraint(con)) = cn.node.as_ref() {
                        record_create_fk_lock(con, catalog, stmt_rel_locks);
                    }
                }
            }
            Some(NodeEnum::Constraint(con)) => {
                record_create_fk_lock(con, catalog, stmt_rel_locks);
            }
            _ => {}
        }
    }
    for cn in &cs.constraints {
        if let Some(NodeEnum::Constraint(con)) = cn.node.as_ref() {
            record_create_fk_lock(con, catalog, stmt_rel_locks);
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

fn record_create_fk_lock(
    con: &pg_query::protobuf::Constraint,
    catalog: &mut CatalogTracker,
    stmt_rel_locks: &mut Vec<(RelIdent, PgLockMode, StmtLockRole)>,
) {
    if ConstrType::try_from(con.contype) == Ok(ConstrType::ConstrForeign) {
        if let Some(pk) = &con.pktable {
            let pk_ri = rel_ident(pk);
            catalog.register_fk_reference(&pk_ri.canonical_key());
            stmt_rel_locks.push((pk_ri, PgLockMode::ShareRowExclusive, StmtLockRole::Ddl));
        }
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
        fingerprint: String::new(),
    }
}
