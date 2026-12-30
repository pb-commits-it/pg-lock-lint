use crate::catalog::rel_ident;
use crate::ident::RelIdent;
use crate::PgLockMode;
use pg_query::protobuf::{node::Node as NodeEnum, CopyStmt, LockStmt, RefreshMatViewStmt};
use pg_query::NodeRef;
use std::collections::{BTreeMap, HashSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum StmtLockRole {
    Ddl,
    Dml,
    Query,
    ExplicitLock,
    OpaqueDo,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum TimeoutTransition {
    Set(u64),
    Reset,
    DisabledZero,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HeldRelLock {
    pub rel_key: String,
    pub display: String,
    pub mode: PgLockMode,
    pub first_stmt_index: usize,
    pub first_stmt_sql: String,
    pub is_new_table: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LockAcquisitionEdge {
    pub stmt_index: usize,
    pub rel_key: String,
    pub display: String,
    pub mode: PgLockMode,
    pub role: StmtLockRole,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TransactionLockSummary {
    pub tx_seq: usize,
    pub held_locks: BTreeMap<String, PgLockMode>,
    pub edges: Vec<LockAcquisitionEdge>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub escalated_relations: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cross_table_ddl_relations: Vec<String>,
    pub post_ddl_dml_amplified: bool,
    pub timeout_reset_in_tx: bool,
}

#[derive(Clone, Debug, Default)]
pub struct TxLockGraph {
    pub active: bool,
    pub tx_seq: usize,
    pub held_locks: BTreeMap<String, HeldRelLock>,
    pub edges: Vec<LockAcquisitionEdge>,
    pub pgl015_flagged_rels: HashSet<String>,
    pub escalated_relations: Vec<String>,
    pub cross_table_ddl_relations: Vec<String>,
    pub post_ddl_dml_amplified: bool,
    pub had_active_timeout: bool,
    pub timeout_reset_in_tx: bool,
}

impl TxLockGraph {
    pub fn begin(&mut self, tx_seq: usize, timeout_already_active: bool) {
        self.reset();
        self.active = true;
        self.tx_seq = tx_seq;
        self.had_active_timeout = timeout_already_active;
    }

    pub fn reset(&mut self) {
        self.active = false;
        self.tx_seq = 0;
        self.held_locks.clear();
        self.edges.clear();
        self.pgl015_flagged_rels.clear();
        self.escalated_relations.clear();
        self.cross_table_ddl_relations.clear();
        self.post_ddl_dml_amplified = false;
        self.had_active_timeout = false;
        self.timeout_reset_in_tx = false;
    }

    pub fn record_timeout_transition(&mut self, transition: TimeoutTransition, was_active: bool) {
        if !self.active {
            return;
        }
        match transition {
            TimeoutTransition::Set(_) => {
                self.had_active_timeout = true;
                self.timeout_reset_in_tx = false;
            }
            TimeoutTransition::Reset => {
                if was_active || self.had_active_timeout {
                    self.timeout_reset_in_tx = true;
                }
            }
            TimeoutTransition::DisabledZero => {
                self.timeout_reset_in_tx = true;
            }
        }
    }

    pub fn record_lock(
        &mut self,
        stmt_index: usize,
        stmt_sql: &str,
        rel: &RelIdent,
        mode: PgLockMode,
        role: StmtLockRole,
        is_new_table: bool,
    ) {
        let rel_key = rel.canonical_key();
        if !self.active || rel_key.is_empty() {
            return;
        }
        let display = rel.display_unquoted_or_quoted();
        self.edges.push(LockAcquisitionEdge {
            stmt_index,
            rel_key: rel_key.clone(),
            display: display.clone(),
            mode,
            role,
        });
        match self.held_locks.get_mut(&rel_key) {
            Some(existing) => {
                if mode > existing.mode {
                    existing.mode = mode;
                }
                if !is_new_table {
                    existing.is_new_table = false;
                }
            }
            None => {
                self.held_locks.insert(
                    rel_key.clone(),
                    HeldRelLock {
                        rel_key,
                        display,
                        mode,
                        first_stmt_index: stmt_index,
                        first_stmt_sql: stmt_sql.to_string(),
                        is_new_table,
                    },
                );
            }
        }
    }

    pub fn held_mode(&self, rel_key: &str) -> Option<PgLockMode> {
        if !self.active {
            return None;
        }
        self.held_locks.get(rel_key).map(|h| h.mode)
    }

    pub fn existing_blocking_locks(&self) -> Vec<HeldRelLock> {
        if !self.active {
            return Vec::new();
        }
        self.held_locks
            .values()
            .filter(|h| !h.is_new_table && h.mode >= PgLockMode::Share)
            .cloned()
            .collect()
    }

    pub fn push_escalated(&mut self, display: &str) {
        if !self.escalated_relations.iter().any(|r| r == display) {
            self.escalated_relations.push(display.to_string());
        }
    }

    pub fn push_cross_table(&mut self, display: &str) {
        if !self.cross_table_ddl_relations.iter().any(|r| r == display) {
            self.cross_table_ddl_relations.push(display.to_string());
        }
    }

    pub fn finalize_summary(&mut self) -> Option<TransactionLockSummary> {
        if !self.active || self.edges.is_empty() {
            self.reset();
            return None;
        }
        let mut held_locks = BTreeMap::new();
        for h in self.held_locks.values() {
            held_locks
                .entry(h.display.clone())
                .and_modify(|m: &mut PgLockMode| {
                    if h.mode > *m {
                        *m = h.mode;
                    }
                })
                .or_insert(h.mode);
        }
        let summary = TransactionLockSummary {
            tx_seq: self.tx_seq,
            held_locks,
            edges: std::mem::take(&mut self.edges),
            escalated_relations: std::mem::take(&mut self.escalated_relations),
            cross_table_ddl_relations: std::mem::take(&mut self.cross_table_ddl_relations),
            post_ddl_dml_amplified: self.post_ddl_dml_amplified,
            timeout_reset_in_tx: self.timeout_reset_in_tx,
        };
        self.reset();
        Some(summary)
    }
}

#[derive(Clone, Debug, Default)]
pub struct NonDdlExtraction {
    pub locks: Vec<(RelIdent, PgLockMode, StmtLockRole)>,
    pub opaque_do: bool,
    pub nowait: bool,
}

/// Strictly iterative AST lock-target extractor (uses `NodeEnum::nodes()`, zero recursion).
pub fn extract_non_ddl_relation_locks(node: &NodeEnum) -> NonDdlExtraction {
    match node {
        NodeEnum::SelectStmt(_) => extract_select_locks(node),
        NodeEnum::InsertStmt(ins) => extract_dml_locks(node, ins.relation.as_ref()),
        NodeEnum::UpdateStmt(upd) => extract_dml_locks(node, upd.relation.as_ref()),
        NodeEnum::DeleteStmt(del) => extract_dml_locks(node, del.relation.as_ref()),
        NodeEnum::MergeStmt(mrg) => extract_dml_locks(node, mrg.relation.as_ref()),
        NodeEnum::CopyStmt(cp) => extract_copy_locks(node, cp),
        NodeEnum::LockStmt(ls) => extract_lock_stmt(ls),
        NodeEnum::RefreshMatViewStmt(rmv) => extract_refresh_matview(rmv),
        NodeEnum::DoStmt(_) => NonDdlExtraction {
            locks: Vec::new(),
            opaque_do: true,
            nowait: false,
        },
        _ => NonDdlExtraction::default(),
    }
}

fn extract_select_locks(node: &NodeEnum) -> NonDdlExtraction {
    let mut cte_names: HashSet<String> = HashSet::new();
    let mut raw_rvs: Vec<RelIdent> = Vec::new();
    let mut has_locking = false;
    let mut has_func_call = false;

    for (nref, _, _, _) in node.nodes() {
        match nref {
            NodeRef::CommonTableExpr(cte) if !cte.ctename.is_empty() => {
                cte_names.insert(cte.ctename.clone());
            }
            NodeRef::LockingClause(_) => {
                has_locking = true;
            }
            NodeRef::SelectStmt(ss) if !ss.locking_clause.is_empty() => {
                has_locking = true;
            }
            NodeRef::FuncCall(_) => {
                has_func_call = true;
            }
            NodeRef::RangeVar(rv) if !rv.relname.is_empty() => {
                raw_rvs.push(rel_ident(rv));
            }
            _ => {}
        }
    }

    let mode = if has_locking {
        PgLockMode::RowShare
    } else {
        PgLockMode::AccessShare
    };
    let mut seen: HashSet<String> = HashSet::new();
    let mut locks = Vec::new();
    for ri in raw_rvs {
        if ri.schema.is_none() && cte_names.contains(&ri.name) {
            continue;
        }
        let key = ri.canonical_key();
        if seen.insert(key) {
            locks.push((ri, mode, StmtLockRole::Query));
        }
    }

    let opaque_do = locks.is_empty() && has_func_call;
    NonDdlExtraction {
        locks,
        opaque_do,
        nowait: false,
    }
}

fn extract_dml_locks(
    node: &NodeEnum,
    target_rv: Option<&pg_query::protobuf::RangeVar>,
) -> NonDdlExtraction {
    let mut cte_names: HashSet<String> = HashSet::new();
    let mut raw_rvs: Vec<RelIdent> = Vec::new();

    for (nref, _, _, _) in node.nodes() {
        match nref {
            NodeRef::CommonTableExpr(cte) if !cte.ctename.is_empty() => {
                cte_names.insert(cte.ctename.clone());
            }
            NodeRef::RangeVar(rv) if !rv.relname.is_empty() => {
                raw_rvs.push(rel_ident(rv));
            }
            _ => {}
        }
    }

    let mut seen: HashSet<String> = HashSet::new();
    let mut locks = Vec::new();
    if let Some(trv) = target_rv {
        if !trv.relname.is_empty() {
            let ri = rel_ident(trv);
            seen.insert(ri.canonical_key());
            locks.push((ri, PgLockMode::RowExclusive, StmtLockRole::Dml));
        }
    }
    for ri in raw_rvs {
        if ri.schema.is_none() && cte_names.contains(&ri.name) {
            continue;
        }
        let key = ri.canonical_key();
        if seen.insert(key) {
            locks.push((ri, PgLockMode::AccessShare, StmtLockRole::Dml));
        }
    }

    NonDdlExtraction {
        locks,
        opaque_do: false,
        nowait: false,
    }
}

fn extract_copy_locks(node: &NodeEnum, cp: &CopyStmt) -> NonDdlExtraction {
    let mut cte_names: HashSet<String> = HashSet::new();
    let mut raw_rvs: Vec<RelIdent> = Vec::new();
    for (nref, _, _, _) in node.nodes() {
        match nref {
            NodeRef::CommonTableExpr(cte) if !cte.ctename.is_empty() => {
                cte_names.insert(cte.ctename.clone());
            }
            NodeRef::RangeVar(rv) if !rv.relname.is_empty() => {
                raw_rvs.push(rel_ident(rv));
            }
            _ => {}
        }
    }

    let mut seen: HashSet<String> = HashSet::new();
    let mut locks = Vec::new();
    if let Some(rv) = &cp.relation {
        if !rv.relname.is_empty() {
            let ri = rel_ident(rv);
            let (mode, role) = if cp.is_from {
                (PgLockMode::RowExclusive, StmtLockRole::Dml)
            } else {
                (PgLockMode::AccessShare, StmtLockRole::Query)
            };
            seen.insert(ri.canonical_key());
            locks.push((ri, mode, role));
        }
    }
    if cp.query.is_some() {
        for ri in raw_rvs {
            if ri.schema.is_none() && cte_names.contains(&ri.name) {
                continue;
            }
            let key = ri.canonical_key();
            if seen.insert(key) {
                locks.push((ri, PgLockMode::AccessShare, StmtLockRole::Query));
            }
        }
    }

    NonDdlExtraction {
        locks,
        opaque_do: false,
        nowait: false,
    }
}

fn extract_lock_stmt(ls: &LockStmt) -> NonDdlExtraction {
    let mode = lock_mode_from_pg_int(ls.mode);
    let mut locks = Vec::new();
    for n in &ls.relations {
        if let Some(NodeEnum::RangeVar(rv)) = n.node.as_ref() {
            if !rv.relname.is_empty() {
                locks.push((rel_ident(rv), mode, StmtLockRole::ExplicitLock));
            }
        }
    }
    NonDdlExtraction {
        locks,
        opaque_do: false,
        nowait: ls.nowait,
    }
}

fn extract_refresh_matview(rmv: &RefreshMatViewStmt) -> NonDdlExtraction {
    let mode = if rmv.concurrent {
        PgLockMode::Exclusive
    } else {
        PgLockMode::AccessExclusive
    };
    let mut locks = Vec::new();
    if let Some(rv) = &rmv.relation {
        if !rv.relname.is_empty() {
            locks.push((rel_ident(rv), mode, StmtLockRole::Ddl));
        }
    }
    NonDdlExtraction {
        locks,
        opaque_do: false,
        nowait: false,
    }
}

pub fn lock_mode_from_pg_int(raw: i32) -> PgLockMode {
    match raw {
        1 => PgLockMode::AccessShare,
        2 => PgLockMode::RowShare,
        3 => PgLockMode::RowExclusive,
        4 => PgLockMode::ShareUpdateExclusive,
        5 => PgLockMode::Share,
        6 => PgLockMode::ShareRowExclusive,
        7 => PgLockMode::Exclusive,
        _ => PgLockMode::AccessExclusive,
    }
}
