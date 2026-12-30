use crate::expr_types::ColType;
use crate::ident::RelIdent;
use crate::tx_graph::{TimeoutTransition, TransactionLockSummary, TxLockGraph};
use pg_query::protobuf::{
    a_const::Val, node::Node as NodeEnum, AConst, RangeVar, TransactionStmt, TransactionStmtKind,
    VariableSetKind, VariableSetStmt,
};
use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug)]
struct SavepointFrame {
    name: String,
    tx_graph: TxLockGraph,
    session_lock_timeout_ms: Option<u64>,
    local_lock_timeout_ms: Option<Option<u64>>,
    session_tz_utc: bool,
    local_tz_utc: Option<bool>,
    new_tables: HashSet<String>,
    tx_created_tables: HashSet<String>,
    index_to_table: HashMap<String, String>,
    table_displays: HashMap<String, String>,
    column_types: HashMap<(String, String), ColType>,
    partition_keys: HashMap<String, Vec<String>>,
    unvalidated_not_null_checks: HashMap<(String, String), String>,
    validated_not_null_cols: HashMap<String, HashSet<String>>,
    unvalidated_check_cols: HashMap<(String, String), HashSet<String>>,
    validated_check_cols: HashMap<String, HashSet<String>>,
    unvalidated_constraints: HashMap<(String, String), (Option<usize>, usize)>,
}

#[derive(Clone, Debug, Default)]
pub struct CatalogTracker {
    pub implicit_tx_wrapper: bool,
    pub explicit_in_tx: bool,
    pub tx_seq: usize,
    pub stmt_seq: usize,
    pub tx_graph: TxLockGraph,
    completed_tx_graphs: Vec<TransactionLockSummary>,
    savepoints: Vec<SavepointFrame>,
    session_lock_timeout_ms: Option<u64>,
    saved_session_lock_timeout_ms: Option<Option<u64>>,
    local_lock_timeout_ms: Option<Option<u64>>,
    session_tz_utc: bool,
    saved_session_tz_utc: Option<bool>,
    local_tz_utc: Option<bool>,
    new_tables: HashSet<String>,
    tx_created_tables: HashSet<String>,
    index_to_table: HashMap<String, String>,
    table_displays: HashMap<String, String>,
    column_types: HashMap<(String, String), ColType>,
    partition_keys: HashMap<String, Vec<String>>,
    unvalidated_not_null_checks: HashMap<(String, String), String>,
    validated_not_null_cols: HashMap<String, HashSet<String>>,
    unvalidated_check_cols: HashMap<(String, String), HashSet<String>>,
    validated_check_cols: HashMap<String, HashSet<String>>,
    unvalidated_constraints: HashMap<(String, String), (Option<usize>, usize)>,
    referenced_tables: HashSet<String>,
}

impl CatalogTracker {
    pub fn finish_migration_file(&mut self, next_implicit_tx: bool) {
        self.finalize_open_tx_graph();
        self.savepoints.clear();
        self.implicit_tx_wrapper = next_implicit_tx;
        self.explicit_in_tx = false;
        self.session_lock_timeout_ms = None;
        self.saved_session_lock_timeout_ms = None;
        self.local_lock_timeout_ms = None;
        self.session_tz_utc = false;
        self.saved_session_tz_utc = None;
        self.local_tz_utc = None;
        self.new_tables.clear();
        self.tx_created_tables.clear();
        if next_implicit_tx {
            self.tx_seq += 1;
            self.tx_graph.begin(self.tx_seq, false);
        }
    }

    pub fn finalize_open_tx_graph(&mut self) {
        if let Some(summary) = self.tx_graph.finalize_summary() {
            self.completed_tx_graphs.push(summary);
        }
    }

    pub fn take_completed_tx_graphs(&mut self) -> Vec<TransactionLockSummary> {
        std::mem::take(&mut self.completed_tx_graphs)
    }

    pub fn current_tx_seq(&self) -> Option<usize> {
        if self.in_tx() {
            Some(self.tx_seq)
        } else {
            None
        }
    }

    pub fn advance_stmt_seq(&mut self) -> usize {
        self.stmt_seq += 1;
        self.stmt_seq
    }

    pub fn record_unvalidated_constraint(&mut self, rel_key: &str, conname: &str) {
        if !rel_key.is_empty() && !conname.is_empty() {
            self.unvalidated_constraints.insert(
                (rel_key.to_string(), conname.to_string()),
                (self.current_tx_seq(), self.stmt_seq),
            );
        }
    }

    pub fn constraint_added_in_same_stmt(&self, rel_key: &str, conname: &str) -> bool {
        self.unvalidated_constraints
            .get(&(rel_key.to_string(), conname.to_string()))
            .is_some_and(|&(_, added_stmt)| added_stmt == self.stmt_seq)
    }

    pub fn constraint_added_in_same_tx(&self, rel_key: &str, conname: &str) -> bool {
        let Some(cur_tx) = self.current_tx_seq() else {
            return false;
        };
        self.unvalidated_constraints
            .get(&(rel_key.to_string(), conname.to_string()))
            .is_some_and(|&(added_tx, _)| added_tx == Some(cur_tx))
    }

    pub fn in_tx(&self) -> bool {
        self.implicit_tx_wrapper || self.explicit_in_tx
    }

    pub fn lock_timeout_ms(&self) -> Option<u64> {
        if self.in_tx() {
            if let Some(loc) = self.local_lock_timeout_ms {
                return loc;
            }
        }
        self.session_lock_timeout_ms
    }

    pub fn lock_timeout_active(&self) -> bool {
        self.lock_timeout_ms().is_some()
    }

    pub fn tz_is_utc(&self) -> bool {
        if self.in_tx() {
            if let Some(loc) = self.local_tz_utc {
                return loc;
            }
        }
        self.session_tz_utc
    }

    pub fn register_table(&mut self, rel_key: &str) {
        self.new_tables.insert(rel_key.to_string());
        if self.in_tx() {
            self.tx_created_tables.insert(rel_key.to_string());
        }
    }

    pub fn register_table_display(&mut self, rel_key: &str, display: &str) {
        if !rel_key.is_empty() && !display.is_empty() {
            self.table_displays
                .insert(rel_key.to_string(), display.to_string());
        }
    }

    pub fn table_display(&self, rel_key: &str) -> Option<&str> {
        self.table_displays.get(rel_key).map(String::as_str)
    }

    pub fn is_new_table(&self, rel_key: &str) -> bool {
        self.new_tables.contains(rel_key)
    }

    pub fn set_column_type(&mut self, rel_key: &str, col: &str, ty: ColType) {
        self.column_types
            .insert((rel_key.to_string(), col.to_string()), ty);
    }

    pub fn column_type(&self, rel_key: &str, col: &str) -> Option<&ColType> {
        self.column_types
            .get(&(rel_key.to_string(), col.to_string()))
    }

    pub fn set_partition_keys(&mut self, rel_key: &str, keys: Vec<String>) {
        if !keys.is_empty() {
            self.partition_keys.insert(rel_key.to_string(), keys);
        }
    }

    pub fn partition_keys(&self, rel_key: &str) -> Option<&[String]> {
        self.partition_keys.get(rel_key).map(Vec::as_slice)
    }

    pub fn register_index(&mut self, idx_key: &str, rel_key: &str) {
        if !idx_key.is_empty() {
            self.index_to_table
                .insert(idx_key.to_string(), rel_key.to_string());
        }
    }

    pub fn rename_index(&mut self, old_key: &str, new_key: &str) {
        if !old_key.is_empty() && !new_key.is_empty() {
            if let Some(tbl) = self.index_to_table.remove(old_key) {
                self.index_to_table.insert(new_key.to_string(), tbl);
            }
        }
    }

    pub fn table_for_index(&self, idx_key: &str) -> Option<&str> {
        self.index_to_table.get(idx_key).map(String::as_str)
    }

    pub fn record_check_constraint(
        &mut self,
        rel_key: &str,
        conname: &str,
        not_null_col: Option<&str>,
        referenced_cols: HashSet<String>,
        skip_validation: bool,
    ) {
        if skip_validation {
            if !conname.is_empty() {
                self.unvalidated_check_cols
                    .insert((rel_key.to_string(), conname.to_string()), referenced_cols);
                if let Some(col) = not_null_col {
                    self.unvalidated_not_null_checks
                        .insert((rel_key.to_string(), conname.to_string()), col.to_string());
                }
            }
        } else {
            self.validated_check_cols
                .entry(rel_key.to_string())
                .or_default()
                .extend(referenced_cols);
            if let Some(col) = not_null_col {
                self.validated_not_null_cols
                    .entry(rel_key.to_string())
                    .or_default()
                    .insert(col.to_string());
            }
        }
    }

    pub fn validate_constraint(&mut self, rel_key: &str, conname: &str) {
        let key = (rel_key.to_string(), conname.to_string());
        self.unvalidated_constraints.remove(&key);
        if let Some(cols) = self.unvalidated_check_cols.remove(&key) {
            self.validated_check_cols
                .entry(rel_key.to_string())
                .or_default()
                .extend(cols);
        }
        if let Some(col) = self.unvalidated_not_null_checks.remove(&key) {
            self.validated_not_null_cols
                .entry(rel_key.to_string())
                .or_default()
                .insert(col);
        }
    }

    pub fn has_validated_not_null(&self, rel_key: &str, col: &str) -> bool {
        self.validated_not_null_cols
            .get(rel_key)
            .is_some_and(|c| c.contains(col))
    }

    pub fn has_validated_partition_check(
        &self,
        child_key: &str,
        parent_keys: Option<&[String]>,
    ) -> bool {
        let Some(vcols) = self.validated_check_cols.get(child_key) else {
            return false;
        };
        parent_keys.is_some_and(|pk| !pk.is_empty() && pk.iter().all(|k| vcols.contains(k)))
    }

    pub fn register_fk_reference(&mut self, parent_key: &str) {
        self.referenced_tables.insert(parent_key.to_string());
    }

    pub fn apply_tx_stmt(&mut self, stmt: &TransactionStmt) {
        match TransactionStmtKind::try_from(stmt.kind).unwrap_or(TransactionStmtKind::Undefined) {
            TransactionStmtKind::TransStmtBegin | TransactionStmtKind::TransStmtStart => {
                if !self.explicit_in_tx {
                    self.saved_session_lock_timeout_ms = Some(self.session_lock_timeout_ms);
                    self.saved_session_tz_utc = Some(self.session_tz_utc);
                    if !self.tx_graph.active {
                        self.tx_seq += 1;
                        let active_tmo = self.session_lock_timeout_ms.is_some();
                        self.tx_graph.begin(self.tx_seq, active_tmo);
                    }
                }
                self.explicit_in_tx = true;
            }
            TransactionStmtKind::TransStmtCommit => {
                self.finalize_open_tx_graph();
                self.savepoints.clear();
                (
                    self.explicit_in_tx,
                    self.local_lock_timeout_ms,
                    self.local_tz_utc,
                ) = (false, None, None);
                (
                    self.saved_session_lock_timeout_ms,
                    self.saved_session_tz_utc,
                ) = (None, None);
                self.tx_created_tables.clear();
                if self.implicit_tx_wrapper {
                    self.tx_seq += 1;
                    let active_tmo = self.lock_timeout_active();
                    self.tx_graph.begin(self.tx_seq, active_tmo);
                }
            }
            TransactionStmtKind::TransStmtRollback => {
                self.finalize_open_tx_graph();
                self.savepoints.clear();
                for t in self.tx_created_tables.drain() {
                    self.new_tables.remove(&t);
                }
                if let Some(p) = self.saved_session_lock_timeout_ms.take() {
                    self.session_lock_timeout_ms = p;
                }
                if let Some(p) = self.saved_session_tz_utc.take() {
                    self.session_tz_utc = p;
                }
                (
                    self.explicit_in_tx,
                    self.local_lock_timeout_ms,
                    self.local_tz_utc,
                ) = (false, None, None);
                if self.implicit_tx_wrapper {
                    self.tx_seq += 1;
                    let active_tmo = self.lock_timeout_active();
                    self.tx_graph.begin(self.tx_seq, active_tmo);
                }
            }
            TransactionStmtKind::TransStmtSavepoint if self.in_tx() => {
                let name = stmt.savepoint_name.to_ascii_lowercase();
                self.savepoints.push(SavepointFrame {
                    name,
                    tx_graph: self.tx_graph.clone(),
                    session_lock_timeout_ms: self.session_lock_timeout_ms,
                    local_lock_timeout_ms: self.local_lock_timeout_ms,
                    session_tz_utc: self.session_tz_utc,
                    local_tz_utc: self.local_tz_utc,
                    new_tables: self.new_tables.clone(),
                    tx_created_tables: self.tx_created_tables.clone(),
                    index_to_table: self.index_to_table.clone(),
                    table_displays: self.table_displays.clone(),
                    column_types: self.column_types.clone(),
                    partition_keys: self.partition_keys.clone(),
                    unvalidated_not_null_checks: self.unvalidated_not_null_checks.clone(),
                    validated_not_null_cols: self.validated_not_null_cols.clone(),
                    unvalidated_check_cols: self.unvalidated_check_cols.clone(),
                    validated_check_cols: self.validated_check_cols.clone(),
                    unvalidated_constraints: self.unvalidated_constraints.clone(),
                });
            }
            TransactionStmtKind::TransStmtRollbackTo if self.in_tx() => {
                let name = stmt.savepoint_name.to_ascii_lowercase();
                if let Some(idx) = self.savepoints.iter().rposition(|f| f.name == name) {
                    let snap = self.savepoints[idx].clone();
                    self.tx_graph = snap.tx_graph;
                    self.session_lock_timeout_ms = snap.session_lock_timeout_ms;
                    self.local_lock_timeout_ms = snap.local_lock_timeout_ms;
                    self.session_tz_utc = snap.session_tz_utc;
                    self.local_tz_utc = snap.local_tz_utc;
                    self.new_tables = snap.new_tables;
                    self.tx_created_tables = snap.tx_created_tables;
                    self.index_to_table = snap.index_to_table;
                    self.table_displays = snap.table_displays;
                    self.column_types = snap.column_types;
                    self.partition_keys = snap.partition_keys;
                    self.unvalidated_not_null_checks = snap.unvalidated_not_null_checks;
                    self.validated_not_null_cols = snap.validated_not_null_cols;
                    self.unvalidated_check_cols = snap.unvalidated_check_cols;
                    self.validated_check_cols = snap.validated_check_cols;
                    self.unvalidated_constraints = snap.unvalidated_constraints;
                    // Keep savepoint `sp` on the stack per PostgreSQL AbortSubTransaction.
                    self.savepoints.truncate(idx + 1);
                }
            }
            TransactionStmtKind::TransStmtRelease if self.in_tx() => {
                let name = stmt.savepoint_name.to_ascii_lowercase();
                if let Some(idx) = self.savepoints.iter().rposition(|f| f.name == name) {
                    self.savepoints.truncate(idx);
                }
            }
            _ => {}
        }
    }

    pub fn apply_variable_set(&mut self, stmt: &VariableSetStmt) -> Option<TimeoutTransition> {
        let kind = VariableSetKind::try_from(stmt.kind).unwrap_or(VariableSetKind::Undefined);
        let name = stmt.name.to_ascii_lowercase();
        let in_tx = self.in_tx();
        let was_active = self.lock_timeout_active();
        let mut transition = None;
        match kind {
            VariableSetKind::VarResetAll => {
                self.session_lock_timeout_ms = None;
                self.session_tz_utc = false;
                self.local_lock_timeout_ms = in_tx.then_some(None);
                self.local_tz_utc = in_tx.then_some(false);
                transition = Some(TimeoutTransition::Reset);
            }
            VariableSetKind::VarReset | VariableSetKind::VarSetDefault => {
                if name == "lock_timeout" {
                    update_guc(
                        in_tx,
                        stmt.is_local,
                        None,
                        &mut self.session_lock_timeout_ms,
                        &mut self.local_lock_timeout_ms,
                    );
                    transition = Some(TimeoutTransition::Reset);
                } else if name == "timezone" {
                    update_guc(
                        in_tx,
                        stmt.is_local,
                        false,
                        &mut self.session_tz_utc,
                        &mut self.local_tz_utc,
                    );
                }
            }
            VariableSetKind::VarSetValue => {
                let val = extract_first_arg_string(stmt);
                if name == "lock_timeout" {
                    let parsed = parse_timeout_ms(&val);
                    update_guc(
                        in_tx,
                        stmt.is_local,
                        parsed,
                        &mut self.session_lock_timeout_ms,
                        &mut self.local_lock_timeout_ms,
                    );
                    transition = Some(match parsed {
                        Some(ms) => TimeoutTransition::Set(ms),
                        None => TimeoutTransition::DisabledZero,
                    });
                } else if name == "timezone" {
                    let utc = matches!(
                        val.to_ascii_lowercase().as_str(),
                        "utc" | "etc/utc" | "00:00"
                    );
                    update_guc(
                        in_tx,
                        stmt.is_local,
                        utc,
                        &mut self.session_tz_utc,
                        &mut self.local_tz_utc,
                    );
                }
            }
            _ => {}
        }
        if let Some(tr) = transition {
            self.tx_graph.record_timeout_transition(tr, was_active);
        }
        transition
    }
}

fn update_guc<T: Copy>(in_tx: bool, is_local: bool, val: T, sess: &mut T, loc: &mut Option<T>) {
    if !is_local {
        *sess = val;
    }
    if in_tx {
        *loc = Some(val);
    }
}

pub fn rel_ident(rv: &RangeVar) -> RelIdent {
    RelIdent::from_range_var(rv)
}

fn extract_first_arg_string(stmt: &VariableSetStmt) -> String {
    match stmt.args.first().and_then(|n| n.node.as_ref()) {
        Some(NodeEnum::AConst(AConst {
            val: Some(Val::Sval(s)),
            ..
        })) => s.sval.trim().to_string(),
        Some(NodeEnum::AConst(AConst {
            val: Some(Val::Ival(i)),
            ..
        })) => i.ival.to_string(),
        Some(NodeEnum::AConst(AConst {
            val: Some(Val::Fval(f)),
            ..
        })) => f.fval.trim().to_string(),
        _ => String::new(),
    }
}

fn parse_timeout_ms(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    let num_str: String = trimmed
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    if num_str.is_empty() {
        return None;
    }
    let val: f64 = num_str.parse().ok()?;
    if !val.is_finite() || val <= 0.0 {
        return None;
    }
    let unit = trimmed[num_str.len()..].trim().to_ascii_lowercase();
    let mult = match unit.as_str() {
        "" | "ms" => 1.0,
        "us" => 0.001,
        "s" => 1_000.0,
        "min" => 60_000.0,
        "h" => 3_600_000.0,
        "d" => 86_400_000.0,
        _ => 1.0,
    };
    Some((val * mult).ceil().max(1.0) as u64)
}
