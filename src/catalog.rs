use crate::expr_types::ColType;
use crate::ident::RelIdent;
use pg_query::protobuf::{
    a_const::Val, node::Node as NodeEnum, AConst, RangeVar, TransactionStmt, TransactionStmtKind,
    VariableSetKind, VariableSetStmt,
};
use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug, Default)]
pub struct CatalogTracker {
    pub implicit_tx_wrapper: bool,
    pub explicit_in_tx: bool,
    session_lock_timeout_ms: Option<u64>,
    saved_session_lock_timeout_ms: Option<Option<u64>>,
    local_lock_timeout_ms: Option<Option<u64>>,
    session_tz_utc: bool,
    saved_session_tz_utc: Option<bool>,
    local_tz_utc: Option<bool>,
    new_tables: HashSet<String>,
    tx_created_tables: HashSet<String>,
    index_to_table: HashMap<String, String>,
    column_types: HashMap<(String, String), ColType>,
    partition_keys: HashMap<String, Vec<String>>,
    unvalidated_not_null_checks: HashMap<(String, String), String>,
    validated_not_null_cols: HashMap<String, HashSet<String>>,
    unvalidated_check_cols: HashMap<(String, String), HashSet<String>>,
    validated_check_cols: HashMap<String, HashSet<String>>,
    referenced_tables: HashSet<String>,
}

impl CatalogTracker {
    pub fn finish_migration_file(&mut self, next_implicit_tx: bool) {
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
        if self.explicit_in_tx {
            self.tx_created_tables.insert(rel_key.to_string());
        }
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
                }
                self.explicit_in_tx = true;
            }
            TransactionStmtKind::TransStmtCommit => {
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
            }
            TransactionStmtKind::TransStmtRollback => {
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
            }
            _ => {}
        }
    }

    pub fn apply_variable_set(&mut self, stmt: &VariableSetStmt) {
        let kind = VariableSetKind::try_from(stmt.kind).unwrap_or(VariableSetKind::Undefined);
        let name = stmt.name.to_ascii_lowercase();
        let in_tx = self.in_tx();
        match kind {
            VariableSetKind::VarResetAll => {
                self.session_lock_timeout_ms = None;
                self.session_tz_utc = false;
                self.local_lock_timeout_ms = in_tx.then_some(None);
                self.local_tz_utc = in_tx.then_some(false);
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
                    update_guc(
                        in_tx,
                        stmt.is_local,
                        parse_timeout_ms(&val),
                        &mut self.session_lock_timeout_ms,
                        &mut self.local_lock_timeout_ms,
                    );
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
