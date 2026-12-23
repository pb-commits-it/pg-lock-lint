use pg_query::protobuf::{
    a_const::Val, node::Node as NodeEnum, AConst, RangeVar, TransactionStmt, TransactionStmtKind,
    VariableSetKind, VariableSetStmt,
};
use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug, Default)]
pub struct CatalogTracker {
    pub implicit_tx_wrapper: bool,
    pub explicit_in_tx: bool,
    session_lock_timeout: bool,
    local_lock_timeout: bool,
    session_tz_utc: bool,
    local_tz_utc: bool,
    new_tables: HashSet<String>,
    tx_created_tables: HashSet<String>,
    index_to_table: HashMap<String, String>,
    concurrent_unique_indexes: HashMap<String, HashSet<String>>,
    unvalidated_not_null_checks: HashMap<(String, String), String>,
    validated_not_null_cols: HashMap<String, HashSet<String>>,
    unvalidated_checks_on_table: HashSet<(String, String)>,
    validated_check_tables: HashSet<String>,
    referenced_tables: HashSet<String>,
}

impl CatalogTracker {
    pub fn with_implicit_tx(implicit_tx_wrapper: bool) -> Self {
        Self {
            implicit_tx_wrapper,
            ..Self::default()
        }
    }

    pub fn in_tx(&self) -> bool {
        self.implicit_tx_wrapper || self.explicit_in_tx
    }

    pub fn lock_timeout_active(&self) -> bool {
        self.session_lock_timeout || (self.in_tx() && self.local_lock_timeout)
    }

    pub fn tz_is_utc(&self) -> bool {
        self.session_tz_utc || (self.in_tx() && self.local_tz_utc)
    }

    pub fn register_table(&mut self, rel: &str) {
        self.new_tables.insert(rel.to_string());
        if self.explicit_in_tx {
            self.tx_created_tables.insert(rel.to_string());
        }
    }

    pub fn is_new_table(&self, rel: &str) -> bool {
        self.new_tables.contains(rel)
    }

    pub fn register_index(&mut self, idx_name: &str, rel: &str, is_unique: bool, concurrent: bool) {
        if idx_name.is_empty() {
            return;
        }
        let idx = normalize_ident(idx_name);
        self.index_to_table.insert(idx.clone(), rel.to_string());
        if is_unique && concurrent {
            self.concurrent_unique_indexes
                .entry(rel.to_string())
                .or_default()
                .insert(idx);
        }
    }

    pub fn table_for_index(&self, idx_name: &str) -> Option<&str> {
        self.index_to_table
            .get(&normalize_ident(idx_name))
            .map(String::as_str)
    }

    pub fn has_concurrent_unique_index(&self, rel: &str, idx_name: &str) -> bool {
        self.concurrent_unique_indexes
            .get(rel)
            .is_some_and(|set| set.contains(&normalize_ident(idx_name)))
    }

    pub fn record_check_constraint(
        &mut self,
        rel: &str,
        conname: &str,
        not_null_col: Option<&str>,
        skip_validation: bool,
    ) {
        let cname = normalize_ident(conname);
        if skip_validation {
            if !cname.is_empty() {
                self.unvalidated_checks_on_table
                    .insert((rel.to_string(), cname.clone()));
                if let Some(col) = not_null_col {
                    self.unvalidated_not_null_checks
                        .insert((rel.to_string(), cname), normalize_ident(col));
                }
            }
        } else {
            self.validated_check_tables.insert(rel.to_string());
            if let Some(col) = not_null_col {
                self.validated_not_null_cols
                    .entry(rel.to_string())
                    .or_default()
                    .insert(normalize_ident(col));
            }
        }
    }

    pub fn validate_constraint(&mut self, rel: &str, conname: &str) {
        let key = (rel.to_string(), normalize_ident(conname));
        if self.unvalidated_checks_on_table.remove(&key) {
            self.validated_check_tables.insert(rel.to_string());
        }
        if let Some(col) = self.unvalidated_not_null_checks.remove(&key) {
            self.validated_not_null_cols
                .entry(rel.to_string())
                .or_default()
                .insert(col);
        }
    }

    pub fn has_validated_not_null(&self, rel: &str, col: &str) -> bool {
        self.validated_not_null_cols
            .get(rel)
            .is_some_and(|cols| cols.contains(&normalize_ident(col)))
    }

    pub fn has_validated_check_on_table(&self, rel: &str) -> bool {
        self.validated_check_tables.contains(rel)
    }

    pub fn register_fk_reference(&mut self, parent_rel: &str) {
        self.referenced_tables.insert(parent_rel.to_string());
    }

    pub fn is_referenced_table(&self, rel: &str) -> bool {
        self.referenced_tables.contains(rel)
    }

    pub fn apply_tx_stmt(&mut self, stmt: &TransactionStmt) {
        match TransactionStmtKind::try_from(stmt.kind).unwrap_or(TransactionStmtKind::Undefined) {
            TransactionStmtKind::TransStmtBegin | TransactionStmtKind::TransStmtStart => {
                self.explicit_in_tx = true;
            }
            TransactionStmtKind::TransStmtCommit => {
                (
                    self.explicit_in_tx,
                    self.local_lock_timeout,
                    self.local_tz_utc,
                ) = (false, false, false);
                self.tx_created_tables.clear();
            }
            TransactionStmtKind::TransStmtRollback => {
                for t in self.tx_created_tables.drain() {
                    self.new_tables.remove(&t);
                }
                (
                    self.explicit_in_tx,
                    self.local_lock_timeout,
                    self.local_tz_utc,
                ) = (false, false, false);
            }
            _ => {}
        }
    }

    pub fn apply_variable_set(&mut self, stmt: &VariableSetStmt) {
        let kind = VariableSetKind::try_from(stmt.kind).unwrap_or(VariableSetKind::Undefined);
        let name = stmt.name.to_ascii_lowercase();
        match kind {
            VariableSetKind::VarResetAll => {
                (self.session_lock_timeout, self.local_lock_timeout) = (false, false);
                (self.session_tz_utc, self.local_tz_utc) = (false, false);
            }
            VariableSetKind::VarReset | VariableSetKind::VarSetDefault => {
                if name == "lock_timeout" {
                    self.local_lock_timeout = false;
                    self.session_lock_timeout &= stmt.is_local;
                } else if name == "timezone" {
                    self.local_tz_utc = false;
                    self.session_tz_utc &= stmt.is_local;
                }
            }
            VariableSetKind::VarSetValue => {
                let val = extract_first_arg_string(stmt);
                if name == "lock_timeout" {
                    set_flag(
                        self.in_tx(),
                        stmt.is_local,
                        is_nonzero_timeout(&val),
                        &mut self.session_lock_timeout,
                        &mut self.local_lock_timeout,
                    );
                } else if name == "timezone" {
                    let utc = matches!(
                        val.to_ascii_lowercase().as_str(),
                        "utc" | "etc/utc" | "00:00"
                    );
                    set_flag(
                        self.in_tx(),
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

fn set_flag(in_tx: bool, is_local: bool, val: bool, sess: &mut bool, loc: &mut bool) {
    if is_local {
        if in_tx {
            *loc = val;
        }
    } else {
        *sess = val;
    }
}

pub fn qualify_range_var(rv: &RangeVar) -> String {
    let (rel, schema) = (
        normalize_ident(&rv.relname),
        normalize_ident(&rv.schemaname),
    );
    if schema.is_empty() || schema == "public" {
        rel
    } else {
        format!("{schema}.{rel}")
    }
}

pub fn normalize_ident(s: &str) -> String {
    s.trim().trim_matches('"').to_ascii_lowercase()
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

fn is_nonzero_timeout(raw: &str) -> bool {
    let d: String = raw
        .trim()
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    !d.is_empty() && d.parse::<f64>().is_ok_and(|v| v > 0.0)
}
