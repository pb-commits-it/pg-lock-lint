pub mod ast_span;
pub mod catalog;
pub mod ident;
pub mod locks;

use crate::ast_span::parse_statements;
use crate::catalog::{rel_ident, CatalogTracker};
use pg_query::protobuf::node::Node as NodeEnum;
use std::path::Path;

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub enum PgVersion {
    V14 = 14,
    V15 = 15,
    V16 = 16,
    V17 = 17,
}

impl PgVersion {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub enum PgLockMode {
    AccessShare = 1,
    RowShare = 2,
    RowExclusive = 3,
    ShareUpdateExclusive = 4,
    Share = 5,
    ShareRowExclusive = 6,
    Exclusive = 7,
    AccessExclusive = 8,
}

#[derive(Clone, Copy, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct TrafficProfile {
    pub select_rps: f64,
    pub write_rps: f64,
    pub slow_reader_ms: u64,
}

impl Default for TrafficProfile {
    fn default() -> Self {
        Self {
            select_rps: 500.0,
            write_rps: 120.0,
            slow_reader_ms: 1_000,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SourceSpan {
    pub start_line: usize,
    pub start_column: usize,
    pub end_line: usize,
    pub end_column: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct StatementHazard {
    pub rule_id: &'static str,
    pub file: String,
    pub statement_sql: String,
    pub target_relation: String,
    pub message: String,
    pub max_lock: PgLockMode,
    pub rewrites_heap: bool,
    pub lock_timeout_set: bool,
    pub simulated_blocked_queries: u64,
    pub safe_recipe_sql: Vec<String>,
    pub span: SourceSpan,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct StatementLockObservation {
    pub statement_sql: String,
    pub target_relation: String,
    pub max_lock: Option<PgLockMode>,
    pub rewrites_heap: bool,
    pub lock_timeout_set: bool,
    pub in_transaction: bool,
    pub is_new_table: bool,
    pub span: Option<SourceSpan>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct LintReport {
    pub pg_version: Option<PgVersion>,
    pub statements: Vec<StatementLockObservation>,
    pub hazards: Vec<StatementHazard>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LintError {
    Parse { file: String, message: String },
    Io { path: String, message: String },
    InvalidArgument(String),
}

impl std::fmt::Display for LintError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Parse { file, message } => write!(f, "SQL parse error in {file}: {message}"),
            Self::Io { path, message } => write!(f, "I/O error at {path}: {message}"),
            Self::InvalidArgument(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for LintError {}

pub fn analyze_sql(
    file: &str,
    sql: &str,
    pg_version: PgVersion,
    _traffic: TrafficProfile,
) -> Result<LintReport, LintError> {
    let parsed = parse_statements(file, sql)?;
    let mut catalog = CatalogTracker::default();
    let mut statements = Vec::with_capacity(parsed.len());
    let mut hazards = Vec::new();

    for stmt in parsed {
        let mut rel_disp = String::new();
        let mut max_lock = None;
        let mut is_new = false;

        match &stmt.node {
            NodeEnum::TransactionStmt(tx) => catalog.apply_tx_stmt(tx),
            NodeEnum::VariableSetStmt(vs) => catalog.apply_variable_set(vs),
            NodeEnum::CreateStmt(cs) => {
                if let Some(rv) = &cs.relation {
                    let ri = rel_ident(rv);
                    catalog.register_table(&ri.canonical_key());
                    rel_disp = ri.display_unquoted_or_quoted();
                }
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
                if !is_new && !ix.concurrent {
                    hazards.push(StatementHazard {
                        rule_id: "PGL001",
                        file: file.to_string(),
                        statement_sql: stmt.sql.to_string(),
                        target_relation: rdisp.clone(),
                        message: format!(
                            "CREATE INDEX on `{rdisp}` without CONCURRENTLY acquires ShareLock and blocks writes"
                        ),
                        max_lock: mode,
                        rewrites_heap: false,
                        lock_timeout_set: catalog.lock_timeout_active(),
                        simulated_blocked_queries: 0,
                        safe_recipe_sql: Vec::new(),
                        span: stmt.span,
                    });
                }
                rel_disp = rdisp;
            }
            NodeEnum::AlterTableStmt(at) => {
                if let Some(rv) = &at.relation {
                    let ri = rel_ident(rv);
                    is_new = catalog.is_new_table(&ri.canonical_key());
                    rel_disp = ri.display_unquoted_or_quoted();
                }
                max_lock = Some(PgLockMode::AccessExclusive);
            }
            _ => {}
        }

        statements.push(StatementLockObservation {
            statement_sql: stmt.sql.to_string(),
            target_relation: rel_disp,
            max_lock,
            rewrites_heap: false,
            lock_timeout_set: catalog.lock_timeout_active(),
            in_transaction: catalog.in_tx(),
            is_new_table: is_new,
            span: Some(stmt.span),
        });
    }

    Ok(LintReport {
        pg_version: Some(pg_version),
        statements,
        hazards,
    })
}

pub fn analyze_migrations(
    _paths: &[&Path],
    pg_version: PgVersion,
    _traffic: TrafficProfile,
) -> Result<LintReport, LintError> {
    Ok(LintReport {
        pg_version: Some(pg_version),
        statements: Vec::new(),
        hazards: Vec::new(),
    })
}
