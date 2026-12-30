pub mod ast_span;
pub mod baseline;
pub mod catalog;
pub mod expr_types;
pub mod ident;
pub mod loader;
mod loader_dialects;
pub mod locks;
pub mod queue_sim;
pub mod recipes;
mod recipes_maint;
pub mod render;
pub mod rules;
mod rules_add_col;
mod rules_alter;
mod rules_constraints;
mod rules_maint;
pub mod sarif;
pub mod scanner;
pub mod tx_graph;

use crate::catalog::CatalogTracker;
use crate::loader::{load_migration_dir, load_migration_inputs};
use crate::rules::analyze_sql_with_catalog;
use crate::scanner::ScanOptions;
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

    pub fn parse(raw: &str) -> Result<Self, LintError> {
        match raw.trim() {
            "14" => Ok(Self::V14),
            "15" => Ok(Self::V15),
            "16" => Ok(Self::V16),
            "17" => Ok(Self::V17),
            other => Err(LintError::InvalidArgument(format!(
                "unsupported PostgreSQL version `{other}` (expected 14, 15, 16, or 17)"
            ))),
        }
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
    #[serde(skip_serializing_if = "String::is_empty")]
    pub fingerprint: String,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SubcmdLockDetail {
    pub subtype: String,
    pub lock_mode: PgLockMode,
    pub rewrites_heap: bool,
    pub scans_table: bool,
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
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub subcmd_locks: Vec<SubcmdLockDetail>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct FileDiagnostic {
    pub file: String,
    pub message: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct LintReport {
    pub pg_version: Option<PgVersion>,
    pub statements: Vec<StatementLockObservation>,
    pub hazards: Vec<StatementHazard>,
    pub parse_errors: Vec<FileDiagnostic>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<FileDiagnostic>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tx_lock_graphs: Vec<tx_graph::TransactionLockSummary>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub suppressed_hazards: Vec<StatementHazard>,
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
    traffic: TrafficProfile,
) -> Result<LintReport, LintError> {
    let mut catalog = CatalogTracker::default();
    let mut rep = analyze_sql_with_catalog(file, sql, pg_version, traffic, &mut catalog)?;
    catalog.finalize_open_tx_graph();
    rep.tx_lock_graphs
        .extend(catalog.take_completed_tx_graphs());
    Ok(rep)
}

pub fn analyze_migrations(
    paths: &[&Path],
    pg_version: PgVersion,
    traffic: TrafficProfile,
) -> Result<LintReport, LintError> {
    let loaded = load_migration_inputs(paths)?;
    let mut catalog = CatalogTracker::default();
    let mut statements = Vec::new();
    let mut hazards = Vec::new();
    let mut parse_errors = Vec::new();
    let mut warnings = Vec::new();
    let mut tx_lock_graphs = Vec::new();

    for mig in loaded {
        catalog.finish_migration_file(mig.implicit_tx);
        tx_lock_graphs.extend(catalog.take_completed_tx_graphs());
        for message in mig.warnings {
            warnings.push(FileDiagnostic {
                file: mig.display_path.clone(),
                message,
            });
        }
        match mig.sql {
            Ok(sql) => match analyze_sql_with_catalog(
                &mig.display_path,
                &sql,
                pg_version,
                traffic,
                &mut catalog,
            ) {
                Ok(rep) => {
                    statements.extend(rep.statements);
                    hazards.extend(rep.hazards);
                    warnings.extend(rep.warnings);
                    tx_lock_graphs.extend(rep.tx_lock_graphs);
                }
                Err(LintError::Parse { file, message }) => {
                    parse_errors.push(FileDiagnostic { file, message });
                }
                Err(other) => return Err(other),
            },
            Err(message) => {
                parse_errors.push(FileDiagnostic {
                    file: mig.display_path,
                    message,
                });
            }
        }
    }

    catalog.finalize_open_tx_graph();
    tx_lock_graphs.extend(catalog.take_completed_tx_graphs());

    Ok(LintReport {
        pg_version: Some(pg_version),
        statements,
        hazards,
        parse_errors,
        warnings,
        tx_lock_graphs,
        suppressed_hazards: Vec::new(),
    })
}

pub fn scan_migrations(
    dir: &Path,
    opts: ScanOptions,
    pg_version: PgVersion,
    traffic: TrafficProfile,
) -> Result<LintReport, LintError> {
    let loaded = load_migration_dir(dir, opts)?;
    let mut warnings = loaded.warnings;

    if loaded.migrations.is_empty() {
        if opts.allow_empty {
            warnings.push(FileDiagnostic {
                file: dir.display().to_string(),
                message: format!(
                    "scan discovered 0 migration files under `{}` (framework={})",
                    dir.display(),
                    opts.framework.as_str()
                ),
            });
            return Ok(LintReport {
                pg_version: Some(pg_version),
                statements: Vec::new(),
                hazards: Vec::new(),
                parse_errors: Vec::new(),
                warnings,
                tx_lock_graphs: Vec::new(),
                suppressed_hazards: Vec::new(),
            });
        }
        return Err(LintError::InvalidArgument(format!(
            "scan discovered 0 migration files under `{}` (framework={}); pass --allow-empty to permit empty scans",
            dir.display(),
            opts.framework.as_str()
        )));
    }

    let mut catalog = CatalogTracker::default();
    let mut statements = Vec::new();
    let mut hazards = Vec::new();
    let mut parse_errors = Vec::new();
    let mut tx_lock_graphs = Vec::new();

    for mig in loaded.migrations {
        catalog.finish_migration_file(mig.implicit_tx);
        tx_lock_graphs.extend(catalog.take_completed_tx_graphs());
        for message in mig.warnings {
            warnings.push(FileDiagnostic {
                file: mig.display_path.clone(),
                message,
            });
        }
        match mig.sql {
            Ok(sql) => match analyze_sql_with_catalog(
                &mig.display_path,
                &sql,
                pg_version,
                traffic,
                &mut catalog,
            ) {
                Ok(rep) => {
                    statements.extend(rep.statements);
                    hazards.extend(rep.hazards);
                    warnings.extend(rep.warnings);
                    tx_lock_graphs.extend(rep.tx_lock_graphs);
                }
                Err(LintError::Parse { file, message }) => {
                    parse_errors.push(FileDiagnostic { file, message });
                }
                Err(other) => return Err(other),
            },
            Err(message) => {
                parse_errors.push(FileDiagnostic {
                    file: mig.display_path,
                    message,
                });
            }
        }
    }

    catalog.finalize_open_tx_graph();
    tx_lock_graphs.extend(catalog.take_completed_tx_graphs());

    if statements.is_empty() && parse_errors.is_empty() {
        if opts.allow_empty {
            warnings.push(FileDiagnostic {
                file: dir.display().to_string(),
                message: format!(
                    "scan analyzed 0 SQL statements under `{}` (framework={})",
                    dir.display(),
                    opts.framework.as_str()
                ),
            });
        } else {
            return Err(LintError::InvalidArgument(format!(
                "scan discovered files producing 0 SQL statements under `{}` (framework={}); pass --allow-empty to permit empty scans",
                dir.display(),
                opts.framework.as_str()
            )));
        }
    }

    Ok(LintReport {
        pg_version: Some(pg_version),
        statements,
        hazards,
        parse_errors,
        warnings,
        tx_lock_graphs,
        suppressed_hazards: Vec::new(),
    })
}
