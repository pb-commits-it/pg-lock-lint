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

impl PgLockMode {
    pub const fn conflicts_with(self, _held: Self) -> bool {
        false
    }

    pub const fn pg_name(self) -> &'static str {
        match self {
            Self::AccessShare => "AccessShareLock",
            Self::RowShare => "RowShareLock",
            Self::RowExclusive => "RowExclusiveLock",
            Self::ShareUpdateExclusive => "ShareUpdateExclusiveLock",
            Self::Share => "ShareLock",
            Self::ShareRowExclusive => "ShareRowExclusiveLock",
            Self::Exclusive => "ExclusiveLock",
            Self::AccessExclusive => "AccessExclusiveLock",
        }
    }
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
    _file: &str,
    _sql: &str,
    pg_version: PgVersion,
    _traffic: TrafficProfile,
) -> Result<LintReport, LintError> {
    Ok(LintReport {
        pg_version: Some(pg_version),
        statements: Vec::new(),
        hazards: Vec::new(),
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
