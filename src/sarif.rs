use crate::{LintError, LintReport, SourceSpan, StatementHazard};

pub const SARIF_SCHEMA_URL: &str =
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputFormat {
    Text,
    Json,
    Sarif,
    PrMarkdown,
}

impl OutputFormat {
    pub fn parse(raw: &str) -> Result<Self, LintError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            "sarif" => Ok(Self::Sarif),
            "pr-markdown" | "markdown" | "md" => Ok(Self::PrMarkdown),
            other => Err(LintError::InvalidArgument(format!(
                "unsupported --format `{other}` (expected text|json|sarif|pr-markdown)"
            ))),
        }
    }
}

pub struct RuleSpec {
    pub id: &'static str,
    pub name: &'static str,
    pub short: &'static str,
    pub full: &'static str,
}

pub const RULE_SPECS: [RuleSpec; 17] = [
    RuleSpec { id: "PGL001", name: "CreateIndexBlockingOrTxConcurrent", short: "CREATE INDEX blocks writes or runs CONCURRENTLY inside a transaction", full: "Build indexes on existing tables with CREATE INDEX CONCURRENTLY outside a transaction block." },
    RuleSpec { id: "PGL002", name: "DropIndexBlockingOrTxConcurrent", short: "DROP INDEX acquires AccessExclusiveLock or runs CONCURRENTLY inside a transaction", full: "Drop indexes on live tables with DROP INDEX CONCURRENTLY outside a transaction block." },
    RuleSpec { id: "PGL003", name: "AddColumnHeapRewrite", short: "ADD COLUMN with volatile, serial, or stored generated default rewrites the heap", full: "Add nullable column first, set default in metadata, and backfill in bounded batches." },
    RuleSpec { id: "PGL004", name: "AddForeignKeyWithoutNotValid", short: "ADD FOREIGN KEY without NOT VALID scans table under ShareRowExclusiveLock", full: "Add foreign keys with NOT VALID under lock_timeout, then VALIDATE CONSTRAINT separately." },
    RuleSpec { id: "PGL005", name: "AddCheckWithoutNotValid", short: "ADD CHECK without NOT VALID scans table under AccessExclusiveLock", full: "Add CHECK constraints with NOT VALID under lock_timeout, then VALIDATE CONSTRAINT." },
    RuleSpec { id: "PGL006", name: "SetNotNullFullTableScan", short: "SET NOT NULL without a pre-validated CHECK (col IS NOT NULL) scans the table", full: "Add and validate CHECK (col IS NOT NULL) NOT VALID before ALTER COLUMN SET NOT NULL." },
    RuleSpec { id: "PGL007", name: "AlterColumnTypeHeapRewrite", short: "ALTER COLUMN TYPE rewrites the table heap under AccessExclusiveLock", full: "Use expand/contract shadow column + dual-write trigger + batched backfill instead of in-place rewrite." },
    RuleSpec { id: "PGL008", name: "AccessExclusiveWithoutLockTimeout", short: "AccessExclusiveLock DDL executed without an active SET [LOCAL] lock_timeout", full: "Precede AccessExclusive DDL with SET LOCAL lock_timeout inside BEGIN..COMMIT to prevent FIFO queue pileups." },
    RuleSpec { id: "PGL009", name: "UniqueOrPrimaryKeyWithoutUsingIndex", short: "ADD CONSTRAINT UNIQUE/PRIMARY KEY without USING INDEX builds index under AccessExclusiveLock", full: "Build a concurrent unique index first, then promote it via ADD CONSTRAINT ... USING INDEX." },
    RuleSpec { id: "PGL010", name: "VacuumFullHeapRewrite", short: "VACUUM FULL rewrites the entire table under AccessExclusiveLock", full: "Use online VACUUM (ANALYZE) or pg_squeeze instead of offline VACUUM FULL." },
    RuleSpec { id: "PGL011", name: "ReindexWithoutConcurrently", short: "REINDEX without CONCURRENTLY blocks index reads and table writes", full: "Run REINDEX INDEX/TABLE CONCURRENTLY outside a transaction block." },
    RuleSpec { id: "PGL012", name: "ClusterHeapRewrite", short: "CLUSTER rewrites the entire table heap under AccessExclusiveLock", full: "Record clustering metadata via ALTER TABLE ... CLUSTER ON without rewriting the live heap." },
    RuleSpec { id: "PGL013", name: "PartitionAttachOrDetachBlocking", short: "ATTACH/DETACH PARTITION blocks traffic without pre-validated CHECK or CONCURRENTLY", full: "Pre-validate a matching CHECK constraint on the child before ATTACH PARTITION and use DETACH PARTITION CONCURRENTLY." },
    RuleSpec { id: "PGL014", name: "TruncateLiveTable", short: "TRUNCATE acquires AccessExclusiveLock and rewrites relfilenode", full: "Replace TRUNCATE on live tables with bounded ctid-batched DELETE statements followed by VACUUM." },
    RuleSpec { id: "PGL015", name: "TxLockQueueAmplification", short: "Transaction holds a blocking DDL lock across DML/queries, upgrades locks, or chains cross-table DDL", full: "Split DDL into short isolated transactions with SET LOCAL lock_timeout and run DML/backfills outside DDL transactions." },
    RuleSpec { id: "PGL016", name: "TxLockTimeoutMissingOrReset", short: "Transaction executes blocking DDL or LOCK TABLE without an active lock_timeout or after resetting it", full: "Set SET LOCAL lock_timeout at transaction start and never reset or disable it before blocking DDL completes." },
    RuleSpec { id: "PGL017", name: "CompoundAlterLockSupremumEscalation", short: "VALIDATE CONSTRAINT runs under escalated >= ShareRowExclusiveLock due to compound ALTER TABLE or same-tx lock", full: "Commit ADD CONSTRAINT ... NOT VALID (or prior DDL) in its own short transaction, then run VALIDATE CONSTRAINT separately." },
];

pub fn format_sarif(report: &LintReport) -> Result<String, LintError> {
    let rules_json: Vec<serde_json::Value> = RULE_SPECS
        .iter()
        .map(|r| {
            serde_json::json!({
                "id": r.id,
                "name": r.name,
                "shortDescription": { "text": r.short },
                "fullDescription": { "text": r.full },
                "defaultConfiguration": { "level": "error" },
                "help": { "text": r.full }
            })
        })
        .collect();

    let mut results_json: Vec<serde_json::Value> = report
        .hazards
        .iter()
        .map(|h| hazard_to_sarif(h, false))
        .collect();
    results_json.extend(
        report
            .suppressed_hazards
            .iter()
            .map(|h| hazard_to_sarif(h, true)),
    );
    let mut notifications: Vec<serde_json::Value> = report
        .parse_errors
        .iter()
        .map(|e| {
            serde_json::json!({
                "level": "error",
                "message": { "text": format!("{}: {}", e.file, e.message) }
            })
        })
        .collect();
    notifications.extend(report.warnings.iter().map(|w| {
        serde_json::json!({
            "level": "warning",
            "message": { "text": format!("{}: {}", w.file, w.message) }
        })
    }));
    if !report.suppressed_hazards.is_empty() {
        notifications.push(serde_json::json!({
            "level": "note",
            "message": {
                "text": format!(
                    "Suppressed {} baseline hazard(s) via --baseline",
                    report.suppressed_hazards.len()
                )
            }
        }));
    }

    let mut invocation = serde_json::json!({
        "executionSuccessful": report.parse_errors.is_empty(),
        "toolExecutionNotifications": notifications
    });
    if !report.suppressed_hazards.is_empty() {
        invocation["properties"] = serde_json::json!({
            "baselineSuppressedCount": report.suppressed_hazards.len()
        });
    }

    let doc = serde_json::json!({
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [{
            "columnKind": "unicodeCodePoints",
            "tool": {
                "driver": {
                    "name": "pg-lock-lint",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/pb-commits-it/pg-lock-lint",
                    "rules": rules_json
                }
            },
            "invocations": [invocation],
            "results": results_json
        }]
    });

    serde_json::to_string_pretty(&doc).map_err(|e| LintError::InvalidArgument(e.to_string()))
}

fn hazard_to_sarif(h: &StatementHazard, suppressed: bool) -> serde_json::Value {
    let rule_index = RULE_SPECS
        .iter()
        .position(|r| r.id == h.rule_id)
        .unwrap_or(0);
    let uri = normalize_sarif_uri(&h.file);
    let region = sarif_region(h.span);
    let mut obj = serde_json::json!({
        "ruleId": h.rule_id,
        "ruleIndex": rule_index,
        "level": "error",
        "message": {
            "text": format!(
                "{} [max_lock={}, rewrites_heap={}, simulated_blocked_queries={}]",
                h.message,
                h.max_lock.pg_name(),
                h.rewrites_heap,
                h.simulated_blocked_queries
            )
        },
        "locations": [{
            "physicalLocation": {
                "artifactLocation": { "uri": uri },
                "region": region
            }
        }],
        "properties": {
            "targetRelation": h.target_relation,
            "maxLock": h.max_lock.pg_name(),
            "rewritesHeap": h.rewrites_heap,
            "lockTimeoutSet": h.lock_timeout_set,
            "simulatedBlockedQueries": h.simulated_blocked_queries,
            "safeRecipeSql": h.safe_recipe_sql
        }
    });

    if !h.fingerprint.is_empty() {
        obj["partialFingerprints"] = serde_json::json!({
            "pgLockLint/v1": h.fingerprint
        });
    }

    if suppressed {
        obj["suppressions"] = serde_json::json!([{
            "kind": "external",
            "status": "accepted",
            "justification": "Suppressed by --baseline"
        }]);
    }

    if !h.safe_recipe_sql.is_empty() {
        obj["fixes"] = serde_json::json!([{
            "description": {
                "text": format!("Safe multi-step PostgreSQL migration for {}", h.rule_id)
            },
            "artifactChanges": [{
                "artifactLocation": { "uri": normalize_sarif_uri(&h.file) },
                "replacements": [{
                    "deletedRegion": sarif_region(h.span),
                    "insertedContent": { "text": h.safe_recipe_sql.join("\n") }
                }]
            }]
        }]);
    }
    obj
}

fn sarif_region(span: SourceSpan) -> serde_json::Value {
    let start_line = span.start_line.max(1);
    let start_col = span.start_column.max(1);
    let end_line = span.end_line.max(start_line);
    let end_col = if end_line == start_line {
        span.end_column.max(start_col)
    } else {
        span.end_column.max(1)
    };
    serde_json::json!({
        "startLine": start_line,
        "startColumn": start_col,
        "endLine": end_line,
        "endColumn": end_col
    })
}

pub fn normalize_sarif_uri(raw_path: &str) -> String {
    if raw_path.starts_with("file:///") {
        return raw_path.to_string();
    }
    let path = std::path::Path::new(raw_path);
    if path.is_absolute() {
        if let Ok(cwd) = std::env::current_dir() {
            if let Ok(rel) = path.strip_prefix(&cwd) {
                return encode_uri_path(&rel.to_string_lossy().replace('\\', "/"));
            }
        }
        let abs = path.to_string_lossy().replace('\\', "/");
        return format!("file:///{}", encode_uri_path(abs.trim_start_matches('/')));
    }
    let s = path.to_string_lossy().replace('\\', "/");
    encode_uri_path(s.strip_prefix("./").unwrap_or(&s).trim_start_matches('/'))
}

fn encode_uri_path(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}
