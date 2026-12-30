use crate::scanner::read_bounded_no_symlink;
use pg_query::protobuf::{node::Node as NodeEnum, DiscardMode, ObjectType, ReindexObjectType};
use std::path::Path;

const MAX_FLYWAY_CONF_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GooseExtraction {
    pub sql: String,
    pub implicit_tx: bool,
    pub has_directive: bool,
}

pub fn extract_goose_up(raw: &str) -> (String, bool) {
    let ext = extract_goose_up_detailed(raw);
    (ext.sql, ext.implicit_tx)
}

pub fn extract_goose_up_detailed(raw: &str) -> GooseExtraction {
    let (mut no_tx, mut in_up, mut has_directive) = (false, false, false);
    let mut out = String::with_capacity(raw.len());
    for line in raw.split_inclusive('\n') {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("-- +goose") {
            has_directive = true;
            let dir = rest.trim().to_ascii_lowercase();
            if dir.starts_with("no transaction") {
                no_tx = true;
            } else if dir.starts_with("up") {
                in_up = true;
            } else if dir.starts_with("down") {
                in_up = false;
            }
            // StatementBegin / StatementEnd and all directive lines are stripped while
            // preserving exact 1-indexed line numbers across both LF and CRLF inputs.
            if line.ends_with('\n') {
                out.push('\n');
            }
        } else if in_up {
            if let Some(no_crlf) = line.strip_suffix("\r\n") {
                out.push_str(no_crlf);
                out.push('\n');
            } else {
                out.push_str(line);
            }
        } else if line.ends_with('\n') {
            out.push('\n');
        }
    }
    GooseExtraction {
        sql: out,
        implicit_tx: !no_tx,
        has_directive,
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FlywayTxDecision {
    pub implicit_tx: bool,
    pub warnings: Vec<String>,
}

/// Determine whether Flyway executes a PostgreSQL SQL migration inside a transaction.
///
/// Assumes Flyway's PostgreSQL defaults (`mixed = false`, `group = false`; note that
/// `group = true` runs all pending migrations in a single transaction, which is not modeled).
///
/// Precedence:
/// 1. Explicit `executeInTransaction=true|false` in a non-symlink sibling `<filename>.conf`
///    or in the SQL header (first 20 lines, `-- flyway:executeInTransaction=...`).
/// 2. Flyway PostgreSQL default auto-detection over parsed statements:
///    - Non-transactional: `CREATE/DROP INDEX CONCURRENTLY`, `VACUUM` (`is_vacuumcmd = true`;
///      plain `ANALYZE` has `is_vacuumcmd = false` and is transactional!), `CREATE/DROP DATABASE`,
///      `CREATE/DROP TABLESPACE`, `CREATE/DROP SUBSCRIPTION`, `ALTER SYSTEM`, `DISCARD ALL`,
///      and `REINDEX SCHEMA/DATABASE/SYSTEM`.
///    - Neutral: explicit `TransactionStmt` (`BEGIN`/`COMMIT`/`ROLLBACK`) so an explicit
///      `BEGIN; CREATE INDEX CONCURRENTLY ...; COMMIT;` emits `PGL001` without a spurious
///      mixed-script warning.
///    - Transactional: all other DDL/DML/queries and `SET` (`VariableSetStmt`), matching
///      Flyway's `mixed = false` behavior (and keeping `REINDEX TABLE/INDEX CONCURRENTLY` and
///      `DETACH PARTITION ... CONCURRENTLY` transactional so `PGL011`/`PGL013` still alert
///      when Flyway does not auto-detect them).
pub fn extract_flyway_tx_mode(
    raw: &str,
    conf_path: &Path,
    conf_rel_display: &str,
) -> FlywayTxDecision {
    let mut warnings = Vec::new();

    // 1a. Non-symlink sibling `<filename>.conf` (bounded 64 KiB read with lstat + dev/ino check).
    let mut conf_override: Option<bool> = None;
    match std::fs::symlink_metadata(conf_path) {
        Ok(lmeta) if lmeta.file_type().is_symlink() => {
            warnings.push(format!(
                "skipped symlink Flyway config `{conf_rel_display}`"
            ));
        }
        Ok(_) => match read_bounded_no_symlink(conf_path, MAX_FLYWAY_CONF_BYTES) {
            Ok(None) => {
                warnings.push(format!(
                    "skipped symlink Flyway config `{conf_rel_display}`"
                ));
            }
            Ok(Some(conf_raw)) => {
                conf_override = parse_flyway_conf_execute_in_tx(&conf_raw);
            }
            Err(msg) => {
                warnings.push(format!(
                    "ignored unreadable Flyway config `{conf_rel_display}`: {msg}"
                ));
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            warnings.push(format!(
                "ignored unreadable Flyway config `{conf_rel_display}`: {e}"
            ));
        }
    }

    // 1b. SQL header comment override (`-- flyway:executeInTransaction=false|true`) in first 20 lines.
    let header_override = parse_flyway_header_execute_in_tx(raw);

    if let Some(explicit) = conf_override.or(header_override) {
        return FlywayTxDecision {
            implicit_tx: explicit,
            warnings,
        };
    }

    // 2. AST-based Flyway PostgreSQL auto-detection.
    let Ok(parsed) = pg_query::parse(raw) else {
        return FlywayTxDecision {
            implicit_tx: true,
            warnings,
        };
    };

    let mut has_non_tx = false;
    let mut has_tx = false;

    for raw_stmt in &parsed.protobuf.stmts {
        let Some(node) = raw_stmt.stmt.as_ref().and_then(|s| s.node.as_ref()) else {
            continue;
        };
        if matches!(node, NodeEnum::TransactionStmt(_)) {
            continue;
        }
        if is_flyway_pg_non_transactional(node) {
            has_non_tx = true;
        } else {
            has_tx = true;
        }
    }

    if has_non_tx && !has_tx {
        FlywayTxDecision {
            implicit_tx: false,
            warnings,
        }
    } else if has_non_tx && has_tx {
        warnings.push(
            "Flyway migration mixes transactional and non-transactional statements without executeInTransaction=false (Flyway defaults mixed=false, group=false refuse mixed scripts; assuming transactional execution)"
                .to_string(),
        );
        FlywayTxDecision {
            implicit_tx: true,
            warnings,
        }
    } else {
        FlywayTxDecision {
            implicit_tx: true,
            warnings,
        }
    }
}

fn is_flyway_pg_non_transactional(node: &NodeEnum) -> bool {
    match node {
        NodeEnum::IndexStmt(ix) => ix.concurrent,
        NodeEnum::DropStmt(ds) => {
            ds.concurrent && ObjectType::try_from(ds.remove_type) == Ok(ObjectType::ObjectIndex)
        }
        // Plain ANALYZE parses as VacuumStmt { is_vacuumcmd: false } and IS transactional!
        NodeEnum::VacuumStmt(vs) => vs.is_vacuumcmd,
        NodeEnum::CreatedbStmt(_)
        | NodeEnum::DropdbStmt(_)
        | NodeEnum::CreateTableSpaceStmt(_)
        | NodeEnum::DropTableSpaceStmt(_)
        | NodeEnum::CreateSubscriptionStmt(_)
        | NodeEnum::DropSubscriptionStmt(_)
        | NodeEnum::AlterSystemStmt(_) => true,
        NodeEnum::DiscardStmt(ds) => {
            DiscardMode::try_from(ds.target) == Ok(DiscardMode::DiscardAll)
        }
        NodeEnum::ReindexStmt(rs) => matches!(
            ReindexObjectType::try_from(rs.kind),
            Ok(ReindexObjectType::ReindexObjectSchema
                | ReindexObjectType::ReindexObjectDatabase
                | ReindexObjectType::ReindexObjectSystem)
        ),
        _ => false,
    }
}

fn parse_flyway_header_execute_in_tx(raw: &str) -> Option<bool> {
    for line in raw.lines().take(20) {
        let trimmed = line.trim();
        let Some(after_dash) = trimmed.strip_prefix("--") else {
            continue;
        };
        let rest = after_dash.trim();
        let low = rest.to_ascii_lowercase();
        let Some(after_prefix) = low.strip_prefix("flyway:") else {
            continue;
        };
        if let Some(val) = parse_execute_in_tx_kv(after_prefix) {
            return Some(val);
        }
    }
    None
}

fn parse_flyway_conf_execute_in_tx(raw: &str) -> Option<bool> {
    let mut found = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
            continue;
        }
        let low = trimmed.to_ascii_lowercase();
        if let Some(val) = parse_execute_in_tx_kv(&low) {
            found = Some(val);
        }
    }
    found
}

fn parse_execute_in_tx_kv(low: &str) -> Option<bool> {
    let (k, v) = low.split_once('=')?;
    if k.trim() != "executeintransaction" {
        return None;
    }
    match v.trim() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AlembicExtraction {
    pub sql: Option<String>,
    pub warnings: Vec<String>,
}

pub fn extract_alembic_py(raw: &str) -> Result<AlembicExtraction, String> {
    let mut in_upgrade = false;
    let mut autocommit_indent: Option<usize> = None;
    let mut out = String::new();
    let mut found_any = false;
    let mut warnings = Vec::new();

    for (idx, line) in raw.lines().enumerate() {
        let lineno = idx + 1;
        let trimmed = line.trim();
        let indent = line.len() - line.trim_start().len();
        if trimmed.starts_with("def upgrade(") {
            in_upgrade = true;
            autocommit_indent = None;
        } else if trimmed.starts_with("def ") && indent == 0 {
            in_upgrade = false;
            autocommit_indent = None;
        } else if in_upgrade && !trimmed.is_empty() && !trimmed.starts_with('#') {
            if let Some(ac_ind) = autocommit_indent {
                if indent <= ac_ind {
                    autocommit_indent = None;
                }
            }
            if trimmed.contains("autocommit_block(") && trimmed.ends_with(':') {
                autocommit_indent = Some(indent);
            } else if trimmed.starts_with("op.execute(") {
                let frag = extract_op_execute_arg(trimmed)
                    .ok_or_else(|| format!("unsupported dynamic op.execute: {trimmed}"))?;
                found_any = true;
                let stmt = frag.trim().trim_end_matches(';');
                if autocommit_indent.is_some() {
                    out.push_str(stmt);
                    out.push(';');
                } else {
                    out.push_str("BEGIN; ");
                    out.push_str(stmt);
                    out.push_str("; COMMIT;");
                }
            } else if let Some(helper) = extract_skipped_alembic_op_helper(trimmed) {
                warnings.push(format!(
                    "line {lineno}: skipped unsupported Alembic helper op.{helper}(...); lint rendered SQL via `alembic upgrade --sql` or use op.execute(...)"
                ));
            }
        }
        out.push('\n');
    }
    Ok(AlembicExtraction {
        sql: found_any.then_some(out),
        warnings,
    })
}

fn extract_skipped_alembic_op_helper(trimmed: &str) -> Option<&str> {
    let rest = trimmed
        .strip_prefix("op.")
        .or_else(|| trimmed.strip_prefix("with op."))?;
    let open_paren = rest.find('(')?;
    let ident = &rest[..open_paren];
    if ident.is_empty() {
        return None;
    }
    let bytes = ident.as_bytes();
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return None;
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return None;
    }
    if matches!(ident, "execute" | "get_context") {
        return None;
    }
    Some(ident)
}

fn extract_op_execute_arg(trimmed_line: &str) -> Option<String> {
    let mut inner = trimmed_line
        .strip_prefix("op.execute(")?
        .trim()
        .strip_suffix(')')?
        .trim();
    if let Some(rest) = inner
        .strip_prefix("sa.text(")
        .or_else(|| inner.strip_prefix("text("))
    {
        inner = rest.trim().strip_suffix(')')?.trim();
    }
    inner
        .strip_prefix("\"\"\"")
        .and_then(|s| s.strip_suffix("\"\"\""))
        .or_else(|| {
            inner
                .strip_prefix("'''")
                .and_then(|s| s.strip_suffix("'''"))
        })
        .or_else(|| inner.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
        .or_else(|| inner.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .map(str::to_string)
}
