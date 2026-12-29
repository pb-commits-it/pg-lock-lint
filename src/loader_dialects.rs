pub fn extract_goose_up(raw: &str) -> (String, bool) {
    let (mut no_tx, mut in_up) = (false, false);
    let mut out = String::with_capacity(raw.len());
    for line in raw.split_inclusive('\n') {
        if let Some(rest) = line.trim().strip_prefix("-- +goose") {
            let dir = rest.trim().to_ascii_lowercase();
            if dir.starts_with("no transaction") {
                no_tx = true;
            } else if dir.starts_with("up") {
                in_up = true;
            } else if dir.starts_with("down") {
                in_up = false;
            }
            if line.ends_with('\n') {
                out.push('\n');
            }
        } else if in_up {
            out.push_str(line);
        } else if line.ends_with('\n') {
            out.push('\n');
        }
    }
    (out, !no_tx)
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
