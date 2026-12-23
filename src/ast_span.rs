use crate::{LintError, SourceSpan};
use pg_query::protobuf::{node::Node as NodeEnum, RawStmt};

pub const MAX_SQL_BYTES: usize = 16 * 1024 * 1024;

pub struct ParsedStatement<'a> {
    pub node: NodeEnum,
    pub sql: &'a str,
    pub span: SourceSpan,
}

pub fn parse_statements<'a>(
    file: &str,
    sql: &'a str,
) -> Result<Vec<ParsedStatement<'a>>, LintError> {
    if sql.len() > MAX_SQL_BYTES {
        return Err(LintError::Parse {
            file: file.to_string(),
            message: format!(
                "SQL input exceeds {} MiB safety limit ({} bytes)",
                MAX_SQL_BYTES / (1024 * 1024),
                sql.len()
            ),
        });
    }
    if sql.as_bytes().contains(&0) {
        return Err(LintError::Parse {
            file: file.to_string(),
            message: "SQL input contains embedded NUL byte".to_string(),
        });
    }

    let parsed = pg_query::parse(sql).map_err(|err| LintError::Parse {
        file: file.to_string(),
        message: err.to_string(),
    })?;

    let line_index = LineIndex::new(sql);
    let mut out = Vec::with_capacity(parsed.protobuf.stmts.len());

    for raw in parsed.protobuf.stmts {
        let Some(stmt_box) = raw.stmt.as_ref() else {
            continue;
        };
        let Some(node) = stmt_box.node.clone() else {
            continue;
        };
        let (start_byte, end_byte) = resolve_byte_bounds(sql, &raw);
        let slice = &sql[start_byte..end_byte];
        let span = line_index.span_for(sql, start_byte, end_byte);
        out.push(ParsedStatement {
            node,
            sql: slice.trim(),
            span,
        });
    }

    Ok(out)
}

fn resolve_byte_bounds(sql: &str, raw: &RawStmt) -> (usize, usize) {
    let total = sql.len();
    let raw_start = usize::try_from(raw.stmt_location.max(0))
        .unwrap_or(0)
        .min(total);
    let raw_end = if raw.stmt_len > 0 {
        raw_start
            .saturating_add(usize::try_from(raw.stmt_len).unwrap_or(0))
            .min(total)
    } else {
        total
    };

    let start = clamp_char_boundary_up(sql, skip_leading_trivia(sql, raw_start, raw_end));
    let mut end = clamp_char_boundary_down(sql, raw_end);
    while end > start {
        let b = sql.as_bytes()[end - 1];
        if b.is_ascii_whitespace() {
            end -= 1;
        } else {
            break;
        }
    }
    end = clamp_char_boundary_down(sql, end);
    if end < start {
        (start, start)
    } else {
        (start, end)
    }
}

fn skip_leading_trivia(sql: &str, mut i: usize, end: usize) -> usize {
    let bytes = sql.as_bytes();
    while i < end {
        if bytes[i].is_ascii_whitespace() || bytes[i] == b';' {
            i += 1;
        } else if i + 1 < end && bytes[i] == b'-' && bytes[i + 1] == b'-' {
            i += 2;
            while i < end && bytes[i] != b'\n' {
                i += 1;
            }
        } else if i + 1 < end && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            i += 2;
            while i < end && depth > 0 {
                if i + 1 < end && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < end && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
        } else {
            break;
        }
    }
    i
}

fn clamp_char_boundary_up(sql: &str, mut idx: usize) -> usize {
    idx = idx.min(sql.len());
    while idx < sql.len() && !sql.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

fn clamp_char_boundary_down(sql: &str, mut idx: usize) -> usize {
    idx = idx.min(sql.len());
    while idx > 0 && !sql.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

struct LineIndex {
    line_starts: Vec<usize>,
}

impl LineIndex {
    fn new(sql: &str) -> Self {
        let mut line_starts = vec![0usize];
        for (i, b) in sql.bytes().enumerate() {
            if b == b'\n' {
                line_starts.push(i + 1);
            }
        }
        Self { line_starts }
    }

    fn line_col(&self, sql: &str, byte_offset: usize) -> (usize, usize) {
        let offset = clamp_char_boundary_down(sql, byte_offset);
        let line_idx = match self.line_starts.binary_search(&offset) {
            Ok(idx) => idx,
            Err(idx) => idx.saturating_sub(1),
        };
        let line_start = self.line_starts[line_idx];
        let col = sql[line_start..offset].chars().count() + 1;
        (line_idx + 1, col)
    }

    fn span_for(&self, sql: &str, start_byte: usize, end_byte: usize) -> SourceSpan {
        let (start_line, start_column) = self.line_col(sql, start_byte);
        let (end_line, end_column) = self.line_col(sql, end_byte.max(start_byte));
        SourceSpan {
            start_line,
            start_column,
            end_line,
            end_column,
        }
    }
}
