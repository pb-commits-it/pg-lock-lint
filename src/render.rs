use crate::sarif::{format_sarif, normalize_sarif_uri, OutputFormat};
use crate::{LintError, LintReport};
use std::fmt::Write;

pub fn format_report(report: &LintReport, fmt: OutputFormat) -> Result<String, LintError> {
    match fmt {
        OutputFormat::Text => Ok(format_text(report)),
        OutputFormat::Json => serde_json::to_string_pretty(report)
            .map_err(|e| LintError::InvalidArgument(e.to_string())),
        OutputFormat::Sarif => format_sarif(report),
        OutputFormat::PrMarkdown => Ok(format_pr_markdown(report)),
    }
}

pub fn format_text(report: &LintReport) -> String {
    let mut out = String::new();
    let pg = report.pg_version.map_or(17, |v| v.as_u8());
    for err in &report.parse_errors {
        let _ = writeln!(out, "error: {}: {}", err.file, err.message);
    }
    for warn in &report.warnings {
        let _ = writeln!(out, "warning: {}: {}", warn.file, warn.message);
    }
    if report.hazards.is_empty() && report.parse_errors.is_empty() {
        let _ = writeln!(
            out,
            "pg-lock-lint (PG {pg}): 0 hazards across {} statement(s)",
            report.statements.len()
        );
        if !report.suppressed_hazards.is_empty() {
            let _ = writeln!(
                out,
                "note: suppressed {} baseline hazard(s) via --baseline",
                report.suppressed_hazards.len()
            );
        }
        return out;
    }
    for h in &report.hazards {
        let _ = writeln!(
            out,
            "{}:{}:{}: [{}] {} (lock={}, rewrites_heap={}, est_stalled_queries={})",
            normalize_sarif_uri(&h.file),
            h.span.start_line,
            h.span.start_column,
            h.rule_id,
            h.message,
            h.max_lock.pg_name(),
            h.rewrites_heap,
            h.simulated_blocked_queries
        );
        for step in &h.safe_recipe_sql {
            let _ = writeln!(out, "  fix: {step}");
        }
    }
    if !report.suppressed_hazards.is_empty() {
        let _ = writeln!(
            out,
            "note: suppressed {} baseline hazard(s) via --baseline",
            report.suppressed_hazards.len()
        );
    }
    out
}

pub fn format_pr_markdown(report: &LintReport) -> String {
    let mut out = String::new();
    let pg = report.pg_version.map_or(17, |v| v.as_u8());
    let _ = writeln!(out, "### `pg-lock-lint` Report (PostgreSQL {pg})\n");

    if !report.parse_errors.is_empty() {
        let _ = writeln!(
            out,
            "**Parse / Load Errors ({}):**",
            report.parse_errors.len()
        );
        for err in &report.parse_errors {
            let _ = writeln!(
                out,
                "- `{}`: {}",
                escape_md_cell(&normalize_sarif_uri(&err.file)),
                escape_md_cell(&err.message)
            );
        }
        out.push('\n');
    }

    if !report.warnings.is_empty() {
        let _ = writeln!(out, "**Loader Warnings ({}):**", report.warnings.len());
        for warn in &report.warnings {
            let _ = writeln!(
                out,
                "- `{}`: {}",
                escape_md_cell(&normalize_sarif_uri(&warn.file)),
                escape_md_cell(&warn.message)
            );
        }
        out.push('\n');
    }

    if report.hazards.is_empty() {
        let _ = writeln!(
            out,
            "0 blocking DDL hazards detected across **{}** statement(s).",
            report.statements.len()
        );
        if !report.suppressed_hazards.is_empty() {
            let _ = writeln!(
                out,
                "\n_{} baseline hazard(s) suppressed via `--baseline`._",
                report.suppressed_hazards.len()
            );
        }
        return out;
    }

    let _ = writeln!(
        out,
        "**{}** blocking hazard(s) detected across **{}** statement(s).\n",
        report.hazards.len(),
        report.statements.len()
    );
    if !report.suppressed_hazards.is_empty() {
        let _ = writeln!(
            out,
            "_{} baseline hazard(s) suppressed via `--baseline`._\n",
            report.suppressed_hazards.len()
        );
    }
    let _ = writeln!(
        out,
        "| Rule | Location | Target | Max Lock | Heap Rewrite | Est. Stalled Queries |"
    );
    let _ = writeln!(out, "|---|---|---|---|---|---:|");

    for h in &report.hazards {
        let loc = format!("{}:{}", normalize_sarif_uri(&h.file), h.span.start_line);
        let rewrite = if h.rewrites_heap { "yes" } else { "no" };
        let _ = writeln!(
            out,
            "| `{}` | `{}` | `{}` | `{}` | {} | {} |",
            h.rule_id,
            escape_md_cell(&loc),
            escape_md_cell(&h.target_relation),
            h.max_lock.pg_name(),
            rewrite,
            h.simulated_blocked_queries
        );
    }

    if report.hazards.iter().any(|h| !h.safe_recipe_sql.is_empty()) {
        let _ = writeln!(
            out,
            "\n<details>\n<summary>Safe multi-step SQL migrations</summary>\n"
        );
        for h in report
            .hazards
            .iter()
            .filter(|h| !h.safe_recipe_sql.is_empty())
        {
            let body = h.safe_recipe_sql.join("\n");
            let fence = "`".repeat(max_backtick_run(&body).max(2) + 1);
            let _ = writeln!(
                out,
                "**`{}`** (`{}:{}`):\n{fence}sql\n{body}\n{fence}\n",
                h.rule_id,
                escape_md_cell(&normalize_sarif_uri(&h.file)),
                h.span.start_line,
            );
        }
        let _ = writeln!(out, "</details>");
    }
    out
}

fn escape_md_cell(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('`', "'")
        .replace(['\n', '\r'], " ")
}

fn max_backtick_run(s: &str) -> usize {
    let (mut best, mut cur) = (0usize, 0usize);
    for b in s.bytes() {
        if b == b'`' {
            cur += 1;
            best = best.max(cur);
        } else {
            cur = 0;
        }
    }
    best
}
