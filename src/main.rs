use pg_lock_lint::baseline::{apply_baseline, load_baseline};
use pg_lock_lint::render::format_report;
use pg_lock_lint::sarif::OutputFormat;
use pg_lock_lint::scanner::{MigrationFramework, ScanOptions};
use pg_lock_lint::{analyze_migrations, scan_migrations, LintError, PgVersion, TrafficProfile};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "\
Usage:
  pg-lock-lint check <dir_or_sql...> [options]
  pg-lock-lint scan <dir> [options]

Options:
  --framework <auto|flyway|goose|prisma|raw> Migration framework for `scan` (default: auto)
  --allow-empty                              Allow `scan` to exit 0 with warning when 0 files/statements are found
  --baseline <file>                          Suppress grandfathered findings from a prior SARIF or JSON baseline
  --pg <14|15|16|17>                         Target PostgreSQL version (default: 17)
  --format <text|json|sarif|pr-markdown>     Output format (default: text)
  --read-rps <float>                         Simulated SELECT RPS (default: 500)
  --write-rps <float>                        Simulated INSERT/UPDATE/DELETE RPS (default: 120)
  --slow-query-ms <ms>                       Active reader duration in ms (default: 1000)
  -h, --help                                 Print help
  -V, --version                              Print version";

enum Subcommand {
    Check { paths: Vec<PathBuf> },
    Scan { dir: PathBuf, opts: ScanOptions },
}

struct CliOptions {
    subcommand: Subcommand,
    baseline: Option<PathBuf>,
    pg_version: PgVersion,
    format: OutputFormat,
    traffic: TrafficProfile,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    if matches!(args[0].as_str(), "-h" | "--help") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if args.len() == 1 && matches!(args[0].as_str(), "-V" | "--version") {
        println!("pg-lock-lint {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    let opts = match parse_cli(&args) {
        Ok(Some(o)) => o,
        Ok(None) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(err) => {
            eprintln!("error: {err}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    let baseline = match &opts.baseline {
        Some(path) => match load_baseline(path) {
            Ok(b) => Some(b),
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::from(2);
            }
        },
        None => None,
    };

    let report = match &opts.subcommand {
        Subcommand::Check { paths } => {
            let path_refs: Vec<&Path> = paths.iter().map(PathBuf::as_path).collect();
            analyze_migrations(&path_refs, opts.pg_version, opts.traffic)
        }
        Subcommand::Scan {
            dir,
            opts: scan_opts,
        } => scan_migrations(dir, *scan_opts, opts.pg_version, opts.traffic),
    };

    let mut report = match report {
        Ok(r) => r,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };

    if let Some(ref base) = baseline {
        let _ = apply_baseline(&mut report, base);
    }

    match format_report(&report, opts.format) {
        Ok(rendered) => {
            if rendered.ends_with('\n') {
                print!("{rendered}");
            } else {
                println!("{rendered}");
            }
        }
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    }

    for perr in &report.parse_errors {
        eprintln!("parse error in {}: {}", perr.file, perr.message);
    }

    if !report.parse_errors.is_empty() {
        ExitCode::from(2)
    } else if !report.hazards.is_empty() {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn parse_cli(args: &[String]) -> Result<Option<CliOptions>, LintError> {
    let is_scan = match args.first().map(String::as_str) {
        Some("check") => false,
        Some("scan") => true,
        other => {
            return Err(LintError::InvalidArgument(format!(
                "unknown subcommand `{}` (expected `check` or `scan`)",
                other.unwrap_or("")
            )));
        }
    };

    let mut paths = Vec::new();
    let mut baseline = None;
    let mut pg_version = PgVersion::V17;
    let mut format = OutputFormat::Text;
    let mut traffic = TrafficProfile::default();
    let mut framework = MigrationFramework::Auto;
    let mut allow_empty = false;

    let mut i = 1usize;
    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "--framework" => {
                if !is_scan {
                    return Err(LintError::InvalidArgument(
                        "`--framework` is only supported on `scan`".to_string(),
                    ));
                }
                i += 1;
                framework = MigrationFramework::parse(require_val(args, i, "--framework")?)?;
            }
            "--allow-empty" => {
                if !is_scan {
                    return Err(LintError::InvalidArgument(
                        "`--allow-empty` is only supported on `scan`".to_string(),
                    ));
                }
                allow_empty = true;
            }
            "--baseline" => {
                i += 1;
                baseline = Some(PathBuf::from(require_val(args, i, "--baseline")?));
            }
            "--pg" => {
                i += 1;
                pg_version = PgVersion::parse(require_val(args, i, "--pg")?)?;
            }
            "--format" => {
                i += 1;
                format = OutputFormat::parse(require_val(args, i, "--format")?)?;
            }
            "--read-rps" => {
                i += 1;
                traffic.select_rps =
                    parse_nonneg_f64(require_val(args, i, "--read-rps")?, "--read-rps")?;
            }
            "--write-rps" => {
                i += 1;
                traffic.write_rps =
                    parse_nonneg_f64(require_val(args, i, "--write-rps")?, "--write-rps")?;
            }
            "--slow-query-ms" => {
                i += 1;
                let raw = require_val(args, i, "--slow-query-ms")?;
                traffic.slow_reader_ms = raw.parse::<u64>().map_err(|_| {
                    LintError::InvalidArgument(format!("invalid --slow-query-ms `{raw}`"))
                })?;
            }
            flag if flag.starts_with('-') => {
                return Err(LintError::InvalidArgument(format!(
                    "unknown option `{flag}`"
                )));
            }
            positional => paths.push(PathBuf::from(positional)),
        }
        i += 1;
    }

    let subcommand = if is_scan {
        if paths.is_empty() {
            return Err(LintError::InvalidArgument(
                "missing required <dir> argument for `scan`".to_string(),
            ));
        }
        if paths.len() > 1 {
            return Err(LintError::InvalidArgument(
                "`scan` accepts exactly one <dir> argument".to_string(),
            ));
        }
        Subcommand::Scan {
            dir: paths.remove(0),
            opts: ScanOptions {
                framework,
                allow_empty,
            },
        }
    } else {
        if paths.is_empty() {
            return Err(LintError::InvalidArgument(
                "missing required <dir_or_sql...> argument".to_string(),
            ));
        }
        Subcommand::Check { paths }
    };

    Ok(Some(CliOptions {
        subcommand,
        baseline,
        pg_version,
        format,
        traffic,
    }))
}

fn require_val<'a>(args: &'a [String], idx: usize, flag: &str) -> Result<&'a str, LintError> {
    args.get(idx)
        .map(String::as_str)
        .ok_or_else(|| LintError::InvalidArgument(format!("missing value for `{flag}`")))
}

fn parse_nonneg_f64(raw: &str, flag: &str) -> Result<f64, LintError> {
    let val: f64 = raw
        .parse()
        .map_err(|_| LintError::InvalidArgument(format!("invalid {flag} `{raw}`")))?;
    if !val.is_finite() || val < 0.0 {
        return Err(LintError::InvalidArgument(format!(
            "{flag} must be a finite non-negative number, got `{raw}`"
        )));
    }
    Ok(val)
}
