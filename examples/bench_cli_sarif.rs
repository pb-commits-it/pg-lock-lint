#[path = "../tests/common/cases.rs"]
mod cases;
#[path = "../tests/common/cases_v02.rs"]
mod cases_v02;

use cases::{LIVE_BASELINE_SCHEMA, LIVE_CASES_60};
use cases_v02::LIVE_CASES_V02;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BenchSuite {
    V01Check,
    V02Scan,
}

struct BenchConfig {
    suite: BenchSuite,
    bin_path: Option<PathBuf>,
    out_path: PathBuf,
    runs: usize,
    warmup: usize,
    pg: String,
}

fn main() {
    if let Err(err) = run() {
        eprintln!("bench_cli_sarif error: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let cfg = parse_args()?;
    let bin_path = resolve_bin_path(cfg.bin_path.as_deref())?;
    if !bin_path.is_file() {
        return Err(format!(
            "pg-lock-lint binary not found at {}",
            bin_path.display()
        ));
    }

    match cfg.suite {
        BenchSuite::V01Check => run_v01_check(&cfg, &bin_path),
        BenchSuite::V02Scan => run_v02_scan(&cfg, &bin_path),
    }
}

fn run_v01_check(cfg: &BenchConfig, bin_path: &Path) -> Result<(), String> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let corpus_dir =
        std::env::temp_dir().join(format!("pgl_bench_corpus_{}_{}", std::process::id(), nanos));
    let _guard = TempDirGuard(corpus_dir.clone());
    materialize_v01_corpus(&corpus_dir)?;

    let corpus_arg = corpus_dir.to_string_lossy().into_owned();
    let mut sarif_results_count = 0usize;

    for i in 0..cfg.warmup {
        let out = invoke_check(bin_path, &corpus_arg, &cfg.pg)?;
        if out.status.code() != Some(1) {
            return Err(format!(
                "warmup run {} expected exit code 1, got {:?}",
                i + 1,
                out.status.code()
            ));
        }
        let doc: serde_json::Value = serde_json::from_slice(&out.stdout)
            .map_err(|e| format!("warmup run {} invalid SARIF JSON: {e}", i + 1))?;
        if doc["version"].as_str() != Some("2.1.0") {
            return Err(format!(
                "warmup run {} unexpected SARIF version: {:?}",
                i + 1,
                doc["version"]
            ));
        }
        let results = doc["runs"][0]["results"]
            .as_array()
            .ok_or_else(|| format!("warmup run {} missing runs[0].results", i + 1))?;
        if results.is_empty() {
            return Err(format!("warmup run {} produced 0 SARIF results", i + 1));
        }
        sarif_results_count = results.len();
    }

    let loadavg_1m = round2(read_loadavg_1m().unwrap_or(0.0));
    let mut samples_ms = Vec::with_capacity(cfg.runs);
    for i in 0..cfg.runs {
        let t0 = Instant::now();
        let out = invoke_check(bin_path, &corpus_arg, &cfg.pg)?;
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1_000.0;
        if out.status.code() != Some(1) {
            return Err(format!(
                "measured run {} expected exit code 1, got {:?}",
                i + 1,
                out.status.code()
            ));
        }
        if out.stdout.is_empty() {
            return Err(format!("measured run {} produced empty stdout", i + 1));
        }
        samples_ms.push(elapsed_ms);
    }

    let (min_ms, p50_ms, p95_ms, max_ms) = summarize_latencies(&mut samples_ms);
    let host = collect_host_metadata(loadavg_1m);

    let receipt = serde_json::json!({
        "benchmark": "cli_sarif_end_to_end",
        "command": format!("pg-lock-lint check <61-file-corpus> --pg {} --format sarif", cfg.pg),
        "pg_version": cfg.pg,
        "files_count": LIVE_CASES_60.len() + 1,
        "ddl_cases": LIVE_CASES_60.len(),
        "warmup_runs": cfg.warmup,
        "measured_runs": cfg.runs,
        "sarif_version": "2.1.0",
        "sarif_results_count": sarif_results_count,
        "percentile_method": "linear_midpoint_p50_nearest_rank_p95",
        "latency_ms": {
            "min": min_ms,
            "p50": p50_ms,
            "p95": p95_ms,
            "max": max_ms
        },
        "host": host
    });

    write_receipt(&cfg.out_path, &receipt)?;
    println!(
        "bench_cli_sarif [v01-check]: 61 files (60 DDL cases), n = {}, loadavg {:.2} -> {:.2} ms p50 (min {:.2} · p95 {:.2} · max {:.2} ms) -> {}",
        cfg.runs,
        loadavg_1m,
        p50_ms,
        min_ms,
        p95_ms,
        max_ms,
        cfg.out_path.display()
    );
    Ok(())
}

fn run_v02_scan(cfg: &BenchConfig, bin_path: &Path) -> Result<(), String> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let root_dir =
        std::env::temp_dir().join(format!("pgl_bench_v02_{}_{}", std::process::id(), nanos));
    let _guard = TempDirGuard(root_dir.clone());
    let corpus_dir = root_dir.join("flyway");
    let baseline_path = root_dir.join("baseline.sarif");

    materialize_v02_baseline_corpus(&corpus_dir)?;
    let corpus_arg = corpus_dir.to_string_lossy().into_owned();
    let base_arg = baseline_path.to_string_lossy().into_owned();

    // Generate baseline from the grandfathered v0.2 corpus.
    let gen = Command::new(bin_path)
        .args([
            "scan",
            &corpus_arg,
            "--framework",
            "flyway",
            "--pg",
            &cfg.pg,
            "--format",
            "sarif",
        ])
        .output()
        .map_err(|e| format!("generate v02 baseline: {e}"))?;
    if gen.status.code() != Some(1) {
        return Err(format!(
            "v02 baseline generation expected exit 1, got {:?} (stderr: {})",
            gen.status.code(),
            String::from_utf8_lossy(&gen.stderr)
        ));
    }
    std::fs::write(&baseline_path, &gen.stdout)
        .map_err(|e| format!("write baseline {}: {e}", baseline_path.display()))?;

    // Add 1 new unbaselined v0.2 finding (collapsed NOT VALID + VALIDATE -> PGL017).
    std::fs::write(
        corpus_dir.join("V21__new_pgl017.sql"),
        "SET LOCAL lock_timeout = '2s';\nALTER TABLE orders ADD CONSTRAINT chk_v21 CHECK (total >= 0) NOT VALID, VALIDATE CONSTRAINT chk_v21;\n",
    )
    .map_err(|e| format!("write V21 new finding: {e}"))?;

    let mut suppressed_count = 0usize;
    let mut active_results_count = 0usize;
    let mut total_sarif_results = 0usize;

    for i in 0..cfg.warmup {
        let out = invoke_scan_baseline(bin_path, &corpus_arg, &base_arg, &cfg.pg)?;
        if out.status.code() != Some(1) {
            return Err(format!(
                "v02 warmup {} expected exit 1, got {:?}",
                i + 1,
                out.status.code()
            ));
        }
        let doc: serde_json::Value = serde_json::from_slice(&out.stdout)
            .map_err(|e| format!("v02 warmup {} invalid SARIF JSON: {e}", i + 1))?;
        if doc["version"].as_str() != Some("2.1.0") {
            return Err(format!(
                "v02 warmup {} unexpected SARIF version: {:?}",
                i + 1,
                doc["version"]
            ));
        }
        let results = doc["runs"][0]["results"]
            .as_array()
            .ok_or_else(|| format!("v02 warmup {} missing runs[0].results", i + 1))?;
        suppressed_count = results
            .iter()
            .filter(|r| r.get("suppressions").is_some())
            .count();
        active_results_count = results
            .iter()
            .filter(|r| r.get("suppressions").is_none())
            .count();
        total_sarif_results = results.len();
        if suppressed_count == 0 || active_results_count != 1 {
            return Err(format!(
                "v02 warmup {} unexpected counts: suppressed={suppressed_count}, active={active_results_count}",
                i + 1
            ));
        }
    }

    let loadavg_1m = round2(read_loadavg_1m().unwrap_or(0.0));
    let mut samples_ms = Vec::with_capacity(cfg.runs);
    for i in 0..cfg.runs {
        let t0 = Instant::now();
        let out = invoke_scan_baseline(bin_path, &corpus_arg, &base_arg, &cfg.pg)?;
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1_000.0;
        if out.status.code() != Some(1) {
            return Err(format!(
                "v02 measured run {} expected exit 1, got {:?}",
                i + 1,
                out.status.code()
            ));
        }
        if out.stdout.is_empty() {
            return Err(format!("v02 measured run {} empty stdout", i + 1));
        }
        samples_ms.push(elapsed_ms);
    }

    let (min_ms, p50_ms, p95_ms, max_ms) = summarize_latencies(&mut samples_ms);
    let host = collect_host_metadata(loadavg_1m);
    let files_count = LIVE_CASES_V02.len() + 2;

    let receipt = serde_json::json!({
        "benchmark": "cli_v02_scan_baseline_sarif",
        "command": format!("pg-lock-lint scan <{files_count}-file-flyway-corpus> --framework flyway --baseline <base.sarif> --pg {} --format sarif", cfg.pg),
        "pg_version": cfg.pg,
        "files_count": files_count,
        "v02_cases": LIVE_CASES_V02.len() + 1,
        "warmup_runs": cfg.warmup,
        "measured_runs": cfg.runs,
        "sarif_version": "2.1.0",
        "sarif_results_count": total_sarif_results,
        "suppressed_count": suppressed_count,
        "active_results_count": active_results_count,
        "percentile_method": "linear_midpoint_p50_nearest_rank_p95",
        "latency_ms": {
            "min": min_ms,
            "p50": p50_ms,
            "p95": p95_ms,
            "max": max_ms
        },
        "host": host
    });

    write_receipt(&cfg.out_path, &receipt)?;
    println!(
        "bench_cli_sarif [v02-scan]: {files_count} Flyway files ({suppressed_count} suppressed, {active_results_count} active), n = {}, loadavg {:.2} -> {:.2} ms p50 (min {:.2} · p95 {:.2} · max {:.2} ms) -> {}",
        cfg.runs,
        loadavg_1m,
        p50_ms,
        min_ms,
        p95_ms,
        max_ms,
        cfg.out_path.display()
    );
    Ok(())
}

fn summarize_latencies(samples_ms: &mut [f64]) -> (f64, f64, f64, f64) {
    samples_ms.sort_by(f64::total_cmp);
    let n = samples_ms.len();
    let min_ms = round2(samples_ms[0]);
    let max_ms = round2(samples_ms[n - 1]);
    let p50_raw = if n.is_multiple_of(2) {
        (samples_ms[n / 2 - 1] + samples_ms[n / 2]) / 2.0
    } else {
        samples_ms[n / 2]
    };
    let p50_ms = round2(p50_raw);
    let p95_idx = ((0.95 * (n as f64)).ceil() as usize)
        .saturating_sub(1)
        .min(n - 1);
    let p95_ms = round2(samples_ms[p95_idx]);
    (min_ms, p50_ms, p95_ms, max_ms)
}

fn collect_host_metadata(loadavg_1m: f64) -> serde_json::Value {
    let cpu_model = read_cpu_model().unwrap_or_else(|| "unknown".to_string());
    let hardware_threads = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    let rustc_version = read_rustc_version().unwrap_or_else(|| "unknown".to_string());
    serde_json::json!({
        "cpu_model": cpu_model,
        "hardware_threads": hardware_threads,
        "loadavg_1m": loadavg_1m,
        "gpu": "not measured",
        "rustc": rustc_version
    })
}

fn write_receipt(out_path: &Path, receipt: &serde_json::Value) -> Result<(), String> {
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create output dir {}: {e}", parent.display()))?;
        }
    }
    let mut json = serde_json::to_string_pretty(receipt)
        .map_err(|e| format!("serialize receipt JSON: {e}"))?;
    json.push('\n');
    std::fs::write(out_path, &json).map_err(|e| format!("write {}: {e}", out_path.display()))
}

fn parse_args() -> Result<BenchConfig, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut cfg = BenchConfig {
        suite: BenchSuite::V01Check,
        bin_path: None,
        out_path: PathBuf::from("benches/results.json"),
        runs: 200,
        warmup: 10,
        pg: "17".to_string(),
    };
    let mut explicit_out = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--suite" => {
                i += 1;
                let raw = req_arg(&args, i, "--suite")?;
                cfg.suite = match raw {
                    "v01-check" => BenchSuite::V01Check,
                    "v02-scan" => BenchSuite::V02Scan,
                    other => {
                        return Err(format!(
                            "unknown --suite `{other}` (expected v01-check|v02-scan)"
                        ));
                    }
                };
            }
            "--bin" => {
                i += 1;
                cfg.bin_path = Some(PathBuf::from(req_arg(&args, i, "--bin")?));
            }
            "--out" => {
                i += 1;
                cfg.out_path = PathBuf::from(req_arg(&args, i, "--out")?);
                explicit_out = true;
            }
            "--runs" => {
                i += 1;
                let raw = req_arg(&args, i, "--runs")?;
                cfg.runs = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --runs `{raw}`"))?;
                if cfg.runs == 0 {
                    return Err("--runs must be >= 1".to_string());
                }
            }
            "--warmup" => {
                i += 1;
                let raw = req_arg(&args, i, "--warmup")?;
                cfg.warmup = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --warmup `{raw}`"))?;
            }
            "--pg" => {
                i += 1;
                cfg.pg = req_arg(&args, i, "--pg")?.to_string();
            }
            other => return Err(format!("unknown argument `{other}`")),
        }
        i += 1;
    }
    if !explicit_out && cfg.suite == BenchSuite::V02Scan {
        cfg.out_path = PathBuf::from("benches/results_v02.json");
    }
    Ok(cfg)
}

fn req_arg<'a>(args: &'a [String], idx: usize, flag: &str) -> Result<&'a str, String> {
    args.get(idx)
        .map(String::as_str)
        .ok_or_else(|| format!("missing value for `{flag}`"))
}

fn resolve_bin_path(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        return Ok(p.to_path_buf());
    }
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let bin_dir = exe
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| format!("cannot infer release dir from {}", exe.display()))?;
    Ok(bin_dir.join("pg-lock-lint"))
}

fn materialize_v01_corpus(dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    std::fs::write(dir.join("000_baseline_schema.sql"), LIVE_BASELINE_SCHEMA)
        .map_err(|e| format!("write baseline schema: {e}"))?;
    for case in &LIVE_CASES_60 {
        let name = format!("{:03}_case.sql", case.id);
        std::fs::write(dir.join(name), case.lint_sql)
            .map_err(|e| format!("write case {}: {e}", case.id))?;
    }
    Ok(())
}

fn materialize_v02_baseline_corpus(dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    std::fs::write(dir.join("V1__baseline_schema.sql"), LIVE_BASELINE_SCHEMA)
        .map_err(|e| format!("write V1 baseline schema: {e}"))?;
    for (idx, case) in LIVE_CASES_V02.iter().enumerate() {
        let ver = idx + 2;
        let name = format!("V{ver}__{}.sql", case.id);
        std::fs::write(dir.join(name), case.lint_sql)
            .map_err(|e| format!("write {}: {e}", case.id))?;
    }
    Ok(())
}

fn invoke_check(bin: &Path, corpus_dir: &str, pg: &str) -> Result<std::process::Output, String> {
    Command::new(bin)
        .args(["check", corpus_dir, "--pg", pg, "--format", "sarif"])
        .output()
        .map_err(|e| format!("spawn {}: {e}", bin.display()))
}

fn invoke_scan_baseline(
    bin: &Path,
    corpus_dir: &str,
    baseline_path: &str,
    pg: &str,
) -> Result<std::process::Output, String> {
    Command::new(bin)
        .args([
            "scan",
            corpus_dir,
            "--framework",
            "flyway",
            "--baseline",
            baseline_path,
            "--pg",
            pg,
            "--format",
            "sarif",
        ])
        .output()
        .map_err(|e| format!("spawn {}: {e}", bin.display()))
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn read_cpu_model() -> Option<String> {
    let raw = std::fs::read_to_string("/proc/cpuinfo").ok()?;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("model name") {
            if let Some((_, val)) = rest.split_once(':') {
                let model = val.trim();
                if !model.is_empty() {
                    return Some(model.to_string());
                }
            }
        }
    }
    None
}

fn read_loadavg_1m() -> Option<f64> {
    let raw = std::fs::read_to_string("/proc/loadavg").ok()?;
    raw.split_whitespace().next()?.parse::<f64>().ok()
}

fn read_rustc_version() -> Option<String> {
    let out = Command::new("rustc").arg("--version").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!s.is_empty()).then_some(s)
}
