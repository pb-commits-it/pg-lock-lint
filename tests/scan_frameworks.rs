use pg_lock_lint::scanner::{MigrationFramework, ScanOptions};
use pg_lock_lint::{scan_migrations, LintError, PgVersion, TrafficProfile};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_pg-lock-lint"))
}

fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "pg_lock_lint_scan_{tag}_{}_{}",
        std::process::id(),
        nanos
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn flyway_numeric_ordering_undo_skip_repeatable_and_tx_autodetection() {
    let dir = unique_temp_dir("flyway");

    // V1 creates users(code varchar(32)), V2 widens to varchar(128), V10 narrows to varchar(16) -> PGL007.
    // ASCII order would run V10 before V2; numeric order MUST run V2 before V10!
    std::fs::write(
        dir.join("V1__base.sql"),
        "CREATE TABLE users (id int, email text, code varchar(32));\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("V2__widen.sql"),
        "SET LOCAL lock_timeout = '2s';\nALTER TABLE users ALTER COLUMN code TYPE varchar(128);\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("V10__narrow.sql"),
        "SET LOCAL lock_timeout = '2s';\nALTER TABLE users ALTER COLUMN code TYPE varchar(16);\n",
    )
    .unwrap();
    // Undo script must be skipped completely!
    std::fs::write(dir.join("U10__undo.sql"), "DROP TABLE users;\n").unwrap();
    // Repeatable migration runs AFTER V10
    std::fs::write(
        dir.join("R__view.sql"),
        "CREATE OR REPLACE VIEW v_users AS SELECT id, code FROM users;\n",
    )
    .unwrap();
    // V11: standalone CREATE INDEX CONCURRENTLY with NO directive -> Flyway auto non-transactional -> 0 PGL001!
    std::fs::write(
        dir.join("V11__idx_cic.sql"),
        "-- standalone concurrent index\nCREATE INDEX CONCURRENTLY idx_u_email ON users(email);\n",
    )
    .unwrap();
    // V12: explicit BEGIN/COMMIT around CIC -> still triggers PGL001 (with NO spurious mixed warning)
    std::fs::write(
        dir.join("V12__idx_explicit_tx.sql"),
        "BEGIN;\nCREATE INDEX CONCURRENTLY idx_u_code ON users(code);\nCOMMIT;\n",
    )
    .unwrap();
    // V13: mixed transactional ALTER TABLE + CREATE INDEX CONCURRENTLY without directive -> PGL001 + mixed warning
    std::fs::write(
        dir.join("V13__mixed.sql"),
        "SET LOCAL lock_timeout = '2s';\nALTER TABLE users ADD COLUMN note text;\nCREATE INDEX CONCURRENTLY idx_u_note ON users(note);\n",
    )
    .unwrap();
    // V14a: explicit header override executeInTransaction=false -> safe CIC (0 PGL001)
    std::fs::write(
        dir.join("V14_1__notx_header.sql"),
        "-- flyway:executeInTransaction=false\nCREATE INDEX CONCURRENTLY idx_u_hdr ON users(id);\n",
    )
    .unwrap();
    // V14b: sibling .conf override executeInTransaction=false -> safe CIC (0 PGL001)
    std::fs::write(
        dir.join("V14_2__notx_conf.sql"),
        "CREATE INDEX CONCURRENTLY idx_u_conf ON users(id);\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("V14_2__notx_conf.sql.conf"),
        "executeInTransaction=false\n",
    )
    .unwrap();
    // V15: plain ANALYZE with ALTER TABLE -> ANALYZE is transactional in PG (is_vacuumcmd=false), so ZERO mixed warning!
    std::fs::write(
        dir.join("V15__alter_analyze.sql"),
        "SET LOCAL lock_timeout = '2s';\nALTER TABLE users ADD COLUMN bio text;\nANALYZE users;\n",
    )
    .unwrap();

    let rep = scan_migrations(
        &dir,
        ScanOptions {
            framework: MigrationFramework::Flyway,
            allow_empty: false,
        },
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert!(rep.parse_errors.is_empty(), "{:?}", rep.parse_errors);

    // Confirm V2 executed before V10 and R__view executed last!
    let idx_v2 = rep
        .statements
        .iter()
        .position(|s| s.statement_sql.contains("varchar(128)"))
        .expect("V2 statement present");
    let idx_v10 = rep
        .statements
        .iter()
        .position(|s| s.statement_sql.contains("varchar(16)"))
        .expect("V10 statement present");
    let idx_r = rep
        .statements
        .iter()
        .position(|s| s.statement_sql.contains("CREATE OR REPLACE VIEW"))
        .expect("R__view statement present");
    assert!(idx_v2 < idx_v10, "V2 must sort before V10");
    assert!(idx_v10 < idx_r, "R__view must sort after V10");

    // Undo script skipped
    assert!(
        !rep.statements
            .iter()
            .any(|s| s.statement_sql.contains("DROP TABLE users")),
        "U10__undo.sql must be skipped"
    );

    // V10 narrowing emitted PGL007 (and V2 widening did NOT)
    let pgl007s: Vec<_> = rep
        .hazards
        .iter()
        .filter(|h| h.rule_id == "PGL007")
        .collect();
    assert_eq!(pgl007s.len(), 1);
    assert!(pgl007s[0].file.ends_with("V10__narrow.sql"));

    // V11, V14_1, V14_2 must NOT trigger PGL001
    let pgl001_files: Vec<&str> = rep
        .hazards
        .iter()
        .filter(|h| h.rule_id == "PGL001")
        .map(|h| h.file.as_str())
        .collect();
    assert!(
        !pgl001_files.iter().any(|f| f.ends_with("V11__idx_cic.sql")),
        "V11 standalone CIC must auto-detect non-transactional: {pgl001_files:?}"
    );
    assert!(
        !pgl001_files
            .iter()
            .any(|f| f.ends_with("V14_1__notx_header.sql")),
        "V14_1 header override must disable implicit_tx: {pgl001_files:?}"
    );
    assert!(
        !pgl001_files
            .iter()
            .any(|f| f.ends_with("V14_2__notx_conf.sql")),
        "V14_2 .conf override must disable implicit_tx: {pgl001_files:?}"
    );
    // V12 (explicit BEGIN) and V13 (mixed) MUST trigger PGL001
    assert!(pgl001_files
        .iter()
        .any(|f| f.ends_with("V12__idx_explicit_tx.sql")));
    assert!(pgl001_files.iter().any(|f| f.ends_with("V13__mixed.sql")));

    // V13 mixed warning emitted; V12 and V15 must NOT emit mixed warning
    assert!(
        rep.warnings
            .iter()
            .any(|w| w.file.ends_with("V13__mixed.sql") && w.message.contains("mixes")),
        "V13 must emit mixed-script warning: {:?}",
        rep.warnings
    );
    assert!(
        !rep.warnings
            .iter()
            .any(|w| w.file.ends_with("V12__idx_explicit_tx.sql")),
        "V12 must not emit spurious mixed-script warning: {:?}",
        rep.warnings
    );
    assert!(
        !rep.warnings
            .iter()
            .any(|w| w.file.ends_with("V15__alter_analyze.sql")),
        "V15 ALTER + plain ANALYZE must NOT emit spurious mixed-script warning: {:?}",
        rep.warnings
    );

    // Follow-up #1: SET + CIC without directive is mixed in Flyway (mixed=false default) -> warning + PGL001.
    let set_mix_dir = unique_temp_dir("flyway_set_mix");
    std::fs::write(
        set_mix_dir.join("V1__set_cic.sql"),
        "SET statement_timeout = '0';\nCREATE INDEX CONCURRENTLY idx_s ON users(email);\n",
    )
    .unwrap();
    let rep_set_mix = scan_migrations(
        &set_mix_dir,
        ScanOptions {
            framework: MigrationFramework::Flyway,
            allow_empty: false,
        },
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert!(
        rep_set_mix
            .warnings
            .iter()
            .any(|w| w.message.contains("mixes")),
        "SET + CIC must emit Flyway mixed-script warning: {:?}",
        rep_set_mix.warnings
    );
    assert!(rep_set_mix.hazards.iter().any(|h| h.rule_id == "PGL001"));

    // Duplicate effective Flyway version warning (V1 == V1.0)
    let dup_dir = unique_temp_dir("flyway_dup");
    std::fs::write(dup_dir.join("V1__a.sql"), "CREATE TABLE t_a (id int);\n").unwrap();
    std::fs::write(dup_dir.join("V1.0__b.sql"), "CREATE TABLE t_b (id int);\n").unwrap();
    let rep_dup = scan_migrations(
        &dup_dir,
        ScanOptions {
            framework: MigrationFramework::Flyway,
            allow_empty: false,
        },
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert!(
        rep_dup
            .warnings
            .iter()
            .any(|w| w.message.to_ascii_lowercase().contains("duplicate")),
        "V1 and V1.0 must emit duplicate version warning: {:?}",
        rep_dup.warnings
    );

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&set_mix_dir);
    let _ = std::fs::remove_dir_all(&dup_dir);
}

#[test]
fn goose_up_down_statement_begin_line_numbers_and_no_transaction() {
    let dir = unique_temp_dir("goose");
    std::fs::write(
        dir.join("001_safe_notx.sql"),
        "-- +goose NO TRANSACTION\r\n-- +goose Up\r\nCREATE INDEX CONCURRENTLY idx_g_ok ON users(email);\r\n-- +goose Down\r\nTRUNCATE TABLE users;\r\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("002_tx_bad.sql"),
        "-- +goose Up\r\n-- +goose StatementBegin\r\nCREATE INDEX CONCURRENTLY idx_g_bad ON users(code);\r\n-- +goose StatementEnd\r\n-- +goose Down\r\nTRUNCATE TABLE users;\r\n",
    )
    .unwrap();

    let rep = scan_migrations(
        &dir,
        ScanOptions {
            framework: MigrationFramework::Goose,
            allow_empty: false,
        },
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert!(rep.parse_errors.is_empty());
    assert_eq!(
        rep.hazards.len(),
        1,
        "Down TRUNCATE must be ignored: {:?}",
        rep.hazards
    );
    assert_eq!(rep.hazards[0].rule_id, "PGL001");
    assert_eq!(
        rep.hazards[0].span.start_line, 3,
        "exact 1-indexed line number must be preserved across CRLF + StatementBegin"
    );

    // Follow-up #2: explicit --framework goose with .sql lacking -- +goose directives produces 0 statements -> exit 2 unless --allow-empty!
    let nodir_dir = unique_temp_dir("goose_nodir");
    std::fs::write(
        nodir_dir.join("001_plain.sql"),
        "ALTER TABLE users ADD COLUMN x text;\n",
    )
    .unwrap();
    let out_fail = bin()
        .args([
            "scan",
            nodir_dir.to_str().unwrap(),
            "--framework",
            "goose",
            "--pg",
            "17",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_fail.status.code(),
        Some(2),
        "explicit --framework goose producing 0 statements must fail closed with exit 2"
    );
    let out_ok = bin()
        .args([
            "scan",
            nodir_dir.to_str().unwrap(),
            "--framework",
            "goose",
            "--allow-empty",
            "--pg",
            "17",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(out_ok.status.code(), Some(0));
    let doc: serde_json::Value = serde_json::from_slice(&out_ok.stdout).unwrap();
    assert!(!doc["warnings"].as_array().unwrap().is_empty());

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&nodir_dir);
}

#[test]
fn prisma_discovery_ignores_lock_toml_and_enforces_implicit_tx() {
    let dir = unique_temp_dir("prisma");
    let mig_root = dir.join("migrations");
    std::fs::create_dir_all(mig_root.join("20260101_init")).unwrap();
    std::fs::create_dir_all(mig_root.join("20260102_idx")).unwrap();
    std::fs::write(
        mig_root.join("migration_lock.toml"),
        "provider = \"postgresql\"\n",
    )
    .unwrap();
    std::fs::write(
        mig_root.join("20260101_init/migration.sql"),
        "CREATE TABLE items (id int, sku text);\n",
    )
    .unwrap();
    std::fs::write(
        mig_root.join("20260102_idx/migration.sql"),
        "CREATE INDEX CONCURRENTLY idx_items_sku ON items(sku);\n",
    )
    .unwrap();

    let rep = scan_migrations(
        &dir,
        ScanOptions {
            framework: MigrationFramework::Prisma,
            allow_empty: false,
        },
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert!(rep.parse_errors.is_empty());
    assert_eq!(rep.statements.len(), 2);
    assert_eq!(rep.hazards.len(), 1);
    assert_eq!(rep.hazards[0].rule_id, "PGL001");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn raw_sql_mixed_auto_precedence_and_cli_arg_validation() {
    let dir = unique_temp_dir("raw_auto");
    std::fs::write(
        dir.join("001_init.sql"),
        "CREATE TABLE t1 (id int, name varchar(16));\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("002_safe.sql"),
        "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE t1 ALTER COLUMN name TYPE varchar(64); COMMIT;\n",
    )
    .unwrap();

    let out_safe = bin()
        .args([
            "scan",
            dir.to_str().unwrap(),
            "--framework",
            "raw",
            "--pg",
            "17",
        ])
        .output()
        .unwrap();
    assert_eq!(out_safe.status.code(), Some(0));

    // Add a hazard file -> exit 1
    std::fs::write(
        dir.join("003_alter.sql"),
        "ALTER TABLE t1 ADD COLUMN bio text;\n",
    )
    .unwrap();
    let out_haz = bin()
        .args([
            "scan",
            dir.to_str().unwrap(),
            "--framework",
            "raw",
            "--pg",
            "17",
        ])
        .output()
        .unwrap();
    assert_eq!(out_haz.status.code(), Some(1));

    // Add syntax error -> exit 2
    std::fs::write(dir.join("004_bad.sql"), "ALTER TABLE t1 GARBAGE SYNTAX;\n").unwrap();
    let out_err = bin()
        .args([
            "scan",
            dir.to_str().unwrap(),
            "--framework",
            "raw",
            "--pg",
            "17",
        ])
        .output()
        .unwrap();
    assert_eq!(out_err.status.code(), Some(2));

    // Multi-positional and non-dir root on `scan` -> exit 2; `--framework` on `check` -> exit 2
    let out_multi = bin()
        .args(["scan", dir.to_str().unwrap(), dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out_multi.status.code(), Some(2));

    let out_file = bin()
        .args(["scan", dir.join("001_init.sql").to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out_file.status.code(), Some(2));

    let out_check_fw = bin()
        .args(["check", dir.to_str().unwrap(), "--framework", "raw"])
        .output()
        .unwrap();
    assert_eq!(out_check_fw.status.code(), Some(2));

    // Mixed auto-mode deterministic ordering: Flyway V* -> non-Flyway lexicographical -> Flyway R*
    let mix = unique_temp_dir("mixed_auto");
    std::fs::write(
        mix.join("V1__create.sql"),
        "CREATE TABLE m_tbl (id int, c varchar(16));\n",
    )
    .unwrap();
    std::fs::write(
        mix.join("000_raw_widen.sql"),
        "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE m_tbl ALTER COLUMN c TYPE varchar(64); COMMIT;\n",
    )
    .unwrap();
    std::fs::write(
        mix.join("R__view.sql"),
        "CREATE OR REPLACE VIEW v_m AS SELECT id, c FROM m_tbl;\n",
    )
    .unwrap();
    let mix_rep = scan_migrations(
        &mix,
        ScanOptions {
            framework: MigrationFramework::Auto,
            allow_empty: false,
        },
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert!(
        mix_rep.hazards.is_empty(),
        "V1 -> 000_raw_widen -> R__view must be clean: {:?}",
        mix_rep.hazards
    );
    let p_create = mix_rep
        .statements
        .iter()
        .position(|s| s.statement_sql.contains("CREATE TABLE m_tbl"))
        .unwrap();
    let p_alter = mix_rep
        .statements
        .iter()
        .position(|s| s.statement_sql.contains("ALTER TABLE m_tbl"))
        .unwrap();
    let p_view = mix_rep
        .statements
        .iter()
        .position(|s| s.statement_sql.contains("CREATE OR REPLACE VIEW"))
        .unwrap();
    assert!(p_create < p_alter && p_alter < p_view);

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&mix);
}

#[test]
fn security_symlink_confinement_no_content_leak_and_empty_dir_policy() {
    let base = unique_temp_dir("sec");
    let real_dir = base.join("real");
    let ext_dir = base.join("external");
    std::fs::create_dir_all(&real_dir).unwrap();
    std::fs::create_dir_all(&ext_dir).unwrap();

    // External secret-like invalid SQL file that MUST NEVER be read or leaked
    let ext_secret = ext_dir.join("outside.sql");
    std::fs::write(
        &ext_secret,
        "OUTSIDE_SENTINEL_DO_NOT_LEAK_987654321 INVALID SQL;\n",
    )
    .unwrap();
    let ext_conf = ext_dir.join("outside.conf");
    std::fs::write(&ext_conf, "executeInTransaction=false\n").unwrap();

    std::fs::write(
        real_dir.join("V1__safe.sql"),
        "CREATE TABLE sec_t (id int);\n",
    )
    .unwrap();
    std::fs::write(
        real_dir.join("V2__conf_symlink.sql"),
        "SET LOCAL lock_timeout = '2s';\nALTER TABLE sec_t ADD COLUMN a text;\nCREATE INDEX CONCURRENTLY idx_sec ON sec_t(a);\n",
    )
    .unwrap();

    #[cfg(unix)]
    {
        let root_link = base.join("root_link");
        std::os::unix::fs::symlink(&real_dir, &root_link).unwrap();

        // Symlinked root (both with and without trailing slash!) MUST fail closed with exit 2
        let out_link = bin()
            .args(["scan", root_link.to_str().unwrap(), "--pg", "17"])
            .output()
            .unwrap();
        assert_eq!(
            out_link.status.code(),
            Some(2),
            "scan <symlink> must exit 2"
        );

        let with_slash = format!("{}/", root_link.display());
        let out_slash = bin()
            .args(["scan", &with_slash, "--pg", "17"])
            .output()
            .unwrap();
        assert_eq!(
            out_slash.status.code(),
            Some(2),
            "scan <symlink>/ must exit 2"
        );

        // `check` on symlinked directory root must also exit 2
        let out_check_link = bin()
            .args(["check", &with_slash, "--pg", "17"])
            .output()
            .unwrap();
        assert_eq!(
            out_check_link.status.code(),
            Some(2),
            "check <symlink-to-dir>/ must exit 2"
        );

        // File symlink, dir loop symlink, and symlinked Flyway .conf inside real_dir
        std::os::unix::fs::symlink(&ext_secret, real_dir.join("V3__link.sql")).unwrap();
        std::os::unix::fs::symlink(&real_dir, real_dir.join("loop_dir")).unwrap();
        std::os::unix::fs::symlink(&ext_conf, real_dir.join("V2__conf_symlink.sql.conf")).unwrap();

        let out_scan = bin()
            .args([
                "scan",
                real_dir.to_str().unwrap(),
                "--framework",
                "flyway",
                "--pg",
                "17",
                "--format",
                "sarif",
            ])
            .output()
            .unwrap();
        // V2__conf_symlink.sql has mixed ALTER + CIC and its symlinked .conf MUST be ignored -> PGL001 -> exit 1!
        assert_eq!(
            out_scan.status.code(),
            Some(1),
            "symlinked .conf must be skipped so V2 remains transactional and exits 1"
        );
        let stdout_s = String::from_utf8_lossy(&out_scan.stdout);
        let stderr_s = String::from_utf8_lossy(&out_scan.stderr);
        assert!(
            !stdout_s.contains("OUTSIDE_SENTINEL_DO_NOT_LEAK")
                && !stderr_s.contains("OUTSIDE_SENTINEL_DO_NOT_LEAK"),
            "external symlinked file content must never leak"
        );
        assert!(
            !stdout_s.contains("outside.sql") && !stdout_s.contains("outside.conf"),
            "skipped symlink warnings must only emit link path, never target path: {stdout_s}"
        );
        let sarif: serde_json::Value = serde_json::from_slice(&out_scan.stdout).unwrap();
        let notifs = sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
            .as_array()
            .unwrap();
        assert!(
            notifs.iter().any(|n| n["message"]["text"]
                .as_str()
                .unwrap_or("")
                .contains("symlink")),
            "expected visible symlink skip warning in SARIF notifications: {notifs:?}"
        );
    }

    // Empty directory: default -> exit 2; --allow-empty -> exit 0 + visible warning across all 4 formats!
    let empty_dir = base.join("empty");
    std::fs::create_dir_all(&empty_dir).unwrap();
    let out_empty_fail = bin()
        .args(["scan", empty_dir.to_str().unwrap(), "--pg", "17"])
        .output()
        .unwrap();
    assert_eq!(
        out_empty_fail.status.code(),
        Some(2),
        "empty scan directory must exit 2 by default"
    );

    for fmt in ["text", "json", "sarif", "pr-markdown"] {
        let out_ok = bin()
            .args([
                "scan",
                empty_dir.to_str().unwrap(),
                "--allow-empty",
                "--pg",
                "17",
                "--format",
                fmt,
            ])
            .output()
            .unwrap();
        assert_eq!(
            out_ok.status.code(),
            Some(0),
            "empty dir with --allow-empty ({fmt}) must exit 0"
        );
        let s = String::from_utf8_lossy(&out_ok.stdout);
        match fmt {
            "text" => assert!(s.contains("warning:"), "{s}"),
            "pr-markdown" => assert!(s.contains("Loader Warnings"), "{s}"),
            "json" => {
                let d: serde_json::Value = serde_json::from_slice(&out_ok.stdout).unwrap();
                assert!(!d["warnings"].as_array().unwrap().is_empty());
            }
            "sarif" => {
                let d: serde_json::Value = serde_json::from_slice(&out_ok.stdout).unwrap();
                let notifs = d["runs"][0]["invocations"][0]["toolExecutionNotifications"]
                    .as_array()
                    .unwrap();
                assert!(notifs.iter().any(|n| n["level"] == "warning"));
            }
            _ => unreachable!(),
        }
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn scan_formats_are_byte_identical_across_repeated_runs_and_warns_on_depth_truncation() {
    let dir = unique_temp_dir("det");
    std::fs::write(dir.join("001_a.sql"), "CREATE TABLE d (id int);\n").unwrap();
    std::fs::write(dir.join("002_b.sql"), "ALTER TABLE d ADD COLUMN x text;\n").unwrap();

    for fmt in ["text", "json", "sarif", "pr-markdown"] {
        let run1 = bin()
            .args(["scan", dir.to_str().unwrap(), "--pg", "17", "--format", fmt])
            .output()
            .unwrap();
        let run2 = bin()
            .args(["scan", dir.to_str().unwrap(), "--pg", "17", "--format", fmt])
            .output()
            .unwrap();
        assert_eq!(run1.status.code(), Some(1));
        assert_eq!(run1.stdout, run2.stdout, "non-deterministic {fmt} output");
    }

    // Follow-up #2: warn when MAX_WALK_DEPTH (64) truncates walk.
    let deep_root = unique_temp_dir("deep");
    std::fs::write(
        deep_root.join("001_top.sql"),
        "CREATE TABLE top_t (id int);\n",
    )
    .unwrap();
    let mut cur = deep_root.clone();
    for i in 0..66 {
        cur = cur.join(format!("d{i}"));
    }
    std::fs::create_dir_all(&cur).unwrap();
    std::fs::write(cur.join("999_deep.sql"), "TRUNCATE TABLE top_t;\n").unwrap();

    let rep_deep = scan_migrations(
        &deep_root,
        ScanOptions {
            framework: MigrationFramework::Auto,
            allow_empty: false,
        },
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert!(
        rep_deep
            .warnings
            .iter()
            .any(|w| w.message.contains("MAX_WALK_DEPTH")),
        "expected MAX_WALK_DEPTH truncation warning: {:?}",
        rep_deep.warnings
    );

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&deep_root);
}

#[test]
fn invalid_framework_name_fails_closed() {
    let err = MigrationFramework::parse("liquibase").unwrap_err();
    assert!(matches!(err, LintError::InvalidArgument(_)));
}
