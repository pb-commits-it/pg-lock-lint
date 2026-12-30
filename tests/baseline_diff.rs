use pg_lock_lint::baseline::{compute_hazard_fingerprint, load_baseline, sha256_hex};
use pg_lock_lint::PgLockMode;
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
        "pg_lock_lint_base_{tag}_{}_{}",
        std::process::id(),
        nanos
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn sha256_matches_nist_fips_180_4_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    // 448-bit (56-byte) multi-block padding boundary
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    // 896-bit (112-byte) two full blocks + third padding block
    assert_eq!(
        sha256_hex(
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
        ),
        "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
    );
}

#[test]
fn sarif_baseline_suppressions_and_idempotent_round_trip() {
    let dir = unique_temp_dir("sarif_rt");
    let mig = dir.join("001_legacy.sql");
    std::fs::write(&mig, "ALTER TABLE users ADD COLUMN nick text;\n").unwrap();

    // Generate SARIF baseline
    let gen = bin()
        .args(["check", mig.to_str().unwrap(), "--format", "sarif"])
        .output()
        .unwrap();
    assert_eq!(gen.status.code(), Some(1));
    let base_sarif = dir.join("baseline.sarif");
    std::fs::write(&base_sarif, &gen.stdout).unwrap();

    // Re-run with --baseline -> exit 0, SARIF result retained with standard `suppressions`
    let run1 = bin()
        .args([
            "check",
            mig.to_str().unwrap(),
            "--baseline",
            base_sarif.to_str().unwrap(),
            "--format",
            "sarif",
        ])
        .output()
        .unwrap();
    assert_eq!(run1.status.code(), Some(0));
    let doc1: serde_json::Value = serde_json::from_slice(&run1.stdout).unwrap();
    let results1 = doc1["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results1.len(), 1);
    assert_eq!(results1[0]["suppressions"][0]["kind"], "external");
    assert_eq!(results1[0]["suppressions"][0]["status"], "accepted");
    assert_eq!(
        doc1["runs"][0]["invocations"][0]["properties"]["baselineSuppressedCount"],
        1
    );

    // Idempotent round-trip: re-feed the suppressed SARIF output as --baseline -> still exit 0!
    let base_rt = dir.join("baseline_rt.sarif");
    std::fs::write(&base_rt, &run1.stdout).unwrap();
    let run2 = bin()
        .args([
            "check",
            mig.to_str().unwrap(),
            "--baseline",
            base_rt.to_str().unwrap(),
            "--format",
            "sarif",
        ])
        .output()
        .unwrap();
    assert_eq!(
        run2.status.code(),
        Some(0),
        "re-feeding SARIF containing suppressed results must preserve grandfathered entries"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn json_baseline_cross_format_lock_spellings_and_v01_sarif_fallback() {
    let dir = unique_temp_dir("cross_fmt");
    let mig = dir.join("001_legacy.sql");
    std::fs::write(&mig, "ALTER TABLE users ADD COLUMN nick text;\n").unwrap();

    // Generate JSON baseline
    let gen_json = bin()
        .args(["check", mig.to_str().unwrap(), "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(gen_json.status.code(), Some(1));
    let base_json = dir.join("baseline.json");
    std::fs::write(&base_json, &gen_json.stdout).unwrap();

    // Run JSON baseline -> JSON output (contains suppressed_hazards) -> round-trip back as baseline!
    let j_run1 = bin()
        .args([
            "check",
            mig.to_str().unwrap(),
            "--baseline",
            base_json.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(j_run1.status.code(), Some(0));
    let jdoc: serde_json::Value = serde_json::from_slice(&j_run1.stdout).unwrap();
    assert!(jdoc["hazards"].as_array().unwrap().is_empty());
    assert_eq!(jdoc["suppressed_hazards"].as_array().unwrap().len(), 1);

    let base_json_rt = dir.join("baseline_rt.json");
    std::fs::write(&base_json_rt, &j_run1.stdout).unwrap();
    let j_run2 = bin()
        .args([
            "check",
            mig.to_str().unwrap(),
            "--baseline",
            base_json_rt.to_str().unwrap(),
            "--format",
            "sarif",
        ])
        .output()
        .unwrap();
    assert_eq!(
        j_run2.status.code(),
        Some(0),
        "JSON baseline with suppressed_hazards must suppress in cross-format SARIF run"
    );

    // Cross-format: SARIF baseline against JSON output + v0.1 SARIF without partialFingerprints
    let gen_sarif = bin()
        .args(["check", mig.to_str().unwrap(), "--format", "sarif"])
        .output()
        .unwrap();
    let mut v01_doc: serde_json::Value = serde_json::from_slice(&gen_sarif.stdout).unwrap();
    v01_doc["runs"][0]["results"][0]
        .as_object_mut()
        .unwrap()
        .remove("partialFingerprints");
    let v01_sarif_path = dir.join("v01.sarif");
    std::fs::write(
        &v01_sarif_path,
        serde_json::to_string_pretty(&v01_doc).unwrap(),
    )
    .unwrap();

    let v01_run = bin()
        .args([
            "check",
            mig.to_str().unwrap(),
            "--baseline",
            v01_sarif_path.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        v01_run.status.code(),
        Some(0),
        "v0.1 SARIF baseline without partialFingerprints must suppress via fallback fields"
    );

    // Both `AccessExclusive` (JSON) and `AccessExclusiveLock` (SARIF) produce identical fingerprint
    let fp1 =
        compute_hazard_fingerprint("m/001.sql", "PGL008", "users", PgLockMode::AccessExclusive)
            .unwrap();
    let json_pg_name = serde_json::json!({
        "hazards": [{
            "file": "m/001.sql",
            "rule_id": "PGL008",
            "target_relation": "users",
            "max_lock": "AccessExclusiveLock"
        }]
    });
    let json_enum_name = serde_json::json!({
        "hazards": [{
            "file": "m/001.sql",
            "rule_id": "PGL008",
            "target_relation": "users",
            "max_lock": "AccessExclusive"
        }]
    });
    let p_a = dir.join("a.json");
    let p_b = dir.join("b.json");
    std::fs::write(&p_a, serde_json::to_string(&json_pg_name).unwrap()).unwrap();
    std::fs::write(&p_b, serde_json::to_string(&json_enum_name).unwrap()).unwrap();
    let bs_a = load_baseline(&p_a).unwrap();
    let bs_b = load_baseline(&p_b).unwrap();
    assert_eq!(bs_a.counts.get(&fp1), Some(&1));
    assert_eq!(bs_b.counts.get(&fp1), Some(&1));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn path_normalization_parity_across_relative_dotslash_and_pwd_absolute() {
    let dir = unique_temp_dir("path_parity");
    std::fs::create_dir_all(dir.join("m")).unwrap();
    std::fs::write(
        dir.join("m/001.sql"),
        "ALTER TABLE users ADD COLUMN nick text;\n",
    )
    .unwrap();

    let abs_file = dir.join("m/001.sql");
    let variants = [
        "m/001.sql".to_string(),
        "./m/001.sql".to_string(),
        abs_file.to_string_lossy().into_owned(),
    ];

    let mut json_fps = Vec::new();
    let mut sarif_fps = Vec::new();
    for v in &variants {
        let j = bin()
            .current_dir(&dir)
            .args(["check", v, "--format", "json"])
            .output()
            .unwrap();
        assert_eq!(j.status.code(), Some(1));
        let jdoc: serde_json::Value = serde_json::from_slice(&j.stdout).unwrap();
        json_fps.push(
            jdoc["hazards"][0]["fingerprint"]
                .as_str()
                .unwrap()
                .to_string(),
        );

        let s = bin()
            .current_dir(&dir)
            .args(["check", v, "--format", "sarif"])
            .output()
            .unwrap();
        assert_eq!(s.status.code(), Some(1));
        let sdoc: serde_json::Value = serde_json::from_slice(&s.stdout).unwrap();
        sarif_fps.push(
            sdoc["runs"][0]["results"][0]["partialFingerprints"]["pgLockLint/v1"]
                .as_str()
                .unwrap()
                .to_string(),
        );
    }

    assert_eq!(json_fps[0], json_fps[1]);
    assert_eq!(json_fps[1], json_fps[2]);
    assert_eq!(sarif_fps, json_fps);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn line_shift_resilience_new_finding_multiplicity_and_lock_escalation_fail_closed() {
    let dir = unique_temp_dir("diff_rules");
    let mig_dir = dir.join("migs");
    std::fs::create_dir_all(&mig_dir).unwrap();
    let f1 = mig_dir.join("001_legacy.sql");
    std::fs::write(&f1, "ALTER TABLE users ADD COLUMN a text;\n").unwrap();

    // Capture baseline
    let base_out = bin()
        .args(["check", mig_dir.to_str().unwrap(), "--format", "sarif"])
        .output()
        .unwrap();
    assert_eq!(base_out.status.code(), Some(1));
    let base_file = dir.join("base.sarif");
    std::fs::write(&base_file, &base_out.stdout).unwrap();

    // 5. Line-number shift resilience: prepend 5 comment lines -> still exit 0
    std::fs::write(
        &f1,
        "-- c1\n-- c2\n-- c3\n-- c4\n-- c5\nALTER TABLE users ADD COLUMN a text;\n",
    )
    .unwrap();
    let shifted = bin()
        .args([
            "check",
            mig_dir.to_str().unwrap(),
            "--baseline",
            base_file.to_str().unwrap(),
            "--format",
            "text",
        ])
        .output()
        .unwrap();
    assert_eq!(
        shifted.status.code(),
        Some(0),
        "line shift must stay suppressed"
    );

    // 6. New migration file with hazard -> legacy suppressed, new fails closed (exit 1)
    let f2 = mig_dir.join("002_new.sql");
    std::fs::write(&f2, "TRUNCATE TABLE orders;\n").unwrap();
    let new_haz = bin()
        .args([
            "check",
            mig_dir.to_str().unwrap(),
            "--baseline",
            base_file.to_str().unwrap(),
            "--format",
            "sarif",
        ])
        .output()
        .unwrap();
    assert_eq!(new_haz.status.code(), Some(1));
    let new_doc: serde_json::Value = serde_json::from_slice(&new_haz.stdout).unwrap();
    let results = new_doc["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    let unsuppressed: Vec<_> = results
        .iter()
        .filter(|r| r.get("suppressions").is_none())
        .collect();
    assert_eq!(unsuppressed.len(), 1);
    assert_eq!(unsuppressed[0]["ruleId"], "PGL014");
    std::fs::remove_file(&f2).unwrap();

    // 7. Multiplicity fail-closed: append a 2nd PGL008 on `users` in f1 -> quota=1 exceeded -> exit 1!
    std::fs::write(
        &f1,
        "ALTER TABLE users ADD COLUMN a text;\nALTER TABLE users ADD COLUMN b text;\n",
    )
    .unwrap();
    let mult = bin()
        .args([
            "check",
            mig_dir.to_str().unwrap(),
            "--baseline",
            base_file.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        mult.status.code(),
        Some(1),
        "2nd identical hazard exceeding baseline quota=1 must fail closed"
    );
    let mult_doc: serde_json::Value = serde_json::from_slice(&mult.stdout).unwrap();
    assert_eq!(mult_doc["suppressed_hazards"].as_array().unwrap().len(), 1);
    assert_eq!(mult_doc["hazards"].as_array().unwrap().len(), 1);

    // 8. Lock-escalation fail-closed: legacy ShareRowExclusiveLock PGL004 mutated to AccessExclusiveLock
    //    via adding ADD COLUMN to compound ALTER -> fingerprint changes -> exit 1!
    let esc_dir = unique_temp_dir("lock_esc");
    let ef = esc_dir.join("001_fk.sql");
    std::fs::write(
        &ef,
        "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE orders ADD CONSTRAINT fk FOREIGN KEY (user_id) REFERENCES users(id); COMMIT;\n",
    )
    .unwrap();
    let ebase_out = bin()
        .args(["check", ef.to_str().unwrap(), "--format", "sarif"])
        .output()
        .unwrap();
    assert_eq!(ebase_out.status.code(), Some(1));
    let ebase = esc_dir.join("ebase.sarif");
    std::fs::write(&ebase, &ebase_out.stdout).unwrap();

    std::fs::write(
        &ef,
        "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE orders ADD COLUMN extra text, ADD CONSTRAINT fk FOREIGN KEY (user_id) REFERENCES users(id); COMMIT;\n",
    )
    .unwrap();
    let erun = bin()
        .args([
            "check",
            ef.to_str().unwrap(),
            "--baseline",
            ebase.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        erun.status.code(),
        Some(1),
        "escalating ShareRowExclusiveLock -> AccessExclusiveLock must invalidate baseline"
    );

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&esc_dir);
}

#[test]
fn negative_corrupt_foreign_bad_uri_incomplete_and_oversized_baselines_exit_2() {
    let dir = unique_temp_dir("neg");
    let mig = dir.join("001.sql");
    std::fs::write(&mig, "CREATE TABLE ok (id int);\n").unwrap();

    let bad_cases: Vec<(&str, String)> = vec![
        ("empty.json", "".to_string()),
        ("malformed.json", "{not valid json".to_string()),
        ("wrong_obj.json", "{}".to_string()),
        ("wrong_arr.json", "[]".to_string()),
        (
            "foreign_sarif.sarif",
            serde_json::json!({
                "version": "2.1.0",
                "runs": [{
                    "tool": { "driver": { "name": "other-linter" } },
                    "invocations": [{ "executionSuccessful": true }],
                    "results": []
                }]
            })
            .to_string(),
        ),
        (
            "corrupt_missing_fields.sarif",
            serde_json::json!({
                "version": "2.1.0",
                "runs": [{
                    "tool": { "driver": { "name": "pg-lock-lint" } },
                    "invocations": [{ "executionSuccessful": true }],
                    "results": [{ "ruleId": "PGL008" }]
                }]
            })
            .to_string(),
        ),
        (
            "bad_percent_zz.sarif",
            serde_json::json!({
                "version": "2.1.0",
                "runs": [{
                    "tool": { "driver": { "name": "pg-lock-lint" } },
                    "invocations": [{ "executionSuccessful": true }],
                    "results": [{
                        "ruleId": "PGL008",
                        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "m/%ZZ.sql" } } }],
                        "properties": { "targetRelation": "users", "maxLock": "AccessExclusiveLock" }
                    }]
                }]
            })
            .to_string(),
        ),
        (
            "bad_percent_nul.sarif",
            serde_json::json!({
                "version": "2.1.0",
                "runs": [{
                    "tool": { "driver": { "name": "pg-lock-lint" } },
                    "invocations": [{ "executionSuccessful": true }],
                    "results": [{
                        "ruleId": "PGL008",
                        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "m/a%00b.sql" } } }],
                        "properties": { "targetRelation": "users", "maxLock": "AccessExclusiveLock" }
                    }]
                }]
            })
            .to_string(),
        ),
        (
            "bad_percent_utf8.sarif",
            serde_json::json!({
                "version": "2.1.0",
                "runs": [{
                    "tool": { "driver": { "name": "pg-lock-lint" } },
                    "invocations": [{ "executionSuccessful": true }],
                    "results": [{
                        "ruleId": "PGL008",
                        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "m/%FF%FE.sql" } } }],
                        "properties": { "targetRelation": "users", "maxLock": "AccessExclusiveLock" }
                    }]
                }]
            })
            .to_string(),
        ),
        (
            "incomplete_sarif.sarif",
            serde_json::json!({
                "version": "2.1.0",
                "runs": [{
                    "tool": { "driver": { "name": "pg-lock-lint" } },
                    "invocations": [{ "executionSuccessful": false }],
                    "results": []
                }]
            })
            .to_string(),
        ),
        (
            "incomplete_json.json",
            serde_json::json!({
                "hazards": [],
                "parse_errors": [{ "file": "bad.sql", "message": "syntax error" }]
            })
            .to_string(),
        ),
    ];

    // Missing baseline file -> exit 2
    let out_missing = bin()
        .args([
            "check",
            mig.to_str().unwrap(),
            "--baseline",
            dir.join("does_not_exist.sarif").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_missing.status.code(),
        Some(2),
        "missing baseline must exit 2"
    );

    for (name, body) in &bad_cases {
        let p = dir.join(name);
        std::fs::write(&p, body).unwrap();
        let out = bin()
            .args([
                "check",
                mig.to_str().unwrap(),
                "--baseline",
                p.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "corrupt baseline `{name}` must fail closed with exit 2 (stderr: {})",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Oversized > 16 MiB baseline file -> exit 2
    let huge = dir.join("huge.sarif");
    let f = std::fs::File::create(&huge).unwrap();
    f.set_len(17 * 1024 * 1024).unwrap();
    let out_huge = bin()
        .args([
            "check",
            mig.to_str().unwrap(),
            "--baseline",
            huge.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_huge.status.code(),
        Some(2),
        "oversized baseline must exit 2"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn scan_flyway_with_baseline_end_to_end() {
    let dir = unique_temp_dir("scan_base");
    let flyway_dir = dir.join("flyway");
    std::fs::create_dir_all(&flyway_dir).unwrap();
    std::fs::write(
        flyway_dir.join("V1__init.sql"),
        "CREATE TABLE users (id int, code varchar(32));\n",
    )
    .unwrap();
    std::fs::write(
        flyway_dir.join("V2__legacy_narrow.sql"),
        "SET LOCAL lock_timeout = '2s';\nALTER TABLE users ALTER COLUMN code TYPE varchar(16);\n",
    )
    .unwrap();

    let gen = bin()
        .args([
            "scan",
            flyway_dir.to_str().unwrap(),
            "--framework",
            "flyway",
            "--format",
            "sarif",
        ])
        .output()
        .unwrap();
    assert_eq!(gen.status.code(), Some(1));
    let base = dir.join("base.sarif");
    std::fs::write(&base, &gen.stdout).unwrap();

    // Re-scan with baseline -> exit 0
    let ok = bin()
        .args([
            "scan",
            flyway_dir.to_str().unwrap(),
            "--framework",
            "flyway",
            "--baseline",
            base.to_str().unwrap(),
            "--format",
            "sarif",
        ])
        .output()
        .unwrap();
    assert_eq!(ok.status.code(), Some(0));

    // Add V10 new hazard -> V2 suppressed, V10 fails closed with exit 1!
    std::fs::write(
        flyway_dir.join("V10__new_hazard.sql"),
        "ALTER TABLE users ADD COLUMN bad_col text;\n",
    )
    .unwrap();
    let fail = bin()
        .args([
            "scan",
            flyway_dir.to_str().unwrap(),
            "--framework",
            "flyway",
            "--baseline",
            base.to_str().unwrap(),
            "--format",
            "sarif",
        ])
        .output()
        .unwrap();
    assert_eq!(fail.status.code(), Some(1));
    let doc: serde_json::Value = serde_json::from_slice(&fail.stdout).unwrap();
    let results = doc["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    assert_eq!(
        results
            .iter()
            .filter(|r| r.get("suppressions").is_some())
            .count(),
        1
    );
    assert_eq!(
        results
            .iter()
            .filter(|r| r.get("suppressions").is_none())
            .count(),
        1
    );

    let _ = std::fs::remove_dir_all(&dir);
}
