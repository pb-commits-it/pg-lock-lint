use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_pg-lock-lint"))
}

#[test]
fn cli_exit_codes_zero_one_two_and_flag_validation() {
    let dir = std::env::temp_dir().join(format!("pg_lock_lint_cli_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let safe_sql = dir.join("001_safe.sql");
    std::fs::write(
        &safe_sql,
        "CREATE TABLE items (id bigint PRIMARY KEY);\nCREATE INDEX CONCURRENTLY idx_items ON existing_t (id);\n",
    )
    .unwrap();

    let hazard_sql = dir.join("002_hazard.sql");
    std::fs::write(
        &hazard_sql,
        "-- header comment\nALTER TABLE orders ADD CONSTRAINT fk_u FOREIGN KEY (user_id) REFERENCES users(id);\n",
    )
    .unwrap();

    let bad_sql = dir.join("003_syntax_err.sql");
    std::fs::write(&bad_sql, "ALTER TABLE orders THIS IS NOT VALID SQL;\n").unwrap();

    // Exit 0 on safe migration
    let out_safe = bin()
        .args([
            "check",
            safe_sql.to_str().unwrap(),
            "--pg",
            "17",
            "--format",
            "text",
        ])
        .output()
        .unwrap();
    assert_eq!(out_safe.status.code(), Some(0), "safe SQL must exit 0");

    // Exit 1 on blocking hazard
    let out_haz = bin()
        .args([
            "check",
            hazard_sql.to_str().unwrap(),
            "--pg",
            "17",
            "--format",
            "text",
        ])
        .output()
        .unwrap();
    assert_eq!(out_haz.status.code(), Some(1), "blocking DDL must exit 1");
    let text_stdout = String::from_utf8_lossy(&out_haz.stdout);
    assert!(
        text_stdout.contains("PGL004"),
        "text output missing rule ID: {text_stdout}"
    );

    // Exit 2 on SQL parse error
    let out_parse_err = bin()
        .args(["check", bad_sql.to_str().unwrap(), "--pg", "17"])
        .output()
        .unwrap();
    assert_eq!(
        out_parse_err.status.code(),
        Some(2),
        "SQL syntax error must exit 2"
    );

    // Exit 2 on missing file
    let out_missing = bin()
        .args([
            "check",
            dir.join("missing.sql").to_str().unwrap(),
            "--pg",
            "17",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_missing.status.code(),
        Some(2),
        "missing path must exit 2"
    );

    // Exit 2 on invalid --pg version and non-finite --read-rps
    let out_bad_pg = bin()
        .args(["check", safe_sql.to_str().unwrap(), "--pg", "13"])
        .output()
        .unwrap();
    assert_eq!(out_bad_pg.status.code(), Some(2));

    let out_nan = bin()
        .args(["check", safe_sql.to_str().unwrap(), "--read-rps", "NaN"])
        .output()
        .unwrap();
    assert_eq!(out_nan.status.code(), Some(2));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sarif_2_1_0_schema_properties_regions_and_fixes() {
    let dir = std::env::temp_dir().join(format!("pg_lock_lint_sarif_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mig = dir.join("010_lock.sql");
    std::fs::write(
        &mig,
        "-- migration\nALTER TABLE users ADD COLUMN nick text;\n",
    )
    .unwrap();

    let out = bin()
        .args([
            "check",
            mig.to_str().unwrap(),
            "--pg",
            "17",
            "--format",
            "sarif",
            "--read-rps",
            "500",
            "--write-rps",
            "120",
            "--slow-query-ms",
            "1500",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));

    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid SARIF JSON");
    let schema = doc["$schema"].as_str().expect("$schema string");
    assert!(
        schema.ends_with("/sarif-schema-2.1.0.json"),
        "unexpected $schema: {schema}"
    );
    assert_eq!(doc["version"], "2.1.0");

    let run = &doc["runs"][0];
    assert_eq!(run["columnKind"], "unicodeCodePoints");
    assert_eq!(run["tool"]["driver"]["name"], "pg-lock-lint");
    let rules = run["tool"]["driver"]["rules"]
        .as_array()
        .expect("rules array");
    assert_eq!(rules.len(), 16);
    assert_eq!(rules[0]["id"], "PGL001");
    assert_eq!(rules[15]["id"], "PGL016");

    let res = &run["results"][0];
    assert_eq!(res["ruleId"], "PGL008");
    assert_eq!(res["ruleIndex"], 7);
    assert_eq!(res["level"], "error");
    assert_eq!(res["properties"]["simulatedBlockedQueries"], 930);

    let loc = &res["locations"][0]["physicalLocation"];
    let uri = loc["artifactLocation"]["uri"].as_str().unwrap();
    assert!(
        uri.starts_with("file:///"),
        "external absolute path must emit file:/// URI, got `{uri}`"
    );
    let reg = &loc["region"];
    assert_eq!(reg["startLine"], 2);
    assert_eq!(reg["startColumn"], 1);
    assert!(reg["endLine"].as_u64().unwrap() >= 2);

    let fix = &res["fixes"][0];
    assert!(!fix["description"]["text"].as_str().unwrap().is_empty());
    let replacement_sql = fix["artifactChanges"][0]["replacements"][0]["insertedContent"]["text"]
        .as_str()
        .expect("SARIF fix insertedContent.text");
    assert!(replacement_sql.contains("SET LOCAL lock_timeout"));
    pg_query::parse(replacement_sql).expect("SARIF fix SQL must parse cleanly");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pr_markdown_and_json_formatters_render_tables_and_escape_pipes() {
    let dir = std::env::temp_dir().join(format!("pg_lock_lint_md_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mig = dir.join("020_pipe.sql");
    std::fs::write(&mig, "CREATE INDEX idx_pipe ON \"audit|events\" (id);\n").unwrap();

    let md_out = bin()
        .args([
            "check",
            mig.to_str().unwrap(),
            "--pg",
            "16",
            "--format",
            "pr-markdown",
        ])
        .output()
        .unwrap();
    assert_eq!(md_out.status.code(), Some(1));
    let md = String::from_utf8_lossy(&md_out.stdout);
    assert!(md.contains("| Rule | Location | Target | Max Lock | Heap Rewrite |"));
    assert!(
        md.contains("\\|"),
        "pipe character in table name must be escaped in Markdown table: {md}"
    );
    assert!(md.contains("CREATE INDEX CONCURRENTLY"));

    let json_out = bin()
        .args([
            "check",
            mig.to_str().unwrap(),
            "--pg",
            "15",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(json_out.status.code(), Some(1));
    let parsed: serde_json::Value = serde_json::from_slice(&json_out.stdout).expect("valid JSON");
    assert_eq!(parsed["hazards"][0]["rule_id"], "PGL001");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn alembic_skipped_op_helpers_emit_nonfatal_warnings_across_formats() {
    let dir =
        std::env::temp_dir().join(format!("pg_lock_lint_alembic_warn_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // 1. Alembic migration using only unsupported op.* helpers -> 2 warnings, exit 0
    let helpers_only = dir.join("001_helpers_only.py");
    std::fs::write(
        &helpers_only,
        "def upgrade():\n    op.add_column(\"users\", sa.Column(\"x\", sa.Text()))\n    op.create_index(\"ix_u\", \"users\", [\"email\"])\n\ndef downgrade():\n    op.drop_index(\"ix_u\", \"users\")\n",
    )
    .unwrap();

    let sarif_out = bin()
        .args([
            "check",
            helpers_only.to_str().unwrap(),
            "--pg",
            "17",
            "--format",
            "sarif",
        ])
        .output()
        .unwrap();
    assert_eq!(
        sarif_out.status.code(),
        Some(0),
        "warnings-only Alembic file must exit 0"
    );
    let sarif: serde_json::Value =
        serde_json::from_slice(&sarif_out.stdout).expect("valid SARIF JSON");
    let inv = &sarif["runs"][0]["invocations"][0];
    assert_eq!(inv["executionSuccessful"], true);
    let notifs = inv["toolExecutionNotifications"]
        .as_array()
        .expect("toolExecutionNotifications array");
    assert_eq!(
        notifs.len(),
        2,
        "expected 2 warning notifications for skipped op.* calls: {notifs:?}"
    );
    assert!(notifs.iter().all(|n| n["level"] == "warning"));
    assert!(notifs[0]["message"]["text"]
        .as_str()
        .unwrap()
        .contains("op.add_column"));
    assert!(notifs[1]["message"]["text"]
        .as_str()
        .unwrap()
        .contains("op.create_index"));
    assert!(sarif["runs"][0]["results"].as_array().unwrap().is_empty());

    let text_out = bin()
        .args([
            "check",
            helpers_only.to_str().unwrap(),
            "--pg",
            "17",
            "--format",
            "text",
        ])
        .output()
        .unwrap();
    assert_eq!(text_out.status.code(), Some(0));
    let text_str = String::from_utf8_lossy(&text_out.stdout);
    assert!(text_str.contains("warning:"), "{text_str}");
    assert!(text_str.contains("op.add_column"), "{text_str}");
    assert!(text_str.contains("op.create_index"), "{text_str}");
    assert!(text_str.contains("0 hazards"), "{text_str}");

    let md_out = bin()
        .args([
            "check",
            helpers_only.to_str().unwrap(),
            "--pg",
            "17",
            "--format",
            "pr-markdown",
        ])
        .output()
        .unwrap();
    assert_eq!(md_out.status.code(), Some(0));
    let md_str = String::from_utf8_lossy(&md_out.stdout);
    assert!(md_str.contains("Loader Warnings (2)"), "{md_str}");
    assert!(md_str.contains("op.add_column"), "{md_str}");
    assert!(md_str.contains("op.create_index"), "{md_str}");

    let json_out = bin()
        .args([
            "check",
            helpers_only.to_str().unwrap(),
            "--pg",
            "17",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(json_out.status.code(), Some(0));
    let json_doc: serde_json::Value =
        serde_json::from_slice(&json_out.stdout).expect("valid JSON output");
    assert_eq!(json_doc["warnings"].as_array().map(Vec::len), Some(2));
    assert!(json_doc["hazards"].as_array().unwrap().is_empty());
    assert!(json_doc["parse_errors"].as_array().unwrap().is_empty());

    // 2. Mixed op.execute hazard + skipped op.add_column -> exit 1, 1 PGL001 + 1 warning
    let mixed = dir.join("002_mixed.py");
    std::fs::write(
        &mixed,
        "def upgrade():\n    op.execute(\"CREATE INDEX idx_bad ON users(email)\")\n    op.add_column(\"users\", sa.Column(\"y\", sa.Text()))\n",
    )
    .unwrap();
    let mixed_out = bin()
        .args([
            "check",
            mixed.to_str().unwrap(),
            "--pg",
            "17",
            "--format",
            "sarif",
        ])
        .output()
        .unwrap();
    assert_eq!(
        mixed_out.status.code(),
        Some(1),
        "mixed hazard + warning must exit 1"
    );
    let mixed_sarif: serde_json::Value = serde_json::from_slice(&mixed_out.stdout).unwrap();
    assert_eq!(mixed_sarif["runs"][0]["results"][0]["ruleId"], "PGL001");
    let mixed_notifs = mixed_sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .unwrap();
    assert_eq!(mixed_notifs.len(), 1);
    assert_eq!(mixed_notifs[0]["level"], "warning");
    assert!(mixed_notifs[0]["message"]["text"]
        .as_str()
        .unwrap()
        .contains("op.add_column"));

    // 3. Non-migration .py (no def upgrade) -> ignored cleanly with 0 warnings, 0 statements
    let non_mig = dir.join("003_helper_module.py");
    std::fs::write(
        &non_mig,
        "def build_sql():\n    op.add_column(\"users\", sa.Column(\"z\", sa.Text()))\n",
    )
    .unwrap();
    let non_mig_out = bin()
        .args([
            "check",
            non_mig.to_str().unwrap(),
            "--pg",
            "17",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(non_mig_out.status.code(), Some(0));
    let non_mig_doc: serde_json::Value = serde_json::from_slice(&non_mig_out.stdout).unwrap();
    assert!(non_mig_doc["statements"].as_array().unwrap().is_empty());
    assert!(non_mig_doc.get("warnings").is_none());

    let _ = std::fs::remove_dir_all(&dir);
}
