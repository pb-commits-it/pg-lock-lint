use pg_lock_lint::{analyze_sql, LintError, PgLockMode, PgVersion, TrafficProfile};

const ALL_MODES: [PgLockMode; 8] = [
    PgLockMode::AccessShare,
    PgLockMode::RowShare,
    PgLockMode::RowExclusive,
    PgLockMode::ShareUpdateExclusive,
    PgLockMode::Share,
    PgLockMode::ShareRowExclusive,
    PgLockMode::Exclusive,
    PgLockMode::AccessExclusive,
];

#[test]
fn lock_conflict_matrix_matches_postgres_lmgr() {
    for a in ALL_MODES {
        for b in ALL_MODES {
            assert_eq!(
                a.conflicts_with(b),
                b.conflicts_with(a),
                "asymmetry between {a:?} and {b:?}"
            );
        }
    }

    assert!(!PgLockMode::AccessShare.conflicts_with(PgLockMode::Exclusive));
    assert!(PgLockMode::AccessShare.conflicts_with(PgLockMode::AccessExclusive));

    assert!(!PgLockMode::RowShare.conflicts_with(PgLockMode::ShareRowExclusive));
    assert!(PgLockMode::RowShare.conflicts_with(PgLockMode::Exclusive));

    assert!(!PgLockMode::RowExclusive.conflicts_with(PgLockMode::ShareUpdateExclusive));
    assert!(PgLockMode::RowExclusive.conflicts_with(PgLockMode::Share));

    assert!(PgLockMode::ShareUpdateExclusive.conflicts_with(PgLockMode::ShareUpdateExclusive));
    assert!(!PgLockMode::Share.conflicts_with(PgLockMode::Share));
    assert!(PgLockMode::Share.conflicts_with(PgLockMode::ShareUpdateExclusive));
    assert!(PgLockMode::ShareRowExclusive.conflicts_with(PgLockMode::ShareRowExclusive));
}

#[test]
fn new_table_exemption_vs_existing_table_share_lock() {
    let new_tbl_sql = "\
        CREATE TABLE orders (id bigint PRIMARY KEY, customer_id bigint NOT NULL);\n\
        CREATE INDEX idx_orders_customer ON orders (customer_id);\n";
    let report = analyze_sql(
        "001_init.sql",
        new_tbl_sql,
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .expect("valid SQL");
    assert_eq!(
        report.hazards.len(),
        0,
        "index on table created in same migration must emit 0 hazards: {:?}",
        report.hazards
    );
    assert_eq!(report.statements.len(), 2);
    assert!(report.statements[1].is_new_table);

    let existing_sql = "CREATE INDEX idx_users_email ON existing_users (email);\n";
    let existing_report = analyze_sql(
        "002_idx.sql",
        existing_sql,
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .expect("valid SQL");
    assert!(!existing_report.hazards.is_empty());
    assert_eq!(existing_report.hazards[0].rule_id, "PGL001");
    assert_eq!(existing_report.hazards[0].max_lock, PgLockMode::Share);
    assert_eq!(existing_report.hazards[0].target_relation, "existing_users");
}

#[test]
fn lock_timeout_transaction_and_session_scoping() {
    let tx_scoped_sql = "\
        BEGIN;\n\
        SET LOCAL lock_timeout = '2s';\n\
        ALTER TABLE existing_users ADD COLUMN bio text;\n\
        COMMIT;\n\
        ALTER TABLE existing_users ADD COLUMN nickname text;\n";
    let r1 = analyze_sql(
        "003_tx.sql",
        tx_scoped_sql,
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .expect("valid SQL");
    let alter_obs: Vec<_> = r1
        .statements
        .iter()
        .filter(|s| s.statement_sql.starts_with("ALTER TABLE"))
        .collect();
    assert_eq!(alter_obs.len(), 2);
    assert!(
        alter_obs[0].lock_timeout_set,
        "SET LOCAL inside BEGIN must protect subsequent ALTER TABLE"
    );
    assert!(
        !alter_obs[1].lock_timeout_set,
        "COMMIT must clear SET LOCAL lock_timeout"
    );

    let set_local_outside_tx = "\
        SET LOCAL lock_timeout = '2s';\n\
        ALTER TABLE existing_users ADD COLUMN bio text;\n";
    let r2 = analyze_sql(
        "004_notx.sql",
        set_local_outside_tx,
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .expect("valid SQL");
    let obs = r2
        .statements
        .iter()
        .find(|s| s.statement_sql.starts_with("ALTER TABLE"))
        .expect("observed ALTER TABLE");
    assert!(
        !obs.lock_timeout_set,
        "SET LOCAL outside BEGIN resets immediately at statement end"
    );

    let session_reset_sql = "\
        SET lock_timeout = '1500ms';\n\
        ALTER TABLE existing_users ADD COLUMN a text;\n\
        RESET lock_timeout;\n\
        ALTER TABLE existing_users ADD COLUMN b text;\n";
    let r3 = analyze_sql(
        "005_session.sql",
        session_reset_sql,
        PgVersion::V16,
        TrafficProfile::default(),
    )
    .expect("valid SQL");
    let alters: Vec<_> = r3
        .statements
        .iter()
        .filter(|s| s.statement_sql.starts_with("ALTER TABLE"))
        .collect();
    assert!(alters[0].lock_timeout_set);
    assert!(!alters[1].lock_timeout_set);
}

#[test]
fn multi_statement_utf8_spans_and_nul_rejection() {
    let sql = "-- café migration header\nCREATE TABLE t1 (id int);\nCREATE INDEX idx_e ON existing_accounts(id);\n";
    let rep = analyze_sql(
        "006_utf8.sql",
        sql,
        PgVersion::V15,
        TrafficProfile::default(),
    )
    .expect("utf8 SQL parses");
    assert_eq!(rep.hazards.len(), 1);
    assert_eq!(rep.hazards[0].span.start_line, 3);
    assert_eq!(rep.hazards[0].span.start_column, 1);

    let nul_err = analyze_sql(
        "bad.sql",
        "SELECT 1;\0DROP TABLE users;",
        PgVersion::V17,
        TrafficProfile::default(),
    );
    assert!(matches!(nul_err, Err(LintError::Parse { .. })));
}

#[test]
fn cargo_config_sets_docs_rs_and_local_verify_and_security_scripts_exist() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let cargo_cfg = std::fs::read_to_string(root.join(".cargo/config.toml"))
        .expect(".cargo/config.toml must exist for clean-clone portability");
    assert!(cargo_cfg.contains("DOCS_RS = \"1\""));
    assert!(
        !root.join(".github/workflows").exists(),
        ".github/workflows should not be present (CI is local)"
    );
    let verify_sh =
        std::fs::read_to_string(root.join("scripts/verify.sh")).expect("scripts/verify.sh");
    assert!(verify_sh.contains("cargo fmt"));
    assert!(verify_sh.contains("cargo clippy"));
    assert!(verify_sh.contains("cargo test"));
    let security_sh =
        std::fs::read_to_string(root.join("scripts/security.sh")).expect("scripts/security.sh");
    assert!(
        security_sh.contains("gitleaks"),
        "security.sh must run gitleaks"
    );
    assert!(
        security_sh.contains("cargo-audit"),
        "security.sh must run cargo-audit"
    );
}

#[test]
fn quoted_case_sensitive_identifiers_do_not_collide_in_catalog() {
    let sql = "CREATE TABLE \"Users\" (id int, \"Order\" text);\n\
               CREATE INDEX idx_lower ON users (id);\n\
               CREATE INDEX idx_exact ON \"Users\" (\"Order\");\n";
    let rep = analyze_sql(
        "007_case.sql",
        sql,
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .expect("valid SQL");
    assert_eq!(
        rep.hazards.len(),
        1,
        "unquoted `users` must not collide with newly created quoted `\"Users\"`"
    );
    assert_eq!(rep.hazards[0].target_relation, "users");
    assert_eq!(rep.statements[0].target_relation, "\"Users\"");
    assert!(rep.statements[2].is_new_table);

    assert_eq!(pg_lock_lint::ident::quote_ident("plain_col"), "plain_col");
    assert_eq!(pg_lock_lint::ident::quote_ident("Users"), "\"Users\"");
    assert_eq!(pg_lock_lint::ident::quote_ident("order"), "\"order\"");
    assert_eq!(
        pg_lock_lint::ident::quote_ident("current_user"),
        "\"current_user\""
    );
    assert_eq!(
        pg_lock_lint::ident::quote_ident("current_date"),
        "\"current_date\""
    );
    assert_eq!(
        pg_lock_lint::ident::quote_ident("system_user"),
        "\"system_user\""
    );
    assert_eq!(pg_lock_lint::ident::quote_ident("left"), "\"left\"");
    assert_eq!(
        pg_lock_lint::ident::quote_ident("concurrently"),
        "\"concurrently\""
    );
    assert_eq!(pg_lock_lint::ident::quote_ident("a\"b"), "\"a\"\"b\"");
}
