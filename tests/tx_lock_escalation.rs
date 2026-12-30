use pg_lock_lint::{analyze_migrations, analyze_sql, PgLockMode, PgVersion, TrafficProfile};
use std::time::{SystemTime, UNIX_EPOCH};

fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "pg_lock_lint_tx_{tag}_{}_{}",
        std::process::id(),
        nanos
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn post_ddl_dml_queries_and_do_amplify_hold_queue_and_emit_parseable_recipe() {
    let traffic = TrafficProfile {
        select_rps: 500.0,
        write_rps: 120.0,
        slow_reader_ms: 1_500,
    };

    // Baseline unamplified metadata-only ALTER TABLE estimate (PGL008, ddl_exec_ms = 0).
    let unamp = analyze_sql(
        "unamp.sql",
        "ALTER TABLE users ADD COLUMN bio text;",
        PgVersion::V17,
        traffic,
    )
    .unwrap();
    assert_eq!(unamp.hazards.len(), 1);
    assert_eq!(unamp.hazards[0].rule_id, "PGL008");
    let unamp_blocked = unamp.hazards[0].simulated_blocked_queries;
    assert_eq!(unamp_blocked, 930);

    // 1a. Post-DDL UPDATE under lock_timeout -> PGL015 with strictly larger blocked estimate.
    let post_update = "\
        BEGIN;\n\
        SET LOCAL lock_timeout = '2s';\n\
        ALTER TABLE users ADD COLUMN bio text;\n\
        UPDATE users SET bio = 'ok' WHERE id = 1;\n\
        COMMIT;\n";
    let rep_upd = analyze_sql("upd.sql", post_update, PgVersion::V17, traffic).unwrap();
    let pgl015 = rep_upd
        .hazards
        .iter()
        .find(|h| h.rule_id == "PGL015")
        .expect("expected PGL015 for post-DDL UPDATE");
    assert_eq!(pgl015.target_relation, "users");
    assert_eq!(pgl015.max_lock, PgLockMode::AccessExclusive);
    assert!(
        pgl015.simulated_blocked_queries > unamp_blocked,
        "PGL015 amplified hold estimate ({}) must exceed unamplified PGL008 estimate ({unamp_blocked})",
        pgl015.simulated_blocked_queries
    );
    assert!(!pgl015.safe_recipe_sql.is_empty());
    for step in &pgl015.safe_recipe_sql {
        pg_query::parse(step)
            .unwrap_or_else(|e| panic!("PGL015 recipe step failed to parse `{step}`: {e}"));
    }

    // 1b. Post-DDL DELETE, INSERT, SELECT (table), SELECT fn(), COPY, DO, and Share-lock CREATE INDEX + SELECT.
    let shapes = [
        (
            "delete",
            "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD COLUMN b text; DELETE FROM users WHERE id = 99; COMMIT;",
            PgLockMode::AccessExclusive,
        ),
        (
            "insert",
            "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD COLUMN b text; INSERT INTO users(id) VALUES (2); COMMIT;",
            PgLockMode::AccessExclusive,
        ),
        (
            "select_table",
            "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD COLUMN b text; SELECT count(*) FROM users; COMMIT;",
            PgLockMode::AccessExclusive,
        ),
        (
            "select_fn",
            "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD COLUMN b text; SELECT backfill_users(); COMMIT;",
            PgLockMode::AccessExclusive,
        ),
        (
            "copy_from",
            "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD COLUMN b text; COPY users FROM STDIN; COMMIT;",
            PgLockMode::AccessExclusive,
        ),
        (
            "do_block",
            "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD COLUMN b text; DO $$ BEGIN PERFORM 1; END $$; COMMIT;",
            PgLockMode::AccessExclusive,
        ),
        (
            "share_plus_select",
            "BEGIN; SET LOCAL lock_timeout = '2s'; CREATE INDEX idx_u_b ON users(email); SELECT count(*) FROM users; COMMIT;",
            PgLockMode::Share,
        ),
    ];

    for (name, sql, expected_lock) in shapes {
        let rep = analyze_sql(&format!("{name}.sql"), sql, PgVersion::V17, traffic).unwrap();
        let h = rep
            .hazards
            .iter()
            .find(|h| h.rule_id == "PGL015")
            .unwrap_or_else(|| panic!("shape `{name}` failed to emit PGL015: {:?}", rep.hazards));
        assert_eq!(h.max_lock, expected_lock, "shape `{name}` lock mismatch");
        assert!(
            h.simulated_blocked_queries > 0,
            "shape `{name}` must report >0 simulated blocked queries"
        );
        for step in &h.safe_recipe_sql {
            pg_query::parse(step)
                .unwrap_or_else(|e| panic!("shape `{name}` invalid recipe `{step}`: {e}"));
        }
    }

    // Literal-only SELECT 1; after DDL must NOT trigger PGL015.
    let lit_sel = "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD COLUMN b text; SELECT 1; COMMIT;";
    let rep_lit = analyze_sql("lit.sql", lit_sel, PgVersion::V17, traffic).unwrap();
    assert!(
        rep_lit.hazards.is_empty(),
        "literal SELECT 1 must not trigger PGL015: {:?}",
        rep_lit.hazards
    );
}

#[test]
fn bulk_thousand_post_ddl_updates_deduplicates_to_single_pgl015_per_tx_relation() {
    let mut sql = String::from(
        "BEGIN;\nSET LOCAL lock_timeout = '2s';\nALTER TABLE users ADD COLUMN b text;\n",
    );
    for i in 0..1_000 {
        sql.push_str(&format!("UPDATE users SET b = 'v{i}' WHERE id = {i};\n"));
    }
    sql.push_str("COMMIT;\n");

    let rep = analyze_sql("bulk.sql", &sql, PgVersion::V17, TrafficProfile::default()).unwrap();
    let pgl015s: Vec<_> = rep
        .hazards
        .iter()
        .filter(|h| h.rule_id == "PGL015")
        .collect();
    assert_eq!(
        pgl015s.len(),
        1,
        "1,000 post-DDL UPDATEs on one relation in one tx must deduplicate to exactly 1 PGL015"
    );
    assert_eq!(rep.hazards.len(), 1);
    assert_eq!(rep.tx_lock_graphs.len(), 1);
    assert!(rep.tx_lock_graphs[0].post_ddl_dml_amplified);
}

#[test]
fn in_tx_lock_upgrade_from_weaker_mode_to_blocking_lock_triggers_pgl015() {
    let cases = [
        (
            "select_then_alter",
            "BEGIN; SET LOCAL lock_timeout = '2s'; SELECT * FROM users WHERE id = 1; ALTER TABLE users ADD COLUMN bio text; COMMIT;",
            PgLockMode::AccessExclusive,
        ),
        (
            "update_then_alter",
            "BEGIN; SET LOCAL lock_timeout = '2s'; UPDATE users SET email = 'x' WHERE id = 1; ALTER TABLE users ADD COLUMN bio text; COMMIT;",
            PgLockMode::AccessExclusive,
        ),
        (
            "select_then_create_index",
            "BEGIN; SET LOCAL lock_timeout = '2s'; SELECT count(*) FROM users; CREATE INDEX idx_u_em ON users(email); COMMIT;",
            PgLockMode::Share,
        ),
        (
            "update_then_lock_table",
            "BEGIN; SET LOCAL lock_timeout = '2s'; UPDATE users SET email = 'x' WHERE id = 1; LOCK TABLE users IN EXCLUSIVE MODE; COMMIT;",
            PgLockMode::Exclusive,
        ),
    ];

    for (name, sql, expected_lock) in cases {
        let rep = analyze_sql(
            &format!("{name}.sql"),
            sql,
            PgVersion::V17,
            TrafficProfile::default(),
        )
        .unwrap();
        let h = rep
            .hazards
            .iter()
            .find(|h| h.rule_id == "PGL015")
            .unwrap_or_else(|| panic!("upgrade `{name}` missed PGL015: {:?}", rep.hazards));
        assert_eq!(h.max_lock, expected_lock, "upgrade `{name}` lock");
        assert!(
            rep.tx_lock_graphs
                .iter()
                .any(|g| g.escalated_relations.iter().any(|r| r == "users")),
            "upgrade `{name}` missing escalated_relations entry"
        );
    }
}

#[test]
fn cross_table_blocking_ddl_chain_triggers_pgl015_while_index_rename_does_not() {
    let cross = "\
        BEGIN;\n\
        SET LOCAL lock_timeout = '2s';\n\
        ALTER TABLE users ADD COLUMN bio text;\n\
        ALTER TABLE orders ADD COLUMN note text;\n\
        COMMIT;\n";
    let rep_cross = analyze_sql(
        "cross.sql",
        cross,
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    let pgl015 = rep_cross
        .hazards
        .iter()
        .find(|h| h.rule_id == "PGL015")
        .expect("expected PGL015 for cross-table blocking DDL chain");
    assert_eq!(pgl015.target_relation, "orders");
    assert_eq!(pgl015.max_lock, PgLockMode::AccessExclusive);

    // Follow-up #4: ALTER INDEX ... RENAME takes ShareUpdateExclusiveLock on the index only:
    // 1) Does NOT fabricate a second blocking table for cross-table DDL chaining.
    let idx_chain = "\
        BEGIN;\n\
        SET LOCAL lock_timeout = '2s';\n\
        ALTER TABLE users ADD COLUMN bio text;\n\
        ALTER INDEX idx_u_seed RENAME TO idx_u_seed2;\n\
        COMMIT;\n";
    let rep_idx_chain = analyze_sql(
        "idx_chain.sql",
        idx_chain,
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert!(
        rep_idx_chain.hazards.is_empty(),
        "ALTER INDEX RENAME must take ShareUpdateExclusive on index only, not chain PGL015: {:?}",
        rep_idx_chain.hazards
    );
    let idx_obs = rep_idx_chain
        .statements
        .iter()
        .find(|s| s.statement_sql.starts_with("ALTER INDEX"))
        .expect("ALTER INDEX observation");
    assert_eq!(idx_obs.max_lock, Some(PgLockMode::ShareUpdateExclusive));

    // 2) Ordinary DML on users after ALTER INDEX ... RENAME must NOT trigger PGL015.
    let idx_then_dml = "\
        BEGIN;\n\
        SET LOCAL lock_timeout = '2s';\n\
        ALTER INDEX idx_u_seed RENAME TO idx_u_seed2;\n\
        UPDATE users SET email = 'a@b.c' WHERE id = 1;\n\
        COMMIT;\n";
    let rep_idx_dml = analyze_sql(
        "idx_dml.sql",
        idx_then_dml,
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert!(
        rep_idx_dml.hazards.is_empty(),
        "DML after ALTER INDEX RENAME must not emit PGL015: {:?}",
        rep_idx_dml.hazards
    );
}

#[test]
fn same_table_atomic_metadata_ddl_pairs_and_new_tables_emit_zero_hazards() {
    // Same-table SET NOT NULL + DROP CONSTRAINT (from recipe_set_not_null)
    let dir = unique_temp_dir("same_tbl");
    let f1 = dir.join("001_init.sql");
    let f2 = dir.join("002_safe.sql");
    std::fs::write(
        &f1,
        "CREATE TABLE users (id int, email text, age int, c_age_v2 bigint);",
    )
    .unwrap();
    std::fs::write(
        &f2,
        "\
        BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD CONSTRAINT chk_nn CHECK (email IS NOT NULL) NOT VALID; COMMIT;\n\
        ALTER TABLE users VALIDATE CONSTRAINT chk_nn;\n\
        BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ALTER COLUMN email SET NOT NULL; ALTER TABLE users DROP CONSTRAINT chk_nn; COMMIT;\n\
        BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users RENAME COLUMN age TO c_age_old; ALTER TABLE users RENAME COLUMN c_age_v2 TO age; COMMIT;\n",
    )
    .unwrap();
    let rep = analyze_migrations(
        &[f1.as_path(), f2.as_path()],
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert!(
        rep.hazards.is_empty(),
        "same-table metadata DDL pairs must emit 0 hazards: {:?}",
        rep.hazards
    );

    // Newly created table: CREATE TABLE + INSERT + ALTER TABLE in same tx -> 0 hazards
    let new_tbl = "\
        BEGIN;\n\
        CREATE TABLE fresh (id int, name text);\n\
        INSERT INTO fresh VALUES (1, 'a');\n\
        ALTER TABLE fresh ADD COLUMN note text;\n\
        COMMIT;\n";
    let rep_new = analyze_sql(
        "new_tbl.sql",
        new_tbl,
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert!(
        rep_new.hazards.is_empty(),
        "newly created table in same tx must emit 0 hazards: {:?}",
        rep_new.hazards
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn savepoint_rollback_restores_locks_and_gucs_while_release_keeps_them() {
    let sp_rb = "\
        BEGIN;\n\
        SET LOCAL lock_timeout = '2s';\n\
        SAVEPOINT sp1;\n\
        ALTER TABLE users ADD COLUMN temp_col text;\n\
        SET lock_timeout = '0';\n\
        ROLLBACK TO SAVEPOINT sp1;\n\
        UPDATE users SET email = 'ok' WHERE id = 1;\n\
        COMMIT;\n";
    let rep_rb = analyze_sql(
        "sp_rb.sql",
        sp_rb,
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert!(
        rep_rb.hazards.is_empty(),
        "ROLLBACK TO SAVEPOINT must release rolled-back locks and GUC mutations: {:?}",
        rep_rb.hazards
    );

    // RELEASE SAVEPOINT keeps the lock, so subsequent UPDATE triggers PGL015.
    let sp_rel = "\
        BEGIN;\n\
        SET LOCAL lock_timeout = '2s';\n\
        SAVEPOINT sp1;\n\
        ALTER TABLE users ADD COLUMN kept_col text;\n\
        RELEASE SAVEPOINT sp1;\n\
        UPDATE users SET email = 'ok' WHERE id = 1;\n\
        COMMIT;\n";
    let rep_rel = analyze_sql(
        "sp_rel.sql",
        sp_rel,
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert!(
        rep_rel.hazards.iter().any(|h| h.rule_id == "PGL015"),
        "RELEASE SAVEPOINT must preserve held locks so subsequent DML triggers PGL015: {:?}",
        rep_rel.hazards
    );
}

#[test]
fn pgl016_fires_on_mid_tx_timeout_reset_and_unprotected_share_or_lock_table() {
    let reset_shapes = [
        (
            "reset_lock_timeout",
            "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD COLUMN a text; RESET lock_timeout; ALTER TABLE users ADD COLUMN b text; COMMIT;",
        ),
        (
            "reset_all",
            "BEGIN; SET LOCAL lock_timeout = '2s'; RESET ALL; ALTER TABLE users ADD COLUMN b text; COMMIT;",
        ),
        (
            "set_default",
            "BEGIN; SET LOCAL lock_timeout = '2s'; SET LOCAL lock_timeout TO DEFAULT; ALTER TABLE users ADD COLUMN b text; COMMIT;",
        ),
        (
            "set_zero",
            "BEGIN; SET LOCAL lock_timeout = '2s'; SET LOCAL lock_timeout = '0'; ALTER TABLE users ADD COLUMN b text; COMMIT;",
        ),
    ];

    for (name, sql) in reset_shapes {
        let rep = analyze_sql(
            &format!("{name}.sql"),
            sql,
            PgVersion::V17,
            TrafficProfile::default(),
        )
        .unwrap();
        assert!(
            rep.hazards.iter().any(|h| h.rule_id == "PGL016"),
            "reset shape `{name}` must emit PGL016: {:?}",
            rep.hazards
        );
        assert_eq!(
            rep.hazards[0].rule_id, "PGL008",
            "reset shape `{name}` must preserve PGL008 before PGL016"
        );
    }

    // Blocking ShareRowExclusive DDL (FK NOT VALID) without lock_timeout -> PGL016
    let fk_no_tmo = "BEGIN; ALTER TABLE orders ADD CONSTRAINT fk FOREIGN KEY (user_id) REFERENCES users(id) NOT VALID; COMMIT;";
    let rep_fk = analyze_sql(
        "fk.sql",
        fk_no_tmo,
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert_eq!(rep_fk.hazards.len(), 1);
    assert_eq!(rep_fk.hazards[0].rule_id, "PGL016");
    assert_eq!(rep_fk.hazards[0].max_lock, PgLockMode::ShareRowExclusive);

    // Explicit LOCK TABLE (Exclusive and bare AccessExclusive) without lock_timeout -> PGL016
    let lock_excl = "BEGIN; LOCK TABLE users IN EXCLUSIVE MODE; COMMIT;";
    let rep_excl = analyze_sql(
        "lex.sql",
        lock_excl,
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert_eq!(rep_excl.hazards.len(), 1);
    assert_eq!(rep_excl.hazards[0].rule_id, "PGL016");
    assert_eq!(rep_excl.hazards[0].max_lock, PgLockMode::Exclusive);

    let lock_bare = "BEGIN; LOCK TABLE users; COMMIT;";
    let rep_bare = analyze_sql(
        "lbare.sql",
        lock_bare,
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert_eq!(rep_bare.hazards.len(), 1);
    assert_eq!(rep_bare.hazards[0].rule_id, "PGL016");
    assert_eq!(rep_bare.hazards[0].max_lock, PgLockMode::AccessExclusive);

    // Safe variants: NOWAIT or active SET LOCAL lock_timeout -> 0 hazards
    let lock_nowait = "BEGIN; LOCK TABLE users IN EXCLUSIVE MODE NOWAIT; COMMIT;";
    assert!(analyze_sql(
        "lnw.sql",
        lock_nowait,
        PgVersion::V17,
        TrafficProfile::default()
    )
    .unwrap()
    .hazards
    .is_empty());

    let lock_with_tmo = "BEGIN; SET LOCAL lock_timeout = '2s'; LOCK TABLE users; COMMIT;";
    assert!(analyze_sql(
        "ltmo.sql",
        lock_with_tmo,
        PgVersion::V17,
        TrafficProfile::default()
    )
    .unwrap()
    .hazards
    .is_empty());
}

#[test]
fn create_table_referencing_existing_parent_exempt_from_pgl016_and_records_parent_lock() {
    // Follow-up #4: explicitly verify CREATE TABLE ... REFERENCES existing_parent behavior:
    // - Exempt from PGL016(b) as new-table creation (avoids noisy false positives in implicit-tx dialects)
    // - Still records ShareRowExclusiveLock on existing_parent in tx_lock_graphs
    let sql = "\
        BEGIN;\n\
        CREATE TABLE child_items (id int PRIMARY KEY, user_id int REFERENCES users(id));\n\
        COMMIT;\n";
    let rep = analyze_sql(
        "fk_create.sql",
        sql,
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert!(
        rep.hazards.is_empty(),
        "CREATE TABLE ... REFERENCES existing_parent must be exempt from PGL016(b): {:?}",
        rep.hazards
    );
    assert_eq!(rep.tx_lock_graphs.len(), 1);
    assert_eq!(
        rep.tx_lock_graphs[0].held_locks.get("users"),
        Some(&PgLockMode::ShareRowExclusive),
        "tx_lock_graphs must still record ShareRowExclusiveLock acquired on existing parent `users`"
    );
}

#[test]
fn regression_guards_for_ov_rep_alembic_and_standalone_analyze_sql_tx_graphs() {
    // ov_rep from rules_edge_cases.rs must keep PGL008 at index 0
    let ov = "SET lock_timeout = '2s'; BEGIN; SET LOCAL lock_timeout TO DEFAULT; ALTER TABLE users DROP COLUMN legacy; COMMIT;";
    let ov_rep = analyze_sql("ov.sql", ov, PgVersion::V17, TrafficProfile::default()).unwrap();
    assert_eq!(ov_rep.hazards[0].rule_id, "PGL008");
    assert!(ov_rep.hazards.iter().any(|h| h.rule_id == "PGL016"));
    assert_eq!(ov_rep.tx_lock_graphs.len(), 1);
    assert!(ov_rep.tx_lock_graphs[0].timeout_reset_in_tx);

    // Open transaction at EOF in analyze_sql still populates tx_lock_graphs
    let open_tx = "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD COLUMN a text;";
    let open_rep = analyze_sql(
        "open.sql",
        open_tx,
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert_eq!(open_rep.tx_lock_graphs.len(), 1);
    assert_eq!(
        open_rep.tx_lock_graphs[0].held_locks.get("users"),
        Some(&PgLockMode::AccessExclusive)
    );
}
