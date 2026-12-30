use pg_lock_lint::{
    analyze_migrations, analyze_sql, LintError, PgLockMode, PgVersion, TrafficProfile,
};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "pg_lock_lint_alter_{tag}_{}_{}",
        std::process::id(),
        nanos
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn compound_alter_supremum_sue_plus_sre_and_sre_plus_ae() {
    // 1. SET STATISTICS (SUE) + ADD CONSTRAINT fk ... NOT VALID (SRE) -> supremum SRE, no rewrite, 0 hazards under lock_timeout.
    let s1 = "\
        BEGIN;\n\
        SET LOCAL lock_timeout = '2s';\n\
        ALTER TABLE orders ALTER COLUMN user_id SET STATISTICS 500, ADD CONSTRAINT fk_u FOREIGN KEY (user_id) REFERENCES users(id) NOT VALID;\n\
        COMMIT;\n";
    let r1 = analyze_sql("s1.sql", s1, PgVersion::V17, TrafficProfile::default()).unwrap();
    assert!(
        r1.hazards.is_empty(),
        "unexpected hazards: {:?}",
        r1.hazards
    );
    let obs1 = r1
        .statements
        .iter()
        .find(|s| s.statement_sql.starts_with("ALTER TABLE"))
        .unwrap();
    assert_eq!(obs1.max_lock, Some(PgLockMode::ShareRowExclusive));
    assert!(!obs1.rewrites_heap);
    assert_eq!(obs1.subcmd_locks.len(), 2);
    assert_eq!(
        obs1.subcmd_locks[0].lock_mode,
        PgLockMode::ShareUpdateExclusive
    );
    assert_eq!(
        obs1.subcmd_locks[1].lock_mode,
        PgLockMode::ShareRowExclusive
    );

    // 2. ADD CONSTRAINT fk ... NOT VALID (SRE) + ADD COLUMN note text (AE) -> supremum AE, no rewrite;
    //    without lock_timeout -> PGL008 with max_lock = AE.
    let s2 = "ALTER TABLE orders ADD CONSTRAINT fk_u FOREIGN KEY (user_id) REFERENCES users(id) NOT VALID, ADD COLUMN note text;";
    let r2 = analyze_sql("s2.sql", s2, PgVersion::V17, TrafficProfile::default()).unwrap();
    assert_eq!(r2.hazards.len(), 1);
    assert_eq!(r2.hazards[0].rule_id, "PGL008");
    assert_eq!(r2.hazards[0].max_lock, PgLockMode::AccessExclusive);
    assert!(!r2.hazards[0].rewrites_heap);
}

#[test]
fn compound_alter_lifts_lower_lock_hazards_to_statement_supremum_and_rewrite() {
    // 3. ADD COLUMN note text (AE, no rewrite) + ALTER COLUMN age TYPE bigint (AE, rewrite)
    //    + ADD CONSTRAINT fk (SRE without NOT VALID -> PGL004) -> ALL hazards lifted to AE + rewrites_heap = true!
    let sql = "\
        BEGIN;\n\
        SET LOCAL lock_timeout = '2s';\n\
        ALTER TABLE orders\n\
          ADD COLUMN note text,\n\
          ALTER COLUMN age TYPE bigint,\n\
          ADD CONSTRAINT fk_u FOREIGN KEY (user_id) REFERENCES users(id);\n\
        COMMIT;\n";
    let rep = analyze_sql("lift.sql", sql, PgVersion::V17, TrafficProfile::default()).unwrap();
    let pgl004 = rep
        .hazards
        .iter()
        .find(|h| h.rule_id == "PGL004")
        .expect("expected PGL004");
    let pgl007 = rep
        .hazards
        .iter()
        .find(|h| h.rule_id == "PGL007")
        .expect("expected PGL007");
    assert_eq!(
        pgl004.max_lock,
        PgLockMode::AccessExclusive,
        "PGL004 inside AE compound ALTER must be lifted to AccessExclusive"
    );
    assert!(
        pgl004.rewrites_heap,
        "PGL004 inside rewriting compound ALTER must inherit rewrites_heap = true"
    );
    assert_eq!(pgl007.max_lock, PgLockMode::AccessExclusive);
    assert!(pgl007.rewrites_heap);

    // Without lock_timeout, lifted PGL004 carries AE + lock_timeout_set = false and drives AE blocking sim.
    let no_tmo = "ALTER TABLE orders ADD COLUMN note text, ADD CONSTRAINT fk_u FOREIGN KEY (user_id) REFERENCES users(id);";
    let rep_no_tmo = analyze_sql(
        "lift_notmo.sql",
        no_tmo,
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert_eq!(rep_no_tmo.hazards.len(), 1);
    assert_eq!(rep_no_tmo.hazards[0].rule_id, "PGL004");
    assert_eq!(rep_no_tmo.hazards[0].max_lock, PgLockMode::AccessExclusive);
    assert!(!rep_no_tmo.hazards[0].lock_timeout_set);
    assert!(rep_no_tmo.hazards[0].simulated_blocked_queries > 0);
}

#[test]
fn compound_multi_column_type_change_and_sequential_type_tracking() {
    // 4. Compound multi-column type change (safe widening + rewrite) and sequential narrowing.
    let dir = unique_temp_dir("types");
    let f1 = dir.join("001_init.sql");
    let f2 = dir.join("002_compound.sql");
    let f3 = dir.join("003_seq.sql");
    std::fs::write(
        &f1,
        "CREATE TABLE users (id int, code varchar(32), age int);",
    )
    .unwrap();
    std::fs::write(
        &f2,
        "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ALTER COLUMN code TYPE text, ALTER COLUMN age TYPE bigint; COMMIT;\n",
    )
    .unwrap();
    std::fs::write(
        &f3,
        "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ALTER COLUMN code TYPE varchar(16); COMMIT;\n",
    )
    .unwrap();

    let rep = analyze_migrations(
        &[f1.as_path(), f2.as_path(), f3.as_path()],
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert_eq!(
        rep.hazards.len(),
        2,
        "expected 2 PGL007 hazards: {:?}",
        rep.hazards
    );
    assert_eq!(rep.hazards[0].rule_id, "PGL007");
    assert!(rep.hazards[0].message.contains("age"));
    assert!(rep.hazards[0].rewrites_heap);
    assert_eq!(rep.hazards[1].rule_id, "PGL007");
    assert!(rep.hazards[1].message.contains("code"));
    assert!(rep.hazards[1].rewrites_heap);

    let comp_obs = rep
        .statements
        .iter()
        .find(|s| s.statement_sql.contains("ALTER COLUMN age TYPE bigint"))
        .unwrap();
    assert_eq!(comp_obs.subcmd_locks.len(), 2);
    assert!(!comp_obs.subcmd_locks[0].rewrites_heap);
    assert!(comp_obs.subcmd_locks[1].rewrites_heap);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collapsed_check_and_fk_not_valid_plus_validate_emit_pgl017_with_parseable_recipes() {
    // 5. Collapsed CHECK NOT VALID + VALIDATE CONSTRAINT -> PGL017 (AE)
    let chk = "\
        BEGIN;\n\
        SET LOCAL lock_timeout = '2s';\n\
        ALTER TABLE orders ADD CONSTRAINT chk_pos CHECK (total >= 0) NOT VALID, VALIDATE CONSTRAINT chk_pos;\n\
        COMMIT;\n";
    let r_chk = analyze_sql("chk.sql", chk, PgVersion::V17, TrafficProfile::default()).unwrap();
    assert_eq!(r_chk.hazards.len(), 1, "{:?}", r_chk.hazards);
    assert_eq!(r_chk.hazards[0].rule_id, "PGL017");
    assert_eq!(r_chk.hazards[0].max_lock, PgLockMode::AccessExclusive);
    assert_eq!(r_chk.hazards[0].safe_recipe_sql.len(), 2);
    for step in &r_chk.hazards[0].safe_recipe_sql {
        pg_query::parse(step)
            .unwrap_or_else(|e| panic!("invalid PGL017 CHECK recipe `{step}`: {e}"));
    }

    // Collapsed CHECK (col IS NOT NULL) NOT VALID + VALIDATE + SET NOT NULL must NOT treat constraint as safely pre-validated!
    let chk_nn = "\
        BEGIN;\n\
        SET LOCAL lock_timeout = '2s';\n\
        ALTER TABLE users ADD CONSTRAINT chk_nn CHECK (email IS NOT NULL) NOT VALID, VALIDATE CONSTRAINT chk_nn, ALTER COLUMN email SET NOT NULL;\n\
        COMMIT;\n";
    let r_nn = analyze_sql(
        "chk_nn.sql",
        chk_nn,
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert!(
        r_nn.hazards.iter().any(|h| h.rule_id == "PGL006"),
        "collapsed NOT VALID + VALIDATE must not mark CHECK as safely validated for SET NOT NULL: {:?}",
        r_nn.hazards
    );
    assert!(
        r_nn.hazards.iter().any(|h| h.rule_id == "PGL017"),
        "expected PGL017 alongside PGL006: {:?}",
        r_nn.hazards
    );

    // 6. Collapsed FK NOT VALID + VALIDATE CONSTRAINT -> PGL017 (SRE)
    let fk = "\
        BEGIN;\n\
        SET LOCAL lock_timeout = '2s';\n\
        ALTER TABLE orders ADD CONSTRAINT fk_u FOREIGN KEY (user_id) REFERENCES users(id) NOT VALID, VALIDATE CONSTRAINT fk_u;\n\
        COMMIT;\n";
    let r_fk = analyze_sql("fk.sql", fk, PgVersion::V17, TrafficProfile::default()).unwrap();
    assert_eq!(r_fk.hazards.len(), 1, "{:?}", r_fk.hazards);
    assert_eq!(r_fk.hazards[0].rule_id, "PGL017");
    assert_eq!(r_fk.hazards[0].max_lock, PgLockMode::ShareRowExclusive);
    assert_eq!(r_fk.hazards[0].safe_recipe_sql.len(), 2);
    for step in &r_fk.hazards[0].safe_recipe_sql {
        pg_query::parse(step).unwrap_or_else(|e| panic!("invalid PGL017 FK recipe `{step}`: {e}"));
    }
}

#[test]
fn same_tx_split_validate_and_compound_validate_with_sibling_emit_pgl017() {
    // 7a. Same-tx split statements: ADD CONSTRAINT ... NOT VALID; VALIDATE CONSTRAINT ...; -> PGL017 (AE)
    let same_tx_nv = "\
        BEGIN;\n\
        SET LOCAL lock_timeout = '2s';\n\
        ALTER TABLE orders ADD CONSTRAINT chk_pos CHECK (total >= 0) NOT VALID;\n\
        ALTER TABLE orders VALIDATE CONSTRAINT chk_pos;\n\
        COMMIT;\n";
    let r_nv = analyze_sql(
        "stx_nv.sql",
        same_tx_nv,
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert_eq!(r_nv.hazards.len(), 1, "{:?}", r_nv.hazards);
    assert_eq!(r_nv.hazards[0].rule_id, "PGL017");
    assert_eq!(r_nv.hazards[0].max_lock, PgLockMode::AccessExclusive);

    // 7b. Same-tx ADD COLUMN + VALIDATE CONSTRAINT existing_chk -> PGL017 (AE)
    let same_tx_col = "\
        BEGIN;\n\
        SET LOCAL lock_timeout = '2s';\n\
        ALTER TABLE orders ADD COLUMN note text;\n\
        ALTER TABLE orders VALIDATE CONSTRAINT existing_chk;\n\
        COMMIT;\n";
    let r_col = analyze_sql(
        "stx_col.sql",
        same_tx_col,
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert_eq!(r_col.hazards.len(), 1, "{:?}", r_col.hazards);
    assert_eq!(r_col.hazards[0].rule_id, "PGL017");
    assert_eq!(r_col.hazards[0].max_lock, PgLockMode::AccessExclusive);

    // 9. Compound VALIDATE CONSTRAINT + ADD COLUMN (in either order!) -> PGL017 (AE)
    for (name, sql) in [
        (
            "val_then_add",
            "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE orders VALIDATE CONSTRAINT existing_chk, ADD COLUMN x text; COMMIT;",
        ),
        (
            "add_then_val",
            "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE orders ADD COLUMN x text, VALIDATE CONSTRAINT existing_chk; COMMIT;",
        ),
    ] {
        let rep = analyze_sql(
            &format!("{name}.sql"),
            sql,
            PgVersion::V17,
            TrafficProfile::default(),
        )
        .unwrap();
        assert_eq!(rep.hazards.len(), 1, "`{name}`: {:?}", rep.hazards);
        assert_eq!(rep.hazards[0].rule_id, "PGL017");
        assert_eq!(rep.hazards[0].max_lock, PgLockMode::AccessExclusive);
        for step in &rep.hazards[0].safe_recipe_sql {
            pg_query::parse(step).unwrap_or_else(|e| panic!("`{name}` invalid recipe `{step}`: {e}"));
        }
    }
}

#[test]
fn true_two_step_across_committed_tx_boundary_is_safe_for_check_and_fk() {
    // 8. True two-step across committed tx boundary -> 0 hazards for both CHECK (+ SET NOT NULL) and FK!
    let sql = "\
        BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD CONSTRAINT chk_nn CHECK (email IS NOT NULL) NOT VALID; COMMIT;\n\
        ALTER TABLE users VALIDATE CONSTRAINT chk_nn;\n\
        BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ALTER COLUMN email SET NOT NULL; ALTER TABLE users DROP CONSTRAINT chk_nn; COMMIT;\n\
        BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE orders ADD CONSTRAINT fk_u FOREIGN KEY (user_id) REFERENCES users(id) NOT VALID; COMMIT;\n\
        ALTER TABLE orders VALIDATE CONSTRAINT fk_u;\n";
    let rep = analyze_sql(
        "safe_2step.sql",
        sql,
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert!(
        rep.hazards.is_empty(),
        "two-step across committed tx boundaries must emit 0 hazards: {:?}",
        rep.hazards
    );
}

#[test]
fn trigger_user_all_detach_finalize_reloptions_and_pg17_set_expression_locks() {
    // 10a. DISABLE TRIGGER USER / ENABLE TRIGGER ALL -> ShareRowExclusive (not AccessExclusive)
    let trig = "\
        BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users DISABLE TRIGGER USER; COMMIT;\n\
        BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ENABLE TRIGGER ALL; COMMIT;\n";
    let r_trig = analyze_sql("trig.sql", trig, PgVersion::V17, TrafficProfile::default()).unwrap();
    assert!(r_trig.hazards.is_empty(), "{:?}", r_trig.hazards);
    let trig_obs: Vec<_> = r_trig
        .statements
        .iter()
        .filter(|s| s.statement_sql.starts_with("ALTER TABLE"))
        .collect();
    assert_eq!(trig_obs.len(), 2);
    assert_eq!(trig_obs[0].max_lock, Some(PgLockMode::ShareRowExclusive));
    assert_eq!(trig_obs[1].max_lock, Some(PgLockMode::ShareRowExclusive));

    // 10b. DETACH PARTITION ... FINALIZE -> ShareUpdateExclusive, 0 hazards (even without lock_timeout)
    let fin = "ALTER TABLE events DETACH PARTITION events_2025 FINALIZE;";
    let r_fin = analyze_sql("fin.sql", fin, PgVersion::V17, TrafficProfile::default()).unwrap();
    assert!(
        r_fin.hazards.is_empty(),
        "DETACH PARTITION ... FINALIZE must not emit PGL008: {:?}",
        r_fin.hazards
    );
    assert_eq!(
        r_fin.statements[0].max_lock,
        Some(PgLockMode::ShareUpdateExclusive)
    );

    // 10c. PG 17 ALTER COLUMN ... SET EXPRESSION AS (...) -> AccessExclusive + rewrites_heap = true
    let set_expr = "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ALTER COLUMN full_n SET EXPRESSION AS (first_n || '_' || last_n); COMMIT;";
    let r_expr = analyze_sql(
        "set_expr.sql",
        set_expr,
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    let expr_obs = r_expr
        .statements
        .iter()
        .find(|s| s.statement_sql.starts_with("ALTER TABLE"))
        .unwrap();
    assert_eq!(expr_obs.max_lock, Some(PgLockMode::AccessExclusive));
    assert!(
        expr_obs.rewrites_heap,
        "PG 17 SET EXPRESSION AS must report rewrites_heap = true"
    );

    // 10d. Reloptions: autovacuum/fillfactor -> SUE (0 hazards); unknown reloption -> conservative AE (PGL008 without timeout)
    let rel_safe =
        "ALTER TABLE users SET (fillfactor = 80, autovacuum_vacuum_scale_factor = 0.05);";
    let r_rel_safe = analyze_sql(
        "rel_safe.sql",
        rel_safe,
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert!(r_rel_safe.hazards.is_empty(), "{:?}", r_rel_safe.hazards);
    assert_eq!(
        r_rel_safe.statements[0].max_lock,
        Some(PgLockMode::ShareUpdateExclusive)
    );

    let rel_unk = "ALTER TABLE users SET (user_catalog_table = true);";
    let r_rel_unk = analyze_sql(
        "rel_unk.sql",
        rel_unk,
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert_eq!(r_rel_unk.hazards.len(), 1);
    assert_eq!(r_rel_unk.hazards[0].rule_id, "PGL008");
    assert_eq!(r_rel_unk.hazards[0].max_lock, PgLockMode::AccessExclusive);
}

#[test]
fn detach_partition_concurrently_with_sibling_fails_parse_with_exit_2() {
    // 11. Parser boundary regression: PostgreSQL grammar rejects partition detach + comma sibling action.
    let bad_sql = "ALTER TABLE events DETACH PARTITION events_2025 CONCURRENTLY, ADD COLUMN x int;";
    let err = analyze_sql(
        "bad_detach.sql",
        bad_sql,
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .expect_err("compound DETACH PARTITION CONCURRENTLY + sibling must fail parse");
    assert!(matches!(err, LintError::Parse { .. }), "got {err:?}");

    let dir = unique_temp_dir("detach_parse");
    let f = dir.join("001_bad.sql");
    std::fs::write(&f, bad_sql).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_pg-lock-lint"))
        .args(["check", f.to_str().unwrap(), "--pg", "17"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "parse error must exit 2");
    let _ = std::fs::remove_dir_all(&dir);
}
