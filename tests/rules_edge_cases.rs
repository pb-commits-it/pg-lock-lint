use pg_lock_lint::{analyze_migrations, analyze_sql, PgVersion, TrafficProfile};

#[test]
fn recipe_quoting_blocks_injection_and_preserves_data_and_semantics() {
    let inj = "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE \"Users; DROP TABLE accounts; --\" ALTER COLUMN \"Email\" SET NOT NULL; COMMIT;";
    let rep = analyze_sql("inj.sql", inj, PgVersion::V17, TrafficProfile::default()).unwrap();
    assert_eq!(rep.hazards.len(), 1);
    assert_eq!(rep.hazards[0].rule_id, "PGL006");
    for step in &rep.hazards[0].safe_recipe_sql {
        let parsed = pg_query::parse(step).expect("quoted recipe must parse safely");
        assert!(
            step.contains("\"Users; DROP TABLE accounts; --\""),
            "table identifier must remain safely quoted: {step}"
        );
        for raw in &parsed.protobuf.stmts {
            assert!(
                !matches!(
                    raw.stmt.as_ref().and_then(|s| s.node.as_ref()),
                    Some(pg_query::protobuf::node::Node::DropStmt(_))
                ),
                "DropStmt injected into recipe AST: {step}"
            );
        }
    }

    // PGL007 backfill copies old column data (never `SET col_v2 = NULL`) and renames
    let cast_sql = "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ALTER COLUMN age TYPE bigint; COMMIT;";
    let r_cast = analyze_sql(
        "cast.sql",
        cast_sql,
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert_eq!(r_cast.hazards[0].rule_id, "PGL007");
    let joined = r_cast.hazards[0].safe_recipe_sql.join("\n");
    assert!(
        joined.contains("age::bigint"),
        "backfill must cast old `age` column: {joined}"
    );
    assert!(
        !joined.contains("= NULL"),
        "backfill must never wipe data to NULL: {joined}"
    );
    assert!(
        joined.contains("CREATE TRIGGER") && joined.contains("DROP TRIGGER"),
        "expand/contract must install and drop dual-write sync trigger: {joined}"
    );
    assert!(
        joined.contains("IS DISTINCT FROM (age::bigint)"),
        "backfill must avoid infinite NULL loop via IS DISTINCT FROM: {joined}"
    );
    assert!(
        joined.contains("RENAME COLUMN"),
        "expand/contract must include swap step: {joined}"
    );

    // Reserved & type_func_name keywords (`"current_user"`, `"current_date"`, `"left"`) and schema-qualified types
    let kw_sql = "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE \"current_date\" ALTER COLUMN \"current_user\" TYPE app_schema.user_code; COMMIT;\n\
                  BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE \"current_date\" ALTER COLUMN \"left\" SET NOT NULL; COMMIT;";
    let r_kw = analyze_sql("kw.sql", kw_sql, PgVersion::V17, TrafficProfile::default()).unwrap();
    assert_eq!(r_kw.hazards.len(), 2);
    let kw_cast = r_kw.hazards[0].safe_recipe_sql.join("\n");
    assert!(
        kw_cast.contains("\"current_user\"::app_schema.user_code"),
        "{kw_cast}"
    );
    for h in &r_kw.hazards {
        for step in &h.safe_recipe_sql {
            pg_query::parse(step)
                .unwrap_or_else(|e| panic!("keyword recipe failed to parse `{step}`: {e}"));
        }
    }

    // Unknown old column type -> conservatively flags PGL007 rewrite even for `text`
    let unk = "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE unseen ALTER COLUMN age TYPE text; COMMIT;";
    let r_unk = analyze_sql("unk.sql", unk, PgVersion::V17, TrafficProfile::default()).unwrap();
    assert_eq!(r_unk.hazards.len(), 1);
    assert_eq!(r_unk.hazards[0].rule_id, "PGL007");
    assert!(r_unk.hazards[0].rewrites_heap);

    // Multi-table TRUNCATE covers all tables; CASCADE emits no destructive placeholder recipe
    let tr = analyze_sql(
        "tr.sql",
        "TRUNCATE a, b;",
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    let tr_sql = tr.hazards[0].safe_recipe_sql.join("\n");
    assert!(tr_sql.contains("DELETE FROM a ") && tr_sql.contains("DELETE FROM b "));
    let tr_cas = analyze_sql(
        "trc.sql",
        "TRUNCATE a CASCADE;",
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert!(tr_cas.hazards[0].safe_recipe_sql.is_empty());
}

#[test]
fn inline_constraints_serial_unknown_fn_and_partition_checks() {
    // serial & user-defined function trigger PGL003
    let ser = "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD COLUMN seq_id bigserial; COMMIT;";
    assert_eq!(
        analyze_sql("ser.sql", ser, PgVersion::V17, TrafficProfile::default())
            .unwrap()
            .hazards[0]
            .rule_id,
        "PGL003"
    );
    let udf = "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD COLUMN tok text DEFAULT custom_token_fn(); COMMIT;";
    let r_udf = analyze_sql("udf.sql", udf, PgVersion::V17, TrafficProfile::default()).unwrap();
    assert_eq!(r_udf.hazards[0].rule_id, "PGL003");
    let udf_steps = r_udf.hazards[0].safe_recipe_sql.join("\n");
    assert!(udf_steps.contains("UPDATE users SET tok = custom_token_fn()"));

    // Inline CHECK, FK, UNIQUE, and NOT NULL without default on ADD COLUMN
    let chk = "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD COLUMN score int DEFAULT 0 CHECK (score >= 0); COMMIT;";
    assert_eq!(
        analyze_sql("chk.sql", chk, PgVersion::V17, TrafficProfile::default())
            .unwrap()
            .hazards[0]
            .rule_id,
        "PGL005"
    );
    let fk = "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE orders ADD COLUMN acct_id int REFERENCES accounts(id); COMMIT;";
    assert_eq!(
        analyze_sql("fk.sql", fk, PgVersion::V17, TrafficProfile::default())
            .unwrap()
            .hazards[0]
            .rule_id,
        "PGL004"
    );
    let uq = "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD COLUMN handle text UNIQUE; COMMIT;";
    assert_eq!(
        analyze_sql("uq.sql", uq, PgVersion::V17, TrafficProfile::default())
            .unwrap()
            .hazards[0]
            .rule_id,
        "PGL009"
    );
    let nn = "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD COLUMN req_col text NOT NULL; COMMIT;";
    assert_eq!(
        analyze_sql("nn.sql", nn, PgVersion::V17, TrafficProfile::default())
            .unwrap()
            .hazards[0]
            .rule_id,
        "PGL006"
    );

    // PGL003 multi-subcommand preserves sibling subcommands + NOT NULL
    let multi = "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD COLUMN r float8 NOT NULL DEFAULT random(), DROP COLUMN old_c; COMMIT;";
    let r_multi = analyze_sql("m.sql", multi, PgVersion::V17, TrafficProfile::default()).unwrap();
    let m_sql = r_multi.hazards[0].safe_recipe_sql.join("\n");
    assert!(
        m_sql.contains("DROP old_c") && m_sql.contains("SET NOT NULL"),
        "{m_sql}"
    );

    // Unrelated CHECK on child partition must NOT silence PGL013
    let dir = std::env::temp_dir().join(format!("pg_lock_lint_part_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("001_base.sql"),
        "CREATE TABLE ev (id int, ts date) PARTITION BY RANGE (ts); CREATE TABLE ev_p1 (id int, ts date);",
    ).unwrap();
    std::fs::write(
        dir.join("002_bad_attach.sql"),
        "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE ev_p1 ADD CONSTRAINT c_id CHECK (id > 0) NOT VALID; COMMIT;\n\
         ALTER TABLE ev_p1 VALIDATE CONSTRAINT c_id;\n\
         BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE ev ATTACH PARTITION ev_p1 FOR VALUES FROM ('2026-01-01') TO ('2027-01-01'); COMMIT;",
    ).unwrap();
    let rep_part =
        analyze_migrations(&[dir.as_path()], PgVersion::V17, TrafficProfile::default()).unwrap();
    assert!(rep_part.hazards.iter().any(|h| h.rule_id == "PGL013"));
    let p_recipe = rep_part
        .hazards
        .iter()
        .find(|h| h.rule_id == "PGL013")
        .unwrap()
        .safe_recipe_sql
        .join("\n");
    assert!(
        p_recipe.contains("ts >= '2026-01-01'") && p_recipe.contains("ts < '2027-01-01'"),
        "{p_recipe}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn loader_enforces_size_limit_skips_symlink_loops_and_scopes_alembic() {
    let dir = std::env::temp_dir().join(format!("pg_lock_lint_ldr_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("goose")).unwrap();
    std::fs::create_dir_all(dir.join("sqlx")).unwrap();
    std::fs::create_dir_all(dir.join("prisma/migrations/01_init")).unwrap();
    std::fs::create_dir_all(dir.join("alembic")).unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&dir, dir.join("goose/loop_self")).unwrap();
        std::os::unix::fs::symlink(
            "/nonexistent_pg_lock_lint_target",
            dir.join("goose/broken.sql"),
        )
        .unwrap();
    }

    std::fs::write(
        dir.join("goose/001.sql"),
        "-- +goose Up\nCREATE INDEX CONCURRENTLY idx_g ON users(email);\n-- +goose Down\nDROP TABLE users;\n",
    ).unwrap();
    std::fs::write(
        dir.join("sqlx/001.up.sql"),
        "-- no-transaction\nCREATE INDEX CONCURRENTLY idx_s ON users(email);\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("prisma/migrations/01_init/migration.sql"),
        "CREATE INDEX CONCURRENTLY idx_p ON users(email);\n",
    )
    .unwrap();
    // Alembic: CONCURRENTLY inside autocommit_block is safe, but CONCURRENTLY after dedent is inside tx -> PGL001!
    std::fs::write(
        dir.join("alembic/rev1.py"),
        "def upgrade():\n    with op.get_context().autocommit_block():\n        op.execute(\"CREATE INDEX CONCURRENTLY idx_ok ON users(email)\")\n    op.execute(\"CREATE INDEX CONCURRENTLY idx_bad ON users(code)\")\n",
    ).unwrap();

    let g_rep = analyze_migrations(
        &[dir.join("goose").as_path()],
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert_eq!(g_rep.hazards.len(), 1);
    assert_eq!(g_rep.hazards[0].rule_id, "PGL001");

    let s_rep = analyze_migrations(
        &[dir.join("sqlx").as_path()],
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert!(s_rep.hazards.is_empty());

    let p_rep = analyze_migrations(
        &[dir.join("prisma").as_path()],
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert_eq!(p_rep.hazards.len(), 1);

    let a_rep = analyze_migrations(
        &[dir.join("alembic").as_path()],
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert_eq!(a_rep.hazards.len(), 1);
    assert!(a_rep.hazards[0].statement_sql.contains("idx_bad"));

    // Oversized >16 MiB file rejected via metadata without OOM, and sibling valid file still analyzed!
    let big_dir = dir.join("big");
    std::fs::create_dir_all(&big_dir).unwrap();
    let f = std::fs::File::create(big_dir.join("001_huge.sql")).unwrap();
    f.set_len(17 * 1024 * 1024).unwrap();
    std::fs::write(big_dir.join("002_valid.sql"), "TRUNCATE TABLE users;\n").unwrap();
    let b_rep = analyze_migrations(
        &[big_dir.as_path()],
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert_eq!(b_rep.hazards.len(), 1);
    assert_eq!(b_rep.hazards[0].rule_id, "PGL014");
    assert_eq!(b_rep.parse_errors.len(), 1);

    // Session SET rolled back inside BEGIN..ROLLBACK, and SET LOCAL TO DEFAULT overrides session SET
    let rb = "BEGIN; SET lock_timeout = '2s'; ROLLBACK; ALTER TABLE users DROP COLUMN legacy;";
    let rb_rep = analyze_sql("rb.sql", rb, PgVersion::V17, TrafficProfile::default()).unwrap();
    assert_eq!(rb_rep.hazards[0].rule_id, "PGL008");

    let ov = "SET lock_timeout = '2s'; BEGIN; SET LOCAL lock_timeout TO DEFAULT; ALTER TABLE users DROP COLUMN legacy; COMMIT;";
    let ov_rep = analyze_sql("ov.sql", ov, PgVersion::V17, TrafficProfile::default()).unwrap();
    assert_eq!(ov_rep.hazards[0].rule_id, "PGL008");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn alembic_skipped_op_helpers_emit_nonfatal_warnings_in_report() {
    let dir = std::env::temp_dir().join(format!("pg_lock_lint_alembic_api_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let rev_helpers = dir.join("rev_helpers.py");
    std::fs::write(
        &rev_helpers,
        "def upgrade():\n    # op.drop_table(\"ignored_comment\")\n    op.add_column(\"users\", sa.Column(\"x\", sa.Text()))\n    op.create_index(\"ix_u\", \"users\", [\"email\"])\n    with op.batch_alter_table(\"users\") as batch_op:\n        batch_op.alter_column(\"email\")\n\ndef downgrade():\n    op.drop_index(\"ix_u\", \"users\")\n",
    )
    .unwrap();
    let rep = analyze_migrations(
        &[rev_helpers.as_path()],
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert!(rep.parse_errors.is_empty());
    assert!(rep.hazards.is_empty());
    assert!(rep.statements.is_empty());
    assert_eq!(rep.warnings.len(), 3, "{:?}", rep.warnings);
    assert!(rep.warnings[0].message.contains("line 3:"));
    assert!(rep.warnings[0].message.contains("op.add_column"));
    assert!(rep.warnings[1].message.contains("line 4:"));
    assert!(rep.warnings[1].message.contains("op.create_index"));
    assert!(rep.warnings[2].message.contains("line 5:"));
    assert!(rep.warnings[2].message.contains("op.batch_alter_table"));
    assert!(rep.warnings[0].message.contains("alembic upgrade --sql"));

    let rev_mixed = dir.join("rev_mixed.py");
    std::fs::write(
        &rev_mixed,
        "def upgrade():\n    op.execute(sa.text(\"CREATE INDEX idx_bad ON users(email)\"))\n    op.add_column(\"users\", sa.Column(\"y\", sa.Text()))\n",
    )
    .unwrap();
    let rep_mixed = analyze_migrations(
        &[rev_mixed.as_path()],
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert!(rep_mixed.parse_errors.is_empty());
    assert_eq!(rep_mixed.hazards.len(), 1);
    assert_eq!(rep_mixed.hazards[0].rule_id, "PGL001");
    assert_eq!(rep_mixed.warnings.len(), 1);
    assert!(rep_mixed.warnings[0].message.contains("op.add_column"));

    let rev_non_mig = dir.join("helper.py");
    std::fs::write(
        &rev_non_mig,
        "def make_helper():\n    op.add_column(\"users\", sa.Column(\"z\", sa.Text()))\n",
    )
    .unwrap();
    let rep_non = analyze_migrations(
        &[rev_non_mig.as_path()],
        PgVersion::V17,
        TrafficProfile::default(),
    )
    .unwrap();
    assert!(rep_non.warnings.is_empty());
    assert!(rep_non.statements.is_empty());
    assert!(rep_non.hazards.is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}
