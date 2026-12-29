mod common;

use common::pg_probe::{
    concurrent_probe_setup_sql, open_concurrent_probe_tx, poll_lock, query_relfilenode,
    query_strongest_lock, reset_and_seed, snapshot_rel,
};
use common::{ExecMode, LiveCase, LIVE_BASELINE_SCHEMA, LIVE_CASES_60};
use pg_lock_lint::{analyze_migrations, PgLockMode, PgVersion, TrafficProfile};
use postgres::{error::SqlState, Client, NoTls};
use std::sync::{mpsc, Mutex};
use std::time::Duration;

static LIVE_PG_TEST_MUTEX: Mutex<()> = Mutex::new(());

#[test]
fn release_package_has_svg_plates_readme_and_local_verification() {
    assert_eq!(LIVE_CASES_60.len(), 60);
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));

    let light_svg = std::fs::read_to_string(root.join("assets/pg-lock-lint-plate.svg"))
        .expect("assets/pg-lock-lint-plate.svg must exist");
    assert!(light_svg.contains("#EDEBE6") && light_svg.contains("#1B1B22"));
    assert!(light_svg.contains("#1F3FA8") && light_svg.contains("#D8432A"));

    let dark_svg = std::fs::read_to_string(root.join("assets/pg-lock-lint-plate-dark.svg"))
        .expect("assets/pg-lock-lint-plate-dark.svg must exist");
    assert!(
        dark_svg.contains("#0A1834")
            && dark_svg.contains("#E9E6DD")
            && dark_svg.contains("#EE5C40")
    );

    let readme = std::fs::read_to_string(root.join("README.md")).expect("README.md must exist");
    assert!(readme.contains("<picture>") && readme.contains("pg-lock-lint-plate-dark.svg"));
    assert!(readme.contains("pg-lock-lint-plate.svg"));
    assert!(readme.contains("Asia/Kolkata"));
    match LIVE_CASES_60[35].mode {
        ExecMode::Tx { in_tx_pre, .. } => {
            assert_eq!(
                in_tx_pre,
                "SET LOCAL lock_timeout = '2s'; SET LOCAL timezone = 'Asia/Kolkata';"
            );
        }
        _ => panic!("expected ExecMode::Tx on fixture 36"),
    }

    assert!(
        !root.join(".github/workflows").exists(),
        ".github/workflows should not be present (CI is local)"
    );
    assert!(root.join("scripts/verify.sh").is_file());
    assert!(root.join("scripts/security.sh").is_file());
    for ver in ["14.25", "15.20", "16.16", "17.12"] {
        assert!(
            readme.contains(ver),
            "README missing Postgres {ver} matrix result"
        );
    }
    assert!(readme.contains("live_pg_locks_matrix"));
}

#[test]
fn concurrent_probe_sql_uses_repeatable_read_and_relation_read() {
    let sql = concurrent_probe_setup_sql("users");
    assert!(
        sql.starts_with("BEGIN ISOLATION LEVEL REPEATABLE READ;"),
        "expected REPEATABLE READ isolation to pin backend_xmin while idle: {sql}"
    );
    assert!(
        sql.contains("SELECT count(*) FROM users;"),
        "expected relation read to hold AccessShareLock for DROP INDEX CONCURRENTLY: {sql}"
    );
    assert!(
        !sql.contains("sentinel_tx"),
        "probe must not depend on sentinel_tx write: {sql}"
    );
}

#[test]
#[ignore]
fn concurrent_probe_pins_backend_xmin_while_idle_and_survives_10_iterations() {
    let _live_guard = LIVE_PG_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let db_url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://postgres:testpassword@127.0.0.1:5432/postgres".to_string());
    let mut client_a = Client::connect(&db_url, NoTls).expect("connect client_a");
    let mut client_b = Client::connect(&db_url, NoTls).expect("connect client_b");
    let pid_a: i32 = client_a
        .query_one("SELECT pg_backend_pid()", &[])
        .unwrap()
        .get(0);

    reset_and_seed(&mut client_a);
    open_concurrent_probe_tx(&mut client_a, "users");

    let row = client_b
        .query_one(
            "SELECT state, backend_xmin::text FROM pg_stat_activity WHERE pid = $1",
            &[&pid_a],
        )
        .unwrap();
    let state: String = row.get(0);
    let backend_xmin: Option<String> = row.get(1);
    client_a.batch_execute("COMMIT;").unwrap();

    assert_eq!(state, "idle in transaction");
    assert!(
        backend_xmin.is_some(),
        "REPEATABLE READ probe must pin non-NULL backend_xmin while idle in transaction"
    );

    let concurrent_cases: Vec<&LiveCase> = LIVE_CASES_60
        .iter()
        .filter(|c| matches!(c.mode, ExecMode::ConcurrentSnapshot { .. }))
        .collect();
    assert_eq!(
        concurrent_cases.len(),
        4,
        "expected 4 ExecMode::ConcurrentSnapshot cases (IDs 3, 4, 9, 55)"
    );

    for iter in 1..=10 {
        for case in &concurrent_cases {
            run_live_case(
                &mut client_a,
                &db_url,
                case,
                PgLockMode::ShareUpdateExclusive,
                false,
            );
        }
        println!("concurrent_probe iteration {iter}/10 passed (4/4 CONCURRENTLY cases)");
    }
}

#[test]
#[ignore]
fn live_pg_locks_and_relfilenode_match_all_60_ddl_cases() {
    let _live_guard = LIVE_PG_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let db_url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://postgres:testpassword@127.0.0.1:5432/postgres".to_string());
    let mut client = Client::connect(&db_url, NoTls).expect("connect DATABASE_URL");
    let server_ver: String = client.query_one("SHOW server_version", &[]).unwrap().get(0);
    let ver_num: i32 = client
        .query_one("SHOW server_version_num", &[])
        .unwrap()
        .get::<_, String>(0)
        .parse()
        .unwrap();
    let pg_ver = match ver_num / 10_000 {
        14 => PgVersion::V14,
        15 => PgVersion::V15,
        16 => PgVersion::V16,
        _ => PgVersion::V17,
    };
    println!("=== Live PostgreSQL {server_ver} ({pg_ver:?}) empirical 60-DDL matrix ===");

    // Regression: naive BEGIN rejects CONCURRENTLY with SQLSTATE 25001,
    // while our 2-session REPEATABLE READ snapshot-pinning (backend_xmin) + AccessShareLock probe
    // captures granted ShareUpdateExclusiveLock across CREATE/DROP/REINDEX CONCURRENTLY.
    reset_and_seed(&mut client);
    client.batch_execute("BEGIN;").unwrap();
    let naive_err = client
        .batch_execute("CREATE INDEX CONCURRENTLY idx_naive ON users(email);")
        .expect_err("CONCURRENTLY inside BEGIN must fail with 25001");
    assert_eq!(naive_err.code(), Some(&SqlState::ACTIVE_SQL_TRANSACTION));
    client.batch_execute("ROLLBACK;").unwrap();

    let tmp_dir = std::env::temp_dir().join(format!("pgl_live_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let schema_path = tmp_dir.join("000_schema.sql");
    let case_path = tmp_dir.join("001_case.sql");
    std::fs::write(&schema_path, LIVE_BASELINE_SCHEMA).unwrap();

    let mut matched = 0usize;
    for case in &LIVE_CASES_60 {
        std::fs::write(&case_path, case.lint_sql).unwrap();
        let rep = analyze_migrations(
            &[schema_path.as_path(), case_path.as_path()],
            pg_ver,
            TrafficProfile::default(),
        )
        .unwrap_or_else(|e| panic!("case {} static parse failed: {e}", case.id));

        let (pred_lock, pred_rewrite) = match case.expected_rule {
            Some(rule) => {
                assert_eq!(rep.hazards[0].rule_id, rule, "case {} rule", case.id);
                (rep.hazards[0].max_lock, rep.hazards[0].rewrites_heap)
            }
            None => {
                assert!(rep.hazards.is_empty(), "case {} unexpected hazard", case.id);
                let obs = rep
                    .statements
                    .iter()
                    .rfind(|s| s.max_lock.is_some())
                    .unwrap();
                (obs.max_lock.unwrap(), obs.rewrites_heap)
            }
        };
        assert_eq!(
            (pred_lock, pred_rewrite),
            (case.expected_lock, case.rewrites_heap)
        );

        run_live_case(&mut client, &db_url, case, pred_lock, pred_rewrite);
        matched += 1;
    }
    let _ = std::fs::remove_dir_all(&tmp_dir);
    println!("=== Verified {matched}/60 DDL lock & relfilenode predictions on PG {server_ver} (0 discrepancies) ===");
    assert_eq!(matched, 60);
}

fn run_live_case(
    client: &mut Client,
    db_url: &str,
    case: &LiveCase,
    pred_lock: PgLockMode,
    pred_rewrite: bool,
) {
    reset_and_seed(client);
    match case.mode {
        ExecMode::Tx {
            pre_sql,
            in_tx_pre,
            probe_sql,
        } => {
            if !pre_sql.is_empty() {
                client
                    .batch_execute(pre_sql)
                    .unwrap_or_else(|e| panic!("case {} pre: {e}", case.id));
            }
            let (oid, is_heap, before_node, watched_oids) = snapshot_rel(client, case.inspect_rel);
            client.batch_execute("BEGIN;").unwrap();
            if !in_tx_pre.is_empty() {
                client
                    .batch_execute(in_tx_pre)
                    .unwrap_or_else(|e| panic!("case {} tx_pre: {e}", case.id));
            }
            client
                .batch_execute(probe_sql)
                .unwrap_or_else(|e| panic!("case {} probe: {e}", case.id));
            let live_lock =
                query_strongest_lock(client, None, &watched_oids, true).unwrap_or_else(|| {
                    panic!("case {} granted no lock on {}", case.id, case.inspect_rel)
                });
            let after_node = query_relfilenode(client, oid);
            client.batch_execute("ROLLBACK;").unwrap();
            let live_rewrite = is_heap && after_node.is_some_and(|a| a != before_node);
            assert_eq!(live_lock, pred_lock, "case {} live lock mismatch", case.id);
            assert_eq!(
                live_rewrite, pred_rewrite,
                "case {} live relfilenode mismatch",
                case.id
            );
        }
        ExecMode::ConcurrentSnapshot { probe_sql } => {
            let (oid, _, before_node, watched_oids) = snapshot_rel(client, case.inspect_rel);
            open_concurrent_probe_tx(client, case.inspect_rel);
            let (tx, rx) = mpsc::channel();
            let (url, sql) = (db_url.to_string(), probe_sql.to_string());
            let handle = std::thread::spawn(move || {
                let mut cb = Client::connect(&url, NoTls).unwrap();
                let pid: i32 = cb.query_one("SELECT pg_backend_pid()", &[]).unwrap().get(0);
                tx.send(pid).unwrap();
                cb.batch_execute(&sql)
            });
            let pid_b = rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let live_lock = poll_lock(client, pid_b, &watched_oids, true, case.id);
            client.batch_execute("COMMIT;").unwrap();
            handle
                .join()
                .unwrap()
                .unwrap_or_else(|e| panic!("case {} concurrent err: {e}", case.id));
            let after_node = query_relfilenode(client, oid).unwrap();
            assert_eq!(
                live_lock, pred_lock,
                "case {} concurrent lock mismatch",
                case.id
            );
            assert_eq!(
                after_node != before_node,
                pred_rewrite,
                "case {} concurrent rewrite",
                case.id
            );
        }
        ExecMode::VacuumProbe { probe_sql } => {
            let (oid, _, before_node, watched_oids) = snapshot_rel(client, case.inspect_rel);
            client
                .batch_execute(&format!(
                    "BEGIN; LOCK TABLE {} IN SHARE UPDATE EXCLUSIVE MODE;",
                    case.inspect_rel
                ))
                .unwrap();
            let (tx, rx) = mpsc::channel();
            let (url, sql) = (db_url.to_string(), probe_sql.to_string());
            let handle = std::thread::spawn(move || {
                let mut cb = Client::connect(&url, NoTls).unwrap();
                let pid: i32 = cb.query_one("SELECT pg_backend_pid()", &[]).unwrap().get(0);
                tx.send(pid).unwrap();
                cb.batch_execute(&sql)
            });
            let pid_b = rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let live_lock = poll_lock(client, pid_b, &watched_oids, false, case.id);
            client.batch_execute("ROLLBACK;").unwrap();
            handle
                .join()
                .unwrap()
                .unwrap_or_else(|e| panic!("case {} vacuum err: {e}", case.id));
            let after_node = query_relfilenode(client, oid).unwrap();
            assert_eq!(
                live_lock, pred_lock,
                "case {} vacuum lock mismatch",
                case.id
            );
            assert_eq!(
                after_node != before_node,
                pred_rewrite,
                "case {} vacuum rewrite",
                case.id
            );
        }
        ExecMode::TxIllegalConcurrent { tx_sql } => {
            client.batch_execute("BEGIN;").unwrap();
            let err = client
                .batch_execute(tx_sql)
                .expect_err("CONCURRENTLY in tx must fail");
            assert_eq!(
                err.code(),
                Some(&SqlState::ACTIVE_SQL_TRANSACTION),
                "case {}",
                case.id
            );
            client.batch_execute("ROLLBACK;").unwrap();
        }
    }
}
