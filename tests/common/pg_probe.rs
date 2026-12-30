use pg_lock_lint::PgLockMode;
use postgres::Client;
use std::time::{Duration, Instant};

pub fn reset_and_seed(client: &mut Client) {
    client
        .batch_execute(
            "RESET ALL; DROP SCHEMA IF EXISTS public CASCADE; CREATE SCHEMA public;
             CREATE SEQUENCE u_seq;
             CREATE TABLE users (id int, email text, code varchar(32), age int, payload text, first_n text, last_n text, legacy_flag boolean);
             INSERT INTO users VALUES (1, 'a@b.c', 'abc', 30, '{\"k\":1}', 'Ada', 'Lovelace', false);
             CREATE UNIQUE INDEX idx_users_id_uq ON users (id);
             CREATE INDEX idx_u_seed ON users (code);
             CREATE UNIQUE INDEX idx_u_em_seed ON users (email);
             CREATE TABLE orders (id int, user_id int, total numeric(10,2));
             INSERT INTO orders VALUES (1, 1, 19.95);
             CREATE TABLE net_acl (id int, cidr_block cidr);
             INSERT INTO net_acl VALUES (1, '198.51.100.0/24');
             CREATE TABLE invoices (id int, amount numeric(10,2));
             INSERT INTO invoices VALUES (1, 42.50);
             CREATE TABLE events (id int, ts timestamp, part_day date) PARTITION BY RANGE (part_day);
             CREATE TABLE events_2025 PARTITION OF events FOR VALUES FROM ('2025-01-01') TO ('2026-01-01');
             INSERT INTO events VALUES (1, '2025-06-01 12:00:00', '2025-06-01');
             CREATE TABLE events_2026 (id int, ts timestamp, part_day date);
             INSERT INTO events_2026 VALUES (2, '2026-06-01 12:00:00', '2026-06-01');
             CREATE TABLE legacy_audit (id int);
             INSERT INTO legacy_audit VALUES (1);",
        )
        .unwrap();
}

pub fn snapshot_rel(client: &mut Client, rel: &str) -> (u32, bool, u32, Vec<u32>) {
    let row = client
        .query_one(
            "SELECT oid, (relkind = 'r') AS is_heap, relfilenode
             FROM pg_class WHERE relname = $1 AND relnamespace = 'public'::regnamespace",
            &[&rel],
        )
        .unwrap_or_else(|e| panic!("lookup {rel}: {e}"));
    let oid: u32 = row.get(0);
    let is_heap: bool = row.get(1);
    let node: u32 = row.get(2);
    let mut oids = vec![oid];
    for r in client
        .query(
            "SELECT indexrelid FROM pg_index WHERE indrelid = $1",
            &[&oid],
        )
        .unwrap()
    {
        oids.push(r.get(0));
    }
    (oid, is_heap, node, oids)
}

pub fn query_relfilenode(client: &mut Client, oid: u32) -> Option<u32> {
    client
        .query_opt("SELECT relfilenode FROM pg_class WHERE oid = $1", &[&oid])
        .unwrap()
        .map(|r| r.get(0))
}

pub fn query_strongest_lock(
    client: &mut Client,
    pid: Option<i32>,
    oids: &[u32],
    granted: bool,
) -> Option<PgLockMode> {
    let rows = match pid {
        Some(p) => client
            .query(
                "SELECT mode FROM pg_locks WHERE pid = $1 AND relation = ANY($2) AND granted = $3",
                &[&p, &oids, &granted],
            )
            .unwrap(),
        None => client
            .query(
                "SELECT mode FROM pg_locks WHERE pid = pg_backend_pid() AND relation = ANY($1) AND granted = $2",
                &[&oids, &granted],
            )
            .unwrap(),
    };
    rows.into_iter()
        .filter_map(|r| PgLockMode::from_pg_name(r.get::<_, &str>(0)))
        .max()
}

pub fn query_all_granted_locks(client: &mut Client, oids: &[u32]) -> Vec<PgLockMode> {
    let rows = client
        .query(
            "SELECT mode FROM pg_locks WHERE pid = pg_backend_pid() AND relation = ANY($1) AND granted = true",
            &[&oids],
        )
        .unwrap();
    rows.into_iter()
        .filter_map(|r| PgLockMode::from_pg_name(r.get::<_, &str>(0)))
        .collect()
}

pub fn query_lock_timeout(client: &mut Client) -> String {
    client
        .query_one("SHOW lock_timeout", &[])
        .unwrap()
        .get::<_, String>(0)
}

pub fn poll_lock(
    client: &mut Client,
    pid_b: i32,
    oids: &[u32],
    granted: bool,
    case_id: usize,
) -> PgLockMode {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Some(m) = query_strongest_lock(client, Some(pid_b), oids, granted) {
            return m;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("case {case_id}: timed out waiting for pg_locks row on pid={pid_b} granted={granted}");
}

pub fn concurrent_probe_setup_sql(inspect_rel: &str) -> String {
    format!("BEGIN ISOLATION LEVEL REPEATABLE READ; SELECT count(*) FROM {inspect_rel};")
}

pub fn open_concurrent_probe_tx(client: &mut Client, inspect_rel: &str) {
    client
        .batch_execute(&concurrent_probe_setup_sql(inspect_rel))
        .unwrap();
}
