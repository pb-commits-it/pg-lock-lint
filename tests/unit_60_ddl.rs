use pg_lock_lint::{analyze_migrations, PgLockMode, PgVersion, TrafficProfile};
use PgLockMode::{
    AccessExclusive as AE, Share as S, ShareRowExclusive as SRE, ShareUpdateExclusive as SUE,
};

const BASELINE_SCHEMA: &str = "\
CREATE TABLE users (id int, email text, code varchar(32), age int, payload text, first_n text, last_n text, legacy_flag boolean);
CREATE INDEX idx_u_seed ON users (code);
CREATE UNIQUE INDEX idx_u_em_seed ON users (email);
CREATE TABLE orders (id int, user_id int, total numeric(10,2));
CREATE TABLE net_acl (id int, cidr_block cidr);
CREATE TABLE invoices (id int, amount numeric(10,2));
CREATE TABLE events (id int, ts timestamp) PARTITION BY RANGE (ts);
CREATE TABLE events_2026 (id int, ts timestamp);
CREATE TABLE legacy_audit (id int);
";

struct DdlCase {
    id: usize,
    sql: &'static str,
    expected_rule: Option<&'static str>,
    expected_lock: PgLockMode,
    rewrites_heap: bool,
    has_recipe: bool,
}

const CASES_60: [DdlCase; 60] = [
    DdlCase { id: 1, sql: "CREATE INDEX idx_u_email ON users(email);", expected_rule: Some("PGL001"), expected_lock: S, rewrites_heap: false, has_recipe: true },
    DdlCase { id: 2, sql: "CREATE UNIQUE INDEX idx_u_code ON users(code);", expected_rule: Some("PGL001"), expected_lock: S, rewrites_heap: false, has_recipe: true },
    DdlCase { id: 3, sql: "CREATE INDEX CONCURRENTLY idx_u_email ON users(email);", expected_rule: None, expected_lock: SUE, rewrites_heap: false, has_recipe: false },
    DdlCase { id: 4, sql: "CREATE UNIQUE INDEX CONCURRENTLY idx_u_code ON users(code);", expected_rule: None, expected_lock: SUE, rewrites_heap: false, has_recipe: false },
    DdlCase { id: 5, sql: "BEGIN; CREATE INDEX CONCURRENTLY idx_u_email ON users(email); COMMIT;", expected_rule: Some("PGL001"), expected_lock: SUE, rewrites_heap: false, has_recipe: true },
    DdlCase { id: 6, sql: "CREATE TABLE fresh1(id int, a text); CREATE INDEX idx_f1 ON fresh1(a);", expected_rule: None, expected_lock: S, rewrites_heap: false, has_recipe: false },
    DdlCase { id: 7, sql: "DROP INDEX idx_u_seed;", expected_rule: Some("PGL002"), expected_lock: AE, rewrites_heap: false, has_recipe: true },
    DdlCase { id: 8, sql: "DROP INDEX IF EXISTS idx_u_old;", expected_rule: Some("PGL002"), expected_lock: AE, rewrites_heap: false, has_recipe: true },
    DdlCase { id: 9, sql: "DROP INDEX CONCURRENTLY idx_u_seed;", expected_rule: None, expected_lock: SUE, rewrites_heap: false, has_recipe: false },
    DdlCase { id: 10, sql: "BEGIN; DROP INDEX CONCURRENTLY idx_u_seed; COMMIT;", expected_rule: Some("PGL002"), expected_lock: SUE, rewrites_heap: false, has_recipe: true },
    DdlCase { id: 11, sql: "CREATE TABLE fresh2(id int); CREATE INDEX idx_f2 ON fresh2(id); DROP INDEX idx_f2;", expected_rule: None, expected_lock: AE, rewrites_heap: false, has_recipe: false },
    DdlCase { id: 12, sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD COLUMN rnd float8 DEFAULT random(); COMMIT;", expected_rule: Some("PGL003"), expected_lock: AE, rewrites_heap: true, has_recipe: true },
    DdlCase { id: 13, sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD COLUMN cts timestamptz DEFAULT clock_timestamp(); COMMIT;", expected_rule: Some("PGL003"), expected_lock: AE, rewrites_heap: true, has_recipe: true },
    DdlCase { id: 14, sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD COLUMN uid uuid DEFAULT gen_random_uuid(); COMMIT;", expected_rule: Some("PGL003"), expected_lock: AE, rewrites_heap: true, has_recipe: true },
    DdlCase { id: 15, sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD COLUMN seq_n bigint DEFAULT nextval('u_seq'); COMMIT;", expected_rule: Some("PGL003"), expected_lock: AE, rewrites_heap: true, has_recipe: true },
    DdlCase { id: 16, sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD COLUMN full_n text GENERATED ALWAYS AS (first_n || ' ' || last_n) STORED; COMMIT;", expected_rule: Some("PGL003"), expected_lock: AE, rewrites_heap: true, has_recipe: false },
    DdlCase { id: 17, sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD COLUMN active boolean DEFAULT false; COMMIT;", expected_rule: None, expected_lock: AE, rewrites_heap: false, has_recipe: false },
    DdlCase { id: 18, sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD COLUMN created_at timestamptz DEFAULT now(); COMMIT;", expected_rule: None, expected_lock: AE, rewrites_heap: false, has_recipe: false },
    DdlCase { id: 19, sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD COLUMN meta jsonb DEFAULT '{}'::jsonb; COMMIT;", expected_rule: None, expected_lock: AE, rewrites_heap: false, has_recipe: false },
    DdlCase { id: 20, sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD COLUMN bio text; COMMIT;", expected_rule: None, expected_lock: AE, rewrites_heap: false, has_recipe: false },
    DdlCase { id: 21, sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE orders ADD CONSTRAINT fk_u FOREIGN KEY (user_id) REFERENCES users(id); COMMIT;", expected_rule: Some("PGL004"), expected_lock: SRE, rewrites_heap: false, has_recipe: true },
    DdlCase { id: 22, sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE orders ADD CONSTRAINT fk_u FOREIGN KEY (user_id) REFERENCES users(id) NOT VALID; COMMIT;", expected_rule: None, expected_lock: SRE, rewrites_heap: false, has_recipe: false },
    DdlCase { id: 23, sql: "ALTER TABLE orders VALIDATE CONSTRAINT fk_u;", expected_rule: None, expected_lock: SUE, rewrites_heap: false, has_recipe: false },
    DdlCase { id: 24, sql: "CREATE TABLE fresh_ord(id int, u_id int); ALTER TABLE fresh_ord ADD CONSTRAINT fk_f FOREIGN KEY (u_id) REFERENCES users(id);", expected_rule: None, expected_lock: SRE, rewrites_heap: false, has_recipe: false },
    DdlCase { id: 25, sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE orders ADD CONSTRAINT chk_pos CHECK (total >= 0); COMMIT;", expected_rule: Some("PGL005"), expected_lock: AE, rewrites_heap: false, has_recipe: true },
    DdlCase { id: 26, sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE orders ADD CONSTRAINT chk_pos CHECK (total >= 0) NOT VALID; COMMIT;", expected_rule: None, expected_lock: AE, rewrites_heap: false, has_recipe: false },
    DdlCase { id: 27, sql: "ALTER TABLE orders VALIDATE CONSTRAINT chk_pos;", expected_rule: None, expected_lock: SUE, rewrites_heap: false, has_recipe: false },
    DdlCase { id: 28, sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ALTER COLUMN email SET NOT NULL; COMMIT;", expected_rule: Some("PGL006"), expected_lock: AE, rewrites_heap: false, has_recipe: true },
    DdlCase { id: 29, sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD CONSTRAINT chk_nn CHECK (email IS NOT NULL) NOT VALID; COMMIT; ALTER TABLE users VALIDATE CONSTRAINT chk_nn; BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ALTER COLUMN email SET NOT NULL; COMMIT;", expected_rule: None, expected_lock: AE, rewrites_heap: false, has_recipe: false },
    DdlCase { id: 30, sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD CONSTRAINT chk_nn CHECK (email IS NOT NULL) NOT VALID; ALTER TABLE users ALTER COLUMN email SET NOT NULL; COMMIT;", expected_rule: Some("PGL006"), expected_lock: AE, rewrites_heap: false, has_recipe: true },
    DdlCase { id: 31, sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ALTER COLUMN email DROP NOT NULL; COMMIT;", expected_rule: None, expected_lock: AE, rewrites_heap: false, has_recipe: false },
    DdlCase { id: 32, sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ALTER COLUMN code TYPE varchar(128); COMMIT;", expected_rule: None, expected_lock: AE, rewrites_heap: false, has_recipe: false },
    DdlCase { id: 33, sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ALTER COLUMN code TYPE text; COMMIT;", expected_rule: None, expected_lock: AE, rewrites_heap: false, has_recipe: false },
    DdlCase { id: 34, sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE net_acl ALTER COLUMN cidr_block TYPE inet; COMMIT;", expected_rule: None, expected_lock: AE, rewrites_heap: false, has_recipe: false },
    DdlCase { id: 35, sql: "BEGIN; SET LOCAL lock_timeout = '2s'; SET LOCAL timezone = 'UTC'; ALTER TABLE events ALTER COLUMN ts TYPE timestamptz; COMMIT;", expected_rule: None, expected_lock: AE, rewrites_heap: false, has_recipe: false },
    DdlCase { id: 36, sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE events ALTER COLUMN ts TYPE timestamptz; COMMIT;", expected_rule: Some("PGL007"), expected_lock: AE, rewrites_heap: true, has_recipe: true },
    DdlCase { id: 37, sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ALTER COLUMN age TYPE bigint; COMMIT;", expected_rule: Some("PGL007"), expected_lock: AE, rewrites_heap: true, has_recipe: true },
    DdlCase { id: 38, sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ALTER COLUMN code TYPE varchar(16); COMMIT;", expected_rule: Some("PGL007"), expected_lock: AE, rewrites_heap: true, has_recipe: true },
    DdlCase { id: 39, sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ALTER COLUMN payload TYPE jsonb USING payload::jsonb; COMMIT;", expected_rule: Some("PGL007"), expected_lock: AE, rewrites_heap: true, has_recipe: true },
    DdlCase { id: 40, sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE invoices ALTER COLUMN amount TYPE numeric(12,4); COMMIT;", expected_rule: Some("PGL007"), expected_lock: AE, rewrites_heap: true, has_recipe: true },
    DdlCase { id: 41, sql: "ALTER TABLE users ADD COLUMN nick text;", expected_rule: Some("PGL008"), expected_lock: AE, rewrites_heap: false, has_recipe: true },
    DdlCase { id: 42, sql: "ALTER TABLE users DROP COLUMN legacy_flag;", expected_rule: Some("PGL008"), expected_lock: AE, rewrites_heap: false, has_recipe: true },
    DdlCase { id: 43, sql: "DROP TABLE legacy_audit;", expected_rule: Some("PGL008"), expected_lock: AE, rewrites_heap: false, has_recipe: true },
    DdlCase { id: 44, sql: "SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD COLUMN nick text;", expected_rule: Some("PGL008"), expected_lock: AE, rewrites_heap: false, has_recipe: true },
    DdlCase { id: 45, sql: "SET lock_timeout = '2s'; ALTER TABLE users DROP COLUMN legacy_flag;", expected_rule: None, expected_lock: AE, rewrites_heap: false, has_recipe: false },
    DdlCase { id: 46, sql: "ALTER TABLE users ALTER COLUMN email SET STATISTICS 500;", expected_rule: None, expected_lock: SUE, rewrites_heap: false, has_recipe: false },
    DdlCase { id: 47, sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD CONSTRAINT uq_u_email UNIQUE (email); COMMIT;", expected_rule: Some("PGL009"), expected_lock: AE, rewrites_heap: false, has_recipe: true },
    DdlCase { id: 48, sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD CONSTRAINT pk_users PRIMARY KEY (id); COMMIT;", expected_rule: Some("PGL009"), expected_lock: AE, rewrites_heap: false, has_recipe: true },
    DdlCase { id: 49, sql: "CREATE UNIQUE INDEX CONCURRENTLY idx_u_em ON users(email); BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD CONSTRAINT uq_u_em UNIQUE USING INDEX idx_u_em; COMMIT;", expected_rule: None, expected_lock: AE, rewrites_heap: false, has_recipe: false },
    DdlCase { id: 50, sql: "VACUUM FULL users;", expected_rule: Some("PGL010"), expected_lock: AE, rewrites_heap: true, has_recipe: true },
    DdlCase { id: 51, sql: "VACUUM (FULL, ANALYZE) users;", expected_rule: Some("PGL010"), expected_lock: AE, rewrites_heap: true, has_recipe: true },
    DdlCase { id: 52, sql: "VACUUM (ANALYZE) users;", expected_rule: None, expected_lock: SUE, rewrites_heap: false, has_recipe: false },
    DdlCase { id: 53, sql: "REINDEX TABLE users;", expected_rule: Some("PGL011"), expected_lock: AE, rewrites_heap: false, has_recipe: true },
    DdlCase { id: 54, sql: "REINDEX INDEX idx_u_seed;", expected_rule: Some("PGL011"), expected_lock: AE, rewrites_heap: false, has_recipe: true },
    DdlCase { id: 55, sql: "REINDEX TABLE CONCURRENTLY users;", expected_rule: None, expected_lock: SUE, rewrites_heap: false, has_recipe: false },
    DdlCase { id: 56, sql: "BEGIN; REINDEX TABLE CONCURRENTLY users; COMMIT;", expected_rule: Some("PGL011"), expected_lock: SUE, rewrites_heap: false, has_recipe: true },
    DdlCase { id: 57, sql: "CLUSTER users USING idx_u_seed;", expected_rule: Some("PGL012"), expected_lock: AE, rewrites_heap: true, has_recipe: true },
    DdlCase { id: 58, sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users CLUSTER ON idx_u_seed; COMMIT;", expected_rule: None, expected_lock: AE, rewrites_heap: false, has_recipe: false },
    DdlCase { id: 59, sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE events ATTACH PARTITION events_2026 FOR VALUES FROM ('2026-01-01') TO ('2027-01-01'); COMMIT;", expected_rule: Some("PGL013"), expected_lock: AE, rewrites_heap: false, has_recipe: true },
    DdlCase { id: 60, sql: "TRUNCATE TABLE users;", expected_rule: Some("PGL014"), expected_lock: AE, rewrites_heap: true, has_recipe: true },
];

#[test]
fn sixty_ddl_cases_match_rules_locks_rewrites_and_parseable_recipes() {
    let dir = std::env::temp_dir().join(format!("pg_lock_lint_60_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let schema_file = dir.join("000_schema.sql");
    let case_file = dir.join("001_case.sql");
    std::fs::write(&schema_file, BASELINE_SCHEMA).unwrap();

    for ver in [
        PgVersion::V14,
        PgVersion::V15,
        PgVersion::V16,
        PgVersion::V17,
    ] {
        for case in &CASES_60 {
            std::fs::write(&case_file, case.sql).unwrap();
            let report = analyze_migrations(
                &[schema_file.as_path(), case_file.as_path()],
                ver,
                TrafficProfile::default(),
            )
            .unwrap_or_else(|e| panic!("case {} failed to parse: {e}", case.id));
            match case.expected_rule {
                Some(rule) => {
                    assert!(
                        !report.hazards.is_empty(),
                        "case {} ({ver:?}) expected {rule}",
                        case.id
                    );
                    let h = &report.hazards[0];
                    assert_eq!(h.rule_id, rule, "case {} rule mismatch", case.id);
                    assert_eq!(
                        h.max_lock, case.expected_lock,
                        "case {} lock mismatch",
                        case.id
                    );
                    assert_eq!(
                        h.rewrites_heap, case.rewrites_heap,
                        "case {} rewrite",
                        case.id
                    );
                    assert_eq!(
                        !h.safe_recipe_sql.is_empty(),
                        case.has_recipe,
                        "case {} recipe",
                        case.id
                    );
                    for step in &h.safe_recipe_sql {
                        pg_query::parse(step).unwrap_or_else(|e| {
                            panic!("case {} invalid recipe SQL `{step}`: {e}", case.id)
                        });
                    }
                }
                None => {
                    assert!(
                        report.hazards.is_empty(),
                        "case {} got {:?}",
                        case.id,
                        report.hazards
                    );
                    let ddl_obs = report
                        .statements
                        .iter()
                        .rfind(|s| s.max_lock.is_some())
                        .unwrap_or_else(|| panic!("case {} recorded no DDL lock", case.id));
                    assert_eq!(
                        ddl_obs.max_lock,
                        Some(case.expected_lock),
                        "case {} obs lock",
                        case.id
                    );
                    assert_eq!(
                        ddl_obs.rewrites_heap, case.rewrites_heap,
                        "case {} obs rewrite",
                        case.id
                    );
                }
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}
