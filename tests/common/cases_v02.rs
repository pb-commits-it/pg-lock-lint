use pg_lock_lint::PgLockMode;
use PgLockMode::{
    AccessExclusive as AE, RowExclusive as RE, Share as S, ShareRowExclusive as SRE,
    ShareUpdateExclusive as SUE,
};

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum V02ExecMode {
    /// Run optional `pre_sql` autocommit, optional `in_tx_pre` inside `BEGIN`, then `probe_sql` inside `BEGIN`,
    /// inspect `pg_locks (granted = true)` and `relfilenode` on `inspect_rel`, then `ROLLBACK`.
    Tx {
        pre_sql: &'static str,
        in_tx_pre: &'static str,
        probe_sql: &'static str,
    },
    /// Verify lock upgrade across two statements in one transaction: check `step1_lock` after `step1_sql`,
    /// then check that all `step2_required_locks` are simultaneously granted after `step2_sql`.
    TxUpgrade {
        in_tx_pre: &'static str,
        step1_sql: &'static str,
        step1_lock: PgLockMode,
        step2_sql: &'static str,
        step2_required_locks: &'static [PgLockMode],
    },
    /// Verify simultaneous granted blocking locks across two distinct relations in one transaction.
    TxCrossTable {
        in_tx_pre: &'static str,
        probe_sql: &'static str,
        second_rel: &'static str,
        second_lock: PgLockMode,
    },
    /// Verify savepoint rollback releases locks acquired after `SAVEPOINT`.
    TxSavepointRollback {
        in_tx_pre: &'static str,
        probe_sql: &'static str,
        strongest_after_rollback: PgLockMode,
    },
    /// Verify live `pg_locks` AND live `SHOW lock_timeout` value inside the transaction.
    TxTimeoutCheck {
        pre_sql: &'static str,
        in_tx_pre: &'static str,
        probe_sql: &'static str,
        expected_show_lock_timeout: &'static str,
    },
}

#[allow(dead_code)]
pub struct LiveV02Case {
    pub id: &'static str,
    pub lint_sql: &'static str,
    pub inspect_rel: &'static str,
    pub expected_rules: &'static [&'static str],
    pub expected_lock: PgLockMode,
    pub rewrites_heap: bool,
    pub mode: V02ExecMode,
}

#[allow(dead_code)]
pub const LIVE_CASES_V02: [LiveV02Case; 19] = [
    LiveV02Case {
        id: "v02_01",
        lint_sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE orders ALTER COLUMN user_id SET STATISTICS 500, ADD CONSTRAINT fk_u FOREIGN KEY (user_id) REFERENCES users(id) NOT VALID; COMMIT;",
        inspect_rel: "orders",
        expected_rules: &[],
        expected_lock: SRE,
        rewrites_heap: false,
        mode: V02ExecMode::Tx {
            pre_sql: "",
            in_tx_pre: "SET LOCAL lock_timeout = '2s';",
            probe_sql: "ALTER TABLE orders ALTER COLUMN user_id SET STATISTICS 500, ADD CONSTRAINT fk_u FOREIGN KEY (user_id) REFERENCES users(id) NOT VALID;",
        },
    },
    LiveV02Case {
        id: "v02_02",
        lint_sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE orders ADD CONSTRAINT fk_u FOREIGN KEY (user_id) REFERENCES users(id) NOT VALID, ADD COLUMN note text; COMMIT;",
        inspect_rel: "orders",
        expected_rules: &[],
        expected_lock: AE,
        rewrites_heap: false,
        mode: V02ExecMode::Tx {
            pre_sql: "",
            in_tx_pre: "SET LOCAL lock_timeout = '2s';",
            probe_sql: "ALTER TABLE orders ADD CONSTRAINT fk_u FOREIGN KEY (user_id) REFERENCES users(id) NOT VALID, ADD COLUMN note text;",
        },
    },
    LiveV02Case {
        id: "v02_03",
        lint_sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD COLUMN nick text, ALTER COLUMN age TYPE bigint; COMMIT;",
        inspect_rel: "users",
        expected_rules: &["PGL007"],
        expected_lock: AE,
        rewrites_heap: true,
        mode: V02ExecMode::Tx {
            pre_sql: "",
            in_tx_pre: "SET LOCAL lock_timeout = '2s';",
            probe_sql: "ALTER TABLE users ADD COLUMN nick text, ALTER COLUMN age TYPE bigint;",
        },
    },
    LiveV02Case {
        id: "v02_04",
        lint_sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ALTER COLUMN code TYPE text, ALTER COLUMN age TYPE bigint; COMMIT;",
        inspect_rel: "users",
        expected_rules: &["PGL007"],
        expected_lock: AE,
        rewrites_heap: true,
        mode: V02ExecMode::Tx {
            pre_sql: "",
            in_tx_pre: "SET LOCAL lock_timeout = '2s';",
            probe_sql: "ALTER TABLE users ALTER COLUMN code TYPE text, ALTER COLUMN age TYPE bigint;",
        },
    },
    LiveV02Case {
        id: "v02_05",
        lint_sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD COLUMN nick text, ALTER COLUMN code TYPE varchar(128), DROP COLUMN legacy_flag; COMMIT;",
        inspect_rel: "users",
        expected_rules: &[],
        expected_lock: AE,
        rewrites_heap: false,
        mode: V02ExecMode::Tx {
            pre_sql: "",
            in_tx_pre: "SET LOCAL lock_timeout = '2s';",
            probe_sql: "ALTER TABLE users ADD COLUMN nick text, ALTER COLUMN code TYPE varchar(128), DROP COLUMN legacy_flag;",
        },
    },
    LiveV02Case {
        id: "v02_06",
        lint_sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE orders ADD CONSTRAINT chk_pos CHECK (total >= 0) NOT VALID, VALIDATE CONSTRAINT chk_pos; COMMIT;",
        inspect_rel: "orders",
        expected_rules: &["PGL017"],
        expected_lock: AE,
        rewrites_heap: false,
        mode: V02ExecMode::Tx {
            pre_sql: "",
            in_tx_pre: "SET LOCAL lock_timeout = '2s';",
            probe_sql: "ALTER TABLE orders ADD CONSTRAINT chk_pos CHECK (total >= 0) NOT VALID, VALIDATE CONSTRAINT chk_pos;",
        },
    },
    LiveV02Case {
        id: "v02_07",
        lint_sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE orders ADD CONSTRAINT fk_u FOREIGN KEY (user_id) REFERENCES users(id) NOT VALID, VALIDATE CONSTRAINT fk_u; COMMIT;",
        inspect_rel: "orders",
        expected_rules: &["PGL017"],
        expected_lock: SRE,
        rewrites_heap: false,
        mode: V02ExecMode::Tx {
            pre_sql: "",
            in_tx_pre: "SET LOCAL lock_timeout = '2s';",
            probe_sql: "ALTER TABLE orders ADD CONSTRAINT fk_u FOREIGN KEY (user_id) REFERENCES users(id) NOT VALID, VALIDATE CONSTRAINT fk_u;",
        },
    },
    LiveV02Case {
        id: "v02_08",
        lint_sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE orders ADD CONSTRAINT chk_pos CHECK (total >= 0) NOT VALID; COMMIT; ALTER TABLE orders VALIDATE CONSTRAINT chk_pos;",
        inspect_rel: "orders",
        expected_rules: &[],
        expected_lock: SUE,
        rewrites_heap: false,
        mode: V02ExecMode::Tx {
            pre_sql: "ALTER TABLE orders ADD CONSTRAINT chk_pos CHECK (total >= 0) NOT VALID;",
            in_tx_pre: "",
            probe_sql: "ALTER TABLE orders VALIDATE CONSTRAINT chk_pos;",
        },
    },
    LiveV02Case {
        id: "v02_09",
        lint_sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE orders ADD CONSTRAINT fk_u FOREIGN KEY (user_id) REFERENCES users(id) NOT VALID; COMMIT; ALTER TABLE orders VALIDATE CONSTRAINT fk_u;",
        inspect_rel: "orders",
        expected_rules: &[],
        expected_lock: SUE,
        rewrites_heap: false,
        mode: V02ExecMode::Tx {
            pre_sql: "ALTER TABLE orders ADD CONSTRAINT fk_u FOREIGN KEY (user_id) REFERENCES users(id) NOT VALID;",
            in_tx_pre: "",
            probe_sql: "ALTER TABLE orders VALIDATE CONSTRAINT fk_u;",
        },
    },
    LiveV02Case {
        id: "v02_10",
        lint_sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD COLUMN bio text; UPDATE users SET bio = 'ok'; COMMIT;",
        inspect_rel: "users",
        expected_rules: &["PGL015"],
        expected_lock: AE,
        rewrites_heap: false,
        mode: V02ExecMode::Tx {
            pre_sql: "",
            in_tx_pre: "SET LOCAL lock_timeout = '2s';",
            probe_sql: "ALTER TABLE users ADD COLUMN bio text; UPDATE users SET bio = 'ok';",
        },
    },
    LiveV02Case {
        id: "v02_11",
        lint_sql: "BEGIN; SET LOCAL lock_timeout = '2s'; CREATE INDEX idx_u_bio ON users(email); SELECT count(*) FROM users; COMMIT;",
        inspect_rel: "users",
        expected_rules: &["PGL001", "PGL015"],
        expected_lock: S,
        rewrites_heap: false,
        mode: V02ExecMode::Tx {
            pre_sql: "",
            in_tx_pre: "SET LOCAL lock_timeout = '2s';",
            probe_sql: "CREATE INDEX idx_u_bio ON users(email); SELECT count(*) FROM users;",
        },
    },
    LiveV02Case {
        id: "v02_12",
        lint_sql: "BEGIN; SET LOCAL lock_timeout = '2s'; UPDATE users SET email = email WHERE id = 1; ALTER TABLE users ADD COLUMN bio text; COMMIT;",
        inspect_rel: "users",
        expected_rules: &["PGL015"],
        expected_lock: AE,
        rewrites_heap: false,
        mode: V02ExecMode::TxUpgrade {
            in_tx_pre: "SET LOCAL lock_timeout = '2s';",
            step1_sql: "UPDATE users SET email = email WHERE id = 1;",
            step1_lock: RE,
            step2_sql: "ALTER TABLE users ADD COLUMN bio text;",
            step2_required_locks: &[RE, AE],
        },
    },
    LiveV02Case {
        id: "v02_13",
        lint_sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD COLUMN bio text; ALTER TABLE orders ADD COLUMN note text; COMMIT;",
        inspect_rel: "users",
        expected_rules: &["PGL015"],
        expected_lock: AE,
        rewrites_heap: false,
        mode: V02ExecMode::TxCrossTable {
            in_tx_pre: "SET LOCAL lock_timeout = '2s';",
            probe_sql: "ALTER TABLE users ADD COLUMN bio text; ALTER TABLE orders ADD COLUMN note text;",
            second_rel: "orders",
            second_lock: AE,
        },
    },
    LiveV02Case {
        id: "v02_14",
        lint_sql: "BEGIN; SET LOCAL lock_timeout = '2s'; SAVEPOINT sp1; ALTER TABLE users ADD COLUMN bio text; ROLLBACK TO SAVEPOINT sp1; UPDATE users SET email = email WHERE id = 1; COMMIT;",
        inspect_rel: "users",
        expected_rules: &[],
        expected_lock: RE,
        rewrites_heap: false,
        mode: V02ExecMode::TxSavepointRollback {
            in_tx_pre: "SET LOCAL lock_timeout = '2s';",
            probe_sql: "SAVEPOINT sp1; ALTER TABLE users ADD COLUMN bio text; ROLLBACK TO SAVEPOINT sp1; UPDATE users SET email = email WHERE id = 1;",
            strongest_after_rollback: RE,
        },
    },
    LiveV02Case {
        id: "v02_15",
        lint_sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD COLUMN a text; RESET lock_timeout; ALTER TABLE users ADD COLUMN b text; COMMIT;",
        inspect_rel: "users",
        expected_rules: &["PGL008", "PGL016"],
        expected_lock: AE,
        rewrites_heap: false,
        mode: V02ExecMode::TxTimeoutCheck {
            pre_sql: "",
            in_tx_pre: "SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD COLUMN a text; RESET lock_timeout;",
            probe_sql: "ALTER TABLE users ADD COLUMN b text;",
            expected_show_lock_timeout: "0",
        },
    },
    LiveV02Case {
        id: "v02_16",
        lint_sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE orders ADD CONSTRAINT chk_pos CHECK (total >= 0) NOT VALID; ALTER TABLE orders VALIDATE CONSTRAINT chk_pos; COMMIT;",
        inspect_rel: "orders",
        expected_rules: &["PGL017"],
        expected_lock: AE,
        rewrites_heap: false,
        mode: V02ExecMode::Tx {
            pre_sql: "",
            in_tx_pre: "SET LOCAL lock_timeout = '2s';",
            probe_sql: "ALTER TABLE orders ADD CONSTRAINT chk_pos CHECK (total >= 0) NOT VALID; ALTER TABLE orders VALIDATE CONSTRAINT chk_pos;",
        },
    },
    LiveV02Case {
        id: "v02_17",
        lint_sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE users DISABLE TRIGGER USER; COMMIT;",
        inspect_rel: "users",
        expected_rules: &[],
        expected_lock: SRE,
        rewrites_heap: false,
        mode: V02ExecMode::Tx {
            pre_sql: "",
            in_tx_pre: "SET LOCAL lock_timeout = '2s';",
            probe_sql: "ALTER TABLE users DISABLE TRIGGER USER;",
        },
    },
    LiveV02Case {
        id: "v02_18",
        lint_sql: "BEGIN; ALTER TABLE orders ADD CONSTRAINT fk_u FOREIGN KEY (user_id) REFERENCES users(id) NOT VALID; COMMIT;",
        inspect_rel: "orders",
        expected_rules: &["PGL016"],
        expected_lock: SRE,
        rewrites_heap: false,
        mode: V02ExecMode::TxTimeoutCheck {
            pre_sql: "",
            in_tx_pre: "",
            probe_sql: "ALTER TABLE orders ADD CONSTRAINT fk_u FOREIGN KEY (user_id) REFERENCES users(id) NOT VALID;",
            expected_show_lock_timeout: "0",
        },
    },
    LiveV02Case {
        id: "v02_19",
        lint_sql: "BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE orders ADD COLUMN note text, VALIDATE CONSTRAINT chk_pos; COMMIT;",
        inspect_rel: "orders",
        expected_rules: &["PGL017"],
        expected_lock: AE,
        rewrites_heap: false,
        mode: V02ExecMode::Tx {
            pre_sql: "ALTER TABLE orders ADD CONSTRAINT chk_pos CHECK (total >= 0) NOT VALID;",
            in_tx_pre: "SET LOCAL lock_timeout = '2s';",
            probe_sql: "ALTER TABLE orders ADD COLUMN note text, VALIDATE CONSTRAINT chk_pos;",
        },
    },
];
