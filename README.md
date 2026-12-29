# pg-lock-lint

Static PostgreSQL 14–17 DDL lock classifier, heap-rewrite detector, and `ProcSleep` wait-queue simulator that synthesizes multi-step zero-downtime SQL migrations.

`pg-lock-lint` (`v0.1.0`) parses raw `.sql`, `sqlx`, `Goose`, `Prisma`, and `Alembic` (single-line `op.execute(...)` string literals) migrations using PostgreSQL's own C parser (`libpg_query` 17.7), tracks transaction state (`BEGIN`/`COMMIT`/`ROLLBACK`, `SET [LOCAL] lock_timeout`, `SET [LOCAL] timezone`, newly created tables, and pre-validated `CHECK` constraints), simulates FIFO head-of-line read/write blocking, and emits text, JSON, GitHub PR Markdown, or OASIS SARIF v2.1.0 output with parseable replacement SQL.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/pg-lock-lint-plate-dark.svg">
  <img src="assets/pg-lock-lint-plate.svg" alt="pg-lock-lint static analysis pipeline, ProcSleep wait-queue simulation chart, and 240/240 live PostgreSQL 14-17 empirical verification matrix" width="1120" height="560">
</picture>

## Why PostgreSQL DDL Causes Outages on Metadata-Only Changes

Two separate PostgreSQL internals turn routine schema migrations into production incidents:

1. **FIFO `ProcSleep` head-of-line lock pileups (`src/backend/storage/lmgr/proc.c`).** Even when `ALTER TABLE ... ADD COLUMN bio text` needs `< 1 ms` of catalog work and does not rewrite the heap, it requests `AccessExclusiveLock`. If a single `1.5 s` analytical `SELECT` holds `AccessShareLock`, the `AccessExclusiveLock` request enters the relation's wait queue. PostgreSQL denies every subsequent `AccessShareLock` reader that conflicts with an *ungranted waiter* ahead of it. At `500` `SELECT`/s and `120` DML/s, that single `1.5 s` slow reader stalls **`930` queries** (`750` reads + `180` writes) behind a metadata-only `ALTER TABLE`. Bounding the acquisition with `SET LOCAL lock_timeout = '50ms'` inside `BEGIN ... COMMIT` aborts cleanly at `50 ms` (`31` briefly queued queries, `0` remaining waiters after `ProcLockWakeup`) so an application retry loop can acquire the lock between long readers. Synthesized single-shot recipes default to `SET LOCAL lock_timeout = '2s'` as a safe ceiling when run without an outer retry loop; tighten to `'50ms'`–`'250ms'` when wrapping migrations in automated retries.
2. **Silent full-table heap rewrites (`pg_class.relfilenode` replacement).** In PostgreSQL 11+, `ADD COLUMN ... DEFAULT now()` is metadata-only (`STABLE` expression stored in `pg_attribute.attmissingval`), whereas `DEFAULT random()`, `clock_timestamp()`, `gen_random_uuid()`, `nextval(...)`, `serial`, or `GENERATED ALWAYS AS (...) STORED` rewrites every heap page under `AccessExclusiveLock`. Similarly, `ALTER COLUMN TYPE` is metadata-only for unconstrained widening (`varchar(32) -> varchar(128)`, `varchar -> text`, `cidr -> inet`, or `timestamp -> timestamptz` when `TimeZone = 'UTC'`), but rewrites the heap and rebuilds indexes when narrowing `varchar`, widening `int4 -> int8`, or casting `timestamp -> timestamptz` outside `UTC`.

## Rules (`PGL001`–`PGL014`)

| Rule | Triggering DDL Shape | Strongest Relation Lock | Heap Rewrite | Synthesized Safe Migration Pattern |
|---|---|---|---|---|
| `PGL001` | `CREATE [UNIQUE] INDEX` without `CONCURRENTLY` on existing table, or `CONCURRENTLY` inside tx | `ShareLock` / `ShareUpdateExclusiveLock` | `false` | `CREATE [UNIQUE] INDEX CONCURRENTLY ...;` outside transaction |
| `PGL002` | `DROP INDEX` without `CONCURRENTLY` on existing table, or `CONCURRENTLY` inside tx | `AccessExclusiveLock` / `ShareUpdateExclusiveLock` | `false` | `DROP INDEX CONCURRENTLY ...;` outside transaction |
| `PGL003` | `ADD COLUMN` with volatile/UDF default, `serial`, `IDENTITY`, or `GENERATED ... STORED` | `AccessExclusiveLock` | `true` | Nullable `ADD COLUMN` + `ALTER COLUMN SET DEFAULT` + `ctid`-ranged backfill |
| `PGL004` | `ADD CONSTRAINT ... FOREIGN KEY` without `NOT VALID` | `ShareRowExclusiveLock` | `false` | `ADD CONSTRAINT ... NOT VALID` under `lock_timeout` + `VALIDATE CONSTRAINT` |
| `PGL005` | `ADD CONSTRAINT ... CHECK` without `NOT VALID` | `AccessExclusiveLock` | `false` | `ADD CONSTRAINT ... NOT VALID` under `lock_timeout` + `VALIDATE CONSTRAINT` |
| `PGL006` | `ALTER COLUMN SET NOT NULL` (or inline `ADD COLUMN ... NOT NULL` without default) without validated `CHECK` | `AccessExclusiveLock` | `false` | `CHECK (col IS NOT NULL) NOT VALID` -> `VALIDATE CONSTRAINT` -> `SET NOT NULL` -> `DROP CONSTRAINT` |
| `PGL007` | `ALTER COLUMN TYPE` requiring heap rewrite (or unproven prior column type) | `AccessExclusiveLock` | `true` | Shadow column + `BEFORE INSERT OR UPDATE` PL/pgSQL sync trigger + `IS DISTINCT FROM` batched backfill + column swap |
| `PGL008` | `AccessExclusiveLock` DDL without active `SET [LOCAL] lock_timeout` | `AccessExclusiveLock` | `false` | `BEGIN; SET LOCAL lock_timeout = '2s'; ...; COMMIT;` |
| `PGL009` | `ADD CONSTRAINT UNIQUE` / `PRIMARY KEY` without `USING INDEX` | `AccessExclusiveLock` | `false` | `CREATE UNIQUE INDEX CONCURRENTLY` + `ADD CONSTRAINT ... USING INDEX` (preceded by safe `NOT NULL` pattern for `PRIMARY KEY`) |
| `PGL010` | `VACUUM FULL` | `AccessExclusiveLock` | `true` | Online `VACUUM (ANALYZE)` |
| `PGL011` | `REINDEX` without `CONCURRENTLY`, or `CONCURRENTLY` inside tx | `AccessExclusiveLock` / `ShareUpdateExclusiveLock` | `false` | `REINDEX INDEX/TABLE CONCURRENTLY ...;` outside transaction |
| `PGL012` | `CLUSTER` | `AccessExclusiveLock` | `true` | `ALTER TABLE ... CLUSTER ON <idx>;` (`ShareUpdateExclusiveLock` metadata) |
| `PGL013` | `ATTACH PARTITION` without matching validated bound `CHECK`, or non-concurrent / in-tx `DETACH PARTITION` | `AccessExclusiveLock` / `ShareUpdateExclusiveLock` | `false` | Bound-predicate `CHECK (...) NOT VALID` -> `VALIDATE` -> `ATTACH PARTITION`; `DETACH PARTITION ... CONCURRENTLY` |
| `PGL014` | `TRUNCATE` on existing table | `AccessExclusiveLock` | `true` | Bounded `DELETE FROM ... WHERE ctid IN (SELECT ctid ... LIMIT 10000)` + `VACUUM (ANALYZE)` |

Tables created earlier in the same migration file are tracked in `CatalogTracker` and exempted from existing-table lock warnings unless rolled back via `ROLLBACK`.

## Measured Results

All measurements were recorded on an `AMD Ryzen 7 9700X 8-Core Processor` (`16` hardware threads, host `loadavg 26.84`–`40.88`; CPU only; GPU: not measured). Across the `60`-case live matrix, `57` fixtures compare `pg_locks` and `pg_class.relfilenode` directly (`50` inside `BEGIN ... ROLLBACK` and `7` non-transactional `CONCURRENTLY` / `VACUUM` fixtures via 2-session probes), the `3` illegal in-transaction `CONCURRENTLY` fixtures (`5`, `10`, `56`) assert live `SQLSTATE 25001` rejection, and fixture `36` sets `TimeZone = 'Asia/Kolkata'` in PostgreSQL to confirm the non-UTC `timestamp -> timestamptz` heap rewrite predicted when `UTC` is unproven.

| Benchmark / Verification Suite | Method & Sample Size | Measured Result |
|---|---|---|
| Live PostgreSQL `14.25` empirical matrix | `60` DDL shapes (`57` `pg_locks`+`relfilenode`, `3` `25001` tx checks) | **`60 / 60` matched** (`0` discrepancies, `5.02 s`) |
| Live PostgreSQL `15.20` empirical matrix | `60` DDL shapes (`57` `pg_locks`+`relfilenode`, `3` `25001` tx checks; `5` consecutive runs) | **`60 / 60` matched** (`0` discrepancies, `3.58 s` median) |
| Live PostgreSQL `16.16` empirical matrix | `60` DDL shapes (`57` `pg_locks`+`relfilenode`, `3` `25001` tx checks) | **`60 / 60` matched** (`0` discrepancies, `3.10 s`) |
| Live PostgreSQL `17.12` empirical matrix | `60` DDL shapes (`57` `pg_locks`+`relfilenode`, `3` `25001` tx checks) | **`60 / 60` matched** (`0` discrepancies, `1.76 s`) |
| End-to-end CLI + SARIF v2.1.0 pass | `61` `.sql` files (`60` DDL cases), release binary, `n = 200` (`loadavg 26.84`, `benches/results.json`) | **`7.70 ms` p50** (`4.65 ms` min · `15.98 ms` p95 · `21.06 ms` max) |
| `ProcSleep` queue pileup (`500` read RPS + `120` write RPS, `1.5 s` reader) | Discrete-event simulation (`tests/queue_pileup.rs`) | **`930` stalled** (no timeout) vs **`60` writes** (`500 ms` sync `CREATE INDEX`, `0` reads) vs **`31`** (`50 ms` timeout) vs **`0`** (`CONCURRENTLY`) |

## What Did Not Work & Empirical Calibration

1. **Single-session `BEGIN ... ROLLBACK` lock probing fails on non-transactional DDL.** `CREATE INDEX CONCURRENTLY`, `DROP INDEX CONCURRENTLY`, `REINDEX ... CONCURRENTLY`, and `VACUUM FULL` raise `SQLSTATE 25001` (`cannot run inside a transaction block`), and once an autocommit command returns, its `pg_locks` entries are already gone. `tests/live_pg_locks_matrix.rs` solves this deterministically without `pg_sleep` races: Session A starts `BEGIN ISOLATION LEVEL REPEATABLE READ;` and executes `SELECT count(*) FROM <rel>;`, pinning a persistent `PGPROC.xmin` (`backend_xmin`) snapshot while idle in transaction so `CREATE [UNIQUE] INDEX CONCURRENTLY` and `REINDEX ... CONCURRENTLY` acquire their session-level `ShareUpdateExclusiveLock` (`granted = true`) and park deterministically inside PostgreSQL's `WaitForOlderSnapshots()` (whereas an idle `READ COMMITTED` session has `xmin = 0` and is skipped), while holding `AccessShareLock` on `<rel>` so `DROP INDEX CONCURRENTLY` parks deterministically inside `WaitForLockers()`, then commits. For `VACUUM FULL` vs `VACUUM (ANALYZE)`, Session A holds `ShareUpdateExclusiveLock` to observe the exact requested lock mode in `pg_locks` before releasing Session B to verify `relfilenode` rotation.
2. **Volatile function denylists miss user-defined functions.** Checking a fixed list of volatile functions (`random()`, `clock_timestamp()`) silently misclassified `DEFAULT custom_volatile_fn()` as a fast metadata default. `src/expr_types.rs` inverts the test to an allow-list of `IMMUTABLE` and `STABLE` `pg_catalog` built-ins; any unknown or schema-qualified function is treated as volatile.
3. **Catalog lock subtleties uncovered by live `pg_locks` runs.** Empirical runs against PostgreSQL `14`–`17` showed that `ALTER TABLE ... CLUSTER ON idx` takes `ShareUpdateExclusiveLock` (`tablecmds.c` `AT_ClusterOn`) rather than `AccessExclusiveLock`, whereas non-concurrent `REINDEX TABLE` takes `ShareLock` on the heap *plus* `AccessExclusiveLock` on every existing index—blocking planner `AccessShareLock` reads in practice.
4. **Identifier quoting and NULL-loop hazards in generated SQL.** Naive `WHERE shadow_col IS NULL LIMIT 5000` backfills spin forever once `> 5,000` source rows are legitimately `NULL`, and unquoted SQL keywords like `"current_user"` or `"left"` corrupt data or fail to parse. Generated recipes query `pg_query::scan` (`KeywordKind`) to quote every reserved/column/type-function keyword and filter expand/contract backfills with `IS DISTINCT FROM` behind a `BEFORE INSERT OR UPDATE` sync trigger.

## Quickstart & CLI Usage

```bash
cargo build --release --locked

# Human-readable terminal output (exits 0 = safe, 1 = blocking hazard, 2 = parse/usage error)
./target/release/pg-lock-lint check path/to/migrations --pg 17 --format text

# OASIS SARIF v2.1.0 with custom read/write traffic profile
./target/release/pg-lock-lint check path/to/migrations \
  --pg 17 --format sarif \
  --read-rps 500 --write-rps 120 --slow-query-ms 1500 > pg-lock-lint.sarif

# Compact GitHub Pull Request comment Markdown
./target/release/pg-lock-lint check path/to/migrations --pg 17 --format pr-markdown
```

### Migration Dialect Scope

- **Raw `.sql`:** Parsed directly via `libpg_query` 17.7 with explicit `BEGIN`/`COMMIT`/`ROLLBACK` transaction tracking.
- **`sqlx`:** Recognizes `.up.sql` / `.down.sql` pairs (skipping `.down.sql`) and top-of-file `-- no-transaction` directives.
- **`Goose`:** Extracts `-- +goose Up` sections (ignoring `-- +goose Down`) and honors `-- +goose NO TRANSACTION`.
- **`Prisma`:** Recognizes `migrations/*/migration.sql` files as implicit transactions.
- **`Alembic` (`.py`):** Scans `def upgrade():` for single-line `op.execute("...")` / `op.execute(sa.text("..."))` string literals and indentation-scoped `with ... autocommit_block():` blocks. Dynamic or multi-line `op.execute(...)` calls report a parse error (exit `2`). Python DDL helpers (`op.add_column`, `op.alter_column`, `op.create_index`, `op.batch_alter_table`, etc.) are not translated into SQL; skipped `op.*` helper calls emit non-fatal loader warnings across text, JSON, PR Markdown, and SARIF `toolExecutionNotifications` (`level: "warning"`, exit code unchanged). For full Alembic helper coverage, render SQL via `alembic upgrade --sql` and pass the rendered `.sql` to `pg-lock-lint`.

## Verification

```bash
./scripts/verify.sh && ./scripts/security.sh
./scripts/bench.sh
```

- `./scripts/verify.sh` configures `libclang` / `DOCS_RS` for `libpg_query` and runs `cargo fmt --all -- --check`, `cargo clippy --all-targets --locked -- -D warnings`, and `cargo test --all-targets --locked` (unit 60-DDL matrix, rule edge cases, catalog scoping, `ProcSleep` queue pileup simulation, SARIF CLI, and plate-README parity tests).
- `./scripts/bench.sh` builds the release binary and runs `examples/bench_cli_sarif.rs` offline across the `61`-file corpus (`000_baseline_schema.sql` + `60` DDL cases from `tests/common/cases.rs`, `warmup = 10`, `n = 200`), writing the reproducible latency receipt to `benches/results.json`.
- `./scripts/security.sh` installs SHA-256-pinned scanners and runs `gitleaks git`, `gitleaks dir`, and `cargo-audit audit --deny warnings`.

### Reproducing the Live PostgreSQL 14–17 Verification Matrix

```bash
docker run -d --name pg-lock-lint-pg17 \
  -e POSTGRES_PASSWORD=testpassword -p 127.0.0.1:55417:5432 postgres:17-alpine
DATABASE_URL="postgres://postgres:testpassword@127.0.0.1:55417/postgres" \
  cargo test --test live_pg_locks_matrix --locked -- --ignored --test-threads=1 --nocapture
docker rm -f pg-lock-lint-pg17
```

## License

MIT — Copyright (c) 2026 Paul E. Bergeron. See [LICENSE](LICENSE). Embedded SVG plate fonts are licensed under the SIL Open Font License, Version 1.1; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
