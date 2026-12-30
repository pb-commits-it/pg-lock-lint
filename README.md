# pg-lock-lint

Static PostgreSQL 14–17 DDL lock classifier, heap-rewrite detector, transaction lock-escalation analyzer, and `ProcSleep` wait-queue simulator that synthesizes multi-step zero-downtime SQL migrations.

`pg-lock-lint` (`v0.2.0`) parses raw `.sql`, `Flyway`, `sqlx`, `Goose`, `Prisma`, and `Alembic` (single-line `op.execute(...)` string literals) migrations using PostgreSQL's own C parser (`libpg_query` 17.7), tracks transaction state (`BEGIN`/`COMMIT`/`ROLLBACK`, `SAVEPOINT`/`ROLLBACK TO SAVEPOINT`/`RELEASE SAVEPOINT`, `SET [LOCAL] lock_timeout`, `SET [LOCAL] timezone`, newly created tables, and pre-validated `CHECK`/`FOREIGN KEY` constraints), computes compound `ALTER TABLE` lock supremums and transaction lock-escalation graphs, diffs against SARIF/JSON baselines (`--baseline`), simulates FIFO head-of-line read/write blocking, and emits text, JSON, GitHub PR Markdown, or OASIS SARIF v2.1.0 output with parseable replacement SQL.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/pg-lock-lint-plate-dark.svg">
  <img src="assets/pg-lock-lint-plate.svg" alt="pg-lock-lint static analysis pipeline, ProcSleep wait-queue simulation chart, and 316/316 live PostgreSQL 14-17 empirical verification matrix" width="1120" height="560">
</picture>

## Why PostgreSQL DDL Causes Outages on Metadata-Only Changes

Two separate PostgreSQL internals turn routine schema migrations into production incidents:

1. **FIFO `ProcSleep` head-of-line lock pileups (`src/backend/storage/lmgr/proc.c`).** Even when `ALTER TABLE ... ADD COLUMN bio text` needs `< 1 ms` of catalog work and does not rewrite the heap, it requests `AccessExclusiveLock`. If a single `1.5 s` analytical `SELECT` holds `AccessShareLock`, the `AccessExclusiveLock` request enters the relation's wait queue. PostgreSQL denies every subsequent `AccessShareLock` reader that conflicts with an *ungranted waiter* ahead of it. At `500` `SELECT`/s and `120` DML/s, that single `1.5 s` slow reader stalls **`930` queries** (`750` reads + `180` writes) behind a metadata-only `ALTER TABLE`. Bounding the acquisition with `SET LOCAL lock_timeout = '50ms'` inside `BEGIN ... COMMIT` aborts cleanly at `50 ms` (`31` briefly queued queries, `0` remaining waiters after `ProcLockWakeup`) so an application retry loop can acquire the lock between long readers. Synthesized single-shot recipes default to `SET LOCAL lock_timeout = '2s'` as a safe ceiling when run without an outer retry loop; tighten to `'50ms'`–`'250ms'` when wrapping migrations in automated retries.
2. **Silent full-table heap rewrites (`pg_class.relfilenode` replacement).** In PostgreSQL 11+, `ADD COLUMN ... DEFAULT now()` is metadata-only (`STABLE` expression stored in `pg_attribute.attmissingval`), whereas `DEFAULT random()`, `clock_timestamp()`, `gen_random_uuid()`, `nextval(...)`, `serial`, or `GENERATED ALWAYS AS (...) STORED` rewrites every heap page under `AccessExclusiveLock`. Similarly, `ALTER COLUMN TYPE` is metadata-only for unconstrained widening (`varchar(32) -> varchar(128)`, `varchar -> text`, `cidr -> inet`, or `timestamp -> timestamptz` when `TimeZone = 'UTC'`), but rewrites the heap and rebuilds indexes when narrowing `varchar`, widening `int4 -> int8`, or casting `timestamp -> timestamptz` outside `UTC`.

## Rules (`PGL001`–`PGL017`)

| Rule | Triggering DDL Shape | Strongest Relation Lock | Heap Rewrite | Synthesized Safe Migration Pattern |
|---|---|---|---|---|
| `PGL001` | `CREATE [UNIQUE] INDEX` without `CONCURRENTLY` on existing table, or `CONCURRENTLY` inside tx | `ShareLock` / `ShareUpdateExclusiveLock` | `false` | `CREATE [UNIQUE] INDEX CONCURRENTLY ...;` outside transaction |
| `PGL002` | `DROP INDEX` without `CONCURRENTLY` on existing table, or `CONCURRENTLY` inside tx | `AccessExclusiveLock` / `ShareUpdateExclusiveLock` | `false` | `DROP INDEX CONCURRENTLY ...;` outside transaction |
| `PGL003` | `ADD COLUMN` with volatile/UDF default, `serial`, `IDENTITY`, or `GENERATED ... STORED` | `AccessExclusiveLock` | `true` | Nullable `ADD COLUMN` + `ALTER COLUMN SET DEFAULT` + `ctid`-ranged backfill |
| `PGL004` | `ADD CONSTRAINT ... FOREIGN KEY` without `NOT VALID` | `ShareRowExclusiveLock` (or compound supremum) | `false` (or inherited) | `ADD CONSTRAINT ... NOT VALID` under `lock_timeout` + `VALIDATE CONSTRAINT` |
| `PGL005` | `ADD CONSTRAINT ... CHECK` without `NOT VALID` | `AccessExclusiveLock` | `false` (or inherited) | `ADD CONSTRAINT ... NOT VALID` under `lock_timeout` + `VALIDATE CONSTRAINT` |
| `PGL006` | `ALTER COLUMN SET NOT NULL` (or inline `ADD COLUMN ... NOT NULL` without default) without validated `CHECK` | `AccessExclusiveLock` | `false` | `CHECK (col IS NOT NULL) NOT VALID` -> `VALIDATE CONSTRAINT` -> `SET NOT NULL` -> `DROP CONSTRAINT` |
| `PGL007` | `ALTER COLUMN TYPE` requiring heap rewrite (or unproven prior column type) | `AccessExclusiveLock` | `true` | Shadow column + `BEFORE INSERT OR UPDATE` PL/pgSQL sync trigger + `IS DISTINCT FROM` batched backfill + column swap |
| `PGL008` | `AccessExclusiveLock` DDL without active `SET [LOCAL] lock_timeout` | `AccessExclusiveLock` | `false` (or `true` for rewrites) | `BEGIN; SET LOCAL lock_timeout = '2s'; ...; COMMIT;` |
| `PGL009` | `ADD CONSTRAINT UNIQUE` / `PRIMARY KEY` without `USING INDEX` | `AccessExclusiveLock` | `false` | `CREATE UNIQUE INDEX CONCURRENTLY` + `ADD CONSTRAINT ... USING INDEX` (preceded by safe `NOT NULL` pattern for `PRIMARY KEY`) |
| `PGL010` | `VACUUM FULL` | `AccessExclusiveLock` | `true` | Online `VACUUM (ANALYZE)` |
| `PGL011` | `REINDEX` without `CONCURRENTLY`, or `CONCURRENTLY` inside tx | `AccessExclusiveLock` / `ShareUpdateExclusiveLock` | `false` | `REINDEX INDEX/TABLE CONCURRENTLY ...;` outside transaction |
| `PGL012` | `CLUSTER` | `AccessExclusiveLock` | `true` | `ALTER TABLE ... CLUSTER ON <idx>;` (`ShareUpdateExclusiveLock` metadata) |
| `PGL013` | `ATTACH PARTITION` without matching validated bound `CHECK`, or non-concurrent / in-tx `DETACH PARTITION` | `AccessExclusiveLock` / `ShareUpdateExclusiveLock` | `false` | Bound-predicate `CHECK (...) NOT VALID` -> `VALIDATE` -> `ATTACH PARTITION`; `DETACH PARTITION ... CONCURRENTLY` |
| `PGL014` | `TRUNCATE` on existing table | `AccessExclusiveLock` | `true` | Bounded `DELETE FROM ... WHERE ctid IN (SELECT ctid ... LIMIT 10000)` + `VACUUM (ANALYZE)` |
| `PGL015` | Multi-statement transaction holding `>= ShareLock` across subsequent DML/query/`DO`, upgrading a weaker lock to `>= ShareLock` (`40P01` risk), or chaining blocking DDL across distinct existing tables | Amplified `ShareLock`..`AccessExclusiveLock` | `false` (or inherited) | Split into isolated short `BEGIN; SET LOCAL lock_timeout = '2s'; <ddl>; COMMIT;` blocks; run DML/backfills outside DDL transactions |
| `PGL016` | Mid-transaction `lock_timeout` reset/disable (`RESET lock_timeout`, `RESET ALL`, `SET [LOCAL] lock_timeout TO DEFAULT` / `'0'`) before blocking DDL, or unprotected `Share`/`ShareRowExclusive`/`Exclusive` DDL or `LOCK TABLE` without `NOWAIT` | `ShareLock`..`AccessExclusiveLock` | `false` | Set `SET LOCAL lock_timeout = '2s';` at transaction start and never reset before blocking DDL completes |
| `PGL017` | `VALIDATE CONSTRAINT` collapsed into the same `ALTER TABLE` or transaction while `>= ShareRowExclusiveLock` is acquired/held on that relation | `ShareRowExclusiveLock` / `AccessExclusiveLock` | Inherited supremum | Commit `ADD CONSTRAINT ... NOT VALID` (or sibling DDL) in Tx 1, then run standalone `ALTER TABLE ... VALIDATE CONSTRAINT ...;` |

Tables created earlier in the same migration file are tracked in `CatalogTracker` and exempted from existing-table lock warnings unless rolled back via `ROLLBACK` or `ROLLBACK TO SAVEPOINT`.

## Measured Results

All measurements were recorded on an `AMD Ryzen 7 9700X 8-Core Processor` (`16` hardware threads, host `loadavg 41.63`; CPU only; GPU: not measured). Across the `79`-case live matrix (`60` v0.1 DDL shapes + `19` v0.2 transaction & compound `ALTER TABLE` shapes, `316 / 316` total across PostgreSQL `14`–`17`), `57` v0.1 fixtures compare `pg_locks` and `pg_class.relfilenode` directly (`50` inside `BEGIN ... ROLLBACK` and `7` non-transactional `CONCURRENTLY` / `VACUUM` fixtures via 2-session probes), the `3` illegal in-transaction `CONCURRENTLY` fixtures (`5`, `10`, `56`) assert live `SQLSTATE 25001` rejection, fixture `36` sets `TimeZone = 'Asia/Kolkata'` in PostgreSQL to confirm the non-UTC `timestamp -> timestamptz` heap rewrite predicted when `UTC` is unproven, and the `19` v0.2 fixtures verify compound `ALTER TABLE` lock supremums, `relfilenode` rewrites, savepoint lock release, `SHOW lock_timeout` resets, and a deterministic 2-session `PGL015` `ProcSleep` blocking proof on every PostgreSQL major version (`14`–`17`).

| Benchmark / Verification Suite | Method & Sample Size | Measured Result |
|---|---|---|
| Live PostgreSQL `14.25` empirical matrix | `79` DDL & tx shapes (`60` v0.1 + `19` v0.2 `pg_locks`+`relfilenode`, `PGL015` 2-session proof) | **`79 / 79` matched** (`0` discrepancies, `3.87 s`) |
| Live PostgreSQL `15.20` empirical matrix | `79` DDL & tx shapes (`60` v0.1 + `19` v0.2 `pg_locks`+`relfilenode`, `PGL015` 2-session proof) | **`79 / 79` matched** (`0` discrepancies, `10.52 s`) |
| Live PostgreSQL `16.16` empirical matrix | `79` DDL & tx shapes (`60` v0.1 + `19` v0.2 `pg_locks`+`relfilenode`, `PGL015` 2-session proof) | **`79 / 79` matched** (`0` discrepancies, `11.94 s`) |
| Live PostgreSQL `17.12` empirical matrix | `79` DDL & tx shapes (`60` v0.1 + `19` v0.2 `pg_locks`+`relfilenode`, `PGL015` 2-session proof) | **`79 / 79` matched** (`0` discrepancies, `2.98 s`) |
| End-to-end CLI + SARIF v2.1.0 pass (`check`) | `61` `.sql` files (`60` DDL cases), release binary, `n = 200` (`loadavg 41.63`, `benches/results.json`) | **`3.51 ms` p50** (`3.06 ms` min · `6.43 ms` p95 · `15.86 ms` max) |
| End-to-end v0.2 Flyway `scan` + `--baseline` SARIF pass | `21` Flyway `.sql` files (`20` v0.2 cases, `14` suppressed, `1` active), release binary, `n = 200` (`loadavg 41.63`, `benches/results_v02.json`) | **`2.96 ms` p50** (`2.73 ms` min · `4.71 ms` p95 · `5.12 ms` max) |
| `ProcSleep` queue pileup (`500` read RPS + `120` write RPS, `1.5 s` reader) | Discrete-event simulation (`tests/queue_pileup.rs`) | **`930` stalled** (no timeout) vs **`60` writes** (`500 ms` sync `CREATE INDEX`, `0` reads) vs **`31`** (`50 ms` timeout) vs **`0`** (`CONCURRENTLY`) |

## What Did Not Work & Empirical Calibration

1. **Single-session `BEGIN ... ROLLBACK` lock probing fails on non-transactional DDL.** `CREATE INDEX CONCURRENTLY`, `DROP INDEX CONCURRENTLY`, `REINDEX ... CONCURRENTLY`, and `VACUUM FULL` raise `SQLSTATE 25001` (`cannot run inside a transaction block`), and once an autocommit command returns, its `pg_locks` entries are already gone. `tests/live_pg_locks_matrix.rs` solves this deterministically without `pg_sleep` races: Session A starts `BEGIN ISOLATION LEVEL REPEATABLE READ;` and executes `SELECT count(*) FROM <rel>;`, pinning a persistent `PGPROC.xmin` (`backend_xmin`) snapshot while idle in transaction so `CREATE [UNIQUE] INDEX CONCURRENTLY` and `REINDEX ... CONCURRENTLY` acquire their session-level `ShareUpdateExclusiveLock` (`granted = true`) and park deterministically inside PostgreSQL's `WaitForOlderSnapshots()` (whereas an idle `READ COMMITTED` session has `xmin = 0` and is skipped), while holding `AccessShareLock` on `<rel>` so `DROP INDEX CONCURRENTLY` parks deterministically inside `WaitForLockers()`, then commits. For `VACUUM FULL` vs `VACUUM (ANALYZE)`, Session A holds `ShareUpdateExclusiveLock` to observe the exact requested lock mode in `pg_locks` before releasing Session B to verify `relfilenode` rotation.
2. **Volatile function denylists miss user-defined functions.** Checking a fixed list of volatile functions (`random()`, `clock_timestamp()`) silently misclassified `DEFAULT custom_volatile_fn()` as a fast metadata default. `src/expr_types.rs` inverts the test to an allow-list of `IMMUTABLE` and `STABLE` `pg_catalog` built-ins; any unknown or schema-qualified function is treated as volatile.
3. **Catalog lock subtleties uncovered by live `pg_locks` runs.** Empirical runs against PostgreSQL `14`–`17` showed that `ALTER TABLE ... CLUSTER ON idx` takes `ShareUpdateExclusiveLock` (`tablecmds.c` `AT_ClusterOn`) rather than `AccessExclusiveLock`, `ALTER TABLE ... DISABLE TRIGGER USER` takes `ShareRowExclusiveLock`, `ALTER INDEX ... RENAME` takes `ShareUpdateExclusiveLock` on the index only, and non-concurrent `REINDEX TABLE` takes `ShareLock` on the heap *plus* `AccessExclusiveLock` on every existing index—blocking planner `AccessShareLock` reads in practice.
4. **Identifier quoting and NULL-loop hazards in generated SQL.** Naive `WHERE shadow_col IS NULL LIMIT 5000` backfills spin forever once `> 5,000` source rows are legitimately `NULL`, and unquoted SQL keywords like `"current_user"` or `"left"` corrupt data or fail to parse. Generated recipes query `pg_query::scan` (`KeywordKind`) to quote every reserved/column/type-function keyword and filter expand/contract backfills with `IS DISTINCT FROM` behind a `BEFORE INSERT OR UPDATE` sync trigger.

## Quickstart & CLI Usage

```bash
cargo build --release --offline --locked

# Human-readable terminal output (exits 0 = safe, 1 = blocking hazard, 2 = parse/load/usage error)
./target/release/pg-lock-lint check path/to/migrations --pg 17 --format text

# Framework-aware directory scan (auto|flyway|goose|prisma|raw; pass the real non-symlink path)
./target/release/pg-lock-lint scan db/migrations --framework flyway --pg 17 --format sarif > baseline.sarif

# Diff PR migrations against a grandfathered SARIF or JSON baseline (run from repo root for CWD-relative paths)
./target/release/pg-lock-lint scan db/migrations \
  --framework flyway \
  --baseline baseline.sarif \
  --pg 17 --format sarif > pr.sarif

# Allow empty migration directories explicitly (default fails closed with exit 2 on 0 files or 0 statements)
./target/release/pg-lock-lint scan db/migrations --framework goose --allow-empty --format text

# OASIS SARIF v2.1.0 with custom read/write traffic profile
./target/release/pg-lock-lint check path/to/migrations \
  --pg 17 --format sarif \
  --read-rps 500 --write-rps 120 --slow-query-ms 1500 > pg-lock-lint.sarif

# Compact GitHub Pull Request comment Markdown
./target/release/pg-lock-lint check path/to/migrations --pg 17 --format pr-markdown
```

### Baseline Diffing (`--baseline <file>`)

- Supported on both `check` and `scan`; auto-detects `pg-lock-lint` OASIS SARIF v2.1.0 (`runs[*].results`) and `pg-lock-lint` JSON (`hazards` + `suppressed_hazards`), including v0.1 SARIF baselines without `partialFingerprints`.
- Run `pg-lock-lint` from the repository root so `m/001.sql`, `./m/001.sql`, and `$PWD/m/001.sql` normalize to identical CWD-relative paths.
- Fingerprints bind `SHA-256("v1\x1f<canonical_path>\x1f<rule_id>\x1f<target_relation>\x1f<pg_lock_mode>")` (line-number independent, first-fit multiset quota per fingerprint). Adding a duplicate hazard or escalating a lock mode (e.g., `ShareRowExclusiveLock -> AccessExclusiveLock`) exceeds or invalidates the baseline and fails closed (`exit 1`).
- Suppressed findings remain in SARIF output annotated with standard SARIF 2.1.0 `suppressions` (`kind: "external"`, `status: "accepted"`) so re-feeding SARIF output as `--baseline` is idempotent.
- Missing, unreadable, oversized (exceeding the bounded file-read safety cap), malformed, foreign-tool SARIF, invalid-URI (`%ZZ`/`%00`/bad UTF-8), or incomplete parse baselines (`executionSuccessful: false` / non-empty `parse_errors`) fail closed with **exit `2`**.

### Migration Dialect Scope

- **Raw `.sql`:** Parsed directly via `libpg_query` 17.7 with explicit `BEGIN`/`COMMIT`/`ROLLBACK` and `SAVEPOINT` transaction tracking.
- **`Flyway`:** Discovers `V*__*.sql` (sorted numerically by `.`/`_`-delimited version segments so `V2` precedes `V10`, warning on duplicate effective versions like `V1` and `V1.0`), skips `U*__*.sql` undo scripts, and orders `R__*.sql` repeatable migrations last. Honors `-- flyway:executeInTransaction=false|true` headers and non-symlink sibling `<filename>.conf` overrides; otherwise auto-detects Flyway's PostgreSQL non-transactional statements (`CREATE/DROP INDEX CONCURRENTLY`, `VACUUM`, `CREATE/DROP DATABASE|TABLESPACE|SUBSCRIPTION`, `ALTER SYSTEM`, `DISCARD ALL`, `REINDEX SCHEMA|DATABASE|SYSTEM`), classifying plain `ANALYZE` and `SET` as transactional under Flyway's assumed defaults (`mixed = false`, `group = false`; `group = true` single-transaction batching is not modeled).
- **`sqlx`:** Recognizes `.up.sql` / `.down.sql` pairs (skipping `.down.sql`) and top-of-file `-- no-transaction` directives.
- **`Goose`:** Extracts `-- +goose Up` sections (ignoring `-- +goose Down`, stripping `-- +goose StatementBegin`/`StatementEnd` while preserving exact 1-indexed line numbers across LF and CRLF) and honors `-- +goose NO TRANSACTION`.
- **`Prisma`:** Recognizes `migrations/*/migration.sql` (and sibling `migration_lock.toml` directories, ignoring `migration_lock.toml`) as implicit transactions ordered deterministically by migration folder name.
- **`Alembic` (`.py`):** Scans `def upgrade():` for single-line `op.execute("...")` / `op.execute(sa.text("..."))` string literals and indentation-scoped `with ... autocommit_block():` blocks. Dynamic or multi-line `op.execute(...)` calls report a parse error (exit `2`). Python DDL helpers (`op.add_column`, `op.alter_column`, `op.create_index`, `op.batch_alter_table`, etc.) are not translated into SQL; skipped `op.*` helper calls emit non-fatal loader warnings across text, JSON, PR Markdown, and SARIF `toolExecutionNotifications` (`level: "warning"`, exit code unchanged). For full Alembic helper coverage, render SQL via `alembic upgrade --sql` and pass the rendered `.sql` to `pg-lock-lint`.
- **Directory confinement (`scan` & `check`):** Both `scan` and `check` reject symlinked directory roots (with or without trailing `/`) with **exit `2`**—pass the real directory path. Beneath the root, `scan` skips all symlinks (files, directories, broken links, and `.conf` siblings), verifies open-file `dev`/`ino` against `lstat` on Unix to close symlink-swap TOCTOU, logs only repo-relative link paths in warnings, and warns when `MAX_WALK_DEPTH` (`64`) truncates deep trees.

## Verification

```bash
./scripts/verify.sh && ./scripts/security.sh --no-fetch
./scripts/bench.sh
```

- `./scripts/verify.sh` configures `libclang` / `DOCS_RS` for `libpg_query` and runs `cargo fmt --all -- --check`, `cargo clippy --all-targets --offline --locked -- -D warnings`, and `cargo test --all-targets --offline --locked` (unit 60-DDL matrix, transaction lock-escalation graph, compound `ALTER TABLE` supremum, `scan` framework walker, `--baseline` diffing, rule edge cases, catalog scoping, `ProcSleep` queue pileup simulation, SARIF CLI, and plate-README parity tests).
- `./scripts/bench.sh` builds the release binary strictly `--offline --locked` and runs `examples/bench_cli_sarif.rs` offline across both the `61`-file `check` corpus (`benches/results.json`) and the `21`-file v0.2 Flyway `scan --baseline` corpus (`benches/results_v02.json`, `warmup = 10`, `n = 200`).
- `./scripts/security.sh` fetches SHA-256-pinned scanner binaries (`gitleaks`, `cargo-audit`) and the RustSec advisory DB on first run, then runs `gitleaks git`, `gitleaks dir`, and `cargo-audit audit --deny warnings` (pass `--no-fetch` when offline with cached `.toolchain/bin` binaries and a cached RustSec DB).

### Reproducing the Live PostgreSQL 14–17 Verification Matrix

```bash
docker run --pull=never -d --rm --name pg-lock-lint-pg17 \
  -e POSTGRES_PASSWORD=testpassword -p 127.0.0.1:55417:5432 postgres:17-alpine
DATABASE_URL="postgres://postgres:testpassword@127.0.0.1:55417/postgres" \
  cargo test --test live_pg_locks_matrix --offline --locked -- --ignored --test-threads=1 --nocapture
docker rm -f pg-lock-lint-pg17
```

## License

MIT — Copyright (c) 2026 Paul E. Bergeron. See [LICENSE](LICENSE). Embedded SVG plate fonts are licensed under the SIL Open Font License, Version 1.1; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
