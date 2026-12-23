use pg_lock_lint::queue_sim::{simulate_lock_queue, QueueSimConfig};
use pg_lock_lint::{analyze_sql, PgLockMode, PgVersion, TrafficProfile};

#[test]
fn procsleep_fifo_head_of_line_pileup_stalls_930_queries_vs_fast_lock_timeout() {
    let traffic = TrafficProfile {
        select_rps: 500.0,
        write_rps: 120.0,
        slow_reader_ms: 1_500,
    };

    // Unprotected AccessExclusive behind a 1.5s AccessShare slow reader blocks
    // all arriving 500 RPS reads (750) + 120 RPS writes (180) = 930 queries.
    let unbounded = simulate_lock_queue(QueueSimConfig {
        ddl_lock: PgLockMode::AccessExclusive,
        traffic,
        lock_timeout_ms: None,
        ddl_exec_ms: 0,
    });
    assert!(!unbounded.ddl_aborted_on_timeout);
    assert_eq!(unbounded.stalled_readers, 750);
    assert_eq!(unbounded.stalled_writers, 180);
    assert_eq!(unbounded.total_stalled_queries, 930);

    // Fast-abort lock_timeout (NOWAIT / 0ms or 1ms abort + retry once slow reader clears)
    // aborts before reader pileup -> 0 stalled readers.
    let fast_abort = simulate_lock_queue(QueueSimConfig {
        ddl_lock: PgLockMode::AccessExclusive,
        traffic,
        lock_timeout_ms: Some(0),
        ddl_exec_ms: 0,
    });
    assert!(fast_abort.ddl_aborted_on_timeout);
    assert_eq!(fast_abort.stalled_readers, 0);
    assert_eq!(fast_abort.stalled_writers, 0);
    assert_eq!(fast_abort.total_stalled_queries, 0);

    // Bounded 50ms lock_timeout aborts at 50ms and ProcLockWakeup immediately drains waitProcs,
    // leaving 0 readers stalled across the remaining 1,450ms of the slow reader.
    let bounded_50ms = simulate_lock_queue(QueueSimConfig {
        ddl_lock: PgLockMode::AccessExclusive,
        traffic,
        lock_timeout_ms: Some(50),
        ddl_exec_ms: 0,
    });
    assert!(bounded_50ms.ddl_aborted_on_timeout);
    assert_eq!(bounded_50ms.stalled_readers, 25);
    assert_eq!(bounded_50ms.stalled_writers, 6);
    assert_eq!(bounded_50ms.remaining_waiters_after_abort, 0);
}

#[test]
fn share_and_share_update_exclusive_queue_semantics_and_hazard_wiring() {
    let traffic = TrafficProfile {
        select_rps: 500.0,
        write_rps: 120.0,
        slow_reader_ms: 1_500,
    };

    // ShareLock (CREATE INDEX without CONCURRENTLY) does NOT conflict with AccessShare:
    // grants immediately alongside the slow reader; during 500ms index build, 0 reads block and 60 writes block.
    let share_sim = simulate_lock_queue(QueueSimConfig {
        ddl_lock: PgLockMode::Share,
        traffic,
        lock_timeout_ms: None,
        ddl_exec_ms: 500,
    });
    assert_eq!(share_sim.stalled_readers, 0);
    assert_eq!(share_sim.stalled_writers, 60);

    // ShareUpdateExclusiveLock (CONCURRENTLY / VALIDATE CONSTRAINT) blocks neither reads nor writes.
    let sue_sim = simulate_lock_queue(QueueSimConfig {
        ddl_lock: PgLockMode::ShareUpdateExclusive,
        traffic,
        lock_timeout_ms: None,
        ddl_exec_ms: 1_000,
    });
    assert_eq!(sue_sim.total_stalled_queries, 0);

    // End-to-end analyze_sql wires simulated_blocked_queries onto StatementHazard:
    let rep = analyze_sql(
        "pileup.sql",
        "ALTER TABLE users ADD COLUMN nick text;",
        PgVersion::V17,
        traffic,
    )
    .unwrap();
    assert_eq!(rep.hazards.len(), 1);
    assert_eq!(rep.hazards[0].rule_id, "PGL008");
    assert_eq!(rep.hazards[0].simulated_blocked_queries, 930);
}

#[test]
fn high_event_count_queue_simulation_runs_in_linear_time() {
    let t0 = std::time::Instant::now();
    let res = simulate_lock_queue(QueueSimConfig {
        ddl_lock: PgLockMode::AccessExclusive,
        traffic: TrafficProfile {
            select_rps: 500.0,
            write_rps: 120.0,
            slow_reader_ms: 300_000,
        },
        lock_timeout_ms: None,
        ddl_exec_ms: 0,
    });
    assert_eq!(res.total_stalled_queries, 186_000);
    assert!(
        t0.elapsed().as_secs() < 10,
        "O(1) arrival check must finish 186k events well under 10s even in debug builds, took {:?}",
        t0.elapsed()
    );
}
