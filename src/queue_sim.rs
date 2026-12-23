use crate::{PgLockMode, TrafficProfile};
use std::collections::VecDeque;

const MAX_DISCRETE_EVENTS: f64 = 250_000.0;
const SHORT_QUERY_DURATION_MS: f64 = 0.5;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct QueueSimConfig {
    pub ddl_lock: PgLockMode,
    pub traffic: TrafficProfile,
    pub lock_timeout_ms: Option<u64>,
    pub ddl_exec_ms: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct QueueSimResult {
    pub ddl_aborted_on_timeout: bool,
    pub stalled_readers: u64,
    pub stalled_writers: u64,
    pub total_stalled_queries: u64,
    pub remaining_waiters_after_abort: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Actor {
    SlowReader,
    Ddl,
    Reader,
    Writer,
}

#[derive(Clone, Copy, Debug)]
struct HeldLock {
    actor: Actor,
    mode: PgLockMode,
    release_ms: f64,
}

#[derive(Clone, Copy, Debug)]
struct Waiter {
    actor: Actor,
    mode: PgLockMode,
    hold_ms: f64,
    timeout_ms: Option<f64>,
}

pub fn estimate_hazard_blocked_queries(
    max_lock: PgLockMode,
    rewrites_heap: bool,
    lock_timeout_ms: Option<u64>,
    traffic: TrafficProfile,
) -> u64 {
    if !max_lock.blocks_reads() && !max_lock.blocks_writes() {
        return 0;
    }
    let ddl_exec_ms = if max_lock != PgLockMode::AccessExclusive || rewrites_heap {
        traffic.slow_reader_ms
    } else {
        0
    };
    simulate_lock_queue(QueueSimConfig {
        ddl_lock: max_lock,
        traffic,
        lock_timeout_ms,
        ddl_exec_ms,
    })
    .total_stalled_queries
}

pub fn simulate_lock_queue(cfg: QueueSimConfig) -> QueueSimResult {
    let (read_rps, write_rps) = (
        sanitize_rps(cfg.traffic.select_rps),
        sanitize_rps(cfg.traffic.write_rps),
    );
    let (slow_ms, exec_ms) = (cfg.traffic.slow_reader_ms as f64, cfg.ddl_exec_ms as f64);
    let horizon_ms = slow_ms + exec_ms;

    if (read_rps + write_rps) * (horizon_ms / 1_000.0) > MAX_DISCRETE_EVENTS {
        return closed_form_fallback(cfg, read_rps, write_rps);
    }

    let mut held: Vec<HeldLock> = Vec::new();
    let mut wait_queue: VecDeque<Waiter> = VecDeque::new();
    let mut res = QueueSimResult::default();

    if cfg.traffic.slow_reader_ms > 0 {
        held.push(HeldLock {
            actor: Actor::SlowReader,
            mode: PgLockMode::AccessShare,
            release_ms: slow_ms,
        });
    }

    if can_grant(cfg.ddl_lock, &held, &wait_queue) {
        if exec_ms > 0.0 {
            held.push(HeldLock {
                actor: Actor::Ddl,
                mode: cfg.ddl_lock,
                release_ms: exec_ms,
            });
        }
    } else if cfg.lock_timeout_ms == Some(0) {
        res.ddl_aborted_on_timeout = true;
        return res;
    } else {
        wait_queue.push_back(Waiter {
            actor: Actor::Ddl,
            mode: cfg.ddl_lock,
            hold_ms: exec_ms,
            timeout_ms: cfg.lock_timeout_ms.map(|m| m as f64),
        });
    }

    let (mut read_idx, mut write_idx) = (0u64, 0u64);
    while held.iter().any(|h| h.actor == Actor::Ddl)
        || wait_queue.iter().any(|w| w.actor == Actor::Ddl)
    {
        let next_rel = held
            .iter()
            .map(|h| h.release_ms)
            .fold(f64::INFINITY, f64::min);
        let next_to = wait_queue
            .iter()
            .filter_map(|w| w.timeout_ms)
            .fold(f64::INFINITY, f64::min);
        let next_read = next_arrival_ms(read_rps, read_idx, horizon_ms);
        let next_write = next_arrival_ms(write_rps, write_idx, horizon_ms);
        let t = next_rel.min(next_to).min(next_read).min(next_write);
        if !t.is_finite() {
            break;
        }

        if (next_to - t).abs() <= 1e-9 {
            wait_queue.retain(|w| w.timeout_ms != Some(next_to));
            res.ddl_aborted_on_timeout = true;
            proc_lock_wakeup(t, &mut held, &mut wait_queue);
            res.remaining_waiters_after_abort = wait_queue.len();
        } else if (next_rel - t).abs() <= 1e-9 {
            held.retain(|h| h.release_ms > t + 1e-9);
            proc_lock_wakeup(t, &mut held, &mut wait_queue);
        } else if next_read <= next_write {
            read_idx += 1;
            handle_arrival(
                t,
                Actor::Reader,
                PgLockMode::AccessShare,
                &mut held,
                &mut wait_queue,
                &mut res,
            );
        } else {
            write_idx += 1;
            handle_arrival(
                t,
                Actor::Writer,
                PgLockMode::RowExclusive,
                &mut held,
                &mut wait_queue,
                &mut res,
            );
        }
    }

    res.total_stalled_queries = res.stalled_readers.saturating_add(res.stalled_writers);
    res
}

fn handle_arrival(
    now: f64,
    actor: Actor,
    mode: PgLockMode,
    held: &mut Vec<HeldLock>,
    wait_queue: &mut VecDeque<Waiter>,
    res: &mut QueueSimResult,
) {
    if can_grant(mode, held, wait_queue) {
        held.push(HeldLock {
            actor,
            mode,
            release_ms: now + SHORT_QUERY_DURATION_MS,
        });
    } else {
        if actor == Actor::Reader {
            res.stalled_readers += 1;
        } else {
            res.stalled_writers += 1;
        }
        wait_queue.push_back(Waiter {
            actor,
            mode,
            hold_ms: SHORT_QUERY_DURATION_MS,
            timeout_ms: None,
        });
    }
}

fn can_grant(mode: PgLockMode, held: &[HeldLock], wait_queue: &VecDeque<Waiter>) -> bool {
    !held.iter().any(|h| mode.conflicts_with(h.mode))
        && !wait_queue.iter().any(|w| mode.conflicts_with(w.mode))
}

fn proc_lock_wakeup(now: f64, held: &mut Vec<HeldLock>, wait_queue: &mut VecDeque<Waiter>) {
    let mut ungranted: VecDeque<Waiter> = VecDeque::new();
    while let Some(w) = wait_queue.pop_front() {
        let blocked = held.iter().any(|h| w.mode.conflicts_with(h.mode))
            || ungranted.iter().any(|u| w.mode.conflicts_with(u.mode));
        if !blocked {
            if w.hold_ms > 0.0 {
                held.push(HeldLock {
                    actor: w.actor,
                    mode: w.mode,
                    release_ms: now + w.hold_ms,
                });
            }
        } else {
            ungranted.push_back(w);
        }
    }
    *wait_queue = ungranted;
}

fn next_arrival_ms(rps: f64, idx: u64, horizon_ms: f64) -> f64 {
    if rps <= 0.0 {
        return f64::INFINITY;
    }
    let t = ((idx as f64) + 0.5) * 1_000.0 / rps;
    if t < horizon_ms {
        t
    } else {
        f64::INFINITY
    }
}

fn sanitize_rps(rps: f64) -> f64 {
    if rps.is_finite() && rps > 0.0 {
        rps
    } else {
        0.0
    }
}

fn closed_form_fallback(cfg: QueueSimConfig, read_rps: f64, write_rps: f64) -> QueueSimResult {
    let waits_on_reader =
        cfg.ddl_lock.conflicts_with(PgLockMode::AccessShare) && cfg.traffic.slow_reader_ms > 0;
    let aborted = waits_on_reader
        && cfg
            .lock_timeout_ms
            .is_some_and(|to| to < cfg.traffic.slow_reader_ms);
    let wait_ms = if waits_on_reader {
        cfg.lock_timeout_ms
            .map_or(cfg.traffic.slow_reader_ms, |to| {
                to.min(cfg.traffic.slow_reader_ms)
            })
    } else {
        0
    };
    let secs = (wait_ms.saturating_add(if aborted { 0 } else { cfg.ddl_exec_ms }) as f64) / 1_000.0;
    let sr = if cfg.ddl_lock.blocks_reads() {
        (read_rps * secs).floor() as u64
    } else {
        0
    };
    let sw = if cfg.ddl_lock.blocks_writes() {
        (write_rps * secs).floor() as u64
    } else {
        0
    };
    QueueSimResult {
        ddl_aborted_on_timeout: aborted,
        stalled_readers: sr,
        stalled_writers: sw,
        total_stalled_queries: sr.saturating_add(sw),
        remaining_waiters_after_abort: 0,
    }
}
