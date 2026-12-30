use crate::{PgLockMode, TrafficProfile};
use std::collections::VecDeque;

const MAX_DISCRETE_EVENTS: f64 = 250_000.0;
const SHORT_QUERY_DURATION_MS: f64 = 0.5;
const ALL_LOCK_MODES: [PgLockMode; 8] = [
    PgLockMode::AccessShare,
    PgLockMode::RowShare,
    PgLockMode::RowExclusive,
    PgLockMode::ShareUpdateExclusive,
    PgLockMode::Share,
    PgLockMode::ShareRowExclusive,
    PgLockMode::Exclusive,
    PgLockMode::AccessExclusive,
];

/// Configuration for `simulate_lock_queue`.
/// `lock_timeout_ms`: `None` models `lock_timeout = 0` (disabled / unbounded wait),
/// `Some(0)` models `NOWAIT` immediate abort, and `Some(ms)` (`ms >= 1`) models `SET [LOCAL] lock_timeout`.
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

#[derive(Default)]
struct LockState {
    held: Vec<HeldLock>,
    held_counts: [usize; 8],
    wait_queue: VecDeque<Waiter>,
    wait_counts: [usize; 8],
    ddl_held: bool,
    ddl_waiting: bool,
}

impl LockState {
    fn grant(&mut self, actor: Actor, mode: PgLockMode, release_ms: f64) {
        self.held_counts[(mode as usize) - 1] += 1;
        if actor == Actor::Ddl {
            self.ddl_held = true;
        }
        self.held.push(HeldLock {
            actor,
            mode,
            release_ms,
        });
    }

    fn enqueue(&mut self, w: Waiter) {
        self.wait_counts[(w.mode as usize) - 1] += 1;
        if w.actor == Actor::Ddl {
            self.ddl_waiting = true;
        }
        self.wait_queue.push_back(w);
    }

    fn can_grant(&self, mode: PgLockMode) -> bool {
        !conflicts_counts(mode, &self.held_counts) && !conflicts_counts(mode, &self.wait_counts)
    }

    fn release_expired(&mut self, now: f64) {
        let mut counts = [0usize; 8];
        let mut ddl_held = false;
        self.held.retain(|h| {
            let keep = h.release_ms > now + 1e-9;
            if keep {
                counts[(h.mode as usize) - 1] += 1;
                if h.actor == Actor::Ddl {
                    ddl_held = true;
                }
            }
            keep
        });
        self.held_counts = counts;
        self.ddl_held = ddl_held;
    }

    fn wakeup(&mut self, now: f64) {
        let mut ungranted: VecDeque<Waiter> = VecDeque::new();
        let mut new_wait_counts = [0usize; 8];
        let mut still_ddl = false;
        while let Some(w) = self.wait_queue.pop_front() {
            let blocked = conflicts_counts(w.mode, &self.held_counts)
                || conflicts_counts(w.mode, &new_wait_counts);
            if !blocked {
                if w.hold_ms > 0.0 {
                    self.grant(w.actor, w.mode, now + w.hold_ms);
                }
            } else {
                if w.actor == Actor::Ddl {
                    still_ddl = true;
                }
                new_wait_counts[(w.mode as usize) - 1] += 1;
                ungranted.push_back(w);
            }
        }
        self.wait_counts = new_wait_counts;
        self.ddl_waiting = still_ddl;
        self.wait_queue = ungranted;
    }
}

fn conflicts_counts(mode: PgLockMode, counts: &[usize; 8]) -> bool {
    ALL_LOCK_MODES
        .iter()
        .any(|&m| counts[(m as usize) - 1] > 0 && mode.conflicts_with(m))
}

pub fn estimate_hazard_blocked_queries(
    max_lock: PgLockMode,
    rewrites_heap: bool,
    lock_timeout_ms: Option<u64>,
    traffic: TrafficProfile,
) -> u64 {
    estimate_hazard_blocked_queries_with_exec(
        max_lock,
        rewrites_heap,
        lock_timeout_ms,
        traffic,
        None,
    )
}

pub fn estimate_hazard_blocked_queries_with_exec(
    max_lock: PgLockMode,
    rewrites_heap: bool,
    lock_timeout_ms: Option<u64>,
    traffic: TrafficProfile,
    ddl_exec_ms_override: Option<u64>,
) -> u64 {
    if !max_lock.blocks_reads() && !max_lock.blocks_writes() {
        return 0;
    }
    let ddl_exec_ms = ddl_exec_ms_override.unwrap_or_else(|| {
        if max_lock != PgLockMode::AccessExclusive || rewrites_heap {
            traffic.slow_reader_ms
        } else {
            0
        }
    });
    let full = simulate_lock_queue(QueueSimConfig {
        ddl_lock: max_lock,
        traffic,
        lock_timeout_ms,
        ddl_exec_ms,
    });
    if ddl_exec_ms_override.is_some() && full.ddl_aborted_on_timeout && ddl_exec_ms > 0 {
        let hold_only = simulate_lock_queue(QueueSimConfig {
            ddl_lock: max_lock,
            traffic: TrafficProfile {
                slow_reader_ms: 0,
                ..traffic
            },
            lock_timeout_ms: None,
            ddl_exec_ms,
        });
        return full
            .total_stalled_queries
            .max(hold_only.total_stalled_queries);
    }
    full.total_stalled_queries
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

    let mut st = LockState::default();
    let mut res = QueueSimResult::default();
    if cfg.traffic.slow_reader_ms > 0 {
        st.grant(Actor::SlowReader, PgLockMode::AccessShare, slow_ms);
    }

    let mut next_ddl_timeout = f64::INFINITY;
    if st.can_grant(cfg.ddl_lock) {
        if exec_ms > 0.0 {
            st.grant(Actor::Ddl, cfg.ddl_lock, exec_ms);
        }
    } else if cfg.lock_timeout_ms == Some(0) {
        res.ddl_aborted_on_timeout = true;
        return res;
    } else {
        let tmo = cfg.lock_timeout_ms.map(|m| m as f64);
        next_ddl_timeout = tmo.unwrap_or(f64::INFINITY);
        st.enqueue(Waiter {
            actor: Actor::Ddl,
            mode: cfg.ddl_lock,
            hold_ms: exec_ms,
            timeout_ms: tmo,
        });
    }

    let (mut read_idx, mut write_idx) = (0u64, 0u64);
    while st.ddl_waiting || st.ddl_held {
        let next_rel = st
            .held
            .iter()
            .map(|h| h.release_ms)
            .fold(f64::INFINITY, f64::min);
        let next_read = next_arrival_ms(read_rps, read_idx, horizon_ms);
        let next_write = next_arrival_ms(write_rps, write_idx, horizon_ms);
        let t = next_rel
            .min(next_ddl_timeout)
            .min(next_read)
            .min(next_write);
        if !t.is_finite() {
            break;
        }
        if (next_ddl_timeout - t).abs() <= 1e-9 {
            st.wait_queue
                .retain(|w| w.timeout_ms != Some(next_ddl_timeout));
            st.ddl_waiting = false;
            next_ddl_timeout = f64::INFINITY;
            res.ddl_aborted_on_timeout = true;
            st.wakeup(t);
            res.remaining_waiters_after_abort = st.wait_queue.len();
        } else if (next_rel - t).abs() <= 1e-9 {
            st.release_expired(t);
            st.wakeup(t);
            if !st.ddl_waiting {
                next_ddl_timeout = f64::INFINITY;
            }
        } else if next_read <= next_write {
            read_idx += 1;
            arrive(t, Actor::Reader, PgLockMode::AccessShare, &mut st, &mut res);
        } else {
            write_idx += 1;
            arrive(
                t,
                Actor::Writer,
                PgLockMode::RowExclusive,
                &mut st,
                &mut res,
            );
        }
    }
    res.total_stalled_queries = res.stalled_readers.saturating_add(res.stalled_writers);
    res
}

fn arrive(now: f64, actor: Actor, mode: PgLockMode, st: &mut LockState, res: &mut QueueSimResult) {
    if st.can_grant(mode) {
        st.grant(actor, mode, now + SHORT_QUERY_DURATION_MS);
    } else {
        if actor == Actor::Reader {
            res.stalled_readers += 1;
        } else {
            res.stalled_writers += 1;
        }
        st.enqueue(Waiter {
            actor,
            mode,
            hold_ms: SHORT_QUERY_DURATION_MS,
            timeout_ms: None,
        });
    }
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
    let waits =
        cfg.ddl_lock.conflicts_with(PgLockMode::AccessShare) && cfg.traffic.slow_reader_ms > 0;
    let aborted = waits
        && cfg
            .lock_timeout_ms
            .is_some_and(|to| to < cfg.traffic.slow_reader_ms);
    let wait_ms = if waits {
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
