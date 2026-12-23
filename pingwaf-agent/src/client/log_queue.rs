//! Volatile log admission and queues. The request path uses only bounded
//! try_send and atomic reservations; network I/O never owns a queue lock.
use std::collections::VecDeque;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::{mpsc, Notify};

use super::{LogBacklog, LogEntry};
use crate::body_budget::{BodyBudget, LOG_BODY_BUDGET_BYTES};
use crate::heartbeat::MetricsCollector;
use pingwaf_proto::control_plane::LogQueueHealth;

pub(super) const INGRESS_CAPACITY: usize = 2048;
// Fixed allowance for stream/codec scratch. Per-record charge also reserves
// cloned messages, framing and serialized data for the full outstanding set.
const STREAM_ALLOWANCE: usize = 2 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LogClass {
    Access,
    Security,
}

#[derive(Clone, Copy)]
pub(super) enum DropReason {
    Ingress,
    AccessBudget,
    SecurityBudget,
    Rejected,
    ServerDiscard,
    Shutdown,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|error| error.into_inner())
}

struct Budget {
    total_entries: BodyBudget,
    total_bytes: BodyBudget,
    access_entries: BodyBudget,
    access_bytes: BodyBudget,
    bodies: BodyBudget,
    access_bodies: BodyBudget,
    access_ingress: BodyBudget,
    entry_limit: usize,
    byte_limit: usize,
    // Independent reason counters. Existing aggregate is updated once here.
    metrics: Arc<MetricsCollector>,
    dropped: [AtomicU64; 6],
    bodies_shed: AtomicU64,
}

fn shared(total: usize, reserve: usize) -> usize {
    total - (total / 100 * reserve + (total % 100 * reserve).div_ceil(100))
}

impl Budget {
    fn new(entries: usize, bytes: usize, reserve: usize, metrics: Arc<MetricsCollector>) -> Self {
        let entries = entries.max(1);
        let bytes = bytes.max(STREAM_ALLOWANCE + 4096);
        let reserve = reserve.clamp(1, 99);
        let payload = bytes - STREAM_ALLOWANCE;
        Self {
            total_entries: BodyBudget::new(entries),
            total_bytes: BodyBudget::new(payload),
            access_entries: BodyBudget::new(shared(entries, reserve)),
            access_bytes: BodyBudget::new(shared(payload, reserve)),
            bodies: BodyBudget::new(LOG_BODY_BUDGET_BYTES),
            access_bodies: BodyBudget::new(shared(LOG_BODY_BUDGET_BYTES, reserve)),
            access_ingress: BodyBudget::new(shared(INGRESS_CAPACITY, reserve)),
            entry_limit: entries,
            byte_limit: bytes,
            metrics,
            dropped: std::array::from_fn(|_| AtomicU64::new(0)),
            bodies_shed: AtomicU64::new(0),
        }
    }

    fn drop_entries(&self, reason: DropReason, count: u64) {
        if count == 0 {
            return;
        }
        self.dropped[reason as usize].fetch_add(count, Relaxed);
        let total = self.metrics.record_logs_dropped(count);
        if total == count || total / 1024 != total.saturating_sub(count) / 1024 {
            tracing::warn!(dropped = total, "Log buffer full or delivery refused, dropping entries");
        }
    }

    // Reserve one class slot and the global slot atomically (rollback on
    // failure). No class can borrow the security reservation except security.
    fn reserve(self: &Arc<Self>, class: LogClass, bytes: usize, body: usize) -> Option<Reservation> {
        let mut r = Reservation {
            budget: Arc::clone(self),
            entries: false,
            access_entries: false,
            bytes: 0,
            access_bytes: 0,
            bodies: 0,
            access_bodies: 0,
        };
        if class == LogClass::Access {
            if !self.access_entries.try_reserve(1) {
                return None;
            }
            r.access_entries = true;
            if !self.access_bytes.try_reserve(bytes) {
                return None;
            }
            r.access_bytes = bytes;
            if !self.access_bodies.try_reserve(body) {
                return None;
            }
            r.access_bodies = body;
        }
        if !self.total_entries.try_reserve(1) {
            return None;
        }
        r.entries = true;
        if !self.total_bytes.try_reserve(bytes) {
            return None;
        }
        r.bytes = bytes;
        if !self.bodies.try_reserve(body) {
            return None;
        }
        r.bodies = body;
        Some(r)
    }
}

// Charges move with the entry through ingress, pending, and every retained
// batch. The last Arc (including a cancelled stream's reference) releases
// them; no early release when an entry changes stages.
struct Reservation {
    budget: Arc<Budget>,
    entries: bool,
    access_entries: bool,
    bytes: usize,
    access_bytes: usize,
    bodies: usize,
    access_bodies: usize,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let b = &self.budget;
        b.bodies.release(self.bodies);
        b.access_bodies.release(self.access_bodies);
        b.total_bytes.release(self.bytes);
        b.access_bytes.release(self.access_bytes);
        if self.entries {
            b.total_entries.release(1);
        }
        if self.access_entries {
            b.access_entries.release(1);
        }
    }
}

pub(super) struct QueuedLog {
    pub entry: LogEntry,
    pub timestamp: prost_types::Timestamp,
    _reservation: Option<Reservation>,
}

impl Deref for QueuedLog {
    type Target = LogEntry;
    fn deref(&self) -> &LogEntry {
        &self.entry
    }
}

impl QueuedLog {
    #[cfg(test)]
    pub(super) fn uncharged(entry: LogEntry) -> Arc<Self> {
        Arc::new(Self {
            entry,
            timestamp: timestamp(),
            _reservation: None,
        })
    }
}

// Reserve ingress slots before try_send. A single FIFO channel is retained,
// so there is no cross-channel sequence merge or overtaking.
struct IngressPermit(Arc<Budget>);
impl Drop for IngressPermit {
    fn drop(&mut self) {
        self.0.access_ingress.release(1);
    }
}

struct Ingress {
    entry: Arc<QueuedLog>,
    _permit: Option<IngressPermit>,
}

fn timestamp() -> prost_types::Timestamp {
    let now = chrono::Utc::now();
    prost_types::Timestamp {
        seconds: now.timestamp(),
        nanos: now.timestamp_subsec_nanos() as i32,
    }
}

pub(super) struct LogQueue {
    sender: mpsc::Sender<Ingress>,
    receiver: Mutex<Option<mpsc::Receiver<Ingress>>>,
    pending: Mutex<VecDeque<Arc<QueuedLog>>>,
    backlog: Mutex<Option<LogBacklog>>,
    budget: Arc<Budget>,
    pub ready: Notify,
    close: Notify,
    closing: AtomicBool,
    consumer_done: AtomicBool,
    abandoned: AtomicBool,
    oldest_in_flight: AtomicU64,
    stalled: AtomicBool,
}

impl LogQueue {
    pub(super) fn new(entries: usize, bytes: usize, reserve: usize, metrics: Arc<MetricsCollector>) -> Self {
        let (sender, receiver) = mpsc::channel(INGRESS_CAPACITY);
        Self {
            sender,
            receiver: Mutex::new(Some(receiver)),
            pending: Mutex::new(VecDeque::new()),
            backlog: Mutex::new(Some(LogBacklog::default())),
            budget: Arc::new(Budget::new(entries, bytes, reserve, metrics)),
            ready: Notify::new(),
            close: Notify::new(),
            closing: AtomicBool::new(false),
            consumer_done: AtomicBool::new(false),
            abandoned: AtomicBool::new(false),
            oldest_in_flight: AtomicU64::new(0),
            stalled: AtomicBool::new(false),
        }
    }

    pub(super) fn send(&self, mut entry: LogEntry, class: LogClass) {
        let time = timestamp();
        if self.closing.load(Relaxed) {
            self.budget.drop_entries(DropReason::Shutdown, 1);
            return;
        }
        let permit = if class == LogClass::Access {
            if !self.budget.access_ingress.try_reserve(1) {
                self.budget.drop_entries(DropReason::Ingress, 1);
                return;
            }
            Some(IngressPermit(Arc::clone(&self.budget)))
        } else {
            None
        };
        let mut reservation = self.budget.reserve(class, entry.accounted_bytes(), entry.body_capacity());
        let shed = reservation.is_none() && entry.body_capacity() != 0;
        if shed {
            entry.shed_bodies();
            reservation = self.budget.reserve(class, entry.accounted_bytes(), 0);
        }
        let Some(reservation) = reservation else {
            self.budget.drop_entries(match class {
                LogClass::Access => DropReason::AccessBudget,
                LogClass::Security => DropReason::SecurityBudget,
            }, 1);
            return;
        };
        let item = Ingress {
            entry: Arc::new(QueuedLog {
                entry,
                timestamp: time,
                _reservation: Some(reservation),
            }),
            _permit: permit,
        };
        match self.sender.try_send(item) {
            Ok(()) => {
                if shed {
                    self.budget.bodies_shed.fetch_add(1, Relaxed);
                }
            },
            Err(error) => self.budget.drop_entries(match error {
                mpsc::error::TrySendError::Full(_) => DropReason::Ingress,
                mpsc::error::TrySendError::Closed(_) => DropReason::Shutdown,
            }, 1),
        }
    }

    pub(super) async fn consume(&self) {
        let receiver = { lock(&self.receiver).take() };
        let Some(mut receiver) = receiver else { return; };
        loop {
            if self.closing.load(Relaxed) {
                receiver.close();
            }
            tokio::select! {
                item = receiver.recv() => match item {
                    Some(item) => {
                        let mut pending = lock(&self.pending);
                        if self.abandoned.load(Relaxed) {
                            self.budget.drop_entries(DropReason::Shutdown, 1);
                        } else {
                            pending.push_back(item.entry);
                        }
                        drop(pending);
                        self.ready.notify_one();
                    },
                    None => break,
                },
                _ = self.close.notified() => {},
            }
        }
        self.consumer_done.store(true, Relaxed);
        self.ready.notify_one();
    }

    pub(super) fn lease(&self) -> Option<BacklogLease<'_>> {
        let backlog = lock(&self.backlog).take()?;
        Some(BacklogLease { queue: self, backlog: Some(backlog) })
    }

    pub(super) fn fill(&self, backlog: &mut LogBacklog, cap: usize) {
        let mut pending = lock(&self.pending);
        while backlog.len() < cap {
            let Some(entry) = pending.pop_front() else { break; };
            backlog.push(entry);
        }
        self.update_batch(backlog);
    }

    pub(super) fn update_batch(&self, backlog: &LogBacklog) {
        self.oldest_in_flight.store(backlog.entries.first().map_or(0, |e| e.timestamp.seconds.max(0) as u64), Relaxed);
        self.stalled.store(backlog.stalled, Relaxed);
    }

    pub(super) fn dropped(&self, reason: DropReason, count: usize) {
        self.budget.drop_entries(reason, count as u64);
    }

    pub(super) fn is_closing(&self) -> bool {
        self.closing.load(Relaxed)
    }

    pub(super) fn pending_count(&self) -> usize {
        self.budget.total_entries.held()
    }

    pub(super) fn close_ingress(&self) {
        self.closing.store(true, Relaxed);
        self.close.notify_one();
        self.ready.notify_one();
    }

    pub(super) async fn drain(&self, timeout: Duration) {
        self.close_ingress();
        let _ = tokio::time::timeout(timeout, async {
            while self.pending_count() != 0 || !self.consumer_done.load(Relaxed) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await;
    }

    pub(super) fn abandon(&self) {
        self.close_ingress();
        self.abandoned.store(true, Relaxed);
        // If the worker has not started, we still own the receiver. Close
        // and discard its contents here; otherwise only the worker reads it.
        if let Some(mut receiver) = lock(&self.receiver).take() {
            receiver.close();
            while receiver.try_recv().is_ok() {
                self.dropped(DropReason::Shutdown, 1);
            }
            self.consumer_done.store(true, Relaxed);
        }
        let mut pending = lock(&self.pending);
        self.dropped(DropReason::Shutdown, pending.len());
        pending.clear();
        if let Some(backlog) = lock(&self.backlog).as_mut() {
            self.dropped(DropReason::Shutdown, backlog.len());
            backlog.discard_front(backlog.len());
        }
    }

    pub(super) fn health(&self) -> LogQueueHealth {
        let b = &self.budget;
        let pending = lock(&self.pending);
        let oldest = pending.front().map_or(0, |e| e.timestamp.seconds.max(0) as u64);
        let in_flight = self.oldest_in_flight.load(Relaxed);
        let oldest = [oldest, in_flight].into_iter().filter(|v| *v != 0).min();
        let now = chrono::Utc::now().timestamp().max(0) as u64;
        let used = b.total_bytes.held() + STREAM_ALLOWANCE;
        let count = b.total_entries.held();
        let health = if self.stalled.load(Relaxed) {
            "stalled"
        } else if used >= shared(b.byte_limit, 5) || count >= shared(b.entry_limit, 5) {
            "pressure"
        } else {
            "healthy"
        };
        LogQueueHealth {
            pending_entries: count as u64,
            max_entries: b.entry_limit as u64,
            memory_bytes: used as u64,
            max_memory_bytes: b.byte_limit as u64,
            oldest_pending_age_seconds: oldest.map(|at| now.saturating_sub(at)),
            access_entries: b.access_entries.held() as u64,
            security_entries: count.saturating_sub(b.access_entries.held()) as u64,
            ingress_dropped: b.dropped[DropReason::Ingress as usize].load(Relaxed),
            access_budget_dropped: b.dropped[DropReason::AccessBudget as usize].load(Relaxed),
            security_budget_dropped: b.dropped[DropReason::SecurityBudget as usize].load(Relaxed),
            rejected_dropped: b.dropped[DropReason::Rejected as usize].load(Relaxed),
            server_dropped: b.dropped[DropReason::ServerDiscard as usize].load(Relaxed),
            shutdown_dropped: b.dropped[DropReason::Shutdown as usize].load(Relaxed),
            bodies_shed: b.bodies_shed.load(Relaxed),
            health: health.to_owned(),
        }
    }

    #[cfg(any(test, feature = "test-util"))]
    pub(super) fn test_pop(&self) -> Option<Arc<QueuedLog>> {
        lock(&self.receiver).as_mut()?.try_recv().ok().map(|v| v.entry)
    }
}

// The session owns the batch exclusively, not the mutex. Cancellation
// returns it to the client, with charges intact, for the next registration.
pub(super) struct BacklogLease<'a> {
    queue: &'a LogQueue,
    backlog: Option<LogBacklog>,
}
impl Deref for BacklogLease<'_> {
    type Target = LogBacklog;
    fn deref(&self) -> &LogBacklog { self.backlog.as_ref().expect("leased backlog") }
}
impl DerefMut for BacklogLease<'_> {
    fn deref_mut(&mut self) -> &mut LogBacklog { self.backlog.as_mut().expect("leased backlog") }
}
impl Drop for BacklogLease<'_> {
    fn drop(&mut self) {
        let mut backlog = self.backlog.take().expect("leased backlog");
        let mut slot = lock(&self.queue.backlog);
        if self.queue.abandoned.load(Relaxed) {
            self.queue.dropped(DropReason::Shutdown, backlog.len());
            backlog.discard_front(backlog.len());
        }
        if backlog.len() != 0 {
            backlog.stalled = true;
        }
        self.queue.update_batch(&backlog);
        *slot = Some(backlog);
    }
}
