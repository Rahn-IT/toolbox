use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    net::SocketAddr,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant, SystemTime},
};

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::tcp_statistics::{Connection, Error, Key, Sample, is_open};

const SAMPLE_INTERVAL: Duration = Duration::from_secs(1);
const MEMBERSHIP_INTERVAL: Duration = Duration::from_secs(2);
const PUBLICATION_INTERVAL: Duration = Duration::from_millis(100);
const CLOSED_LIMIT: usize = 100;

#[derive(Clone, Debug)]
pub struct ObservedConnection {
    pub connection: Connection,
    pub first_seen: Option<SystemTime>,
    pub closed: Option<SystemTime>,
    pub sample: Option<Sample>,
    pub sample_revision: u64,
    pub gap: Option<Instant>,
    pub error: Option<Error>,
}

/// A recoverable latest state, including retained closures, rather than a lossy
/// stream of lifecycle edges. A slow consumer cannot hold native workers up.
#[derive(Clone, Debug)]
pub struct TargetUpdate {
    pub revision: u64,
    pub at: Instant,
    pub observed: SystemTime,
    pub connections: Vec<ObservedConnection>,
    pub error: Option<Error>,
}

impl TargetUpdate {
    fn empty() -> Self {
        Self {
            revision: 0,
            at: Instant::now(),
            observed: SystemTime::now(),
            connections: Vec::new(),
            error: None,
        }
    }
}

pub fn target_watch(
    remote: SocketAddr,
    cancel: CancellationToken,
) -> impl futures_util::Stream<Item = TargetUpdate> + Send + 'static {
    let (sender, receiver) = watch::channel(TargetUpdate::empty());
    let guard = cancel.clone().drop_guard();
    let consumer_cancel = cancel.clone();
    tokio::spawn(async move {
        let service = match service() {
            Ok(service) => service,
            Err(error) => {
                sender.send_modify(|update| {
                    update.error = Some(error);
                    update.revision += 1;
                });
                return;
            }
        };
        let index = service.next.fetch_add(1, Ordering::Relaxed) % service.workers.len();
        let mut command = Register {
            remote,
            cancel: cancel.clone(),
            sender,
        };
        loop {
            if cancel.is_cancelled() {
                return;
            }
            match service.workers[index].try_send(command) {
                Ok(()) => return,
                Err(mpsc::TrySendError::Full(returned)) => command = returned,
                Err(mpsc::TrySendError::Disconnected(returned)) => {
                    returned.sender.send_modify(|update| {
                        update.error = Some(Error::System("TCP monitoring worker stopped".into()));
                        update.revision += 1;
                    });
                    return;
                }
            }
            tokio::select! { _ = cancel.cancelled() => return, _ = tokio::time::sleep(Duration::from_millis(20)) => {} }
        }
    });
    futures_util::stream::unfold(
        (receiver, guard, consumer_cancel, true, false),
        |(mut receiver, guard, cancel, first, done)| async move {
            if done || cancel.is_cancelled() {
                return None;
            }
            let closed = if first {
                false
            } else {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return None,
                    changed = receiver.changed() => changed.is_err(),
                }
            };
            if closed {
                if cancel.is_cancelled() {
                    return None;
                }
                let mut update = receiver.borrow().clone();
                update.error = Some(Error::System("TCP monitoring worker stopped".into()));
                update.revision += 1;
                update.at = Instant::now();
                update.observed = SystemTime::now();
                return Some((update, (receiver, guard, cancel, false, true)));
            }
            let update = receiver.borrow_and_update().clone();
            Some((update, (receiver, guard, cancel, false, false)))
        },
    )
}

struct Service {
    workers: Vec<mpsc::SyncSender<Register>>,
    next: AtomicUsize,
    stop: CancellationToken,
    threads: Mutex<Vec<std::thread::JoinHandle<()>>>,
}

static SERVICE: OnceLock<Result<Service, Error>> = OnceLock::new();

fn service() -> Result<&'static Service, Error> {
    SERVICE
        .get_or_init(|| {
            let mut workers = Vec::new();
            let mut threads = Vec::new();
            let stop = CancellationToken::new();
            for index in 0..4 {
                let (sender, receiver) = mpsc::sync_channel(32);
                let worker_stop = stop.clone();
                let thread = std::thread::Builder::new()
                    .name(format!("tcp-monitor-{index}"))
                    .spawn(move || run(receiver, Native, worker_stop))
                    .map_err(|error| Error::System(error.to_string()))?;
                threads.push(thread);
                workers.push(sender);
            }
            Ok(Service {
                workers,
                next: AtomicUsize::new(0),
                stop,
                threads: Mutex::new(threads),
            })
        })
        .as_ref()
        .map_err(Clone::clone)
}

/// Join native workers before process exit so Windows collection leases restore.
/// An already-running native call must return before shutdown can complete.
pub fn shutdown() {
    let Some(Ok(service)) = SERVICE.get() else {
        return;
    };
    service.stop.cancel();
    let Ok(mut threads) = service.threads.lock() else {
        return;
    };
    for thread in threads.drain(..) {
        let _ = thread.join();
    }
}

struct Register {
    remote: SocketAddr,
    cancel: CancellationToken,
    sender: watch::Sender<TargetUpdate>,
}

// The small private backend seam exercises scheduling and cleanup without
// requiring administrator access or relying on OS timing in regression tests.
trait Backend {
    type Session;
    fn connections(&mut self) -> Result<Vec<Connection>, Error>;
    fn open(&mut self, key: &Key) -> Result<Self::Session, Error>;
    fn sample(&mut self, session: &mut Self::Session) -> Result<Sample, Error>;
}

struct Native;

#[cfg(any(windows, target_os = "linux"))]
impl Backend for Native {
    type Session = crate::tcp_statistics::platform::Session;
    fn connections(&mut self) -> Result<Vec<Connection>, Error> {
        crate::tcp_statistics::connections()
    }
    fn open(&mut self, key: &Key) -> Result<Self::Session, Error> {
        Self::Session::open(key)
    }
    fn sample(&mut self, session: &mut Self::Session) -> Result<Sample, Error> {
        session.sample()
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
impl Backend for Native {
    type Session = ();
    fn connections(&mut self) -> Result<Vec<Connection>, Error> {
        Err(Error::Unsupported(
            "TCP monitoring unavailable on this platform".into(),
        ))
    }
    fn open(&mut self, _key: &Key) -> Result<Self::Session, Error> {
        self.connections().map(|_| ())
    }
    fn sample(&mut self, _session: &mut Self::Session) -> Result<Sample, Error> {
        Err(Error::Unsupported(
            "TCP monitoring unavailable on this platform".into(),
        ))
    }
}

struct Slot<S> {
    observed: ObservedConnection,
    session: Option<S>,
    next: Instant,
    failed: bool,
}

struct Registration<S> {
    remote: SocketAddr,
    cancel: CancellationToken,
    sender: watch::Sender<TargetUpdate>,
    slots: BTreeMap<Key, Slot<S>>,
    order: VecDeque<Key>,
    closed: VecDeque<Key>,
    terminal: BTreeSet<Key>,
    unverified: Vec<ObservedConnection>,
    next_membership: Instant,
    next_publication: Instant,
    error: Option<Error>,
    revision: u64,
    dirty: bool,
}

impl<S> Registration<S> {
    fn new(command: Register, now: Instant) -> Self {
        Self {
            remote: command.remote,
            cancel: command.cancel,
            sender: command.sender,
            slots: BTreeMap::new(),
            order: VecDeque::new(),
            closed: VecDeque::new(),
            terminal: BTreeSet::new(),
            unverified: Vec::new(),
            next_membership: now,
            next_publication: now,
            error: None,
            revision: 0,
            dirty: false,
        }
    }

    fn dead(&self) -> bool {
        self.cancel.is_cancelled() || self.sender.is_closed()
    }

    fn reconcile(&mut self, rows: &[Connection], now: Instant, wall: SystemTime) {
        let current: Vec<_> = rows
            .iter()
            .filter(|row| row.remote == self.remote && is_open(&row.state))
            .collect();
        let keys: BTreeSet<_> = current.iter().filter_map(|row| row.key.clone()).collect();
        let gone: Vec<_> = self
            .slots
            .iter()
            .filter(|(key, slot)| slot.observed.closed.is_none() && !keys.contains(*key))
            .map(|(key, _)| key.clone())
            .collect();
        for key in gone {
            self.close(&key, wall);
        }
        // A terminal result suppresses this exact lifetime while it remains in
        // snapshots. Once absent, no in-flight snapshot can reintroduce it: all
        // observations for a registration are acquired serially on this worker.
        self.terminal.retain(|key| keys.contains(key));
        self.unverified.clear();
        for row in current {
            let Some(key) = &row.key else {
                self.unverified.push(ObservedConnection {
                    connection: row.clone(),
                    first_seen: None,
                    closed: None,
                    sample: None,
                    sample_revision: 0,
                    gap: None,
                    error: Some(Error::Unsupported("Connection identity unavailable".into())),
                });
                continue;
            };
            if self.terminal.contains(key) {
                continue;
            }
            if let Some(slot) = self.slots.get_mut(key) {
                if slot.observed.closed.is_some() {
                    continue;
                }
                let became_eligible =
                    !collectable(&slot.observed.connection.state) && collectable(&row.state);
                slot.observed.connection = row.clone();
                if became_eligible {
                    slot.failed = false;
                    slot.observed.error = None;
                    slot.next = now;
                }
            } else {
                self.slots.insert(
                    key.clone(),
                    Slot {
                        observed: ObservedConnection {
                            connection: row.clone(),
                            first_seen: Some(wall),
                            closed: None,
                            sample: None,
                            sample_revision: 0,
                            gap: None,
                            error: None,
                        },
                        session: None,
                        next: now,
                        failed: false,
                    },
                );
                self.order.push_back(key.clone());
            }
        }
        self.error = None;
        self.dirty = true;
    }

    fn close(&mut self, key: &Key, wall: SystemTime) {
        let Some(slot) = self.slots.get_mut(key) else {
            return;
        };
        if slot.observed.closed.is_some() {
            return;
        }
        slot.session = None;
        slot.observed.closed = Some(wall);
        slot.observed.error = None;
        self.terminal.insert(key.clone());
        self.order.retain(|candidate| candidate != key);
        self.closed.push_back(key.clone());
        while self.closed.len() > CLOSED_LIMIT {
            if let Some(expired) = self.closed.pop_front() {
                self.slots.remove(&expired);
            }
        }
        self.dirty = true;
    }

    fn sample_one<B: Backend<Session = S>>(&mut self, backend: &mut B, now: Instant) -> bool {
        for _ in 0..self.order.len() {
            let key = self.order.pop_front().expect("order has a key");
            self.order.push_back(key.clone());
            let slot = self.slots.get_mut(&key).expect("active key has a slot");
            if slot.failed || slot.next > now || !collectable(&slot.observed.connection.state) {
                continue;
            }
            let result = if let Some(session) = slot.session.as_mut() {
                backend.sample(session)
            } else {
                match backend.open(&key) {
                    Ok(mut session) => {
                        let result = backend.sample(&mut session);
                        slot.session = Some(session);
                        result
                    }
                    Err(error) => Err(error),
                }
            };
            // Schedule from completion; slow calls do not build catch-up work.
            slot.next = Instant::now() + SAMPLE_INTERVAL;
            match result {
                Ok(sample) => {
                    slot.observed.sample = Some(sample);
                    slot.observed.sample_revision += 1;
                    slot.observed.error = None;
                }
                Err(Error::Timeout) => {
                    slot.observed.gap = Some(Instant::now());
                    slot.observed.error = Some(Error::Timeout);
                }
                Err(Error::Gone | Error::Replaced) => {
                    self.close(&key, SystemTime::now());
                }
                Err(error) => {
                    slot.session = None;
                    slot.observed.error = Some(error);
                    slot.failed = true;
                }
            }
            self.dirty = true;
            return true;
        }
        false
    }

    fn publish(&mut self, now: Instant) {
        if !self.dirty || now < self.next_publication {
            return;
        }
        self.revision += 1;
        let mut connections: Vec<_> = self
            .slots
            .values()
            .map(|slot| slot.observed.clone())
            .collect();
        connections.extend(self.unverified.iter().cloned());
        self.sender.send_replace(TargetUpdate {
            revision: self.revision,
            at: now,
            observed: SystemTime::now(),
            connections,
            error: self.error.clone(),
        });
        self.next_publication = now + PUBLICATION_INTERVAL;
        self.dirty = false;
    }
}

fn collectable(state: &str) -> bool {
    matches!(
        state,
        "Established" | "FinWait1" | "FinWait2" | "CloseWait" | "Closing" | "LastAck"
    )
}

fn run<B: Backend>(receiver: mpsc::Receiver<Register>, mut backend: B, stop: CancellationToken) {
    let mut registrations = VecDeque::<Registration<B::Session>>::new();
    let mut snapshot: Option<(Instant, SystemTime, Result<Vec<Connection>, Error>)> = None;
    loop {
        if stop.is_cancelled() {
            return;
        }
        for _ in 0..32 {
            match receiver.try_recv() {
                Ok(command) => {
                    if !command.cancel.is_cancelled() {
                        registrations.push_back(Registration::new(command, Instant::now()));
                    }
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => return,
            }
        }
        let count = registrations.len();
        let mut worked = false;
        for _ in 0..count {
            if stop.is_cancelled() {
                return;
            }
            let mut registration = registrations.pop_front().expect("registered work exists");
            if registration.dead() {
                continue;
            }
            let now = Instant::now();
            if registration.next_membership <= now {
                if snapshot
                    .as_ref()
                    .is_none_or(|(at, _, _)| now.duration_since(*at) >= MEMBERSHIP_INTERVAL)
                {
                    let rows = backend.connections();
                    snapshot = Some((Instant::now(), SystemTime::now(), rows));
                }
                if registration.dead() {
                    continue;
                }
                let (_, wall, rows) = snapshot.as_ref().expect("snapshot just acquired");
                match rows {
                    Ok(rows) => registration.reconcile(rows, now, *wall),
                    Err(error) => {
                        registration.error = Some(error.clone());
                        registration.dirty = true;
                    }
                }
                registration.next_membership = Instant::now() + MEMBERSHIP_INTERVAL;
                worked = true;
            } else {
                worked |= registration.sample_one(&mut backend, now);
            }
            if registration.dead() {
                continue;
            }
            registration.publish(Instant::now());
            registrations.push_back(registration);
        }
        if !worked {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

#[cfg(test)]
mod tests;
