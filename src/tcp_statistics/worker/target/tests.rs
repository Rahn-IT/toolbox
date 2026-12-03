use super::*;
use std::sync::{Arc, Mutex, atomic::AtomicUsize};

#[derive(Default)]
struct State {
    rows: Mutex<Vec<Connection>>,
    calls: Mutex<BTreeMap<Key, usize>>,
    drops: Mutex<Vec<std::thread::ThreadId>>,
    queries: AtomicUsize,
    open_error: Mutex<Option<Error>>,
    snapshot_error: Mutex<Option<Error>>,
    cost_ms: u64,
}

struct Fake(Arc<State>);
struct Session {
    key: Key,
    state: Arc<State>,
}
impl Drop for Session {
    fn drop(&mut self) {
        self.state
            .drops
            .lock()
            .unwrap()
            .push(std::thread::current().id());
    }
}
impl Backend for Fake {
    type Session = Session;
    fn connections(&mut self) -> Result<Vec<Connection>, Error> {
        self.0.queries.fetch_add(1, Ordering::Relaxed);
        match self.0.snapshot_error.lock().unwrap().clone() {
            Some(error) => Err(error),
            None => Ok(self.0.rows.lock().unwrap().clone()),
        }
    }
    fn open(&mut self, key: &Key) -> Result<Session, Error> {
        if let Some(error) = self.0.open_error.lock().unwrap().clone() {
            return Err(error);
        }
        Ok(Session {
            key: key.clone(),
            state: self.0.clone(),
        })
    }
    fn sample(&mut self, session: &mut Session) -> Result<Sample, Error> {
        if self.0.cost_ms != 0 {
            std::thread::sleep(Duration::from_millis(self.0.cost_ms));
        }
        let mut calls = self.0.calls.lock().unwrap();
        let count = calls.entry(session.key.clone()).or_default();
        *count += 1;
        Ok(Sample {
            at: Instant::now(),
            rtt: Some(Duration::from_millis(5)),
            retransmitted_segments: Some(0),
            sent_acked: Some(*count as u64 * 100),
            received: Some(*count as u64 * 200),
            discontinuous: false,
        })
    }
}

fn row(local: u16, remote: u16) -> Connection {
    let local_address = SocketAddr::from(([127, 0, 0, 1], local));
    let remote_address = SocketAddr::from(([127, 0, 0, 1], remote));
    Connection {
        local: local_address,
        remote: remote_address,
        state: "Established".into(),
        pid: Some(100),
        inode: 0,
        key: Some(Key {
            local: local_address,
            remote: remote_address,
            identity: crate::tcp_statistics::Identity::Windows {
                created: i64::from(local),
                pid: 100,
            },
        }),
    }
}

fn register(remote: SocketAddr) -> (Register, watch::Receiver<TargetUpdate>, CancellationToken) {
    let cancel = CancellationToken::new();
    let (sender, receiver) = watch::channel(TargetUpdate::empty());
    (
        Register {
            remote,
            cancel: cancel.clone(),
            sender,
        },
        receiver,
        cancel,
    )
}

#[test]
fn many_connections_and_registrations_progress_with_unread_consumers_and_worker_cleanup() {
    let rows: Vec<_> = (0..8)
        .flat_map(|target| {
            (0..8).map(move |member| row(10000 + target * 100 + member, 20000 + target))
        })
        .collect();
    let state = Arc::new(State {
        rows: Mutex::new(rows.clone()),
        ..State::default()
    });
    let (sender, receiver) = mpsc::sync_channel(32);
    let backend = Fake(state.clone());
    let thread = std::thread::spawn(move || run(receiver, backend, CancellationToken::new()));
    let worker_id = thread.thread().id();
    let mut receivers = Vec::new();
    let mut tokens = Vec::new();
    for target in 0..8 {
        let (command, receiver, cancel) =
            register(SocketAddr::from(([127, 0, 0, 1], 20000 + target)));
        sender.send(command).unwrap();
        receivers.push(receiver);
        tokens.push(cancel);
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    while state.calls.lock().unwrap().len() < rows.len() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        state.calls.lock().unwrap().len(),
        rows.len(),
        "fifth connection/target must not starve"
    );
    // Nothing ever reads the result channels; collection still makes progress.
    for cancel in tokens {
        cancel.cancel();
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while state.drops.lock().unwrap().len() < rows.len() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    drop(sender);
    thread.join().unwrap();
    let drops = state.drops.lock().unwrap();
    assert_eq!(drops.len(), rows.len());
    assert!(drops.iter().all(|thread| *thread == worker_id));
    drop(receivers);
}

#[test]
fn membership_failure_does_not_close_and_resource_failure_remains_collection_error() {
    let connection = row(10000, 20000);
    let (command, _receiver, _) = register(connection.remote);
    let now = Instant::now();
    let mut registration = Registration::<Session>::new(command, now);
    registration.reconcile(std::slice::from_ref(&connection), now, SystemTime::now());
    let state = Arc::new(State {
        open_error: Mutex::new(Some(Error::System("Too many open files".into()))),
        ..State::default()
    });
    let mut backend = Fake(state);
    assert!(registration.sample_one(&mut backend, now));
    let slot = &registration.slots[connection.key.as_ref().unwrap()];
    assert!(slot.observed.closed.is_none());
    assert_eq!(
        slot.observed.error,
        Some(Error::System("Too many open files".into()))
    );
    assert!(slot.failed);
    registration.error = Some(Error::Timeout);
    registration.publish(now);
    assert!(
        registration.slots[connection.key.as_ref().unwrap()]
            .observed
            .closed
            .is_none()
    );
    assert!(
        !registration.sample_one(&mut backend, now + Duration::from_secs(10)),
        "unchanged resource error must not busy retry"
    );
}

#[test]
fn terminal_lifetimes_stay_closed_across_stale_snapshots_and_retention_is_bounded() {
    let connection = row(10000, 20000);
    let (command, receiver, _) = register(connection.remote);
    let now = Instant::now();
    let wall = SystemTime::now();
    let mut registration = Registration::<Session>::new(command, now);
    registration.reconcile(std::slice::from_ref(&connection), now, wall);
    let key = connection.key.as_ref().unwrap();
    registration.close(key, wall);
    registration.reconcile(std::slice::from_ref(&connection), now, wall);
    assert_eq!(registration.slots[key].observed.closed, Some(wall));
    for index in 1..130 {
        let connection = row(10000 + index, 20000);
        let key = connection.key.clone().unwrap();
        registration.reconcile(&[connection], now, wall);
        registration.close(&key, wall);
    }
    assert_eq!(registration.closed.len(), CLOSED_LIMIT);
    assert_eq!(registration.slots.len(), CLOSED_LIMIT);
    assert!(
        registration.terminal.len() <= 1,
        "terminal suppression tracks only current snapshot keys"
    );
    registration.publish(now);
    assert_eq!(receiver.borrow().connections.len(), CLOSED_LIMIT);
}

#[test]
fn handshake_transition_enables_sampling_and_unverified_rows_are_current_only() {
    let mut connection = row(10000, 20000);
    connection.state = "SynSent".into();
    let mut unverified = row(10001, 20000);
    unverified.key = None;
    let now = Instant::now();
    let wall = SystemTime::now();
    let (command, receiver, _) = register(connection.remote);
    let mut registration = Registration::<Session>::new(command, now);
    let mut backend = Fake(Arc::new(State::default()));
    registration.reconcile(&[connection.clone(), unverified], now, wall);
    assert!(!registration.sample_one(&mut backend, now));
    registration.publish(now);
    assert_eq!(receiver.borrow().connections.len(), 2);
    connection.state = "Established".into();
    registration.reconcile(&[connection.clone()], now, wall);
    assert!(registration.sample_one(&mut backend, now));
    assert!(registration.unverified.is_empty());
    assert_eq!(
        registration.slots[connection.key.as_ref().unwrap()]
            .observed
            .sample_revision,
        1
    );
}

#[test]
fn slow_samples_cannot_postpone_due_membership_forever() {
    let rows: Vec<_> = (0..40).map(|index| row(10000 + index, 20000)).collect();
    let state = Arc::new(State {
        rows: Mutex::new(rows),
        cost_ms: 60,
        ..State::default()
    });
    let (sender, receiver) = mpsc::sync_channel(32);
    let worker_state = state.clone();
    let thread =
        std::thread::spawn(move || run(receiver, Fake(worker_state), CancellationToken::new()));
    let (command, _updates, cancel) = register(SocketAddr::from(([127, 0, 0, 1], 20000)));
    sender.send(command).unwrap();
    let deadline = Instant::now() + Duration::from_secs(4);
    while state.queries.load(Ordering::Relaxed) < 2 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    let queries = state.queries.load(Ordering::Relaxed);
    cancel.cancel();
    drop(sender);
    thread.join().unwrap();
    assert!(
        queries >= 2,
        "membership must run before draining overdue samples"
    );
}

#[tokio::test]
async fn dropping_target_stream_cancels_registration() {
    let cancel = CancellationToken::new();
    let stream = target_watch(SocketAddr::from(([127, 0, 0, 1], 20000)), cancel.clone());
    drop(stream);
    assert!(cancel.is_cancelled());
}
