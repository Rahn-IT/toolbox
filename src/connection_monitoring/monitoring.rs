use std::{
    collections::{HashMap, HashSet, VecDeque, hash_map::Entry},
    net::SocketAddr,
    time::{Duration, Instant},
};

use iced::{
    Task,
    task::{Sipper, sipper},
};
use iced_aksel::PlotPoint;

use tokio_util::sync::{CancellationToken, DropGuard};
use uuid::Uuid;

use crate::tcp_statistics::{self, Error, Sample};

pub(super) mod diagnostics;
mod host;
mod probes;
mod view;

#[derive(Clone, Debug)]
pub enum Message {
    Diagnostics(diagnostics::Action),
    Sampled(Key, Uuid, Result<Sample, Error>),
    Stopped(Key, Uuid),
}

pub(super) struct State {
    pub(super) id: Uuid,
    pub(super) remote: SocketAddr,
    pub(super) cancel: CancellationToken,
    _cancel_guard: DropGuard,
    diagnostics: diagnostics::Diagnostics,
    connections: HashMap<Key, ConnectionMonitor>,
}

pub(super) fn enumerate(
    cancel: CancellationToken,
) -> impl Sipper<(), Result<Vec<crate::tcp_statistics::Connection>, crate::tcp_statistics::Error>> + Send
{
    sipper(move |mut sender| async move {
        loop {
            if cancel.is_cancelled() {
                return;
            }
            let result = tokio::task::spawn_blocking(|| {
                let mut connections = crate::tcp_statistics::connections()?;
                probes::exclude_probes(&mut connections);
                Ok(connections)
            })
            .await
            .map_err(|error| crate::tcp_statistics::Error::System(error.to_string()))
            .and_then(|result| result);
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return,
                _ = sender.send(result) => {},
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return,
                _ = tokio::time::sleep(Duration::from_secs(2)) => {},
            }
        }
    })
}

fn monitor_connection(
    key: Option<tcp_statistics::Key>,
    cancel: CancellationToken,
) -> impl Sipper<(), Result<Sample, Error>> + Send {
    sipper(move |mut sender| async move {
        if cancel.is_cancelled() {
            return;
        }
        let Some(key) = key else {
            sender
                .send(Err(Error::Unsupported(
                    "Connection identity unavailable".into(),
                )))
                .await;
            return;
        };
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = key;
            sender
                .send(Err(Error::Unsupported(
                    "Connection monitoring is not supported on this platform.".into(),
                )))
                .await;
        }
        #[cfg(any(windows, target_os = "linux"))]
        {
            let opened = tokio::task::spawn_blocking(move || tcp_statistics::Session::open(&key))
                .await
                .map_err(|error| Error::System(error.to_string()))
                .and_then(|result| result);
            let mut session = match opened {
                Ok(session) => session,
                Err(error) => {
                    sender.send(Err(error)).await;
                    return;
                }
            };
            while !cancel.is_cancelled() {
                let sampled = tokio::task::spawn_blocking(move || {
                    let result = session.sample();
                    (session, result)
                })
                .await;
                let result = match sampled {
                    Ok((returned, result)) => {
                        session = returned;
                        result
                    }
                    Err(error) => {
                        sender.send(Err(Error::System(error.to_string()))).await;
                        return;
                    }
                };
                let done = matches!(&result, Err(error) if !matches!(error, Error::Timeout));
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    _ = sender.send(result) => {},
                }
                if done {
                    break;
                }
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_secs(1)) => {},
                }
            }
            let _ = tokio::task::spawn_blocking(move || drop(session)).await;
        }
    })
}

impl State {
    pub fn new(remote: SocketAddr) -> Self {
        let cancel = CancellationToken::new();
        Self {
            id: Uuid::new_v4(),
            remote,
            diagnostics: diagnostics::Diagnostics::new(remote, cancel.clone()),
            _cancel_guard: cancel.clone().drop_guard(),
            cancel,
            connections: HashMap::new(),
        }
    }

    pub fn snapshot(
        &mut self,
        connections: Vec<crate::tcp_statistics::Connection>,
    ) -> Task<Message> {
        let mut tasks = Vec::new();
        let mut missing: HashSet<_> = self.connections.keys().copied().collect();
        let now = Instant::now();
        for connection in connections.into_iter().filter(|connection| {
            connection.remote == self.remote && tcp_statistics::is_open(&connection.state)
        }) {
            let key = Key {
                local: connection.local,
                remote: connection.remote,
            };
            missing.remove(&key);
            let monitor = match self.connections.entry(key) {
                Entry::Vacant(entry) => {
                    self.diagnostics
                        .record(host::Event::now("First seen", key.local.to_string()));
                    entry.insert(ConnectionMonitor::new(self.cancel.child_token()))
                }
                Entry::Occupied(entry) => {
                    let monitor = entry.into_mut();
                    if monitor.active {
                        continue;
                    }
                    monitor.id = Uuid::new_v4();
                    monitor.cancel = self.cancel.child_token();
                    monitor._cancel_guard = monitor.cancel.clone().drop_guard();
                    monitor.previous = None;
                    monitor.set_active(true, now);
                    self.diagnostics
                        .record(host::Event::now("First seen", key.local.to_string()));
                    monitor
                }
            };
            let id = monitor.id;
            tasks.push(Task::sip(
                monitor_connection(connection.key, monitor.cancel.clone()),
                move |result| Message::Sampled(key, id, result),
                move |()| Message::Stopped(key, id),
            ));
        }
        let mut lost = false;
        for key in missing {
            if let Some(monitor) = self.connections.get_mut(&key)
                && monitor.active
            {
                monitor.set_active(false, now);
                self.diagnostics
                    .record(host::Event::now("Last seen", key.local.to_string()));
                lost = true;
            }
        }
        if lost {
            tasks.push(self.diagnostics.after_loss().map(Message::Diagnostics));
        }
        Task::batch(tasks)
    }

    pub fn start_diagnostics(&self) -> Task<Message> {
        self.diagnostics.start().map(Message::Diagnostics)
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        let (key, id) = match &message {
            Message::Diagnostics(action) => {
                return self
                    .diagnostics
                    .update(action.clone())
                    .map(Message::Diagnostics);
            }
            Message::Sampled(key, id, _) | Message::Stopped(key, id) => (key, id),
        };
        let Some(monitor) = self.connections.get_mut(key) else {
            return Task::none();
        };
        if monitor.id != *id || !monitor.active {
            return Task::none();
        }
        match message {
            Message::Sampled(_, _, Ok(sample)) => monitor.push_sample(sample),
            Message::Sampled(_, _, Err(_)) | Message::Stopped(..) => monitor.previous = None,
            Message::Diagnostics(_) => unreachable!(),
        }
        Task::none()
    }

    #[cfg(test)]
    pub(super) fn screenshot_fixture(remote: SocketAddr, show_incident: bool) -> Self {
        let mut state = Self::new(remote);
        let day = std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            / 86_400;
        let incident =
            std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(day * 86_400 + 8_048);
        for i in 0..13 {
            let _ = state.diagnostics.update(diagnostics::Action::Ping(
                incident + Duration::from_secs(5 * i) - Duration::from_secs(30),
                if i == 6 {
                    crate::network_scanner::ping::Outcome::TimedOut
                } else {
                    crate::network_scanner::ping::Outcome::Reply(Some(format!(
                        "{} ms",
                        [9, 8, 7, 9, 13, 35, 0, 20, 16, 10, 9, 8, 8][i as usize]
                    )))
                },
            ));
        }
        state.diagnostics.record(host::Event {
            at: incident,
            source: "Last seen",
            detail: "192.0.2.10:40001".into(),
        });
        let _ = state.diagnostics.update(diagnostics::Action::Connected(
            incident + Duration::from_secs(1),
            Some("Connected · 12 ms".into()),
        ));
        let now = Instant::now();
        if show_incident {
            let _ = state
                .diagnostics
                .update(diagnostics::Action::Nearby(incident));
        }
        for port in [40000, 40001] {
            let key = Key {
                local: SocketAddr::from(([192, 0, 2, 10], port)),
                remote,
            };
            let mut monitor = ConnectionMonitor::new(state.cancel.child_token());
            monitor.events = vec![(now, true)];
            for index in 0..60 {
                monitor.push_sample(Sample {
                    at: now + Duration::from_secs(index),
                    rtt: Some(Duration::from_millis(10 + index % 8)),
                    retransmitted_segments: Some(index / 15),
                    sent_acked: Some(index * 1500 + index * index * 10),
                    received: Some(index * 5000 + index * index * 20),
                    discontinuous: false,
                });
            }
            if port == 40001 {
                monitor.set_active(false, now + Duration::from_secs(60));
            }
            state.connections.insert(key, monitor);
        }
        state
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Key {
    local: SocketAddr,
    remote: SocketAddr,
}

struct ConnectionMonitor {
    id: Uuid,
    active: bool,
    events: Vec<(Instant, bool)>,
    cancel: CancellationToken,
    _cancel_guard: DropGuard,
    rtt_state: iced_aksel::State<&'static str, f64>,
    retransmissions_state: iced_aksel::State<&'static str, f64>,
    traffic_state: iced_aksel::State<&'static str, f64>,
    rtt_points: VecDeque<PlotPoint<f64>>,
    retransmissions_points: VecDeque<PlotPoint<f64>>,
    traffic_points: VecDeque<(PlotPoint<f64>, PlotPoint<f64>)>,
    started: Option<Instant>,
    previous: Option<Sample>,
}

impl ConnectionMonitor {
    fn new(cancel: CancellationToken) -> Self {
        Self {
            id: Uuid::new_v4(),
            active: true,
            events: vec![(Instant::now(), true)],
            _cancel_guard: cancel.clone().drop_guard(),
            cancel,
            rtt_state: view::chart_state(),
            retransmissions_state: view::chart_state(),
            traffic_state: view::chart_state(),
            rtt_points: VecDeque::new(),
            retransmissions_points: VecDeque::new(),
            traffic_points: VecDeque::new(),
            started: None,
            previous: None,
        }
    }

    fn set_active(&mut self, active: bool, at: Instant) {
        if self.active == active {
            return;
        }
        self.active = active;
        self.events.push((at, active));
        if !active {
            self.cancel.cancel();
            self.previous = None;
        }
    }

    fn push_sample(&mut self, sample: Sample) {
        if self
            .previous
            .as_ref()
            .is_some_and(|previous| sample.at <= previous.at)
        {
            return;
        }
        let started = *self.started.get_or_insert(sample.at);
        let Some(elapsed) = sample.at.checked_duration_since(started) else {
            return;
        };
        let x = elapsed.as_secs_f64();
        if let Some(rtt) = sample.rtt {
            self.rtt_points
                .push_back(PlotPoint::new(x, rtt.as_secs_f64() * 1000.0));
            view::extend_axes(&mut self.rtt_state, x, rtt.as_secs_f64() * 1000.0);
        }
        if let Some(previous) = &self.previous
            && !sample.discontinuous
        {
            let seconds = sample.at.duration_since(previous.at).as_secs_f64();
            if let Some(segments) = sample
                .retransmitted_segments
                .zip(previous.retransmitted_segments)
                .and_then(|(current, previous)| current.checked_sub(previous))
            {
                self.retransmissions_points
                    .push_back(PlotPoint::new(x, segments as f64));
                view::extend_axes(&mut self.retransmissions_state, x, segments as f64);
            }
            let sent = sample
                .sent_acked
                .zip(previous.sent_acked)
                .and_then(|(current, previous)| current.checked_sub(previous));
            let received = sample
                .received
                .zip(previous.received)
                .and_then(|(current, previous)| current.checked_sub(previous));
            if let Some((sent, received)) = sent.zip(received) {
                self.traffic_points.push_back((
                    PlotPoint::new(x, sent as f64 / seconds),
                    PlotPoint::new(x, received as f64 / seconds),
                ));
                view::extend_axes(
                    &mut self.traffic_state,
                    x,
                    (sent.max(received)) as f64 / seconds,
                );
            }
        }
        self.previous = Some(sample);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_state_is_empty_unique_and_cancels_on_drop() {
        let remote = "203.0.113.20:443".parse().unwrap();
        let first = State::new(remote);
        let second = State::new(remote);
        assert_ne!(first.id, second.id);
        assert!(first.connections.is_empty());
        let cancel = first.cancel.clone();
        drop(first);
        assert!(cancel.is_cancelled());
        assert!(!second.cancel.is_cancelled());
    }

    #[test]
    fn snapshots_insert_new_endpoints_and_preserve_existing_monitor_data() {
        let remote = "203.0.113.20:443".parse().unwrap();
        let local = "192.0.2.10:40000".parse().unwrap();
        let mut state = State::new(remote);
        let connection = crate::tcp_statistics::Connection {
            local,
            remote,
            state: "Established".into(),
            pid: None,
            inode: 0,
            key: None,
        };
        let _ = state.snapshot(vec![connection.clone()]);
        let key = Key { local, remote };
        let original_id = state.connections[&key].id;
        let child_cancel = state.connections[&key].cancel.clone();
        state
            .connections
            .get_mut(&key)
            .unwrap()
            .rtt_points
            .push_back(PlotPoint::new(0.0, 10.0));
        let mut unrelated = connection.clone();
        unrelated.remote.set_port(993);
        let mut another = connection.clone();
        another.local.set_port(40001);
        let _ = state.snapshot(vec![connection, another, unrelated]);
        assert_eq!(state.connections.len(), 2);
        assert_eq!(state.connections[&key].id, original_id);
        assert_eq!(state.connections[&key].rtt_points.len(), 1);
        state.cancel.cancel();
        assert!(child_cancel.is_cancelled());
    }

    #[test]
    fn snapshots_record_only_open_close_transitions_and_restart_reappearing_connections() {
        let remote = "203.0.113.20:443".parse().unwrap();
        let local = "192.0.2.10:40000".parse().unwrap();
        let key = Key { local, remote };
        let connection = tcp_statistics::Connection {
            local,
            remote,
            state: "Established".into(),
            pid: None,
            inode: 0,
            key: None,
        };
        let mut state = State::new(remote);
        let _ = state.snapshot(vec![connection.clone()]);
        let original_id = state.connections[&key].id;
        let original_cancel = state.connections[&key].cancel.clone();
        let _ = state.snapshot(vec![connection.clone()]);
        assert!(state.connections[&key].active);
        assert_eq!(state.connections[&key].events.len(), 1);
        let _ = state.snapshot(Vec::new());
        let _ = state.snapshot(Vec::new());
        assert!(!state.connections[&key].active);
        assert!(original_cancel.is_cancelled());
        assert_eq!(state.connections[&key].events.len(), 2);
        let _ = state.snapshot(vec![connection]);
        let monitor = &state.connections[&key];
        assert!(monitor.active);
        assert!(!monitor.cancel.is_cancelled());
        assert_ne!(monitor.id, original_id);
        assert_eq!(
            monitor
                .events
                .iter()
                .map(|(_, opened)| *opened)
                .collect::<Vec<_>>(),
            vec![true, false, true]
        );
        let _ = state.update(Message::Sampled(
            key,
            original_id,
            Ok(Sample {
                at: Instant::now(),
                rtt: Some(Duration::from_millis(10)),
                retransmitted_segments: None,
                sent_acked: None,
                received: None,
                discontinuous: false,
            }),
        ));
        assert!(state.connections[&key].rtt_points.is_empty());
    }

    #[test]
    fn sample_messages_append_points_and_use_elapsed_time_for_rates() {
        let remote = "203.0.113.20:443".parse().unwrap();
        let key = Key {
            local: "192.0.2.10:40000".parse().unwrap(),
            remote,
        };
        let mut state = State::new(remote);
        let monitor = ConnectionMonitor::new(state.cancel.child_token());
        let id = monitor.id;
        state.connections.insert(key, monitor);
        let started = Instant::now();
        let sample = |millis, count| Sample {
            at: started + Duration::from_millis(millis),
            rtt: Some(Duration::from_millis(10)),
            retransmitted_segments: Some(count),
            sent_acked: Some(count * 100),
            received: Some(count * 200),
            discontinuous: false,
        };
        let _ = state.update(Message::Sampled(key, Uuid::new_v4(), Ok(sample(0, 5))));
        assert!(state.connections[&key].rtt_points.is_empty());
        let _ = state.update(Message::Sampled(key, id, Ok(sample(0, 5))));
        assert!(state.connections[&key].traffic_points.is_empty());
        let _ = state.update(Message::Sampled(key, id, Ok(sample(2500, 8))));
        let monitor = &state.connections[&key];
        assert_eq!(
            monitor.rtt_points.back().map(|point| (point.x, point.y)),
            Some((2.5, 10.0))
        );
        assert_eq!(
            monitor
                .retransmissions_points
                .back()
                .map(|point| (point.x, point.y)),
            Some((2.5, 3.0))
        );
        assert_eq!(
            monitor
                .traffic_points
                .back()
                .map(|(sent, received)| (sent.x, sent.y, received.x, received.y)),
            Some((2.5, 120.0, 2.5, 240.0))
        );
        let _ = state.update(Message::Sampled(key, id, Err(Error::Timeout)));
        let _ = state.update(Message::Sampled(key, id, Ok(sample(4500, 10))));
        let _ = state.update(Message::Sampled(key, id, Ok(sample(5500, 1))));
        assert_eq!(state.connections[&key].traffic_points.len(), 1);
        assert_eq!(state.connections[&key].retransmissions_points.len(), 1);
    }

    #[tokio::test]
    async fn enumerator_emits_a_list_and_cancels_during_the_poll_wait() {
        let cancel = CancellationToken::new();
        let mut enumerator = enumerate(cancel.clone()).pin();
        assert!(enumerator.sip().await.is_some());
        cancel.cancel();
        assert!(
            tokio::time::timeout(Duration::from_millis(200), enumerator.sip())
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn cancelled_connection_task_exits_without_opening_a_collector() {
        let cancel = CancellationToken::new();
        cancel.cancel();
        let mut task = monitor_connection(None, cancel).pin();
        assert!(task.sip().await.is_none());
    }
}
