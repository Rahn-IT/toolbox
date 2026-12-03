use std::time::Instant;

use futures_util::StreamExt;
use iced::{
    Color, Element, Length, Task,
    widget::{button, column, container, row, scrollable, text},
};
use tokio_util::sync::CancellationToken;

use super::{Entry, charts::Graph, history::History};
use crate::tcp_statistics::{self, Event};

const RTT: Color = Color::from_rgb(0.35, 0.68, 0.98);
const SEND: Color = Color::from_rgb(0.95, 0.62, 0.22);
const RECEIVE: Color = Color::from_rgb(0.28, 0.8, 0.55);

#[derive(Clone, Debug)]
pub enum Message {
    Back,
    Event(Event),
}

pub(super) struct State {
    entry: Entry,
    program: Option<String>,
    history: History,
    rtt: Graph,
    retransmissions: Graph,
    rates: Graph,
    status: String,
    stopped: bool,
    available: [bool; 4],
    cancel: CancellationToken,
    _task: Option<iced::task::Handle>,
}

impl Drop for State {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl State {
    #[cfg(test)]
    pub fn screenshot_fixture(entry: Entry, kind: &str) -> Self {
        use std::time::Duration;
        let (mut state, _) = Self::new(entry, Some("Firefox".into()));
        let started = Instant::now();
        state.history = History::new(started);
        state.stopped = false;
        let mut sent = 0;
        let mut received = 0;
        for index in 0..60 {
            let idle = kind == "idle";
            sent += if idle { 0 } else { 1000 + (index % 8) * 450 };
            received += if idle { 0 } else { 4000 + (index % 12) * 1100 };
            if kind == "active" && (25..28).contains(&index) {
                state.update(Message::Event(Event::Gap(
                    started + Duration::from_secs(index),
                )));
                continue;
            }
            state.update(Message::Event(Event::Sample(tcp_statistics::Sample {
                at: started + Duration::from_secs(index),
                rtt: (kind != "missing").then_some(Duration::from_millis(if idle {
                    12
                } else {
                    10 + index % 7
                })),
                retransmitted_segments: (kind != "missing").then_some(if idle {
                    0
                } else {
                    index / 15
                }),
                sent_acked: Some(sent),
                received: (kind != "missing").then_some(received),
                discontinuous: false,
            })));
        }
        if kind == "closed" {
            state.update(Message::Event(Event::Stopped(tcp_statistics::Error::Gone)));
        }
        state
    }

    pub fn new(entry: Entry, program: Option<String>) -> (Self, Task<Message>) {
        let cancel = CancellationToken::new();
        let mut state = Self {
            entry,
            program,
            history: History::new(Instant::now()),
            rtt: Graph::new(),
            retransmissions: Graph::new(),
            rates: Graph::new(),
            status: "Waiting for statistics…".into(),
            stopped: false,
            available: [false; 4],
            cancel,
            _task: None,
        };
        let task = if let Some(key) = &state.entry.key {
            let stream =
                tcp_statistics::watch(key.clone(), state.cancel.clone()).map(Message::Event);
            let (task, handle) = Task::stream(stream).abortable();
            state._task = Some(handle.abort_on_drop());
            task
        } else {
            state.status = "Statistics unavailable for this connection".into();
            state.stopped = true;
            Task::none()
        };
        (state, task)
    }

    pub fn update(&mut self, message: Message) {
        if self.stopped {
            return;
        }
        match message {
            Message::Event(Event::Sample(sample)) => {
                self.available = [
                    sample.rtt.is_some(),
                    sample.retransmitted_segments.is_some(),
                    sample.sent_acked.is_some(),
                    sample.received.is_some(),
                ];
                self.history.push(sample);
                self.status = "Monitoring".into();
            }
            Message::Event(Event::Gap(at)) => {
                self.history.gap(at);
                self.status = "Statistics query timed out".into();
            }
            Message::Event(Event::Stopped(error)) => {
                self.status = error.to_string();
                self.stopped = true;
                self.cancel.cancel();
            }
            Message::Back => return,
        }
        self.prepare_charts();
    }

    fn prepare_charts(&mut self) {
        self.rtt
            .update(&self.history, &[(RTT, |frame| frame.rtt_ms)]);
        self.retransmissions
            .update(&self.history, &[(RTT, |frame| frame.retransmissions)]);
        self.rates.update(
            &self.history,
            &[
                (SEND, |frame| frame.sent_rate),
                (RECEIVE, |frame| frame.received_rate),
            ],
        );
    }

    pub fn view(&self) -> Element<'_, Message> {
        let latest = self.history.frames.back();
        let note = |index: usize, value: Option<f64>| {
            if latest.is_none() {
                "Waiting for statistics"
            } else if !self.available[index] {
                "Unavailable"
            } else if value.is_none() {
                "Waiting for next sample"
            } else {
                ""
            }
        };
        let heading = column![
            text(format!("{} → {}", self.entry.local, self.entry.remote)).size(20),
            text(self.program.as_deref().unwrap_or("—")),
            text(&self.status),
        ]
        .spacing(6);
        let body = column![
            chart(
                "Estimated RTT (ms)",
                note(0, latest.and_then(|frame| frame.rtt_ms)),
                &self.rtt
            ),
            chart(
                "Retransmissions (segments per sample interval)",
                note(1, latest.and_then(|frame| frame.retransmissions)),
                &self.retransmissions
            ),
            container(
                column![
                    text("Payload rate (B/s)").size(18),
                    row![
                        text(format!(
                            "Send (ACKed) {}",
                            note(2, latest.and_then(|frame| frame.sent_rate))
                        ))
                        .color(SEND),
                        text(format!(
                            "Receive {}",
                            note(3, latest.and_then(|frame| frame.received_rate))
                        ))
                        .color(RECEIVE)
                    ]
                    .spacing(20),
                    self.rates.view(),
                ]
                .spacing(8)
            )
            .padding(12)
            .width(Length::Fill)
            .style(container::rounded_box),
            text("Elapsed time (s)").size(12),
        ]
        .spacing(12);
        container(
            column![
                button("Back to connections").on_press(Message::Back),
                heading,
                scrollable(body).height(Length::Fill)
            ]
            .spacing(16),
        )
        .padding(24)
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
    }
}

fn chart<'a>(title: &'static str, note: &'static str, graph: &'a Graph) -> Element<'a, Message> {
    container(
        column![
            row![text(title).size(18), text(note)].spacing(16),
            graph.view()
        ]
        .spacing(8),
    )
    .padding(12)
    .width(Length::Fill)
    .style(container::rounded_box)
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tcp_statistics::Error;

    #[test]
    fn closing_monitor_cancels_worker_and_terminal_state_rejects_late_samples() {
        let entry = Entry {
            local: "127.0.0.1:1234".parse().unwrap(),
            remote: "127.0.0.1:4321".parse().unwrap(),
            state: "Established".into(),
            pid: None,
            key: None,
        };
        let (mut state, _) = State::new(entry, None);
        state.stopped = false;
        state.update(Message::Event(Event::Stopped(Error::Gone)));
        assert!(state.cancel.is_cancelled());
        let revision = state.history.revision;
        state.update(Message::Event(Event::Gap(Instant::now())));
        assert_eq!(state.history.revision, revision);
    }

    #[tokio::test]
    async fn dropping_view_cancels_without_waiting_for_a_native_query() {
        let local = "127.0.0.1:1234".parse().unwrap();
        let remote = "127.0.0.1:4321".parse().unwrap();
        let entry = Entry {
            local,
            remote,
            state: "Established".into(),
            pid: None,
            key: Some(tcp_statistics::Key {
                local,
                remote,
                identity: tcp_statistics::Identity::Windows { created: 0, pid: 0 },
            }),
        };
        let (state, task) = State::new(entry, None);
        let cancel = state.cancel.clone();
        assert!(!cancel.is_cancelled());
        drop(state);
        assert!(cancel.is_cancelled());
        drop(task);
    }
}
