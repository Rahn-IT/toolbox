use std::{
    collections::VecDeque,
    net::SocketAddr,
    time::{Duration, Instant, SystemTime},
};

use super::{
    host::{self, Event},
    probes,
};
use crate::network_scanner::ping::Outcome;
use iced::{
    Alignment, Color, Element, Length, Task,
    widget::{button, column, container, row, scrollable, space, text},
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[derive(Clone, Debug)]
pub enum Action {
    Ping(SystemTime, Outcome),
    Host(Event),
    Connect,
    Connected(SystemTime, Option<String>),
    ToggleHeld,
    Held(Uuid, probes::HeldStatus),
    Done,
    Timeline(bool),
    PingHistory(bool),
    Nearby(SystemTime),
    Page(usize),
}

pub(super) struct Diagnostics {
    remote: SocketAddr,
    cancel: CancellationToken,
    pub events: VecDeque<Event>,
    ping: Option<Outcome>,
    ping_samples: VecDeque<(SystemTime, Outcome)>,
    seen_reply: bool,
    check: Option<Instant>,
    connecting: bool,
    last_connect: String,
    held: Option<(Uuid, CancellationToken)>,
    held_status: String,
    timeline: bool,
    history: bool,
    around: Option<SystemTime>,
    page: usize,
}

impl Diagnostics {
    pub fn new(remote: SocketAddr, cancel: CancellationToken) -> Self {
        Self {
            remote,
            cancel,
            events: VecDeque::new(),
            ping: None,
            ping_samples: VecDeque::new(),
            seen_reply: false,
            check: None,
            connecting: false,
            last_connect: "Awaiting incident".into(),
            held: None,
            held_status: "Off".into(),
            timeline: true,
            history: false,
            around: None,
            page: 0,
        }
    }

    pub fn start(&self) -> Task<Action> {
        Task::batch([
            Task::sip(
                probes::echoes(self.remote, self.cancel.clone()),
                |(at, result)| Action::Ping(at, result),
                |()| Action::Done,
            ),
            Task::sip(
                host::watch(self.remote, self.cancel.clone()),
                Action::Host,
                |()| Action::Done,
            ),
        ])
    }

    pub fn record(&mut self, event: Event) {
        if self.events.len() == 4096 {
            self.events.pop_front();
        }
        let index = self.events.partition_point(|old| old.at <= event.at);
        self.events.insert(index, event);
    }

    pub fn after_loss(&mut self) -> Task<Action> {
        if self
            .check
            .is_some_and(|t| t.elapsed() < Duration::from_secs(5))
        {
            Task::none()
        } else {
            self.update(Action::Connect)
        }
    }

    pub fn update(&mut self, action: Action) -> Task<Action> {
        match action {
            Action::Ping(at, result) => {
                let changed = self.ping.as_ref().is_none_or(|old| {
                    std::mem::discriminant(old) != std::mem::discriminant(&result)
                });
                self.seen_reply |= matches!(result, Outcome::Reply(_));
                if changed {
                    self.record(Event {
                        at,
                        source: "Ping",
                        detail: ping_label(&result, self.seen_reply),
                    });
                }
                if self.ping_samples.len() == 17280 {
                    self.ping_samples.pop_front();
                }
                let i = self.ping_samples.partition_point(|(time, _)| *time <= at);
                self.ping_samples.insert(i, (at, result.clone()));
                self.ping = Some(result);
            }
            Action::Host(event) => self.record(event),
            Action::Connect if !self.connecting => {
                self.connecting = true;
                self.check = Some(Instant::now());
                return Task::perform(
                    probes::handshake(self.remote, self.cancel.clone()),
                    |result| Action::Connected(SystemTime::now(), result),
                );
            }
            Action::Connected(at, Some(result)) => {
                self.connecting = false;
                self.record(Event {
                    at,
                    source: "TCP connect",
                    detail: result.clone(),
                });
                self.last_connect = result;
            }
            Action::ToggleHeld => {
                if let Some((_, cancel)) = self.held.take() {
                    cancel.cancel();
                    self.held_status = "Off".into();
                    self.record(Event::now("Held TCP", "Stopped"));
                } else {
                    let id = Uuid::new_v4();
                    let cancel = self.cancel.child_token();
                    self.held = Some((id, cancel.clone()));
                    self.held_status = "Connecting…".into();
                    return Task::sip(
                        probes::hold(self.remote, cancel),
                        move |s| Action::Held(id, s),
                        |()| Action::Done,
                    );
                }
            }
            Action::Held(id, result)
                if self.held.as_ref().is_some_and(|(active, _)| *active == id) =>
            {
                if !matches!(result, probes::HeldStatus::Open) {
                    self.held = None;
                }
                self.held_status = result.to_string();
                self.record(Event::now("Held TCP", self.held_status.clone()));
            }
            Action::Timeline(show) => self.timeline = show,
            Action::PingHistory(show) => {
                self.timeline = true;
                self.history = show;
                self.around = None;
                self.page = 0;
            }
            Action::Nearby(at) => {
                self.history = true;
                self.around = Some(at);
                self.page = 0;
            }
            Action::Page(n) => self.page = n,
            _ => {}
        }
        Task::none()
    }

    pub fn view(&self) -> Element<'_, Action> {
        let ping = self
            .ping
            .as_ref()
            .map(|p| ping_label(p, self.seen_reply))
            .unwrap_or_else(|| "Checking…".into());
        let cell = |title: &'static str, detail: String, action: Element<'static, Action>| {
            column![text(title).size(13), text(detail).size(16), action]
                .spacing(4)
                .width(Length::Fill)
        };
        let status = row![
            cell(
                "Ping · 5 s",
                ping,
                button("Ping samples")
                    .on_press(Action::PingHistory(true))
                    .into()
            ),
            cell(
                "TCP connect",
                if self.connecting {
                    "Connecting…".into()
                } else {
                    self.last_connect.clone()
                },
                button("Check port")
                    .on_press_maybe((!self.connecting).then_some(Action::Connect))
                    .into()
            ),
            cell(
                "Held TCP",
                self.held_status.clone(),
                button(if self.held.is_some() {
                    "Stop held TCP"
                } else {
                    "Start held TCP"
                })
                .on_press(Action::ToggleHeld)
                .into()
            )
        ]
        .spacing(12);
        let mut body = column![status].spacing(10);
        if self.timeline {
            let mut rows = column![].spacing(3);
            let samples = if let Some(at) = self.around {
                let window = Duration::from_secs(30);
                let first = self.ping_samples.partition_point(|(t, _)| *t < at - window);
                let last = self
                    .ping_samples
                    .partition_point(|(t, _)| *t <= at + window);
                first..last
            } else {
                0..self.ping_samples.len()
            };
            let count = if self.history {
                samples.len()
            } else {
                self.events.len()
            };
            let page = self.page.min(count.saturating_sub(1) / 40);
            let offset = page * 40;
            if self.history && count > 0 {
                let last = samples.end.saturating_sub(offset);
                let first = samples.start.max(last.saturating_sub(40));
                body = body.push(self.ping_strip(first..last));
            }
            let entries: Vec<_> = if self.history {
                self.ping_samples
                    .range(samples)
                    .rev()
                    .skip(offset)
                    .take(40)
                    .map(|(at, p)| (*at, "Ping", ping_label(p, true)))
                    .collect()
            } else {
                self.events
                    .iter()
                    .rev()
                    .skip(offset)
                    .take(40)
                    .map(|e| (e.at, e.source, e.detail.clone()))
                    .collect()
            };
            for (at, label, detail) in entries {
                let stamp = at
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let secs = stamp % 86400;
                let today = SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs()
                    / 86400;
                let day = match today.saturating_sub(stamp / 86400) {
                    0 => String::new(),
                    1 => "Yesterday ".into(),
                    n => format!("{n}d ago "),
                };
                let line = row![
                    text(format!(
                        "{day}{:02}:{:02}:{:02}",
                        secs / 3600,
                        secs / 60 % 60,
                        secs % 60
                    ))
                    .width(160),
                    text(label).width(120),
                    text(detail)
                ]
                .spacing(6);
                if self.history {
                    rows = rows.push(line);
                } else {
                    rows = rows.push(
                        button(line.push(text("›")))
                            .width(Length::Fill)
                            .padding([2, 4])
                            .style(button::text)
                            .on_press(Action::Nearby(at)),
                    );
                }
            }
            if count == 0 {
                rows = rows.push(text(if self.history {
                    "No ping samples"
                } else {
                    "Awaiting events"
                }));
            }
            body = body
                .push(
                    row![
                        text(if self.around.is_some() {
                            "Incident pings · ±30 s · UTC"
                        } else if self.history {
                            "Ping history · UTC"
                        } else {
                            "Event timeline · UTC"
                        })
                        .width(Length::Fill),
                        button(if self.history {
                            "Events"
                        } else {
                            "Hide timeline"
                        })
                        .on_press(if self.history {
                            Action::PingHistory(false)
                        } else {
                            Action::Timeline(false)
                        }),
                        button("Newer").on_press_maybe((page > 0).then(|| Action::Page(page - 1))),
                        button("Older").on_press_maybe(
                            (offset + 40 < count).then_some(Action::Page(page + 1))
                        )
                    ]
                    .spacing(8),
                )
                .push(scrollable(rows).height(86));
        } else {
            body = body.push(button("Show timeline").on_press(Action::Timeline(true)));
        }
        container(body)
            .style(container::rounded_box)
            .padding(12)
            .width(Length::Fill)
            .into()
    }

    fn ping_strip(&self, samples: std::ops::Range<usize>) -> Element<'_, Action> {
        let start = self.around.map_or(self.ping_samples[samples.start].0, |t| {
            t - Duration::from_secs(30)
        });
        let end = self
            .around
            .map_or(self.ping_samples[samples.end - 1].0, |t| {
                t + Duration::from_secs(30)
            });
        let seconds = end
            .duration_since(start)
            .unwrap_or_default()
            .as_secs()
            .max(1);
        let slots = (seconds / 5 + 1).min(60) as usize;
        let mut bars = vec![None; slots];
        let mut peak: Option<f32> = None;
        for (at, outcome) in self.ping_samples.range(samples) {
            let elapsed = at.duration_since(start).unwrap_or_default().as_secs();
            let slot = (elapsed.saturating_mul(slots as u64) / (seconds + 1)).min(slots as u64 - 1)
                as usize;
            let value = match outcome {
                Outcome::Reply(time) => {
                    let ms = time.as_deref().and_then(|s| {
                        s.trim_start_matches('<')
                            .trim_end_matches(" ms")
                            .parse::<f32>()
                            .ok()
                    });
                    if let Some(value) = ms {
                        peak = Some(peak.unwrap_or(value).max(value));
                    }
                    (iced::color!(0x59accd), ms)
                }
                Outcome::NoReply | Outcome::TimedOut => (iced::color!(0xeb8b65), None),
                Outcome::Failed(_) => (iced::color!(0xeac25c), None),
            };
            bars[slot] = Some(value);
        }
        let mut strip = row![].spacing(2).align_y(Alignment::End);
        for bar in bars {
            let (color, ms) = bar.unwrap_or((Color::from_rgb8(95, 99, 107), None));
            strip = strip.push(
                container(space::horizontal())
                    .width(Length::FillPortion(1))
                    .height(ms.map_or(4.0, |n| {
                        (32. * n / peak.unwrap_or(1.0).max(f32::EPSILON)).max(4.0)
                    }))
                    .style(move |_| container::background(color)),
            );
        }
        column![
            row![
                text(peak.map_or_else(
                    || "RTT unavailable".into(),
                    |n| format!("RTT · peak {n:.1} ms")
                ))
                .size(13),
                space::horizontal(),
                text("No reply").size(13).color(iced::color!(0xeb8b65)),
                text("Unavailable").size(13).color(iced::color!(0xeac25c))
            ]
            .spacing(10),
            strip.height(32),
            if self.around.is_some() {
                row![
                    text("−30 s"),
                    space::horizontal(),
                    text("Event"),
                    space::horizontal(),
                    text("+30 s")
                ]
            } else {
                row![text("Oldest"), space::horizontal(), text("Latest")]
            }
        ]
        .spacing(3)
        .into()
    }
}

fn ping_label(p: &Outcome, seen: bool) -> String {
    match p {
        Outcome::Reply(Some(t)) => t.clone(),
        Outcome::Reply(None) => "Reply".into(),
        Outcome::NoReply | Outcome::TimedOut if !seen => "No ping replies".into(),
        Outcome::NoReply => "No reply".into(),
        Outcome::TimedOut => "Timed out".into(),
        Outcome::Failed(e) => e.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incident_click_shows_only_nearby_samples() {
        let mut state =
            Diagnostics::new("127.0.0.1:1433".parse().unwrap(), CancellationToken::new());
        let at = SystemTime::now();
        for (age, ms) in [(100, 99), (5, 8)] {
            let _ = state.update(Action::Ping(
                at - Duration::from_secs(age),
                Outcome::Reply(Some(format!("{ms} ms"))),
            ));
        }
        state.record(Event {
            at,
            source: "Last seen",
            detail: "127.0.0.1:51842".into(),
        });
        let mut ui = iced_test::simulator(state.view());
        let _ = ui.click("Last seen").unwrap();
        let action = ui.into_messages().next().unwrap();
        assert!(matches!(action,Action::Nearby(time) if time==at));
        let _ = state.update(action);
        let mut ui = iced_test::simulator(state.view());
        assert!(ui.find("Incident pings · ±30 s · UTC").is_ok());
        assert!(ui.find("99 ms").is_err());
    }

    #[test]
    fn simultaneous_losses_share_a_check_and_late_held_events_are_ignored() {
        let mut state =
            Diagnostics::new("127.0.0.1:1433".parse().unwrap(), CancellationToken::new());
        let _ = state.after_loss();
        let first = state.check;
        let _ = state.after_loss();
        assert!(state.connecting);
        assert_eq!(first, state.check);
        let _ = state.update(Action::ToggleHeld);
        let old = state.held.as_ref().unwrap().0;
        let _ = state.update(Action::ToggleHeld);
        let _ = state.update(Action::ToggleHeld);
        let _ = state.update(Action::Held(old, probes::HeldStatus::Closed));
        assert_ne!(old, state.held.as_ref().unwrap().0);
    }
}
