#![forbid(unsafe_code)]

use std::net::SocketAddr;

use iced::{
    Element, Length, Task,
    widget::{button, column, container, row, rule, scrollable, text},
};

use crate::{Module, OpenedModule, tab_manager::TabMessage};

mod connections;
pub mod process;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Entry {
    local: SocketAddr,
    remote: SocketAddr,
    state: String,
    pid: Option<u32>,
}

#[derive(Clone, Debug, thiserror::Error)]
pub enum Error {
    #[error("Connection listing is not supported on this platform.")]
    Unsupported,
    #[error("Could not list connections: {0}")]
    Read(String),
    #[error("Could not parse connection list: {0}")]
    Parse(String),
    #[error("Reading connections timed out.")]
    Timeout,
}

#[derive(Clone, Debug)]
pub enum Message {
    Refresh,
    Loaded(Result<Vec<Entry>, Error>),
}

pub struct State {
    entries: Option<Result<Vec<Entry>, Error>>,
}

impl State {
    pub const TITLE: &'static str = "Connection monitoring";

    #[cfg(test)]
    pub(crate) fn screenshot_fixture() -> Self {
        Self {
            entries: Some(Ok([
                ("127.0.0.1:8080", "0.0.0.0:0", "Listen", Some(1250)),
                (
                    "192.0.2.10:51842",
                    "203.0.113.20:443",
                    "Established",
                    Some(2480),
                ),
                ("192.0.2.10:51843", "203.0.113.30:993", "CloseWait", None),
                (
                    "[2001:db8::10]:51844",
                    "[2001:db8::20]:443",
                    "Established",
                    Some(2480),
                ),
            ]
            .into_iter()
            .map(|(local, remote, state, pid)| Entry {
                local: local.parse().unwrap(),
                remote: remote.parse().unwrap(),
                state: state.into(),
                pid,
            })
            .collect())),
        }
    }

    pub fn new() -> OpenedModule {
        (
            Module::ConnectionMonitoring(Self { entries: None }),
            Task::perform(connections::read(), Message::Loaded)
                .map(TabMessage::ConnectionMonitoring),
        )
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Refresh if self.entries.is_some() => {
                self.entries = None;
                return Task::perform(connections::read(), Message::Loaded);
            }
            Message::Loaded(entries) => self.entries = Some(entries),
            Message::Refresh => {}
        }
        Task::none()
    }

    pub fn view(&self) -> Element<'_, Message> {
        let controls = row![
            button("Refresh").on_press_maybe(self.entries.is_some().then_some(Message::Refresh))
        ];
        let results: Element<'_, Message> = match &self.entries {
            None => crate::analyse_connection::check_view::checking(),
            Some(Err(error)) => text(error.to_string()).into(),
            Some(Ok(entries)) if entries.is_empty() => text("No open TCP connections.").into(),
            Some(Ok(entries)) => {
                let rows = column(entries.iter().map(|entry| {
                    container(
                        row![
                            text(entry.local.to_string()).width(Length::Fill),
                            text(entry.remote.to_string()).width(Length::Fill),
                            text(&entry.state).width(160),
                            text(entry.pid.map_or_else(|| "—".into(), |pid| pid.to_string()))
                                .width(90),
                        ]
                        .spacing(12),
                    )
                    .padding([8, 12])
                    .width(Length::Fill)
                    .style(container::rounded_box)
                    .into()
                }))
                .spacing(6);
                column![
                    container(
                        row![
                            text("Local address").width(Length::Fill),
                            text("Remote address").width(Length::Fill),
                            text("State").width(160),
                            text("PID").width(90),
                        ]
                        .spacing(12)
                    )
                    .padding([0, 12]),
                    rule::horizontal(1),
                    scrollable(rows).height(Length::Fill),
                ]
                .spacing(8)
                .into()
            }
        };
        container(column![controls, results].spacing(16))
            .padding(24)
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }
}
