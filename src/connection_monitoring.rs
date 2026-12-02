#![forbid(unsafe_code)]

use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
};

use futures_util::StreamExt;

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
    NameLoaded(u64, u32, Option<String>),
}

#[derive(Default)]
pub struct State {
    entries: Option<Result<Vec<Entry>, Error>>,
    names: BTreeMap<u32, Option<String>>,
    run: u64,
    name_task: Option<iced::task::Handle>,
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
            names: BTreeMap::from([
                (1250, Some("toolbox".into())),
                (2480, Some("firefox".into())),
            ]),
            ..Self::default()
        }
    }

    pub fn new() -> OpenedModule {
        (
            Module::ConnectionMonitoring(Self::default()),
            Task::perform(connections::read(), Message::Loaded)
                .map(TabMessage::ConnectionMonitoring),
        )
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Refresh if self.entries.is_some() => {
                self.name_task = None;
                self.run += 1;
                self.names.clear();
                self.entries = None;
                return Task::perform(connections::read(), Message::Loaded);
            }
            Message::Loaded(entries) => {
                self.names.clear();
                self.name_task = None;
                let pids: BTreeSet<_> = entries
                    .as_ref()
                    .ok()
                    .into_iter()
                    .flatten()
                    .filter_map(|entry| entry.pid)
                    .collect();
                self.entries = Some(entries);
                if !pids.is_empty() {
                    let run = self.run;
                    let lookups = futures_util::stream::iter(pids)
                        .map(move |pid| async move {
                            Message::NameLoaded(run, pid, process::name(pid).await.ok().flatten())
                        })
                        // Bound concurrent PowerShell processes while publishing each result immediately.
                        .buffer_unordered(4);
                    let (task, handle) = Task::stream(lookups).abortable();
                    self.name_task = Some(handle.abort_on_drop());
                    return task;
                }
            }
            Message::NameLoaded(run, pid, name) if run == self.run => {
                self.names.insert(pid, name);
            }
            Message::NameLoaded(..) => {}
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
                            container(match entry.pid {
                                Some(pid) => match self.names.get(&pid) {
                                    Some(Some(name)) => text(name).into(),
                                    Some(None) | None => text(pid.to_string()).into(),
                                },
                                None => Element::from(text("—")),
                            })
                            .width(Length::Fill),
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
                            text("Program").width(Length::Fill),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refreshing_discards_names_and_rejects_late_results() {
        let mut state = State::screenshot_fixture();
        let previous = state.run;
        let _ = state.update(Message::Refresh);
        assert!(state.names.is_empty());
        let _ = state.update(Message::NameLoaded(
            previous,
            1250,
            Some("old program".into()),
        ));
        assert!(state.names.is_empty());
        let _ = state.update(Message::Loaded(Ok(Vec::new())));
        assert!(state.names.is_empty());
    }

    #[test]
    fn name_results_are_shared_by_pid_and_unavailable_names_finish_loading() {
        let mut state = State::screenshot_fixture();
        let entries = state.entries.take().unwrap();
        let task = state.update(Message::Loaded(entries));
        assert!(state.name_task.is_some());
        assert!(state.names.is_empty());
        let _ = state.update(Message::NameLoaded(state.run, 2480, Some("browser".into())));
        let _ = state.update(Message::NameLoaded(state.run, 1250, None));
        assert_eq!(state.names.len(), 2);
        assert_eq!(state.names[&2480].as_deref(), Some("browser"));
        assert_eq!(state.names[&1250], None);
        let mut ui = iced_test::simulator(state.view());
        assert!(ui.find("Program").is_ok());
        drop(task);
    }
}
