#![forbid(unsafe_code)]

use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
};

use futures_util::StreamExt;

use iced::{
    Element, Length, Task,
    widget::{button, column, container, row, rule, scrollable, text, text_input},
};

use crate::{Module, OpenedModule, tab_manager::TabMessage};

mod charts;
mod connections;
mod history;
mod monitoring;
mod targets;
pub mod process;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Entry {
    local: SocketAddr,
    remote: SocketAddr,
    state: String,
    pid: Option<u32>,
    key: Option<crate::tcp_statistics::Key>,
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
    Search(String),
    Loaded(Result<Vec<Entry>, Error>),
    NameLoaded(u64, u32, Option<String>),
    Select(Entry),
    Monitoring(u64, monitoring::Message),
}

#[derive(Default)]
pub struct State {
    entries: Option<Result<Vec<Entry>, Error>>,
    names: BTreeMap<u32, Option<String>>,
    run: u64,
    name_task: Option<iced::task::Handle>,
    monitoring: Option<Box<monitoring::State>>,
    session: u64,
    search: String,
}

impl State {
    pub const TITLE: &'static str = "Connection monitoring";

    #[cfg(test)]
    pub(crate) fn screenshot_monitoring_fixture(kind: &str) -> Self {
        let mut state = Self::screenshot_fixture();
        let entry = state.entries.as_ref().unwrap().as_ref().unwrap()[1].clone();
        state.monitoring = Some(Box::new(monitoring::State::screenshot_fixture(entry, kind)));
        state
    }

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
                key: None,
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
            Message::Search(search) => self.search = search,
            Message::Select(entry) if self.monitoring.is_none() => {
                self.session += 1;
                let program = entry.pid.map(|pid| {
                    self.names
                        .get(&pid)
                        .and_then(Option::as_ref)
                        .cloned()
                        .unwrap_or_else(|| pid.to_string())
                });
                let (state, task) = monitoring::State::new(entry, program);
                self.monitoring = Some(Box::new(state));
                let session = self.session;
                return task.map(move |message| Message::Monitoring(session, message));
            }
            Message::Monitoring(session, monitoring::Message::Back) if session == self.session => {
                self.monitoring = None;
                self.session += 1;
                return self.update(Message::Refresh);
            }
            Message::Monitoring(session, message) if session == self.session => {
                if let Some(state) = self.monitoring.as_mut() {
                    state.update(message);
                }
            }
            Message::Select(_) | Message::Monitoring(..) => {}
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
        if let Some(state) = &self.monitoring {
            let session = self.session;
            return state
                .view()
                .map(move |message| Message::Monitoring(session, message));
        }
        let controls = row![
            text_input("Search addresses, ports or programs", &self.search)
                .on_input(Message::Search)
                .width(Length::Fill),
            button("Refresh").on_press_maybe(self.entries.is_some().then_some(Message::Refresh))
        ]
        .spacing(12);
        let results: Element<'_, Message> = match &self.entries {
            None => crate::analyse_connection::check_view::checking(),
            Some(Err(error)) => text(error.to_string()).into(),
            Some(Ok(entries)) if entries.is_empty() => text("No open TCP connections.").into(),
            Some(Ok(entries)) => {
                let query = self.search.trim().to_lowercase();
                let entries: Vec<_> = entries
                    .iter()
                    .filter(|entry| self.matches(entry, &query))
                    .collect();
                if entries.is_empty() {
                    return container(
                        column![controls, text("No matching connections.")].spacing(16),
                    )
                    .padding(24)
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .into();
                }
                let rows = column(entries.into_iter().map(|entry| {
                    button(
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
                    .style(button::secondary)
                    .on_press(Message::Select(entry.clone()))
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

    fn matches(&self, entry: &Entry, query: &str) -> bool {
        query.is_empty()
            || entry.local.to_string().to_lowercase().contains(query)
            || entry.remote.to_string().to_lowercase().contains(query)
            || entry.pid.is_some_and(|pid| {
                pid.to_string().contains(query)
                    || self
                        .names
                        .get(&pid)
                        .and_then(Option::as_ref)
                        .is_some_and(|name| name.to_lowercase().contains(query))
            })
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

    #[test]
    fn row_selection_switches_view_and_back_rejects_stale_session_messages() {
        let mut state = State::screenshot_fixture();
        let entry = state.entries.as_ref().unwrap().as_ref().unwrap()[1].clone();
        let _ = state.update(Message::Select(entry));
        assert!(state.monitoring.is_some());
        let session = state.session;
        let mut ui = iced_test::simulator(state.view());
        assert!(ui.find("Back to connections").is_ok());
        drop(ui);
        let _ = state.update(Message::Monitoring(session, monitoring::Message::Back));
        assert!(state.monitoring.is_none());
        assert!(state.entries.is_none());
        let _ = state.update(Message::Monitoring(
            session,
            monitoring::Message::Event(crate::tcp_statistics::Event::Stopped(
                crate::tcp_statistics::Error::Gone,
            )),
        ));
        assert!(state.monitoring.is_none());
    }
}
