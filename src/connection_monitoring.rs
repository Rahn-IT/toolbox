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

mod connections;
mod monitoring;
#[cfg(test)]
mod preview;
pub mod process;
mod targets;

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
    Select(SocketAddr),
    Back,
    Enumerated(
        uuid::Uuid,
        Result<Vec<crate::tcp_statistics::Connection>, crate::tcp_statistics::Error>,
    ),
    EnumerationStopped(uuid::Uuid),
    ConnectionUpdate(uuid::Uuid, monitoring::Message),
}

#[derive(Default)]
pub struct State {
    entries: Option<Result<Vec<Entry>, Error>>,
    names: BTreeMap<u32, Option<String>>,
    run: u64,
    name_task: Option<iced::task::Handle>,
    monitoring: Option<monitoring::State>,
    search: String,
    groups: Vec<targets::Group>,
}

impl State {
    pub const TITLE: &'static str = "Connection monitoring";

    #[cfg(test)]
    pub(crate) fn screenshot_monitoring_fixture(show_incident: bool) -> Self {
        Self {
            monitoring: Some(monitoring::State::screenshot_fixture(
                "203.0.113.20:443".parse().unwrap(),
                show_incident,
            )),
            ..Self::default()
        }
    }

    #[cfg(test)]
    pub(crate) fn screenshot_fixture() -> Self {
        let mut state = Self {
            entries: Some(Ok([
                ("127.0.0.1:8080", "0.0.0.0:0", "Listen", Some(1250)),
                (
                    "192.0.2.10:51842",
                    "203.0.113.20:443",
                    "Established",
                    Some(2480),
                ),
                (
                    "192.0.2.10:51845",
                    "203.0.113.20:443",
                    "Established",
                    Some(1250),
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
        };
        state.regroup();
        state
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
            Message::Search(search) => {
                self.search = search;
                self.regroup();
            }
            Message::Select(remote) if self.monitoring.is_none() => {
                let state = monitoring::State::new(remote);
                let id = state.id;
                let probes = state
                    .start_diagnostics()
                    .map(move |message| Message::ConnectionUpdate(id, message));
                let task = Task::sip(
                    monitoring::enumerate(state.cancel.clone()),
                    move |connections| Message::Enumerated(id, connections),
                    move |()| Message::EnumerationStopped(id),
                );
                self.monitoring = Some(state);
                return Task::batch([task, probes]);
            }
            Message::Back => {
                self.monitoring = None;
            }
            Message::Select(_) => {}
            Message::Enumerated(id, _)
            | Message::EnumerationStopped(id)
            | Message::ConnectionUpdate(id, _)
                if self.monitoring.as_ref().is_none_or(|state| state.id != id) => {}
            Message::Enumerated(id, Ok(connections)) => {
                if let Some(state) = self.monitoring.as_mut() {
                    return state
                        .snapshot(connections)
                        .map(move |message| Message::ConnectionUpdate(id, message));
                }
            }
            Message::ConnectionUpdate(id, message) => {
                if let Some(state) = self.monitoring.as_mut() {
                    return state
                        .update(message)
                        .map(move |m| Message::ConnectionUpdate(id, m));
                }
            }
            Message::Enumerated(_, Err(_)) | Message::EnumerationStopped(_) => {}
            Message::Refresh if self.entries.is_some() => {
                self.name_task = None;
                self.run += 1;
                self.names.clear();
                self.entries = None;
                self.groups.clear();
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
                self.regroup();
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
                self.regroup();
            }
            Message::NameLoaded(..) => {}
            Message::Refresh => {}
        }
        Task::none()
    }

    pub fn view(&self) -> Element<'_, Message> {
        if let Some(state) = &self.monitoring {
            return container(
                column![
                    row![
                        text(state.remote.to_string()).size(22).width(Length::Fill),
                        button("Back to connections").on_press(Message::Back)
                    ]
                    .align_y(iced::Alignment::Center),
                    state.view(),
                ]
                .spacing(16),
            )
            .padding(24)
            .width(Length::Fill)
            .height(Length::Fill)
            .into();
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
            Some(Ok(_)) if self.groups.is_empty() => text(if self.search.trim().is_empty() {
                "No open TCP connections."
            } else {
                "No matching targets."
            })
            .into(),
            Some(Ok(_)) => {
                let rows = column(self.groups.iter().map(|group| {
                    button(
                        row![
                            text(group.remote.to_string()).width(Length::Fill),
                            text(group.members.len().to_string()).width(130),
                            text(&group.programs).width(Length::Fill),
                        ]
                        .spacing(12),
                    )
                    .padding([8, 12])
                    .width(Length::Fill)
                    .style(button::secondary)
                    .on_press(Message::Select(group.remote))
                    .into()
                }))
                .spacing(6);
                column![
                    container(
                        row![
                            text("Target IP:port").width(Length::Fill),
                            text("Connections").width(130),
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

    fn regroup(&mut self) {
        self.groups = match &self.entries {
            Some(Ok(entries)) => targets::groups(entries, &self.names, &self.search),
            _ => Vec::new(),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typing_in_search_filters_targets_and_late_program_names_are_applied() {
        let mut state = State::screenshot_fixture();
        let mut ui = iced_test::simulator(state.view());
        ui.point_at((100.0, 40.0));
        ui.simulate([
            iced::Event::Mouse(iced::mouse::Event::ButtonPressed(iced::mouse::Button::Left)),
            iced::Event::Mouse(iced::mouse::Event::ButtonReleased(
                iced::mouse::Button::Left,
            )),
        ]);
        ui.typewrite("firefox");
        let messages: Vec<_> = ui.into_messages().collect();
        assert!(!messages.is_empty());
        for message in messages {
            let _ = state.update(message);
        }
        assert_eq!(state.search, "firefox");
        assert_eq!(state.groups.len(), 2);
        let _ = state.update(Message::Search("toolbox".into()));
        assert_eq!(state.groups.len(), 1);
        assert_eq!(state.groups[0].members.len(), 2);
        let _ = state.update(Message::Search("203.0.113.30:993".into()));
        assert_eq!(state.groups.len(), 1);
        state.names.clear();
        let _ = state.update(Message::Search("firefox".into()));
        assert!(state.groups.is_empty());
        let _ = state.update(Message::NameLoaded(state.run, 2480, Some("Firefox".into())));
        assert_eq!(state.groups.len(), 2);
    }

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
    fn selecting_a_target_creates_only_the_monitoring_scaffold() {
        let mut state = State::screenshot_fixture();
        let remote = state.groups[0].remote;
        let _ = state.update(Message::Select(remote));
        assert_eq!(state.monitoring.as_ref().unwrap().remote, remote);
        let _ = state.update(Message::Back);
        assert!(state.monitoring.is_none());
        assert!(state.entries.is_some());
    }
}
