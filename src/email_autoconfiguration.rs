//! Evidence-based email account discovery.

pub(crate) mod autoconfig;
pub(crate) mod autodiscover;
pub(crate) mod http;
pub(crate) mod input;
pub(crate) mod report;
pub(crate) mod xml;

mod credentials;
mod dav;
mod discovery;
mod dns;
#[cfg(test)]
mod screenshot;
mod tcp;
#[cfg(test)]
mod tests;
mod view;

use iced::{
    Subscription, Task,
    keyboard::{self, Key, key::Named},
};
use tokio_util::sync::CancellationToken;

const INPUT_ID: &str = "email-autoconfiguration-domain";

#[derive(Clone)]
pub enum Message {
    InputEdited(String),
    UsernameEdited(String),
    PasswordEdited(String),
    Discover,
    Cancel,
    Finished(u64, discovery::Result),
    Progress(u64, discovery::Progress),
    ShowApproval(u64),
    CloseApproval,
    Approve(u64, u64),
    Retried(u64, u64, discovery::Result),
}

#[derive(Default)]
pub struct State {
    input: String,
    username: String,
    target: Option<input::Target>,
    secret: credentials::Secret,
    fresh_secret: bool,
    error: Option<String>,
    run: u64,
    running: bool,
    authenticating: Option<u64>,
    authenticating_source: Option<u64>,
    approvals: usize,
    cancel_token: CancellationToken,
    report: Option<report::Report>,
    pending: Vec<discovery::Pending>,
    dialog: Option<credentials::Dialog>,
}

impl State {
    pub const TITLE: &'static str = "Email Autoconfiguration Check";

    pub fn new() -> crate::OpenedModule {
        (
            crate::Module::EmailAutoconfiguration(Self::default()),
            iced::widget::operation::focus(INPUT_ID),
        )
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::InputEdited(value)
                if !self.running && self.authenticating.is_none() && self.dialog.is_none() =>
            {
                self.cancel_token.cancel();
                self.run += 1;
                self.input = value;
                self.target = None;
                self.report = None;
                self.pending.clear();
                self.error = None;
                if !self.fresh_secret {
                    self.secret.clear();
                }
            }
            Message::UsernameEdited(value) if !self.running && self.authenticating.is_none() => {
                self.username = value;
                self.dialog = None;
                self.error = None;
            }
            Message::PasswordEdited(value) => {
                self.secret.set(value);
                self.fresh_secret = true;
                self.record_missing_password();
            }
            Message::Discover
                if !self.running && self.authenticating.is_none() && self.dialog.is_none() =>
            {
                let target = match input::Target::parse(&self.input) {
                    Ok(target) => target,
                    Err(error) => {
                        self.error = Some(error.to_string());
                        return Task::none();
                    }
                };
                self.cancel_token.cancel();
                self.cancel_token = CancellationToken::new();
                self.run += 1;
                self.running = true;
                self.approvals = 0;
                self.report = Some(discovery::initial_report(&target));
                self.pending.clear();
                self.error = None;
                self.target = Some(target.clone());
                if !self.fresh_secret {
                    self.secret.clear();
                }
                self.fresh_secret = false;
                let run = self.run;
                let (updates, receiver) = tokio::sync::mpsc::channel(16);
                let results =
                    futures_util::stream::unfold(receiver, move |mut receiver| async move {
                        receiver
                            .recv()
                            .await
                            .map(|progress| (Message::Progress(run, progress), receiver))
                    });
                return Task::batch([
                    Task::perform(
                        discovery::run(target, self.cancel_token.clone(), updates),
                        move |result| Message::Finished(run, result),
                    ),
                    Task::stream(results),
                ]);
            }
            Message::Finished(run, result) if run == self.run && self.running => {
                self.running = false;
                self.replace_public_result(result);
            }
            Message::Progress(run, progress) if run == self.run && self.running => match progress {
                discovery::Progress::Snapshot(result) => self.replace_public_result(result),
                discovery::Progress::Probe(probe) => {
                    if let Some(report) = &mut self.report {
                        if let Some(previous) = report
                            .sockets
                            .iter_mut()
                            .find(|previous| previous.address == probe.address)
                        {
                            *previous = probe;
                        } else {
                            report.sockets.push(probe);
                        }
                    }
                }
            },
            Message::ShowApproval(id)
                if !self.running
                    && self.authenticating.is_none()
                    && self.dialog.is_none()
                    && self.approvals < 32 =>
            {
                let Some(pending) = self.pending.iter().find(|pending| pending.id == id) else {
                    return Task::none();
                };
                let username = self.login_username();
                if username.is_empty() {
                    self.error = Some("Enter an email address or a discovery username before sending credentials.".into());
                    return Task::none();
                }
                if pending.url().scheme() != "https" {
                    return Task::none();
                }
                let mut details = vec![
                    format!("Check: {}", pending.name()),
                    format!("Method: {}", pending.request.method()),
                    format!(
                        "Original mailbox: {}",
                        self.target
                            .as_ref()
                            .and_then(input::Target::mailbox)
                            .unwrap_or("not supplied")
                    ),
                    format!(
                        "Discovery mailbox: {}",
                        pending.mailbox().unwrap_or("not supplied")
                    ),
                ];
                for redirect in &pending.redirects {
                    details.push(format!(
                        "{} → {} ({})",
                        redirect.from, redirect.to, redirect.reason
                    ));
                }
                self.dialog = Some(credentials::Dialog {
                    run: self.run,
                    request: id,
                    username,
                    url: pending.url().to_string(),
                    details,
                });
                return iced::widget::operation::focus("email-discovery-approval-password");
            }
            Message::Approve(run, request)
                if self.authenticating.is_none() && !self.running && self.approvals < 32 =>
            {
                let Some(dialog) = &self.dialog else {
                    return Task::none();
                };
                if run != self.run
                    || dialog.run != run
                    || dialog.request != request
                    || dialog.username != self.login_username()
                    || self.secret.as_str().is_empty()
                {
                    return Task::none();
                }
                let Some(index) = self.pending.iter().position(|pending| {
                    pending.id == request && pending.url().as_str() == dialog.url
                }) else {
                    return Task::none();
                };
                let username = dialog.username.clone();
                let password = self.secret.as_str().to_owned();
                self.fresh_secret = false;
                let pending = self.pending.remove(index);
                if let Some(source) = self.report.as_mut().and_then(|report| {
                    report
                        .sources
                        .iter_mut()
                        .find(|source| source.id == pending.source)
                }) {
                    source.details.push("Unauthenticated attempt retained; a separate request was explicitly approved.".into());
                }
                self.dialog = None;
                self.authenticating = Some(request);
                self.authenticating_source = Some(pending.source);
                self.approvals += 1;
                let known = self
                    .report
                    .as_ref()
                    .map(|report| report.sockets.clone())
                    .unwrap_or_default();
                return Task::perform(
                    discovery::retry(
                        pending,
                        username,
                        password,
                        self.cancel_token.clone(),
                        known,
                    ),
                    move |result| Message::Retried(run, request, result),
                );
            }
            Message::Retried(run, request, result)
                if run == self.run && self.authenticating == Some(request) =>
            {
                self.authenticating = None;
                self.authenticating_source = None;
                self.pending.extend(result.pending);
                let report = self.report.get_or_insert_with(report::Report::default);
                report.sources.extend(result.report.sources);
                for candidate in result.report.candidates {
                    if report.candidates.len() < 256 {
                        report.candidates.push(candidate);
                    } else if !report
                        .incomplete
                        .iter()
                        .any(|message| message.starts_with("Configuration limit"))
                    {
                        report.incomplete.push("Configuration limit reached (256); additional alternatives were omitted.".into());
                    }
                }
                for probe in result.report.sockets {
                    if let Some(previous) = report
                        .sockets
                        .iter_mut()
                        .find(|previous| previous.address == probe.address)
                    {
                        for host in probe.hosts {
                            if !previous.hosts.contains(&host) {
                                previous.hosts.push(host);
                            }
                        }
                    } else if report.sockets.len() < 256 {
                        report.sockets.push(probe);
                    }
                }
                report.incomplete.extend(result.report.incomplete);
                self.record_missing_password();
                if self.approvals == 32 {
                    report_budget(self.report.as_mut());
                }
            }
            Message::CloseApproval => {
                self.dialog = None;
                return iced::widget::operation::focus(INPUT_ID);
            }
            Message::Cancel => self.cancel(),
            Message::InputEdited(_)
            | Message::UsernameEdited(_)
            | Message::Discover
            | Message::Finished(_, _)
            | Message::Progress(_, _)
            | Message::ShowApproval(_)
            | Message::Approve(_, _)
            | Message::Retried(_, _, _) => {}
        }
        Task::none()
    }

    fn login_username(&self) -> String {
        self.username_value().to_owned()
    }

    fn replace_public_result(&mut self, mut result: discovery::Result) {
        if let Some(previous) = &self.report {
            for source in &mut result.report.sources {
                if previous.sources.iter().any(|old| {
                    old.id == source.id
                        && old
                            .details
                            .iter()
                            .any(|detail| detail == "Skipped — password not supplied")
                }) && !source
                    .details
                    .iter()
                    .any(|detail| detail == "Skipped — password not supplied")
                {
                    source
                        .details
                        .push("Skipped — password not supplied".into());
                }
            }
        }
        self.report = Some(result.report);
        self.pending = result.pending;
        self.record_missing_password();
    }

    fn username_value(&self) -> &str {
        if self.username.is_empty() && self.input.trim().contains('@') {
            self.input.trim()
        } else {
            &self.username
        }
    }

    fn record_missing_password(&mut self) {
        if self.secret.as_str().is_empty()
            && let Some(report) = &mut self.report
        {
            for pending in &self.pending {
                if let Some(source) = report
                    .sources
                    .iter_mut()
                    .find(|source| source.id == pending.source)
                    && !source
                        .details
                        .iter()
                        .any(|detail| detail == "Skipped — password not supplied")
                {
                    source
                        .details
                        .push("Skipped — password not supplied".into());
                }
            }
        }
    }

    pub fn cancel(&mut self) {
        self.cancel_token.cancel();
        self.run += 1;
        self.running = false;
        self.authenticating = None;
        self.authenticating_source = None;
        self.dialog = None;
        self.pending.clear();
        self.secret.clear();
        self.fresh_secret = false;
        if let Some(report) = &mut self.report {
            for source in &mut report.sources {
                if source.status == report::Status::Checking {
                    source.status = report::Status::Cancelled;
                }
            }
            report
                .incomplete
                .push("Cancelled; pending discovery requests were stopped.".into());
        }
    }

    #[cfg(test)]
    pub(crate) fn cancellation_token(&self) -> CancellationToken {
        self.cancel_token.clone()
    }

    pub fn subscription(&self) -> Subscription<Message> {
        if self.dialog.is_some() {
            return keyboard::listen().filter_map(|event| match event {
                keyboard::Event::KeyPressed {
                    key: Key::Named(Named::Escape),
                    repeat: false,
                    ..
                } => Some(Message::CloseApproval),
                _ => None,
            });
        }
        if self.running || self.authenticating.is_some() {
            return Subscription::none();
        }
        keyboard::listen().filter_map(|event| match event {
            keyboard::Event::KeyPressed {
                key: Key::Named(Named::Enter),
                modifiers,
                repeat: false,
                ..
            } if modifiers.is_empty() => Some(Message::Discover),
            _ => None,
        })
    }
}

impl Drop for State {
    fn drop(&mut self) {
        self.cancel_token.cancel();
    }
}

fn report_budget(report: Option<&mut report::Report>) {
    if let Some(report) = report {
        report.incomplete.push("Credential request limit reached (32); no further credentials will be sent in this run.".into());
    }
}
