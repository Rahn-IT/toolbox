use iced::{
    Alignment, Element, Length,
    widget::{button, column, container, pick_list, row, scrollable, space, text, text_input},
};

use super::{Message, State, discovery, microsoft365, protocol::Selection, report, selection};
use crate::analyse_connection::check_view;

impl State {
    pub fn view(&self) -> Element<'_, Message> {
        let editable = !self.running && self.authenticating.is_none();
        let submit = (editable && !self.input.trim().is_empty()).then_some(Message::Discover);
        let form = column![
            column![
                text("Domain or email address"),
                text_input("alice@example.com", &self.input)
                    .id(super::INPUT_ID)
                    .on_input_maybe(editable.then_some(Message::InputEdited))
                    .on_submit_maybe(submit.clone())
                    .padding([12, 16])
                    .style(crate::rounded_input_style),
            ]
            .spacing(6),
            (!self.input.trim().is_empty()).then(|| column![
                column![
                    text("Password (Optional)"),
                    text_input("Password", self.secret.as_str())
                        .secure(true)
                        .on_input_maybe(editable.then_some(Message::PasswordEdited))
                        .padding([12, 16])
                        .style(crate::rounded_input_style),
                ]
                .spacing(6),
                (!self.secret.as_str().is_empty()).then(|| column![
                    text("Username"),
                    text_input("Username", self.username_value())
                        .on_input_maybe(editable.then_some(Message::UsernameEdited))
                        .padding([12, 16])
                        .style(crate::rounded_input_style),
                ]
                .spacing(6)),
            ]
            .spacing(16)),
            row![
                button("Discover").on_press_maybe(submit),
                (self.running || self.authenticating.is_some())
                    .then(|| button("Cancel").on_press(Message::Cancel)),
            ]
            .spacing(12),
            self.error.as_ref().map(text),
        ]
        .spacing(16);
        let mut content = column![
            container(container(form).width(Length::Fill).max_width(680)).center_x(Length::Fill),
        ]
        .spacing(24);
        if let Some(report) = &self.report {
            let choices = if self.running || self.authenticating.is_some() {
                selection::Choices::default()
            } else {
                selection::Choices::new(report, self.target.as_ref())
            };
            content = content.push(
                row![
                    space::horizontal(),
                    text("Protocol"),
                    pick_list(
                        Selection::ALL,
                        Some(self.protocol),
                        Message::ProtocolSelected
                    )
                    .padding([12, 16])
                    .width(180),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
            );
            for warning in &report.incomplete {
                content = content.push(check_view::warning_badge(warning));
            }
            for (method, title) in [
                (0, "DNS SRV"),
                (1, "DNS TXT"),
                (7, "Microsoft 365"),
                (2, "Autoconfig XML"),
                (3, "Thunderbird ISPDB"),
                (4, "Autodiscover XML"),
                (5, "CalDAV / CardDAV"),
                (6, "Common hostnames"),
            ] {
                if !method_matches(self.protocol, method) {
                    continue;
                }
                let mut checks = Vec::new();
                if method == 4 {
                    let mut endpoints =
                        std::collections::BTreeMap::<String, Vec<&report::Source>>::new();
                    for source in report.sources.iter().filter(|source| {
                        source.kind == report::Kind::Autodiscover
                            && source_matches(self.protocol, source, report)
                    }) {
                        endpoints
                            .entry(autodiscover_endpoint(source))
                            .or_default()
                            .push(source);
                    }
                    if endpoints.is_empty() {
                        if let Some(table) = check_view::table_cells(
                            title,
                            None,
                            240.0,
                            [(
                                check_cell("", None),
                                Some(if self.running {
                                    check_view::checking()
                                } else {
                                    check_view::neutral_badge("Nothing Found")
                                }),
                            )],
                        ) {
                            content = content.push(table);
                        }
                    }
                    for (endpoint, sources) in endpoints {
                        let hostname = reqwest::Url::parse(&endpoint)
                            .ok()
                            .and_then(|url| url.host_str().map(str::to_owned))
                            .unwrap_or_else(|| endpoint.clone());
                        let mut checks = Vec::new();
                        checks.push((
                            check_cell("Autodiscover", None),
                            Some(self.autodiscover_view(&sources, endpoint, report)),
                        ));
                        for source in sources {
                            for candidate in report.candidates.iter().filter(|candidate| {
                                candidate.source == source.id
                                    && self.protocol.matches(&candidate.service)
                            }) {
                                checks.push((
                                    check_cell(
                                        candidate_label(candidate, source),
                                        transport_label(candidate, source),
                                    ),
                                    self.candidate_view(candidate, report, &choices),
                                ));
                            }
                        }
                        if let Some(table) = check_view::table_cells(
                            format!("Autodiscover XML ({hostname})"),
                            None,
                            240.0,
                            checks,
                        ) {
                            content = content.push(table);
                        }
                    }
                    continue;
                }
                for source in report.sources.iter().filter(|source| {
                    discovery_method(source) == method
                        && source_matches(self.protocol, source, report)
                        && (self.protocol != Selection::All
                            || source.status != report::Status::Absent
                            || matches!(
                                source.kind,
                                report::Kind::Autoconfig
                                    | report::Kind::IspDb
                                    | report::Kind::Dav
                                    | report::Kind::Microsoft365
                            ))
                }) {
                    let candidates: Vec<_> = report
                        .candidates
                        .iter()
                        .filter(|candidate| {
                            candidate.source == source.id
                                && self.protocol.matches(&candidate.service)
                        })
                        .collect();
                    let source_row = candidates.is_empty()
                        || matches!(
                            source.kind,
                            report::Kind::Autoconfig
                                | report::Kind::IspDb
                                | report::Kind::Autodiscover
                                | report::Kind::Microsoft365
                        );
                    if source_row {
                        checks.push((
                            source_check_cell(
                                source_label(source),
                                srv_tls(source).then_some("TLS"),
                                source,
                            ),
                            Some(self.source_view(source, report)),
                        ));
                    }
                    for candidate in candidates {
                        checks.push((
                            source_check_cell(
                                candidate_label(candidate, source),
                                transport_label(candidate, source),
                                source,
                            ),
                            self.candidate_view(candidate, report, &choices),
                        ));
                    }
                }
                checks.retain(|(_, result)| result.is_some());
                if checks.is_empty() {
                    checks.push((
                        check_cell("", None),
                        Some(if self.running {
                            check_view::checking()
                        } else {
                            check_view::neutral_badge("Nothing Found")
                        }),
                    ));
                }
                if let Some(table) = check_view::table_cells(title, None, 240.0, checks) {
                    content = content.push(table);
                }
            }
        }
        let base =
            scrollable(container(content).width(Length::Fill).padding(24)).height(Length::Fill);
        base.into()
    }

    pub(crate) fn connection_tab(&self, run: u64, candidate: u64) -> Option<crate::OpenedModule> {
        if run != self.run {
            return None;
        }
        let report = self.report.as_ref()?;
        let candidate = report
            .candidates
            .iter()
            .find(|entry| entry.id == candidate)?;
        let endpoint = candidate.endpoint.as_ref()?;
        let source = report
            .sources
            .iter()
            .find(|source| source.id == candidate.source)?;
        let protocol = match endpoint.address_url().map(|url| url.scheme()) {
            Some("https") => crate::analyse_connection::Protocol::Https,
            Some("http") => crate::analyse_connection::Protocol::Http,
            _ if transport_label(candidate, source) == Some("TLS") => {
                crate::analyse_connection::Protocol::Tls
            }
            _ => crate::analyse_connection::Protocol::Autodetect,
        };
        Some(crate::analyse_connection::State::for_target(
            endpoint.hostname().to_owned(),
            endpoint.port(),
            protocol,
        ))
    }

    fn autodiscover_view(
        &self,
        sources: &[&report::Source],
        endpoint: String,
        report: &report::Report,
    ) -> Element<'_, Message> {
        let endpoint = if sources
            .iter()
            .all(|source| source.status == report::Status::Absent)
        {
            sources
                .iter()
                .max_by_key(|source| source.id)
                .map(|source| autodiscover_location(source).to_owned())
                .unwrap_or(endpoint)
        } else {
            endpoint
        };
        let pending = self
            .pending
            .iter()
            .find(|pending| sources.iter().any(|source| source.id == pending.source));
        let status = if sources.iter().any(|source| {
            source.status == report::Status::Checking
                || self.authenticating_source == Some(source.id)
        }) {
            report::Status::Checking
        } else if pending.is_some() {
            if self.secret.as_str().is_empty() {
                report::Status::NeedsPassword
            } else {
                report::Status::AwaitingApproval
            }
        } else if sources
            .iter()
            .any(|source| source.status == report::Status::Found)
        {
            report::Status::Found
        } else {
            sources
                .iter()
                .max_by_key(|source| source.id)
                .map(|source| source.status.clone())
                .unwrap_or(report::Status::Absent)
        };
        let missing_configuration = self.protocol != Selection::All
            && status == report::Status::Found
            && !report.candidates.iter().any(|candidate| {
                sources.iter().any(|source| source.id == candidate.source)
                    && self.protocol.matches(&candidate.service)
            });
        let badge = if missing_configuration {
            sources
                .iter()
                .filter(|source| {
                    !matches!(
                        source.status,
                        report::Status::Found
                            | report::Status::Absent
                            | report::Status::NeedsPassword
                            | report::Status::AwaitingApproval
                    )
                })
                .max_by_key(|source| source.id)
                .map_or_else(
                    || check_view::neutral_badge("No Matching Configuration"),
                    |source| status_badge(&source.status),
                )
        } else {
            status_badge(&status)
        };
        let mut content = row![text(endpoint).width(Length::Fill), badge]
            .spacing(12)
            .align_y(Alignment::Center);
        if let Some(pending) = pending {
            content = content.push(
                button(approval_label(pending)).on_press_maybe(
                    (!self.running
                        && !self.secret.as_str().is_empty()
                        && !self.login_username().is_empty()
                        && self.authenticating.is_none()
                        && self.approvals < 32)
                        .then_some(Message::Approve(self.run, pending.id)),
                ),
            );
        }
        content.into()
    }

    fn source_view<'a>(
        &'a self,
        source: &'a report::Source,
        report: &report::Report,
    ) -> Element<'a, Message> {
        let pending = self
            .pending
            .iter()
            .find(|pending| pending.source == source.id);
        let status = if self.authenticating_source == Some(source.id) {
            report::Status::Checking
        } else if pending.is_some() {
            if self.secret.as_str().is_empty() {
                report::Status::NeedsPassword
            } else {
                report::Status::AwaitingApproval
            }
        } else {
            source.status.clone()
        };
        let missing_configuration = self.protocol != Selection::All
            && status == report::Status::Found
            && matches!(
                source.kind,
                report::Kind::Autoconfig | report::Kind::IspDb | report::Kind::Microsoft365
            )
            && !report.candidates.iter().any(|candidate| {
                candidate.source == source.id && self.protocol.matches(&candidate.service)
            });
        let badge = if missing_configuration {
            check_view::neutral_badge("No Matching Configuration")
        } else {
            status_badge(&status)
        };
        let location = if source.kind == report::Kind::Srv {
            source
                .details
                .iter()
                .find(|detail| detail.contains("path="))
                .map(String::as_str)
                .unwrap_or("")
        } else {
            pending.map_or(source.location.as_str(), |pending| pending.url().as_str())
        };
        if source.kind == report::Kind::Srv && location.is_empty() {
            return badge;
        }
        let mut content = row![text(location).width(Length::Fill), badge]
            .spacing(12)
            .align_y(Alignment::Center);
        if let Some(pending) = pending {
            content = content.push(
                button(approval_label(pending)).on_press_maybe(
                    (!self.running
                        && !self.secret.as_str().is_empty()
                        && !self.login_username().is_empty()
                        && self.authenticating.is_none()
                        && self.approvals < 32)
                        .then_some(Message::Approve(self.run, pending.id)),
                ),
            );
        }
        content.into()
    }

    fn candidate_view<'a>(
        &'a self,
        candidate: &'a report::Candidate,
        report: &'a report::Report,
        choices: &selection::Choices,
    ) -> Option<Element<'a, Message>> {
        let Some(endpoint) = candidate.endpoint.as_ref() else {
            return (self.protocol != Selection::All).then(|| {
                row![
                    space::horizontal(),
                    check_view::neutral_badge("No Endpoint")
                ]
                .into()
            });
        };
        let address = row![
            text(endpoint.hostname()),
            check_view::neutral_badge(endpoint.port().to_string()),
            endpoint
                .address_url()
                .filter(|url| url.path() != "/" || url.query().is_some())
                .map(|url| {
                    text(match url.query() {
                        Some(query) => format!("{}?{query}", url.path()),
                        None => url.path().to_owned(),
                    })
                    .size(14)
                }),
        ]
        .spacing(8)
        .align_y(Alignment::Center)
        .width(Length::Fill);
        let xml_configuration = report.sources.iter().any(|source| {
            source.id == candidate.source
                && matches!(
                    source.kind,
                    report::Kind::Autodiscover
                        | report::Kind::Autoconfig
                        | report::Kind::IspDb
                        | report::Kind::Guess
                        | report::Kind::Microsoft365
                )
        });
        let mut settings = if xml_configuration {
            Vec::new()
        } else {
            candidate
                .socket_types
                .iter()
                .filter(|mode| !mode.trim().to_ascii_lowercase().starts_with("implicit tls"))
                .cloned()
                .collect()
        };
        if candidate
            .endpoint
            .as_ref()
            .and_then(report::Endpoint::address_url)
            .is_some_and(|url| url.scheme() == "http")
        {
            settings.push("HTTP".into());
        }
        if let Some(username) = &candidate.username
            && !xml_configuration
        {
            settings.push(username.clone());
        }
        if let Some(priority) = candidate.priority {
            settings.push(format!("P{priority} W{}", candidate.weight.unwrap_or(0)));
        }
        let probes: Vec<_> = report
            .sockets
            .iter()
            .filter(|probe| {
                candidate.endpoint.as_ref().is_some_and(|endpoint| {
                    probe.address.port() == endpoint.port()
                        && probe.hosts.iter().any(|host| host == endpoint.hostname())
                })
            })
            .collect();
        let connected = probes
            .iter()
            .filter(|probe| probe.outcome == report::Outcome::Connected)
            .count();
        if probes.is_empty()
            && !self.running
            && self.authenticating_source != Some(candidate.source)
            && self.protocol == Selection::All
        {
            return None;
        }
        let status = if probes.is_empty()
            && !self.running
            && self.authenticating_source != Some(candidate.source)
        {
            if candidate
                .notes
                .iter()
                .any(|note| note.starts_with("Address lookup:"))
            {
                check_view::badge("DNS Lookup Failed", false)
            } else if candidate
                .notes
                .iter()
                .any(|note| note == "No IP addresses returned")
            {
                check_view::neutral_badge("No IP Addresses")
            } else {
                check_view::neutral_badge("Not Checked")
            }
        } else if probes.is_empty() {
            check_view::checking()
        } else if connected > 0 {
            check_view::badge("Port Reachable", true)
        } else {
            check_view::badge("No Connection", false)
        };
        let summary = settings.join(" · ");
        let summary = if summary.chars().count() > 100 {
            format!("{}…", summary.chars().take(100).collect::<String>())
        } else {
            summary
        };
        let content = row![
            column![
                address,
                choices.labels(candidate.id).next().map(|_| row(choices
                    .labels(candidate.id)
                    .map(client_badge))
                .spacing(6)
                .wrap()),
            ]
            .spacing(6)
            .width(Length::FillPortion(2)),
            (!summary.is_empty()).then(|| text(summary).size(14)),
            report
                .sources
                .iter()
                .find(|source| source.id == candidate.source)
                .filter(|source| nonstandard_port(candidate, source))
                .map(|_| check_view::warning_badge("Non-Standard Port")),
            column![
                status,
                (!probes.is_empty()).then(|| button(text("Analyse connection").size(14))
                    .padding([4, 8])
                    .on_press(Message::AnalyseConnection(self.run, candidate.id))),
            ]
            .spacing(6)
            .align_x(Alignment::End),
        ]
        .spacing(12)
        .align_y(Alignment::Center);
        Some(content.into())
    }
}

fn source_matches(selection: Selection, source: &report::Source, report: &report::Report) -> bool {
    source
        .service
        .as_ref()
        .is_none_or(|service| selection.matches(service))
        || report
            .candidates
            .iter()
            .any(|candidate| candidate.source == source.id && selection.matches(&candidate.service))
}

fn approval_label(pending: &discovery::Pending) -> &'static str {
    if microsoft365::approval_domain(pending.url()) == Some("outlook.com") {
        "Approve outlook.com"
    } else {
        "Approve domain"
    }
}

fn method_matches(selection: Selection, method: usize) -> bool {
    selection == Selection::All
        || match method {
            1 | 5 => matches!(selection, Selection::CalDav | Selection::CardDav),
            6 => matches!(
                selection,
                Selection::Smtp | Selection::Imap | Selection::Pop3
            ),
            7 => selection == Selection::Ews,
            _ => true,
        }
}

fn status_badge(status: &report::Status) -> Element<'static, Message> {
    match status {
        report::Status::Checking => check_view::checking(),
        report::Status::Found => check_view::badge(status.to_string(), true),
        report::Status::Absent => check_view::neutral_badge("Not Found"),
        report::Status::Failed(_) => check_view::badge("Failed", false),
        report::Status::Malformed(_) => check_view::badge("Malformed", false),
        report::Status::CredentialsRejected => check_view::badge(status.to_string(), false),
        report::Status::NeedsPassword | report::Status::AwaitingApproval => {
            check_view::warning_badge(status.to_string())
        }
        report::Status::Limited(_) => check_view::warning_badge("Incomplete"),
        report::Status::UnsupportedAuth(_) => {
            check_view::neutral_badge("Unsupported authentication")
        }
        _ => check_view::neutral_badge(status.to_string()),
    }
}

fn autodiscover_location(source: &report::Source) -> &str {
    source
        .redirects
        .iter()
        .rev()
        .map(|redirect| redirect.to.as_str())
        .find(|destination| reqwest::Url::parse(destination).is_ok())
        .unwrap_or(&source.location)
}

fn autodiscover_endpoint(source: &report::Source) -> String {
    let destination = autodiscover_location(source);
    match reqwest::Url::parse(destination) {
        Ok(mut url) => {
            let _ = url.set_scheme("https");
            url.set_fragment(None);
            url.to_string()
        }
        Err(_) => destination.to_owned(),
    }
}

fn client_badge(label: &'static str) -> Element<'static, Message> {
    let background = if label.starts_with("Thunderbird") {
        iced::color!(0x1976D2)
    } else if label.starts_with("Outlook") {
        iced::color!(0x174A91)
    } else {
        iced::color!(0xB84E00)
    };
    check_view::colored_badge(label, background, iced::Color::WHITE)
}

fn discovery_method(source: &report::Source) -> usize {
    match source.kind {
        report::Kind::Srv if source.name.contains("TXT") => 1,
        report::Kind::Srv => 0,
        report::Kind::Autoconfig => 2,
        report::Kind::IspDb => 3,
        report::Kind::Autodiscover => 4,
        report::Kind::Dav => 5,
        report::Kind::Guess => 6,
        report::Kind::Microsoft365 => 7,
    }
}

fn source_label(source: &report::Source) -> &str {
    match source.kind {
        report::Kind::Srv => match source.location.split('.').next().unwrap_or_default() {
            "_submission" => "SMTP",
            "_submissions" => "SMTPS",
            "_imap" => "IMAP",
            "_imaps" => "IMAPS",
            "_pop3" => "POP3",
            "_pop3s" => "POP3S",
            "_caldav" => "CalDAV",
            "_caldavs" => "CalDAVS",
            "_carddav" => "CardDAV",
            "_carddavs" => "CardDAVS",
            "_autodiscover" => "Autodiscover",
            _ => "DNS",
        },
        report::Kind::Autoconfig if source.location.starts_with("https:") => "HTTPS",
        report::Kind::Autoconfig => "HTTP",
        report::Kind::IspDb => "ISPDB",
        report::Kind::Autodiscover if source.name.contains("MobileSync") => "MobileSync",
        report::Kind::Autodiscover if source.name.contains("POX") => "Outlook POX",
        report::Kind::Autodiscover => "HTTP redirect",
        report::Kind::Dav if source.service == Some(report::Service::CardDav) => "CardDAV",
        report::Kind::Dav => "CalDAV",
        report::Kind::Guess => "Hostname",
        report::Kind::Microsoft365 => "Microsoft 365",
    }
}

fn candidate_label<'a>(candidate: &'a report::Candidate, source: &report::Source) -> &'a str {
    let implicit = srv_tls(source) || candidate.socket_types.iter().any(|mode| implicit_tls(mode));
    match &candidate.service {
        report::Service::Smtp if implicit => "SMTPS",
        report::Service::Imap if implicit => "IMAPS",
        report::Service::Pop3 if implicit => "POP3S",
        report::Service::CalDav if candidate_tls(candidate, source) => "CalDAVS",
        report::Service::CardDav if candidate_tls(candidate, source) => "CardDAVS",
        report::Service::Smtp => "SMTP",
        report::Service::Imap => "IMAP",
        report::Service::Pop3 => "POP3",
        report::Service::CalDav => "CalDAV",
        report::Service::CardDav => "CardDAV",
        report::Service::ActiveSync => "ActiveSync",
        report::Service::Ews => "EWS",
        report::Service::Other(name) => name,
    }
}

fn srv_tls(source: &report::Source) -> bool {
    source.kind == report::Kind::Srv
        && matches!(
            source.location.split('.').next(),
            Some("_submissions" | "_imaps" | "_pop3s" | "_caldavs" | "_carddavs" | "_autodiscover")
        )
}

fn implicit_tls(mode: &str) -> bool {
    let mode = mode.trim().to_ascii_lowercase();
    matches!(mode.as_str(), "ssl" | "tls")
        || mode.starts_with("implicit tls")
        || mode
            .strip_prefix("ssl:")
            .is_some_and(|value| matches!(value.trim(), "on" | "true" | "1"))
        || mode
            .strip_prefix("encryption:")
            .is_some_and(|value| matches!(value.trim(), "ssl" | "tls"))
}

fn candidate_tls(candidate: &report::Candidate, source: &report::Source) -> bool {
    transport_label(candidate, source).is_some()
}

fn transport_label(candidate: &report::Candidate, source: &report::Source) -> Option<&'static str> {
    if srv_tls(source)
        || candidate
            .endpoint
            .as_ref()
            .and_then(report::Endpoint::address_url)
            .is_some_and(|url| url.scheme() == "https")
        || candidate.socket_types.iter().any(|mode| implicit_tls(mode))
    {
        Some("TLS")
    } else if candidate.socket_types.iter().any(|mode| {
        let mode = mode.trim().to_ascii_lowercase();
        mode == "starttls"
            || mode
                .strip_prefix("encryption:")
                .is_some_and(|value| value.trim() == "starttls")
    }) {
        Some("STARTTLS supported")
    } else {
        None
    }
}

fn nonstandard_port(candidate: &report::Candidate, source: &report::Source) -> bool {
    let Some(endpoint) = &candidate.endpoint else {
        return false;
    };
    let implicit = transport_label(candidate, source) == Some("TLS");
    let standard = match candidate.service {
        report::Service::Imap => endpoint.port() == if implicit { 993 } else { 143 },
        report::Service::Pop3 => endpoint.port() == if implicit { 995 } else { 110 },
        report::Service::Smtp if implicit => endpoint.port() == 465,
        report::Service::Smtp => matches!(endpoint.port(), 25 | 587),
        report::Service::CalDav
        | report::Service::CardDav
        | report::Service::ActiveSync
        | report::Service::Ews => endpoint.port() == if implicit { 443 } else { 80 },
        report::Service::Other(_) => return false,
    };
    !standard
}

fn source_check_cell<'a>(
    label: &'a str,
    transport: Option<&'static str>,
    source: &report::Source,
) -> Element<'a, Message> {
    if source.kind != report::Kind::Srv || source.name.contains("TXT") {
        return check_cell(label, transport);
    }
    column![
        text(label),
        text(format!("({})", source.location.trim_end_matches('.'))).size(14),
        transport.map(|label| check_view::badge(label, true)),
    ]
    .spacing(4)
    .into()
}

fn check_cell<'a>(label: &'a str, transport: Option<&'static str>) -> Element<'a, Message> {
    column![
        text(label),
        transport.map(|label| check_view::badge(label, true)),
    ]
    .spacing(4)
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secure_config_fetch_does_not_imply_secure_mail_transport() {
        let source = report::Source {
            id: 1,
            name: "Autoconfig".into(),
            location: "https://autoconfig.example.com/mail/config-v1.1.xml".into(),
            kind: report::Kind::Autoconfig,
            service: None,
            status: report::Status::Found,
            details: vec![],
            redirects: vec![],
        };
        let mut candidate = report::Candidate::new(report::Service::Imap);
        assert_eq!(candidate_label(&candidate, &source), "IMAP");
        assert!(!candidate_tls(&candidate, &source));
        candidate.socket_types = vec!["SSL".into()];
        candidate.endpoint = Some(report::Endpoint::host("mail.example.com", 993).unwrap());
        assert!(!nonstandard_port(&candidate, &source));
        candidate.endpoint = Some(report::Endpoint::host("mail.example.com", 1993).unwrap());
        assert!(nonstandard_port(&candidate, &source));
        assert_eq!(candidate_label(&candidate, &source), "IMAPS");
        assert!(candidate_tls(&candidate, &source));
        assert_eq!(transport_label(&candidate, &source), Some("TLS"));
        candidate.socket_types = vec!["STARTTLS".into()];
        candidate.endpoint = Some(report::Endpoint::host("mail.example.com", 143).unwrap());
        assert!(!nonstandard_port(&candidate, &source));
        candidate.endpoint = Some(report::Endpoint::host("mail.example.com", 993).unwrap());
        assert!(nonstandard_port(&candidate, &source));
        assert_eq!(candidate_label(&candidate, &source), "IMAP");
        assert!(candidate_tls(&candidate, &source));
        assert_eq!(
            transport_label(&candidate, &source),
            Some("STARTTLS supported")
        );
        candidate.socket_types = vec!["STARTTLS capability not checked".into()];
        assert!(!candidate_tls(&candidate, &source));
    }

    #[test]
    fn autodiscover_redirect_and_xml_formats_share_the_same_endpoint_group() {
        let mut source = report::Source {
            id: 1,
            name: "Outlook POX".into(),
            location: "https://autodiscover.example.com/autodiscover/autodiscover.xml".into(),
            kind: report::Kind::Autodiscover,
            service: None,
            status: report::Status::Found,
            details: vec![],
            redirects: vec![],
        };
        let endpoint = autodiscover_endpoint(&source);
        source.name = "MobileSync".into();
        assert_eq!(autodiscover_endpoint(&source), endpoint);
        source.location = "http://autodiscover.example.com/autodiscover/autodiscover.xml".into();
        assert_eq!(autodiscover_endpoint(&source), endpoint);
        source.location = "https://example.com/autodiscover/autodiscover.xml".into();
        source.redirects.push(report::Redirect {
            from: source.location.clone(),
            to: endpoint.clone(),
            reason: "HTTP 302".into(),
        });
        assert_eq!(autodiscover_endpoint(&source), endpoint);
    }
}
