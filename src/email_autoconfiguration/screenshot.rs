use super::{State, discovery, http, input, report};

impl State {
    pub(crate) fn screenshot_clients_fixture() -> Self {
        let mut state = Self::screenshot_fixture(false);
        state.pending.clear();
        let report = state.report.as_mut().expect("fixture report");
        report
            .sources
            .iter_mut()
            .find(|source| source.id == 2)
            .unwrap()
            .status = report::Status::Found;
        let mut secure = report
            .candidates
            .iter()
            .find(|candidate| candidate.id == 1)
            .unwrap()
            .clone();
        secure.id = 50;
        secure.source = 3;
        report.candidates.insert(0, secure);
        let copies: Vec<_> = report
            .candidates
            .iter()
            .filter(|candidate| candidate.source == 3)
            .cloned()
            .map(|mut candidate| {
                candidate.id += 100;
                candidate.source = 2;
                candidate
            })
            .collect();
        report.candidates.extend(copies);
        let mut carddav = report::Candidate::new(report::Service::CardDav);
        carddav.id = 200;
        carddav.source = 2;
        carddav.endpoint = report::Endpoint::url(
            reqwest::Url::parse("https://contacts.example.com/SOGo/dav/alice@example.com/")
                .unwrap(),
        )
        .ok();
        report.candidates.push(carddav);
        report.sockets.push(report::Probe {
            address: "192.0.2.30:443".parse().unwrap(),
            hosts: vec!["calendar.example.com".into(), "contacts.example.com".into()],
            outcome: report::Outcome::Connected,
        });
        state
    }

    pub(crate) fn screenshot_filtered_fixture() -> Self {
        let mut state = Self::screenshot_fixture(false);
        state.protocol = super::protocol::Selection::Imap;
        state.pending.clear();
        let previous = state.report.take().expect("fixture report");
        let mut report = discovery::initial_report(state.target.as_ref().expect("fixture target"));
        for source in &mut report.sources {
            source.status = report::Status::Absent;
        }
        let imaps = report
            .sources
            .iter_mut()
            .find(|source| source.location.starts_with("_imaps."))
            .expect("IMAPS source");
        imaps.status = report::Status::Found;
        let imaps_id = imaps.id;
        let mut xml = previous
            .sources
            .iter()
            .find(|source| source.id == 3)
            .expect("Autoconfig source")
            .clone();
        xml.id = 100;
        report.sources.push(xml);
        report.candidates = previous.candidates;
        report.sockets = previous.sockets;
        for candidate in &mut report.candidates {
            candidate.source = if candidate.source == 1 { imaps_id } else { 100 };
        }
        for (index, hostname) in [
            None,
            Some("unprobed.example.com"),
            Some("unresolved.example.com"),
        ]
        .into_iter()
        .enumerate()
        {
            let mut candidate = report::Candidate::new(report::Service::Imap);
            candidate.id = 1000 + index as u64;
            candidate.source = 100;
            candidate.endpoint =
                hostname.and_then(|hostname| report::Endpoint::host(hostname, 143).ok());
            if index == 2 {
                candidate
                    .notes
                    .push("Address lookup: DNS resolution failed".into());
            }
            report.candidates.push(candidate);
        }
        state.report = Some(report);
        state
    }

    pub(crate) fn screenshot_checking_fixture() -> Self {
        let mut state = Self::default();
        state.input = "alice@example.com".into();
        let target = input::Target::parse(&state.input).expect("valid fixture email");
        state.report = Some(discovery::initial_report(&target));
        state.target = Some(target);
        state.running = true;
        state
    }

    pub(crate) fn screenshot_missing_password_fixture() -> Self {
        let mut state = Self::screenshot_fixture(false);
        if let Some(report) = &mut state.report {
            report.candidates.clear();
            report.sources.retain(|source| source.id == 2);
        }
        state
    }

    pub(crate) fn screenshot_fixture(approval: bool) -> Self {
        let target = input::Target::parse("alice@example.com").expect("valid fixture email");
        let location = "https://autodiscover.example.com/autodiscover/autodiscover.xml";
        let mut state = Self::default();
        state.input = "alice@example.com".into();
        state.target = Some(target);
        state.report = Some(report::Report {
            sources: vec![
                report::Source {
                    id: 1,
                    name: "DNS SRV".into(),
                    location: "_imaps._tcp.example.com".into(),
                    kind: report::Kind::Srv,
                    service: Some(report::Service::Imap),
                    status: report::Status::Found,
                    details: vec!["Resolver 192.0.2.1:53; SRV 0 10 993 mail.example.com.".into()],
                    redirects: vec![],
                },
                report::Source {
                    id: 2,
                    name: "Autodiscover (Outlook POX)".into(),
                    location: location.into(),
                    kind: report::Kind::Autodiscover,
                    service: None,
                    status: report::Status::NeedsPassword,
                    details: vec!["HTTP 401; Basic authentication required".into()],
                    redirects: vec![],
                },
                report::Source {
                    id: 3,
                    name: "Thunderbird Autoconfig".into(),
                    location: "https://autoconfig.example.com/mail/config-v1.1.xml".into(),
                    kind: report::Kind::Autoconfig,
                    service: None,
                    status: report::Status::Found,
                    details: vec![
                        "Alternate settings retained even when another source takes precedence"
                            .into(),
                    ],
                    redirects: vec![],
                },
                report::Source {
                    id: 4,
                    name: "Autodiscover (MobileSync)".into(),
                    location: location.into(),
                    kind: report::Kind::Autodiscover,
                    service: Some(report::Service::ActiveSync),
                    status: report::Status::Failed("MobileSync unavailable".into()),
                    details: vec![],
                    redirects: vec![],
                },
                report::Source {
                    id: 5,
                    name: "Autodiscover HTTP redirect".into(),
                    location: "http://autodiscover.example.com/autodiscover/autodiscover.xml"
                        .into(),
                    kind: report::Kind::Autodiscover,
                    service: None,
                    status: report::Status::Failed("HTTP unavailable".into()),
                    details: vec![],
                    redirects: vec![],
                },
            ],
            ..Default::default()
        });
        for (index, service, host, port, source) in [
            (1, report::Service::Imap, "mail.example.com", 993, 1),
            (2, report::Service::Imap, "imap.example.com", 143, 3),
            (3, report::Service::Smtp, "smtp.example.com", 587, 3),
            (4, report::Service::CalDav, "calendar.example.com", 443, 3),
        ] {
            let mut candidate = report::Candidate::new(service);
            candidate.id = index;
            candidate.source = source;
            candidate.endpoint = report::Endpoint::host(host, port).ok();
            candidate.socket_types.push(
                if port == 993 {
                    "SSL"
                } else if port == 587 {
                    "STARTTLS"
                } else {
                    "Plaintext"
                }
                .into(),
            );
            candidate.username = Some("alice@example.com".into());
            candidate.authentication.push("password-cleartext".into());
            if source == 1 {
                candidate.priority = Some(0);
                candidate.weight = Some(10);
            }
            state
                .report
                .as_mut()
                .expect("fixture report")
                .candidates
                .push(candidate);
        }
        state.report.as_mut().expect("fixture report").sockets = vec![
            report::Probe {
                address: "192.0.2.20:993".parse().expect("fixture socket"),
                hosts: vec!["mail.example.com".into()],
                outcome: report::Outcome::Connected,
            },
            report::Probe {
                address: "[2001:db8::20]:993".parse().expect("fixture socket"),
                hosts: vec!["mail.example.com".into()],
                outcome: report::Outcome::Refused,
            },
            report::Probe {
                address: "192.0.2.21:143".parse().expect("fixture socket"),
                hosts: vec!["imap.example.com".into()],
                outcome: report::Outcome::Connected,
            },
            report::Probe {
                address: "192.0.2.22:587".parse().expect("fixture socket"),
                hosts: vec!["smtp.example.com".into()],
                outcome: report::Outcome::Refused,
            },
        ];
        state.pending.push(discovery::Pending {
            id: 32,
            source: 2,
            request: http::Request::new(
                reqwest::Url::parse(location).expect("fixture URL"),
                reqwest::Method::POST,
                Some("<Autodiscover/>".into()),
            )
            .expect("fixture request"),
            kind: discovery::Kind::Autodiscover { mobile: false },
            mailbox: Some("alice@example.com".into()),
            redirects: vec![],
        });
        if approval {
            state.report.as_mut().unwrap().candidates.clear();
            state
                .report
                .as_mut()
                .unwrap()
                .sources
                .retain(|source| source.id == 2);
            let _ = state.update(super::Message::PasswordEdited("fixture-password".into()));
        }
        state
    }
}
