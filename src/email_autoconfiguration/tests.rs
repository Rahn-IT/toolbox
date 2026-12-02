use super::*;

#[test]
fn tab_title_uses_the_discovery_target_until_the_input_is_edited() {
    let mut state = State::default();
    assert_eq!(state.title(), State::TITLE);
    for (input, expected) in [
        (" Alice@EXAMPLE.com ", "Alice@example.com"),
        ("EXAMPLE.com", "example.com"),
    ] {
        let _ = state.update(Message::InputEdited(input.into()));
        assert_eq!(state.title(), State::TITLE);
        let _ = state.update(Message::Discover);
        assert!(state.running);
        assert_eq!(state.title(), expected);
        let _ = state.update(Message::Finished(state.run, discovery::Result::default()));
        assert!(!state.running);
        assert_eq!(state.title(), expected);
        state.cancel();
        assert_eq!(state.title(), expected);
    }
    let _ = state.update(Message::InputEdited("invalid input".into()));
    let _ = state.update(Message::Discover);
    assert_eq!(state.title(), State::TITLE);
}

#[test]
fn microsoft_365_challenge_approves_the_outlook_group_with_one_button() {
    let mut state = State::default();
    let _ = state.update(Message::InputEdited("alice@example.com".into()));
    let _ = state.update(Message::PasswordEdited("test-password".into()));
    let url = microsoft365::url(Some("alice@example.com"));
    state.report = Some(report::Report {
        sources: vec![filter_source(
            1,
            report::Kind::Microsoft365,
            Some(report::Service::Ews),
            url.as_str(),
            report::Status::NeedsPassword,
        )],
        ..Default::default()
    });
    state.pending.push(discovery::Pending {
        id: 16,
        source: 1,
        request: http::Request::new(url.clone(), reqwest::Method::GET, None).unwrap(),
        kind: discovery::Kind::Microsoft365,
        mailbox: Some("alice@example.com".into()),
        redirects: vec![],
    });
    assert_filter_text(
        &state,
        &["Microsoft 365", "Approve outlook.com", "Awaiting approval"],
        &[],
    );
    let _ = state.update(Message::Approve(state.run, 16));
    assert_eq!(state.approved_domains, ["outlook.com"]);
    assert!(state.pending.is_empty());
    let auth = discovery::Authentication::new(
        state.login_username(),
        state.secret.as_str().into(),
        state.approved_domains.clone(),
    );
    assert!(auth.approves(&url));
}

#[test]
fn common_hostname_results_do_not_repeat_guessed_transport_settings() {
    let mut state = State::screenshot_fixture(false);
    let report = state.report.as_mut().unwrap();
    report.sources.retain(|source| source.id == 1);
    report.sources[0].kind = report::Kind::Guess;
    report.candidates.retain(|candidate| candidate.source == 1);
    report.candidates[0].socket_types = vec!["STARTTLS (guessed)".into()];
    state.pending.clear();
    assert_filter_text(
        &state,
        &["Common hostnames", "Port Reachable", "Analyse connection"],
        &["STARTTLS (guessed)"],
    );
}

fn filter_source(
    id: u64,
    kind: report::Kind,
    service: Option<report::Service>,
    location: &str,
    status: report::Status,
) -> report::Source {
    report::Source {
        id,
        name: if kind == report::Kind::Srv {
            "DNS SRV"
        } else {
            "Discovery"
        }
        .into(),
        location: location.into(),
        kind,
        service,
        status,
        details: Vec::new(),
        redirects: Vec::new(),
    }
}

fn filter_candidate(
    source: u64,
    service: report::Service,
    host: &str,
    port: u16,
) -> report::Candidate {
    let mut candidate = report::Candidate::new(service);
    candidate.source = source;
    candidate.endpoint = report::Endpoint::host(host, port).ok();
    candidate
}

fn assert_filter_text(state: &State, present: &[&str], absent: &[&str]) {
    let mut ui = iced_test::simulator(state.view());
    for label in present {
        assert!(ui.find(*label).is_ok(), "missing text: {label}");
    }
    for label in absent {
        assert!(ui.find(*label).is_err(), "unexpected text: {label}");
    }
}

#[test]
fn all_keeps_queried_http_urls_visible_when_nothing_was_found() {
    let mut state = State::default();
    let autoconfig = "https://autoconfig.example.com/mail/config-v1.1.xml";
    let ispdb = "https://autoconfig.thunderbird.net/v1.1/example.com";
    let dav = "https://example.com/.well-known/carddav";
    let autodiscover = "http://autodiscover.example.com/autodiscover/autodiscover.xml";
    state.report = Some(report::Report {
        sources: vec![
            filter_source(
                1,
                report::Kind::Autoconfig,
                None,
                autoconfig,
                report::Status::Absent,
            ),
            filter_source(2, report::Kind::IspDb, None, ispdb, report::Status::Absent),
            filter_source(
                3,
                report::Kind::Dav,
                Some(report::Service::CardDav),
                dav,
                report::Status::Absent,
            ),
            filter_source(
                4,
                report::Kind::Autodiscover,
                None,
                autodiscover,
                report::Status::Absent,
            ),
            filter_source(
                5,
                report::Kind::Srv,
                Some(report::Service::Imap),
                "_imap._tcp.example.com.",
                report::Status::Absent,
            ),
        ],
        ..Default::default()
    });
    assert_filter_text(
        &state,
        &[autoconfig, ispdb, dav, autodiscover, "Not Found"],
        &["(_imap._tcp.example.com)"],
    );
    let _ = state.update(Message::ProtocolSelected(protocol::Selection::Imap));
    assert_filter_text(
        &state,
        &[autoconfig, ispdb, autodiscover, "(_imap._tcp.example.com)"],
        &[dav],
    );
}

#[test]
fn protocol_filter_round_trip_restores_all_compact_results() {
    let mut state = State::screenshot_fixture(false);
    assert_eq!(state.protocol, protocol::Selection::All);
    let report = state.report.as_mut().unwrap();
    let mut missing = report::Candidate::new(report::Service::Imap);
    missing.source = 3;
    report.candidates.push(missing);
    report.candidates.push(filter_candidate(
        3,
        report::Service::Imap,
        "unchecked-imap.example.com",
        143,
    ));
    assert_filter_text(
        &state,
        &["IMAPS", "smtp.example.com"],
        &["No Endpoint", "unchecked-imap.example.com", "Not Checked"],
    );
    assert_eq!(
        state
            .update(Message::ProtocolSelected(protocol::Selection::Imap))
            .units(),
        0
    );
    assert_filter_text(
        &state,
        &[
            "IMAPS",
            "No Endpoint",
            "unchecked-imap.example.com",
            "Not Checked",
        ],
        &["smtp.example.com"],
    );
    assert_eq!(
        state
            .update(Message::ProtocolSelected(protocol::Selection::All))
            .units(),
        0
    );
    assert_filter_text(
        &state,
        &["IMAPS", "smtp.example.com"],
        &["No Endpoint", "unchecked-imap.example.com", "Not Checked"],
    );
}

#[test]
fn selected_imap_reveals_absent_and_unprobed_evidence_without_unrelated_methods() {
    let mut state = State::screenshot_fixture(false);
    let report = state.report.as_mut().unwrap();
    report.sources.push(filter_source(
        100,
        report::Kind::Srv,
        Some(report::Service::Imap),
        "_imap._tcp.example.com.",
        report::Status::Absent,
    ));
    let mut txt = filter_source(
        101,
        report::Kind::Srv,
        Some(report::Service::CardDav),
        "_carddavs._tcp.example.com.",
        report::Status::Absent,
    );
    txt.name = "DNS TXT".into();
    report.sources.push(txt);
    report.sources.push(filter_source(
        102,
        report::Kind::Dav,
        Some(report::Service::CalDav),
        "https://unrelated.example.com/calendar",
        report::Status::Absent,
    ));
    let mut missing = report::Candidate::new(report::Service::Imap);
    missing.source = 3;
    report.candidates.push(missing);
    report.candidates.push(filter_candidate(
        3,
        report::Service::Imap,
        "not-checked.example.com",
        143,
    ));
    let mut dns_failure =
        filter_candidate(3, report::Service::Imap, "dns-failure.example.com", 993);
    dns_failure.socket_types.push("SSL".into());
    dns_failure
        .notes
        .push("Address lookup: test resolver failed".into());
    report.candidates.push(dns_failure);
    let _ = state.update(Message::ProtocolSelected(protocol::Selection::Imap));
    assert_filter_text(
        &state,
        &[
            "(_imap._tcp.example.com)",
            "Not Found",
            "No Endpoint",
            "not-checked.example.com",
            "Not Checked",
            "dns-failure.example.com",
            "DNS Lookup Failed",
            "IMAPS",
        ],
        &[
            "smtp.example.com",
            "DNS TXT",
            "CalDAV / CardDAV",
            "https://unrelated.example.com/calendar",
            "(_carddavs._tcp.example.com)",
        ],
    );
}

#[test]
fn shared_xml_without_selected_settings_preserves_pending_and_error_precedence() {
    let mut state = State::screenshot_fixture(false);
    state.pending.clear();
    state
        .report
        .as_mut()
        .unwrap()
        .sources
        .retain(|source| source.id == 3);
    state
        .report
        .as_mut()
        .unwrap()
        .candidates
        .retain(|candidate| candidate.service == report::Service::Smtp);
    let _ = state.update(Message::ProtocolSelected(protocol::Selection::Imap));
    assert_filter_text(
        &state,
        &["No Matching Configuration"],
        &["smtp.example.com"],
    );
    let pending = discovery::Pending {
        id: 48,
        source: 3,
        request: http::Request::new(
            reqwest::Url::parse("https://autoconfig.example.com/mail/config-v1.1.xml").unwrap(),
            reqwest::Method::GET,
            None,
        )
        .unwrap(),
        kind: discovery::Kind::Autoconfig,
        mailbox: Some("alice@example.com".into()),
        redirects: Vec::new(),
    };
    state.pending.push(pending);
    assert_filter_text(
        &state,
        &["Skipped — password not supplied", "Approve domain"],
        &["No Matching Configuration"],
    );
    let _ = state.update(Message::PasswordEdited("test-password".into()));
    assert_filter_text(
        &state,
        &["Awaiting approval", "Approve domain"],
        &["No Matching Configuration"],
    );
    state.pending.clear();
    state.report.as_mut().unwrap().sources[0].status =
        report::Status::Failed("test transport failure".into());
    assert_filter_text(&state, &["Failed"], &["No Matching Configuration"]);

    let endpoint = "https://autodiscover.example.com/autodiscover/autodiscover.xml";
    state.report = Some(report::Report {
        sources: vec![
            filter_source(
                1,
                report::Kind::Autodiscover,
                None,
                endpoint,
                report::Status::Found,
            ),
            filter_source(
                2,
                report::Kind::Autodiscover,
                None,
                endpoint,
                report::Status::Failed("test POX failure".into()),
            ),
        ],
        candidates: vec![filter_candidate(
            1,
            report::Service::Ews,
            "ews-only.example.com",
            443,
        )],
        ..Default::default()
    });
    assert_filter_text(
        &state,
        &["Failed"],
        &["No Matching Configuration", "ews-only.example.com"],
    );
    state
        .report
        .as_mut()
        .unwrap()
        .candidates
        .push(filter_candidate(
            1,
            report::Service::Imap,
            "matching-imap.example.com",
            143,
        ));
    assert_filter_text(
        &state,
        &["Found", "matching-imap.example.com"],
        &["No Matching Configuration", "Failed"],
    );

    let report = state.report.as_mut().unwrap();
    report
        .candidates
        .retain(|candidate| candidate.service == report::Service::Ews);
    report.sources[0].status = report::Status::NeedsPassword;
    report.sources[1].id = 1_000_001;
    report.sources[1].status = report::Status::Found;
    report.candidates[0].source = 1_000_001;
    assert_filter_text(
        &state,
        &["No Matching Configuration"],
        &[
            "Skipped — password not supplied",
            "Awaiting approval",
            "Approve domain",
        ],
    );
}

#[test]
fn selected_carddav_keeps_failed_redirected_sources_by_explicit_ownership() {
    let mut state = State::default();
    let mut carddav = filter_source(
        1,
        report::Kind::Dav,
        Some(report::Service::CardDav),
        "https://redirected.example.net/custom/address-book",
        report::Status::Failed("TLS validation failed".into()),
    );
    carddav.redirects.push(report::Redirect {
        from: "https://example.com/.well-known/carddav".into(),
        to: carddav.location.clone(),
        reason: "HTTP 302".into(),
    });
    state.report = Some(report::Report {
        sources: vec![
            carddav,
            filter_source(
                2,
                report::Kind::Dav,
                Some(report::Service::CalDav),
                "https://calendar-only.example.net/custom",
                report::Status::Absent,
            ),
        ],
        ..Default::default()
    });
    let _ = state.update(Message::ProtocolSelected(protocol::Selection::CardDav));
    assert_filter_text(
        &state,
        &[
            "CalDAV / CardDAV",
            "CardDAV",
            "https://redirected.example.net/custom/address-book",
            "Failed",
            "DNS TXT",
        ],
        &[
            "https://calendar-only.example.net/custom",
            "Common hostnames",
        ],
    );
}

#[test]
fn selected_imap_keeps_matching_settings_returned_to_a_mobilesync_request() {
    let mut state = State::default();
    state.report = Some(report::Report {
        sources: vec![
            filter_source(
                1,
                report::Kind::Autodiscover,
                Some(report::Service::ActiveSync),
                "https://mixed.example.com/autodiscover/autodiscover.xml",
                report::Status::Found,
            ),
            filter_source(
                2,
                report::Kind::Autodiscover,
                Some(report::Service::ActiveSync),
                "https://empty-mobile.example.com/autodiscover/autodiscover.xml",
                report::Status::Failed("unsupported schema".into()),
            ),
            filter_source(
                3,
                report::Kind::Autodiscover,
                None,
                "http://mixed.example.com/autodiscover/autodiscover.xml",
                report::Status::Absent,
            ),
        ],
        candidates: vec![filter_candidate(
            1,
            report::Service::Imap,
            "mobile-response-imap.example.com",
            143,
        )],
        ..Default::default()
    });
    let _ = state.update(Message::ProtocolSelected(protocol::Selection::Imap));
    assert_filter_text(
        &state,
        &[
            "Autodiscover XML (mixed.example.com)",
            "mobile-response-imap.example.com",
            "Not Checked",
        ],
        &[
            "Autodiscover XML (empty-mobile.example.com)",
            "No Matching Configuration",
            "MobileSync",
        ],
    );
}

#[test]
fn selection_changes_during_discovery_and_authentication_preserve_progress_identity() {
    let mut state = State::screenshot_fixture(false);
    state.run = 42;
    state.running = true;
    state.secret.set("test-password".into());
    state.approved_domains.push("example.com".into());
    let mut report = state.report.clone().unwrap();
    report.candidates.push(filter_candidate(
        3,
        report::Service::Imap,
        "live-imap.example.com",
        143,
    ));
    let sources = report.sources.len();
    assert_eq!(
        state
            .update(Message::ProtocolSelected(protocol::Selection::Imap))
            .units(),
        0
    );
    let _ = state.update(Message::Progress(
        42,
        discovery::Progress::Snapshot(discovery::Result {
            report,
            pending: state.pending.clone(),
        }),
    ));
    let _ = state.update(Message::Progress(
        42,
        discovery::Progress::Probe(report::Probe {
            address: "192.0.2.99:143".parse().unwrap(),
            hosts: vec!["live-imap.example.com".into()],
            outcome: report::Outcome::Connected,
        }),
    ));
    assert_filter_text(
        &state,
        &["live-imap.example.com", "Port Reachable"],
        &["smtp.example.com"],
    );
    assert_eq!(state.report.as_ref().unwrap().sources.len(), sources);
    let _ = state.update(Message::Progress(
        41,
        discovery::Progress::Snapshot(discovery::Result::default()),
    ));
    assert_eq!(state.report.as_ref().unwrap().sources.len(), sources);
    state.running = false;
    state.authenticating = Some(32);
    state.authenticating_source = Some(2);
    assert_eq!(
        state
            .update(Message::ProtocolSelected(protocol::Selection::CardDav))
            .units(),
        0
    );
    assert_eq!(state.run, 42);
    assert_eq!(state.authenticating, Some(32));
    assert_eq!(state.authenticating_source, Some(2));
    assert_eq!(state.pending.len(), 1);
    assert_eq!(state.approved_domains, ["example.com"]);
    assert_eq!(state.secret.as_str(), "test-password");
    assert!(!state.cancel_token.is_cancelled());
}

#[test]
fn other_filter_excludes_bootstrap_candidates_and_does_not_invent_http_fallback() {
    let mut state = State::default();
    state.report = Some(report::Report {
        sources: vec![
            filter_source(
                1,
                report::Kind::Autoconfig,
                None,
                "https://autoconfig.example.com/mail/config-v1.1.xml",
                report::Status::Found,
            ),
            filter_source(
                2,
                report::Kind::Srv,
                None,
                "_autodiscover._tcp.example.com.",
                report::Status::Found,
            ),
        ],
        candidates: vec![
            filter_candidate(
                1,
                report::Service::Other("XMPP".into()),
                "xmpp.example.com",
                5222,
            ),
            filter_candidate(
                2,
                report::Service::Other("Autodiscover".into()),
                "bootstrap.example.com",
                443,
            ),
        ],
        ..Default::default()
    });
    assert_eq!(
        state
            .update(Message::ProtocolSelected(protocol::Selection::Other))
            .units(),
        0
    );
    assert_filter_text(
        &state,
        &[
            "XMPP",
            "xmpp.example.com",
            "Not Checked",
            "(_autodiscover._tcp.example.com)",
        ],
        &[
            "bootstrap.example.com",
            "HTTP",
            "http://autoconfig.example.com/mail/config-v1.1.xml",
            "Common hostnames",
            "DNS TXT",
            "CalDAV / CardDAV",
        ],
    );
    assert_eq!(state.report.as_ref().unwrap().sources.len(), 2);
    assert_eq!(state.report.as_ref().unwrap().candidates.len(), 2);
    assert!(state.pending.is_empty());
}

#[test]
fn discovery_seeds_domain_approval_and_reuses_supplied_password() {
    let mut state = State::default();
    let _ = state.update(Message::InputEdited("alice@example.com".into()));
    let _ = state.update(Message::PasswordEdited("test-password".into()));
    let _ = state.update(Message::Discover);
    assert_eq!(state.approved_domains, ["example.com"]);
    let _ = state.update(Message::Finished(state.run, discovery::Result::default()));
    let _ = state.update(Message::Discover);
    assert_eq!(state.approved_domains, ["example.com"]);
    assert_eq!(state.secret.as_str(), "test-password");
    let _ = state.update(Message::Finished(state.run, discovery::Result::default()));
    let _ = state.update(Message::InputEdited("alice@other.test".into()));
    assert!(state.approved_domains.is_empty());
    assert!(state.secret.as_str().is_empty());
}

#[test]
fn completed_results_hide_unusable_and_unchecked_endpoints() {
    let mut state = State::screenshot_fixture(false);
    let report = state.report.as_mut().unwrap();
    let mut missing = report::Candidate::new(report::Service::Other("Hidden protocol".into()));
    missing.source = 1;
    report.candidates.push(missing);
    let mut unchecked = report::Candidate::new(report::Service::Pop3);
    unchecked.source = 1;
    unchecked.endpoint = report::Endpoint::host("unprobed.example.com", 995).ok();
    report.candidates.push(unchecked);
    for probe in &mut report.sockets {
        probe.outcome = report::Outcome::Refused;
    }
    let mut ui = iced_test::simulator(state.view());
    assert!(ui.find("Hidden protocol").is_err());
    assert!(ui.find("unprobed.example.com:995").is_err());
    assert!(ui.find("No endpoint").is_err());
    assert!(ui.find("Not checked").is_err());
    assert!(ui.find("IMAPS").is_ok());
    assert!(ui.find("TLS").is_ok());
    assert!(ui.find("No Connection").is_ok());
    assert!(ui.find("MX records").is_err());
}

#[test]
fn live_results_update_before_finish_and_absent_rows_disappear() {
    let mut state = State::default();
    let _ = state.update(Message::InputEdited("alice@example.com".into()));
    let _ = state.update(Message::Discover);
    let run = state.run;
    let mut report = state.report.clone().unwrap();
    assert_eq!(
        report
            .sources
            .iter()
            .filter(|source| source.name == "DNS SRV")
            .count(),
        11
    );
    assert!(
        report
            .sources
            .iter()
            .all(|source| source.status == report::Status::Checking)
    );
    let found = report
        .sources
        .iter_mut()
        .find(|source| source.location.starts_with("_imap._tcp."))
        .unwrap();
    found.status = report::Status::Found;
    let source = found.id;
    report
        .sources
        .iter_mut()
        .find(|source| source.location.starts_with("_imaps._tcp."))
        .unwrap()
        .status = report::Status::Absent;
    let mut candidate = report::Candidate::new(report::Service::Imap);
    candidate.source = source;
    candidate.endpoint = report::Endpoint::host("mail.example.com", 143).ok();
    report.candidates.push(candidate);
    let _ = state.update(Message::Progress(
        run,
        discovery::Progress::Snapshot(discovery::Result {
            report,
            pending: vec![],
        }),
    ));
    assert!(state.running, "individual results must not finish the run");
    let _ = state.update(Message::Progress(
        run,
        discovery::Progress::Probe(report::Probe {
            address: "192.0.2.1:143".parse().unwrap(),
            hosts: vec!["mail.example.com".into()],
            outcome: report::Outcome::Connected,
        }),
    ));
    let mut ui = iced_test::simulator(state.view());
    assert!(ui.find("IMAP").is_ok());
    assert!(ui.find("IMAPS").is_err());
    assert!(ui.find("Port Reachable").is_ok());
    assert!(
        ui.find("Checking").is_ok(),
        "other rows still have their own pending state"
    );
    assert!(ui.find("Not found").is_err());
    drop(ui);
    state.cancel();
    let previous = state.report.clone().unwrap();
    let _ = state.update(Message::Progress(
        run,
        discovery::Progress::Snapshot(discovery::Result::default()),
    ));
    assert_eq!(
        state.report.as_ref().unwrap().sources.len(),
        previous.sources.len()
    );
}

#[test]
fn default_username_tracks_email_until_overridden_and_resumes_when_cleared() {
    let mut state = State::default();
    let _ = state.update(Message::InputEdited("alice@example.com".into()));
    assert_eq!(state.username_value(), "alice@example.com");
    assert!(state.username.is_empty());
    let _ = state.update(Message::InputEdited("bob@example.com".into()));
    assert_eq!(state.username_value(), "bob@example.com");
    let _ = state.update(Message::UsernameEdited("custom-login".into()));
    let _ = state.update(Message::InputEdited("carol@example.com".into()));
    assert_eq!(state.username_value(), "custom-login");
    let _ = state.update(Message::UsernameEdited(String::new()));
    assert_eq!(state.username_value(), "carol@example.com");
    assert_eq!(state.login_username(), "carol@example.com");
    let _ = state.update(Message::InputEdited("example.com".into()));
    assert_eq!(state.username_value(), "");
}

#[test]
fn returned_endpoints_accept_ip_literals_without_accepting_them_as_discovery_domains() {
    assert!(input::Target::parse("192.0.2.1").is_err());
    assert_eq!(
        report::Endpoint::host("192.0.2.1", 993)
            .unwrap()
            .to_string(),
        "192.0.2.1:993"
    );
    assert_eq!(
        report::Endpoint::host("[2001:db8::1]", 993)
            .unwrap()
            .to_string(),
        "[2001:db8::1]:993"
    );
    assert_eq!(
        report::Endpoint::url(reqwest::Url::parse("https://[2001:db8::1]/dav").unwrap())
            .unwrap()
            .hostname(),
        "2001:db8::1"
    );
}

#[test]
fn missing_password_keeps_named_check_and_destination_visible() {
    let mut state = State::screenshot_fixture(false);
    // Keep this small fixture visible without scrolling; source rows are still
    // produced through the same view as real, completed discovery.
    state.report.as_mut().unwrap().candidates.clear();
    state
        .report
        .as_mut()
        .unwrap()
        .sources
        .retain(|source| source.id == 2);
    let mut ui = iced_test::simulator(state.view());
    assert!(ui.find("Skipped — password not supplied").is_ok());
    assert!(
        ui.find("Autodiscover XML (autodiscover.example.com)")
            .is_ok()
    );
    assert!(ui.find("Autodiscover").is_ok());
    assert!(
        ui.find("https://autodiscover.example.com/autodiscover/autodiscover.xml")
            .is_ok()
    );
}

#[test]
fn missing_password_does_not_approve_domain() {
    let mut state = State::screenshot_fixture(false);
    assert_eq!(state.pending.len(), 1);
    assert_eq!(state.approvals, 0);
    let _ = state.update(Message::Approve(state.run, 32));
    assert_eq!(state.pending.len(), 1, "missing password must not approve");
    assert_eq!(state.pending.len(), 1);
    assert!(state.approved_domains.is_empty());
}

#[test]
fn password_entry_alone_never_consumes_or_sends_pending_request() {
    let mut state = State::screenshot_fixture(false);
    let _ = state.update(Message::PasswordEdited("fake-test-password".into()));
    assert_eq!(state.pending.len(), 1);
    assert!(state.authenticating.is_none());
    assert!(state.approved_domains.is_empty());
}

#[test]
fn exact_request_approval_is_consumed_once_and_stale_identity_is_rejected() {
    let mut state = State::screenshot_fixture(false);
    let _ = state.update(Message::PasswordEdited("fake-test-password".into()));
    let _ = state.update(Message::Approve(state.run + 1, 32));
    assert_eq!(state.pending.len(), 1);
    let _ = state.update(Message::Approve(state.run, 33));
    assert_eq!(state.pending.len(), 1);
    let _ = state.update(Message::Approve(state.run, 32));
    assert!(state.pending.is_empty());
    assert_eq!(state.approvals, 1);
    assert_eq!(state.authenticating, Some(32));
    assert_eq!(state.approved_domains, ["autodiscover.example.com"]);
    let _ = state.update(Message::Approve(state.run, 32));
    assert_eq!(state.approvals, 1);
}

#[test]
fn cancel_drops_secret_and_late_results() {
    let mut state = State::screenshot_fixture(false);
    let _ = state.update(Message::UsernameEdited("other@example.com".into()));
    let _ = state.update(Message::PasswordEdited("fake-test-password".into()));
    let old_run = state.run;
    state.cancel();
    assert!(state.secret.as_str().is_empty());
    assert!(state.pending.is_empty());
    assert!(state.cancel_token.is_cancelled());
    let count = state.report.as_ref().unwrap().sources.len();
    let _ = state.update(Message::Retried(old_run, 32, discovery::Result::default()));
    assert_eq!(state.report.as_ref().unwrap().sources.len(), count);
}

#[test]
fn one_domain_approval_retries_other_pending_checks_without_approving_other_domains() {
    let mut state = State::screenshot_fixture(false);
    let mut same_domain = state.pending[0].clone();
    same_domain.id = 48;
    let mut other_domain = same_domain.clone();
    other_domain.id = 64;
    other_domain.request = http::Request::new(
        reqwest::Url::parse("https://other.test/autodiscover/autodiscover.xml").unwrap(),
        reqwest::Method::GET,
        None,
    )
    .unwrap();
    let _ = state.update(Message::PasswordEdited("fake-test-password".into()));
    let _ = state.update(Message::Approve(state.run, 32));
    let _ = state.update(Message::Retried(
        state.run,
        32,
        discovery::Result {
            report: report::Report::default(),
            pending: vec![same_domain, other_domain],
        },
    ));
    assert_eq!(state.authenticating, Some(48));
    assert_eq!(state.pending.len(), 1);
    assert_eq!(state.pending[0].id, 64);
    assert_eq!(state.approved_domains, ["autodiscover.example.com"]);
}
