use super::*;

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
