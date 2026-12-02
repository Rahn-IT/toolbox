use super::*;

impl State {
    pub(crate) fn screenshot_fixture(missing: bool) -> Self {
        Self {
            input: "alice@example.com".into(),
            domain: Some("example.com".into()),
            results: if missing {
                std::array::from_fn(|_| Some(Ok(Vec::new())))
            } else {
                [
                    Some(Ok(vec![Value::Text(
                        "v=spf1 include:example.net ?all".into(),
                    )])),
                    Some(Ok(vec![Value::Text(
                        "v=DMARC1; p=reject; adkim=s; aspf=r; rua=mailto:dmarc@example.com".into(),
                    )])),
                    Some(Ok(vec![
                        Value::Mx {
                            hostname: "mail.example.com.".into(),
                            priority: 10,
                        },
                        Value::Mx {
                            hostname: "backup.example.com.".into(),
                            priority: 20,
                        },
                    ])),
                ]
            },
            includes: if missing {
                Vec::new()
            } else {
                vec![Include {
                    owner: "example.net".into(),
                    result: Some(Ok(vec![Value::Text("v=spf1 ip4:192.0.2.0/24 -all".into())])),
                }]
            },
            ..Self::default()
        }
    }
}

#[test]
fn dmarc_details_and_included_spf_values_are_visible_beneath_raw_records() {
    let state = State::screenshot_fixture(false);
    let mut ui = iced_test::simulator(state.view());
    for label in [
        "Include",
        "v=spf1 ip4:192.0.2.0/24 -all",
        "Policy (p)",
        "DKIM alignment (adkim)",
        "SPF alignment (aspf)",
        "Aggregate reports (rua)",
    ] {
        assert!(ui.find(label).is_ok(), "{label}");
    }
}

#[test]
fn includes_expand_recursively_once_and_keep_the_run_pending_until_they_finish() {
    let mut state = State::default();
    let _ = state.update(Message::InputEdited("example.com".into()));
    let _ = state.update(Message::Check);
    state.server = Some("127.0.0.1:53".parse().unwrap());
    let run = state.run;
    let _ = state.update(Message::Finished(
        run,
        Kind::Spf,
        Ok(vec![Value::Text(
            "v=spf1 include:A.example.net +include:a.example.net. include:example.com -all".into(),
        )]),
    ));
    assert_eq!(state.includes.len(), 1);
    assert_eq!(state.includes[0].owner, "a.example.net");
    let _ = state.update(Message::Finished(run, Kind::Dmarc, Ok(Vec::new())));
    let _ = state.update(Message::Finished(run, Kind::Mx, Ok(Vec::new())));
    assert!(state.running());
    let _ = state.update(Message::Included(
        run,
        "a.example.net".into(),
        Ok(vec![Value::Text(
            "v=spf1 include:_netblocks._spf.example.net include:a.example.net -all".into(),
        )]),
    ));
    assert_eq!(state.includes.len(), 2);
    assert_eq!(state.includes[1].owner, "_netblocks._spf.example.net");
    assert!(state.running());
    let _ = state.update(Message::Included(
        run,
        "_netblocks._spf.example.net".into(),
        Ok(Vec::new()),
    ));
    assert!(!state.running());
    let _ = state.update(Message::InputEdited("other.test".into()));
    let _ = state.update(Message::Included(
        run,
        "a.example.net".into(),
        Ok(vec![Value::Text("stale".into())]),
    ));
    assert!(state.includes.is_empty());
}

#[test]
fn include_expansion_has_a_visible_limit_and_does_not_query_macros() {
    let mut state = State {
        server: Some("127.0.0.1:53".parse().unwrap()),
        ..State::default()
    };
    let _ = state.include_checks(&[Value::Text(
        "v=spf1 include:%{d}.example.net include: -all".into(),
    )]);
    assert!(matches!(
        state.includes[0].result,
        Some(Err(Error::Context))
    ));
    assert!(matches!(state.includes[1].result, Some(Err(Error::Name))));
    state.includes.clear();
    let record = format!(
        "v=spf1 {}",
        (0..20)
            .map(|index| format!("include:host{index}.example.net"))
            .collect::<Vec<_>>()
            .join(" ")
    );
    let _ = state.include_checks(&[Value::Text(record)]);
    assert_eq!(
        state
            .includes
            .iter()
            .filter(|include| include.result.is_none())
            .count(),
        INCLUDE_LIMIT
    );
    assert_eq!(state.includes.len(), INCLUDE_LIMIT + 1);
    assert!(matches!(
        state.includes.last().unwrap().result,
        Some(Err(Error::IncludeLimit))
    ));
}

#[test]
fn results_arrive_independently_and_stale_answers_are_ignored() {
    let mut state = State::default();
    let _ = state.update(Message::InputEdited("alice@EXAMPLE.com".into()));
    let _ = state.update(Message::Check);
    assert_eq!(state.domain.as_deref(), Some("example.com"));
    let run = state.run;
    let _ = state.update(Message::Finished(run, Kind::Spf, Ok(Vec::new())));
    assert!(state.running());
    assert!(state.results[Kind::Dmarc as usize].is_none());
    let _ = state.update(Message::Finished(run, Kind::Dmarc, Ok(Vec::new())));
    let _ = state.update(Message::Finished(run, Kind::Mx, Ok(Vec::new())));
    assert!(!state.running());
    let _ = state.update(Message::InputEdited("other.test".into()));
    let _ = state.update(Message::Finished(
        run,
        Kind::Spf,
        Ok(vec![Value::Text("old result".into())]),
    ));
    assert!(state.results.iter().all(Option::is_none));
}

#[test]
fn resolver_failure_is_not_reported_as_missing_records() {
    let mut state = State::default();
    let _ = state.update(Message::InputEdited("example.com".into()));
    let _ = state.update(Message::Check);
    let _ = state.update(Message::Resolver(
        state.run,
        Err("Resolver unavailable".into()),
    ));
    assert!(!state.running());
    assert!(
        state
            .results
            .iter()
            .all(|result| matches!(result, Some(Err(_))))
    );
    let mut ui = iced_test::simulator(state.view());
    assert!(ui.find("SPF").is_ok());
    assert!(ui.find("DMARC").is_ok());
    assert!(ui.find("Not Found").is_err());
}
