//! Preferences among observed configurations, not installed-client profiles.
//!
//! Source rules: Thunderbird autoconfig wiki + readFromXML.sys.mjs;
//! eM Client's official "How does Autodiscover work?" FAQ;
//! Microsoft's "Outlook 2016 implementation of Autodiscover" (classic POX).
//! Local overrides, SCP, provider databases and cloud setup are not observed.

use std::collections::{BTreeMap, BTreeSet};

use super::{input, report};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Client {
    Outlook,
    Outlook365,
    EmClient,
    Thunderbird,
}

#[derive(Default)]
pub(super) struct Choices(BTreeMap<u64, Vec<&'static str>>);

impl Choices {
    pub(super) fn new(report: &report::Report, target: Option<&input::Target>) -> Self {
        let Some(target) = target else {
            return Self::default();
        };
        let mut choices = Self::default();
        for client in [
            Client::Outlook,
            Client::Outlook365,
            Client::EmClient,
            Client::Thunderbird,
        ] {
            let eligible: Vec<_> = report
                .sources
                .iter()
                .filter_map(|source| {
                    let rank = source_rank(client, source, report, target.domain())?;
                    if source.status != report::Status::Found {
                        return None;
                    }
                    let candidates: Vec<_> = report
                        .candidates
                        .iter()
                        .filter(|candidate| {
                            candidate.source == source.id && supported(client, candidate)
                        })
                        .collect();
                    let incoming = candidates.iter().any(|candidate| {
                        matches!(
                            candidate.service,
                            report::Service::Imap | report::Service::Pop3 | report::Service::Ews
                        )
                    });
                    let smtp = candidates
                        .iter()
                        .any(|candidate| candidate.service == report::Service::Smtp);
                    if candidates.is_empty()
                        || (matches!(client, Client::Outlook | Client::Thunderbird)
                            && (!incoming || !smtp))
                    {
                        return None;
                    }
                    Some((source, rank, candidates))
                })
                .collect();
            let Some(best) = eligible.iter().map(|(_, rank, _)| *rank).min() else {
                continue;
            };
            if report.sources.iter().any(|source| {
                matches!(
                    source.status,
                    report::Status::Checking
                        | report::Status::NeedsEmail
                        | report::Status::NeedsPassword
                        | report::Status::AwaitingApproval
                        | report::Status::UnsupportedAuth(_)
                ) && source_rank(client, source, report, target.domain())
                    .is_some_and(|rank| rank < best)
            }) {
                continue;
            }
            let mut winners: Vec<_> = eligible
                .into_iter()
                .filter(|(_, rank, _)| *rank == best)
                .collect();
            winners.sort_by_key(|(source, _, _)| source.id);
            let mut routes = BTreeSet::new();
            winners.retain(|(source, _, _)| routes.insert(origin(source).to_owned()));
            let pool = client == Client::EmClient && best.0 == 0 && winners.len() > 1;
            if !pool {
                winners.truncate(1);
            }
            let label = match (client, pool) {
                (Client::Outlook, _) => "Outlook (POX)",
                (Client::Outlook365, _) => "Outlook (Microsoft 365)",
                (Client::EmClient, true) => "eM Client (SRV pool)",
                (Client::EmClient, false) => "eM Client",
                (Client::Thunderbird, _) => "Thunderbird",
            };
            for (source, rank, candidates) in winners {
                let follows_srv = matches!(client, Client::EmClient) && rank.0 == 0
                    || matches!(client, Client::Outlook) && rank.0 == 3;
                if follows_srv {
                    let url = reqwest::Url::parse(origin(source)).expect("ranked discovery URL");
                    for candidate in report.candidates.iter().filter(|candidate| {
                        matches!(&candidate.service, report::Service::Other(name) if name.eq_ignore_ascii_case("Autodiscover"))
                            && report.sources.iter().any(|source| source.id == candidate.source && source.kind == report::Kind::Srv)
                            && candidate.endpoint.as_ref().is_some_and(|endpoint| Some(endpoint.hostname()) == url.host_str() && Some(endpoint.port()) == url.port_or_known_default())
                            && candidate.priority.unwrap_or(0) == rank.1
                    }) {
                        let labels = choices.0.entry(candidate.id).or_default();
                        if !labels.contains(&label) {
                            labels.push(label);
                        }
                    }
                }
                let incoming = candidates
                    .iter()
                    .copied()
                    .filter(|candidate| {
                        matches!(
                            candidate.service,
                            report::Service::Imap | report::Service::Pop3 | report::Service::Ews
                        )
                    })
                    .min_by_key(|candidate| match (client, &candidate.service) {
                        (Client::Thunderbird, _) => 0,
                        (_, report::Service::Ews) => 0,
                        (_, report::Service::Imap) => 1,
                        _ => 2,
                    });
                if let Some(incoming) = incoming {
                    choices.0.entry(incoming.id).or_default().push(label);
                    if incoming.service == report::Service::Ews {
                        continue;
                    }
                }
                for service in [
                    report::Service::Smtp,
                    report::Service::CalDav,
                    report::Service::CardDav,
                ] {
                    if let Some(candidate) = candidates
                        .iter()
                        .find(|candidate| candidate.service == service)
                    {
                        choices.0.entry(candidate.id).or_default().push(label);
                    }
                }
            }
        }
        choices
    }

    pub(super) fn labels(&self, candidate: u64) -> impl Iterator<Item = &'static str> + '_ {
        self.0.get(&candidate).into_iter().flatten().copied()
    }
}

fn supported(client: Client, candidate: &report::Candidate) -> bool {
    if candidate.endpoint.is_none() || candidate.declaration == report::Declaration::Guess {
        return false;
    }
    match (client, &candidate.service) {
        (
            Client::Thunderbird,
            report::Service::Imap | report::Service::Pop3 | report::Service::Smtp,
        ) => {
            let socket = candidate
                .socket_types
                .iter()
                .any(|mode| matches!(mode.as_str(), "SSL" | "STARTTLS" | "plain"));
            let auth = candidate.authentication.iter().any(|mode| {
                matches!(
                    mode.as_str(),
                    "password-cleartext"
                        | "password-encrypted"
                        | "plain"
                        | "secure"
                        | "GSSAPI"
                        | "NTLM"
                        | "OAuth2"
                        | "none"
                        | "client-IP-address"
                        | "smtp-after-pop"
                )
            });
            socket && auth && candidate.username.is_some()
        }
        (
            Client::EmClient,
            report::Service::Imap
            | report::Service::Pop3
            | report::Service::Smtp
            | report::Service::CalDav
            | report::Service::CardDav,
        ) => true,
        (Client::EmClient, report::Service::Ews) => {
            !candidate.notes.iter().any(|note| note.ends_with("/ ASUrl"))
        }
        (
            Client::Outlook,
            report::Service::Imap | report::Service::Pop3 | report::Service::Smtp,
        ) => true,
        (Client::Outlook365, report::Service::Ews) => candidate.notes.iter().any(|note| {
            matches!(
                note.as_str(),
                "Server location: Exchange Online" | "Server location: ExchangeOnline"
            )
        }),
        _ => false,
    }
}

fn origin(source: &report::Source) -> &str {
    source
        .redirects
        .first()
        .map_or(source.location.as_str(), |redirect| redirect.from.as_str())
}

fn source_rank(
    client: Client,
    source: &report::Source,
    report: &report::Report,
    domain: &str,
) -> Option<(u8, u16)> {
    let url = reqwest::Url::parse(origin(source)).ok()?;
    if source.kind == report::Kind::Microsoft365 {
        return match client {
            Client::EmClient => Some((1, 0)),
            Client::Outlook365 => Some((0, 0)),
            _ => None,
        };
    }
    if client == Client::Outlook365 {
        return None;
    }
    if client == Client::Thunderbird {
        return match source.kind {
            report::Kind::Autoconfig => Some((
                (if url.scheme() == "https" { 0 } else { 2 })
                    + u8::from(url.path().starts_with("/.well-known/")),
                0,
            )),
            report::Kind::IspDb => Some((4, 0)),
            _ => None,
        };
    }
    if source.kind != report::Kind::Autodiscover
        || source.service == Some(report::Service::ActiveSync)
    {
        return None;
    }
    let srv_priority = report.candidates.iter().filter(|candidate| {
        matches!(&candidate.service, report::Service::Other(name) if name.eq_ignore_ascii_case("Autodiscover"))
            && report.sources.iter().any(|source| source.id == candidate.source && source.kind == report::Kind::Srv)
            && candidate.endpoint.as_ref().is_some_and(|endpoint| Some(endpoint.hostname()) == url.host_str() && Some(endpoint.port()) == url.port_or_known_default())
    }).map(|candidate| candidate.priority.unwrap_or(0)).min();
    let root = url.host_str() == Some(domain);
    let alias = url.host_str() == Some(format!("autodiscover.{domain}").as_str());
    match client {
        Client::EmClient if srv_priority.is_some() => Some((0, srv_priority.unwrap_or(0))),
        Client::EmClient if root && url.scheme() == "https" => Some((2, 0)),
        Client::EmClient if alias && url.scheme() == "https" => Some((3, 0)),
        Client::EmClient if url.scheme() == "http" => Some((4, 0)),
        Client::Outlook if root && url.scheme() == "https" => Some((0, 0)),
        Client::Outlook if alias && url.scheme() == "https" => Some((1, 0)),
        Client::Outlook if url.scheme() == "http" => Some((2, 0)),
        Client::Outlook if srv_priority.is_some() => Some((3, srv_priority.unwrap_or(0))),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (report::Report, input::Target) {
        let target = input::Target::parse("alice@example.com").unwrap();
        let mut report = report::Report::default();
        for (id, kind, url) in [
            (
                1,
                report::Kind::Autodiscover,
                "https://example.com/autodiscover/autodiscover.xml",
            ),
            (
                2,
                report::Kind::Autodiscover,
                "https://autodiscover.example.com/autodiscover/autodiscover.xml",
            ),
            (
                3,
                report::Kind::Autodiscover,
                "https://srv.example.com/autodiscover/autodiscover.xml",
            ),
            (
                4,
                report::Kind::Autoconfig,
                "https://autoconfig.example.com/mail/config-v1.1.xml",
            ),
            (
                5,
                report::Kind::IspDb,
                "https://autoconfig.thunderbird.net/v1.1/example.com",
            ),
        ] {
            report.sources.push(report::Source {
                id,
                name: "Discovery".into(),
                location: url.into(),
                kind,
                service: None,
                status: report::Status::Found,
                details: vec![],
                redirects: vec![],
            });
            for (offset, service, port) in [
                (0, report::Service::Imap, 993),
                (1, report::Service::Smtp, 465),
                (2, report::Service::CalDav, 443),
                (3, report::Service::CardDav, 443),
                (4, report::Service::Pop3, 995),
            ] {
                let mut candidate = report::Candidate::new(service);
                candidate.id = id * 100 + offset;
                candidate.source = id;
                candidate.endpoint = report::Endpoint::host("mail.example.com", port).ok();
                candidate.socket_types.push("SSL".into());
                candidate.authentication.push("password-cleartext".into());
                candidate.username = Some("alice@example.com".into());
                report.candidates.push(candidate);
            }
        }
        report.sources.push(report::Source {
            id: 10,
            name: "DNS SRV".into(),
            location: "_autodiscover._tcp.example.com.".into(),
            kind: report::Kind::Srv,
            service: None,
            status: report::Status::Found,
            details: vec![],
            redirects: vec![],
        });
        let mut srv = report::Candidate::new(report::Service::Other("Autodiscover".into()));
        srv.id = 10;
        srv.source = 10;
        srv.endpoint = report::Endpoint::host("srv.example.com", 443).ok();
        srv.priority = Some(0);
        srv.weight = Some(100);
        report.candidates.push(srv);
        (report, target)
    }

    #[test]
    fn clients_prefer_their_own_sources_without_using_tcp_results() {
        let (report, target) = fixture();
        let choices = Choices::new(&report, Some(&target));
        assert_eq!(choices.labels(100).collect::<Vec<_>>(), ["Outlook (POX)"]);
        assert_eq!(choices.labels(101).collect::<Vec<_>>(), ["Outlook (POX)"]);
        for id in [300, 301, 302, 303] {
            assert_eq!(choices.labels(id).collect::<Vec<_>>(), ["eM Client"]);
        }
        assert_eq!(choices.labels(10).collect::<Vec<_>>(), ["eM Client"]);
        for id in [400, 401] {
            assert_eq!(choices.labels(id).collect::<Vec<_>>(), ["Thunderbird"]);
        }
        for id in [104, 200, 304, 402, 403, 404, 500] {
            assert!(choices.labels(id).next().is_none());
        }
    }

    #[test]
    fn outlook_tags_the_srv_route_only_when_direct_discovery_fails() {
        let (mut report, target) = fixture();
        for source in report
            .sources
            .iter_mut()
            .filter(|source| matches!(source.id, 1 | 2))
        {
            source.status = report::Status::Absent;
        }
        let choices = Choices::new(&report, Some(&target));
        assert_eq!(
            choices.labels(10).collect::<Vec<_>>(),
            ["Outlook (POX)", "eM Client"]
        );
        assert_eq!(
            choices.labels(300).collect::<Vec<_>>(),
            ["Outlook (POX)", "eM Client"]
        );
    }

    #[test]
    fn thunderbird_preserves_xml_order_and_skips_invalid_primary_configs() {
        let (mut report, target) = fixture();
        let pop = report
            .candidates
            .iter()
            .position(|candidate| candidate.id == 404)
            .unwrap();
        let imap = report
            .candidates
            .iter()
            .position(|candidate| candidate.id == 400)
            .unwrap();
        report.candidates.swap(pop, imap);
        let choices = Choices::new(&report, Some(&target));
        assert_eq!(choices.labels(404).collect::<Vec<_>>(), ["Thunderbird"]);
        assert!(choices.labels(400).next().is_none());
        for candidate in report
            .candidates
            .iter_mut()
            .filter(|candidate| candidate.source == 4)
        {
            candidate.endpoint = None;
        }
        let choices = Choices::new(&report, Some(&target));
        assert_eq!(choices.labels(500).collect::<Vec<_>>(), ["Thunderbird"]);
    }

    #[test]
    fn an_unanswered_preferred_source_blocks_a_lower_priority_prediction() {
        let (mut report, target) = fixture();
        report
            .sources
            .iter_mut()
            .find(|source| source.id == 3)
            .unwrap()
            .status = report::Status::NeedsPassword;
        let choices = Choices::new(&report, Some(&target));
        assert!(
            !choices
                .0
                .values()
                .flatten()
                .any(|label| *label == "eM Client")
        );
        assert_eq!(choices.labels(100).collect::<Vec<_>>(), ["Outlook (POX)"]);
    }

    #[test]
    fn microsoft_365_is_between_srv_and_guessed_autodiscover_for_em_client() {
        let (mut report, target) = fixture();
        report.sources.push(report::Source { id: 20, name: "Microsoft 365".into(), location: "https://outlook.office365.com/autodiscover/autodiscover.json/v1.0/alice@example.com?Protocol=EWS".into(), kind: report::Kind::Microsoft365, service: Some(report::Service::Ews), status: report::Status::Found, details: vec![], redirects: vec![] });
        let mut candidate = report::Candidate::new(report::Service::Ews);
        candidate.id = 2000;
        candidate.source = 20;
        candidate.endpoint = report::Endpoint::url(
            reqwest::Url::parse("https://outlook.office365.com/EWS/Exchange.asmx").unwrap(),
        )
        .ok();
        candidate
            .notes
            .push("Server location: ExchangeOnline".into());
        report.candidates.push(candidate);
        let choices = Choices::new(&report, Some(&target));
        assert_eq!(
            choices.labels(2000).collect::<Vec<_>>(),
            ["Outlook (Microsoft 365)"]
        );
        assert_eq!(choices.labels(300).collect::<Vec<_>>(), ["eM Client"]);
        report
            .sources
            .iter_mut()
            .find(|source| source.id == 3)
            .unwrap()
            .status = report::Status::Absent;
        let choices = Choices::new(&report, Some(&target));
        assert_eq!(
            choices.labels(2000).collect::<Vec<_>>(),
            ["Outlook (Microsoft 365)", "eM Client"]
        );
        assert!(!choices.labels(100).any(|label| label == "eM Client"));
    }

    #[test]
    fn equal_priority_srv_targets_are_a_pool_not_a_deterministic_host() {
        let (mut report, target) = fixture();
        let mut source = report
            .sources
            .iter()
            .find(|source| source.id == 3)
            .unwrap()
            .clone();
        source.id = 6;
        source.location = "https://other.example.com/autodiscover/autodiscover.xml".into();
        report.sources.push(source);
        let additional: Vec<_> = report
            .candidates
            .iter()
            .filter(|candidate| candidate.source == 3)
            .cloned()
            .map(|mut candidate| {
                candidate.id += 300;
                candidate.source = 6;
                candidate
            })
            .collect();
        report.candidates.extend(additional);
        let mut srv = report
            .candidates
            .iter()
            .find(|candidate| candidate.id == 10)
            .unwrap()
            .clone();
        srv.id = 11;
        srv.endpoint = report::Endpoint::host("other.example.com", 443).ok();
        report.candidates.push(srv);
        let choices = Choices::new(&report, Some(&target));
        for id in [300, 600] {
            assert_eq!(
                choices.labels(id).collect::<Vec<_>>(),
                ["eM Client (SRV pool)"]
            );
        }
        for id in [10, 11] {
            assert_eq!(
                choices.labels(id).collect::<Vec<_>>(),
                ["eM Client (SRV pool)"]
            );
        }
    }
}
