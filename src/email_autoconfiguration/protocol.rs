use std::fmt;

use super::report::Service;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Selection {
    #[default]
    All,
    Smtp,
    Imap,
    Pop3,
    CalDav,
    CardDav,
    ActiveSync,
    Ews,
    Other,
}

impl Selection {
    pub(super) const ALL: [Self; 9] = [
        Self::All,
        Self::Smtp,
        Self::Imap,
        Self::Pop3,
        Self::CalDav,
        Self::CardDav,
        Self::ActiveSync,
        Self::Ews,
        Self::Other,
    ];

    pub(super) fn matches(self, service: &Service) -> bool {
        match (self, service) {
            (Self::All, _)
            | (Self::Smtp, Service::Smtp)
            | (Self::Imap, Service::Imap)
            | (Self::Pop3, Service::Pop3)
            | (Self::CalDav, Service::CalDav)
            | (Self::CardDav, Service::CardDav)
            | (Self::ActiveSync, Service::ActiveSync)
            | (Self::Ews, Service::Ews) => true,
            (Self::Other, Service::Other(name)) => !name.eq_ignore_ascii_case("Autodiscover"),
            _ => false,
        }
    }
}

impl fmt::Display for Selection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::All => "All",
            Self::Smtp => "SMTP",
            Self::Imap => "IMAP",
            Self::Pop3 => "POP3",
            Self::CalDav => "CalDAV",
            Self::CardDav => "CardDAV",
            Self::ActiveSync => "ActiveSync",
            Self::Ews => "EWS",
            Self::Other => "Other",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::email_autoconfiguration::{Message, State};

    #[test]
    fn defaults_to_all_and_matches_named_services_without_transport_variants() {
        assert_eq!(Selection::default(), Selection::All);
        let services = [
            Service::Smtp,
            Service::Imap,
            Service::Pop3,
            Service::CalDav,
            Service::CardDav,
            Service::ActiveSync,
            Service::Ews,
            Service::Other("unknown".into()),
        ];
        for (index, service) in services.iter().enumerate() {
            assert!(Selection::All.matches(service));
            for (selection_index, selection) in Selection::ALL.iter().skip(1).enumerate() {
                assert_eq!(selection.matches(service), index == selection_index);
            }
        }
        assert!(!Selection::Other.matches(&Service::Other("Autodiscover".into())));
        assert!(Selection::All.matches(&Service::Other("Autodiscover".into())));
    }

    #[test]
    fn changing_selection_preserves_live_run_credentials_and_retained_results() {
        let mut state = State::screenshot_fixture(false);
        state.running = true;
        state.run = 42;
        state.approved_domains.push("example.com".into());
        state.secret.set("test-password".into());
        let sources = state.report.as_ref().unwrap().sources.len();
        let pending = state.pending.len();
        let _ = state.update(Message::ProtocolSelected(Selection::Imap));
        assert_eq!(state.protocol, Selection::Imap);
        assert_eq!(state.run, 42);
        assert!(state.running);
        assert_eq!(state.report.as_ref().unwrap().sources.len(), sources);
        assert_eq!(state.pending.len(), pending);
        assert_eq!(state.approved_domains, ["example.com"]);
        assert_eq!(state.secret.as_str(), "test-password");
        assert!(!state.cancel_token.is_cancelled());
        state.running = false;
        let _ = state.update(Message::InputEdited("alice@other.test".into()));
        assert_eq!(state.protocol, Selection::Imap);
    }
}
