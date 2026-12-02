//! Owned discovery evidence; never stores credentials or raw response bodies.

use std::{fmt, net::SocketAddr};

#[derive(Clone, Debug, Default)]
pub(crate) struct Report {
    pub sources: Vec<Source>,
    pub candidates: Vec<Candidate>,
    pub sockets: Vec<Probe>,
    pub incomplete: Vec<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct Source {
    pub id: u64,
    pub name: String,
    pub location: String,
    pub kind: Kind,
    pub service: Option<Service>,
    pub status: Status,
    pub details: Vec<String>,
    pub redirects: Vec<Redirect>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Kind {
    Srv,
    Autoconfig,
    IspDb,
    Autodiscover,
    Microsoft365,
    Dav,
    Guess,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Status {
    Checking,
    Found,
    Absent,
    Disabled,
    Failed(String),
    Malformed(String),
    NeedsEmail,
    NeedsPassword,
    AwaitingApproval,
    UnsupportedAuth(String),
    AccessDenied,
    CredentialsRejected,
    Cancelled,
    Limited(String),
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Checking => f.write_str("Checking"),
            Self::Found => f.write_str("Found"),
            Self::Absent => f.write_str("Not found"),
            Self::Disabled => f.write_str("Service explicitly unavailable"),
            Self::Failed(reason) => write!(f, "Failed — {reason}"),
            Self::Malformed(reason) => write!(f, "Malformed — {reason}"),
            Self::NeedsEmail => f.write_str("Skipped — email address required"),
            Self::NeedsPassword => f.write_str("Skipped — password not supplied"),
            Self::AwaitingApproval => f.write_str("Awaiting approval"),
            Self::UnsupportedAuth(method) => write!(f, "Unsupported authentication — {method}"),
            Self::AccessDenied => f.write_str("Access denied"),
            Self::CredentialsRejected => f.write_str("Credentials rejected"),
            Self::Cancelled => f.write_str("Cancelled"),
            Self::Limited(reason) => write!(f, "Incomplete — {reason}"),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Redirect {
    pub from: String,
    pub to: String,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Service {
    Smtp,
    Imap,
    Pop3,
    CalDav,
    CardDav,
    ActiveSync,
    Ews,
    Other(String),
}

impl Service {
    pub(crate) fn parse(value: &str) -> Self {
        match value.to_ascii_lowercase().as_str() {
            "smtp" | "submission" | "submissions" => Self::Smtp,
            "imap" | "imaps" => Self::Imap,
            "pop3" | "pop" | "pop3s" => Self::Pop3,
            "caldav" | "caldavs" => Self::CalDav,
            "carddav" | "carddavs" => Self::CardDav,
            "mobilesync" | "activesync" => Self::ActiveSync,
            "ews" => Self::Ews,
            _ => Self::Other(value.chars().take(128).collect()),
        }
    }
}

impl fmt::Display for Service {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Smtp => "SMTP submission",
            Self::Imap => "IMAP",
            Self::Pop3 => "POP3",
            Self::CalDav => "CalDAV",
            Self::CardDav => "CardDAV",
            Self::ActiveSync => "ActiveSync",
            Self::Ews => "EWS",
            Self::Other(value) => value,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Declaration {
    Published,
    Guess,
    Metadata,
}

#[derive(Clone, Debug)]
pub(crate) struct Candidate {
    pub id: u64,
    pub source: u64,
    pub service: Service,
    pub endpoint: Option<Endpoint>,
    pub socket_types: Vec<String>,
    pub authentication: Vec<String>,
    pub username: Option<String>,
    pub priority: Option<u16>,
    pub weight: Option<u16>,
    pub notes: Vec<String>,
    pub declaration: Declaration,
}

impl Candidate {
    pub(crate) fn new(service: Service) -> Self {
        Self {
            id: 0,
            source: 0,
            service,
            endpoint: None,
            socket_types: Vec::new(),
            authentication: Vec::new(),
            username: None,
            priority: None,
            weight: None,
            notes: Vec::new(),
            declaration: Declaration::Published,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Endpoint {
    host: String,
    port: u16,
    url: Option<reqwest::Url>,
}

#[derive(Clone, Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error("Invalid endpoint hostname or port")]
    Endpoint,
    #[error("Endpoint must be an HTTP(S) URL without user information or a fragment")]
    Url,
}

impl Endpoint {
    pub(crate) fn host(host: &str, port: u16) -> Result<Self, Error> {
        if port == 0 {
            return Err(Error::Endpoint);
        }
        let literal = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host);
        let host = match literal.parse::<std::net::IpAddr>() {
            Ok(address) => address.to_string(),
            Err(_) => super::input::domain_name(host).map_err(|_| Error::Endpoint)?,
        };
        Ok(Self {
            host,
            port,
            url: None,
        })
    }

    pub(crate) fn url(url: reqwest::Url) -> Result<Self, Error> {
        if !matches!(url.scheme(), "http" | "https")
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
        {
            return Err(Error::Url);
        }
        let host = url.host_str().ok_or(Error::Url)?;
        let port = url
            .port_or_known_default()
            .filter(|port| *port != 0)
            .ok_or(Error::Url)?;
        let mut endpoint = Self::host(host, port)?;
        endpoint.url = Some(url);
        Ok(endpoint)
    }

    pub(crate) fn hostname(&self) -> &str {
        &self.host
    }
    pub(crate) fn port(&self) -> u16 {
        self.port
    }
    pub(crate) fn address_url(&self) -> Option<&reqwest::Url> {
        self.url.as_ref()
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.url {
            Some(url) => fmt::Display::fmt(url, f),
            None if self.host.contains(':') => write!(f, "[{}]:{}", self.host, self.port),
            None => write!(f, "{}:{}", self.host, self.port),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Probe {
    pub(crate) address: SocketAddr,
    pub(crate) hosts: Vec<String>,
    pub(crate) outcome: Outcome,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Connected,
    Refused,
    TimedOut,
    Failed(String),
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connected => f.write_str("TCP connected"),
            Self::Refused => f.write_str("Connection refused"),
            Self::TimedOut => f.write_str("Timed out"),
            Self::Failed(error) => f.write_str(error),
        }
    }
}
