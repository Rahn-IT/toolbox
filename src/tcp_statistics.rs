//! Per-connection OS diagnostics. Native calls are isolated in the platform backends.

use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

/// A listed TCP peer is open until the OS reports a terminal socket state.
pub fn is_open(state: &str) -> bool {
    !matches!(state, "Listen" | "Closed" | "TimeWait" | "DeleteTcb")
}

#[cfg(target_os = "linux")]
#[allow(
    dead_code,
    reason = "Native collectors retained for the monitoring rewrite."
)]
mod linux;
#[cfg(windows)]
#[allow(
    dead_code,
    reason = "Native collectors retained for the monitoring rewrite."
)]
mod windows;
#[cfg(target_os = "linux")]
use linux as platform;
#[cfg(windows)]
use windows as platform;

#[cfg(any(windows, target_os = "linux"))]
pub(crate) use platform::Session;

#[cfg(any(windows, target_os = "linux"))]
pub fn connections() -> Result<Vec<Connection>, Error> {
    platform::connections()
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn connections() -> Result<Vec<Connection>, Error> {
    Err(Error::Unsupported(
        "Connection listing is not supported on this platform.".into(),
    ))
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub identity: Identity,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Identity {
    Windows {
        created: i64,
        pid: u32,
    },
    Linux {
        cookie: [u32; 2],
        inode: u64,
        interface: u32,
    },
}

#[derive(Clone, Debug)]
pub struct Connection {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub state: String,
    pub pid: Option<u32>,
    pub inode: u64,
    pub key: Option<Key>,
}

#[derive(Clone, Debug)]
pub struct Sample {
    pub at: Instant,
    pub rtt: Option<Duration>,
    pub retransmitted_segments: Option<u64>,
    pub sent_acked: Option<u64>,
    pub received: Option<u64>,
    pub discontinuous: bool,
}

#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("Administrator permissions required")]
    PermissionDenied,
    #[error("{0}")]
    Unsupported(String),
    #[error("Connection closed")]
    Gone,
    #[error("Connection replaced")]
    Replaced,
    #[error("Statistics query timed out")]
    Timeout,
    #[error("Invalid OS statistics response: {0}")]
    Protocol(String),
    #[error("{0}")]
    System(String),
}
