use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::{LazyLock, Mutex},
    time::{Duration, Instant, SystemTime},
};

use iced::task::{Sipper, sipper};
use tokio::{io::AsyncReadExt, net::TcpSocket};
use tokio_util::sync::CancellationToken;

use crate::network_scanner::ping;

pub(super) fn echoes(
    remote: SocketAddr,
    cancel: CancellationToken,
) -> impl Sipper<(), (SystemTime, ping::Outcome)> {
    sipper(move |mut out| async move {
        let runner = match ping::prepare().await {
            Ok(runner) => runner,
            Err(error) => {
                out.send((SystemTime::now(), ping::Outcome::Failed(error)))
                    .await;
                return;
            }
        };
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        let scope = match remote {
            SocketAddr::V6(v6) => v6.scope_id(),
            _ => 0,
        };
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return,
                _ = tick.tick() => {}
            }
            let result = tokio::select! {
                _ = cancel.cancelled() => return,
                result = runner.echo_scoped(None, remote.ip(),scope) => result,
            };
            out.send((SystemTime::now(), result)).await;
        }
    })
}

// Keep a short grace period for socket snapshots already queued for the GUI.
type ProbePorts = HashMap<(SocketAddr, u16), Option<Instant>>;
static PORTS: LazyLock<Mutex<ProbePorts>> = LazyLock::new(Mutex::default);

struct Reservation(SocketAddr, u16);

impl Drop for Reservation {
    fn drop(&mut self) {
        PORTS
            .lock()
            .unwrap()
            .insert((self.0, self.1), Some(Instant::now()));
    }
}

pub(super) fn exclude_probes(connections: &mut Vec<crate::tcp_statistics::Connection>) {
    let mut ports = PORTS.lock().unwrap();
    ports.retain(|_, closed| closed.is_none_or(|t| t.elapsed() < Duration::from_secs(8)));
    connections.retain(|c| !ports.contains_key(&(c.remote, c.local.port())));
}

async fn connect(
    remote: SocketAddr,
    held: bool,
) -> io::Result<(tokio::net::TcpStream, Reservation)> {
    let (socket, any) = if remote.is_ipv4() {
        (TcpSocket::new_v4()?, IpAddr::from([0, 0, 0, 0]))
    } else {
        (TcpSocket::new_v6()?, IpAddr::from([0u16; 8]))
    };
    socket.set_keepalive(held)?;
    socket.bind(SocketAddr::new(any, 0))?;
    let port = socket.local_addr()?.port();
    PORTS.lock().unwrap().insert((remote, port), None);
    let reservation = Reservation(remote, port);
    let stream = tokio::time::timeout(Duration::from_secs(3), socket.connect(remote)).await??;
    Ok((stream, reservation))
}

pub(super) async fn handshake(remote: SocketAddr, cancel: CancellationToken) -> Option<String> {
    let start = Instant::now();
    tokio::select! {
        _ = cancel.cancelled() => None,
        result = connect(remote, false) => Some(match result {
            Ok(_) => format!("Connected · {} ms", start.elapsed().as_millis()),
            Err(e) => e.to_string(),
        })
    }
}

#[derive(Clone, Debug)]
pub enum HeldStatus {
    Open,
    Closed,
    Error(String),
}

impl std::fmt::Display for HeldStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Open => "Open · OS keepalive",
            Self::Closed => "Closed by peer",
            Self::Error(error) => error,
        })
    }
}

pub(super) fn hold(remote: SocketAddr, cancel: CancellationToken) -> impl Sipper<(), HeldStatus> {
    sipper(move |mut out| async move {
        let work = async {
            let (mut stream, _port) = connect(remote, true).await?;
            out.send(HeldStatus::Open).await;
            let mut buf = [0; 1024];
            while stream.read(&mut buf).await? != 0 {}
            io::Result::Ok(())
        };
        tokio::select! {
            _ = cancel.cancelled() => (),
            result = work => out.send(match result {
                Ok(()) => HeldStatus::Closed,
                Err(e) => HeldStatus::Error(e.to_string()),
            }).await,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn held_probe_is_excluded_and_reports_peer_eof() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote = listener.local_addr().unwrap();
        let mut held = hold(remote, CancellationToken::new()).pin();
        assert!(matches!(held.sip().await, Some(HeldStatus::Open)));
        let (peer, local) = listener.accept().await.unwrap();
        let mut rows = vec![crate::tcp_statistics::Connection {
            local,
            remote,
            state: "Established".into(),
            pid: None,
            inode: 0,
            key: None,
        }];
        exclude_probes(&mut rows);
        assert!(rows.is_empty());
        drop(peer);
        assert!(matches!(held.sip().await, Some(HeldStatus::Closed)));
        assert!(held.sip().await.is_none());
    }

    #[tokio::test]
    async fn cancelling_held_probe_closes_socket_and_handshake_uses_another_connection() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote = listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let mut held = hold(remote, cancel.clone()).pin();
        assert!(matches!(held.sip().await, Some(HeldStatus::Open)));
        let (mut peer, first) = listener.accept().await.unwrap();
        assert!(
            handshake(remote, cancel.clone())
                .await
                .unwrap()
                .starts_with("Connected")
        );
        let (_, second) = listener.accept().await.unwrap();
        assert_ne!(first, second);
        cancel.cancel();
        assert!(held.sip().await.is_none());
        assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
    }
}
