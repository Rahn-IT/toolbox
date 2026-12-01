use std::{
    collections::{BTreeMap, BTreeSet},
    io::ErrorKind,
    net::SocketAddr,
    time::Duration,
};

use futures_util::{StreamExt, stream};
use tokio_util::sync::CancellationToken;

use super::report;

pub(super) async fn check(report: &mut report::Report, cancel: &CancellationToken) {
    check_with_updates(report, cancel, None).await;
}

pub(super) async fn check_with_updates(
    report: &mut report::Report,
    cancel: &CancellationToken,
    updates: Option<tokio::sync::mpsc::Sender<report::Probe>>,
) {
    let previous: BTreeMap<_, _> = report
        .sockets
        .drain(..)
        .map(|probe| (probe.address, probe))
        .collect();
    let hosts: BTreeSet<_> = report
        .candidates
        .iter()
        .filter_map(|candidate| {
            candidate
                .endpoint
                .as_ref()
                .map(|endpoint| endpoint.hostname().to_owned())
        })
        .collect();
    let resolutions: Vec<_> = stream::iter(hosts.into_iter().map(|host| async move {
        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => Err("Cancelled".into()),
            result = crate::dns::system_lookup(host.clone()) => result,
        };
        (host, result)
    }))
    .buffered(8)
    .collect()
    .await;
    let resolutions: BTreeMap<_, _> = resolutions.into_iter().collect();
    let mut sockets: BTreeMap<SocketAddr, BTreeSet<String>> = previous
        .iter()
        .map(|(address, probe)| (*address, probe.hosts.iter().cloned().collect()))
        .collect();
    let mut limited = false;
    for candidate in &mut report.candidates {
        let Some(endpoint) = &candidate.endpoint else {
            continue;
        };
        match resolutions.get(endpoint.hostname()) {
            Some(Ok(addresses)) => {
                for ip in addresses.iter().take(257) {
                    let socket = SocketAddr::new(*ip, endpoint.port());
                    if !sockets.contains_key(&socket) && sockets.len() >= 256 {
                        limited = true;
                        continue;
                    }
                    sockets
                        .entry(socket)
                        .or_default()
                        .insert(endpoint.hostname().to_owned());
                }
                if addresses.is_empty() {
                    candidate.notes.push("No IP addresses returned".into());
                }
                if addresses.len() > 256 {
                    limited = true;
                }
            }
            Some(Err(error)) => candidate.notes.push(format!("Address lookup: {error}")),
            None => {}
        }
    }
    if limited {
        report
            .incomplete
            .push("TCP socket limit reached (256); some addresses were not checked".into());
    }
    let previous = &previous;
    let mut probes = stream::iter(sockets.into_iter().map(|(address, hosts)| async move {
        if let Some(probe) = previous.get(&address) {
            let mut probe = probe.clone();
            for host in hosts {
                if !probe.hosts.contains(&host) {
                    probe.hosts.push(host);
                }
            }
            return probe;
        }
        let outcome = tokio::select! {
            biased;
            _ = cancel.cancelled() => report::Outcome::Failed("Cancelled".into()),
            outcome = connect(address) => outcome,
        };
        report::Probe {
            address,
            hosts: hosts.into_iter().collect(),
            outcome,
        }
    }))
    .buffer_unordered(8);
    while let Some(probe) = probes.next().await {
        if let Some(updates) = &updates {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {},
                _ = updates.send(probe.clone()) => {},
            }
        }
        report.sockets.push(probe);
    }
    report.sockets.sort_by_key(|probe| probe.address);
}

async fn connect(address: SocketAddr) -> report::Outcome {
    match tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect(address),
    )
    .await
    {
        Ok(Ok(stream)) => {
            drop(stream);
            report::Outcome::Connected
        }
        Ok(Err(error)) if error.kind() == ErrorKind::ConnectionRefused => report::Outcome::Refused,
        Ok(Err(error)) if error.kind() == ErrorKind::TimedOut => report::Outcome::TimedOut,
        Ok(Err(error)) => report::Outcome::Failed(error.to_string()),
        Err(_) => report::Outcome::TimedOut,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn streaming_probe_delivers_each_unique_socket_without_batching_until_end() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let other = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let other_address = other.local_addr().unwrap();
        let mut report = report::Report::default();
        for address in [address, address, other_address] {
            let mut candidate = report::Candidate::new(report::Service::Imap);
            candidate.endpoint = report::Endpoint::host("127.0.0.1", address.port()).ok();
            report.candidates.push(candidate);
        }
        // Capacity one verifies that consumers can receive a completion while
        // the checking future is still being polled, with no detached worker.
        let (updates, mut receiver) = tokio::sync::mpsc::channel(1);
        let cancel = CancellationToken::new();
        let complete = std::sync::atomic::AtomicBool::new(false);
        let work = async {
            check_with_updates(&mut report, &cancel, Some(updates)).await;
            complete.store(true, std::sync::atomic::Ordering::SeqCst);
        };
        let read = async {
            let probe = tokio::time::timeout(Duration::from_secs(2), receiver.recv())
                .await
                .unwrap()
                .unwrap();
            assert!([address, other_address].contains(&probe.address));
            assert_eq!(probe.outcome, report::Outcome::Connected);
            assert!(
                !complete.load(std::sync::atomic::Ordering::SeqCst),
                "first probe must be published before the batch completes"
            );
            let second = receiver.recv().await.unwrap();
            assert_ne!(probe.address, second.address);
            assert!(
                receiver.recv().await.is_none(),
                "duplicate declarations must share one probe"
            );
        };
        tokio::join!(work, read);
        assert_eq!(report.sockets.len(), 2);
    }

    #[tokio::test]
    async fn connect_closes_without_application_bytes() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let observer = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut byte = [0; 1];
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(1), socket.read(&mut byte))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
        });
        assert_eq!(connect(address).await, report::Outcome::Connected);
        observer.await.unwrap();
    }

    #[tokio::test]
    async fn refused_is_distinguished() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        assert_eq!(connect(address).await, report::Outcome::Refused);
    }

    #[tokio::test]
    async fn repeated_declarations_and_retries_reuse_socket_probe() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut report = report::Report::default();
        for source in 1..=3 {
            let mut candidate = report::Candidate::new(report::Service::Imap);
            candidate.source = source;
            candidate.endpoint = Some(report::Endpoint::host("localhost", port).unwrap());
            report.candidates.push(candidate);
        }
        let cancel = CancellationToken::new();
        check(&mut report, &cancel).await;
        let (_socket, _) = tokio::time::timeout(Duration::from_secs(1), listener.accept())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(report.candidates.len(), 3);
        assert_eq!(
            report
                .sockets
                .iter()
                .filter(|probe| probe.address.is_ipv4())
                .count(),
            1
        );
        check(&mut report, &cancel).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err()
        );
    }
}
