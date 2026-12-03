use super::{Entry, Error};

#[cfg(any(target_os = "linux", test))]
mod linux;

#[cfg(any(windows, target_os = "linux"))]
pub(super) async fn read() -> Result<Vec<Entry>, Error> {
    let connections = tokio::task::spawn_blocking(crate::tcp_statistics::connections)
        .await
        .map_err(|error| Error::Read(error.to_string()))?
        .map_err(|error| Error::Read(error.to_string()))?;
    enrich(connections).await
}

pub(super) async fn enrich(
    connections: Vec<crate::tcp_statistics::Connection>,
) -> Result<Vec<Entry>, Error> {
    tokio::task::spawn_blocking(move || {
        let entries = connections
            .into_iter()
            .map(|connection| {
                let entry = Entry {
                    local: connection.local,
                    remote: connection.remote,
                    state: connection.state,
                    pid: connection.pid,
                    key: connection.key,
                };
                (entry, connection.inode)
            })
            .collect::<Vec<_>>();
        #[cfg(target_os = "linux")]
        let mut entries = linux::with_pids(entries, std::path::Path::new("/proc"));
        #[cfg(not(target_os = "linux"))]
        let mut entries = entries
            .into_iter()
            .map(|(entry, _)| entry)
            .collect::<Vec<_>>();
        entries.sort();
        entries
    })
    .await
    .map_err(|error| Error::Read(error.to_string()))
}

#[cfg(not(any(windows, target_os = "linux")))]
pub(super) async fn read() -> Result<Vec<Entry>, Error> {
    Err(Error::Unsupported)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(any(windows, target_os = "linux"))]
    #[tokio::test]
    async fn lists_both_ends_of_a_live_tcp_connection() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let server_address = listener.local_addr().unwrap();
        let client = std::net::TcpStream::connect(server_address).unwrap();
        let (server, _) = listener.accept().unwrap();
        let client_address = client.local_addr().unwrap();
        let entries = read().await.unwrap();
        assert!(entries.iter().any(|entry| entry.local == client_address
            && entry.remote == server_address
            && entry.pid == Some(std::process::id())
            && entry.state == "Established"));
        assert!(entries.iter().any(|entry| entry.local == server_address
            && entry.remote == client_address
            && entry.pid == Some(std::process::id())
            && entry.state == "Established"));
        drop((client, server, listener));
    }
}
