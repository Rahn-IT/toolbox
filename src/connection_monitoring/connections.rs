use super::{Entry, Error};

#[cfg(any(target_os = "linux", test))]
mod linux;

#[cfg(windows)]
pub(super) async fn read() -> Result<Vec<Entry>, Error> {
    use std::time::Duration;

    let path = crate::quick_tools::system::executable("WindowsPowerShell/v1.0/powershell.exe")
        .map_err(Error::Read)?;
    let mut command = tokio::process::Command::new(path);
    command.args([
        "-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
        "$ErrorActionPreference = 'Stop'; [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); ConvertTo-Json -Compress -InputObject @(Get-NetTCPConnection | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, OwningProcess, @{Name='State'; Expression={$_.State.ToString()}})",
    ]).creation_flags(0x0800_0000).kill_on_drop(true);
    let output = tokio::time::timeout(Duration::from_secs(10), command.output())
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|error| Error::Read(error.to_string()))?;
    if !output.status.success() {
        return Err(Error::Read(
            String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        ));
    }
    parse_windows(&output.stdout)
}

#[cfg(target_os = "linux")]
pub(super) async fn read() -> Result<Vec<Entry>, Error> {
    let ipv4 = tokio::fs::read_to_string("/proc/net/tcp")
        .await
        .map_err(|error| Error::Read(format!("/proc/net/tcp: {error}")))?;
    let mut entries = parse_linux(&ipv4, false)?;
    match tokio::fs::read_to_string("/proc/net/tcp6").await {
        Ok(ipv6) => entries.extend(parse_linux(&ipv6, true)?),
        // The IPv6 table is absent when the kernel has IPv6 disabled.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(Error::Read(format!("/proc/net/tcp6: {error}"))),
    }
    tokio::task::spawn_blocking(move || linux::with_pids(entries, std::path::Path::new("/proc")))
        .await
        .map_err(|error| Error::Read(error.to_string()))
}

#[cfg(not(any(windows, target_os = "linux")))]
pub(super) async fn read() -> Result<Vec<Entry>, Error> {
    Err(Error::Unsupported)
}

#[cfg(any(windows, test))]
fn parse_windows(output: &[u8]) -> Result<Vec<Entry>, Error> {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Row {
        local_address: String,
        local_port: u16,
        remote_address: String,
        remote_port: u16,
        state: String,
        owning_process: Option<u32>,
    }
    fn address(host: &str, port: u16) -> Result<std::net::SocketAddr, Error> {
        let address = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        address
            .parse()
            .map_err(|_| Error::Parse("Invalid socket address".into()))
    }
    let rows: Vec<Row> =
        serde_json::from_slice(output).map_err(|error| Error::Parse(error.to_string()))?;
    let mut entries = rows
        .into_iter()
        .map(|row| {
            Ok(Entry {
                local: address(&row.local_address, row.local_port)?,
                remote: address(&row.remote_address, row.remote_port)?,
                state: row.state,
                pid: row.owning_process.filter(|pid| *pid != 0),
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    entries.sort();
    Ok(entries)
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux(output: &str, ipv6: bool) -> Result<Vec<(Entry, u64)>, Error> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    fn address(value: &str, ipv6: bool) -> Option<SocketAddr> {
        let (host, port) = value.split_once(':')?;
        let port = u16::from_str_radix(port, 16).ok()?;
        let ip = if ipv6 {
            if host.len() != 32 || !host.is_ascii() {
                return None;
            }
            let mut bytes = [0; 16];
            // /proc formats each address word in the host's native byte order.
            for (index, word) in bytes.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                word.copy_from_slice(
                    &u32::from_str_radix(&host[index * 8..index * 8 + 8], 16)
                        .ok()?
                        .to_ne_bytes(),
                );
            }
            IpAddr::V6(Ipv6Addr::from(bytes))
        } else {
            if host.len() != 8 {
                return None;
            }
            IpAddr::V4(Ipv4Addr::from(
                u32::from_str_radix(host, 16).ok()?.to_ne_bytes(),
            ))
        };
        Some(SocketAddr::new(ip, port))
    }

    let mut entries = Vec::new();
    for (index, line) in output.lines().enumerate().skip(1) {
        if line.trim().is_empty() {
            continue;
        }
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        let invalid = || Error::Parse(format!("Invalid /proc TCP entry on line {}", index + 1));
        if fields.len() < 10 {
            return Err(invalid());
        }
        let state = match fields[3] {
            "01" => "Established",
            "02" => "SynSent",
            "03" => "SynReceived",
            "04" => "FinWait1",
            "05" => "FinWait2",
            "06" => "TimeWait",
            "07" => "Closed",
            "08" => "CloseWait",
            "09" => "LastAck",
            "0A" => "Listen",
            "0B" => "Closing",
            "0C" => "SynReceived",
            _ => "Unknown",
        };
        entries.push((
            Entry {
                local: address(fields[1], ipv6).ok_or_else(invalid)?,
                remote: address(fields[2], ipv6).ok_or_else(invalid)?,
                state: state.into(),
                pid: None,
            },
            fields[9].parse().map_err(|_| invalid())?,
        ));
    }
    entries.sort();
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_json_handles_empty_lists_ipv4_and_scoped_ipv6() {
        assert!(parse_windows(b"[]").unwrap().is_empty());
        let entries = parse_windows(br#"[{"LocalAddress":"127.0.0.1","LocalPort":50000,"RemoteAddress":"127.0.0.1","RemotePort":443,"State":"Established","OwningProcess":1234},{"LocalAddress":"fe80::1%4","LocalPort":443,"RemoteAddress":"::","RemotePort":0,"State":"Listen","OwningProcess":0}]"#).unwrap();
        assert_eq!(entries[0].local.to_string(), "127.0.0.1:50000");
        assert_eq!(entries[1].local.to_string(), "[fe80::1%4]:443");
        assert_eq!(entries[0].pid, Some(1234));
        assert_eq!(entries[1].pid, None);
        assert!(parse_windows(b"bad json").is_err());
        assert!(parse_windows(br#"[{"LocalAddress":"bad","LocalPort":1,"RemoteAddress":"::","RemotePort":0,"State":"Listen"}]"#).is_err());
    }

    #[test]
    fn linux_tables_decode_native_endian_addresses_and_network_ports() {
        let host = format!("{:08X}", u32::from_ne_bytes([127, 0, 0, 1]));
        let entries = parse_linux(
            &format!("header\n 0: {host}:C350 {host}:01BB 01 0 0 0 1000 0 12345\n"),
            false,
        )
        .unwrap();
        assert_eq!(entries[0].0.local.to_string(), "127.0.0.1:50000");
        assert_eq!(entries[0].0.remote.to_string(), "127.0.0.1:443");
        assert_eq!(entries[0].0.state, "Established");
        assert_eq!(entries[0].1, 12345);
        let host: String = std::net::Ipv6Addr::LOCALHOST
            .octets()
            .as_chunks::<4>()
            .0
            .iter()
            .map(|word| format!("{:08X}", u32::from_ne_bytes(*word)))
            .collect();
        let entries = parse_linux(
            &format!("header\n 0: {host}:01BB 00000000000000000000000000000000:0000 0A 0 0 0 1000 0 67890\n"),
            true,
        )
        .unwrap();
        assert_eq!(entries[0].0.local.to_string(), "[::1]:443");
        assert_eq!(entries[0].0.state, "Listen");
        assert_eq!(entries[0].1, 67890);
        assert!(parse_linux("header\ninvalid", false).is_err());
        assert!(parse_linux("header\n0: bad bad 01", true).is_err());
    }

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
