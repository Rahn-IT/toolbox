use super::*;

fn ipv4() -> Row {
    Row::V4(MIB_TCPROW_OWNER_MODULE {
        dwLocalAddr: u32::from_ne_bytes([127, 0, 0, 1]),
        dwRemoteAddr: u32::from_ne_bytes([192, 0, 2, 1]),
        dwLocalPort: u32::from(5353_u16.to_be()),
        dwRemotePort: u32::from(443_u16.to_be()),
        liCreateTimestamp: 1234,
        dwOwningPid: 42,
        dwState: 5,
        ..Default::default()
    })
}

#[test]
fn native_ipv4_network_order_and_lifetime() {
    let key = ipv4().key();
    assert_eq!(key.local, "127.0.0.1:5353".parse().unwrap());
    assert_eq!(key.remote, "192.0.2.1:443".parse().unwrap());
    assert_eq!(
        key.identity,
        Identity::Windows {
            created: 1234,
            pid: 42
        }
    );
}

#[test]
fn otherwise_identical_link_local_rows_keep_interface_scopes() {
    let mut row = MIB_TCP6ROW_OWNER_MODULE {
        ucLocalAddr: "fe80::1".parse::<Ipv6Addr>().unwrap().octets(),
        ucRemoteAddr: "fe80::2".parse::<Ipv6Addr>().unwrap().octets(),
        dwLocalScopeId: 7,
        dwRemoteScopeId: 7,
        dwLocalPort: u32::from(1234_u16.to_be()),
        dwRemotePort: u32::from(443_u16.to_be()),
        liCreateTimestamp: 123,
        ..Default::default()
    };
    let first = Row::V6(row).key();
    row.dwLocalScopeId = 8;
    row.dwRemoteScopeId = 8;
    let second = Row::V6(row).key();
    assert_ne!(first, second);
    assert_eq!(first.local.to_string(), "[fe80::1%7]:1234");
    assert_eq!(second.remote.to_string(), "[fe80::2%8]:443");
    assert_eq!(Row::V6(row).v6().dwRemoteScopeId, 8);
}

#[test]
fn table_parser_checks_padding_count_and_length() {
    let offset = offset_of!(MIB_TCPTABLE_OWNER_MODULE, table);
    let length = offset + size_of::<MIB_TCPROW_OWNER_MODULE>();
    let mut buffer = vec![0_u64; length.div_ceil(8)];
    let Row::V4(row) = ipv4() else { unreachable!() };
    // Fixture is initialized storage of the exact native row type.
    unsafe {
        ptr::write_unaligned(buffer.as_mut_ptr().cast::<u32>(), 1);
        ptr::write_unaligned(buffer.as_mut_ptr().cast::<u8>().add(offset).cast(), row);
    }
    let result = parse_rows::<MIB_TCPROW_OWNER_MODULE>(&buffer, length, offset).unwrap();
    assert_eq!(Row::V4(result[0]).key(), ipv4().key());
    assert!(parse_rows::<MIB_TCPROW_OWNER_MODULE>(&buffer, length - 1, offset).is_err());
    assert!(parse_rows::<MIB_TCPROW_OWNER_MODULE>(&buffer, 3, offset).is_err());
    buffer[0] = u64::MAX;
    assert!(parse_rows::<MIB_TCPROW_OWNER_MODULE>(&buffer, length, offset).is_err());
}

#[test]
fn native_errors_remain_typed() {
    assert_eq!(os_result(5), Err(Error::PermissionDenied));
    assert_eq!(os_result(1168), Err(Error::Gone));
    assert!(matches!(os_result(50), Err(Error::Unsupported(_))));
}

#[test]
fn native_snapshot_identifies_live_loopback_without_enabling_statistics() {
    use std::net::{TcpListener, TcpStream};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (_server, _) = listener.accept().unwrap();
    let found = connections()
        .unwrap()
        .into_iter()
        .find(|row| {
            row.local == client.local_addr().unwrap() && row.remote == client.peer_addr().unwrap()
        })
        .unwrap();
    let key = found.key.unwrap();
    assert_eq!(found.pid, Some(std::process::id()));
    assert_eq!(found.state, "Established");
    assert_eq!(verified(&key).unwrap().key(), key);
    // Merely listing a connection does not acquire a collection lease.
    assert!(!leases().lock().unwrap().contains_key(&key));
}

#[test]
fn disabled_buffers_and_missing_rtt_samples_are_unavailable() {
    let path = TCP_ESTATS_PATH_ROD_v0 {
        CountRtt: 1,
        SmoothedRtt: 12,
        PktsRetrans: 9,
        ..Default::default()
    };
    let data = TCP_ESTATS_DATA_ROD_v0 {
        ThruBytesAcked: 100,
        ThruBytesReceived: 200,
        ..Default::default()
    };
    let disabled = make_sample(Instant::now(), false, data, false, path);
    assert_eq!(disabled.sent_acked, None);
    assert_eq!(disabled.received, None);
    assert_eq!(disabled.rtt, None);
    assert_eq!(disabled.retransmitted_segments, None);
    let enabled = make_sample(Instant::now(), true, data, true, path);
    assert_eq!(enabled.rtt, Some(Duration::from_millis(12)));
    assert_eq!(enabled.sent_acked, Some(100));
    assert_eq!(enabled.retransmitted_segments, Some(9));
    let no_rtt = make_sample(
        Instant::now(),
        true,
        data,
        true,
        TCP_ESTATS_PATH_ROD_v0 {
            CountRtt: 0,
            ..path
        },
    );
    assert_eq!(no_rtt.rtt, None);
    assert_eq!(no_rtt.retransmitted_segments, Some(9));
    let sentinel = make_sample(
        Instant::now(),
        true,
        data,
        true,
        TCP_ESTATS_PATH_ROD_v0 {
            SmoothedRtt: u32::MAX,
            ..path
        },
    );
    assert_eq!(sentinel.rtt, None);
}

fn live_loopback(address: &str) {
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
    };
    let listener = TcpListener::bind(address).unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    let local = client.local_addr().unwrap();
    let remote = client.peer_addr().unwrap();
    let key = connections()
        .unwrap()
        .into_iter()
        .find(|row| row.local == local && row.remote == remote)
        .unwrap()
        .key
        .unwrap();
    let row = verified(&key).unwrap();
    let (original_data, _) = get::<TCP_ESTATS_DATA_ROD_v0>(row, Group::Data).unwrap();
    let (original_path, _) = get::<TCP_ESTATS_PATH_ROD_v0>(row, Group::Path).unwrap();
    let mut first = Session::open(&key).unwrap();
    let second = Session::open(&key).unwrap();
    assert_eq!(leases().lock().unwrap()[&key].count, 2);
    let baseline = first.sample().unwrap();
    assert!(baseline.sent_acked.is_some());
    assert!(baseline.retransmitted_segments.is_some());
    let reader = std::thread::spawn(move || {
        let mut payload = vec![0_u8; 65536];
        server.read_exact(&mut payload).unwrap();
        server.write_all(&payload).unwrap();
        server
    });
    client.write_all(&vec![1_u8; 65536]).unwrap();
    client.read_exact(&mut vec![0_u8; 65536]).unwrap();
    let _server = reader.join().unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let sample = first.sample().unwrap();
    assert!(sample.sent_acked.unwrap() >= baseline.sent_acked.unwrap() + 65536);
    assert!(sample.received.unwrap() >= baseline.received.unwrap() + 65536);
    drop(second);
    assert_eq!(leases().lock().unwrap()[&key].count, 1);
    assert!(
        get::<TCP_ESTATS_DATA_ROD_v0>(verified(&key).unwrap(), Group::Data)
            .unwrap()
            .0
    );
    drop(first);
    assert!(!leases().lock().unwrap().contains_key(&key));
    assert_eq!(
        get::<TCP_ESTATS_DATA_ROD_v0>(verified(&key).unwrap(), Group::Data)
            .unwrap()
            .0,
        original_data
    );
    assert_eq!(
        get::<TCP_ESTATS_PATH_ROD_v0>(verified(&key).unwrap(), Group::Path)
            .unwrap()
            .0,
        original_path
    );
    // Simulate an existing external observer: Toolbox must preserve flags it
    // found enabled before its first lease, even with multiple sessions.
    set(verified(&key).unwrap(), Group::Data, true).unwrap();
    set(verified(&key).unwrap(), Group::Path, true).unwrap();
    let first = Session::open(&key).unwrap();
    let second = Session::open(&key).unwrap();
    drop(first);
    drop(second);
    assert!(
        get::<TCP_ESTATS_DATA_ROD_v0>(verified(&key).unwrap(), Group::Data)
            .unwrap()
            .0
    );
    assert!(
        get::<TCP_ESTATS_PATH_ROD_v0>(verified(&key).unwrap(), Group::Path)
            .unwrap()
            .0
    );
    set(verified(&key).unwrap(), Group::Data, original_data).unwrap();
    set(verified(&key).unwrap(), Group::Path, original_path).unwrap();
    let mut replacement = key.clone();
    let Identity::Windows {
        ref mut created, ..
    } = replacement.identity
    else {
        unreachable!()
    };
    *created += 1;
    assert!(matches!(verified(&replacement), Err(Error::Replaced)));
}

#[test]
#[ignore = "requires Windows administrator rights to enable per-connection EStats"]
fn live_ipv4_counters_leases_and_restoration() {
    live_loopback("127.0.0.1:0");
}

#[test]
#[ignore = "requires Windows administrator rights and IPv6 loopback"]
fn live_ipv6_counters_leases_and_restoration() {
    live_loopback("[::1]:0");
}
