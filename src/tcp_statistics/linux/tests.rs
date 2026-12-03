use super::*;

fn row(family: u8, interface: u32) -> Vec<u8> {
    let mut bytes = vec![0; DIAG_SIZE];
    bytes[0] = family;
    bytes[1] = 1;
    bytes[4..6].copy_from_slice(&1234u16.to_be_bytes());
    bytes[6..8].copy_from_slice(&443u16.to_be_bytes());
    if family == libc::AF_INET6 as u8 {
        bytes[8..24].copy_from_slice(&"fe80::1".parse::<Ipv6Addr>().unwrap().octets());
        bytes[24..40].copy_from_slice(&"fe80::2".parse::<Ipv6Addr>().unwrap().octets());
    } else {
        bytes[8..12].copy_from_slice(&[127, 0, 0, 1]);
        bytes[24..28].copy_from_slice(&[127, 0, 0, 1]);
    }
    put32(&mut bytes, 40, interface);
    put32(&mut bytes, 44, 123);
    put32(&mut bytes, 48, 456);
    put32(&mut bytes, 68, 789);
    bytes
}

#[test]
fn scoped_identity_and_request_round_trip() {
    let a = parse_row(&row(libc::AF_INET6 as u8, 2), libc::AF_INET6 as u8)
        .unwrap()
        .connection;
    let b = parse_row(&row(libc::AF_INET6 as u8, 3), libc::AF_INET6 as u8)
        .unwrap()
        .connection;
    assert_ne!(a.key, b.key);
    assert_eq!(a.local.to_string(), "[fe80::1%2]:1234");
    let request = request(libc::AF_INET6 as u8, a.key.as_ref(), 42).unwrap();
    assert_eq!(u32_at(&request, 8), Some(42));
    assert_eq!(u32_at(&request, 60), Some(2));
    assert_eq!(u32_at(&request, 64), Some(123));
    assert_eq!(&request[28..44], &row(libc::AF_INET6 as u8, 2)[8..24]);
}

#[test]
fn optional_fields_and_units_are_not_zero_filled() {
    let mut info = vec![0; 136];
    put32(&mut info, 68, 15_000);
    put32(&mut info, 100, 8);
    info[120..128].copy_from_slice(&1234u64.to_ne_bytes());
    info[128..136].copy_from_slice(&4321u64.to_ne_bytes());
    let sample = metrics(Some(&info), Instant::now());
    assert_eq!(sample.rtt, Some(Duration::from_millis(15)));
    assert_eq!(sample.retransmitted_segments, Some(8));
    assert_eq!(sample.sent_acked, Some(1234));
    assert_eq!(sample.received, Some(4321));
    let old = metrics(Some(&info[..104]), Instant::now());
    assert_eq!(old.sent_acked, None);
    assert_eq!(old.received, None);
    let missing = metrics(None, Instant::now());
    assert_eq!(missing.retransmitted_segments, None);
    assert_eq!(missing.rtt, None);
}

#[test]
fn rejects_truncated_messages_attributes_and_wrong_sequences() {
    let family = libc::AF_INET as u8;
    let mut message = vec![0; HEADER];
    message.extend(row(family, 0));
    let length = message.len() as u32;
    put32(&mut message, 0, length);
    message[4..6].copy_from_slice(&DIAG.to_ne_bytes());
    put32(&mut message, 8, 1);
    assert_eq!(
        parse_datagram(&message, 1, family, false).unwrap().0.len(),
        1
    );
    assert!(parse_datagram(&message, 2, family, false).is_err());
    assert!(parse_datagram(&message[..message.len() - 1], 1, family, false).is_err());
    let mut bytes = row(family, 0);
    bytes.extend([8, 0, 2, 0, 1]);
    assert!(parse_row(&bytes, family).is_err());
    assert!(parse_row(&bytes[..60], family).is_err());
    message[6..8].copy_from_slice(&0x10u16.to_ne_bytes());
    assert!(parse_datagram(&message, 1, family, true).is_err());
    let mut error = vec![0; HEADER + 4];
    put32(&mut error, 0, (HEADER + 4) as u32);
    error[4..6].copy_from_slice(&2u16.to_ne_bytes());
    put32(&mut error, 8, 1);
    put32(&mut error, HEADER, i32::MIN as u32);
    assert!(matches!(
        parse_datagram(&error, 1, family, false),
        Err(Error::Protocol(_))
    ));
}

#[test]
#[ignore = "requires Linux socket diagnostics"]
fn live_ipv4_and_ipv6_counters_and_lifetime() {
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
    };
    for host in ["127.0.0.1:0", "[::1]:0"] {
        let listener = TcpListener::bind(host).unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let rows = connections().unwrap();
        let key = rows
            .iter()
            .find(|row| {
                row.local == client.local_addr().unwrap()
                    && row.remote == client.peer_addr().unwrap()
            })
            .unwrap()
            .key
            .clone()
            .unwrap();
        let mut session = Session::open(&key).unwrap();
        let before = session.sample().unwrap();
        client.write_all(&[1; 8192]).unwrap();
        server.read_exact(&mut [0; 8192]).unwrap();
        server.write_all(&[2; 4096]).unwrap();
        client.read_exact(&mut [0; 4096]).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let after = session.sample().unwrap();
        assert!(after.sent_acked.unwrap() >= before.sent_acked.unwrap() + 8192);
        assert!(after.received.unwrap() >= before.received.unwrap() + 4096);
        assert!(after.rtt.is_some());
        let mut wrong = key.clone();
        if let Identity::Linux { ref mut cookie, .. } = wrong.identity {
            cookie[0] ^= 0x1234;
        }
        assert!(matches!(
            Session::open(&wrong),
            Err(Error::Replaced | Error::Gone)
        ));
        drop(client);
        drop(server);
        assert!(matches!(
            session.sample(),
            Err(Error::Gone | Error::Replaced)
        ));
    }
}
