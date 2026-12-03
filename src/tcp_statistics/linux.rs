//! Linux UAPI messages are decoded from checked byte slices; only syscalls use unsafe.

use super::{Connection, Error, Identity, Key, Sample};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    time::{Duration, Instant},
};

const DIAG: u16 = 20;
const HEADER: usize = 16;
const DIAG_SIZE: usize = 72;
const DEADLINE: Duration = Duration::from_secs(2);

pub(super) fn connections() -> Result<Vec<Connection>, Error> {
    let mut socket = Socket::new()?;
    let mut rows = Vec::new();
    for family in [libc::AF_INET, libc::AF_INET6] {
        rows.extend(
            socket
                .query(family as u8, None)?
                .into_iter()
                .map(|row| row.connection),
        );
    }
    Ok(rows)
}

pub(super) struct Session {
    socket: Socket,
    key: Key,
}

impl Session {
    pub(super) fn open(key: &Key) -> Result<Self, Error> {
        if !matches!(key.identity, Identity::Linux { .. }) {
            return Err(Error::Unsupported("Unavailable connection identity".into()));
        }
        if key.remote.port() == 0 {
            return Err(Error::Unsupported("Listening socket".into()));
        }
        let mut session = Self {
            socket: Socket::new()?,
            key: key.clone(),
        };
        session.selected()?;
        Ok(session)
    }

    fn selected(&mut self) -> Result<Row, Error> {
        let family = if self.key.local.is_ipv4() {
            libc::AF_INET
        } else {
            libc::AF_INET6
        };
        let mut rows = self.socket.query(family as u8, Some(&self.key))?;
        if rows.len() != 1 {
            return Err(if rows.is_empty() {
                Error::Gone
            } else {
                Error::Replaced
            });
        }
        let row = rows.remove(0);
        if row.connection.key.as_ref() != Some(&self.key) {
            return Err(Error::Replaced);
        }
        if matches!(row.state, 6 | 7 | 10 | 12) {
            return Err(Error::Gone);
        }
        Ok(row)
    }

    pub(super) fn sample(&mut self) -> Result<Sample, Error> {
        let row = match self.selected() {
            Err(Error::Timeout) => {
                // Discard late replies with the timed-out request's sequence.
                self.socket = Socket::new()?;
                return Err(Error::Timeout);
            }
            result => result?,
        };
        Ok(metrics(row.info.as_deref(), Instant::now()))
    }
}

struct Row {
    connection: Connection,
    state: u8,
    info: Option<Vec<u8>>,
}

struct Socket {
    fd: OwnedFd,
    sequence: u32,
}

impl Socket {
    fn new() -> Result<Self, Error> {
        // SAFETY: socket returns a new descriptor, transferred exactly once to OwnedFd.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_SOCK_DIAG,
            )
        };
        if fd < 0 {
            return Err(os_error());
        }
        // SAFETY: fd is valid and uniquely owned after the successful socket call.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: all-zero sockaddr_nl has valid integer fields, including its private padding.
        let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        address.nl_family = libc::AF_NETLINK as u16;
        // SAFETY: address is initialized and its exact size is supplied; bind does not retain it.
        let result = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&address as *const libc::sockaddr_nl).cast(),
                std::mem::size_of_val(&address) as libc::socklen_t,
            )
        };
        if result < 0 {
            return Err(os_error());
        }
        Ok(Self { fd, sequence: 0 })
    }

    fn query(&mut self, family: u8, key: Option<&Key>) -> Result<Vec<Row>, Error> {
        self.sequence = self.sequence.wrapping_add(1);
        let request = request(family, key, self.sequence)?;
        // SAFETY: initialized address, family set; pid zero addresses the kernel.
        let mut destination: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        destination.nl_family = libc::AF_NETLINK as u16;
        // SAFETY: request and destination remain alive for the synchronous send.
        let sent = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                request.as_ptr().cast(),
                request.len(),
                0,
                (&destination as *const libc::sockaddr_nl).cast(),
                std::mem::size_of_val(&destination) as libc::socklen_t,
            )
        };
        if sent < 0 {
            return Err(os_error());
        }
        if sent as usize != request.len() {
            return Err(protocol("Short Netlink request"));
        }
        let deadline = Instant::now() + DEADLINE;
        let mut rows = Vec::new();
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::Timeout);
            }
            let mut poll = libc::pollfd {
                fd: self.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: poll points to one initialized pollfd for the duration of the call.
            let ready = unsafe { libc::poll(&mut poll, 1, remaining.as_millis().max(1) as i32) };
            if ready == 0 {
                return Err(Error::Timeout);
            }
            if ready < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(os_error());
            }
            let mut bytes = vec![0u8; 256 * 1024];
            // SAFETY: valid all-zero sockaddr_nl, overwritten by recvfrom before use.
            let mut sender: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            let mut length = std::mem::size_of_val(&sender) as libc::socklen_t;
            // SAFETY: both output buffers have the supplied capacity; MSG_TRUNC reports full datagram length.
            let received = unsafe {
                libc::recvfrom(
                    self.fd.as_raw_fd(),
                    bytes.as_mut_ptr().cast(),
                    bytes.len(),
                    libc::MSG_TRUNC | libc::MSG_DONTWAIT,
                    (&mut sender as *mut libc::sockaddr_nl).cast(),
                    &mut length,
                )
            };
            if received < 0 {
                if matches!(
                    io::Error::last_os_error().kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) {
                    continue;
                }
                return Err(os_error());
            }
            if received as usize > bytes.len() {
                return Err(protocol("Truncated Netlink datagram"));
            }
            if length as usize != std::mem::size_of_val(&sender)
                || sender.nl_family != libc::AF_NETLINK as u16
                || sender.nl_pid != 0
            {
                return Err(protocol("Unexpected Netlink sender"));
            }
            bytes.truncate(received as usize);
            let (mut batch, done) = parse_datagram(&bytes, self.sequence, family, key.is_none())?;
            rows.append(&mut batch);
            if rows.len() > 262_144 {
                return Err(protocol("Connection snapshot too large"));
            }
            if done {
                return Ok(rows);
            }
        }
    }
}

fn request(family: u8, key: Option<&Key>, sequence: u32) -> Result<Vec<u8>, Error> {
    let mut bytes = vec![0u8; 72];
    put32(&mut bytes, 0, 72);
    bytes[4..6].copy_from_slice(&DIAG.to_ne_bytes());
    bytes[6..8].copy_from_slice(&(if key.is_some() { 1u16 } else { 0x301u16 }).to_ne_bytes());
    put32(&mut bytes, 8, sequence);
    bytes[16] = family;
    bytes[17] = libc::IPPROTO_TCP as u8;
    bytes[18] = if key.is_some() { 1 << (2 - 1) } else { 0 };
    put32(&mut bytes, 20, u32::MAX);
    put32(&mut bytes, 64, u32::MAX);
    put32(&mut bytes, 68, u32::MAX);
    if let Some(key) = key {
        let Identity::Linux {
            cookie, interface, ..
        } = key.identity
        else {
            return Err(protocol("Non-Linux identity"));
        };
        bytes[24..26].copy_from_slice(&key.local.port().to_be_bytes());
        bytes[26..28].copy_from_slice(&key.remote.port().to_be_bytes());
        address_bytes(key.local.ip(), &mut bytes[28..44]);
        address_bytes(key.remote.ip(), &mut bytes[44..60]);
        put32(&mut bytes, 60, interface);
        put32(&mut bytes, 64, cookie[0]);
        put32(&mut bytes, 68, cookie[1]);
    }
    Ok(bytes)
}

fn address_bytes(ip: IpAddr, destination: &mut [u8]) {
    match ip {
        IpAddr::V4(ip) => destination[..4].copy_from_slice(&ip.octets()),
        IpAddr::V6(ip) => destination.copy_from_slice(&ip.octets()),
    }
}

fn parse_datagram(
    bytes: &[u8],
    sequence: u32,
    family: u8,
    dump: bool,
) -> Result<(Vec<Row>, bool), Error> {
    let mut offset = 0;
    let mut rows = Vec::new();
    let mut done = false;
    while offset < bytes.len() {
        let header = bytes
            .get(offset..offset + HEADER)
            .ok_or_else(|| protocol("Short Netlink header"))?;
        let length = u32_at(header, 0).unwrap() as usize;
        if length < HEADER {
            return Err(protocol("Invalid Netlink length"));
        }
        let message = bytes
            .get(offset..offset + length)
            .ok_or_else(|| protocol("Short Netlink message"))?;
        if u32_at(header, 8) != Some(sequence) {
            return Err(protocol("Unexpected Netlink sequence"));
        }
        let flags = u16_at(header, 6).unwrap();
        if flags & 0x10 != 0 {
            return Err(protocol("Interrupted connection snapshot"));
        }
        let payload = &message[HEADER..];
        match u16_at(header, 4).unwrap() {
            2 => {
                let code =
                    u32_at(payload, 0).ok_or_else(|| protocol("Short Netlink error"))? as i32;
                if code != 0 {
                    return Err(netlink_error(code)?);
                }
            }
            3 => {
                if !payload.is_empty() && payload.len() < 4 {
                    return Err(protocol("Short Netlink completion"));
                }
                if let Some(code) = u32_at(payload, 0)
                    && code as i32 != 0
                {
                    return Err(netlink_error(code as i32)?);
                }
                done = true;
            }
            4 => return Err(protocol("Netlink overrun")),
            DIAG => {
                rows.push(parse_row(payload, family)?);
                if !dump && flags & 2 == 0 {
                    done = true;
                }
            }
            1 => {}
            _ => return Err(protocol("Unexpected Netlink message type")),
        }
        offset += align4(length);
        if offset > bytes.len() && offset - bytes.len() > 3 {
            return Err(protocol("Invalid Netlink padding"));
        }
    }
    Ok((rows, done))
}

fn parse_row(bytes: &[u8], family: u8) -> Result<Row, Error> {
    if bytes.len() < DIAG_SIZE || bytes[0] != family {
        return Err(protocol("Invalid diagnostic row"));
    }
    let interface = u32_at(bytes, 40).unwrap();
    let endpoint = |address: usize, port: usize| -> Result<SocketAddr, Error> {
        let port = u16::from_be_bytes(bytes[port..port + 2].try_into().unwrap());
        match family as i32 {
            libc::AF_INET => Ok(SocketAddr::new(
                Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[address..address + 4]).unwrap()).into(),
                port,
            )),
            libc::AF_INET6 => {
                let ip =
                    Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[address..address + 16]).unwrap());
                let scope = if ip.is_unicast_link_local()
                    || (ip.is_multicast() && ip.octets()[1] & 0xf <= 2)
                {
                    interface
                } else {
                    0
                };
                Ok(SocketAddrV6::new(ip, port, 0, scope).into())
            }
            _ => Err(protocol("Unsupported diagnostic family")),
        }
    };
    let local = endpoint(8, 4)?;
    let remote = endpoint(24, 6)?;
    let inode = u64::from(u32_at(bytes, 68).unwrap());
    let cookie = [u32_at(bytes, 44).unwrap(), u32_at(bytes, 48).unwrap()];
    let key = (cookie != [u32::MAX; 2] && inode != 0).then_some(Key {
        local,
        remote,
        identity: Identity::Linux {
            cookie,
            inode,
            interface,
        },
    });
    let mut info = None;
    let mut offset = DIAG_SIZE;
    while offset < bytes.len() {
        let length =
            u16_at(bytes, offset).ok_or_else(|| protocol("Short diagnostic attribute"))? as usize;
        let kind = u16_at(bytes, offset + 2)
            .ok_or_else(|| protocol("Short diagnostic attribute"))?
            & 0x3fff;
        if length < 4 {
            return Err(protocol("Invalid diagnostic attribute length"));
        }
        let data = bytes
            .get(offset + 4..offset + length)
            .ok_or_else(|| protocol("Truncated diagnostic attribute"))?;
        if kind == 2 {
            if info.is_some() {
                return Err(protocol("Duplicate TCP_INFO"));
            }
            info = Some(data.to_vec());
        }
        offset += align4(length);
    }
    let state = bytes[1];
    Ok(Row {
        connection: Connection {
            local,
            remote,
            state: state_name(state).into(),
            pid: None,
            inode,
            key,
        },
        state,
        info,
    })
}

fn metrics(info: Option<&[u8]>, at: Instant) -> Sample {
    let info = info.unwrap_or_default();
    Sample {
        at,
        rtt: u32_at(info, 68)
            .filter(|rtt| *rtt != 0)
            .map(|rtt| Duration::from_micros(u64::from(rtt))),
        retransmitted_segments: u32_at(info, 100).map(u64::from),
        sent_acked: u64_at(info, 120),
        received: u64_at(info, 128),
        discontinuous: false,
    }
}

fn state_name(state: u8) -> &'static str {
    match state {
        1 => "Established",
        2 => "SynSent",
        3 => "SynReceived",
        4 => "FinWait1",
        5 => "FinWait2",
        6 => "TimeWait",
        7 => "Closed",
        8 => "CloseWait",
        9 => "LastAck",
        10 => "Listen",
        11 => "Closing",
        12 => "NewSynReceived",
        _ => "Unknown",
    }
}
fn align4(length: usize) -> usize {
    (length + 3) & !3
}
fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(
        bytes.get(offset..offset + 2)?.try_into().ok()?,
    ))
}
fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}
fn u64_at(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_ne_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}
fn put32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
}
fn protocol(message: &str) -> Error {
    Error::Protocol(message.into())
}
fn netlink_error(code: i32) -> Result<Error, Error> {
    if code >= 0 {
        return Err(protocol("Invalid Netlink error code"));
    }
    Ok(errno_error(
        code.checked_neg()
            .ok_or_else(|| protocol("Invalid Netlink error code"))?,
    ))
}
fn os_error() -> Error {
    let error = io::Error::last_os_error();
    error
        .raw_os_error()
        .map(errno_error)
        .unwrap_or_else(|| Error::System(error.to_string()))
}
fn errno_error(code: i32) -> Error {
    match code {
        libc::EACCES | libc::EPERM => Error::PermissionDenied,
        libc::ENOENT => Error::Gone,
        libc::ESTALE => Error::Replaced,
        libc::EAGAIN | libc::ETIMEDOUT => Error::Timeout,
        libc::EOPNOTSUPP | libc::EPROTONOSUPPORT | libc::EAFNOSUPPORT => {
            Error::Unsupported(io::Error::from_raw_os_error(code).to_string())
        }
        _ => Error::System(io::Error::from_raw_os_error(code).to_string()),
    }
}

#[cfg(test)]
mod tests {
    include!("linux/tests.rs");
}
