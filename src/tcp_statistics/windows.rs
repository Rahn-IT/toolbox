//! IP Helper calls stay on the collector worker. EStats flags belong to the TCP
//! connection, so leases coordinate restoration between this process's sessions.
use super::{Connection, Error, Identity, Key, Sample};
use std::{
    collections::BTreeMap,
    mem::{offset_of, size_of, size_of_val},
    net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6},
    ptr,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    NetworkManagement::IpHelper::*,
    Networking::WinSock::{AF_INET, AF_INET6, IN6_ADDR, IN6_ADDR_0},
};

#[derive(Clone, Copy)]
enum Row {
    V4(MIB_TCPROW_OWNER_MODULE),
    V6(MIB_TCP6ROW_OWNER_MODULE),
}

impl Row {
    fn key(self) -> Key {
        match self {
            Self::V4(row) => Key {
                local: SocketAddrV4::new(
                    Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()),
                    port(row.dwLocalPort),
                )
                .into(),
                remote: SocketAddrV4::new(
                    Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()),
                    port(row.dwRemotePort),
                )
                .into(),
                identity: Identity::Windows {
                    created: row.liCreateTimestamp,
                    pid: row.dwOwningPid,
                },
            },
            Self::V6(row) => Key {
                local: SocketAddrV6::new(
                    Ipv6Addr::from(row.ucLocalAddr),
                    port(row.dwLocalPort),
                    0,
                    row.dwLocalScopeId,
                )
                .into(),
                remote: SocketAddrV6::new(
                    Ipv6Addr::from(row.ucRemoteAddr),
                    port(row.dwRemotePort),
                    0,
                    row.dwRemoteScopeId,
                )
                .into(),
                identity: Identity::Windows {
                    created: row.liCreateTimestamp,
                    pid: row.dwOwningPid,
                },
            },
        }
    }

    fn state(self) -> u32 {
        match self {
            Self::V4(row) => row.dwState,
            Self::V6(row) => row.dwState,
        }
    }

    fn v4(self) -> MIB_TCPROW_LH {
        let Self::V4(row) = self else { unreachable!() };
        MIB_TCPROW_LH {
            Anonymous: MIB_TCPROW_LH_0 {
                dwState: row.dwState,
            },
            dwLocalAddr: row.dwLocalAddr,
            dwLocalPort: row.dwLocalPort,
            dwRemoteAddr: row.dwRemoteAddr,
            dwRemotePort: row.dwRemotePort,
        }
    }

    fn v6(self) -> MIB_TCP6ROW {
        let Self::V6(row) = self else { unreachable!() };
        MIB_TCP6ROW {
            State: row.dwState as _,
            LocalAddr: IN6_ADDR {
                u: IN6_ADDR_0 {
                    Byte: row.ucLocalAddr,
                },
            },
            dwLocalScopeId: row.dwLocalScopeId,
            dwLocalPort: row.dwLocalPort,
            RemoteAddr: IN6_ADDR {
                u: IN6_ADDR_0 {
                    Byte: row.ucRemoteAddr,
                },
            },
            dwRemoteScopeId: row.dwRemoteScopeId,
            dwRemotePort: row.dwRemotePort,
        }
    }
}

fn port(value: u32) -> u16 {
    u16::from_be(value as u16)
}

fn os_result(status: u32) -> Result<(), Error> {
    match status {
        0 => Ok(()),
        5 => Err(Error::PermissionDenied),
        50 | 87 => Err(Error::Unsupported(
            "TCP statistics unavailable for this connection".into(),
        )),
        1168 => Err(Error::Gone),
        code => Err(Error::System(
            std::io::Error::from_raw_os_error(code as i32).to_string(),
        )),
    }
}

fn table(family: u32) -> Result<(Vec<u64>, usize), Error> {
    let mut bytes = 0;
    // The size-only call does not dereference its null table pointer.
    let first = unsafe {
        GetExtendedTcpTable(
            ptr::null_mut(),
            &mut bytes,
            0,
            family,
            TCP_TABLE_OWNER_MODULE_ALL,
            0,
        )
    };
    if first != 122 {
        os_result(first)?;
    }
    for _ in 0..8 {
        let capacity =
            usize::try_from(bytes).map_err(|_| Error::Protocol("TCP table size".into()))?;
        if capacity < size_of::<u32>() || capacity > 64 * 1024 * 1024 {
            return Err(Error::Protocol("TCP table size".into()));
        }
        // u64 storage satisfies the native rows' alignment, including timestamp
        // padding after the table header. All bytes are initialized.
        let mut buffer = vec![0_u64; capacity.div_ceil(size_of::<u64>())];
        let status = unsafe {
            GetExtendedTcpTable(
                buffer.as_mut_ptr().cast(),
                &mut bytes,
                0,
                family,
                TCP_TABLE_OWNER_MODULE_ALL,
                0,
            )
        };
        if status == 122 {
            continue;
        }
        os_result(status)?;
        let used = bytes as usize;
        if used > buffer.len() * size_of::<u64>() {
            return Err(Error::Protocol("TCP table length".into()));
        }
        return Ok((buffer, used));
    }
    Err(Error::System("TCP connection table kept changing".into()))
}

fn parse_rows<T: Copy>(buffer: &[u64], used: usize, offset: usize) -> Result<Vec<T>, Error> {
    if used < size_of::<u32>() || used > size_of_val(buffer) {
        return Err(Error::Protocol("Truncated TCP table".into()));
    }
    // The count and rows have checked byte ranges; read_unaligned also permits
    // parsing fixture buffers without assuming the table's row padding.
    let count = unsafe { ptr::read_unaligned(buffer.as_ptr().cast::<u32>()) } as usize;
    let end = count
        .checked_mul(size_of::<T>())
        .and_then(|n| offset.checked_add(n))
        .ok_or_else(|| Error::Protocol("TCP table row count".into()))?;
    if end > used {
        return Err(Error::Protocol("Truncated TCP table rows".into()));
    }
    Ok((0..count)
        .map(|i| unsafe {
            ptr::read_unaligned(
                buffer
                    .as_ptr()
                    .cast::<u8>()
                    .add(offset + i * size_of::<T>())
                    .cast::<T>(),
            )
        })
        .collect())
}

fn rows(family: u32) -> Result<Vec<Row>, Error> {
    let (buffer, used) = table(family)?;
    if family == u32::from(AF_INET) {
        Ok(parse_rows::<MIB_TCPROW_OWNER_MODULE>(
            &buffer,
            used,
            offset_of!(MIB_TCPTABLE_OWNER_MODULE, table),
        )?
        .into_iter()
        .map(Row::V4)
        .collect())
    } else {
        Ok(parse_rows::<MIB_TCP6ROW_OWNER_MODULE>(
            &buffer,
            used,
            offset_of!(MIB_TCP6TABLE_OWNER_MODULE, table),
        )?
        .into_iter()
        .map(Row::V6)
        .collect())
    }
}

pub(super) fn connections() -> Result<Vec<Connection>, Error> {
    let mut all = rows(u32::from(AF_INET))?;
    all.extend(rows(u32::from(AF_INET6))?);
    Ok(all
        .into_iter()
        .map(|row| {
            let key = row.key();
            let Identity::Windows { pid, created } = key.identity else {
                unreachable!()
            };
            Connection {
                local: key.local,
                remote: key.remote,
                state: state_name(row.state()).into(),
                pid: Some(pid),
                inode: 0,
                key: (created != 0).then_some(key),
            }
        })
        .collect())
}

fn state_name(state: u32) -> &'static str {
    match state {
        1 => "Closed",
        2 => "Listen",
        3 => "SynSent",
        4 => "SynReceived",
        5 => "Established",
        6 => "FinWait1",
        7 => "FinWait2",
        8 => "CloseWait",
        9 => "Closing",
        10 => "LastAck",
        11 => "TimeWait",
        12 => "DeleteTcb",
        _ => "Unknown",
    }
}

fn verified(key: &Key) -> Result<Row, Error> {
    if !matches!(key.identity, Identity::Windows { created, .. } if created != 0) {
        return Err(Error::Unsupported("Connection identity unavailable".into()));
    }
    let family = if key.local.is_ipv4() {
        AF_INET
    } else {
        AF_INET6
    };
    let mut replaced = false;
    for row in rows(u32::from(family))? {
        let current = row.key();
        if current == *key {
            return Ok(row);
        }
        replaced |= current.local == key.local && current.remote == key.remote;
    }
    Err(if replaced {
        Error::Replaced
    } else {
        Error::Gone
    })
}

#[derive(Clone, Copy)]
enum Group {
    Data,
    Path,
}
impl Group {
    fn kind(self) -> TCP_ESTATS_TYPE {
        match self {
            Self::Data => TcpConnectionEstatsData,
            Self::Path => TcpConnectionEstatsPath,
        }
    }
}

// Only these integer-only SDK records can receive bytes through `get`.
trait EstatsRecord: Default {
    const GROUP: Group;
}
impl EstatsRecord for TCP_ESTATS_DATA_ROD_v0 {
    const GROUP: Group = Group::Data;
}
impl EstatsRecord for TCP_ESTATS_PATH_ROD_v0 {
    const GROUP: Group = Group::Path;
}

// Both RW structures contain exactly one BOOLEAN. Use a byte buffer at the FFI
// boundary to avoid creating a Rust bool from unchecked OS output.
fn get<R: EstatsRecord>(row: Row, group: Group) -> Result<(bool, R), Error> {
    // The associated group prevents a layout mismatch at this FFI boundary.
    if R::GROUP.kind() != group.kind() {
        return Err(Error::Protocol("EStats record layout mismatch".into()));
    }
    let mut enabled = 0_u8;
    let mut data = R::default();
    let status = unsafe {
        let rw = &mut enabled;
        let rod = (&mut data as *mut R).cast();
        match row {
            Row::V4(_) => GetPerTcpConnectionEStats(
                &row.v4(),
                group.kind(),
                rw,
                0,
                1,
                ptr::null_mut(),
                0,
                0,
                rod,
                0,
                size_of::<R>() as u32,
            ),
            Row::V6(_) => GetPerTcp6ConnectionEStats(
                &row.v6(),
                group.kind(),
                rw,
                0,
                1,
                ptr::null_mut(),
                0,
                0,
                rod,
                0,
                size_of::<R>() as u32,
            ),
        }
    };
    os_result(status)?;
    if enabled > 1 {
        return Err(Error::Protocol("Invalid EStats collection flag".into()));
    }
    Ok((enabled != 0, data))
}

fn set(row: Row, group: Group, enabled: bool) -> Result<(), Error> {
    let value = u8::from(enabled);
    // Setters accept only the endpoint tuple, not the creation timestamp. The
    // surrounding lifetime checks cannot eliminate a tuple-reuse race here.
    let status = unsafe {
        match row {
            Row::V4(_) => SetPerTcpConnectionEStats(&row.v4(), group.kind(), &value, 0, 1, 0),
            Row::V6(_) => SetPerTcp6ConnectionEStats(&row.v6(), group.kind(), &value, 0, 1, 0),
        }
    };
    os_result(status)
}

#[derive(Clone, Copy)]
struct Lease {
    count: usize,
    data_was_enabled: bool,
    path_was_enabled: bool,
}
static LEASES: OnceLock<Mutex<BTreeMap<Key, Lease>>> = OnceLock::new();
fn leases() -> &'static Mutex<BTreeMap<Key, Lease>> {
    LEASES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

pub(crate) struct Session {
    key: Key,
}

impl Session {
    pub(crate) fn open(key: &Key) -> Result<Self, Error> {
        let mut leases = leases()
            .lock()
            .map_err(|_| Error::System("TCP statistics lease lock poisoned".into()))?;
        let row = verified(key)?;
        if !matches!(row.state(), 5..=10) {
            return Err(Error::Unsupported(
                "TCP statistics require an established connection".into(),
            ));
        }
        if let Some(lease) = leases.get_mut(key) {
            lease.count = lease
                .count
                .checked_add(1)
                .ok_or_else(|| Error::System("Too many TCP statistics sessions".into()))?;
            return Ok(Self { key: key.clone() });
        }
        let (data_was_enabled, _) = get::<TCP_ESTATS_DATA_ROD_v0>(row, Group::Data)?;
        let (path_was_enabled, _) = get::<TCP_ESTATS_PATH_ROD_v0>(row, Group::Path)?;
        let lease = Lease {
            count: 1,
            data_was_enabled,
            path_was_enabled,
        };
        let mut changed_data = false;
        let mut changed_path = false;
        let enabled = (|| {
            if !data_was_enabled {
                set(verified(key)?, Group::Data, true)?;
                changed_data = true;
            }
            if !path_was_enabled {
                set(verified(key)?, Group::Path, true)?;
                changed_path = true;
            }
            verified(key)?;
            Ok(())
        })();
        if let Err(error) = enabled {
            restore(
                key,
                Lease {
                    count: 0,
                    data_was_enabled: !changed_data,
                    path_was_enabled: !changed_path,
                },
            );
            return Err(error);
        }
        leases.insert(key.clone(), lease);
        Ok(Self { key: key.clone() })
    }

    pub(crate) fn sample(&mut self) -> Result<Sample, Error> {
        let row = verified(&self.key)?;
        let data = get::<TCP_ESTATS_DATA_ROD_v0>(row, Group::Data);
        let path = get::<TCP_ESTATS_PATH_ROD_v0>(row, Group::Path);
        // Discard all buffers if a connection disappeared or changed during the
        // reads, including when a native read itself failed.
        verified(&self.key)?;
        let (data_enabled, data) = data?;
        let (path_enabled, path) = path?;
        Ok(make_sample(
            Instant::now(),
            data_enabled,
            data,
            path_enabled,
            path,
        ))
    }
}

fn make_sample(
    at: Instant,
    data_enabled: bool,
    data: TCP_ESTATS_DATA_ROD_v0,
    path_enabled: bool,
    path: TCP_ESTATS_PATH_ROD_v0,
) -> Sample {
    Sample {
        at,
        rtt: (path_enabled && path.CountRtt != 0 && path.SmoothedRtt != u32::MAX)
            .then(|| Duration::from_millis(u64::from(path.SmoothedRtt))),
        retransmitted_segments: path_enabled.then_some(u64::from(path.PktsRetrans)),
        sent_acked: data_enabled.then_some(data.ThruBytesAcked),
        received: data_enabled.then_some(data.ThruBytesReceived),
        discontinuous: false,
    }
}

fn restore(key: &Key, lease: Lease) {
    // External tools have no ownership tokens in EStats. Restoration is best
    // effort and only coordinated for sessions within this Toolbox process.
    for (group, originally_enabled) in [
        (Group::Path, lease.path_was_enabled),
        (Group::Data, lease.data_was_enabled),
    ] {
        if !originally_enabled && let Ok(row) = verified(key) {
            let _ = set(row, group, false);
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let Ok(mut leases) = leases().lock() else {
            return;
        };
        let Some(lease) = leases.get_mut(&self.key) else {
            return;
        };
        lease.count -= 1;
        if lease.count == 0
            && let Some(lease) = leases.remove(&self.key)
        {
            restore(&self.key, lease);
        }
    }
}

#[cfg(test)]
#[path = "windows/tests.rs"]
mod tests;
