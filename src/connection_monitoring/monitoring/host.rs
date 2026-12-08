use iced::task::{Sipper, sipper};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    time::{Duration, SystemTime},
};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug)]
pub struct Event {
    pub at: SystemTime,
    pub source: &'static str,
    pub detail: String,
}

impl Event {
    pub fn now(source: &'static str, detail: impl Into<String>) -> Self {
        Self {
            at: SystemTime::now(),
            source,
            detail: detail.into(),
        }
    }
}

#[derive(serde::Deserialize, Clone)]
struct Process {
    pid: u32,
    path: Option<String>,
    start: Option<String>,
}

#[derive(serde::Deserialize)]
struct Power {
    record: u64,
    millis: u64,
    sleep: bool,
}

#[derive(Default, serde::Deserialize)]
struct Snapshot {
    processes: Vec<Process>,
    power: Option<Vec<Power>>,
    #[serde(skip)]
    interfaces: BTreeMap<String, String>,
    #[serde(skip)]
    suspend_count: Option<u64>,
    #[cfg(target_os = "linux")]
    #[serde(skip)]
    uptime: Option<(Duration, std::time::Instant)>,
}

#[cfg(windows)]
async fn snapshot(since: SystemTime) -> Result<Snapshot, String> {
    use std::time::UNIX_EPOCH;
    let exe = crate::quick_tools::system::executable("WindowsPowerShell/v1.0/powershell.exe")?;
    let millis = since
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let script = format!(
        r#"
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$processes=@(Get-Process | Where-Object Id -ne $PID | ForEach-Object {{
    $path=$null; $start=$null
    try {{ $path=$_.Path; $start=$_.StartTime.ToUniversalTime().Ticks.ToString() }} catch {{}}
    @{{pid=$_.Id; path=$path; start=$start}}
}})
$since=[DateTimeOffset]::FromUnixTimeMilliseconds({millis}).LocalDateTime
try {{
    $events=@(Get-WinEvent -FilterHashtable @{{LogName='System';ProviderName='Microsoft-Windows-Kernel-Power';Id=42,107;StartTime=$since}} -ErrorAction Stop | Sort-Object RecordId | ForEach-Object {{
        @{{record=$_.RecordId;millis=([DateTimeOffset]$_.TimeCreated).ToUnixTimeMilliseconds();sleep=($_.Id -eq 42)}}
    }})
}} catch {{ if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {{ $events=@() }} else {{ $events=$null }} }}
ConvertTo-Json -Depth 3 -Compress -InputObject @{{processes=$processes;power=$events}}
"#
    );
    let mut cmd = tokio::process::Command::new(exe);
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(0x0800_0000)
        .kill_on_drop(true);
    let output = tokio::time::timeout(Duration::from_secs(12), cmd.output())
        .await
        .map_err(|_| "Host observation timed out".to_string())?
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_owned());
    }
    let mut result: Snapshot = serde_json::from_slice(&output.stdout).map_err(|e| e.to_string())?;
    result.interfaces = tokio::task::spawn_blocking(crate::windows_network::adapters)
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter(|a| a.if_type() != ipconfig::IfType::SoftwareLoopback)
        .map(|a| {
            (
                a.friendly_name().to_owned(),
                if a.oper_status() == ipconfig::OperStatus::IfOperStatusUp {
                    let mut ips = a.ip_addresses().to_vec();
                    ips.sort_unstable();
                    format!(
                        "Up · {}",
                        ips.iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                } else {
                    "Down".into()
                },
            )
        })
        .collect();
    Ok(result)
}

#[cfg(target_os = "linux")]
async fn snapshot(_: SystemTime) -> Result<Snapshot, String> {
    tokio::task::spawn_blocking(|| {
        use std::fs;
        let mut result = Snapshot::default();
        for dir in fs::read_dir("/proc")?.flatten() {
            let Some(pid) = dir.file_name().to_str().and_then(|s| s.parse().ok()) else {
                continue;
            };
            let start = || {
                fs::read_to_string(dir.path().join("stat"))
                    .ok()
                    .and_then(|s| {
                        Some(s.rsplit_once(')')?.1.split_whitespace().nth(19)?.to_owned())
                    })
            };
            let before = start();
            let path = fs::read_link(dir.path().join("exe"))
                .ok()
                .map(|p| p.to_string_lossy().into_owned());
            let after = start();
            if before == after {
                result.processes.push(Process {
                    pid,
                    path,
                    start: after,
                });
            }
        }
        for dir in fs::read_dir("/sys/class/net")?.flatten() {
            let name = dir.file_name().to_string_lossy().into_owned();
            if name != "lo" {
                if let Ok(status) = fs::read_to_string(dir.path().join("operstate")) {
                    result.interfaces.insert(name, status.trim().into());
                }
            }
        }
        result.suspend_count = fs::read_to_string("/sys/power/suspend_stats/success")
            .ok()
            .and_then(|s| s.trim().parse().ok());
        // Linux uptime includes suspend. CLOCK_MONOTONIC, used by Instant, excludes it.
        result.uptime = fs::read_to_string("/proc/uptime")
            .ok()
            .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
            .and_then(|secs| Duration::try_from_secs_f64(secs).ok())
            .map(|boot| (boot, std::time::Instant::now()));
        std::io::Result::Ok(result)
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())
}

#[cfg(not(any(windows, target_os = "linux")))]
async fn snapshot(_: SystemTime) -> Result<Snapshot, String> {
    Err("Host observations unavailable".into())
}

async fn owners(remote: SocketAddr) -> Result<BTreeSet<u32>, String> {
    let rows = tokio::task::spawn_blocking(move || {
        let mut rows = crate::tcp_statistics::connections()?;
        rows.retain(|c| c.remote == remote && crate::tcp_statistics::is_open(&c.state));
        super::probes::exclude_probes(&mut rows);
        Ok::<_, crate::tcp_statistics::Error>(rows)
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())?;
    if rows.is_empty() {
        return Ok(BTreeSet::new());
    }
    Ok(crate::connection_monitoring::connections::enrich(rows)
        .await
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter_map(|e| e.pid)
        .collect())
}

pub(super) fn watch(remote: SocketAddr, cancel: CancellationToken) -> impl Sipper<(), Event> {
    sipper(move |mut out| async move {
        let mut previous: Option<Snapshot> = None;
        let mut paths = BTreeSet::new();
        let mut since = SystemTime::now();
        let mut last_tick = since;
        let mut failed = false;
        let mut last_power = None;
        let mut last_route = None;
        let mut tick = tokio::time::interval(Duration::from_secs(15));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! { biased; _ = cancel.cancelled() => return, _ = tick.tick() => {} }
            let now = SystemTime::now();
            if let Ok(gap) = now.duration_since(last_tick)
                && gap > Duration::from_secs(35)
            {
                out.send(Event::now("Sampling gap", format!("{} s", gap.as_secs())))
                    .await;
            }
            last_tick = now;
            let (result, observed, route) = tokio::select! {
                _ = cancel.cancelled() => return,
                result = async {tokio::join!(snapshot(since),owners(remote),route(remote))} => result
            };
            if last_route.as_ref() != Some(&route) {
                out.send(Event::now("Endpoint route", route.clone())).await;
                last_route = Some(route);
            }
            let current = match result {
                Err(e) => {
                    if !failed {
                        out.send(Event::now("Host unavailable", e)).await;
                    }
                    failed = true;
                    continue;
                }
                Ok(s) => s,
            };
            if failed {
                out.send(Event::now("Host observations", "Resumed")).await;
                failed = false;
            }
            if let Some(power) = &current.power {
                for event in power {
                    if last_power.is_none_or(|id| event.record > id) {
                        out.send(Event {
                            at: SystemTime::UNIX_EPOCH + Duration::from_millis(event.millis),
                            source: "Power",
                            detail: if event.sleep { "Sleep" } else { "Resume" }.into(),
                        })
                        .await;
                        last_power = Some(event.record);
                    }
                }
            }
            since = now;
            if let Ok(pids) = observed {
                for p in &current.processes {
                    if pids.contains(&p.pid)
                        && p.start.is_some()
                        && let Some(path) = &p.path
                        && paths.insert(path.clone())
                    {
                        out.send(Event::now("Watching program", path.clone())).await;
                    }
                }
            }
            if let Some(old) = &previous {
                for (name, status) in &current.interfaces {
                    if old.interfaces.get(name) != Some(status) {
                        out.send(Event::now("Adapter", format!("{name} · {status}")))
                            .await;
                    }
                }
                for name in old
                    .interfaces
                    .keys()
                    .filter(|name| !current.interfaces.contains_key(*name))
                {
                    out.send(Event::now("Adapter", format!("{name} · Removed")))
                        .await;
                }
                let suspended = current
                    .suspend_count
                    .zip(old.suspend_count)
                    .is_some_and(|(new, old)| new > old);
                #[cfg(target_os = "linux")]
                let slept = current
                    .uptime
                    .zip(old.uptime)
                    .map(|((now, awake), (then, previous))| {
                        now.saturating_sub(then)
                            .saturating_sub(awake.saturating_duration_since(previous))
                    })
                    .filter(|d| *d >= Duration::from_secs(2));
                #[cfg(not(target_os = "linux"))]
                let slept = None::<Duration>;
                if suspended || slept.is_some() {
                    out.send(Event::now(
                        "Power",
                        slept.map_or_else(
                            || "Resumed after suspend".into(),
                            |d| format!("Sleep / resume · {} s suspended", d.as_secs()),
                        ),
                    ))
                    .await;
                }
                for (from, to, label) in [
                    (&old.processes, &current.processes, "Exited"),
                    (&current.processes, &old.processes, "Started"),
                ] {
                    for p in from.iter().filter(|p| {
                        p.path.as_ref().is_some_and(|path| paths.contains(path))
                            && p.start.is_some()
                    }) {
                        if !to
                            .iter()
                            .any(|q| q.pid == p.pid && (q.start.is_none() || q.start == p.start))
                        {
                            let name = std::path::Path::new(p.path.as_ref().unwrap())
                                .file_name()
                                .unwrap_or_default()
                                .to_string_lossy();
                            out.send(Event::now(
                                "Program",
                                format!("{name} · {label} · PID {}", p.pid),
                            ))
                            .await;
                        }
                    }
                }
            } else {
                if paths.is_empty() {
                    out.send(Event::now("Program", "Owner unavailable")).await;
                }
                let power_available = current.power.is_some() || current.suspend_count.is_some();
                #[cfg(target_os = "linux")]
                let power_available = power_available || current.uptime.is_some();
                if !power_available {
                    out.send(Event::now("Power", "Sleep events unavailable"))
                        .await;
                }
            }
            previous = Some(current);
        }
    })
}

async fn route(remote: SocketAddr) -> String {
    if matches!(remote,SocketAddr::V6(v6) if v6.scope_id()!=0) {
        return "Scoped route unavailable".into();
    }
    match crate::network_scanner::interfaces::route_details(remote.ip()).await {
        Ok(route) => {
            let mut fields = vec![route.source.to_string()];
            fields.extend(route.interface);
            if let Some(gateway) = route.gateway {
                fields.push(format!("via {gateway}"));
            }
            fields.join(" · ")
        }
        Err(e) => format!("Lookup unavailable · {e}"),
    }
}

#[cfg(all(test, any(windows, target_os = "linux")))]
mod tests {
    use super::*;
    #[tokio::test]
    async fn host_snapshot_recognizes_live_owner_with_start_marker() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let remote = listener.local_addr().unwrap();
        let _client = std::net::TcpStream::connect(remote).unwrap();
        let _peer = listener.accept().unwrap();
        let current = snapshot(SystemTime::now()).await.unwrap();
        assert!(owners(remote).await.unwrap().contains(&std::process::id()));
        assert!(
            current
                .processes
                .iter()
                .any(|p| p.pid == std::process::id() && p.path.is_some() && p.start.is_some())
        );
    }
}
