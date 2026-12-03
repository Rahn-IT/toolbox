use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use super::Entry;

pub(super) fn with_pids(entries: Vec<(Entry, u64)>, proc: &Path) -> Vec<Entry> {
    let wanted: BTreeSet<_> = entries
        .iter()
        .map(|(_, inode)| *inode)
        .filter(|inode| *inode != 0)
        .collect();
    let mut owners = BTreeMap::<u64, u32>::new();
    if let Ok(processes) = fs::read_dir(proc) {
        for process in processes.flatten() {
            let Some(pid) = process
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
            else {
                continue;
            };
            let Ok(descriptors) = fs::read_dir(process.path().join("fd")) else {
                continue;
            };
            for descriptor in descriptors.flatten() {
                let Ok(target) = fs::read_link(descriptor.path()) else {
                    continue;
                };
                let Some(inode) = target
                    .to_str()
                    .and_then(|target| target.strip_prefix("socket:["))
                    .and_then(|target| target.strip_suffix(']'))
                    .and_then(|inode| inode.parse::<u64>().ok())
                else {
                    continue;
                };
                if wanted.contains(&inode) {
                    // Shared sockets get one deterministic PID, regardless of traversal order.
                    owners
                        .entry(inode)
                        .and_modify(|owner| *owner = (*owner).min(pid))
                        .or_insert(pid);
                }
            }
        }
    }
    let mut entries: Vec<_> = entries
        .into_iter()
        .map(|(mut entry, inode)| {
            entry.pid = owners.get(&inode).copied();
            entry
        })
        .collect();
    entries.sort();
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_process_information_keeps_the_connection_without_a_pid() {
        let entry = Entry {
            local: "127.0.0.1:1234".parse().unwrap(),
            remote: "127.0.0.1:443".parse().unwrap(),
            state: "Established".into(),
            pid: None,
            key: None,
        };
        let entries = with_pids(
            vec![(entry.clone(), 42)],
            Path::new("/nonexistent-toolbox-proc"),
        );
        assert_eq!(entries, [entry]);
    }

    #[cfg(unix)]
    #[test]
    fn shared_socket_uses_lowest_pid_and_ignores_disappeared_descriptors() {
        use std::{
            os::unix::fs::symlink,
            time::{SystemTime, UNIX_EPOCH},
        };
        let root = std::env::temp_dir().join(format!(
            "toolbox-proc-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        for pid in [200, 100] {
            fs::create_dir_all(root.join(format!("{pid}/fd"))).unwrap();
            symlink("socket:[42]", root.join(format!("{pid}/fd/3"))).unwrap();
            symlink("socket:[999]", root.join(format!("{pid}/fd/4"))).unwrap();
        }
        fs::write(root.join("100/fd/5"), "not a symlink").unwrap();
        fs::create_dir_all(root.join("300")).unwrap();
        let entry = Entry {
            local: "127.0.0.1:1234".parse().unwrap(),
            remote: "127.0.0.1:443".parse().unwrap(),
            state: "Established".into(),
            pid: None,
            key: None,
        };
        let entries = with_pids(vec![(entry, 42)], &root);
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(entries[0].pid, Some(100));
    }
}
