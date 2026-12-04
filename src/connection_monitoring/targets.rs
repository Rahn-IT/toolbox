use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
};

use super::Entry;

#[derive(Clone, Debug)]
pub(super) struct Group {
    pub remote: SocketAddr,
    pub members: Vec<Entry>,
    pub programs: String,
}

pub(super) fn groups(
    entries: &[Entry],
    names: &BTreeMap<u32, Option<String>>,
    query: &str,
) -> Vec<Group> {
    let query = query.trim().to_lowercase();
    let mut targets = BTreeMap::<SocketAddr, Vec<Entry>>::new();
    for entry in entries.iter().filter(|entry| {
        crate::tcp_statistics::is_open(&entry.state)
            && !entry.remote.ip().is_unspecified()
            && entry.remote.port() != 0
    }) {
        targets.entry(entry.remote).or_default().push(entry.clone());
    }
    targets
        .into_iter()
        .filter_map(|(remote, mut members)| {
            members.sort();
            let programs = members
                .iter()
                .filter_map(|entry| entry.pid)
                .map(|pid| {
                    names
                        .get(&pid)
                        .and_then(Option::as_ref)
                        .cloned()
                        .unwrap_or_else(|| pid.to_string())
                })
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>()
                .join(", ");
            let matches = query.is_empty()
                || remote.to_string().to_lowercase().contains(&query)
                || members.len().to_string().contains(&query)
                || programs.to_lowercase().contains(&query);
            if !matches {
                return None;
            }
            Some(Group {
                remote,
                members,
                programs,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(local: &str, remote: &str, state: &str, pid: Option<u32>) -> Entry {
        Entry {
            local: local.parse().unwrap(),
            remote: remote.parse().unwrap(),
            state: state.into(),
            pid,
            key: None,
        }
    }

    #[test]
    fn member_search_keeps_the_whole_target_and_summarizes_distinct_programs() {
        let entries = [
            entry(
                "192.0.2.1:50001",
                "203.0.113.1:443",
                "Established",
                Some(10),
            ),
            entry("192.0.2.1:50002", "203.0.113.1:443", "CloseWait", Some(20)),
            entry("192.0.2.2:50003", "203.0.113.1:443", "SynSent", Some(30)),
            entry("192.0.2.1:50004", "203.0.113.1:443", "Established", None),
        ];
        let names = BTreeMap::from([
            (10, Some("Firefox".into())),
            (20, Some("Firefox".into())),
            (30, None),
        ]);
        for query in ["", " FIREFOX ", "30", "203.0.113.1", "443"] {
            let groups = groups(&entries, &names, query);
            assert_eq!(groups.len(), 1, "query {query}");
            assert_eq!(groups[0].members.len(), 4, "query {query}");
            assert_eq!(groups[0].programs, "30, Firefox");
            assert!(groups[0].members.iter().all(|member| member.key.is_none()));
        }
        assert!(groups(&entries, &names, "thunderbird").is_empty());
        assert!(groups(&entries, &names, "50001").is_empty());
        assert!(groups(&entries, &names, "192.0.2.2").is_empty());
    }

    #[test]
    fn search_matches_visible_columns_not_hidden_local_addresses() {
        let entries = [
            entry("192.168.1.10:50001", "1.1.1.1:443", "Established", Some(10)),
            entry(
                "192.168.1.10:50002",
                "192.168.2.20:993",
                "Established",
                Some(20),
            ),
        ];
        let names = BTreeMap::from([(10, Some("Firefox".into())), (20, Some("Mail".into()))]);
        let found = groups(&entries, &names, "192.168.");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].remote, "192.168.2.20:993".parse().unwrap());
        assert_eq!(groups(&entries, &names, "FIREFOX").len(), 1);
        assert_eq!(groups(&entries, &names, "993").len(), 1);

        let mut entries: Vec<_> = (0..8)
            .map(|offset| {
                entry(
                    &format!("192.168.1.10:{}", 50000 + offset),
                    "10.0.0.1:25",
                    "Established",
                    None,
                )
            })
            .collect();
        entries.push(entry(
            "192.168.1.10:50009",
            "10.0.0.2:25",
            "Established",
            None,
        ));
        let found = groups(&entries, &BTreeMap::new(), "8");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].members.len(), 8);
    }

    #[test]
    fn distinct_ports_families_and_ipv6_scopes_stay_separate_and_sorted() {
        let mut entries = vec![
            entry("192.0.2.1:50001", "203.0.113.1:993", "Established", None),
            entry("192.0.2.1:50002", "203.0.113.1:443", "Established", None),
            entry(
                "[2001:db8::1]:50003",
                "[2001:db8::2]:443",
                "Established",
                None,
            ),
            entry("[fe80::1%4]:50004", "[fe80::2%4]:443", "Established", None),
            entry("[fe80::1%5]:50005", "[fe80::2%5]:443", "Established", None),
        ];
        let targets = groups(&entries, &BTreeMap::new(), "");
        assert_eq!(targets.len(), 5);
        assert!(
            targets
                .windows(2)
                .all(|pair| pair[0].remote < pair[1].remote)
        );
        assert!(targets.iter().all(|target| target.members.len() == 1));
        entries.reverse();
        assert_eq!(
            targets
                .iter()
                .map(|target| target.remote)
                .collect::<Vec<_>>(),
            groups(&entries, &BTreeMap::new(), "")
                .iter()
                .map(|target| target.remote)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn listeners_terminal_rows_and_missing_peers_are_excluded_from_counts() {
        let entries = [
            entry("127.0.0.1:8080", "0.0.0.0:0", "Listen", Some(1)),
            entry("[::1]:8080", "[::]:0", "Listen", Some(1)),
            entry("192.0.2.1:50001", "203.0.113.1:443", "TimeWait", Some(1)),
            entry("192.0.2.1:50002", "203.0.113.1:443", "Closed", Some(1)),
            entry("192.0.2.1:50003", "203.0.113.1:443", "DeleteTcb", Some(1)),
            entry("192.0.2.1:50004", "0.0.0.0:443", "SynSent", Some(1)),
            entry("192.0.2.1:50005", "203.0.113.1:0", "Established", Some(1)),
            entry("192.0.2.1:50006", "203.0.113.1:443", "Established", None),
            entry("192.0.2.1:50007", "203.0.113.1:443", "FinWait1", None),
        ];
        let targets = groups(&entries, &BTreeMap::new(), "");
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].members.len(), 2);
        assert!(targets[0].programs.is_empty());
        assert!(groups(&[], &BTreeMap::new(), "").is_empty());
    }
}
