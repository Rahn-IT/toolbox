pub(super) fn fields(record: &str) -> Vec<(String, String)> {
    record
        .split(';')
        .filter_map(|field| {
            let field = field.trim();
            if field.is_empty() {
                return None;
            }
            let Some((tag, value)) = field.split_once('=') else {
                return Some(("Unparsed tag".into(), field.into()));
            };
            let tag = tag.trim();
            let value = value.trim();
            let key = tag.to_ascii_lowercase();
            let label = match key.as_str() {
                "v" => return None,
                "p" => "Policy",
                "sp" => "Subdomain policy",
                "np" => "Nonexistent subdomain policy",
                "adkim" => "DKIM alignment",
                "aspf" => "SPF alignment",
                "rua" => "Aggregate reports",
                "ruf" => "Failure reports",
                "fo" => "Failure reporting",
                "t" => "Test mode",
                "psd" => "Public suffix domain",
                "pct" => "Sampling (historic)",
                "ri" => "Report interval (historic)",
                "rf" => "Report format (historic)",
                _ => tag,
            };
            let description = match (key.as_str(), value) {
                ("p" | "sp" | "np", "none") => "No requested handling for DMARC failures".into(),
                ("p" | "sp" | "np", "quarantine") => {
                    "Request quarantine for messages failing DMARC".into()
                }
                ("p" | "sp" | "np", "reject") => {
                    "Request rejection of messages failing DMARC".into()
                }
                ("adkim" | "aspf", "r") => "Relaxed — organizational domains must match".into(),
                ("adkim" | "aspf", "s") => "Strict — domains must match exactly".into(),
                ("t", "y") => "Enabled — request less strict handling while testing".into(),
                ("t", "n") => "Disabled".into(),
                ("psd", "y") => "Yes".into(),
                ("psd", "n") => "No".into(),
                ("psd", "u") => "Unspecified".into(),
                ("rua" | "ruf", _) => value
                    .split(',')
                    .map(str::trim)
                    .collect::<Vec<_>>()
                    .join(", "),
                ("fo", _) => value
                    .split(':')
                    .map(|option| match option {
                        "0" => "All authentication mechanisms fail aligned checks",
                        "1" => "Any authentication mechanism fails aligned checks",
                        "d" => "DKIM signature verification fails",
                        "s" => "SPF evaluation fails",
                        _ => option,
                    })
                    .collect::<Vec<_>>()
                    .join("; "),
                ("pct", _) if value.parse::<u8>().is_ok_and(|value| value <= 100) => {
                    format!("{value}%")
                }
                ("ri", _) if value.parse::<u64>().is_ok() => format!("{value} seconds"),
                _ => value.to_owned(),
            };
            Some((format!("{label} ({tag})"), description))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn describes_published_values_without_inventing_defaults() {
        let fields = fields(
            "v=DMARC1; p=reject; adkim=s; aspf=r; rua=mailto:a@example.com,mailto:b@example.com; t=y;",
        );
        assert_eq!(fields.len(), 5);
        assert_eq!(
            fields[0],
            (
                "Policy (p)".into(),
                "Request rejection of messages failing DMARC".into()
            )
        );
        assert!(fields[1].1.starts_with("Strict"));
        assert!(fields[2].1.starts_with("Relaxed"));
        assert_eq!(fields[3].1, "mailto:a@example.com, mailto:b@example.com");
        assert!(fields[4].1.starts_with("Enabled"));
    }

    #[test]
    fn unknown_invalid_and_duplicate_values_remain_visible() {
        let fields = fields("v=DMARC1; p=invalid; p=none; x-test=custom; broken; pct=50; ri=86400");
        assert_eq!(fields.len(), 6);
        assert_eq!(fields[0].1, "invalid");
        assert_eq!(fields[2].1, "custom");
        assert_eq!(fields[3].1, "broken");
        assert_eq!(fields[4].1, "50%");
        assert_eq!(fields[5].1, "86400 seconds");
    }
}
