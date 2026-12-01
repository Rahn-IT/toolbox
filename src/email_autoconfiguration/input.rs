//! Validated domain and optional mailbox supplied by the user.

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Target {
    domain: String,
    mailbox: Option<String>,
}

#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub(crate) enum Error {
    #[error("Enter a domain or an email address without a URL, port or display name.")]
    Syntax,
    #[error("Enter an ordinary email address with an unquoted local part.")]
    Mailbox,
    #[error("Enter a DNS domain with valid labels, rather than an IP address.")]
    Domain,
}

impl Target {
    pub(crate) fn parse(raw: &str) -> Result<Self, Error> {
        let raw = raw.trim();
        if raw.is_empty() || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(Error::Syntax);
        }
        let (local, domain) = if let Some((local, domain)) = raw.split_once('@') {
            if domain.contains('@') || !valid_local(local) {
                return Err(Error::Mailbox);
            }
            (Some(local), domain)
        } else {
            (None, raw)
        };
        let domain = domain_name(domain)?;
        let mailbox = local.map(|local| format!("{local}@{domain}"));
        Ok(Self { domain, mailbox })
    }

    pub(crate) fn domain(&self) -> &str {
        &self.domain
    }

    pub(crate) fn mailbox(&self) -> Option<&str> {
        self.mailbox.as_deref()
    }

    pub(crate) fn expand(&self, template: &str) -> String {
        let mut result = template.replace("%EMAILDOMAIN%", &self.domain);
        if let Some(mailbox) = &self.mailbox {
            result = result.replace("%EMAILADDRESS%", mailbox);
            if let Some((local, _)) = mailbox.split_once('@') {
                result = result.replace("%EMAILLOCALPART%", local);
            }
        }
        result
    }
}

pub(crate) fn domain_name(raw: &str) -> Result<String, Error> {
    let raw = raw.strip_suffix('.').unwrap_or(raw);
    if raw.is_empty()
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
        || raw.contains(['/', '\\', ':', '@', '?', '#', '[', ']', '%'])
    {
        return Err(Error::Domain);
    }
    let url = reqwest::Url::parse(&format!("https://{raw}/")).map_err(|_| Error::Domain)?;
    let host = url.host_str().ok_or(Error::Domain)?.to_ascii_lowercase();
    if host.parse::<std::net::IpAddr>().is_ok()
        || host.len() > 253
        || host.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
    {
        return Err(Error::Domain);
    }
    Ok(host)
}

fn valid_local(local: &str) -> bool {
    !local.is_empty()
        && local.len() <= 64
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && local
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".!#$%&'*+-/=?^_`{|}~".contains(&c))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_domain_and_preserves_local_case() {
        let target = Target::parse(" Alice@EXAMPLE.com. ").unwrap();
        assert_eq!(target.domain(), "example.com");
        assert_eq!(target.mailbox(), Some("Alice@example.com"));
        assert_eq!(
            Target::parse("bücher.example").unwrap().domain(),
            "xn--bcher-kva.example"
        );
    }

    #[test]
    fn domain_only_does_not_invent_template_values() {
        let target = Target::parse("example.com").unwrap();
        assert_eq!(
            target.expand("%EMAILADDRESS%/%EMAILLOCALPART%/%EMAILDOMAIN%"),
            "%EMAILADDRESS%/%EMAILLOCALPART%/example.com"
        );
    }

    #[test]
    fn rejects_non_domain_and_non_mailbox_inputs() {
        for raw in [
            "https://example.com",
            "example.com:443",
            "127.0.0.1",
            "[::1]",
            "a@@example.com",
            "Alice <a@example.com>",
            "\"a\"@example.com",
            "a..b@example.com",
            "a@bad..example",
            "-bad.example",
            "x@example.com/path",
        ] {
            assert!(Target::parse(raw).is_err(), "{raw}");
        }
    }
}
