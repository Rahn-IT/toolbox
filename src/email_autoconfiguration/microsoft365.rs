use serde::Deserialize;

use super::{http, report};

// Microsoft documents this public Autodiscover V2 query in its NAA FAQ.
pub(super) fn url(mailbox: Option<&str>) -> reqwest::Url {
    let mut url =
        reqwest::Url::parse("https://outlook.office365.com/autodiscover/autodiscover.json/v1.0/")
            .expect("fixed Microsoft URL");
    if let Some(mailbox) = mailbox {
        url.path_segments_mut()
            .expect("HTTP URL has path segments")
            .pop_if_empty()
            .push(mailbox);
    }
    url.query_pairs_mut()
        .append_pair("Protocol", "EWS")
        .append_pair("ServerLocation", "true");
    url
}

// Only these documented Microsoft authorities share Outlook approval.
pub(super) fn approval_domain(url: &reqwest::Url) -> Option<&str> {
    let host = url.host_str()?.trim_end_matches('.');
    Some(match host {
        "outlook.office365.com" | "autodiscover-s.outlook.com" | "autodiscover.outlook.com" => {
            "outlook.com"
        }
        _ => host,
    })
}

#[derive(Deserialize)]
struct Response {
    #[serde(rename = "Protocol")]
    protocol: Option<String>,
    #[serde(rename = "Url")]
    url: Option<String>,
    #[serde(rename = "ErrorCode")]
    error: Option<serde_json::Value>,
    #[serde(rename = "ServerLocation")]
    server_location: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub(super) enum Error {
    #[error("Invalid Microsoft 365 discovery JSON")]
    Json,
    #[error("Unsupported or missing discovery protocol")]
    Protocol,
    #[error("Invalid or missing HTTPS EWS endpoint")]
    Endpoint,
    #[error("Discovery response exceeds the 1 MiB limit")]
    Limit,
}

pub(super) fn parse(body: &[u8]) -> Result<Option<report::Candidate>, Error> {
    if body.len() > http::BODY_LIMIT {
        return Err(Error::Limit);
    }
    let response: Response = serde_json::from_slice(body).map_err(|_| Error::Json)?;
    if response.error.is_some() {
        return Ok(None);
    }
    if !response
        .protocol
        .as_deref()
        .is_some_and(|protocol| protocol.eq_ignore_ascii_case("ews"))
    {
        return Err(Error::Protocol);
    }
    let url = response
        .url
        .as_deref()
        .filter(|url| url.len() <= 8192)
        .and_then(|url| reqwest::Url::parse(url).ok())
        .filter(|url| url.scheme() == "https")
        .ok_or(Error::Endpoint)?;
    let mut candidate = report::Candidate::new(report::Service::Ews);
    candidate.endpoint = Some(report::Endpoint::url(url).map_err(|_| Error::Endpoint)?);
    if let Some(location) = response.server_location {
        candidate.notes.push(format!(
            "Server location: {}",
            location.chars().take(128).collect::<String>()
        ));
    }
    Ok(Some(candidate))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::email_autoconfiguration::discovery::Authentication;

    #[test]
    fn query_uses_a_single_encoded_mailbox_segment_and_fixed_microsoft_authority() {
        let query = url(Some("alice@example.com"));
        assert_eq!(query.host_str(), Some("outlook.office365.com"));
        assert_eq!(
            query.path(),
            "/autodiscover/autodiscover.json/v1.0/alice@example.com"
        );
        assert_eq!(
            query.query_pairs().collect::<Vec<_>>(),
            [
                ("Protocol".into(), "EWS".into()),
                ("ServerLocation".into(), "true".into())
            ]
        );
        let escaped = url(Some("a/b?c#d@example.com"));
        assert!(escaped.path().contains("a%2Fb%3Fc%23d@example.com"));
        assert_eq!(escaped.query_pairs().count(), 2);
    }

    #[test]
    fn json_preserves_the_ews_url_and_distinguishes_absence_from_malformed_data() {
        let candidate = parse(br#"{"Protocol":"Ews","Url":"https://outlook.office365.com/EWS/Exchange.asmx","ServerLocation":"ExchangeOnline"}"#).unwrap().unwrap();
        assert_eq!(candidate.service, report::Service::Ews);
        let endpoint = candidate.endpoint.unwrap();
        assert_eq!(endpoint.port(), 443);
        assert_eq!(endpoint.address_url().unwrap().path(), "/EWS/Exchange.asmx");
        assert!(
            parse(br#"{"ErrorCode":"UserNotFound","ErrorMessage":"Not found"}"#)
                .unwrap()
                .is_none()
        );
        for body in [
            br#"{}"#.as_slice(),
            br#"{"Protocol":"IMAP","Url":"https://example.com/"}"#,
            br#"{"Protocol":"Ews","Url":"http://example.com/EWS"}"#,
            br#"{"Protocol":"Ews","Url":"https://alice:SECRET@example.com/EWS"}"#,
            br#"{"Protocol":"Ews","Url":"https://example.com:0/EWS"}"#,
            br#"{"Protocol":"Ews","Url":"https://example.com/EWS#fragment"}"#,
            b"not json",
        ] {
            let error = parse(body).unwrap_err();
            assert!(!error.to_string().contains("SECRET"));
        }
        assert!(matches!(
            parse(&vec![b' '; http::BODY_LIMIT + 1]),
            Err(Error::Limit)
        ));
    }

    #[test]
    fn microsoft_credentials_need_outlook_approval_and_never_follow_similar_hostnames() {
        let custom = Authentication::new(
            "alice@example.com".into(),
            "test-password".into(),
            vec!["example.com".into()],
        );
        assert!(!custom.approves(&url(Some("alice@example.com"))));
        let outlook = Authentication::new(
            "alice@outlook.com".into(),
            "test-password".into(),
            vec!["outlook.com".into()],
        );
        for destination in [
            "https://outlook.office365.com/autodiscover/autodiscover.json",
            "https://autodiscover-s.outlook.com/autodiscover/autodiscover.xml",
            "https://autodiscover.outlook.com/autodiscover/autodiscover.xml",
        ] {
            assert!(outlook.approves(&reqwest::Url::parse(destination).unwrap()));
        }
        for destination in [
            "http://outlook.office365.com/autodiscover/autodiscover.json",
            "https://outlook.office365.com.evil.test/autodiscover.json",
            "https://outlook.com.evil.test/autodiscover.xml",
            "https://login.microsoftonline.com/",
            "https://other.office365.com/",
        ] {
            assert!(
                !outlook.approves(&reqwest::Url::parse(destination).unwrap()),
                "{destination}"
            );
        }
        let approved = Authentication::new(
            "alice@example.com".into(),
            "test-password".into(),
            vec!["outlook.com".into()],
        );
        assert!(approved.approves(&url(Some("alice@example.com"))));
    }
}
