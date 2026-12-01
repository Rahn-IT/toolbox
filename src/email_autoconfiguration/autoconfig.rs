//! Thunderbird-style configuration parsing without choosing away alternatives.

use super::{input, report, xml};

pub(crate) fn parse(
    text: &str,
    target: &input::Target,
) -> Result<Vec<report::Candidate>, xml::Error> {
    let document = xml::parse(text)?;
    let root = document.root_element();
    if !root.has_tag_name("clientConfig") || root.tag_name().namespace().is_some() {
        return Err(xml::Error::Schema("expected clientConfig"));
    }
    let mut candidates = Vec::new();
    let providers: Vec<_> = root
        .children()
        .filter(|node| node.has_tag_name("emailProvider") && node.tag_name().namespace().is_none())
        .collect();
    if providers.is_empty() {
        return Err(xml::Error::Schema("missing emailProvider"));
    }
    for provider in providers {
        for server in provider.children().filter(|node| {
            node.tag_name().namespace().is_none()
                && (node.has_tag_name("incomingServer") || node.has_tag_name("outgoingServer"))
        }) {
            let service = report::Service::parse(server.attribute("type").unwrap_or("unknown"));
            let mut candidate = report::Candidate::new(service);
            if matches!(candidate.service, report::Service::Other(_)) {
                candidate.declaration = report::Declaration::Metadata;
            }
            let host = xml::value(server, "hostname").map(|value| target.expand(&value));
            let port = xml::value(server, "port");
            match (
                host.as_deref(),
                port.as_deref().and_then(|port| port.parse::<u16>().ok()),
            ) {
                (Some(host), Some(port)) => match report::Endpoint::host(host, port) {
                    Ok(endpoint) => candidate.endpoint = Some(endpoint),
                    Err(_) => candidate
                        .notes
                        .push(format!("Invalid or unresolved endpoint: {host}:{port}")),
                },
                _ => candidate.notes.push(format!(
                    "Missing or invalid hostname/port: {}:{}",
                    host.as_deref().unwrap_or("(missing)"),
                    port.as_deref().unwrap_or("(missing)")
                )),
            }
            candidate.username = xml::value(server, "username").map(|value| target.expand(&value));
            for child in server
                .children()
                .filter(|child| child.is_element() && child.tag_name().namespace().is_none())
            {
                match child.tag_name().name() {
                    "socketType" => candidate.socket_types.push(xml::text(child)),
                    "authentication" => candidate.authentication.push(xml::text(child)),
                    _ => {}
                }
            }
            candidates.push(candidate);
        }
    }
    Ok(candidates)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_every_server_and_option_without_server_passwords() {
        let target = input::Target::parse("Alice@example.com").unwrap();
        let xml = r#"<clientConfig version="1.1"><emailProvider id="example.com"><incomingServer type="imap"><hostname>imap.%EMAILDOMAIN%</hostname><port>993</port><socketType>SSL</socketType><socketType>STARTTLS</socketType><authentication>OAuth2</authentication><authentication>password-cleartext</authentication><username>%EMAILLOCALPART%</username><password>DO-NOT-STORE</password></incomingServer><incomingServer type="imap"><hostname>second.example.com</hostname><port>143</port></incomingServer><outgoingServer type="smtp"><hostname>smtp.example.com</hostname><port>587</port></outgoingServer></emailProvider></clientConfig>"#;
        let candidates = parse(xml, &target).unwrap();
        assert_eq!(candidates.len(), 3);
        assert_eq!(candidates[0].socket_types, ["SSL", "STARTTLS"]);
        assert_eq!(candidates[0].authentication.len(), 2);
        assert_eq!(candidates[0].username.as_deref(), Some("Alice"));
        assert!(!format!("{candidates:?}").contains("DO-NOT-STORE"));
    }

    #[test]
    fn retains_invalid_entries_beside_valid_ones() {
        let target = input::Target::parse("example.com").unwrap();
        let values = parse(r#"<clientConfig><emailProvider><incomingServer type="imap"><hostname>%EMAILADDRESS%</hostname><port>0</port><username>%CUSTOM%</username></incomingServer><outgoingServer type="smtp"><hostname>smtp.example.com</hostname><port>465</port></outgoingServer></emailProvider></clientConfig>"#, &target).unwrap();
        assert!(values[0].endpoint.is_none());
        assert_eq!(values[0].username.as_deref(), Some("%CUSTOM%"));
        assert!(values[1].endpoint.is_some());
        assert!(
            parse(
                "<clientConfig xmlns='wrong'><emailProvider/></clientConfig>",
                &target
            )
            .is_err()
        );
    }
}
