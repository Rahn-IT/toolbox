//! Namespace-aware Outlook POX and MobileSync discovery parsing.

use super::{report, xml};

const ROOT: &str = "http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006";
const POX: &str = "http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a";
const MOBILE: &str =
    "http://schemas.microsoft.com/exchange/autodiscover/mobilesync/responseschema/2006";

#[derive(Clone, Debug)]
pub(crate) enum Response {
    Settings(Vec<report::Candidate>),
    RedirectUrl(String),
    RedirectAddress(String),
    ServiceError { code: String, message: String },
}

pub(crate) fn parse(text: &str) -> Result<Response, xml::Error> {
    let document = xml::parse(text)?;
    let root = document.root_element();
    if !root.has_tag_name((ROOT, "Autodiscover")) {
        return Err(xml::Error::Schema(
            "expected Autodiscover response namespace",
        ));
    }
    let response = root
        .children()
        .find(|node| {
            node.has_tag_name((POX, "Response"))
                || node.has_tag_name((MOBILE, "Response"))
                || node.has_tag_name((ROOT, "Response"))
        })
        .ok_or(xml::Error::Schema("missing supported Response"))?;
    if let Some(error) = xml::child(response, "Error") {
        return Ok(service_error(error));
    }
    if response.tag_name().namespace() == Some(MOBILE) {
        return mobile(response);
    }
    let account = xml::child(response, "Account").ok_or(xml::Error::Schema("missing Account"))?;
    if let Some(error) = xml::child(account, "Error") {
        return Ok(service_error(error));
    }
    match xml::value(account, "Action")
        .map(|value| value.to_ascii_lowercase())
        .as_deref()
    {
        Some("redirecturl") => {
            return xml::value(account, "RedirectUrl")
                .map(Response::RedirectUrl)
                .ok_or(xml::Error::Schema("missing RedirectUrl"));
        }
        Some("redirectaddr") => {
            return xml::value(account, "RedirectAddr")
                .map(Response::RedirectAddress)
                .ok_or(xml::Error::Schema("missing RedirectAddr"));
        }
        Some("settings") => {}
        _ => return Err(xml::Error::Schema("unknown or missing Action")),
    }
    let mut candidates = Vec::new();
    for protocol in account
        .children()
        .filter(|node| node.has_tag_name((POX, "Protocol")))
    {
        let protocol_type = xml::value(protocol, "Type").unwrap_or_else(|| "unknown".into());
        let service = report::Service::parse(&protocol_type);
        let mut candidate = report::Candidate::new(service);
        if matches!(candidate.service, report::Service::Other(_)) {
            candidate.declaration = report::Declaration::Metadata;
        }
        let host = xml::value(protocol, "Server");
        let port = xml::value(protocol, "Port");
        if matches!(
            candidate.service,
            report::Service::CalDav | report::Service::CardDav
        ) && let Some(server) = host.as_deref().filter(|server| server.contains("://"))
        {
            match reqwest::Url::parse(server)
                .ok()
                .and_then(|url| report::Endpoint::url(url).ok())
            {
                Some(endpoint) => candidate.endpoint = Some(endpoint),
                None => candidate.notes.push(invalid_url("Server", server)),
            }
        } else if let (Some(host), Some(port)) = (
            &host,
            port.as_deref().and_then(|value| value.parse::<u16>().ok()),
        ) {
            match report::Endpoint::host(host, port) {
                Ok(endpoint) => candidate.endpoint = Some(endpoint),
                Err(_) => candidate
                    .notes
                    .push(format!("Invalid endpoint: {host}:{port}")),
            }
        } else if host.is_some() || port.is_some() {
            candidate.notes.push(format!(
                "Advertised host/port: {}:{}",
                host.as_deref().unwrap_or("(missing)"),
                port.as_deref().unwrap_or("(missing)")
            ));
        }
        candidate.username = xml::value(protocol, "LoginName");
        for field in ["SSL", "Encryption"] {
            for value in values(protocol, field) {
                candidate.socket_types.push(format!("{field}: {value}"));
            }
        }
        for field in [
            "AuthPackage",
            "AuthRequired",
            "SPA",
            "DomainRequired",
            "DomainName",
        ] {
            for value in values(protocol, field) {
                candidate.authentication.push(format!("{field}: {value}"));
            }
        }
        candidate
            .notes
            .push(format!("Protocol type: {protocol_type}"));
        candidates.push(candidate);
        for container in std::iter::once(protocol).chain(protocol.children().filter(|child| {
            child.has_tag_name((POX, "Internal")) || child.has_tag_name((POX, "External"))
        })) {
            for field in ["EwsUrl", "EmwsUrl", "EwsPartnerUrl", "ASUrl"] {
                for value in values(container, field) {
                    let mut candidate = report::Candidate::new(report::Service::Ews);
                    match reqwest::Url::parse(&value)
                        .ok()
                        .and_then(|url| report::Endpoint::url(url).ok())
                    {
                        Some(endpoint) => candidate.endpoint = Some(endpoint),
                        None => candidate.notes.push(invalid_url(field, &value)),
                    }
                    candidate
                        .notes
                        .push(format!("{} / {field}", container.tag_name().name()));
                    if field == "ASUrl" {
                        candidate
                            .notes
                            .push("EWS availability URL; not ActiveSync".into());
                    }
                    candidates.push(candidate);
                }
            }
        }
    }
    if candidates.is_empty() {
        return Err(xml::Error::Schema("settings contain no Protocol"));
    }
    Ok(Response::Settings(candidates))
}

fn mobile(response: roxmltree::Node<'_, '_>) -> Result<Response, xml::Error> {
    if let Some(error) = xml::child(response, "Error") {
        return Ok(service_error(error));
    }
    if let Some(redirect) = xml::value(response, "Redirect") {
        return Ok(Response::RedirectUrl(redirect));
    }
    let action =
        xml::child(response, "Action").ok_or(xml::Error::Schema("missing MobileSync Action"))?;
    if let Some(error) = xml::child(action, "Error") {
        return Ok(service_error(error));
    }
    if let Some(redirect) = xml::value(action, "Redirect") {
        return Ok(Response::RedirectUrl(redirect));
    }
    let settings =
        xml::child(action, "Settings").ok_or(xml::Error::Schema("missing MobileSync Settings"))?;
    let mut candidates = Vec::new();
    for server in settings
        .children()
        .filter(|node| node.has_tag_name((MOBILE, "Server")))
    {
        let kind = xml::value(server, "Type").unwrap_or_else(|| "unknown".into());
        let mut candidate = report::Candidate::new(report::Service::parse(&kind));
        if !matches!(candidate.service, report::Service::ActiveSync) {
            candidate.declaration = report::Declaration::Metadata;
        }
        if let Some(url) = xml::value(server, "Url") {
            match reqwest::Url::parse(&url)
                .ok()
                .and_then(|url| report::Endpoint::url(url).ok())
            {
                Some(endpoint) => candidate.endpoint = Some(endpoint),
                None => candidate.notes.push(invalid_url("MobileSync", &url)),
            }
        } else {
            candidate.notes.push("Missing MobileSync URL".into());
        }
        if let Some(name) = xml::value(server, "Name") {
            candidate.notes.push(format!("Name: {name}"));
        }
        candidates.push(candidate);
    }
    if candidates.is_empty() {
        return Err(xml::Error::Schema("missing MobileSync Server"));
    }
    Ok(Response::Settings(candidates))
}

fn invalid_url(field: &str, value: &str) -> String {
    let has_userinfo = value.contains('@')
        || reqwest::Url::parse(value)
            .is_ok_and(|url| !url.username().is_empty() || url.password().is_some());
    if has_userinfo {
        format!("Invalid {field} URL (user information omitted)")
    } else {
        let value: String = value
            .chars()
            .filter(|character| !character.is_control())
            .take(2048)
            .collect();
        format!("Invalid {field} URL: {value}")
    }
}

fn service_error(error: roxmltree::Node<'_, '_>) -> Response {
    Response::ServiceError {
        code: xml::value(error, "ErrorCode")
            .or_else(|| xml::value(error, "Status"))
            .unwrap_or_else(|| "unknown".into()),
        message: xml::value(error, "Message")
            .unwrap_or_else(|| "Autodiscover service error".into()),
    }
}

fn values(node: roxmltree::Node<'_, '_>, field: &str) -> Vec<String> {
    node.children()
        .filter(|child| {
            child.is_element()
                && child.tag_name().name() == field
                && child.tag_name().namespace() == node.tag_name().namespace()
        })
        .map(xml::text)
        .collect()
}

pub(crate) fn request(mailbox: &str, mobile: bool) -> String {
    let request = "http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006";
    let request = if mobile {
        "http://schemas.microsoft.com/exchange/autodiscover/mobilesync/requestschema/2006"
    } else {
        request
    };
    let response = if mobile { MOBILE } else { POX };
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><Autodiscover xmlns=\"{request}\"><Request><EMailAddress>{}</EMailAddress><AcceptableResponseSchema>{response}</AcceptableResponseSchema></Request></Autodiscover>",
        xml::escape(mailbox)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pox(account: &str) -> String {
        format!(
            r#"<Autodiscover xmlns="{ROOT}"><Response xmlns="{POX}"><Account>{account}</Account></Response></Autodiscover>"#
        )
    }

    #[test]
    fn mailcow_dav_server_urls_without_port_fields_preserve_the_full_endpoint() {
        let response = parse(&pox("<Action>settings</Action><Protocol><Type>IMAP</Type><Server>mail.example.com</Server><Port>993</Port><SSL>on</SSL></Protocol><Protocol><Type>SMTP</Type><Server>mail.example.com</Server><Port>465</Port><SSL>on</SSL></Protocol><Protocol><Type>CalDAV</Type><Server>https://mail.example.com/SOGo/dav/alice@example.com/</Server><LoginName>alice@example.com</LoginName></Protocol><Protocol><Type>CardDAV</Type><Server>https://mail.example.com/SOGo/dav/alice@example.com/</Server><LoginName>alice@example.com</LoginName></Protocol>")).unwrap();
        let Response::Settings(values) = response else {
            panic!("expected settings");
        };
        assert_eq!(values.len(), 4);
        assert_eq!(values[2].service, report::Service::CalDav);
        assert_eq!(values[3].service, report::Service::CardDav);
        for candidate in &values[2..] {
            let endpoint = candidate.endpoint.as_ref().expect("DAV URL endpoint");
            assert_eq!(endpoint.hostname(), "mail.example.com");
            assert_eq!(endpoint.port(), 443);
            assert_eq!(
                endpoint.address_url().unwrap().path(),
                "/SOGo/dav/alice@example.com/"
            );
            assert_eq!(candidate.username.as_deref(), Some("alice@example.com"));
        }
    }

    #[test]
    fn dav_server_urls_keep_explicit_ports_and_queries_and_still_accept_host_port_pairs() {
        let Response::Settings(values) = parse(&pox("<Action>settings</Action><Protocol><Type>CardDAV</Type><Server>https://dav.example.com:8443/address%20books/?account=alice&amp;mode=contacts</Server></Protocol><Protocol><Type>CalDAV</Type><Server>http://dav.example.com/calendar/</Server></Protocol><Protocol><Type>CardDAV</Type><Server>dav.example.com</Server><Port>8443</Port></Protocol>")).unwrap() else { panic!("expected settings"); };
        let endpoint = values[0].endpoint.as_ref().unwrap();
        assert_eq!(endpoint.port(), 8443);
        let url = endpoint.address_url().unwrap();
        assert_eq!(url.path(), "/address%20books/");
        assert_eq!(url.query(), Some("account=alice&mode=contacts"));
        assert_eq!(values[1].endpoint.as_ref().unwrap().port(), 80);
        let legacy = values[2].endpoint.as_ref().unwrap();
        assert_eq!(legacy.hostname(), "dav.example.com");
        assert_eq!(legacy.port(), 8443);
        assert!(legacy.address_url().is_none());
    }

    #[test]
    fn dav_server_urls_apply_endpoint_validation_and_do_not_leak_embedded_credentials() {
        for server in [
            "https://alice:SERVER-SECRET@dav.example.com/dav/",
            "ftp://dav.example.com/dav/",
            "https://dav.example.com:0/dav/",
            "https://dav.example.com/dav/#fragment",
            "https://alice:SERVER-SECRET@/dav/",
        ] {
            let Response::Settings(values) = parse(&pox(&format!("<Action>settings</Action><Protocol><Type>CardDAV</Type><Server>{server}</Server></Protocol>"))).unwrap() else { panic!("expected settings"); };
            assert!(values[0].endpoint.is_none(), "{server}");
            assert!(!values[0].notes.is_empty());
            assert!(!format!("{values:?}").contains("SERVER-SECRET"));
        }
    }

    #[test]
    fn preserves_protocol_alternatives_and_ews_urls() {
        let response = parse(&pox("<Action>settings</Action><Protocol><Type>IMAP</Type><Server>imap.example.com</Server><Port>993</Port><SSL>on</SSL><LoginName>Alice</LoginName></Protocol><Protocol><Type>SMTP</Type><Server>smtp.example.com</Server><Port>587</Port><Encryption>TLS</Encryption></Protocol><Protocol><Type>EXPR</Type><EwsUrl>https://exchange.example.com/EWS/Exchange.asmx</EwsUrl><ASUrl>https://exchange.example.com/EWS/Exchange.asmx</ASUrl></Protocol>")).unwrap();
        let Response::Settings(values) = response else {
            panic!("expected settings");
        };
        assert_eq!(values.len(), 5);
        assert_eq!(values[0].service, report::Service::Imap);
        assert_eq!(values[0].username.as_deref(), Some("Alice"));
        assert_eq!(values[4].service, report::Service::Ews);
        assert!(
            values
                .iter()
                .all(|candidate| candidate.service != report::Service::ActiveSync)
        );
    }

    #[test]
    fn redirect_and_errors_are_not_settings() {
        assert!(
            matches!(parse(&pox("<Action>redirectAddr</Action><RedirectAddr>new@example.com</RedirectAddr>")).unwrap(), Response::RedirectAddress(value) if value == "new@example.com")
        );
        assert!(matches!(parse(&pox("<Action>redirectUrl</Action><RedirectUrl>https://other.example.com/autodiscover/autodiscover.xml</RedirectUrl>")).unwrap(), Response::RedirectUrl(_)));
        let error = format!(
            r#"<Autodiscover xmlns="{ROOT}"><Response><Error><ErrorCode>600</ErrorCode><Message>Invalid request</Message></Error></Response></Autodiscover>"#
        );
        assert!(
            matches!(parse(&error).unwrap(), Response::ServiceError { code, .. } if code == "600")
        );
        assert!(parse("<Autodiscover xmlns='wrong'><Response/></Autodiscover>").is_err());
    }

    #[test]
    fn action_values_are_case_insensitive() {
        assert!(matches!(
            parse(&pox(
                "<Action>REDIRECTADDR</Action><RedirectAddr>new@example.com</RedirectAddr>"
            ))
            .unwrap(),
            Response::RedirectAddress(_)
        ));
        assert!(matches!(
            parse(&pox(
                "<Action>RedirectURL</Action><RedirectUrl>https://other.example.com/</RedirectUrl>"
            ))
            .unwrap(),
            Response::RedirectUrl(_)
        ));
        assert!(matches!(parse(&pox("<Action>SETTINGS</Action><Protocol><Type>IMAP</Type><Server>imap.example.com</Server><Port>993</Port></Protocol>")).unwrap(), Response::Settings(_)));
    }

    #[test]
    fn invalid_urls_retain_safe_evidence_but_omit_user_information() {
        let Response::Settings(values) = parse(&pox("<Action>settings</Action><Protocol><Type>EXPR</Type><EwsUrl>https://broken.example.com:0/EWS</EwsUrl><EwsUrl>https://alice:SERVER-SECRET@example.com/EWS</EwsUrl></Protocol>")).unwrap() else { panic!("expected settings"); };
        assert!(
            values[1]
                .notes
                .iter()
                .any(|note| note.contains("https://broken.example.com:0/EWS"))
        );
        assert!(!format!("{values:?}").contains("SERVER-SECRET"));
    }

    #[test]
    fn mobilesync_and_prefixed_namespaces_are_supported() {
        let response = format!(
            r#"<a:Autodiscover xmlns:a="{ROOT}" xmlns:m="{MOBILE}"><m:Response><m:Action><m:Settings><m:Server><m:Type>MobileSync</m:Type><m:Url>https://sync.example.com/Microsoft-Server-ActiveSync</m:Url><m:Name>Sync</m:Name></m:Server></m:Settings></m:Action></m:Response></a:Autodiscover>"#
        );
        let Response::Settings(values) = parse(&response).unwrap() else {
            panic!("expected settings");
        };
        assert_eq!(values[0].service, report::Service::ActiveSync);
        assert_eq!(
            values[0].endpoint.as_ref().unwrap().hostname(),
            "sync.example.com"
        );
    }

    #[test]
    fn request_escapes_mailbox_xml_text() {
        let request = request("a&b@example.com", false);
        assert!(request.contains("a&amp;b@example.com"));
        assert!(xml::parse(&request).is_ok());
    }
}
