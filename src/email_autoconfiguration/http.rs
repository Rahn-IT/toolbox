use std::time::Duration;

use reqwest::{Client, Method, Url, header};
use tokio_util::sync::CancellationToken;

const TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const BODY_LIMIT: usize = 1024 * 1024;
const HEADER_LIMIT: usize = 8192;

#[derive(Clone)]
pub(super) struct Request {
    url: Url,
    method: Method,
    body: Option<String>,
}

// Approval is consumed by execute_approved, never reused for another request.
pub(super) struct Approved {
    request: Request,
    username: String,
    password: String,
}

pub(super) struct Response {
    pub status: u16,
    pub location: Option<String>,
    pub content_type: Option<String>,
    pub authentication: Challenge,
    pub body: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Challenge {
    None,
    Basic,
    Unsupported,
    Missing,
}

#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub(super) enum Error {
    #[error("Only HTTP and HTTPS discovery URLs are supported")]
    Scheme,
    #[error("Discovery URLs must not contain embedded credentials")]
    Userinfo,
    #[error("Discovery URL has no hostname")]
    Host,
    #[error("Only GET and POST discovery requests are supported")]
    Method,
    #[error("Credentials can only be sent over verified HTTPS")]
    PlaintextCredentials,
    #[error("A username and password are required")]
    Credentials,
    #[error("HTTP Basic username must not contain a colon or control characters")]
    Username,
    #[error("HTTP client could not be initialized")]
    Client,
    #[error("Request timed out")]
    TimedOut,
    #[error("Request cancelled")]
    Cancelled,
    #[error("HTTP transport or TLS validation failed")]
    Transport,
    #[error("TLS handshake or certificate validation failed")]
    Tls,
    #[error("Discovery response exceeds the 1 MiB limit")]
    BodyLimit,
    #[error("Discovery response header is too large or invalid")]
    Header,
    #[error("Discovery response is not valid UTF-8")]
    Encoding,
}

impl Request {
    pub(super) fn new(mut url: Url, method: Method, body: Option<String>) -> Result<Self, Error> {
        if !matches!(url.scheme(), "http" | "https") {
            return Err(Error::Scheme);
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(Error::Userinfo);
        }
        if url.host_str().is_none() {
            return Err(Error::Host);
        }
        if !matches!(method, Method::GET | Method::POST) {
            return Err(Error::Method);
        }
        if body.as_ref().is_some_and(|body| body.len() > BODY_LIMIT) {
            return Err(Error::BodyLimit);
        }
        url.set_fragment(None);
        Ok(Self { url, method, body })
    }

    pub(super) fn url(&self) -> &Url {
        &self.url
    }

    pub(super) fn method(&self) -> &Method {
        &self.method
    }
}

impl Approved {
    // The caller must authorize this destination before constructing credentials.
    pub(super) fn new(request: Request, username: String, password: String) -> Result<Self, Error> {
        if request.url.scheme() != "https" {
            return Err(Error::PlaintextCredentials);
        }
        if username.is_empty() || password.is_empty() {
            return Err(Error::Credentials);
        }
        if username
            .chars()
            .any(|character| character == ':' || character.is_control())
        {
            return Err(Error::Username);
        }
        Ok(Self {
            request,
            username,
            password,
        })
    }
}

impl Response {
    pub(super) fn text(&self) -> Result<&str, Error> {
        super::xml::decode(&self.body).map_err(|error| match error {
            super::xml::Error::BodyLimit => Error::BodyLimit,
            _ => Error::Encoding,
        })
    }
}

pub(super) async fn execute(
    request: &Request,
    cancel: &CancellationToken,
) -> Result<Response, Error> {
    let client = client()?;
    execute_with(&client, request, None, cancel, TIMEOUT).await
}

pub(super) async fn execute_approved(
    approved: Approved,
    cancel: &CancellationToken,
) -> Result<Response, Error> {
    let client = client()?;
    execute_with(
        &client,
        &approved.request,
        Some((&approved.username, &approved.password)),
        cancel,
        TIMEOUT,
    )
    .await
}

fn builder() -> reqwest::ClientBuilder {
    Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .referer(false)
        .timeout(TIMEOUT)
        .user_agent("Toolbox email autoconfiguration")
}

fn client() -> Result<Client, Error> {
    builder().build().map_err(|_| Error::Client)
}

async fn execute_with(
    client: &Client,
    request: &Request,
    auth: Option<(&str, &str)>,
    cancel: &CancellationToken,
    timeout: Duration,
) -> Result<Response, Error> {
    if auth.is_some() && request.url.scheme() != "https" {
        return Err(Error::PlaintextCredentials);
    }
    let work = async {
        let mut outgoing = client.request(request.method.clone(), request.url.clone());
        if let Some(body) = &request.body {
            outgoing = outgoing
                .header(header::CONTENT_TYPE, "text/xml; charset=utf-8")
                .body(body.clone());
        }
        if let Some((username, password)) = auth {
            outgoing = outgoing.basic_auth(username, Some(password));
        }
        let mut incoming = outgoing.send().await.map_err(transport_error)?;
        let status = incoming.status().as_u16();
        let location = header_value(incoming.headers(), header::LOCATION)?;
        let content_type = header_value(incoming.headers(), header::CONTENT_TYPE)?;
        let authentication = challenge(status, incoming.headers())?;
        if incoming
            .content_length()
            .is_some_and(|size| size > BODY_LIMIT as u64)
        {
            return Err(Error::BodyLimit);
        }
        let mut body = Vec::new();
        while let Some(chunk) = incoming.chunk().await.map_err(transport_error)? {
            if chunk.len() > BODY_LIMIT.saturating_sub(body.len()) {
                return Err(Error::BodyLimit);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Response {
            status,
            location,
            content_type,
            authentication,
            body,
        })
    };
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(Error::Cancelled),
        result = tokio::time::timeout(timeout, work) => result.map_err(|_| Error::TimedOut)?,
    }
}

fn transport_error(error: reqwest::Error) -> Error {
    if error.is_timeout() {
        return Error::TimedOut;
    }
    let mut cause = std::error::Error::source(&error);
    while let Some(current) = cause {
        if current
            .downcast_ref::<tokio_rustls::rustls::Error>()
            .is_some()
        {
            return Error::Tls;
        }
        cause = current.source();
    }
    Error::Transport
}

fn header_value(
    headers: &header::HeaderMap,
    name: header::HeaderName,
) -> Result<Option<String>, Error> {
    headers
        .get(name)
        .map(|value| {
            let text = value.to_str().map_err(|_| Error::Header)?;
            if text.len() > HEADER_LIMIT {
                return Err(Error::Header);
            }
            Ok(text.to_owned())
        })
        .transpose()
}

fn challenge(status: u16, headers: &header::HeaderMap) -> Result<Challenge, Error> {
    if status != 401 {
        return Ok(Challenge::None);
    }
    let mut present = false;
    let mut length = 0;
    for value in headers.get_all(header::WWW_AUTHENTICATE) {
        let text = value.to_str().map_err(|_| Error::Header)?;
        length += text.len();
        if length > HEADER_LIMIT {
            return Err(Error::Header);
        }
        present |= !text.trim().is_empty();
        if has_basic(text) {
            return Ok(Challenge::Basic);
        }
    }
    Ok(if present {
        Challenge::Unsupported
    } else {
        Challenge::Missing
    })
}

fn has_basic(value: &str) -> bool {
    let mut quoted = false;
    let mut escaped = false;
    let mut start = 0;
    for (index, character) in value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if quoted && character == '\\' {
            escaped = true;
            continue;
        }
        if character == '"' {
            quoted = !quoted;
        }
        if character == ',' && !quoted {
            if is_basic(&value[start..index]) {
                return true;
            }
            start = index + 1;
        }
    }
    is_basic(&value[start..])
}

fn is_basic(value: &str) -> bool {
    let value = value.trim();
    value
        .split_once(char::is_whitespace)
        .map_or(value, |(scheme, _)| scheme)
        .eq_ignore_ascii_case("basic")
}

#[cfg(test)]
mod tests {
    use std::{net::SocketAddr, sync::Arc};

    use base64::Engine;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    use tokio_rustls::{
        TlsAcceptor,
        rustls::{
            self,
            pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
        },
    };

    use super::*;

    // Generated localhost-only fixtures, valid December 2026–November 2036.
    const CERT: &str = "MIIBljCCATygAwIBAgIURmnNvEaiUmAwIza5sqojr3c3Mo8wCgYIKoZIzj0EAwIwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIwMTExMjExM1oXDTM2MTEyODExMjExM1owFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEXmhL3VsdF2B9MSY2VDBvHK0fIrf0HUJ22NiRb1N06GBKuTnSXgZZHI7lwnSOX9/Yo1WFL01Zw5S9+jfk2oyjQaNsMGowHQYDVR0OBBYEFF9w2TGnoDlKR33g19P4rR+ZdQOtMB8GA1UdIwQYMBaAFF9w2TGnoDlKR33g19P4rR+ZdQOtMBoGA1UdEQQTMBGCCWxvY2FsaG9zdIcEfwAAATAMBgNVHRMBAf8EAjAAMAoGCCqGSM49BAMCA0gAMEUCIFQgB7eqMxU2HqrSQrolKRSI6xazX/yNFSqSQVZdXhycAiEAjh0QZfWYRh1QoDbBpQxAI7+H3F8gR1iAL69r4BMdXnE=";
    const KEY: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgxypztCSu/x8ESpHAQyhOKMHM9KmEXNK8ljnGGu7x5kGhRANCAAReaEvdWx0XYH0xJjZUMG8crR8it/QdQnbY2JFvU3ToYEq5OdJeBlkcjuXCdI5f39ijVYUvTVnDlL36N+TajKNB";

    fn request(url: &str) -> Request {
        Request::new(Url::parse(url).unwrap(), Method::GET, None).unwrap()
    }

    fn install_provider() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }

    async fn plain(response: Vec<u8>) -> (SocketAddr, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = vec![0; 8192];
            let size = stream.read(&mut bytes).await.unwrap();
            let _ = stream.write_all(&response).await;
            String::from_utf8(bytes[..size].to_vec()).unwrap()
        });
        (address, server)
    }

    async fn tls(response: &'static [u8]) -> (SocketAddr, tokio::task::JoinHandle<Option<String>>) {
        install_provider();
        let certificate = CertificateDer::from(
            base64::engine::general_purpose::STANDARD
                .decode(CERT)
                .unwrap(),
        );
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            base64::engine::general_purpose::STANDARD
                .decode(KEY)
                .unwrap(),
        ));
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key)
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let Ok(mut stream) = TlsAcceptor::from(Arc::new(config)).accept(stream).await else {
                return None;
            };
            let mut bytes = vec![0; 8192];
            let size = stream.read(&mut bytes).await.unwrap();
            stream.write_all(response).await.unwrap();
            Some(String::from_utf8(bytes[..size].to_vec()).unwrap())
        });
        (address, server)
    }

    fn trusted_client() -> Client {
        install_provider();
        builder()
            .add_root_certificate(
                reqwest::Certificate::from_der(
                    &base64::engine::general_purpose::STANDARD
                        .decode(CERT)
                        .unwrap(),
                )
                .unwrap(),
            )
            .build()
            .unwrap()
    }

    #[test]
    fn request_guards_and_challenge_schemes() {
        assert!(matches!(
            Request::new(Url::parse("ftp://example.com/").unwrap(), Method::GET, None),
            Err(Error::Scheme)
        ));
        assert!(matches!(
            Request::new(
                Url::parse("https://user:secret@example.com/").unwrap(),
                Method::GET,
                None
            ),
            Err(Error::Userinfo)
        ));
        assert!(matches!(
            Approved::new(request("http://example.com/"), "user".into(), "fake".into()),
            Err(Error::PlaintextCredentials)
        ));
        assert!(matches!(
            Approved::new(
                request("https://example.com/"),
                "user:other".into(),
                "fake".into()
            ),
            Err(Error::Username)
        ));
        assert!(has_basic("Digest realm=\"a,b\", Basic realm=\"mail\""));
        assert!(!has_basic("Digest realm=\", Basic\""));
        assert!(!has_basic("BasicOther realm=\"mail\""));
        assert!(!has_basic("Digest algorithm=Basic"));
    }

    #[tokio::test]
    async fn public_request_is_unauthenticated_and_redirects_are_not_followed() {
        install_provider();
        let (address, server) = plain(b"HTTP/1.1 302 Found\r\nLocation: https://elsewhere.invalid/config\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()).await;
        let response = execute(
            &request(&format!("http://{address}/config")),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
        assert_eq!(response.status, 302);
        assert_eq!(
            response.location.as_deref(),
            Some("https://elsewhere.invalid/config")
        );
        assert!(
            !server
                .await
                .unwrap()
                .to_ascii_lowercase()
                .contains("authorization:")
        );
    }

    #[tokio::test]
    async fn basic_unsupported_and_missing_challenges_are_distinct() {
        install_provider();
        for (header, expected) in [
            (
                "WWW-Authenticate: Basic realm=\"mail\"\r\n",
                Challenge::Basic,
            ),
            ("WWW-Authenticate: Negotiate\r\n", Challenge::Unsupported),
            ("", Challenge::Missing),
        ] {
            let (address, server) = plain(format!("HTTP/1.1 401 Unauthorized\r\n{header}Content-Length: 0\r\nConnection: close\r\n\r\n").into_bytes()).await;
            let response = execute(
                &request(&format!("http://{address}/")),
                &CancellationToken::new(),
            )
            .await
            .unwrap();
            assert_eq!(response.authentication, expected);
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn body_limit_applies_without_content_length() {
        install_provider();
        let mut bytes = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
        bytes.extend(vec![b'x'; BODY_LIMIT + 1]);
        let (address, server) = plain(bytes).await;
        assert!(matches!(
            execute(
                &request(&format!("http://{address}/")),
                &CancellationToken::new()
            )
            .await,
            Err(Error::BodyLimit)
        ));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn cancellation_and_body_timeout_are_bounded() {
        install_provider();
        let cancel = CancellationToken::new();
        cancel.cancel();
        assert!(matches!(
            execute(&request("http://127.0.0.1:1/"), &cancel).await,
            Err(Error::Cancelled)
        ));
        assert!(matches!(
            execute_with(
                &client().unwrap(),
                &request("http://127.0.0.1:1/"),
                Some(("tester", "fake-password")),
                &CancellationToken::new(),
                TIMEOUT,
            )
            .await,
            Err(Error::PlaintextCredentials)
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buffer = [0; 1024];
            assert!(stream.read(&mut buffer).await.unwrap() > 0);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
        });
        assert!(matches!(
            execute_with(
                &client().unwrap(),
                &request(&format!("http://{address}/")),
                None,
                &CancellationToken::new(),
                Duration::from_millis(50)
            )
            .await,
            Err(Error::TimedOut)
        ));
        server.abort();
    }

    #[tokio::test]
    async fn cancellation_interrupts_an_active_body_read() {
        install_provider();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (ready, waiting) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buffer = [0; 1024];
            assert!(stream.read(&mut buffer).await.unwrap() > 0);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n")
                .await
                .unwrap();
            ready.send(()).unwrap();
            tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buffer))
                .await
                .unwrap()
                .unwrap()
        });
        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let task = tokio::spawn(async move {
            execute(&request(&format!("http://{address}/")), &task_cancel).await
        });
        waiting.await.unwrap();
        cancel.cancel();
        assert!(matches!(task.await.unwrap(), Err(Error::Cancelled)));
        assert_eq!(server.await.unwrap(), 0);
    }

    #[tokio::test]
    async fn approved_basic_uses_verified_tls_and_does_not_follow_redirect() {
        let (address, server) = tls(b"HTTP/1.1 302 Found\r\nLocation: https://other.invalid/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
        let approved = Approved::new(
            request(&format!("https://{address}/discovery")),
            "tester".into(),
            "fake-password".into(),
        )
        .unwrap();
        let response = execute_with(
            &trusted_client(),
            &approved.request,
            Some((&approved.username, &approved.password)),
            &CancellationToken::new(),
            TIMEOUT,
        )
        .await
        .unwrap();
        assert_eq!(response.status, 302);
        let captured = server.await.unwrap().unwrap().to_ascii_lowercase();
        let expected = base64::engine::general_purpose::STANDARD
            .encode("tester:fake-password")
            .to_ascii_lowercase();
        assert!(captured.contains(&format!("authorization: basic {expected}")));
        assert!(!captured.contains("fake-password"));
        let (address, server) = tls(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
        let approved = Approved::new(
            request(&format!("https://{address}/")),
            "tester".into(),
            "fake-password".into(),
        )
        .unwrap();
        assert!(matches!(
            execute_approved(approved, &CancellationToken::new()).await,
            Err(Error::Tls | Error::Transport)
        ));
        assert!(server.await.unwrap().is_none());
    }

    #[test]
    fn invalid_utf8_is_not_replaced() {
        let response = Response {
            status: 200,
            location: None,
            content_type: None,
            authentication: Challenge::None,
            body: vec![0xff],
        };
        assert_eq!(response.text(), Err(Error::Encoding));
    }
}
