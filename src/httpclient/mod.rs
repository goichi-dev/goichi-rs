//! Calls to other HTTP servers, safe to point at a URL a user supplied.
//! Enabled by the `httpclient` feature; `https://` URLs need
//! `httpclient-tls`.
//!
//! ```no_run
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! use goichi::httpclient::{Client, Config};
//!
//! let client = Client::new(Config::default());
//! let res = client.get("https://api.example.com/users/1").await?;
//! if res.ok() {
//!     let user: serde_json::Value = res.json()?;
//! }
//! # Ok(())
//! # }
//! ```
//!
//! Unless told otherwise the client connects to public addresses only, which
//! is what stops server-side request forgery: private, loopback, link-local
//! and other reserved addresses are refused, whatever name led to them, cloud
//! metadata services included. The check runs on each address the name
//! resolves to, right before connecting to it, so a name that resolves
//! differently the next time gains nothing. Every request is also limited in
//! time, in the size of its answer and in redirects.

mod dial;
mod target;

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Method, StatusCode};
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::rt::TokioExecutor;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use dial::{Dialer, Forbidden};
use target::Target;

const HEADER_LIMIT: usize = 16 << 10;
const REFUSED_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "te",
    "trailer",
    "keep-alive",
    "proxy-connection",
    "expect",
];

#[cfg(feature = "httpclient-tls")]
type Connector = hyper_rustls::HttpsConnector<Dialer>;
#[cfg(not(feature = "httpclient-tls"))]
type Connector = Dialer;

/// Settings for `Client::new`. The default value is ready to use.
#[derive(Clone, Debug, Default)]
pub struct Config {
    /// Networks the client may connect to besides the public Internet, such
    /// as `"10.1.0.0/16"` or `"127.0.0.1/32"` for services of your own.
    /// Every other private, loopback, link-local or reserved address is
    /// refused, whatever name led to it. A malformed entry panics.
    pub allow_networks: Vec<String>,
    /// When not empty, the only hosts the client may connect to, such as
    /// `"api.example.com"` or `"*.example.com"` for every name below it. The
    /// address still has to be public or in `allow_networks`.
    pub allow_hosts: Vec<String>,
    /// The limit on a whole request, redirects and reading the answer
    /// included. `0` means the default, 30 seconds.
    pub timeout: Duration,
    /// The largest answer body accepted, in bytes. `0` means the default,
    /// 10 MiB.
    pub max_response_size: usize,
    /// How many redirects to follow. `0`, the default, returns the redirect
    /// itself. On the way to another origin only the `Accept`,
    /// `Accept-Language` and `User-Agent` headers are kept, so tokens stay
    /// with the server they are for.
    pub max_redirects: usize,
    /// The most requests in flight to one host; one over it waits. `0` means
    /// the default, 512.
    pub max_conns_per_host: usize,
    /// How long an unused connection is kept. It should be shorter than the
    /// server's. `0` means the default, 10 seconds.
    pub idle_timeout: Duration,
    /// Sent unless the request sets its own. Empty means `"goichi"`.
    pub user_agent: String,
    /// Replaces the TLS configuration, for client certificates or a private
    /// certificate authority. The default trusts the system's roots, TLS 1.2
    /// and later.
    #[cfg(feature = "httpclient-tls")]
    pub tls: Option<rustls::ClientConfig>,
    /// Uses HTTP/2 where an `https://` server offers it.
    pub http2: bool,
}

/// What went wrong with a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The request itself is malformed: its URL, method or a header.
    Invalid,
    /// The destination is not allowed by `allow_hosts` or `allow_networks`.
    Forbidden,
    /// The answer is over `max_response_size`.
    TooLarge,
    /// A redirect was not followed: one too many, from https to http, or with
    /// a body to another origin.
    Redirect,
    /// The request ran out of time.
    Timeout,
    /// The connection failed or broke.
    Connection,
}

/// A failed request. Its text names the method and the host and leaves the
/// path and the query out, which may hold secrets.
#[derive(Debug)]
pub struct Error {
    kind: ErrorKind,
    request: Option<String>,
    message: String,
}

impl Error {
    /// What went wrong.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            request: None,
            message: message.into(),
        }
    }

    fn on(mut self, method: &Method, target: &Target) -> Self {
        self.request = Some(format!("{method} {}", target.authority));
        self
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.request {
            Some(request) => write!(f, "httpclient: {request}: {}", self.message),
            None => write!(f, "httpclient: {}", self.message),
        }
    }
}

impl std::error::Error for Error {}

impl From<Error> for crate::Error {
    fn from(err: Error) -> Self {
        crate::Error::internal(err.to_string())
    }
}

/// One request for `Client::send`.
#[derive(Clone, Debug)]
pub struct Request {
    method: Method,
    url: String,
    headers: Vec<(String, String)>,
    body: Bytes,
    json: bool,
}

impl Request {
    /// A request with the given method to an absolute `http` or `https` URL
    /// that holds no user name or password.
    pub fn new(method: Method, url: impl Into<String>) -> Self {
        Self {
            method,
            url: url.into(),
            headers: Vec::new(),
            body: Bytes::new(),
            json: false,
        }
    }

    /// A `GET` request.
    pub fn get(url: impl Into<String>) -> Self {
        Self::new(Method::GET, url)
    }

    /// A `POST` request.
    pub fn post(url: impl Into<String>) -> Self {
        Self::new(Method::POST, url)
    }

    /// Adds a header; a name added twice is sent twice. `Host`,
    /// `Content-Length` and the headers that steer the connection are refused
    /// when the request is sent.
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Sets the body.
    pub fn body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = body.into();
        self.json = false;
        self
    }

    /// Sets `value` encoded as JSON as the body, with `Content-Type:
    /// application/json` unless a header sets another.
    pub fn json<T: Serialize + ?Sized>(mut self, value: &T) -> Result<Self, Error> {
        self.body = serde_json::to_vec(value)
            .map_err(|e| Error::new(ErrorKind::Invalid, e.to_string()))?
            .into();
        self.json = true;
        Ok(self)
    }
}

/// An answer, read completely.
#[derive(Clone, Debug)]
pub struct Response {
    /// The status code.
    pub status: StatusCode,
    /// The body.
    pub body: Bytes,
    headers: HeaderMap,
}

impl Response {
    /// Whether the status is `2xx`.
    pub fn ok(&self) -> bool {
        self.status.is_success()
    }

    /// The first value of a response header, if it is valid text.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    /// Every value of a response header, such as `Set-Cookie`.
    pub fn header_values(&self, name: &str) -> Vec<&str> {
        self.headers
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect()
    }

    /// All response headers.
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// Decodes the body as JSON.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T, serde_json::Error> {
        serde_json::from_slice(&self.body)
    }
}

/// Sends requests and keeps connections open between them. Cloning is cheap
/// and shares the connections: make one and share it.
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

struct Inner {
    hyper: HyperClient<Connector, Full<Bytes>>,
    timeout: Duration,
    max_response_size: usize,
    max_redirects: usize,
    max_conns_per_host: usize,
    user_agent: HeaderValue,
    hosts: Mutex<HashMap<(bool, String, u16), Arc<Semaphore>>>,
}

impl Client {
    /// Builds a client. Panics on a malformed `allow_networks` or
    /// `allow_hosts` entry or a `user_agent` with a control character.
    pub fn new(config: Config) -> Self {
        let timeout = or(config.timeout, Duration::ZERO, Duration::from_secs(30));
        let idle = or(config.idle_timeout, Duration::ZERO, Duration::from_secs(10));
        let max_response_size = or(config.max_response_size, 0, 10 << 20);
        let max_conns_per_host = or(config.max_conns_per_host, 0, 512);
        let user_agent = if config.user_agent.is_empty() {
            "goichi"
        } else {
            &config.user_agent
        };
        let user_agent = valid_value(user_agent)
            .then(|| HeaderValue::from_str(user_agent).ok())
            .flatten()
            .expect("httpclient: user_agent holds a control character");
        let dialer = Dialer::new(
            dial::hosts(&config.allow_hosts),
            dial::networks(&config.allow_networks),
        );
        #[cfg(feature = "httpclient-tls")]
        let connector = {
            let mut tls = config.tls.clone().unwrap_or_else(default_tls);
            tls.alpn_protocols.clear();
            let builder = hyper_rustls::HttpsConnectorBuilder::new()
                .with_tls_config(tls)
                .https_or_http();
            if config.http2 {
                builder.enable_all_versions().wrap_connector(dialer.clone())
            } else {
                builder.enable_http1().wrap_connector(dialer.clone())
            }
        };
        #[cfg(not(feature = "httpclient-tls"))]
        let connector = dialer.clone();
        let mut builder = HyperClient::builder(TokioExecutor::new());
        builder
            .pool_idle_timeout(idle)
            .pool_timer(hyper_util::rt::TokioTimer::new())
            .pool_max_idle_per_host(max_conns_per_host)
            .http1_max_buf_size(HEADER_LIMIT.max(8192))
            .http2_max_header_list_size(HEADER_LIMIT as u32)
            .set_host(true);
        Self {
            inner: Arc::new(Inner {
                hyper: builder.build(connector),
                timeout,
                max_response_size,
                max_redirects: config.max_redirects,
                max_conns_per_host,
                user_agent,
                hosts: Mutex::new(HashMap::new()),
            }),
        }
    }

    /// Sends a `GET` request to `url`.
    pub async fn get(&self, url: &str) -> Result<Response, Error> {
        self.send(Request::get(url)).await
    }

    /// Sends `value` as JSON to `url` in a `POST` request.
    pub async fn post_json<T: Serialize + ?Sized>(
        &self,
        url: &str,
        value: &T,
    ) -> Result<Response, Error> {
        self.send(Request::post(url).json(value)?).await
    }

    /// Sends a request. An answer of any status is no error: check
    /// `Response::status` or `ok`. Dropping the future cancels the request.
    ///
    /// A request is sent again only when a kept-alive connection turns out
    /// to be closed before any of the request was written to it.
    pub async fn send(&self, req: Request) -> Result<Response, Error> {
        let mut hop = prepare(req)?;
        let limit = self.inner.timeout;
        match tokio::time::timeout(limit, self.follow(&mut hop)).await {
            Ok(result) => result.map_err(|e| e.on(&hop.method, &hop.target)),
            Err(_) => Err(Error::new(ErrorKind::Timeout, "the request timed out")
                .on(&hop.method, &hop.target)),
        }
    }

    async fn follow(&self, hop: &mut Hop) -> Result<Response, Error> {
        let mut redirects = 0;
        loop {
            let res = self.send_hop(hop).await?;
            let location = res.header("location").map(str::to_owned);
            let location = match location {
                Some(l) if self.inner.max_redirects > 0 && is_redirect(res.status) => l,
                _ => return Ok(res),
            };
            if redirects >= self.inner.max_redirects {
                return Err(Error::new(
                    ErrorKind::Redirect,
                    format!("redirect refused: more than {}", self.inner.max_redirects),
                ));
            }
            redirects += 1;
            *hop = hop.follow(res.status, &location)?;
        }
    }

    async fn send_hop(&self, hop: &Hop) -> Result<Response, Error> {
        #[cfg(not(feature = "httpclient-tls"))]
        if hop.target.https {
            return Err(Error::new(
                ErrorKind::Invalid,
                "https URLs need the httpclient-tls feature",
            ));
        }
        let _permit = self.permit(hop.target.origin()).await;
        let mut req = hyper::Request::builder()
            .method(hop.method.clone())
            .uri(hop.target.uri())
            .body(Full::new(hop.body.clone()))
            .map_err(|_| Error::new(ErrorKind::Invalid, "malformed request"))?;
        *req.headers_mut() = hop.headers.clone();
        if !req.headers().contains_key(header::USER_AGENT) {
            req.headers_mut()
                .insert(header::USER_AGENT, self.inner.user_agent.clone());
        }
        let res = self.inner.hyper.request(req).await.map_err(connect_error)?;
        let (parts, body) = res.into_parts();
        let limit = self.inner.max_response_size;
        let too_large = || {
            Error::new(
                ErrorKind::TooLarge,
                format!("the response is too large: over {limit} bytes"),
            )
        };
        if hop.method != Method::HEAD
            && parts
                .headers
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<u64>().ok())
                .is_some_and(|n| n > limit as u64)
        {
            return Err(too_large());
        }
        let body = Limited::new(body, limit)
            .collect()
            .await
            .map_err(|err| {
                if err.is::<http_body_util::LengthLimitError>() {
                    too_large()
                } else {
                    Error::new(ErrorKind::Connection, "the answer broke off")
                }
            })?
            .to_bytes();
        Ok(Response {
            status: parts.status,
            body,
            headers: parts.headers,
        })
    }

    async fn permit(&self, origin: (bool, String, u16)) -> HostPermit {
        let semaphore = {
            let mut hosts = self.inner.hosts.lock().unwrap_or_else(|e| e.into_inner());
            hosts
                .entry(origin.clone())
                .or_insert_with(|| Arc::new(Semaphore::new(self.inner.max_conns_per_host)))
                .clone()
        };
        let permit = semaphore
            .acquire_owned()
            .await
            .expect("httpclient: semaphore closed");
        HostPermit {
            client: self.inner.clone(),
            origin,
            permit: Some(permit),
        }
    }
}

struct HostPermit {
    client: Arc<Inner>,
    origin: (bool, String, u16),
    permit: Option<OwnedSemaphorePermit>,
}

impl Drop for HostPermit {
    fn drop(&mut self) {
        drop(self.permit.take());
        let mut hosts = self.client.hosts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(s) = hosts.get(&self.origin)
            && Arc::strong_count(s) == 1
            && s.available_permits() == self.client.max_conns_per_host
        {
            hosts.remove(&self.origin);
        }
    }
}

fn or<T: PartialEq>(value: T, zero: T, default: T) -> T {
    if value == zero { default } else { value }
}

#[cfg(feature = "httpclient-tls")]
fn default_tls() -> rustls::ClientConfig {
    let builder = rustls::ClientConfig::builder_with_provider(crate::tls::config::provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .expect("httpclient: tls versions");
    use hyper_rustls::ConfigBuilderExt;
    match builder.clone().with_native_roots() {
        Ok(b) => b.with_no_client_auth(),
        Err(e) => {
            eprintln!(
                "goichi: httpclient found no system root certificates ({e}); https requests will fail"
            );
            builder
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth()
        }
    }
}

fn connect_error(err: hyper_util::client::legacy::Error) -> Error {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(&err);
    while let Some(e) = source {
        if let Some(f) = e.downcast_ref::<Forbidden>() {
            return Error::new(ErrorKind::Forbidden, f.to_string());
        }
        if let Some(inner) = e
            .downcast_ref::<std::io::Error>()
            .and_then(|io| io.get_ref())
            && let Some(f) = inner.downcast_ref::<Forbidden>()
        {
            return Error::new(ErrorKind::Forbidden, f.to_string());
        }
        source = e.source();
    }
    let message = match std::error::Error::source(&err) {
        Some(cause) if err.is_connect() => format!("could not connect: {cause}"),
        _ => "the connection broke".to_owned(),
    };
    Error::new(ErrorKind::Connection, message)
}

struct Hop {
    method: Method,
    target: Target,
    headers: HeaderMap,
    body: Bytes,
}

fn prepare(req: Request) -> Result<Hop, Error> {
    let invalid = |m: String| Error::new(ErrorKind::Invalid, m);
    if req.method == Method::CONNECT || !valid_token(req.method.as_str()) {
        return Err(invalid("invalid method".into()));
    }
    let target = target::parse(None, &req.url).map_err(|m| invalid(m.into()))?;
    let mut headers = HeaderMap::with_capacity(req.headers.len() + 1);
    for (name, value) in &req.headers {
        let lower = name.to_ascii_lowercase();
        if REFUSED_HEADERS.contains(&lower.as_str()) {
            return Err(invalid(format!("the {name} header cannot be set")));
        }
        let header_name = HeaderName::from_bytes(name.as_bytes())
            .ok()
            .filter(|_| valid_token(name));
        let header_value = valid_value(value)
            .then(|| HeaderValue::from_str(value).ok())
            .flatten();
        let (Some(header_name), Some(header_value)) = (header_name, header_value) else {
            return Err(invalid(format!("the header {name:?} is malformed")));
        };
        headers.append(header_name, header_value);
    }
    if req.json && !headers.contains_key(header::CONTENT_TYPE) {
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
    }
    if !req.body.is_empty() && (req.method == Method::GET || req.method == Method::HEAD) {
        return Err(invalid(format!("a {} request has no body", req.method)));
    }
    Ok(Hop {
        method: req.method,
        target,
        headers,
        body: req.body,
    })
}

impl Hop {
    fn follow(&self, status: StatusCode, location: &str) -> Result<Hop, Error> {
        let target = target::parse(Some(&self.target), location)
            .map_err(|m| Error::new(ErrorKind::Redirect, format!("redirect refused: {m}")))?;
        if self.target.https && !target.https {
            return Err(Error::new(
                ErrorKind::Redirect,
                "redirect refused: from https to http",
            ));
        }
        let mut next = Hop {
            method: self.method.clone(),
            target,
            headers: self.headers.clone(),
            body: self.body.clone(),
        };
        let keeps_method = matches!(
            status,
            StatusCode::TEMPORARY_REDIRECT | StatusCode::PERMANENT_REDIRECT
        );
        if !keeps_method && self.method != Method::GET && self.method != Method::HEAD {
            next.method = Method::GET;
            next.body = Bytes::new();
            let names: Vec<HeaderName> = next
                .headers
                .keys()
                .filter(|k| k.as_str().starts_with("content-"))
                .cloned()
                .collect();
            for name in names {
                next.headers.remove(name);
            }
        }
        if next.target.origin() != self.target.origin() {
            if !next.body.is_empty() {
                return Err(Error::new(
                    ErrorKind::Redirect,
                    format!(
                        "redirect refused: it would send the body to {}",
                        next.target.authority
                    ),
                ));
            }
            let mut kept = HeaderMap::new();
            for name in [header::ACCEPT, header::ACCEPT_LANGUAGE, header::USER_AGENT] {
                for v in next.headers.get_all(&name) {
                    kept.append(name.clone(), v.clone());
                }
            }
            next.headers = kept;
        }
        Ok(next)
    }
}

fn is_redirect(status: StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
}

fn valid_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn valid_value(s: &str) -> bool {
    !s.bytes().any(|b| (b < b' ' && b != b'\t') || b == 0x7f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_bad_requests() {
        let cases = [
            Request::new(Method::CONNECT, "http://a/"),
            Request::get("http://a/").header("Host", "b"),
            Request::get("http://a/").header("transfer-encoding", "chunked"),
            Request::get("http://a/").header("x-a", "b\r\nc: d"),
            Request::get("http://a/").header("bad name", "x"),
            Request::get("http://a/").body("x"),
            Request::get("file:///etc/passwd"),
        ];
        for req in cases {
            let err = prepare(req.clone())
                .err()
                .unwrap_or_else(|| panic!("{req:?}"));
            assert_eq!(err.kind(), ErrorKind::Invalid, "{req:?}");
        }
    }

    #[test]
    fn redirects_drop_credentials_across_origins() {
        let hop = prepare(
            Request::post("https://a.example/x")
                .header("Authorization", "Bearer t")
                .header("Accept", "application/json")
                .header("Accept", "text/plain")
                .header("Content-Type", "text/plain")
                .body("data"),
        )
        .unwrap();
        let same = hop.follow(StatusCode::SEE_OTHER, "/y").unwrap();
        assert_eq!(same.method, Method::GET);
        assert!(same.body.is_empty());
        assert!(same.headers.contains_key("authorization"));
        assert!(!same.headers.contains_key("content-type"));

        let err = hop
            .follow(StatusCode::TEMPORARY_REDIRECT, "https://b.example/")
            .err()
            .unwrap();
        assert_eq!(err.kind(), ErrorKind::Redirect);
        let other = hop
            .follow(StatusCode::FOUND, "https://B.example/z")
            .unwrap();
        assert!(!other.headers.contains_key("authorization"));
        assert_eq!(other.headers.get_all("accept").iter().count(), 2);
        let port = hop
            .follow(StatusCode::FOUND, "https://a.example:8443/")
            .unwrap();
        assert!(!port.headers.contains_key("authorization"));
        let explicit = hop
            .follow(StatusCode::FOUND, "https://A.example.:443/")
            .unwrap();
        assert!(explicit.headers.contains_key("authorization"));

        let err = hop
            .follow(StatusCode::FOUND, "http://a.example/")
            .err()
            .unwrap();
        assert_eq!(err.kind(), ErrorKind::Redirect);
        let kept = hop.follow(StatusCode::PERMANENT_REDIRECT, "/p").unwrap();
        assert_eq!(kept.method, Method::POST);
        assert_eq!(kept.body, "data");
    }

    #[test]
    #[should_panic(expected = "control character")]
    fn bad_user_agent_panics() {
        Client::new(Config {
            user_agent: "a\nb".into(),
            ..Config::default()
        });
    }

    #[tokio::test]
    async fn defaults_refuse_private_hosts() {
        let client = Client::new(Config::default());
        for url in [
            "http://127.0.0.1:9/",
            "http://[::1]:9/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::ffff:127.0.0.1]:9/",
            "http://localhost:9/",
            "http://0.0.0.0:9/",
        ] {
            let err = client.get(url).await.err().unwrap();
            assert_eq!(err.kind(), ErrorKind::Forbidden, "{url}: {err}");
            assert!(err.to_string().starts_with("httpclient: GET "), "{err}");
        }
    }
}
