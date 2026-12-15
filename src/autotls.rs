//! HTTPS certificates from Let's Encrypt or another ACME CA, as goichi's
//! `autotls` module (feature `autotls`).
//!
//! ```no_run
//! # async fn run() -> std::io::Result<()> {
//! use goichi::autotls::AutoTls;
//!
//! let certs = AutoTls::builder(["example.com", "www.example.com"])
//!     .cache_dir("/var/lib/myapp/certs")
//!     .email("ops@example.com")
//!     .accept_tos(true)
//!     .build()?;
//! let app = goichi::App::new();
//!
//! let http = certs.clone();
//! tokio::spawn(async move { http.listen_http("0.0.0.0:80").await }); // optional: HTTP-01, http -> https
//! app.listen_tls("0.0.0.0:443", certs.tls_config()).await
//! # }
//! ```
//!
//! Certificates are obtained in the background as soon as `tls_config` is
//! first called, and renewed `renew_before` (30 days) before they expire;
//! a handshake never waits for the CA. Only the names given to `builder` are
//! ever sent to the CA, one request per name at a time, and after a failed
//! request the next waits from a minute, doubling up to an hour, so a broken
//! setup cannot spend the CA's rate limits. A handshake for any other name,
//! or for a name that has no certificate yet, fails at once.
//!
//! The CA proves each name over the TLS port itself (TLS-ALPN-01), so port
//! 80 may stay closed. While `listen_http` runs, names are proven over port
//! 80 instead (HTTP-01), and other requests for the listed names are
//! redirected to https; requests for any other host get 404.
//!
//! Certificates are ECDSA P-256 and kept in `cache_dir`, which is required:
//! every restart without it would ask the CA again. Run one process per
//! `cache_dir`. Try new settings against [`LETS_ENCRYPT_STAGING`] first,
//! whose limits are far higher. Names must be given in ASCII; write
//! internationalized names in their `xn--` form.

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::header::{CONNECTION, CONTENT_TYPE, HOST, LOCATION};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, BodyWrapper, BytesResponse, ChallengeType,
    HttpClient, Identifier, NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use rcgen::{
    CertificateParams, CustomExtension, DistinguishedName, KeyPair, PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::tls::TlsConfig;

/// Let's Encrypt's production directory, the default.
pub const LETS_ENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";
/// Let's Encrypt's staging directory: untrusted certificates, far higher limits.
pub const LETS_ENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";

const ACME_ALPN: &[u8] = b"acme-tls/1";
const CHALLENGE_PREFIX: &str = "/.well-known/acme-challenge/";
const DEFAULT_RENEW_BEFORE: Duration = Duration::from_secs(30 * 24 * 3600);
const ORDER_TIMEOUT: Duration = Duration::from_secs(120);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const POLL_TIMEOUT: Duration = Duration::from_secs(60);
const CHECK_EVERY: Duration = Duration::from_secs(3600);
const FIRST_BACKOFF: Duration = Duration::from_secs(60);
const MAX_BACKOFF: Duration = Duration::from_secs(3600);

/// Settings for [`AutoTls`]; start one with [`AutoTls::builder`].
#[derive(Debug)]
pub struct Builder {
    hosts: Vec<String>,
    cache_dir: Option<PathBuf>,
    email: Option<String>,
    accept_tos: bool,
    directory_url: String,
    renew_before: Duration,
    ca_pem: Vec<u8>,
}

impl Builder {
    /// Where the account key and the certificates are kept. Required.
    pub fn cache_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.cache_dir = Some(dir.into());
        self
    }

    /// The contact address given to the CA, for expiry notices.
    pub fn email(mut self, email: &str) -> Self {
        self.email = Some(email.to_owned());
        self
    }

    /// Agrees to the CA's terms of service. Required: `build` fails without it.
    pub fn accept_tos(mut self, accept: bool) -> Self {
        self.accept_tos = accept;
        self
    }

    /// The CA's ACME directory, [`LETS_ENCRYPT`] by default. Must be https.
    pub fn directory_url(mut self, url: &str) -> Self {
        self.directory_url = url.to_owned();
        self
    }

    /// How long before expiry a certificate is renewed, 30 days by default.
    pub fn renew_before(mut self, before: Duration) -> Self {
        self.renew_before = before;
        self
    }

    /// Checks the ACME directory against the CA certificates in `pem`
    /// instead of the system roots, for a private CA or a test one.
    pub fn ca_pem(mut self, pem: &[u8]) -> Self {
        self.ca_pem.extend_from_slice(pem);
        self.ca_pem.push(b'\n');
        self
    }

    /// Checks the settings and creates `cache_dir`. Nothing is sent to the
    /// CA until `tls_config` or `obtain` is called.
    pub fn build(self) -> io::Result<AutoTls> {
        if !self.accept_tos {
            return Err(invalid(
                "autotls: accept_tos must be set to agree to the CA's terms of service",
            ));
        }
        let Some(cache_dir) = self.cache_dir else {
            return Err(invalid(
                "autotls: cache_dir is required; without it every restart asks the CA again",
            ));
        };
        if self.hosts.is_empty() {
            return Err(invalid("autotls: no host names given"));
        }
        let mut hosts = Vec::new();
        for raw in &self.hosts {
            let name =
                host_name(raw).map_err(|e| invalid(format!("autotls: host {raw:?}: {e}")))?;
            if !hosts.contains(&name) {
                hosts.push(name);
            }
        }
        let uri: http::Uri = self
            .directory_url
            .parse()
            .map_err(|_| invalid("autotls: directory_url is not a URL"))?;
        if uri.scheme_str() != Some("https") || uri.host().is_none_or(str::is_empty) {
            return Err(invalid("autotls: directory_url must be an https URL"));
        }
        create_private_dir(&cache_dir)?;
        let http = AcmeHttp::new(&self.ca_pem)?;
        let renew_before = if self.renew_before.is_zero() {
            DEFAULT_RENEW_BEFORE
        } else {
            self.renew_before
        };
        let (changed, _) = watch::channel(0u64);
        Ok(AutoTls {
            inner: Arc::new(Inner {
                hosts,
                cache_dir,
                email: self.email,
                directory_url: self.directory_url,
                renew_before,
                http,
                resolver: Arc::new(Resolver::default()),
                state: Mutex::new(HashMap::new()),
                account: tokio::sync::Mutex::new(None),
                tokens: RwLock::new(HashMap::new()),
                http01: AtomicBool::new(false),
                started: AtomicBool::new(false),
                changed,
            }),
        })
    }
}

/// Certificates from an ACME CA for a fixed list of host names.
///
/// Cheap to clone; clones share the same certificates. Once started, the
/// background renewal runs until the Tokio runtime shuts down.
#[derive(Clone)]
pub struct AutoTls {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for AutoTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AutoTls")
            .field("hosts", &self.inner.hosts)
            .field("directory_url", &self.inner.directory_url)
            .finish_non_exhaustive()
    }
}

struct Inner {
    hosts: Vec<String>,
    cache_dir: PathBuf,
    email: Option<String>,
    directory_url: String,
    renew_before: Duration,
    http: AcmeHttp,
    resolver: Arc<Resolver>,
    state: Mutex<HashMap<String, HostState>>,
    account: tokio::sync::Mutex<Option<Account>>,
    tokens: RwLock<HashMap<String, String>>,
    http01: AtomicBool,
    started: AtomicBool,
    changed: watch::Sender<u64>,
}

#[derive(Default)]
struct HostState {
    not_after: Option<u64>,
    fails: u32,
    until: u64,
    err: Option<String>,
}

impl AutoTls {
    /// Starts the settings for `hosts`, the names to get certificates for.
    pub fn builder<I, S>(hosts: I) -> Builder
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Builder {
            hosts: hosts.into_iter().map(|h| h.as_ref().to_owned()).collect(),
            cache_dir: None,
            email: None,
            accept_tos: false,
            directory_url: LETS_ENCRYPT.to_owned(),
            renew_before: DEFAULT_RENEW_BEFORE,
            ca_pem: Vec::new(),
        }
    }

    /// The names certificates are obtained for, lowercased.
    pub fn hosts(&self) -> &[String] {
        &self.inner.hosts
    }

    /// A [`TlsConfig`] that serves the obtained certificates, for
    /// `App::listen_tls`. The first call starts getting certificates in the
    /// background, so call it inside the Tokio runtime.
    pub fn tls_config(&self) -> TlsConfig {
        self.start();
        let mut config =
            rustls::ServerConfig::builder_with_provider(crate::tls::config::provider())
                .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
                .expect("autotls: tls versions")
                .with_no_client_auth()
                .with_cert_resolver(self.inner.resolver.clone());
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec(), ACME_ALPN.to_vec()];
        TlsConfig::from_rustls(config)
    }

    /// Waits until every name has a certificate, or returns the error of the
    /// first name whose request failed. Starts getting certificates if
    /// `tls_config` has not. With TLS-ALPN-01 the CA connects to the TLS
    /// port, so start the server before or while waiting.
    pub async fn obtain(&self) -> io::Result<()> {
        self.start();
        let mut rx = self.inner.changed.subscribe();
        loop {
            if let Some(result) = self.inner.settled() {
                return result;
            }
            if rx.changed().await.is_err() {
                return Err(io::Error::other("autotls: stopped"));
            }
        }
    }

    /// Serves HTTP-01 challenges and redirects to https on `addr`, normally
    /// `"0.0.0.0:80"`. While it runs, names are proven over this port.
    pub async fn listen_http(&self, addr: &str) -> io::Result<()> {
        self.serve_http(TcpListener::bind(addr).await?).await
    }

    /// Like `listen_http`, on an already bound listener.
    pub async fn serve_http(&self, listener: TcpListener) -> io::Result<()> {
        self.inner.http01.store(true, Ordering::Relaxed);
        loop {
            let stream = match listener.accept().await {
                Ok((stream, _)) => stream,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let inner = self.inner.clone();
            tokio::spawn(async move {
                let service =
                    hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                        let reply = inner.answer_http(&req);
                        async move { Ok::<_, Infallible>(reply) }
                    });
                let _ = hyper::server::conn::http1::Builder::new()
                    .max_buf_size(8192)
                    .timer(TokioTimer::new())
                    .header_read_timeout(Duration::from_secs(10))
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    }

    fn start(&self) {
        if !self.inner.started.swap(true, Ordering::SeqCst) {
            tokio::spawn(worker(self.inner.clone()));
        }
    }
}

async fn worker(inner: Arc<Inner>) {
    inner.load_cache().await;
    loop {
        let wait = inner.pass().await;
        tokio::time::sleep(wait).await;
    }
}

impl Inner {
    fn settled(&self) -> Option<io::Result<()>> {
        let now = unix_now();
        let certs = self.resolver.certs.read().expect("autotls: certs lock");
        let state = self.state.lock().expect("autotls: state lock");
        let mut all = true;
        for host in &self.hosts {
            let s = state.get(host);
            if let Some(s) = s
                && let Some(err) = &s.err
                && now < s.until
            {
                return Some(Err(io::Error::other(format!("autotls: {host}: {err}"))));
            }
            if !certs.contains_key(host) {
                all = false;
            }
        }
        all.then_some(Ok(()))
    }

    async fn pass(&self) -> Duration {
        let mut next = unix_now() + CHECK_EVERY.as_secs();
        for host in &self.hosts {
            let now = unix_now();
            let (due, at) = {
                let state = self.state.lock().expect("autotls: state lock");
                match state.get(host) {
                    Some(s) if now < s.until => (false, s.until),
                    Some(s)
                        if s.not_after
                            .is_some_and(|na| now + self.renew_before.as_secs() < na) =>
                    {
                        (
                            false,
                            s.not_after.unwrap_or(0) - self.renew_before.as_secs(),
                        )
                    }
                    _ => (true, now),
                }
            };
            let at = if due {
                let result = match tokio::time::timeout(ORDER_TIMEOUT, self.order(host)).await {
                    Ok(result) => result,
                    Err(_) => Err("the CA did not finish in time".to_owned()),
                };
                self.cleanup_challenges(host);
                let mut state = self.state.lock().expect("autotls: state lock");
                let s = state.entry(host.clone()).or_default();
                match result {
                    Ok(not_after) => {
                        s.not_after = Some(not_after);
                        s.fails = 0;
                        s.until = 0;
                        s.err = None;
                        not_after.saturating_sub(self.renew_before.as_secs())
                    }
                    Err(err) => {
                        s.fails = (s.fails + 1).min(7);
                        let backoff = (FIRST_BACKOFF * (1 << (s.fails - 1))).min(MAX_BACKOFF);
                        s.until = unix_now() + backoff.as_secs();
                        s.err = Some(err);
                        s.until
                    }
                }
            } else {
                at
            };
            self.changed.send_modify(|n| *n += 1);
            next = next.min(at);
        }
        Duration::from_secs(
            next.saturating_sub(unix_now())
                .clamp(1, CHECK_EVERY.as_secs()),
        )
    }

    async fn order(&self, host: &str) -> Result<u64, String> {
        let account = self.account().await?;
        let ids = [Identifier::Dns(host.to_owned())];
        let mut order = account
            .new_order(&NewOrder::new(&ids))
            .await
            .map_err(text)?;
        let http01 = self.http01.load(Ordering::Relaxed);
        let kind = if http01 {
            ChallengeType::Http01
        } else {
            ChallengeType::TlsAlpn01
        };
        {
            let mut authorizations = order.authorizations();
            while let Some(authorization) = authorizations.next().await {
                let mut authorization = authorization.map_err(text)?;
                match authorization.status {
                    AuthorizationStatus::Valid => continue,
                    AuthorizationStatus::Pending => {}
                    status => return Err(format!("the authorization is {status:?}")),
                }
                let mut challenge = authorization
                    .challenge(kind.clone())
                    .ok_or_else(|| format!("the CA offers no {kind:?} challenge"))?;
                let key_authorization = challenge.key_authorization();
                if http01 {
                    self.tokens.write().expect("autotls: tokens lock").insert(
                        challenge.token.clone(),
                        key_authorization.as_str().to_owned(),
                    );
                } else {
                    let cert = challenge_cert(host, key_authorization.digest().as_ref())?;
                    self.resolver
                        .challenges
                        .write()
                        .expect("autotls: challenges lock")
                        .insert(host.to_owned(), cert);
                }
                challenge.set_ready().await.map_err(text)?;
            }
        }
        let retries = RetryPolicy::new().timeout(POLL_TIMEOUT);
        let status = order.poll_ready(&retries).await.map_err(text)?;
        if status != OrderStatus::Ready {
            return Err(format!("the order is {status:?}"));
        }
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(text)?;
        let mut params = CertificateParams::new(vec![host.to_owned()]).map_err(text)?;
        params.distinguished_name = DistinguishedName::new();
        let csr = params.serialize_request(&key).map_err(text)?;
        order.finalize_csr(csr.der()).await.map_err(text)?;
        let chain = order.poll_certificate(&retries).await.map_err(text)?;
        let key_pem = key.serialize_pem();
        let (cert, not_after) = certified(&chain, &key_pem)?;
        let pem = format!("{key_pem}{chain}");
        let path = self.cache_dir.join(format!("{host}.pem"));
        tokio::task::spawn_blocking(move || write_private(&path, pem.as_bytes()))
            .await
            .map_err(text)?
            .map_err(|e| format!("saving the certificate: {e}"))?;
        self.resolver
            .certs
            .write()
            .expect("autotls: certs lock")
            .insert(host.to_owned(), cert);
        Ok(not_after)
    }

    fn cleanup_challenges(&self, host: &str) {
        self.resolver
            .challenges
            .write()
            .expect("autotls: challenges lock")
            .remove(host);
        self.tokens.write().expect("autotls: tokens lock").clear();
    }

    async fn account(&self) -> Result<Account, String> {
        let mut guard = self.account.lock().await;
        if let Some(account) = guard.as_ref() {
            return Ok(account.clone());
        }
        let digest = Sha256::digest(self.directory_url.as_bytes());
        let name: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
        let path = self.cache_dir.join(format!("account-{name}.json"));
        let builder = Account::builder_with_http(Box::new(self.http.clone()));
        let account = match std::fs::read(&path) {
            Ok(bytes) => {
                let credentials: AccountCredentials = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("reading {}: {e}", path.display()))?;
                builder.from_credentials(credentials).await.map_err(text)?
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let contact = self.email.as_ref().map(|e| format!("mailto:{e}"));
                let contacts: Vec<&str> = contact.iter().map(String::as_str).collect();
                let new = NewAccount {
                    contact: &contacts,
                    terms_of_service_agreed: true,
                    only_return_existing: false,
                };
                let (account, credentials) = builder
                    .create(&new, self.directory_url.clone(), None)
                    .await
                    .map_err(text)?;
                let json = serde_json::to_vec(&credentials).map_err(text)?;
                write_private(&path, &json).map_err(|e| format!("saving the account: {e}"))?;
                account
            }
            Err(e) => return Err(format!("reading {}: {e}", path.display())),
        };
        *guard = Some(account.clone());
        Ok(account)
    }

    async fn load_cache(&self) {
        let now = unix_now();
        for host in &self.hosts {
            let path = self.cache_dir.join(format!("{host}.pem"));
            let Ok(pem) = tokio::fs::read_to_string(&path).await else {
                continue;
            };
            match certified(&pem, &pem) {
                Ok((cert, not_after)) if not_after > now => {
                    self.resolver
                        .certs
                        .write()
                        .expect("autotls: certs lock")
                        .insert(host.clone(), cert);
                    self.state
                        .lock()
                        .expect("autotls: state lock")
                        .entry(host.clone())
                        .or_default()
                        .not_after = Some(not_after);
                }
                Ok(_) => {}
                Err(e) => eprintln!("goichi: autotls: ignoring {}: {e}", path.display()),
            }
        }
        self.changed.send_modify(|n| *n += 1);
    }

    fn answer_http<B>(&self, req: &Request<B>) -> Response<Full<Bytes>> {
        let name = req
            .headers()
            .get(HOST)
            .and_then(|h| h.to_str().ok())
            .and_then(|h| self.listed(h));
        let Some(name) = name else {
            return plain(StatusCode::NOT_FOUND, "not found");
        };
        let path = req.uri().path();
        if let Some(token) = path.strip_prefix(CHALLENGE_PREFIX) {
            let tokens = self.tokens.read().expect("autotls: tokens lock");
            return match tokens.get(token) {
                Some(answer) => plain(StatusCode::OK, answer),
                None => plain(StatusCode::NOT_FOUND, "not found"),
            };
        }
        if req.method() != Method::GET && req.method() != Method::HEAD {
            return plain(StatusCode::BAD_REQUEST, "use https");
        }
        let target = req.uri().path_and_query().map_or("/", |p| p.as_str());
        let target = if target.starts_with('/') { target } else { "/" };
        let Ok(location) = HeaderValue::from_str(&format!("https://{name}{target}")) else {
            return plain(StatusCode::BAD_REQUEST, "bad request");
        };
        let mut reply = plain(StatusCode::MOVED_PERMANENTLY, "");
        reply.headers_mut().insert(LOCATION, location);
        reply
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
        reply
    }

    fn listed(&self, host: &str) -> Option<String> {
        if host.starts_with('[') {
            return None;
        }
        let name = match host.rsplit_once(':') {
            Some((name, port)) => {
                if port.is_empty() || port.len() > 5 || !port.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                name
            }
            None => host,
        };
        let name = host_name(name).ok()?;
        self.hosts.contains(&name).then_some(name)
    }
}

#[derive(Debug, Default)]
struct Resolver {
    certs: RwLock<HashMap<String, Arc<CertifiedKey>>>,
    challenges: RwLock<HashMap<String, Arc<CertifiedKey>>>,
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = hello.server_name()?.to_ascii_lowercase();
        let challenge = hello.alpn().is_some_and(|mut protocols| {
            protocols.next() == Some(ACME_ALPN) && protocols.next().is_none()
        });
        let map = if challenge {
            &self.challenges
        } else {
            &self.certs
        };
        map.read().ok()?.get(&name).cloned()
    }
}

#[derive(Clone)]
struct AcmeHttp {
    client: HyperClient<hyper_rustls::HttpsConnector<HttpConnector>, BodyWrapper<Bytes>>,
}

impl AcmeHttp {
    fn new(ca_pem: &[u8]) -> io::Result<Self> {
        use hyper_rustls::ConfigBuilderExt;
        let builder = rustls::ClientConfig::builder_with_provider(crate::tls::config::provider())
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|e| invalid(format!("autotls: tls versions: {e}")))?;
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(ca_pem) {
            let cert = cert.map_err(|e| invalid(format!("autotls: ca_pem: {e}")))?;
            roots
                .add(cert)
                .map_err(|e| invalid(format!("autotls: ca_pem: {e}")))?;
        }
        let config = if roots.is_empty() {
            builder
                .with_native_roots()
                .map_err(|e| {
                    invalid(format!(
                        "autotls: no system root certificates ({e}); give the CA's with ca_pem"
                    ))
                })?
                .with_no_client_auth()
        } else {
            builder.with_root_certificates(roots).with_no_client_auth()
        };
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(config)
            .https_only()
            .enable_http1()
            .build();
        Ok(Self {
            client: HyperClient::builder(TokioExecutor::new()).build(connector),
        })
    }
}

impl HttpClient for AcmeHttp {
    fn request(
        &self,
        req: Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        let response = self.client.request(req);
        Box::pin(async move {
            match tokio::time::timeout(REQUEST_TIMEOUT, response).await {
                Ok(Ok(response)) => Ok(BytesResponse::from(response)),
                Ok(Err(e)) => Err(instant_acme::Error::Other(Box::new(e))),
                Err(_) => Err(instant_acme::Error::Str("the CA did not answer in time")),
            }
        })
    }
}

fn challenge_cert(host: &str, digest: &[u8]) -> Result<Arc<CertifiedKey>, String> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(text)?;
    let mut params = CertificateParams::new(vec![host.to_owned()]).map_err(text)?;
    params.distinguished_name = DistinguishedName::new();
    params.custom_extensions = vec![CustomExtension::new_acme_identifier(digest)];
    let cert = params.self_signed(&key).map_err(text)?;
    let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let signing = crate::tls::config::provider()
        .key_provider
        .load_private_key(der)
        .map_err(text)?;
    Ok(Arc::new(CertifiedKey::new(
        vec![cert.der().clone()],
        signing,
    )))
}

fn certified(chain_pem: &str, key_pem: &str) -> Result<(Arc<CertifiedKey>, u64), String> {
    let chain = CertificateDer::pem_slice_iter(chain_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(text)?;
    let leaf = chain.first().ok_or("no certificate")?;
    let not_after = not_after(leaf).ok_or("unreadable certificate validity")?;
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).map_err(text)?;
    let cert = CertifiedKey::from_der(chain, key, &crate::tls::config::provider()).map_err(text)?;
    Ok((Arc::new(cert), not_after))
}

/// The notAfter time of a DER certificate, in seconds since 1970.
fn not_after(cert: &[u8]) -> Option<u64> {
    let (tag, cert, _) = tlv(cert)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, tbs, _) = tlv(cert)?;
    if tag != 0x30 {
        return None;
    }
    let mut rest = tbs;
    let (tag, _, after) = tlv(rest)?;
    if tag == 0xa0 {
        rest = after;
    }
    for _ in 0..3 {
        let (_, _, after) = tlv(rest)?;
        rest = after;
    }
    let (tag, validity, _) = tlv(rest)?;
    if tag != 0x30 {
        return None;
    }
    let (_, _, after) = tlv(validity)?;
    let (tag, time, _) = tlv(after)?;
    let time = std::str::from_utf8(time).ok()?;
    let (year, rest) = match tag {
        0x17 => {
            let yy: i64 = time.get(..2)?.parse().ok()?;
            (if yy < 50 { 2000 + yy } else { 1900 + yy }, time.get(2..)?)
        }
        0x18 => (time.get(..4)?.parse().ok()?, time.get(4..)?),
        _ => return None,
    };
    if rest.len() != 11 || !rest.ends_with('Z') {
        return None;
    }
    let field = |i: usize| -> Option<i64> { rest.get(i..i + 2)?.parse().ok() };
    let (month, day, hour, minute, second) =
        (field(0)?, field(2)?, field(4)?, field(6)?, field(8)?);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    u64::try_from(days * 86400 + hour * 3600 + minute * 60 + second).ok()
}

fn tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = data.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let len = rest[..count]
            .iter()
            .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
        (len, &rest[count..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Checks a host name the way the CA will, and returns it lowercased.
fn host_name(raw: &str) -> Result<String, &'static str> {
    let name = raw.strip_suffix('.').unwrap_or(raw).to_ascii_lowercase();
    if name.is_empty() {
        return Err("empty name");
    }
    if !name.is_ascii() {
        return Err("not ASCII; write an internationalized name in its xn-- form");
    }
    if name.parse::<IpAddr>().is_ok() {
        return Err("an IP address, not a name");
    }
    if name.len() > 253 {
        return Err("longer than 253 bytes");
    }
    if !name.contains('.') {
        return Err("a name without a dot");
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("a label is empty or longer than 63 bytes");
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || label.starts_with('-')
            || label.ends_with('-')
        {
            return Err("only letters, digits and inner hyphens are allowed");
        }
    }
    Ok(name)
}

fn plain(status: StatusCode, body: &str) -> Response<Full<Bytes>> {
    let mut reply = Response::new(Full::new(Bytes::from(body.to_owned())));
    *reply.status_mut() = status;
    reply.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    reply
}

fn create_private_dir(dir: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    file.write_all(data)?;
    file.sync_all()?;
    std::fs::rename(&tmp, path)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn text(err: impl std::fmt::Display) -> String {
    err.to_string()
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manager(dir: &Path) -> AutoTls {
        AutoTls::builder(["app.example.com", "WWW.app.example.com."])
            .cache_dir(dir)
            .accept_tos(true)
            .build()
            .unwrap()
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("goichi-autotls-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn host_names() {
        assert_eq!(host_name("App.Example.COM.").unwrap(), "app.example.com");
        assert_eq!(
            host_name("xn--l3cfk7dp.example.com").unwrap(),
            "xn--l3cfk7dp.example.com"
        );
        for bad in [
            "",
            "*",
            "*.example.com",
            "localhost",
            "1.2.3.4",
            "::1",
            "a..example.com",
            "-a.example.com",
            "a-.example.com",
            "a_b.example.com",
            "a b.example.com",
            "a:80.example.com",
            "a/b.example.com",
            "ทดสอบ.example.com",
        ] {
            assert!(host_name(bad).is_err(), "{bad:?} must be refused");
        }
        assert!(host_name(&format!("{}.com", "a".repeat(64))).is_err());
        let long = format!("{}.com", vec!["a".repeat(60); 5].join("."));
        assert!(host_name(&long).is_err());
    }

    #[test]
    fn builder_refusals() {
        let dir = temp_dir("refusals");
        let ok = || {
            AutoTls::builder(["app.example.com"])
                .cache_dir(&dir)
                .accept_tos(true)
        };
        assert!(
            AutoTls::builder(["app.example.com"])
                .cache_dir(&dir)
                .build()
                .is_err()
        );
        assert!(
            AutoTls::builder(["app.example.com"])
                .accept_tos(true)
                .build()
                .is_err()
        );
        assert!(
            AutoTls::builder(Vec::<String>::new())
                .cache_dir(&dir)
                .accept_tos(true)
                .build()
                .is_err()
        );
        assert!(
            AutoTls::builder(["localhost"])
                .cache_dir(&dir)
                .accept_tos(true)
                .build()
                .is_err()
        );
        assert!(ok().directory_url("http://ca.example/dir").build().is_err());
        assert!(ok().directory_url("https:///dir").build().is_err());
        assert!(ok().directory_url("not a url").build().is_err());
        let m = ok().build().unwrap();
        assert_eq!(m.hosts(), ["app.example.com"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn port_80_answers() {
        let dir = temp_dir("http");
        let m = manager(&dir);
        m.inner
            .tokens
            .write()
            .unwrap()
            .insert("tok".to_owned(), "tok.thumb".to_owned());
        let get = |method: &str, host: &str, uri: &str| {
            let req = Request::builder()
                .method(method)
                .uri(uri)
                .header(HOST, host)
                .body(())
                .unwrap();
            m.inner.answer_http(&req)
        };
        let r = get("GET", "app.example.com", "/a?b=1");
        assert_eq!(r.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(r.headers()[LOCATION], "https://app.example.com/a?b=1");
        let r = get("GET", "APP.example.com.:80", "/");
        assert_eq!(r.headers()[LOCATION], "https://app.example.com/");
        let r = get("OPTIONS", "app.example.com", "*");
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        let r = get("GET", "www.app.example.com", "http://evil.example/x");
        assert_eq!(r.headers()[LOCATION], "https://www.app.example.com/x");
        assert_eq!(
            get("GET", "app.example.com", "/.well-known/acme-challenge/tok").status(),
            StatusCode::OK
        );
        assert_eq!(
            get(
                "GET",
                "app.example.com",
                "/.well-known/acme-challenge/other"
            )
            .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            get("POST", "app.example.com", "/x").status(),
            StatusCode::BAD_REQUEST
        );
        for host in [
            "evil.example",
            "app.example.com:A",
            "app.example.com:123456",
            "app.example.com:",
            "[app.example.com]",
            "app.example.com@evil.example",
            "app.example.com.evil.example",
            "evil.example/.app.example.com",
            "",
        ] {
            assert_eq!(
                get("GET", host, "/").status(),
                StatusCode::NOT_FOUND,
                "{host:?}"
            );
            assert_eq!(
                get("GET", host, "/.well-known/acme-challenge/tok").status(),
                StatusCode::NOT_FOUND,
                "{host:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn validity_of_generated_certificates() {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        for (year, want) in [
            (2049, 2_524_607_999u64),
            (2051, 2_587_679_999),
            (1999, 946_684_799),
        ] {
            let mut params = CertificateParams::new(vec!["app.example.com".to_owned()]).unwrap();
            params.not_after = rcgen::date_time_ymd(year, 12, 31) + Duration::from_secs(86_399);
            let cert = params.self_signed(&key).unwrap();
            assert_eq!(not_after(cert.der()), Some(want), "{year}");
        }
        assert_eq!(not_after(b""), None);
        assert_eq!(not_after(&[0x30, 0x82, 0xff]), None);
    }

    #[test]
    fn resolver_keeps_challenges_apart() {
        let resolver = Resolver::default();
        let cert = challenge_cert("app.example.com", &[0u8; 32]).unwrap();
        resolver
            .challenges
            .write()
            .unwrap()
            .insert("app.example.com".to_owned(), cert);
        assert!(resolver.certs.read().unwrap().is_empty());
    }
}
