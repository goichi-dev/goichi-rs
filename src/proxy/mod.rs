//! Reverse proxies: `Proxy` forwards routes to upstream HTTP services with
//! load balancing, health checks, retries and WebSocket passthrough;
//! `TcpProxy` pipes raw TCP connections (databases, caches) to upstreams
//! with the same balancing. Enabled by the `proxy` feature.

mod balance;
mod tcp;

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Once, PoisonError, RwLock};
use std::task::{self, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use hyper::body::{Frame, Incoming, SizeHint};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Method, Request, StatusCode, Uri};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::time::{Instant, Sleep};

#[cfg(feature = "proxy-tls")]
type Connector = hyper_rustls::HttpsConnector<HttpConnector>;
#[cfg(not(feature = "proxy-tls"))]
type Connector = HttpConnector;

use balance::{Active, Pool};
pub use balance::{Balance, HealthCheck, Target};
pub use tcp::{TcpConn, TcpProxy, TcpProxyBuilder};

use crate::chain::{BoxHandler, Proxied};
use crate::context::RequestBody;
use crate::forwarded::{Cidr, canonical, client_ip, is_trusted};
use crate::{Body, BoxError, BoxFuture, Context, Error, Response, Result, RouteInfo};

const HOP_BY_HOP: [HeaderName; 8] = [
    header::CONNECTION,
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("proxy-connection"),
    header::PROXY_AUTHENTICATE,
    header::PROXY_AUTHORIZATION,
    header::TE,
    header::TRAILER,
    header::TRANSFER_ENCODING,
];

const CLIENT_CLAIMS: [&str; 10] = [
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-forwarded-host",
    "x-forwarded-user",
    "x-forwarded-port",
    "x-forwarded-prefix",
    "x-real-ip",
    "forwarded",
    "cf-connecting-ip",
    "true-client-ip",
];

type Choose = Box<dyn Fn(&Context) -> Option<String> + Send + Sync>;
type NamedTargets = Vec<(String, Vec<Target>)>;
type EditHeaders = Box<dyn Fn(&Context, &mut HeaderMap) + Send + Sync>;

/// A reverse proxy to one or more upstream HTTP services. Register it with
/// `App::proxy`, which runs it behind the app's middleware, so `Jwt`,
/// `Cors` and the rest guard the upstreams too.
///
/// Forwarding headers are rebuilt for every request: `X-Forwarded-For`,
/// `X-Real-IP`, `X-Forwarded-Proto` and `X-Forwarded-Host` describe the
/// connection the proxy really received, and the client's own claims
/// (`Forwarded`, `CF-Connecting-IP`, `True-Client-IP`, `X-Forwarded-*`) are
/// dropped, unless the connection comes from one of `trusted_proxies`.
///
/// Upstreams are reached over HTTP/1.1, and over HTTPS for `https://`
/// targets with the `proxy-tls` feature, verified against the system's root
/// certificates unless `tls_config` says otherwise. The request body is
/// streamed, so only requests without a body, or whose body middleware has
/// read, are retried on another target; `POST` and `PATCH` only when the first
/// could not be connected to, so that nothing is done twice. When no upstream answers, the client gets `502`, or `504` on a
/// timeout.
#[derive(Clone)]
pub struct Proxy {
    inner: Arc<Inner>,
}

/// Where requests go: to one pool, or to the one of the name that is chosen.
enum Pools {
    One(Arc<Pool>),
    Named(Choose, RwLock<HashMap<String, Arc<Pool>>>),
}

impl Pools {
    fn all(&self) -> Vec<Arc<Pool>> {
        match self {
            Self::One(pool) => vec![pool.clone()],
            Self::Named(_, named) => {
                let named = named.read().unwrap_or_else(PoisonError::into_inner);
                named.values().cloned().collect()
            }
        }
    }

    fn choose(&self, c: &Context) -> Option<Arc<Pool>> {
        match self {
            Self::One(pool) => Some(pool.clone()),
            Self::Named(choose, named) => {
                let name = choose(c)?;
                let named = named.read().unwrap_or_else(PoisonError::into_inner);
                named.get(&name).cloned()
            }
        }
    }
}

#[derive(Clone)]
enum Host {
    Client,
    Target,
    Fixed(HeaderValue),
}

struct Inner {
    pools: Pools,
    balance: Balance,
    client: Client<Connector, Body>,
    strip_prefix: Option<String>,
    add_prefix: Option<String>,
    host: Host,
    edit: Option<EditHeaders>,
    timeout: Duration,
    stream_timeout: Duration,
    retries: usize,
    health: Option<HealthCheck>,
    trusted: Vec<Cidr>,
    started: Once,
}

/// Builds a `Proxy`.
pub struct ProxyBuilder {
    targets: Vec<Target>,
    named: Option<(Choose, NamedTargets)>,
    balance: Balance,
    strip_prefix: Option<String>,
    add_prefix: Option<String>,
    host: Host,
    edit: Option<EditHeaders>,
    timeout: Duration,
    stream_timeout: Duration,
    retries: usize,
    health: Option<HealthCheck>,
    trusted: Vec<Cidr>,
    #[cfg(feature = "proxy-tls")]
    tls: Option<rustls::ClientConfig>,
}

impl Proxy {
    /// Starts a proxy to the given upstreams, such as
    /// `["http://10.0.0.5:8080", "http://10.0.0.6:8080"]`, or `Target`s
    /// with weights.
    pub fn builder<I, T>(targets: I) -> ProxyBuilder
    where
        I: IntoIterator<Item = T>,
        T: Into<Target>,
    {
        ProxyBuilder {
            targets: targets.into_iter().map(Into::into).collect(),
            named: None,
            balance: Balance::RoundRobin,
            strip_prefix: None,
            add_prefix: None,
            host: Host::Client,
            edit: None,
            timeout: Duration::from_secs(30),
            stream_timeout: Duration::from_secs(60),
            retries: 0,
            health: None,
            trusted: Vec::new(),
            #[cfg(feature = "proxy-tls")]
            tls: None,
        }
    }

    /// Starts a proxy that picks the upstream of each request by its name: by tenant, by header or
    /// by version. `choose` returns the name; `None`, or a name that is not in `upstreams`, is
    /// answered with `404`. So what a client sends can be returned as it is and still reaches no
    /// address you did not list. Whether the caller may use the upstream is yours to check.
    ///
    /// Each upstream has its own targets, which are balanced and health checked on their own.
    ///
    /// ```
    /// use goichi::Context;
    /// use goichi::proxy::Proxy;
    ///
    /// let proxy = Proxy::select(
    ///     |c: &Context| c.header("x-tenant").map(str::to_owned),
    ///     [
    ///         ("north", vec!["http://10.0.1.5:8080", "http://10.0.1.6:8080"]),
    ///         ("south", vec!["http://10.0.2.5:8080"]),
    ///     ],
    /// )
    /// .build();
    /// ```
    pub fn select<F, I, N, L, T>(choose: F, upstreams: I) -> ProxyBuilder
    where
        F: Fn(&Context) -> Option<String> + Send + Sync + 'static,
        I: IntoIterator<Item = (N, L)>,
        N: Into<String>,
        L: IntoIterator<Item = T>,
        T: Into<Target>,
    {
        let named = upstreams
            .into_iter()
            .map(|(name, l)| (name.into(), l.into_iter().map(Into::into).collect()));
        let mut builder = Self::builder(Vec::<Target>::new());
        builder.named = Some((Box::new(choose), named.collect()));
        builder
    }

    /// Adds an upstream to a proxy made with `select`, or replaces the one of that name. Requests
    /// that are under way go on with the old one.
    ///
    /// # Panics
    ///
    /// On a proxy that was not made with `select`, without a target, and with an `https://` target
    /// when the `proxy-tls` feature is off.
    pub fn set_upstream<L, T>(&self, name: impl Into<String>, targets: L)
    where
        L: IntoIterator<Item = T>,
        T: Into<Target>,
    {
        let pool = pool(
            targets.into_iter().map(Into::into).collect(),
            self.inner.balance,
        );
        let mut named = self.named().write().unwrap_or_else(PoisonError::into_inner);
        named.insert(name.into(), pool);
    }

    /// Takes an upstream away from a proxy made with `select`, and tells whether it was there.
    ///
    /// # Panics
    ///
    /// On a proxy that was not made with `select`.
    pub fn remove_upstream(&self, name: &str) -> bool {
        let mut named = self.named().write().unwrap_or_else(PoisonError::into_inner);
        named.remove(name).is_some()
    }

    fn named(&self) -> &RwLock<HashMap<String, Arc<Pool>>> {
        match &self.inner.pools {
            Pools::Named(_, named) => named,
            Pools::One(_) => panic!("proxy: this one has no named upstreams, start with select"),
        }
    }

    pub(crate) fn handler(&self) -> BoxHandler {
        let proxy = self.clone();
        Arc::new(move |c: Context| {
            let proxy = proxy.clone();
            Box::pin(async move { proxy.forward(c).await }) as BoxFuture<Result<Response>>
        })
    }

    fn start_health_checks(&self) {
        let Some(check) = self.inner.health.clone() else {
            return;
        };
        let inner = self.inner.clone();
        inner.clone().started.call_once(move || {
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(check.interval);
                loop {
                    tick.tick().await;
                    let pools = inner.pools.all();
                    let probes = pools.iter().flat_map(|p| &p.upstreams).map(|upstream| {
                        let (inner, check) = (&inner, &check);
                        async move {
                            let ok = match format!("{}{}", upstream.address, check.path).parse::<Uri>() {
                                Ok(uri) => matches!(
                                    tokio::time::timeout(check.timeout, inner.client.get(uri)).await,
                                    Ok(Ok(res)) if res.status().is_success() || res.status().is_redirection()
                                ),
                                Err(_) => false,
                            };
                            upstream.record(ok, check);
                        }
                    });
                    futures_util::future::join_all(probes).await;
                }
            });
        });
    }

    async fn forward(&self, c: Context) -> Result<Response> {
        self.start_health_checks();
        let inner = &self.inner;
        let pool = inner
            .pools
            .choose(&c)
            .ok_or_else(|| Error::new(StatusCode::NOT_FOUND, "not found"))?;
        let peer = c.remote_addr();
        let trusted = peer.is_some_and(|p| is_trusted(canonical(p.ip()), &inner.trusted));
        let forwarded = Forwarded {
            peer: peer
                .map(|p| canonical(p.ip()).to_string())
                .unwrap_or_default(),
            client: client_ip(peer, c.headers(), &inner.trusted).to_string(),
            trusted,
            tls: c.tls().is_some(),
        };
        let client_ip = forwarded.client.clone();
        let host = c.header(header::HOST.as_str()).map(str::to_owned);
        let upgrade = is_websocket(c.method(), c.headers());
        let path = self.rewrite(c.route().map(RouteInfo::path), c.path());
        let query = c.uri().query().map(|q| format!("?{q}")).unwrap_or_default();

        let mut headers = c.headers().clone();
        prepare_headers(&mut headers, upgrade, &forwarded, host.as_deref());
        match &inner.host {
            Host::Client => {}
            Host::Target => {
                headers.remove(header::HOST);
            }
            Host::Fixed(host) => {
                headers.insert(header::HOST, host.clone());
            }
        }
        if let Some(edit) = &inner.edit {
            edit(&c, &mut headers);
        }

        let mut req = c.into_request_any();
        let retryable = !upgrade
            && match req.body() {
                RequestBody::Incoming(body) => hyper::body::Body::is_end_stream(body),
                RequestBody::Read(_) => true,
            };
        let client_upgrade = upgrade.then(|| hyper::upgrade::on(&mut req));
        let (parts, body) = req.into_parts();

        let attempts = if retryable { inner.retries + 1 } else { 1 };
        let mut tried = Vec::new();
        let mut incoming = Some(body);
        let mut last = Error::new(StatusCode::BAD_GATEWAY, "no upstream available");

        for _ in 0..attempts {
            let Some(index) = pool.pick(&client_ip, &tried) else {
                break;
            };
            tried.push(index);
            let upstream = &pool.upstreams[index];
            let uri: Uri = format!("{}{path}{query}", upstream.address)
                .parse()
                .map_err(|_| Error::new(StatusCode::BAD_GATEWAY, "invalid upstream uri"))?;

            let out_body = match &incoming {
                Some(RequestBody::Read(bytes)) => Body::from(bytes.clone()),
                _ if retryable => Body::empty(),
                _ => match incoming.take() {
                    Some(RequestBody::Incoming(body)) => Body::new(body),
                    _ => break,
                },
            };
            let mut out = Request::new(out_body);
            *out.method_mut() = parts.method.clone();
            *out.uri_mut() = uri;
            *out.headers_mut() = headers.clone();

            let active = Active::on(upstream);
            let sent = tokio::time::timeout(inner.timeout, inner.client.request(out)).await;

            match sent {
                Ok(Ok(mut res)) => {
                    if let Some(client_upgrade) = client_upgrade
                        && res.status() == StatusCode::SWITCHING_PROTOCOLS
                    {
                        let upstream_upgrade = hyper::upgrade::on(&mut res);
                        tokio::spawn(async move {
                            if let (Ok(client), Ok(server)) =
                                (client_upgrade.await, upstream_upgrade.await)
                            {
                                let _ = tokio::io::copy_bidirectional(
                                    &mut TokioIo::new(client),
                                    &mut TokioIo::new(server),
                                )
                                .await;
                            }
                            drop(active);
                        });
                        let (parts, _) = res.into_parts();
                        return Ok(Response::from_parts(parts, Body::empty()));
                    }
                    strip_hop_by_hop(res.headers_mut());
                    res.extensions_mut().insert(Proxied);
                    let limit = inner.stream_timeout;
                    return Ok(res.map(|body| Body::new(Answer::new(body, limit, active))));
                }
                Ok(Err(err)) => {
                    last = Error::new(StatusCode::BAD_GATEWAY, "upstream unreachable");
                    if !err.is_connect() && !parts.method.is_idempotent() {
                        break;
                    }
                }
                Err(_) => {
                    last = Error::new(StatusCode::GATEWAY_TIMEOUT, "upstream timed out");
                    if !parts.method.is_idempotent() {
                        break;
                    }
                }
            }
        }
        Err(last)
    }

    fn rewrite(&self, route: Option<&str>, path: &str) -> String {
        let mut path = path.to_owned();
        if let Some(prefix) = &self.inner.strip_prefix {
            let fold = route.is_some_and(|r| under_prefix(r, prefix));
            if let Some(rest) = cut_prefix(&path, prefix, fold)
                && (rest.is_empty() || rest.starts_with('/'))
            {
                path = rest.to_owned();
            }
        }
        if let Some(prefix) = &self.inner.add_prefix {
            path = format!("{prefix}{path}");
        }
        if !path.starts_with('/') {
            path.insert(0, '/');
        }
        path
    }
}

/// The body of an upstream's answer on its way to the client. It counts on
/// the upstream until it has ended.
struct Answer {
    body: Incoming,
    limit: Duration,
    silent: Pin<Box<Sleep>>,
    waiting: bool,
    active: Active,
}

impl Answer {
    fn new(body: Incoming, limit: Duration, active: Active) -> Self {
        Self {
            body,
            limit,
            silent: Box::pin(tokio::time::sleep(limit)),
            waiting: false,
            active,
        }
    }
}

impl hyper::body::Body for Answer {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Bytes>, BoxError>>> {
        let this = &mut *self;
        if let Poll::Ready(frame) = Pin::new(&mut this.body).poll_frame(cx) {
            this.waiting = false;
            return Poll::Ready(frame.map(|f| f.map_err(Into::into)));
        }
        if !this.waiting {
            this.waiting = true;
            let end = Instant::now() + this.limit;
            this.silent.as_mut().reset(end);
        }
        ready!(this.silent.as_mut().poll(cx));
        let (address, limit) = (this.active.address(), this.limit);
        eprintln!("goichi: proxy: cut an answer of {address}, which was silent for {limit:?}");
        Poll::Ready(Some(Err("the upstream was silent for too long".into())))
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

impl ProxyBuilder {
    /// The balancing strategy. Defaults to round robin.
    pub fn balance(mut self, balance: Balance) -> Self {
        self.balance = balance;
        self
    }

    /// Removes this prefix from the path before forwarding, e.g. `/api`.
    pub fn strip_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.strip_prefix = Some(prefix.into().trim_end_matches('/').to_owned());
        self
    }

    /// Adds this prefix to the path before forwarding, after `strip_prefix`.
    pub fn add_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.add_prefix = Some(prefix.into().trim_end_matches('/').to_owned());
        self
    }

    /// Sends this `Host` header upstream instead of the client's.
    ///
    /// # Panics
    ///
    /// When `host` is not a valid header value.
    pub fn host(mut self, host: &str) -> Self {
        self.host = Host::Fixed(HeaderValue::from_str(host).expect("proxy: invalid host"));
        self
    }

    /// Sends the host of the target upstream instead of the client's, which a hosted API or an
    /// upstream behind a proxy of its own needs. The client's is in `X-Forwarded-Host`.
    pub fn target_host(mut self) -> Self {
        self.host = Host::Target;
        self
    }

    /// Changes the headers that go upstream, such as to add a key of the upstream's or who the
    /// caller is. It runs after goichi has set its own, once for each request, WebSocket upgrades
    /// included. A header the client may have sent under the same name is replaced by `insert`.
    ///
    /// To change the answer, wrap the route: `app.proxy("/api", proxy).wrap(..)`.
    ///
    /// ```
    /// use goichi::Context;
    /// use goichi::http::{HeaderMap, HeaderValue};
    /// use goichi::proxy::Proxy;
    ///
    /// let proxy = Proxy::builder(["http://10.0.0.5:8080"])
    ///     .request_headers(|_: &Context, headers: &mut HeaderMap| {
    ///         headers.insert("x-api-key", HeaderValue::from_static("secret"));
    ///     })
    ///     .build();
    /// ```
    pub fn request_headers<F>(mut self, edit: F) -> Self
    where
        F: Fn(&Context, &mut HeaderMap) + Send + Sync + 'static,
    {
        self.edit = Some(Box::new(edit));
        self
    }

    /// How long an upstream may be silent in the middle of an answer before it is cut. Defaults to
    /// 60 seconds. An event stream that is quiet for longer has to send a comment now and then.
    /// The time a slow client takes does not count.
    ///
    /// # Panics
    ///
    /// When `timeout` is zero.
    pub fn stream_timeout(mut self, timeout: Duration) -> Self {
        assert!(
            !timeout.is_zero(),
            "proxy: stream_timeout must be greater than zero"
        );
        self.stream_timeout = timeout;
        self
    }

    /// Deadline for an upstream to start answering. Defaults to 30 seconds.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// How many other targets to try when one cannot be reached or does not
    /// answer in time. Requests with a body that no middleware has read are not
    /// retried, and `POST` and `PATCH` only when the connection failed. Defaults
    /// to 0.
    pub fn retries(mut self, retries: usize) -> Self {
        self.retries = retries;
        self
    }

    /// Probes the targets in the background and skips unhealthy ones.
    pub fn health_check(mut self, check: HealthCheck) -> Self {
        self.health = Some(check);
        self
    }

    /// Proxies in front of this one whose forwarding headers are believed,
    /// as addresses or networks such as `10.0.0.0/8`. From them the client
    /// chain in `X-Forwarded-For` is extended and `X-Forwarded-Proto` and the
    /// other forwarding headers are passed on; from anyone else they are
    /// replaced or dropped. Defaults to none.
    ///
    /// # Panics
    ///
    /// When an entry is not a valid address or network.
    pub fn trusted_proxies<I, S>(mut self, proxies: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.trusted = proxies
            .into_iter()
            .map(|p| {
                let p = p.as_ref();
                Cidr::parse(p).unwrap_or_else(|| panic!("proxy: invalid trusted proxy {p:?}"))
            })
            .collect();
        self
    }

    /// The TLS settings for `https://` upstreams, such as a `ClientConfig`
    /// that trusts a private certificate authority. Defaults to the system's
    /// root certificates with TLS 1.2 and 1.3. Its ALPN list is replaced with
    /// `http/1.1`.
    #[cfg(feature = "proxy-tls")]
    pub fn tls_config(mut self, config: rustls::ClientConfig) -> Self {
        self.tls = Some(config);
        self
    }

    /// Finishes the proxy.
    ///
    /// # Panics
    ///
    /// When no target was given, or a target is `https://` and the
    /// `proxy-tls` feature is off.
    pub fn build(self) -> Proxy {
        let pools = match self.named {
            None => Pools::One(pool(self.targets, self.balance)),
            Some((choose, named)) => {
                let named = named
                    .into_iter()
                    .map(|(name, targets)| (name, pool(targets, self.balance)));
                Pools::Named(choose, RwLock::new(named.collect()))
            }
        };
        #[cfg(feature = "proxy-tls")]
        let client = https_client(self.tls);
        #[cfg(not(feature = "proxy-tls"))]
        let client = Client::builder(TokioExecutor::new()).build_http();
        Proxy {
            inner: Arc::new(Inner {
                pools,
                balance: self.balance,
                client,
                strip_prefix: self.strip_prefix,
                add_prefix: self.add_prefix,
                host: self.host,
                edit: self.edit,
                timeout: self.timeout,
                stream_timeout: self.stream_timeout,
                retries: self.retries,
                health: self.health,
                trusted: self.trusted,
                started: Once::new(),
            }),
        }
    }
}

fn pool(targets: Vec<Target>, balance: Balance) -> Arc<Pool> {
    if !cfg!(feature = "proxy-tls") && targets.iter().any(|t| t.address.starts_with("https://")) {
        panic!("proxy: an https:// target needs the proxy-tls feature");
    }
    Arc::new(Pool::new(targets, balance))
}

/// Trusts the root certificates of the system.
#[cfg(feature = "proxy-tls")]
fn system_tls() -> rustls::ClientConfig {
    use hyper_rustls::ConfigBuilderExt;

    let builder = rustls::ClientConfig::builder_with_provider(crate::tls::config::provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .expect("proxy: tls versions");
    match builder.clone().with_native_roots() {
        Ok(b) => b.with_no_client_auth(),
        Err(e) => {
            eprintln!(
                "goichi: proxy found no system root certificates ({e}); upstreams with TLS will fail"
            );
            builder
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth()
        }
    }
}

#[cfg(feature = "proxy-tls")]
fn https_client(config: Option<rustls::ClientConfig>) -> Client<Connector, Body> {
    let mut config = config.unwrap_or_else(system_tls);
    config.alpn_protocols.clear();
    let mut http = HttpConnector::new();
    http.enforce_http(false);
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(config)
        .https_or_http()
        .enable_http1()
        .wrap_connector(http);
    Client::builder(TokioExecutor::new()).build(connector)
}

/// Any other upgrade, such as `h2c`, is not passed on: the upstream would speak
/// a protocol on that connection that no middleware sees.
fn is_websocket(method: &Method, headers: &HeaderMap) -> bool {
    let mut upgrades = headers.get_all(header::UPGRADE).iter();
    method == Method::GET
        && upgrades
            .next()
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"))
        && upgrades.next().is_none()
        && connection_tokens(headers).contains(&header::UPGRADE)
}

fn connection_tokens(headers: &HeaderMap) -> Vec<HeaderName> {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|t| HeaderName::from_bytes(t.trim().as_bytes()).ok())
        .collect()
}

fn under_prefix(route: &str, prefix: &str) -> bool {
    !prefix.is_empty()
        && route
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn cut_prefix<'p>(path: &'p str, prefix: &str, fold: bool) -> Option<&'p str> {
    if !fold {
        return path.strip_prefix(prefix);
    }
    let head = path.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &path[prefix.len()..])
}

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    for name in connection_tokens(headers) {
        headers.remove(name);
    }
    for name in &HOP_BY_HOP {
        headers.remove(name);
    }
    headers.remove(header::UPGRADE);
}

struct Forwarded {
    peer: String,
    client: String,
    trusted: bool,
    tls: bool,
}

fn prepare_headers(headers: &mut HeaderMap, upgrade: bool, fwd: &Forwarded, host: Option<&str>) {
    let upgrade_value = headers.get(header::UPGRADE).cloned();
    strip_hop_by_hop(headers);
    if upgrade && let Some(value) = upgrade_value {
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        headers.insert(header::UPGRADE, value);
    }

    let cookies: Vec<&[u8]> = headers
        .get_all(header::COOKIE)
        .iter()
        .map(HeaderValue::as_bytes)
        .collect();
    if cookies.len() > 1
        && let Ok(cookies) = HeaderValue::from_bytes(&cookies.join(&b"; "[..]))
    {
        headers.insert(header::COOKIE, cookies);
    }

    let disguised: Vec<HeaderName> = headers
        .keys()
        .filter(|name| name.as_str().contains('_'))
        .filter(|name| CLIENT_CLAIMS.contains(&name.as_str().replace('_', "-").as_str()))
        .cloned()
        .collect();
    for name in disguised {
        headers.remove(name);
    }

    let prior_for = fwd
        .trusted
        .then(|| join_values(headers, "x-forwarded-for"))
        .flatten();
    let prior_proto = fwd
        .trusted
        .then(|| {
            headers
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.split(',').next())
                .map(|v| v.trim().to_ascii_lowercase())
        })
        .flatten()
        .filter(|v| v == "http" || v == "https");
    if !fwd.trusted {
        for name in CLIENT_CLAIMS {
            headers.remove(name);
        }
    }

    if !fwd.peer.is_empty() {
        let chain = match prior_for {
            Some(prior) => format!("{prior}, {}", fwd.peer),
            None => fwd.peer.clone(),
        };
        if let Ok(value) = HeaderValue::from_str(&chain) {
            headers.insert("x-forwarded-for", value);
        }
        if let Ok(value) = HeaderValue::from_str(&fwd.client) {
            headers.insert("x-real-ip", value);
        }
    }
    if let Some(host) = host.and_then(|h| HeaderValue::from_str(h).ok()) {
        headers.insert("x-forwarded-host", host);
    }
    let proto = prior_proto.unwrap_or_else(|| if fwd.tls { "https" } else { "http" }.to_owned());
    if let Ok(value) = HeaderValue::from_str(&proto) {
        headers.insert("x-forwarded-proto", value);
    }
}

fn join_values(headers: &HeaderMap, name: &str) -> Option<String> {
    let values: Vec<&str> = headers
        .get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .collect();
    (!values.is_empty()).then(|| values.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_paths() {
        let proxy = Proxy::builder(["http://u"])
            .strip_prefix("/api")
            .add_prefix("/v1")
            .build();
        assert_eq!(proxy.rewrite(None, "/api/users"), "/v1/users");
        assert_eq!(proxy.rewrite(None, "/api"), "/v1");
        assert_eq!(proxy.rewrite(None, "/other"), "/v1/other");
        let plain = Proxy::builder(["http://u"]).strip_prefix("/api").build();
        assert_eq!(plain.rewrite(None, "/api"), "/");
    }

    #[test]
    fn strips_the_prefix_as_the_router_matched_it() {
        let p = Proxy::builder(["http://u"]).strip_prefix("/api/").build();
        let route = Some("/api/*rest");
        assert_eq!(p.rewrite(route, "/Api/admin"), "/admin");
        assert_eq!(p.rewrite(route, "/API"), "/");
        assert_eq!(p.rewrite(route, "/api/x"), "/x");
        assert_eq!(p.rewrite(Some("/*rest"), "/Api/admin"), "/Api/admin");
        assert_eq!(p.rewrite(Some("/apiary/*rest"), "/Api/x"), "/Api/x");
        assert_eq!(p.rewrite(None, "/Api/admin"), "/Api/admin");
        assert_eq!(p.rewrite(route, "/apiary"), "/apiary");
        assert_eq!(p.rewrite(Some("/*rest"), "/apiary"), "/apiary");
    }

    #[cfg(not(feature = "proxy-tls"))]
    #[test]
    #[should_panic(expected = "needs the proxy-tls feature")]
    fn https_targets_need_the_feature() {
        Proxy::builder(["https://example.com"]).build();
    }

    fn spoofed() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONNECTION,
            HeaderValue::from_static("keep-alive, x-secret"),
        );
        headers.insert("x-secret", HeaderValue::from_static("1"));
        headers.insert("keep-alive", HeaderValue::from_static("timeout=5"));
        headers.append("x-forwarded-for", HeaderValue::from_static("1.1.1.1"));
        headers.append("x-forwarded-for", HeaderValue::from_static("2.2.2.2"));
        headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        headers.insert("x-forwarded-host", HeaderValue::from_static("evil"));
        headers.insert("x-forwarded-user", HeaderValue::from_static("admin"));
        headers.insert("x-real-ip", HeaderValue::from_static("7.7.7.7"));
        headers.insert("forwarded", HeaderValue::from_static("for=8.8.8.8"));
        headers.insert("cf-connecting-ip", HeaderValue::from_static("6.6.6.6"));
        headers.insert("true-client-ip", HeaderValue::from_static("5.5.5.5"));
        headers.insert("x_forwarded_for", HeaderValue::from_static("9.9.9.9"));
        headers.insert("authorization", HeaderValue::from_static("Bearer t"));
        headers
    }

    #[test]
    fn replaces_forwarding_from_untrusted_clients() {
        let mut headers = spoofed();
        let fwd = Forwarded {
            peer: "203.0.113.4".into(),
            client: "203.0.113.4".into(),
            trusted: false,
            tls: false,
        };
        prepare_headers(&mut headers, false, &fwd, Some("example.com"));
        assert!(headers.get("x-secret").is_none());
        assert!(headers.get("keep-alive").is_none());
        assert!(headers.get(header::CONNECTION).is_none());
        assert_eq!(headers.get_all("x-forwarded-for").iter().count(), 1);
        assert_eq!(headers["x-forwarded-for"], "203.0.113.4");
        assert_eq!(headers["x-real-ip"], "203.0.113.4");
        assert_eq!(headers["x-forwarded-proto"], "http");
        assert_eq!(headers["x-forwarded-host"], "example.com");
        for gone in [
            "x-forwarded-user",
            "forwarded",
            "cf-connecting-ip",
            "true-client-ip",
            "x_forwarded_for",
        ] {
            assert!(headers.get(gone).is_none(), "{gone}");
        }
        assert_eq!(headers["authorization"], "Bearer t");

        let mut tls = spoofed();
        prepare_headers(&mut tls, false, &Forwarded { tls: true, ..fwd }, None);
        assert_eq!(tls["x-forwarded-proto"], "https");
    }

    #[test]
    fn extends_forwarding_from_trusted_proxies() {
        let mut headers = spoofed();
        let fwd = Forwarded {
            peer: "10.0.0.2".into(),
            client: "2.2.2.2".into(),
            trusted: true,
            tls: false,
        };
        prepare_headers(&mut headers, false, &fwd, Some("example.com"));
        assert_eq!(headers["x-forwarded-for"], "1.1.1.1, 2.2.2.2, 10.0.0.2");
        assert_eq!(headers["x-real-ip"], "2.2.2.2");
        assert_eq!(headers["x-forwarded-proto"], "https");
        assert_eq!(headers["x-forwarded-host"], "example.com");
        assert_eq!(headers["x-forwarded-user"], "admin");
        assert_eq!(headers["forwarded"], "for=8.8.8.8");
        assert!(headers.get("x_forwarded_for").is_none());
    }
}
