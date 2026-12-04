//! Reverse proxies: `Proxy` forwards routes to upstream HTTP services with
//! load balancing, health checks, retries and WebSocket passthrough;
//! `TcpProxy` pipes raw TCP connections (databases, caches) to upstreams
//! with the same balancing. Enabled by the `proxy` feature.

mod balance;
mod tcp;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Once};
use std::time::Duration;

use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Request, StatusCode, Uri};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};

use balance::Pool;
pub use balance::{Balance, HealthCheck, Target};
pub use tcp::{TcpProxy, TcpProxyBuilder};

use crate::chain::BoxHandler;
use crate::{Body, BoxFuture, Context, Error, Response, Result};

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

/// A reverse proxy to one or more upstream HTTP services. Register it with
/// `App::proxy`, which runs it behind the app's middleware, so `Jwt`,
/// `Cors` and the rest guard the upstreams too.
///
/// Upstreams are reached over plain HTTP (HTTP/1.1). The request body is
/// streamed, so only requests without a body are retried on another
/// target. When no upstream answers, the client gets `502`, or `504` on a
/// timeout.
#[derive(Clone)]
pub struct Proxy {
    inner: Arc<Inner>,
}

struct Inner {
    pool: Pool,
    client: Client<HttpConnector, Body>,
    strip_prefix: Option<String>,
    add_prefix: Option<String>,
    host: Option<HeaderValue>,
    timeout: Duration,
    retries: usize,
    health: Option<HealthCheck>,
    started: Once,
}

/// Builds a `Proxy`.
pub struct ProxyBuilder {
    targets: Vec<Target>,
    balance: Balance,
    strip_prefix: Option<String>,
    add_prefix: Option<String>,
    host: Option<HeaderValue>,
    timeout: Duration,
    retries: usize,
    health: Option<HealthCheck>,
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
            balance: Balance::RoundRobin,
            strip_prefix: None,
            add_prefix: None,
            host: None,
            timeout: Duration::from_secs(30),
            retries: 0,
            health: None,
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
                    for upstream in &inner.pool.upstreams {
                        let ok = match format!("{}{}", upstream.address, check.path).parse::<Uri>() {
                            Ok(uri) => matches!(
                                tokio::time::timeout(check.timeout, inner.client.get(uri)).await,
                                Ok(Ok(res)) if res.status().is_success() || res.status().is_redirection()
                            ),
                            Err(_) => false,
                        };
                        upstream.record(ok, &check);
                    }
                }
            });
        });
    }

    async fn forward(&self, c: Context) -> Result<Response> {
        self.start_health_checks();
        let inner = &self.inner;
        let client_ip = c
            .remote_addr()
            .map(|a| a.ip().to_string())
            .unwrap_or_default();
        let host = c.header(header::HOST.as_str()).map(str::to_owned);
        let upgrade = c.headers().contains_key(header::UPGRADE);
        let path = self.rewrite(c.path());
        let query = c.uri().query().map(|q| format!("?{q}")).unwrap_or_default();

        let mut req = c.into_request()?;
        let retryable = hyper::body::Body::is_end_stream(req.body()) && !upgrade;
        let client_upgrade = upgrade.then(|| hyper::upgrade::on(&mut req));
        let (mut parts, body) = req.into_parts();
        prepare_headers(&mut parts.headers, upgrade, &client_ip, host.as_deref());
        if let Some(host) = &inner.host {
            parts.headers.insert(header::HOST, host.clone());
        }

        let attempts = if retryable { inner.retries + 1 } else { 1 };
        let mut tried = Vec::new();
        let mut incoming = Some(body);
        let mut last = Error::new(StatusCode::BAD_GATEWAY, "no upstream available");

        for _ in 0..attempts {
            let Some(index) = inner.pool.pick(&client_ip, &tried) else {
                break;
            };
            tried.push(index);
            let upstream = &inner.pool.upstreams[index];
            let uri: Uri = format!("{}{path}{query}", upstream.address)
                .parse()
                .map_err(|_| Error::new(StatusCode::BAD_GATEWAY, "invalid upstream uri"))?;

            let out_body = if retryable {
                Body::empty()
            } else {
                match incoming.take() {
                    Some(body) => Body::new(body),
                    None => break,
                }
            };
            let mut out = Request::new(out_body);
            *out.method_mut() = parts.method.clone();
            *out.uri_mut() = uri;
            *out.headers_mut() = parts.headers.clone();

            upstream.active.fetch_add(1, Ordering::Relaxed);
            let sent = tokio::time::timeout(inner.timeout, inner.client.request(out)).await;
            upstream.active.fetch_sub(1, Ordering::Relaxed);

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
                        });
                        let (parts, _) = res.into_parts();
                        return Ok(Response::from_parts(parts, Body::empty()));
                    }
                    strip_hop_by_hop(res.headers_mut());
                    return Ok(res.map(Body::new));
                }
                Ok(Err(_)) => {
                    last = Error::new(StatusCode::BAD_GATEWAY, "upstream unreachable");
                }
                Err(_) => {
                    last = Error::new(StatusCode::GATEWAY_TIMEOUT, "upstream timed out");
                }
            }
        }
        Err(last)
    }

    fn rewrite(&self, path: &str) -> String {
        let mut path = path.to_owned();
        if let Some(prefix) = &self.inner.strip_prefix
            && let Some(rest) = path.strip_prefix(prefix.as_str())
        {
            path = rest.to_owned();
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
        self.host = Some(HeaderValue::from_str(host).expect("proxy: invalid host"));
        self
    }

    /// Deadline for an upstream to start answering. Defaults to 30 seconds.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// How many other targets to try when one cannot be reached. Only
    /// requests without a body are retried. Defaults to 0.
    pub fn retries(mut self, retries: usize) -> Self {
        self.retries = retries;
        self
    }

    /// Probes the targets in the background and skips unhealthy ones.
    pub fn health_check(mut self, check: HealthCheck) -> Self {
        self.health = Some(check);
        self
    }

    /// Finishes the proxy.
    ///
    /// # Panics
    ///
    /// When no target was given.
    pub fn build(self) -> Proxy {
        Proxy {
            inner: Arc::new(Inner {
                pool: Pool::new(self.targets, self.balance),
                client: Client::builder(TokioExecutor::new()).build_http(),
                strip_prefix: self.strip_prefix,
                add_prefix: self.add_prefix,
                host: self.host,
                timeout: self.timeout,
                retries: self.retries,
                health: self.health,
                started: Once::new(),
            }),
        }
    }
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

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    for name in connection_tokens(headers) {
        headers.remove(name);
    }
    for name in &HOP_BY_HOP {
        headers.remove(name);
    }
    headers.remove(header::UPGRADE);
}

fn prepare_headers(headers: &mut HeaderMap, upgrade: bool, client_ip: &str, host: Option<&str>) {
    let upgrade_value = headers.get(header::UPGRADE).cloned();
    strip_hop_by_hop(headers);
    if upgrade && let Some(value) = upgrade_value {
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        headers.insert(header::UPGRADE, value);
    }

    if !client_ip.is_empty() {
        let forwarded = match headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            Some(prior) => format!("{prior}, {client_ip}"),
            None => client_ip.to_owned(),
        };
        if let Ok(value) = HeaderValue::from_str(&forwarded) {
            headers.insert("x-forwarded-for", value);
        }
        if let Ok(value) = HeaderValue::from_str(client_ip) {
            headers.insert("x-real-ip", value);
        }
    }
    if let Some(host) = host.and_then(|h| HeaderValue::from_str(h).ok()) {
        headers.insert("x-forwarded-host", host);
    }
    if !headers.contains_key("x-forwarded-proto") {
        headers.insert("x-forwarded-proto", HeaderValue::from_static("http"));
    }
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
        assert_eq!(proxy.rewrite("/api/users"), "/v1/users");
        assert_eq!(proxy.rewrite("/api"), "/v1");
        assert_eq!(proxy.rewrite("/other"), "/v1/other");
        let plain = Proxy::builder(["http://u"]).strip_prefix("/api").build();
        assert_eq!(plain.rewrite("/api"), "/");
    }

    #[test]
    fn strips_hop_by_hop_and_sets_forwarding() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONNECTION,
            HeaderValue::from_static("keep-alive, x-secret"),
        );
        headers.insert("x-secret", HeaderValue::from_static("1"));
        headers.insert("keep-alive", HeaderValue::from_static("timeout=5"));
        headers.insert("x-forwarded-for", HeaderValue::from_static("1.1.1.1"));
        headers.insert("authorization", HeaderValue::from_static("Bearer t"));
        prepare_headers(&mut headers, false, "2.2.2.2", Some("example.com"));
        assert!(headers.get("x-secret").is_none());
        assert!(headers.get("keep-alive").is_none());
        assert!(headers.get(header::CONNECTION).is_none());
        assert_eq!(headers["x-forwarded-for"], "1.1.1.1, 2.2.2.2");
        assert_eq!(headers["x-real-ip"], "2.2.2.2");
        assert_eq!(headers["x-forwarded-host"], "example.com");
        assert_eq!(headers["authorization"], "Bearer t");
    }
}
