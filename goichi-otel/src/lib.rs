//! OpenTelemetry tracing for [goichi](https://crates.io/crates/goichi): a
//! server span for every request, and the trace passed on to proxied upstreams.
//!
//! ```no_run
//! use goichi::{App, Context, Response, Result};
//! use goichi_otel::Tracing;
//!
//! async fn user(c: Context) -> Result<Response> {
//!     c.text("ok")
//! }
//!
//! // Spans go to the global tracer provider: call `opentelemetry::global::set_tracer_provider` and
//! // `set_text_map_propagator` before the app starts.
//! let mut app = App::new();
//! app.wrap(Tracing::new().skip_paths(["/healthz"]));
//! app.get("/users/:id", user); // span "GET /users/:id"
//! ```
//!
//! The span is the active one while the handler runs, so spans started with
//! `tracer.start(..)` become its children. Work on another task, which includes
//! a handler behind goichi's `Timeout`, takes the trace from [`context`].

use std::borrow::Cow;
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};

mod grpc;

use goichi::http::header::{HeaderMap, HeaderName, HeaderValue, USER_AGENT};
use goichi::{BoxFuture, Context, Error, Method, Middleware, Next, Response, TrustedProxies};
pub use opentelemetry;
use opentelemetry::global::{BoxedTracer, ObjectSafeTracerProvider};
use opentelemetry::propagation::{Extractor, Injector, TextMapPropagator};
use opentelemetry::trace::{
    FutureExt, Link, SpanBuilder, SpanKind, Status, TraceContextExt, Tracer,
};
use opentelemetry::{Context as OtelContext, InstrumentationScope, KeyValue, global};

const SCOPE: &str = "goichi-otel";
const SCHEMA: &str = "https://opentelemetry.io/schemas/1.45.0";
const MAX_USER_AGENT: usize = 256;
const MAX_PATH: usize = 1024;
const TRACE_HEADERS: [&str; 3] = ["traceparent", "tracestate", "baggage"];

type Provider = Arc<dyn ObjectSafeTracerProvider + Send + Sync>;
type Propagator = Arc<dyn TextMapPropagator + Send + Sync>;
type SkipFn = Arc<dyn Fn(&Context) -> bool + Send + Sync>;

#[derive(Clone)]
struct Traced(OtelContext);

/// Records a server span for each request, named after the method and the
/// pattern of the route, such as `GET /users/:id`.
///
/// Register it with `App::wrap` before other middleware, so that the span
/// covers them and has the status the client gets. It ends when the answer is
/// ready to be sent: the time a stream or a WebSocket goes on is not in it.
///
/// It records the method, route, path, scheme, client address, user agent and
/// status, and the message of an error answered with a `5xx`. Never the query
/// string, other headers or a body, which may hold tokens or personal data.
///
/// The span of a gRPC call that reached its method is named after it, such as
/// `shop.Orders/Place`. It ends with the last message and has the status of
/// the call, and spans the method starts while it streams are its children.
#[derive(Clone)]
pub struct Tracing {
    provider: Option<Provider>,
    tracer: Arc<OnceLock<BoxedTracer>>,
    propagator: Option<Propagator>,
    public: bool,
    skip_paths: Arc<[String]>,
    skip: Option<SkipFn>,
    proxies: TrustedProxies,
}

impl fmt::Debug for Tracing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tracing")
            .field("tracer_provider", &self.provider.is_some())
            .field("propagator", &self.propagator)
            .field("public_endpoint", &self.public)
            .field("skip_paths", &self.skip_paths)
            .field("skip", &self.skip.is_some())
            .field("trusted_proxies", &self.proxies)
            .finish()
    }
}

impl Default for Tracing {
    fn default() -> Self {
        Self::new()
    }
}

impl Tracing {
    /// Creates the middleware. It uses the global tracer provider, as it is
    /// when the first request arrives, and the global propagator.
    pub fn new() -> Self {
        Self {
            provider: None,
            tracer: Arc::default(),
            propagator: None,
            public: false,
            skip_paths: Arc::from([]),
            skip: None,
            proxies: TrustedProxies::default(),
        }
    }

    /// Sends spans to this provider in place of the global one.
    pub fn tracer_provider(
        mut self,
        provider: impl ObjectSafeTracerProvider + Send + Sync + 'static,
    ) -> Self {
        self.provider = Some(Arc::new(provider));
        self.tracer = Arc::default();
        self
    }

    /// Reads the caller's trace and writes it to upstreams with this
    /// propagator in place of the global one.
    pub fn propagator(
        mut self,
        propagator: impl TextMapPropagator + Send + Sync + 'static,
    ) -> Self {
        self.propagator = Some(Arc::new(propagator));
        self
    }

    /// Starts a new trace for every request and only links the caller's, so
    /// that clients on the internet cannot join or steer your traces. Turn it
    /// on where callers are not trusted.
    pub fn public_endpoint(mut self, on: bool) -> Self {
        self.public = on;
        self
    }

    /// Records no span for these paths, such as `/healthz`.
    pub fn skip_paths<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.skip_paths = paths.into_iter().map(Into::into).collect();
        self
    }

    /// Records no span for a request when `skip` returns `true`.
    pub fn skip(mut self, skip: impl Fn(&Context) -> bool + Send + Sync + 'static) -> Self {
        self.skip = Some(Arc::new(skip));
        self
    }

    /// Believes the `X-Forwarded-For` header of these reverse proxies,
    /// addresses or networks such as `10.0.0.0/8`, for the address of the
    /// client. Without it the address of the connection is recorded.
    ///
    /// # Panics
    ///
    /// When one of them is not an address or a network.
    pub fn trusted_proxies<I, S>(mut self, proxies: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.proxies = TrustedProxies::new(proxies);
        self
    }

    /// Passes the trace of a request on to the upstream it is proxied to, for
    /// `ProxyBuilder::request_headers` of goichi's feature `proxy`:
    ///
    /// ```ignore
    /// let tracing = Tracing::new();
    /// let orders = Proxy::builder(["http://orders:8080"])
    ///     .request_headers(tracing.proxy_headers())
    ///     .build();
    /// app.wrap(tracing);
    /// app.proxy("/orders", orders);
    /// ```
    ///
    /// Trace headers of the client are replaced. With `public_endpoint` they
    /// never reach the upstream, not even for a request that is skipped.
    pub fn proxy_headers(&self) -> impl Fn(&Context, &mut HeaderMap) + Send + Sync + 'static {
        let this = self.clone();
        move |c, headers| {
            if this.public {
                for name in TRACE_HEADERS {
                    headers.remove(name);
                }
            }
            let traced = c.get::<Traced>();
            if this.public || traced.is_some() {
                this.with_propagator(|p| {
                    for name in p.fields() {
                        headers.remove(name);
                    }
                    if let Some(Traced(cx)) = traced {
                        p.inject_context(cx, &mut Headers(headers));
                    }
                });
            }
        }
    }

    fn with_propagator<T>(&self, mut f: impl FnMut(&dyn TextMapPropagator) -> T) -> T {
        match &self.propagator {
            Some(p) => f(&**p),
            None => global::get_text_map_propagator(f),
        }
    }

    fn tracer(&self) -> &BoxedTracer {
        self.tracer.get_or_init(|| {
            let scope = InstrumentationScope::builder(SCOPE)
                .with_version(env!("CARGO_PKG_VERSION"))
                .with_schema_url(SCHEMA)
                .build();
            match &self.provider {
                Some(p) => BoxedTracer::new(p.boxed_tracer(scope)),
                None => global::tracer_with_scope(scope),
            }
        })
    }

    fn skips(&self, c: &Context) -> bool {
        c.get::<Traced>().is_some()
            || self.skip_paths.iter().any(|p| p == c.path())
            || self.skip.as_ref().is_some_and(|f| f(c))
    }

    fn start(&self, c: &Context) -> OtelContext {
        let method = method(c.method());
        let route = c.route().map(|r| r.path());
        let mut attributes = vec![KeyValue::new("http.request.method", method)];
        if let Some(route) = route {
            attributes.push(KeyValue::new("http.route", route.to_owned()));
        }
        let mut span = SpanBuilder::from_name(span_name(method, route))
            .with_kind(SpanKind::Server)
            .with_attributes(attributes);

        let here = OtelContext::current();
        let remote =
            self.with_propagator(|p| p.extract_with_context(&here, &HeadersRef(c.headers())));
        let parent = if self.public {
            let caller = remote.span().span_context().clone();
            if caller.is_valid() {
                span = span.with_links(vec![Link::with_context(caller)]);
            }
            OtelContext::new()
        } else {
            remote
        };
        let span = self.tracer().build_with_context(span, &parent);
        let cx = parent.with_span(span);
        if cx.span().is_recording() {
            cx.span()
                .set_attributes(request_attributes(c, self.proxies.client_ip(c)));
        }
        cx
    }
}

impl Middleware for Tracing {
    fn call(&self, mut c: Context, next: Next) -> BoxFuture<goichi::Result<Response>> {
        let this = self.clone();
        Box::pin(async move {
            if this.skips(&c) {
                return Ok(next.run(c).await);
            }
            let cx = this.start(&c);
            c.set(Traced(cx.clone()));
            let running = Running(cx.clone());
            let call = grpc::Call::of(&c);
            let res = next.run(c).with_context(cx).await;
            running.answered(&res);
            Ok(match call {
                Some(call) => call.follow(res, running),
                None => {
                    running.end();
                    res
                }
            })
        })
    }
}

/// The trace of a request, for a handler that starts spans on another task or
/// sends the trace to another service. It is the current context when
/// `Tracing` does not record the request.
///
/// ```
/// use goichi::{Context, Response, Result};
/// use goichi_otel::opentelemetry::global;
/// use goichi_otel::opentelemetry::trace::{FutureExt, Tracer};
///
/// async fn order(c: Context) -> Result<Response> {
///     let cx = goichi_otel::context(&c);
///     tokio::spawn(
///         async {
///             let _span = global::tracer("orders").start("send mail");
///         }
///         .with_context(cx),
///     );
///     c.text("ok")
/// }
/// ```
pub fn context(c: &Context) -> OtelContext {
    c.get::<Traced>()
        .map_or_else(OtelContext::current, |t| t.0.clone())
}

/// Ends the span, also when the client leaves and the request is dropped.
struct Running(OtelContext);

impl Running {
    fn answered(&self, res: &Response) {
        let span = self.0.span();
        if span.is_recording() {
            let status = res.status().as_u16();
            span.set_attribute(KeyValue::new(
                "http.response.status_code",
                i64::from(status),
            ));
            if status >= 500 {
                span.set_attribute(KeyValue::new("error.type", status.to_string()));
                let why = Error::of(res).map_or_else(String::new, |e| e.message().to_owned());
                span.set_status(Status::error(why));
            }
        }
    }

    fn end(self) {
        self.0.span().end();
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let span = self.0.span();
        if span.is_recording() {
            span.set_attribute(KeyValue::new("error.type", "canceled"));
        }
        span.end();
    }
}

fn request_attributes(c: &Context, client: Option<IpAddr>) -> Vec<KeyValue> {
    let scheme = if c.tls().is_some() { "https" } else { "http" };
    let mut attributes = vec![
        KeyValue::new("url.path", truncate(c.path(), MAX_PATH).to_owned()),
        KeyValue::new("url.scheme", scheme),
    ];
    if let Some(ip) = client {
        attributes.push(KeyValue::new("client.address", ip.to_string()));
    }
    if let Some(agent) = c.headers().get(USER_AGENT) {
        let agent = String::from_utf8_lossy(agent.as_bytes());
        let agent = truncate(&agent, MAX_USER_AGENT).to_owned();
        attributes.push(KeyValue::new("user_agent.original", agent));
    }
    attributes
}

fn method(method: &Method) -> &'static str {
    match method.as_str() {
        "GET" => "GET",
        "HEAD" => "HEAD",
        "POST" => "POST",
        "PUT" => "PUT",
        "PATCH" => "PATCH",
        "DELETE" => "DELETE",
        "OPTIONS" => "OPTIONS",
        "CONNECT" => "CONNECT",
        "TRACE" => "TRACE",
        _ => "_OTHER",
    }
}

fn span_name(method: &'static str, route: Option<&str>) -> Cow<'static, str> {
    let method = if method == "_OTHER" { "HTTP" } else { method };
    match route {
        Some(route) => format!("{method} {route}").into(),
        None => method.into(),
    }
}

fn truncate(s: &str, max: usize) -> &str {
    let mut end = max.min(s.len());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

struct HeadersRef<'a>(&'a HeaderMap);

impl Extractor for HeadersRef<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key)?.to_str().ok()
    }

    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(HeaderName::as_str).collect()
    }

    fn get_all(&self, key: &str) -> Option<Vec<&str>> {
        let values = self.0.get_all(key).iter().filter_map(|v| v.to_str().ok());
        let values: Vec<_> = values.collect();
        (!values.is_empty()).then_some(values)
    }
}

struct Headers<'a>(&'a mut HeaderMap);

impl Injector for Headers<'_> {
    fn set(&mut self, key: &str, value: String) {
        let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(key.as_bytes()),
            HeaderValue::from_str(&value),
        ) else {
            return;
        };
        if !value.is_empty() {
            self.0.insert(name, value);
        }
    }
}
