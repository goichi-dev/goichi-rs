//! Every way to serve a request, behind every way to guard it: whatever a
//! client without permission sends, the code behind the guard never runs. The
//! tests count the calls themselves and do not trust the status alone.
mod common;
#[path = "grpc/echo.rs"]
mod grpc_echo;

#[allow(
    dead_code,
    unused_imports,
    unused_qualifications,
    clippy::all,
    non_camel_case_types
)]
mod connect_echo {
    include!("connect/echo.mod.rs");
}

use std::convert::Infallible;
use std::io::Read;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_graphql::{EmptyMutation, EmptySubscription, Object, Schema};
use bytes::Bytes;
use common::start;
use connect_echo::EchoExt;
use futures_util::future::join_all;
use goichi::middleware::{
    AllowedHosts, BasicAuth, Cache, Compress, Cors, Csrf, Idempotency, Jwt, KeyAuth, RateLimit,
    RequestId, Timeout, Webhook, WebhookScheme,
};
use goichi::proxy::Proxy;
use goichi::sse::SseEvent;
use goichi::ws::WebSocket;
use goichi::{App, BoxFuture, Context, Middleware, Next, Response, Result, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rmcp::ServerHandler;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const SECRET: &str = "0123456789abcdef0123456789abcdef";
const ANSWER: &str = "only-for-permitted-clients";

#[derive(Clone, Default)]
struct Hits(Arc<AtomicUsize>);

impl Hits {
    fn add(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn count(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

#[derive(Clone)]
struct Tower(Hits);

impl tower_service::Service<hyper::Request<Incoming>> for Tower {
    type Response = hyper::Response<Full<Bytes>>;
    type Error = Infallible;
    type Future = std::future::Ready<std::result::Result<Self::Response, Infallible>>;

    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::result::Result<(), Infallible>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: hyper::Request<Incoming>) -> Self::Future {
        self.0.add();
        std::future::ready(Ok(hyper::Response::new(Full::new(ANSWER.into()))))
    }
}

#[derive(goichi::Input, goichi::Validate)]
struct Asked {
    #[input(path)]
    id: u64,
    #[validate(required)]
    name: String,
}

struct Query(Hits);

#[Object]
impl Query {
    async fn secret(&self) -> &str {
        self.0.add();
        ANSWER
    }
}

struct Grpc(Hits);

#[tonic::async_trait]
impl grpc_echo::echo_server::Echo for Grpc {
    async fn say(
        &self,
        _: tonic::Request<grpc_echo::SayRequest>,
    ) -> std::result::Result<tonic::Response<grpc_echo::SayReply>, tonic::Status> {
        self.0.add();
        Ok(tonic::Response::new(grpc_echo::SayReply {
            text: ANSWER.into(),
            user: String::new(),
        }))
    }
}

struct Connect(Hits);

impl connect_echo::Echo for Connect {
    #[allow(refining_impl_trait)]
    async fn say(
        &self,
        _: connectrpc::RequestContext,
        _: connectrpc::ServiceRequest<'_, connect_echo::SayRequest>,
    ) -> connectrpc::ServiceResult<connect_echo::SayReply> {
        self.0.add();
        Ok(connect_echo::SayReply {
            text: ANSWER.into(),
            ..Default::default()
        }
        .into())
    }
}

#[derive(Clone)]
struct Mcp;

impl ServerHandler for Mcp {}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Served {
    Get,
    Post,
    Typed,
    Any,
    Param,
    CatchAll,
    Sse,
    Ws,
    Mount,
    MountRoot,
    Proxy,
    ProxyRoot,
    ProxyWs,
    GraphQl,
    Grpc,
    Connect,
    Mcp,
}

const SERVED: [Served; 17] = [
    Served::Get,
    Served::Post,
    Served::Typed,
    Served::Any,
    Served::Param,
    Served::CatchAll,
    Served::Sse,
    Served::Ws,
    Served::Mount,
    Served::MountRoot,
    Served::Proxy,
    Served::ProxyRoot,
    Served::ProxyWs,
    Served::GraphQl,
    Served::Grpc,
    Served::Connect,
    Served::Mcp,
];

/// Where the guard is put.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Place {
    App,
    Group,
    Route,
}

const PLACES: [Place; 3] = [Place::App, Place::Group, Place::Route];

#[derive(Clone)]
struct Layer(Arc<dyn Middleware>);

impl Middleware for Layer {
    fn call(&self, c: Context, next: Next) -> BoxFuture<Result<Response>> {
        self.0.call(c, next)
    }
}

fn layer(middleware: impl Middleware) -> Layer {
    Layer(Arc::new(middleware))
}

macro_rules! serve_on {
    ($on:expr, $served:expr, $hits:expr, $upstream:expr, $layers:expr) => {{
        let (hits, layers): (Hits, Vec<Layer>) = ($hits, $layers);
        let answer = move |c: Context| {
            hits.add();
            async move { c.text(ANSWER) }
        };
        let hits: Hits = $hits;
        macro_rules! wrapped {
            ($route:expr) => {{
                let mut route = $route;
                for layer in layers {
                    route = route.wrap(layer);
                }
                let _ = route;
            }};
        }
        match $served {
            Served::Get => wrapped!($on.get("/get", answer)),
            Served::Post => wrapped!($on.post("/post", answer)),
            Served::Typed => {
                wrapped!(
                    $on.post_typed("/typed/:id", move |_: Context, input: Asked| {
                        hits.add();
                        async move { Ok(format!("{ANSWER}{}{}", input.id, input.name)) }
                    })
                )
            }
            Served::Any => wrapped!($on.any("/any", answer)),
            Served::Param => wrapped!($on.any("/item/:id", answer)),
            Served::CatchAll => wrapped!($on.any("/files/*path", answer)),
            Served::Sse => {
                wrapped!(
                    $on.get("/events", move |c: Context| {
                        hits.add();
                        async move {
                            c.sse(|s| async move { Ok(s.send(&SseEvent::data(ANSWER)).await?) })
                        }
                    })
                )
            }
            Served::Ws => wrapped!($on.ws("/socket", move |_: Context, mut ws: WebSocket| {
                hits.add();
                async move {
                    let _ = ws.send(ANSWER).await;
                }
            })),
            Served::Mount | Served::MountRoot => wrapped!($on.mount("/svc", Tower(hits))),
            Served::Proxy | Served::ProxyRoot | Served::ProxyWs => {
                wrapped!($on.proxy("/api", Proxy::builder([$upstream]).build()))
            }
            Served::GraphQl => wrapped!($on.graphql(
                "/graphql",
                Schema::new(Query(hits), EmptyMutation, EmptySubscription)
            )),
            Served::Grpc => {
                wrapped!($on.grpc(grpc_echo::echo_server::EchoServer::new(Grpc(hits))))
            }
            Served::Mcp => wrapped!($on.mcp("/mcp", move || {
                hits.add();
                Mcp
            })),
            Served::Connect => {
                $on.connect(Arc::new(Connect(hits)).register(connectrpc::Router::new()));
            }
        }
    }};
}

async fn upstream(hits: Hits) -> SocketAddr {
    let mut app = App::new();
    let count = hits.clone();
    app.ws("/api/socket", move |_: Context, mut ws: WebSocket| {
        count.add();
        async move {
            let _ = ws.send(ANSWER).await;
        }
    });
    app.any("/*path", move |c: Context| {
        hits.add();
        async move { c.text(ANSWER) }
    });
    start(app).await
}

struct Target {
    addr: SocketAddr,
    hits: Hits,
}

async fn target(served: Served, place: Place, layers: &[Layer]) -> Target {
    let (app, hits) = build(served, place, layers).await;
    Target {
        addr: start(app).await,
        hits,
    }
}

async fn build(served: Served, place: Place, layers: &[Layer]) -> (App, Hits) {
    let hits = Hits::default();
    let up = format!("http://{}", upstream(hits.clone()).await);
    let mut app = App::new();
    match place {
        Place::App => {
            for layer in layers {
                app.wrap(layer.clone());
            }
            serve_on!(app, served, hits.clone(), up, Vec::new());
        }
        Place::Group => {
            let mut group = app.group("/");
            for layer in layers {
                group.wrap(layer.clone());
            }
            serve_on!(group, served, hits.clone(), up, Vec::new());
        }
        Place::Route => serve_on!(app, served, hits.clone(), up, layers.to_vec()),
    }
    (app, hits)
}

#[derive(Clone, Debug)]
struct Req {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Req {
    /// A request that reaches the code behind `served` when nothing guards it.
    fn to(served: Served) -> Self {
        let upgrade = [
            ("Upgrade", "websocket"),
            ("Connection", "Upgrade"),
            ("Sec-WebSocket-Version", "13"),
            ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
        ];
        let json = ("Content-Type", "application/json");
        let (method, path, headers, body): (_, _, Vec<(&str, &str)>, &[u8]) = match served {
            Served::Get => ("GET", "/get", vec![], b""),
            Served::Post => ("POST", "/post", vec![json], b"{}"),
            Served::Typed => ("POST", "/typed/7", vec![json], br#"{"name":"x"}"#),
            Served::Any => ("POST", "/any", vec![json], b"{}"),
            Served::Param => ("GET", "/item/7", vec![], b""),
            Served::CatchAll => ("GET", "/files/a/b", vec![], b""),
            Served::Sse => ("GET", "/events", vec![], b""),
            Served::Ws => ("GET", "/socket", upgrade.to_vec(), b""),
            Served::Mount => ("GET", "/svc/x", vec![], b""),
            Served::MountRoot => ("GET", "/svc", vec![], b""),
            Served::Proxy => ("GET", "/api/x", vec![], b""),
            Served::ProxyRoot => ("GET", "/api", vec![], b""),
            Served::ProxyWs => ("GET", "/api/socket", upgrade.to_vec(), b""),
            Served::GraphQl => ("POST", "/graphql", vec![json], br#"{"query":"{ secret }"}"#),
            Served::Grpc => (
                "POST",
                "/echo.Echo/Say",
                vec![("Content-Type", "application/grpc"), ("TE", "trailers")],
                b"\0\0\0\0\x04\x0a\x02hi",
            ),
            Served::Connect => ("POST", "/echo.Echo/Say", vec![json], br#"{"text":"hi"}"#),
            Served::Mcp => (
                "POST",
                "/mcp",
                vec![json, ("Accept", "application/json, text/event-stream")],
                br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#,
            ),
        };
        let mut req = Self {
            method: method.into(),
            path: path.into(),
            headers: Vec::new(),
            body: body.to_vec(),
        };
        for (name, value) in headers {
            req = req.with(name, value);
        }
        req
    }

    /// Sets a header, replacing one of the same name.
    fn with(mut self, name: &str, value: &str) -> Self {
        self.headers.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
        self.headers.push((name.into(), value.into()));
        self
    }

    fn method(mut self, method: &str) -> Self {
        self.method = method.into();
        self
    }

    fn path(mut self, path: String) -> Self {
        self.path = path;
        self
    }

    fn preflight(self) -> Self {
        self.method("OPTIONS")
            .with("Origin", "https://app.example")
            .with("Access-Control-Request-Method", "POST")
    }

    fn bytes(&self) -> Vec<u8> {
        let mut head = format!(
            "{} {} HTTP/1.1\r\nHost: localhost\r\n",
            self.method, self.path
        );
        for (name, value) in &self.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        if !self
            .headers
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case("connection"))
        {
            head.push_str("Connection: close\r\n");
        }
        head.push_str(&format!("Content-Length: {}\r\n\r\n", self.body.len()));
        let mut out = head.into_bytes();
        out.extend_from_slice(&self.body);
        out
    }
}

struct Answer {
    status: u16,
    raw: String,
    bytes: Vec<u8>,
}

impl Answer {
    fn values(&self, name: &str) -> Vec<&str> {
        let head = self.raw.split("\r\n\r\n").next().unwrap_or_default();
        head.lines()
            .filter_map(|l| l.split_once(": "))
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
            .collect()
    }

    /// The body as a client reads it, after chunks and gzip.
    fn text(&self) -> String {
        let end = self.bytes.windows(4).position(|w| w == b"\r\n\r\n");
        let mut raw = &self.bytes[end.unwrap() + 4..];
        let mut body = raw.to_vec();
        if self.values("transfer-encoding") == ["chunked"] {
            body.clear();
            while let Some(line) = raw.windows(2).position(|w| w == b"\r\n") {
                let size = std::str::from_utf8(&raw[..line]).unwrap();
                let size = usize::from_str_radix(size, 16).unwrap();
                raw = &raw[line + 2..];
                body.extend_from_slice(&raw[..size]);
                raw = &raw[(size + 2).min(raw.len())..];
            }
        }
        if self.values("content-encoding") == ["gzip"] {
            let mut plain = Vec::new();
            flate2::read::GzDecoder::new(&body[..])
                .read_to_end(&mut plain)
                .unwrap();
            body = plain;
        }
        String::from_utf8_lossy(&body).into_owned()
    }
}

fn is_complete(method: &str, raw: &[u8]) -> bool {
    let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
    let bodyless = head.starts_with("http/1.1 101") || head.starts_with("http/1.1 204");
    if bodyless || method == "HEAD" {
        return true;
    }
    let body = &raw[end + 4..];
    if head.contains("transfer-encoding: chunked") {
        return body.ends_with(b"0\r\n\r\n");
    }
    head.lines()
        .find_map(|l| l.strip_prefix("content-length: "))
        .is_some_and(|n| n.trim().parse::<usize>().is_ok_and(|n| body.len() >= n))
}

async fn fire(addr: SocketAddr, req: &Req) -> Answer {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(&req.bytes()).await.unwrap();
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    let read = async {
        while !is_complete(&req.method, &raw) {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => raw.extend_from_slice(&buf[..n]),
            }
        }
    };
    let done = tokio::time::timeout(Duration::from_secs(5), read).await;
    assert!(done.is_ok(), "no whole answer to {req:?}: {raw:?}");
    let bytes = raw;
    let raw = String::from_utf8_lossy(&bytes).into_owned();
    Answer {
        status: raw.get(9..12).and_then(|s| s.parse().ok()).unwrap_or(0),
        raw,
        bytes,
    }
}

fn token_for(jwt: &Jwt, lifetime: i64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    jwt.sign(&serde_json::json!({ "sub": "ichi", "exp": now + lifetime }))
        .unwrap()
}

fn bearer() -> String {
    format!("Bearer {}", token_for(&Jwt::new(SECRET), 600))
}

/// What a client without permission may send to the route `good` reaches.
fn attacks(good: &Req) -> Vec<Req> {
    let mut out = vec![good.clone(), good.clone().preflight()];
    for method in [
        "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "PROPFIND",
    ] {
        out.push(good.clone().method(method));
        out.push(good.clone().preflight().method(method));
    }
    for (name, value) in [
        ("X-HTTP-Method-Override", "GET"),
        ("X-Original-URL", "/open"),
        ("X-Rewrite-URL", "/open"),
        ("X-Forwarded-For", "127.0.0.1"),
        ("X-Forwarded-Proto", "https"),
        ("Content-Type", "application/grpc"),
        ("Content-Type", "application/grpc-web+proto"),
        ("Accept-Encoding", "gzip"),
        ("Range", "bytes=0-10"),
        ("Cookie", "token=x"),
        ("Idempotency-Key", "\"matrix\""),
    ] {
        out.push(good.clone().with(name, value));
        out.push(good.clone().preflight().with(name, value));
    }
    let path = &good.path;
    let escaped = format!("/%{:02x}{}", path.as_bytes()[1], &path[2..]);
    for path in [
        format!("{path}/"),
        format!("/{path}"),
        format!("{path}//"),
        format!("/.{path}"),
        format!("/open/..{path}"),
        format!("/open/%2e%2e{path}"),
        format!("http://localhost{path}"),
        format!("{path}?no_auth=1"),
        path.to_ascii_uppercase(),
        escaped,
    ] {
        out.push(good.clone().path(path.clone()));
        out.push(good.clone().preflight().path(path));
    }
    out
}

/// Requests with a credential that is not a valid one.
fn forged(good: &Req) -> Vec<Req> {
    let valid = token_for(&Jwt::new(SECRET), 600);
    let other = token_for(&Jwt::new("fedcba9876543210fedcba9876543210"), 600);
    let expired = token_for(&Jwt::new(SECRET), -60);
    let payload = valid.split('.').nth(1).unwrap();
    let signature = valid.rsplit('.').next().unwrap();
    let mut out = Vec::new();
    for value in [
        String::new(),
        "Bearer".into(),
        "Bearer ".into(),
        "Bearer null".into(),
        "Basic aWNoaTppY2hp".into(),
        format!("Token {valid}"),
        format!("Bearer {other}"),
        format!("Bearer {expired}"),
        format!("Bearer eyJhbGciOiJub25lIn0.{payload}."),
        format!("Bearer eyJhbGciOiJub25lIn0.{payload}.{signature}"),
        format!("Bearer {}", &valid[..valid.len() - 4]),
        format!("Bearer {valid}.x"),
    ] {
        out.push(good.clone().with("Authorization", &value));
        out.push(good.clone().preflight().with("Authorization", &value));
    }
    for name in ["token", "access_token", "jwt"] {
        out.push(good.clone().path(format!("{}?{name}={valid}", good.path)));
        out.push(good.clone().with("Cookie", &format!("{name}={valid}")));
    }
    out
}

fn placed(served: Served, place: Place) -> bool {
    !(served == Served::Connect && place == Place::Route)
}

async fn permitted(t: &Target, req: &Req, what: &str) {
    let before = t.hits.count();
    let answer = fire(t.addr, req).await;
    for _ in 0..200 {
        if t.hits.count() > before {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "{what}: a permitted request did not get through: {}",
        answer.raw
    );
}

async fn refused(t: &Target, attacks: &[Req], what: &str) {
    let before = t.hits.count();
    for req in attacks {
        let answer = fire(t.addr, req).await;
        let sent = || format!("{what}: {} {} {:?}", req.method, req.path, req.headers);
        assert_eq!(t.hits.count(), before, "{}\n{}", sent(), answer.raw);
        assert!(!answer.raw.contains(ANSWER), "{}\n{}", sent(), answer.raw);
        assert!(answer.status >= 200, "{}\n{}", sent(), answer.raw);
        assert!(
            answer.raw.contains("x-content-type-options: nosniff"),
            "{}\n{}",
            sent(),
            answer.raw
        );
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(t.hits.count(), before, "{what}: a refused request ran late");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_a_valid_token_nothing_runs() {
    for place in PLACES {
        join_all(
            SERVED
                .iter()
                .filter(|s| placed(**s, place))
                .map(|&served| async move {
                    let what = format!("{served:?} behind Jwt on {place:?}");
                    let t = target(served, place, &[layer(Jwt::new(SECRET))]).await;
                    let good = Req::to(served);
                    permitted(&t, &good.clone().with("Authorization", &bearer()), &what).await;
                    refused(&t, &attacks(&good), &what).await;
                    refused(&t, &forged(&good), &what).await;
                }),
        )
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn other_middleware_does_not_open_the_guard() {
    let jwt = || layer(Jwt::new(SECRET));
    let cors = || layer(Cors::new().allow_origins(["https://app.example"]));
    let stacks: Vec<(&str, Vec<Layer>)> = vec![
        ("Cors, Jwt", vec![cors(), jwt()]),
        ("Jwt, Cors", vec![jwt(), cors()]),
        ("Cache, Jwt", vec![layer(Cache::new()), jwt()]),
        ("Jwt, Cache", vec![jwt(), layer(Cache::new())]),
        ("Idempotency, Jwt", vec![layer(Idempotency::new()), jwt()]),
        ("Jwt, Idempotency", vec![jwt(), layer(Idempotency::new())]),
        (
            "RequestId, Compress, Timeout, Jwt",
            vec![
                layer(RequestId::new()),
                layer(Compress::new().min_size(0)),
                layer(Timeout::new(Duration::from_secs(5))),
                jwt(),
            ],
        ),
    ];
    for (name, layers) in &stacks {
        join_all(SERVED.iter().map(|&served| async move {
            let what = format!("{served:?} behind {name}");
            let t = target(served, Place::App, layers).await;
            let good = Req::to(served);
            let allowed = good.clone().with("Authorization", &bearer());
            permitted(&t, &allowed, &what).await;
            if served != Served::Grpc && served != Served::Connect && served != Served::Mcp {
                let keyed = allowed.with("Idempotency-Key", "\"matrix\"");
                fire(t.addr, &keyed).await;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            refused(&t, &attacks(&good), &what).await;
        }))
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_spent_rate_limit_lets_nothing_through() {
    for place in PLACES {
        join_all(
            SERVED
                .iter()
                .filter(|s| placed(**s, place))
                .map(|&served| async move {
                    let what = format!("{served:?} behind RateLimit on {place:?}");
                    let limit = RateLimit::new(1, Duration::from_secs(3600));
                    let t = target(served, place, &[layer(limit)]).await;
                    let good = Req::to(served);
                    permitted(&t, &good, &what).await;
                    refused(&t, &attacks(&good), &what).await;
                }),
        )
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unsigned_webhook_runs_nothing() {
    for place in PLACES {
        join_all(
            SERVED
                .iter()
                .filter(|s| placed(**s, place))
                .map(|&served| async move {
                    let what = format!("{served:?} behind Webhook on {place:?}");
                    let guard = Webhook::new([SECRET]).scheme(WebhookScheme::github());
                    let t = target(served, place, &[layer(guard)]).await;
                    let good = Req::to(served);
                    let zeros = format!("sha256={}", "0".repeat(64));
                    refused(&t, &attacks(&good), &what).await;
                    refused(
                        &t,
                        &attacks(&good.with("X-Hub-Signature-256", &zeros)),
                        &what,
                    )
                    .await;
                }),
        )
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_a_key_or_password_nothing_runs() {
    let basic = |text: &str| {
        let text = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, text);
        format!("Basic {text}")
    };
    let key = |key: &str| ("X-API-Key", key.to_owned());
    let user = |text: &str| ("Authorization", basic(text));
    let guards = [
        (
            "KeyAuth",
            layer(KeyAuth::new(["only-key"])),
            key("only-key"),
            [key("only-ke"), key("only-key,only-key"), key("null")],
        ),
        (
            "BasicAuth",
            layer(BasicAuth::new([("ichi", "pass")])),
            user("ichi:pass"),
            [user("ichi:"), user("ichi:pass:"), user("ichi")],
        ),
    ];
    for (name, guard, (header, good_value), forged) in &guards {
        for place in PLACES {
            join_all(
                SERVED
                    .iter()
                    .filter(|s| placed(**s, place))
                    .map(|&served| async move {
                        let what = format!("{served:?} behind {name} on {place:?}");
                        let t = target(served, place, std::slice::from_ref(guard)).await;
                        let good = Req::to(served);
                        permitted(&t, &good.clone().with(header, good_value), &what).await;
                        refused(&t, &attacks(&good), &what).await;
                        for (header, value) in forged {
                            let sent = good.clone().with(header, value);
                            refused(&t, &[sent.clone(), sent.preflight()], &what).await;
                        }
                        let query = format!("{}?{header}={good_value}", good.path);
                        refused(&t, &[good.path(query.replace(' ', "%20"))], &what).await;
                    }),
            )
            .await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_from_another_site_runs_nothing() {
    for place in PLACES {
        join_all(
            SERVED
                .iter()
                .filter(|s| placed(**s, place))
                .map(|&served| async move {
                    let what = format!("{served:?} behind Csrf on {place:?}");
                    let t = target(served, place, &[layer(Csrf::new())]).await;
                    let good = Req::to(served);
                    let own = good.clone().with("Origin", "http://localhost");
                    permitted(&t, &own, &what).await;
                    let changes: Vec<Req> = attacks(&good)
                        .into_iter()
                        .filter(|r| !["GET", "HEAD", "OPTIONS"].contains(&r.method.as_str()))
                        .collect();
                    assert!(changes.len() > 10, "{what}");
                    for (name, value) in [
                        ("Origin", "https://evil.example"),
                        ("Origin", "null"),
                        ("Origin", "http://localhost.evil.example"),
                        ("Sec-Fetch-Site", "cross-site"),
                        ("Sec-Fetch-Site", "same-site"),
                    ] {
                        let sent: Vec<Req> = changes
                            .iter()
                            .map(|r| {
                                let mut r = r.clone();
                                r.headers.retain(|(n, _)| n != "Origin");
                                r.with(name, value)
                            })
                            .collect();
                        refused(&t, &sent, &what).await;
                    }
                }),
        )
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_for_another_host_runs_nothing() {
    for place in PLACES {
        join_all(
            SERVED
                .iter()
                .filter(|s| placed(**s, place))
                .map(|&served| async move {
                    let what = format!("{served:?} behind AllowedHosts on {place:?}");
                    let good = Req::to(served);
                    let own = layer(AllowedHosts::new(["localhost"]));
                    permitted(&target(served, place, &[own]).await, &good, &what).await;
                    let other = layer(AllowedHosts::new(["app.example"]));
                    let t = target(served, place, &[other]).await;
                    refused(&t, &attacks(&good), &what).await;
                    let forwarded = good.with("X-Forwarded-Host", "app.example");
                    refused(&t, &attacks(&forwarded), &what).await;
                }),
        )
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guard_that_refuses_or_panics_stops_every_protocol() {
    async fn refuse(c: Context, _: Next) -> Result<Response> {
        let mut res = c.text("no")?;
        *res.status_mut() = StatusCode::FORBIDDEN;
        Ok(res)
    }
    async fn panics(_: Context, _: Next) -> Result<Response> {
        panic!("the guard broke");
    }
    for (name, guard) in [("a refusal", layer(refuse)), ("a panic", layer(panics))] {
        for place in PLACES {
            let guard = &guard;
            join_all(
                SERVED
                    .iter()
                    .filter(|s| placed(**s, place))
                    .map(|&served| async move {
                        let what = format!("{served:?} behind {name} on {place:?}");
                        let t = target(served, place, std::slice::from_ref(guard)).await;
                        let good = Req::to(served);
                        refused(&t, &attacks(&good)[..12], &what).await;
                    }),
            )
            .await;
        }
    }
}

/// What middleware adds to an answer is there whatever serves it, and on a
/// refusal too: a browser hides an answer without its CORS headers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn headers_of_middleware_reach_the_client_of_every_protocol() {
    const ORIGIN: &str = "https://app.example";
    async fn refuse(c: Context, _: Next) -> Result<Response> {
        let mut res = c.text("no")?;
        *res.status_mut() = StatusCode::FORBIDDEN;
        Ok(res)
    }
    for guarded in [false, true] {
        for place in PLACES {
            join_all(
                SERVED
                    .iter()
                    .filter(|s| placed(**s, place))
                    .map(|&served| async move {
                        let what = format!("{served:?} on {place:?}, refused: {guarded}");
                        let cors = Cors::new().allow_origins([ORIGIN]).allow_credentials(true);
                        let mut layers = vec![
                            layer(RequestId::new()),
                            layer(cors),
                            layer(Compress::new().min_size(1)),
                        ];
                        if guarded {
                            layers.push(layer(refuse));
                        }
                        let t = target(served, place, &layers).await;
                        let good = Req::to(served)
                            .with("X-Request-ID", "matrix-7")
                            .with("Accept-Encoding", "gzip");
                        let own = fire(t.addr, &good.clone().with("Origin", ORIGIN)).await;
                        let raw = &own.raw;
                        assert_eq!(own.values("x-request-id"), ["matrix-7"], "{what}\n{raw}");
                        if !matches!(served, Served::Ws | Served::ProxyWs) || guarded {
                            assert_eq!(
                                own.values("access-control-allow-origin"),
                                [ORIGIN],
                                "{what}\n{raw}"
                            );
                            assert_eq!(
                                own.values("access-control-allow-credentials"),
                                ["true"],
                                "{what}\n{raw}"
                            );
                            let vary = own.values("vary").join(",").to_ascii_lowercase();
                            assert!(vary.contains("origin"), "{what}\n{raw}");
                            let text = own.text();
                            if guarded {
                                let grpc = own.values("grpc-status") == ["7"];
                                assert!(own.status == 403 && text == "no" || grpc, "{what}\n{raw}");
                            } else if served != Served::Mcp {
                                assert!(text.contains(ANSWER), "{what}: {text}\n{raw}");
                            }
                        } else {
                            assert!(own.values("content-encoding").is_empty(), "{what}\n{raw}");
                        }
                        let other = good.clone().with("Origin", "https://evil.example");
                        let other = fire(t.addr, &other).await;
                        assert!(
                            other.values("access-control-allow-origin").is_empty()
                                && other.values("access-control-allow-credentials").is_empty(),
                            "{what}\n{}",
                            other.raw
                        );
                        if place == Place::App {
                            let before = t.hits.count();
                            let ask = fire(t.addr, &good.preflight()).await;
                            assert_eq!(
                                ask.values("access-control-allow-origin"),
                                [ORIGIN],
                                "{what}\n{}",
                                ask.raw
                            );
                            assert_eq!(t.hits.count(), before, "{what}: a preflight ran it");
                        }
                    }),
            )
            .await;
        }
    }
}

/// How a client keeps one connection open for many requests.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Wire {
    Http1,
    Http2,
    Http2Tls,
}

enum Conn {
    Http1(http1::SendRequest<Full<Bytes>>),
    Http2(http2::SendRequest<Full<Bytes>>),
}

async fn open(addr: SocketAddr, wire: Wire) -> Conn {
    let tcp = TcpStream::connect(addr).await.unwrap();
    match wire {
        Wire::Http1 => {
            let (sender, conn) = http1::handshake(TokioIo::new(tcp)).await.unwrap();
            tokio::spawn(conn);
            Conn::Http1(sender)
        }
        Wire::Http2 => {
            let (sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
                .await
                .unwrap();
            tokio::spawn(conn);
            Conn::Http2(sender)
        }
        Wire::Http2Tls => {
            let mut roots = rustls::RootCertStore::empty();
            let ca = include_bytes!("tls/test-only-ca.crt");
            roots
                .add(CertificateDer::from_pem_slice(ca).unwrap())
                .unwrap();
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let mut config = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            config.alpn_protocols = vec![b"h2".to_vec()];
            let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .unwrap();
            let (sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                .await
                .unwrap();
            tokio::spawn(conn);
            Conn::Http2(sender)
        }
    }
}

/// `req` for a client library, or `None` for a path it cannot express. What
/// belongs to one connection is left out: HTTP/2 has no such headers.
fn request(req: &Req) -> Option<hyper::Request<Full<Bytes>>> {
    let uri = hyper::Uri::builder()
        .scheme("http")
        .authority("localhost")
        .path_and_query(req.path.as_str())
        .build()
        .ok()?;
    let mut out = hyper::Request::builder()
        .method(req.method.as_str())
        .uri(uri)
        .header("host", "localhost");
    for (name, value) in &req.headers {
        if !["connection", "upgrade"].contains(&name.to_ascii_lowercase().as_str()) {
            out = out.header(name, value);
        }
    }
    out.body(Full::new(req.body.clone().into())).ok()
}

async fn whole(
    answer: impl Future<Output = hyper::Result<hyper::Response<Incoming>>>,
) -> hyper::Result<(http::response::Parts, String)> {
    let read = async {
        let (parts, body) = answer.await?.into_parts();
        let body = body.collect().await?.to_bytes();
        Ok((parts, String::from_utf8_lossy(&body).into_owned()))
    };
    tokio::time::timeout(Duration::from_secs(5), read)
        .await
        .expect("a whole answer in time")
}

async fn on_one_connection(served: Served, place: Place, wire: Wire) {
    let what = format!("{served:?} behind Jwt on {place:?} over {wire:?}");
    let (app, hits) = build(served, place, &[layer(Jwt::new(SECRET))]).await;
    let addr = match wire {
        Wire::Http2Tls => {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let tls = goichi::tls::TlsConfig::from_pem(
                include_bytes!("tls/test-only-server.crt"),
                include_bytes!("tls/test-only-server.key"),
            )
            .unwrap();
            tokio::spawn(app.serve_tls(listener, tls));
            addr
        }
        _ => start(app).await,
    };
    let good = Req::to(served);
    let allowed = good.clone().with("Authorization", &bearer());
    let mut conn = open(addr, wire).await;

    let mut hostile = attacks(&good);
    hostile.extend(forged(&good));
    let hostile: Vec<_> = hostile
        .iter()
        .filter_map(|req| Some((req, request(req)?)))
        .collect();
    assert!(hostile.len() > 50, "{what}: only {}", hostile.len());

    let mut each = None;
    let mut reused = 0;
    for batch in hostile.chunks(6) {
        let before = hits.count();
        let mut answers = Vec::new();
        match &mut conn {
            Conn::Http2(sender) => {
                let permitted = whole(sender.send_request(request(&allowed).unwrap()));
                let refused: Vec<_> = batch
                    .iter()
                    .map(|(_, req)| whole(sender.send_request(req.clone())))
                    .collect();
                let (permitted, refused) = tokio::join!(permitted, join_all(refused));
                permitted.unwrap_or_else(|e| panic!("{what}: {e}"));
                for (answer, (req, _)) in refused.into_iter().zip(batch) {
                    answers.push(answer.unwrap_or_else(|e| {
                        panic!(
                            "{what}: {} {} {:?}: {e:?}",
                            req.method, req.path, req.headers
                        )
                    }));
                }
            }
            Conn::Http1(_) => {
                let permitted = request(&allowed).unwrap();
                for req in std::iter::once(&permitted).chain(batch.iter().map(|(_, r)| r)) {
                    let ready = match &mut conn {
                        Conn::Http1(sender) => sender.ready().await.is_ok(),
                        Conn::Http2(_) => unreachable!(),
                    };
                    if ready {
                        reused += 1;
                    } else {
                        conn = open(addr, wire).await;
                    }
                    let Conn::Http1(sender) = &mut conn else {
                        unreachable!()
                    };
                    let answer = whole(sender.send_request(req.clone())).await;
                    answers.push(answer.unwrap_or_else(|e| panic!("{what}: {e}")));
                }
                answers.remove(0);
            }
        }
        for ((req, _), (head, body)) in batch.iter().zip(&answers) {
            let sent = format!("{what}: {} {} {:?}", req.method, req.path, req.headers);
            assert!(!body.contains(ANSWER), "{sent}\n{head:?}\n{body}");
            assert!(
                head.headers.contains_key("x-content-type-options"),
                "{sent}\n{head:?}"
            );
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
        let ran = hits.count() - before;
        assert!(ran > 0, "{what}: the permitted request did not get through");
        assert_eq!(*each.get_or_insert(ran), ran, "{what}: {batch:?}");
    }
    assert!(wire != Wire::Http1 || reused > 40, "{what}: {reused}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_permitted_request_opens_nothing_for_others_on_its_connection() {
    for wire in [Wire::Http1, Wire::Http2, Wire::Http2Tls] {
        for place in [Place::App, Place::Route] {
            join_all(
                SERVED
                    .iter()
                    .filter(|s| placed(**s, place) && !matches!(s, Served::Ws | Served::ProxyWs))
                    .map(|&served| on_one_connection(served, place, wire)),
            )
            .await;
        }
    }
}
