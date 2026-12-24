//! Every two middleware in both orders: each client gets the answer the bare
//! handler makes for it, whole and readable, and who has no right gets none.

mod common;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use goichi::middleware::{
    Cache, Claims, Compress, Cors, Idempotency, Jwt, Private, RateLimit, RequestId, Timeout,
};
use goichi::session::{self, MemoryStore, Session, Sessions};
use goichi::sse::SseEvent;
use goichi::{App, BoxFuture, Context, Middleware, Next, Response, Result, StatusCode};
use http::HeaderValue;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const SECRET: &str = "0123456789abcdef0123456789abcdef";
const DISPOSITION: &str = "attachment; filename=\"a.html\"";
const NAMES: [&str; 13] = [
    "cache",
    "idempotency",
    "compress",
    "cors",
    "jwt",
    "jwt-query",
    "key",
    "api-key",
    "limit",
    "request-id",
    "timeout",
    "sessions",
    "plain",
];

#[derive(Clone)]
struct Layer(Arc<dyn Middleware>);

impl Middleware for Layer {
    fn call(&self, c: Context, next: Next) -> BoxFuture<Result<Response>> {
        self.0.call(c, next)
    }
}

#[derive(Clone)]
struct Owner(String);

/// Checks a key as the README shows, marking the request only.
fn key(header: &'static str, private: bool) -> impl Middleware {
    move |mut c: Context, next: Next| async move {
        let owner = c
            .headers()
            .get(header)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("key-of-"))
            .map(str::to_owned);
        let Some(owner) = owner else {
            return c.status(StatusCode::UNAUTHORIZED).text("no key");
        };
        c.set(Owner(owner));
        if private {
            c.set(Private);
        }
        Ok(next.run(c).await)
    }
}

async fn plain(c: Context, next: Next) -> Result<Response> {
    Ok(next.run(c).await)
}

fn layer(name: &str) -> Layer {
    let minute = Duration::from_secs(60);
    Layer(match name {
        "cache" => Arc::new(Cache::new().ttl(minute)),
        "idempotency" => Arc::new(Idempotency::new()),
        "compress" => Arc::new(Compress::new()),
        "cors" => Arc::new(Cors::new().allow_origins(["https://app.example"])),
        "jwt" => Arc::new(Jwt::new(SECRET)),
        "jwt-query" => Arc::new(Jwt::new(SECRET).query_param("token")),
        "key" => Arc::new(key("x-partner", true)),
        "api-key" => Arc::new(key("x-api-key", false)),
        "limit" => Arc::new(RateLimit::new(100_000, minute)),
        "request-id" => Arc::new(RequestId::new()),
        "timeout" => Arc::new(Timeout::new(minute)),
        "sessions" => Arc::new(Sessions::new(MemoryStore::new())),
        "plain" => Arc::new(plain),
        _ => unreachable!(),
    })
}

fn who(c: &Context) -> String {
    if let Some(claims) = c.get::<Claims>() {
        return claims.subject().unwrap_or_default().to_owned();
    }
    if let Some(owner) = c.get::<Owner>() {
        return owner.0.clone();
    }
    if let Some(s) = c.get::<Session>() {
        return s.get("user").ok().flatten().unwrap_or("everybody".into());
    }
    "everybody".into()
}

fn page(who: &str) -> String {
    format!("for {who};").repeat(400)
}

async fn text(c: Context) -> Result<Response> {
    let body = page(&who(&c));
    c.text(body)
}

async fn file(c: Context) -> Result<Response> {
    let mut res = text(c).await?;
    let h = res.headers_mut();
    h.insert("content-disposition", HeaderValue::from_static(DISPOSITION));
    h.insert(
        "content-security-policy",
        HeaderValue::from_static("sandbox"),
    );
    Ok(res)
}

async fn events(c: Context) -> Result<Response> {
    let who = who(&c);
    c.sse(move |s| async move { Ok(s.send(&SseEvent::data(format!("for {who}"))).await?) })
}

async fn start(c: Context) -> Result<Response> {
    let user = c.query("user").unwrap_or_default().to_string();
    if c.get::<Session>().is_some() {
        session::get(&c).set("user", &user)?;
    }
    c.text(page(&user))
}

/// Starts a session on a URL that is the same for everybody.
async fn cart(c: Context) -> Result<Response> {
    let user = c
        .headers()
        .get("x-user")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("nobody")
        .to_owned();
    if c.get::<Session>().is_none() {
        return c.text(page("everybody"));
    }
    session::get(&c).set("cart", &user)?;
    c.text(page(&user))
}

struct Answer {
    status: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

async fn send(addr: SocketAddr, method: &str, target: &str, headers: &[(&str, String)]) -> Answer {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!("{method} {target} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8(raw[..end].to_vec()).unwrap();
    let headers: HashMap<_, _> = head
        .lines()
        .skip(1)
        .filter_map(|l| l.split_once(": "))
        .map(|(k, v)| (k.to_ascii_lowercase(), v.to_owned()))
        .collect();
    let mut body = raw[end + 4..].to_vec();
    if headers
        .get("transfer-encoding")
        .is_some_and(|v| v == "chunked")
    {
        body = dechunk(&body);
    }
    Answer {
        status: head[9..12].parse().unwrap(),
        headers,
        body,
    }
}

fn dechunk(mut raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(i) = raw.windows(2).position(|w| w == b"\r\n") {
        let size = usize::from_str_radix(std::str::from_utf8(&raw[..i]).unwrap(), 16).unwrap();
        if size == 0 {
            break;
        }
        out.extend_from_slice(&raw[i + 2..i + 2 + size]);
        raw = &raw[i + 4 + size..];
    }
    out
}

/// The same token for a user every time: it is part of the query, which a
/// retry may not change.
fn token(user: &str) -> String {
    static EXPIRES: OnceLock<u64> = OnceLock::new();
    let exp = EXPIRES.get_or_init(|| {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        now.as_secs() + 600
    });
    Jwt::new(SECRET)
        .sign(&serde_json::json!({ "sub": user, "exp": exp }))
        .unwrap()
}

/// What the documentation says not to do with `Idempotency`: tell clients apart
/// by something its default scope does not see.
fn documented(stack: &[&str], method: &str) -> bool {
    let at = |n: &str| stack.iter().position(|s| *s == n);
    method == "POST"
        && at("idempotency").is_some_and(|i| {
            at("key").is_some()
                || at("sessions").is_some()
                || at("jwt-query").is_some_and(|j| i < j)
        })
}

async fn check(stack: &[&str], report: &mut Vec<String>) {
    let mut app = App::new();
    for name in stack {
        app.wrap(layer(name));
    }
    app.get("/text", text);
    app.post("/text", text);
    app.get("/file", file);
    app.post("/file", file);
    app.get("/events", events);
    app.get("/start", start);
    app.get("/cart", cart);
    let addr = common::start(app).await;

    let has = |n: &str| stack.contains(&n);
    let guarded = ["jwt", "jwt-query", "key", "api-key"]
        .iter()
        .any(|g| has(g));
    // The documentation puts these two outside `Idempotency`.
    let before = |a: &str, b: &str| {
        let at = |n: &str| stack.iter().position(|s| *s == n);
        at(a).is_some() && at(a) < at(b)
    };
    let mut jars: BTreeMap<&str, String> = BTreeMap::new();
    let mut ids = HashSet::new();

    for (method, path) in [
        ("GET", "/text"),
        ("GET", "/cart"),
        ("GET", "/start"),
        ("GET", "/text"),
        ("GET", "/file"),
        ("GET", "/events"),
        ("POST", "/text"),
        ("POST", "/file"),
    ] {
        if documented(stack, method) {
            continue;
        }
        for round in 0..2 {
            for (n, user) in ["alice", "", "bob"].into_iter().enumerate() {
                let gzip = if method == "POST" {
                    n == 0
                } else {
                    (n + round) % 2 == 0
                };
                let mut target = path.to_owned();
                let mut headers = vec![
                    ("Origin", "https://app.example".to_owned()),
                    ("X-User", user.to_owned()),
                ];
                if gzip {
                    headers.push(("Accept-Encoding", "gzip".to_owned()));
                }
                if method == "POST" {
                    headers.push(("Idempotency-Key", format!("k{path}")));
                    headers.push(("Content-Length", "0".to_owned()));
                }
                if path == "/start" {
                    target.push_str(&format!("?user={user}"));
                }
                if !user.is_empty() {
                    if has("jwt") {
                        headers.push(("Authorization", format!("Bearer {}", token(user))));
                    }
                    if has("jwt-query") {
                        target.push(if target.contains('?') { '&' } else { '?' });
                        target.push_str(&format!("token={}", token(user)));
                    }
                    if has("key") {
                        headers.push(("X-Partner", format!("key-of-{user}")));
                    }
                    if has("api-key") {
                        headers.push(("X-API-Key", format!("key-of-{user}")));
                    }
                }
                if path != "/cart"
                    && let Some(jar) = jars.get(user)
                {
                    headers.push(("Cookie", jar.clone()));
                }

                let a = send(addr, method, &target, &headers).await;
                let mut wrong = |what: String| {
                    report.push(format!(
                        "{stack:?} {method} {path} round {round} {user:?}: {what}"
                    ));
                };
                if path == "/start"
                    && let Some(c) = a.headers.get("set-cookie")
                {
                    jars.insert(user, c.split(';').next().unwrap().to_owned());
                }
                if let Some(id) = a.headers.get("x-request-id")
                    && !ids.insert(id.clone())
                {
                    wrong(format!("request ID {id} came twice"));
                }
                if guarded && user.is_empty() {
                    if a.status != 401 {
                        wrong(format!("{} without a right to it", a.status));
                    }
                    continue;
                }
                if a.status != 200 {
                    wrong(format!("status {}", a.status));
                    continue;
                }
                let body = match a.headers.get("content-encoding").map(String::as_str) {
                    None => a.body,
                    Some("gzip") if gzip || before("idempotency", "compress") => {
                        let mut out = Vec::new();
                        if flate2::read::GzDecoder::new(&a.body[..])
                            .read_to_end(&mut out)
                            .is_err()
                        {
                            wrong("a gzip body that is none".into());
                        }
                        out
                    }
                    Some(e) => {
                        wrong(format!("an encoding not asked for: {e}"));
                        continue;
                    }
                };
                let name = match path {
                    "/start" => user,
                    "/cart" if has("sessions") => user,
                    "/cart" => "everybody",
                    _ if guarded => user,
                    _ if has("sessions") && jars.contains_key(user) => user,
                    _ => "everybody",
                };
                let want = if path == "/events" {
                    format!("data: for {name}\n\n")
                } else {
                    page(name)
                };
                if body != want.as_bytes() {
                    let got = String::from_utf8_lossy(&body);
                    wrong(format!(
                        "got {:?}, want {:?}",
                        got.chars().take(30).collect::<String>(),
                        &want[..want.len().min(30)]
                    ));
                }
                if path == "/file"
                    && (a.headers.get("content-disposition").map(String::as_str)
                        != Some(DISPOSITION)
                        || a.headers
                            .get("content-security-policy")
                            .is_none_or(|v| v != "sandbox"))
                {
                    wrong("the headers of the file are lost".into());
                }
                let ct = a.headers.get("content-type").cloned().unwrap_or_default();
                if ct.starts_with("text/event-stream") != (path == "/events") {
                    wrong(format!("content type {ct}"));
                }
                if has("cors")
                    && !before("idempotency", "cors")
                    && !a.headers.contains_key("access-control-allow-origin")
                {
                    wrong("no CORS headers".into());
                }
                if a.headers
                    .get("x-content-type-options")
                    .is_none_or(|v| v != "nosniff")
                {
                    wrong("no security headers".into());
                }
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn every_pair_answers_as_the_bare_handler_does() {
    let mut report = Vec::new();
    let mut stacks = 0;
    for a in NAMES {
        for b in NAMES {
            if a == b {
                continue;
            }
            stacks += 1;
            check(&[a, b], &mut report).await;
        }
    }
    for r in report.iter().take(60) {
        eprintln!("{r}");
    }
    assert!(
        report.is_empty(),
        "{} problems in {stacks} stacks",
        report.len()
    );
}
