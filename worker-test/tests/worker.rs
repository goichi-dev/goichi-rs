//! Sends the same requests to goichi on a port and to goichi in a Worker, which
//! `wrangler dev` runs on this machine. Needs `npm ci --ignore-scripts` here and
//! `worker-build` on the PATH.

mod push;

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use tungstenite::client::IntoClientRequest;
use tungstenite::{Message, WebSocket};
use worker_test::{BIG, MAX_BODY, SECRET, Seen};

const LOG: &str = "build/wrangler.log";
const STATE: &str = "build/state";
const JSON: &str = "Content-Type: application/json";
const FORM: &str = "Content-Type: application/x-www-form-urlencoded";
const NOISE: [&str; 7] = [
    "date",
    "server",
    "content-length",
    "connection",
    "transfer-encoding",
    "keep-alive",
    "x-request-id",
];

static FAILED: AtomicU32 = AtomicU32::new(0);

macro_rules! check {
    ($ok:expr, $($arg:tt)*) => {
        if !$ok {
            FAILED.fetch_add(1, Ordering::Relaxed);
            println!("FAILED: {}", format!($($arg)*));
        }
    };
}

#[derive(Debug, Default)]
struct Reply {
    code: u16,
    headers: BTreeMap<String, Vec<String>>,
    body: Vec<u8>,
    whole: bool,
}

impl Reply {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body)
            .chars()
            .take(200)
            .collect()
    }

    fn shown(&self) -> BTreeMap<&String, &Vec<String>> {
        self.headers
            .iter()
            .filter(|(k, _)| !NOISE.contains(&k.as_str()))
            .collect()
    }
}

struct Servers {
    native: SocketAddr,
    worker: SocketAddr,
    upstream: SocketAddr,
    seen: Seen,
}

/// Writes the request by hand: a client library would tidy the path.
fn send_raw(addr: SocketAddr, raw: &[u8], head_only: bool) -> std::io::Result<Reply> {
    let mut conn = TcpStream::connect(addr)?;
    conn.set_read_timeout(Some(Duration::from_secs(30)))?;
    let _ = conn.write_all(raw);
    let mut got = Vec::new();
    let _ = conn.read_to_end(&mut got);
    let _ = conn.shutdown(Shutdown::Both);
    let end = got
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| std::io::Error::other("no answer"))?;
    let head = String::from_utf8_lossy(&got[..end]).into_owned();
    let mut lines = head.lines();
    let mut reply = Reply {
        code: lines
            .next()
            .and_then(|l| l.split(' ').nth(1)?.parse().ok())
            .unwrap_or(0),
        ..Reply::default()
    };
    for (k, v) in lines.filter_map(|l| l.split_once(':')) {
        let values = reply.headers.entry(k.to_ascii_lowercase()).or_default();
        values.push(v.trim().to_owned());
    }
    let rest = &got[end + 4..];
    if head_only {
        reply.whole = rest.is_empty();
    } else if reply.headers.contains_key("transfer-encoding") {
        (reply.body, reply.whole) = dechunk(rest);
    } else {
        let want = reply.headers.get("content-length");
        reply.whole = want.is_none_or(|n| n[0] == rest.len().to_string());
        reply.body = rest.to_vec();
    }
    Ok(reply)
}

fn dechunk(mut rest: &[u8]) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    loop {
        let Some(line) = rest.windows(2).position(|w| w == b"\r\n") else {
            return (out, false);
        };
        let size = std::str::from_utf8(&rest[..line]).unwrap_or("");
        let Ok(size) = usize::from_str_radix(size, 16) else {
            return (out, false);
        };
        rest = &rest[line + 2..];
        if size == 0 {
            return (out, true);
        }
        if rest.len() < size + 2 {
            out.extend_from_slice(rest);
            return (out, false);
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

fn send(addr: SocketAddr, method: &str, target: &str, body: &[u8], headers: &[&str]) -> Reply {
    let mut raw = format!("{method} {target} HTTP/1.1\r\nConnection: close\r\n");
    if !headers.iter().any(|h| h.starts_with("Host:")) {
        raw.push_str("Host: app.test\r\n");
    }
    for h in headers {
        raw.push_str(h);
        raw.push_str("\r\n");
    }
    if !body.is_empty() || method == "POST" {
        raw.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    raw.push_str("\r\n");
    let mut raw = raw.into_bytes();
    raw.extend_from_slice(body);
    match send_raw(addr, &raw, method == "HEAD") {
        Ok(reply) => reply,
        Err(err) => {
            check!(false, "{method} {target}: {err}");
            Reply::default()
        }
    }
}

fn get(addr: SocketAddr, target: &str, headers: &[&str]) -> Reply {
    send(addr, "GET", target, b"", headers)
}

fn no_secret(r: &Reply) -> bool {
    let all = format!("{:?}{}", r.headers, String::from_utf8_lossy(&r.body));
    ![
        "kept-from-clients",
        ".rs:",
        "wasm",
        "RuntimeError",
        "    at ",
    ]
    .iter()
    .any(|s| all.contains(s))
}

fn answers_as_a_server(s: &Servers) {
    let token = goichi::middleware::Jwt::new(SECRET)
        .sign(&serde_json::json!({ "sub": "1", "exp": 4_102_444_800_u64 }))
        .unwrap();
    let auth = format!("Authorization: Bearer {token}");
    let forged = format!("Authorization: Bearer {}x", &token[..token.len() - 1]);
    let session = |iss: &str, aud: &str| {
        let claims = serde_json::json!({ "exp": 4_102_444_800_u64, "iss": iss, "aud": aud });
        let token = goichi::middleware::Jwt::new(SECRET).sign(&claims).unwrap();
        format!("Cookie: session={token}")
    };
    let gets: &[(&str, &[&str])] = &[
        ("/", &[]),
        ("/none", &[]),
        ("/order", &[]),
        ("/order?item=tea&count=2", &[]),
        ("/order?item=tea&count=0", &[]),
        ("/order?item=tea&count=%00", &[]),
        ("/echo/a%20b?q=1%262", &[]),
        ("/echo/%E0%B9%84%E0%B8%97%E0%B8%A2?q=%E0%B8%81", &[]),
        ("/echo/a+b?q=a+b", &[]),
        ("/echo/a%2Fb", &[]),
        ("/echo/%00", &[]),
        ("/echo/%zz?q=%zz", &[]),
        ("/echo/%0d%0aX-In:1", &[]),
        ("/files/a/b/c", &[]),
        ("/files/a//b", &[]),
        ("/files/%2e%2e%2f%2e%2e%2fetc", &[]),
        ("/header", &["X-In: plain"]),
        ("/header", &[]),
        ("/cookie", &["Cookie: a=1; b=2"]),
        ("/cookie", &["Cookie: a=\"x y\"; b"]),
        ("/set", &[]),
        ("/set", &["X-Forwarded-Proto: http"]),
        ("/status/200", &[]),
        ("/status/204", &[]),
        ("/status/304", &[]),
        ("/status/404", &[]),
        ("/status/503", &[]),
        ("/status/599", &[]),
        ("/status/0", &[]),
        ("/status/101", &[]),
        ("/status/199", &[]),
        ("/status/600", &[]),
        ("/status/1000", &[]),
        ("/redirect?to=/a", &[]),
        ("/redirect?to=//evil.test", &[]),
        ("/redirect?to=https://evil.test", &[]),
        ("/error", &[]),
        ("/empty", &[]),
        ("/admin/data", &[]),
        ("/admin/data", &[&auth]),
        ("/admin/data", &[&forged]),
        ("/admin/data", &[&forged, &auth]),
        ("/ADMIN/data", &[]),
        ("/%61dmin/data", &[]),
        ("/admin%2Fdata", &[]),
        ("/admin//data", &[]),
        ("/admin/data/", &[]),
        ("/x/../admin/data", &[]),
        ("//evil.test/admin/data", &[]),
        ("//evil.test/", &[]),
        ("/guarded/a/data", &[]),
        ("/guarded/a/data", &[&auth]),
        ("/guarded/a/none", &[]),
        ("/guarded/a/none", &[&auth]),
        ("/guarded/a", &[]),
        ("/guarded/a", &[&auth]),
        ("/guarded", &[]),
        ("/names", &[]),
        ("/names", &["Host: evil.test"]),
        ("/names", &["Host: app.test:8080"]),
        ("/names", &["X-Forwarded-Host: app.test", "Host: evil.test"]),
        ("/cors", &["Origin: https://site.test"]),
        ("/cors", &["Origin: https://evil.test"]),
        ("/cors", &["Origin: null"]),
        ("/refused", &[]),
        ("/key", &[]),
        ("/key", &["X-API-Key: partner"]),
        ("/key", &["X-API-Key: other"]),
        ("/user", &[]),
        ("/user", &["Authorization: Basic aWNoaTpwYXNz"]),
        ("/user", &["Authorization: Basic aWNoaTpvdGhlcg=="]),
        ("/id", &[]),
        ("/slow", &[]),
        ("/events", &[]),
        ("/cached?q=1", &[]),
        ("/cached?q=1", &[]),
        ("/cached?q=2", &[]),
        ("/graphql", &["Accept: text/html"]),
        ("/favicon.ico", &[]),
        ("/healthz", &[]),
        ("/tagged?q=1", &[]),
        ("/tagged?q=1", &["If-None-Match: \"other\""]),
        ("/tagged?q=1", &["If-None-Match: *"]),
        ("/tagged?q=1", &["If-None-Match: W/\"1-10vikkl\""]),
        ("/tagged", &[]),
        ("/token", &[]),
        ("/token", &[&session("https://id.test", "shop")]),
        ("/token", &[&session("https://id.test", "bank")]),
        ("/token", &[&session("https://evil.test", "shop")]),
        ("/cors-asked", &["Origin: https://a.site.test"]),
        ("/cors-asked", &["Origin: https://evil.test"]),
        ("/cors-asked", &["Origin: null"]),
        ("/cors-asked", &["Origin: https://evil.test'.site.test"]),
        ("/cors-asked", &["Origin: https://a.site.test:8443"]),
        ("/logged/7?token=secret", &[]),
        ("/last-log", &[]),
        ("/counted/1", &[]),
        ("/counted/2", &[]),
        ("/counts", &[]),
    ];
    for (target, headers) in gets {
        same(s, "GET", target, b"", headers);
    }
    same(s, "HEAD", "/", b"", &[]);
    same(s, "HEAD", "/big", b"", &[]);
    same(s, "HEAD", "/tagged?q=1", b"", &[]);
    let (log, counts) = (
        get(s.worker, "/last-log", &[]),
        get(s.worker, "/counts", &[]),
    );
    check!(
        log.text() == r#"GET /logged/7 Some("/logged/:id") 200 OK"#,
        "the record of the log: {}",
        log.text()
    );
    let counted = r#"http_requests_total{method="GET",route="/counted/:id",status="404"} 1"#;
    check!(
        String::from_utf8_lossy(&counts.body).contains(counted),
        "the counts: {}",
        counts.text()
    );
    let tagged = get(s.worker, "/tagged?q=1", &[]);
    let tag = format!("If-None-Match: {}", tagged.shown()[&"etag".to_owned()][0]);
    check!(
        get(s.worker, "/tagged?q=1", &[&tag]).code == 304,
        "{tag} is not known again"
    );
    same(s, "DELETE", "/", b"", &[]);
    same(s, "OPTIONS", "/order", b"", &[]);
    typed(s);
    let preflight = [
        "Origin: https://site.test",
        "Access-Control-Request-Method: GET",
    ];
    same(s, "OPTIONS", "/cors", b"", &preflight);
    same(s, "OPTIONS", "/admin/data", b"", &preflight);
    same(s, "DELETE", "/guarded/a/data", b"", &[]);
    same(s, "DELETE", "/guarded/a/data", b"", &[&auth]);
    same(s, "OPTIONS", "/guarded/a/none", b"", &preflight);
    let deep = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n)).into_bytes();
    let form = [FORM];
    let multipart = ["Content-Type: multipart/form-data; boundary=b"];
    let part = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--b--\r\n";
    let query = br#"{"query":"{ hello(name: \"ichi\") }"}"#;
    let posts: &[(&str, &[u8], &[&str])] = &[
        ("/order", br#"{"item":"tea","count":2}"#, &[JSON]),
        ("/order", br#"{"item":"tea","count":"two"}"#, &[JSON]),
        ("/order", br#"{"count":99}"#, &[JSON]),
        ("/order", br#"{"item":"","count":100}"#, &[JSON]),
        ("/order", b"item=t%20a&count=2", &[FORM]),
        ("/order", b"item=tea&count=x", &[FORM]),
        ("/order", b"{bad", &[JSON]),
        ("/order", b"", &[JSON]),
        ("/typed", b"", &[]),
        ("/any", &deep(100), &[JSON]),
        ("/any", &deep(5000), &[JSON]),
        ("/any", &deep(30_000), &[JSON]),
        ("/any", &b"[".repeat(60_000), &[JSON]),
        ("/body", b"\x00\xff\r\n\r\n", &[]),
        ("/body", b"", &[]),
        ("/body", &vec![b'x'; MAX_BODY], &[]),
        ("/body", &vec![b'x'; MAX_BODY + 1], &[]),
        ("/form", b"a=1+2%263", &form),
        ("/form", part, &multipart),
        ("/hook", b"{}", &["webhook-id: 1", "webhook-timestamp: 1"]),
        ("/graphql", query, &[JSON]),
        ("/graphql", b"{", &[JSON]),
        ("/change", b"", &["Origin: http://app.test"]),
        ("/change", b"", &["Origin: https://evil.test"]),
        ("/change", b"", &["Sec-Fetch-Site: cross-site"]),
        ("/change", b"", &[]),
    ];
    for (target, body, headers) in posts {
        same(s, "POST", target, body, headers);
    }
}

fn typed(s: &Servers) {
    let tenant = "X-Tenant: a";
    let good: &[u8] = br#"{"item":"tea","count":2}"#;
    let puts: &[(&str, &[u8], &[&str])] = &[
        ("/typed/7?tag=a&tag=b%20c", good, &[JSON, tenant]),
        ("/typed/7", b"item=t%20a&count=2", &[FORM, tenant]),
        (
            "/typed/7",
            br#"{"item":"tea","id":9,"x_tenant":"b"}"#,
            &[JSON, tenant],
        ),
        ("/typed/7", br#"{"item":"tea","x_tenant":"b"}"#, &[JSON]),
        ("/typed/x", good, &[JSON, tenant]),
        ("/typed/7", br#"{"item":"","count":100}"#, &[JSON, tenant]),
        ("/typed/7", b"{", &[JSON, tenant]),
        ("/typed/7", b"", &[JSON, tenant]),
    ];
    for (target, body, headers) in puts {
        same(s, "PUT", target, body, headers);
    }
    let ok = send(s.worker, "PUT", "/typed/7", good, &[JSON, tenant]);
    check!(ok.code == 200, "typed: {} {}", ok.code, ok.text());
    same(s, "GET", "/typed", b"", &[]);
    same(s, "DELETE", "/typed", b"", &[]);
    same(s, "GET", "/reference", b"", &[]);
    let [native, worker] = [s.native, s.worker].map(|addr| {
        let spec = get(addr, "/reference/openapi.json", &[]);
        let mut spec: serde_json::Value = serde_json::from_slice(&spec.body).unwrap_or_default();
        if let Some(paths) = spec["paths"].as_object_mut() {
            paths.retain(|path, _| !path.starts_with("/worker"));
        }
        spec
    });
    check!(
        native == worker && native["paths"]["/typed/{id}"]["put"].is_object(),
        "the API reference of a Worker is another one"
    );
}

fn same(s: &Servers, method: &str, target: &str, body: &[u8], headers: &[&str]) {
    let a = send(s.native, method, target, body, headers);
    let b = send(s.worker, method, target, body, headers);
    let what = format!("{method} {target} {headers:?} ({} bytes)", body.len());
    check!(
        a.code == b.code && a.body == b.body && a.whole == b.whole,
        "{what}: a server answers {} {:?}, the Worker {} {:?}",
        a.code,
        a.text(),
        b.code,
        b.text()
    );
    check!(
        a.shown() == b.shown(),
        "{what}: a server sends\n  {:?}\nthe Worker\n  {:?}",
        a.shown(),
        b.shown()
    );
    check!(no_secret(&b), "{what}: the Worker shows its insides");
}

fn believes_the_runtime_only(s: &Servers) {
    let plain = get(s.worker, "/who", &[]);
    check!(
        plain.text() == r#"{"https":false,"loopback":true}"#,
        "/who: {}",
        plain.text()
    );
    for h in [
        "X-Forwarded-For: 6.6.6.6",
        "X-Real-IP: 6.6.6.6",
        "Forwarded: for=6.6.6.6;proto=https",
        "X-Forwarded-Proto: https",
        "True-Client-IP: 6.6.6.6",
    ] {
        let r = get(s.worker, "/who", &[h]);
        check!(r.body == plain.body, "{h} is believed: {}", r.text());
    }
    let env = get(s.worker, "/worker/env", &[]);
    check!(
        env.text() == r#"{"early":true,"known":true,"unknown":true}"#,
        "the bindings: {}",
        env.text()
    );
}

fn keeps_state(s: &Servers) {
    for addr in [s.native, s.worker] {
        let codes: Vec<_> = (0..5).map(|_| get(addr, "/limited", &[]).code).collect();
        check!(codes == [200, 200, 200, 429, 429], "/limited: {codes:?}");
        let first = get(addr, "/count", &[]);
        let cookie = first.headers.get("set-cookie").map(|v| v[0].clone());
        let cookie = cookie.unwrap_or_default();
        let cookie = format!("Cookie: {}", cookie.split(';').next().unwrap_or(""));
        let second = get(addr, "/count", &[&cookie]);
        let other = get(addr, "/count", &[]);
        let got = [first.text(), second.text(), other.text()];
        check!(got == ["1", "2", "1"], "/count: {got:?}");
        let key = ["Idempotency-Key: one"];
        let codes: Vec<_> = std::thread::scope(|t| {
            let ask = || send(addr, "POST", "/pay", b"", &key).code;
            let all: Vec<_> = (0..4).map(|_| t.spawn(ask)).collect();
            all.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let paid = codes.iter().filter(|c| **c == 201).count();
        check!(
            paid >= 1 && codes.iter().all(|c| [201, 409].contains(c)),
            "/pay at once: {codes:?}"
        );
        let again = send(addr, "POST", "/pay", b"", &key);
        check!(
            again.code == 201 && again.headers.contains_key("idempotent-replayed"),
            "/pay again: {} {:?}",
            again.code,
            again.headers
        );
    }
}

fn keeps_clients_apart(s: &Servers) {
    std::thread::scope(|t| {
        for i in 0..60 {
            t.spawn(move || {
                if i % 3 == 0 {
                    if let Ok(mut conn) = TcpStream::connect(s.worker) {
                        let _ = conn.write_all(b"GET /events HTTP/1.1\r\nHost: app.test\r\n\r\n");
                        std::thread::sleep(Duration::from_millis(5 * i));
                    }
                    return;
                }
                let name = format!("client-{i}");
                let r = get(s.worker, &format!("/wait/{name}"), &[]);
                check!(
                    r.code == 200 && r.text() == name,
                    "{name} gets {} {}",
                    r.code,
                    r.text()
                );
            });
        }
    });
}

fn streams(s: &Servers) {
    let big = get(s.worker, "/big", &[]);
    check!(
        big.body.len() == BIG && big.whole,
        "a file of 3 MB arrives with {} bytes",
        big.body.len()
    );
    let mut conn = TcpStream::connect(s.worker).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    conn.write_all(b"GET /events HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n")
        .unwrap();
    let start = Instant::now();
    let mut seen = Vec::new();
    let mut buf = [0; 4096];
    let mut first = None;
    while let Ok(n @ 1..) = conn.read(&mut buf) {
        seen.extend_from_slice(&buf[..n]);
        if first.is_none() && seen.windows(7).any(|w| w == b"data: 0") {
            first = Some(start.elapsed());
        }
    }
    let (first, all) = (first.unwrap_or_default(), start.elapsed());
    check!(
        all - first > Duration::from_millis(600),
        "events arrive together: the first after {first:?}, the end after {all:?}"
    );
    let start = Instant::now();
    let broken = get(s.worker, "/broken-stream", &[]);
    check!(
        !broken.whole && broken.text().contains("data: 1"),
        "a stream that broke off looks whole: {}",
        broken.text()
    );
    check!(
        start.elapsed() < Duration::from_secs(5),
        "the client of a stream that broke off waits {:?}",
        start.elapsed()
    );
}

fn limits_a_body_of_unknown_length(s: &Servers) {
    for (size, want) in [(MAX_BODY, 200), (MAX_BODY + 1, 413)] {
        let mut raw = b"POST /body HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for chunk in vec![b'x'; size].chunks(1000) {
            raw.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            raw.extend_from_slice(chunk);
            raw.extend_from_slice(b"\r\n");
        }
        raw.extend_from_slice(b"0\r\n\r\n");
        for addr in [s.native, s.worker] {
            let code = send_raw(addr, &raw, false).map_or(0, |r| r.code);
            check!(
                code == want,
                "{size} bytes without a length: {code}, want {want}"
            );
        }
    }
}

/// Last, as `wrangler dev` restarts after it.
fn survives_a_panic(s: &Servers) {
    let r = get(s.worker, "/worker/panic", &[]);
    check!(
        r.code == 500,
        "after a panic the client gets {} {}",
        r.code,
        r.text()
    );
    let end = Instant::now() + Duration::from_secs(20);
    while !answers(s.worker) {
        if Instant::now() > end {
            check!(false, "the Worker is gone after a panic");
            return;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn queries_d1(s: &Servers) {
    let r = get(s.worker, "/worker/d1", &[]);
    check!(
        r.code == 200 && r.body == b"[]",
        "goichi::d1: {} {}",
        r.code,
        String::from_utf8_lossy(&r.body)
    );
    let r = get(s.worker, "/worker/d1/fails", &[]);
    check!(
        r.code == 500 && no_secret(&r),
        "a query that fails: {} {}",
        r.code,
        r.text()
    );
}

fn escape(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' => char::from(b).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn calls_other_servers(s: &Servers) {
    let up = format!("http://{}", s.upstream);
    let port = s.upstream.port();
    let other = format!("http://localhost:{port}");
    let to = |code: u16, to: &str| format!("{up}/to?code={code}&to={}", escape(to));
    let gets: &[(String, &str)] = &[
        (format!("{up}/echo?a=1%262&b"), ""),
        (format!("{up}/echo"), "&headers=X-In=1|Accept=text/plain"),
        (format!("{up}/echo"), "&headers=User-Agent=mine"),
        (format!("{up}/echo"), "&headers=Host=evil.test"),
        (format!("{up}/echo"), "&headers=Content-Length=9"),
        (format!("{up}/echo"), "&headers=X-In=a%0D%0AX-B:c"),
        (format!("{up}/echo"), "&method=POST"),
        (format!("{up}/echo"), "&method=CONNECT"),
        (format!("{up}/size/1000"), "&method=HEAD"),
        (format!("{up}/size/1000"), ""),
        (format!("{up}/size/1001"), ""),
        (format!("{up}/size/3000000"), ""),
        (format!("{up}/status/204"), ""),
        (format!("{up}/status/304"), ""),
        (format!("{up}/status/404"), ""),
        (format!("{up}/status/503"), ""),
        (format!("{up}/cookies"), ""),
        (format!("{up}/slow"), ""),
        (to(302, "/echo"), ""),
        (to(302, "/echo"), "&headers=Authorization=t|Cookie=a%3D1"),
        (
            to(302, &format!("{other}/echo")),
            "&headers=Authorization=t|Cookie=a%3D1|Accept=b",
        ),
        (to(303, "/echo"), "&method=POST"),
        (to(307, "/echo"), "&method=POST"),
        (to(302, &to(302, "/echo")), ""),
        (to(302, &to(302, &to(302, "/echo"))), ""),
        (to(302, "file:///etc/passwd"), ""),
        (to(302, "http://169.254.169.254/"), ""),
        (to(302, "http://user:pw@127.0.0.1/"), ""),
        ("file:///etc/passwd".into(), ""),
        ("/echo".into(), ""),
        ("http://user:pw@127.0.0.1/".into(), ""),
        ("http://127.0.0.1:1/".into(), ""),
        (format!("{up}/echo"), "&who=public"),
        (format!("{other}/echo"), "&who=public"),
        (format!("http://[::1]:{port}/echo"), "&who=public"),
        (
            format!("http://[::ffff:127.0.0.1]:{port}/echo"),
            "&who=public",
        ),
        (
            "http://169.254.169.254/latest/meta-data/".into(),
            "&who=public",
        ),
        ("http://10.0.0.1/".into(), "&who=public"),
        (format!("{up}/echo"), "&who=one-host"),
        (format!("{other}/echo"), "&who=one-host"),
        (format!("http://LOCALHOST.:{port}/size/3"), "&who=one-host"),
        ("http://example.com/".into(), "&who=one-host"),
    ];
    for (url, more) in gets {
        same(
            s,
            "GET",
            &format!("/out?to={}{more}", escape(url)),
            b"",
            &[],
        );
    }
    for (url, method) in [
        (format!("{up}/echo"), "POST"),
        (format!("{up}/echo"), "PUT"),
        (format!("{up}/echo"), "DELETE"),
        (format!("{up}/echo"), "GET"),
        (to(303, "/echo"), "POST"),
        (to(307, "/echo"), "POST"),
        (to(307, &format!("{other}/echo")), "POST"),
    ] {
        let target = format!("/out?method={method}&to={}", escape(&url));
        same(s, "POST", &target, "a=1&b=ไทย".as_bytes(), &[]);
    }
    let ok = get(
        s.worker,
        &format!("/out?to={}", escape(&format!("{up}/echo"))),
        &[],
    );
    check!(ok.text().contains(r#""status":200"#), "/out: {}", ok.text());
    let answer = |path: &str| {
        let url = escape(&format!("{up}{path}"));
        get(s.worker, &format!("/out?to={url}"), &[]).text()
    };
    let (packed, large) = (answer("/packed"), answer("/size/1001"));
    check!(
        packed == large && large.contains("TooLarge"),
        "35 bytes that unpack to 2000: {packed}, 1001 bytes: {large}"
    );
    for host in ["0x7f.1", "2130706433", "127.1", "0177.0.0.1", "a.localhost"] {
        let url = escape(&format!("http://{host}:{port}/echo"));
        let r = get(s.worker, &format!("/out?who=public&to={url}"), &[]);
        check!(
            r.text() == r#"{"error":"Forbidden"}"#,
            "http://{host}/ is asked: {}",
            r.text()
        );
    }
}

fn noted(s: &Servers, text: &str) -> bool {
    s.seen.lock().unwrap().iter().any(|n| n == text)
}

fn soon(what: impl Fn() -> bool) -> bool {
    let end = Instant::now() + Duration::from_secs(5);
    while Instant::now() < end {
        if what() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

fn works_after_the_answer(s: &Servers) {
    let r = get(s.worker, "/worker/later?text=one", &[]);
    check!(
        r.text() == "answered" && !noted(s, "one"),
        "the answer waits for the work: {}",
        r.text()
    );
    check!(soon(|| noted(s, "one")), "the work after an answer is lost");
    std::thread::scope(|t| {
        for i in 0..20 {
            t.spawn(move || get(s.worker, &format!("/worker/later?text=many-{i}"), &[]));
        }
    });
    let all = || (0..20).all(|i| noted(s, &format!("many-{i}")));
    check!(soon(all), "some work after 20 answers is lost");
}

fn runs_on_a_schedule(s: &Servers) {
    let target = "/cdn-cgi/handler/scheduled?cron=*/15+*+*+*+*";
    let host = format!("Host: {}", s.worker);
    let r = get(s.worker, target, &[&host]);
    check!(r.code == 200, "a scheduled run: {} {}", r.code, r.text());
    check!(
        soon(|| noted(s, "cron-__15________")),
        "the schedule did not run"
    );
}

fn limits_with_a_binding(s: &Servers) {
    let all: Vec<_> = (0..5)
        .map(|_| get(s.worker, "/worker/limited", &[]))
        .collect();
    let codes: Vec<_> = all.iter().map(|r| r.code).collect();
    check!(
        codes == [200, 200, 200, 429, 429],
        "/worker/limited: {codes:?}"
    );
    let local = (0..4).map(|_| get(s.native, "/limited", &[])).next_back();
    let local = local.unwrap_or_default();
    check!(
        all[4].body == local.body && all[4].headers["retry-after"] == ["60"],
        "over the limit: {} {:?}",
        all[4].text(),
        all[4].headers
    );
    for user in ["ann", "ben", &"x".repeat(5000)] {
        let target = format!("/worker/limited/by?user={user}");
        let all: Vec<_> = (0..4).map(|_| get(s.worker, &target, &[])).collect();
        let codes: Vec<_> = all.iter().map(|r| r.code).collect();
        check!(
            codes == [200, 200, 200, 429],
            "/worker/limited/by: {codes:?}"
        );
        check!(
            all[3]
                .headers
                .get("retry-after")
                .is_some_and(|v| v == &["10"]),
            "a wait of 9.5 s: {:?}",
            all[3].headers
        );
    }
    let nobody = get(s.worker, "/worker/limited/by", &[]);
    check!(
        nobody.code == 429,
        "no key is not the address: {}",
        nobody.code
    );
    let none = get(s.worker, "/worker/limited/none", &[]);
    check!(
        none.code == 500 && no_secret(&none) && !none.text().contains("NO_SUCH"),
        "a missing binding: {} {}",
        none.code,
        none.text()
    );
}

fn serves_assets(s: &Servers) {
    const PAGE: &[u8] = b"<!doctype html><title>the app</title>\n";
    let file = get(s.worker, "/worker/files/a.txt", &[]);
    check!(
        file.code == 200 && file.body == b"file a\n" && file.whole,
        "a file: {} {}",
        file.code,
        file.text()
    );
    let kind = file.headers.get("content-type").map(|v| v[0].as_str());
    check!(
        kind.is_some_and(|k| k.starts_with("text/plain")),
        "its type: {kind:?}"
    );
    check!(
        file.headers.contains_key("x-content-type-options"),
        "it has no security headers"
    );
    let tag = file.headers.get("etag").map_or("", |v| v[0].as_str());
    let same = get(
        s.worker,
        "/worker/files/a.txt",
        &[&format!("If-None-Match: {tag}")],
    );
    check!(
        same.code == 304 && same.body.is_empty(),
        "the same file: {}",
        same.code
    );
    let head = send(s.worker, "HEAD", "/worker/files/a.txt", b"", &[]);
    check!(
        head.code == 200 && head.whole,
        "HEAD of a file: {}",
        head.code
    );
    for target in ["/app", "/app/orders/1?x=1", "/worker/files/none"] {
        let page = get(s.worker, target, &[]);
        check!(
            page.code == 200 && page.body == PAGE,
            "{target}: {} {}",
            page.code,
            page.text()
        );
    }
    let moved = get(s.worker, "/worker/files/page/index.html", &[]);
    let to = moved.headers.get("location").map_or("", |v| v[0].as_str());
    check!(
        moved.code == 307 && to == "/worker/files/page/",
        "a redirect of the assets: {} to {to}",
        moved.code
    );
    for (method, target) in [("POST", "/app"), ("DELETE", "/worker/files/a.txt")] {
        let r = send(s.worker, method, target, b"", &[]);
        check!(r.code == 404, "{method} {target}: {} {}", r.code, r.text());
    }
    let none = get(s.worker, "/worker/files-of-nothing", &[]);
    check!(
        none.code == 500 && no_secret(&none),
        "no assets: {} {}",
        none.code,
        none.text()
    );
}

/// Middleware and the assets read a path each on their own.
fn guards_assets(s: &Servers) {
    const FILE: &str = "for the staff";
    let r = get(s.worker, "/app/staff/plan.txt", &["x-key: staff"]);
    check!(r.text().contains(FILE), "with the key: {}", r.text());
    let long = format!("/app/x/../staff/plan.txt?{}", "q".repeat(9_000));
    for target in [
        "/app/staff/plan.txt",
        "/app/%73taff/plan.txt",
        "/app%2fstaff/plan.txt",
        "/app%2Fstaff%2Fplan.txt",
        "//app/staff/plan.txt",
        "/app//staff/plan.txt",
        "/app/x/../staff/plan.txt",
        "/app/x/%2e%2e/staff/plan.txt",
        "/app/x%2f..%2fstaff/plan.txt",
        "/app/./staff/plan.txt",
        "/app\\staff\\plan.txt",
        "/app%5cstaff%5cplan.txt",
        "/app%5Cstaff%5Cplan.txt",
        "/app/%5Cstaff/plan.txt",
        "/app/STAFF/plan.txt",
        "/app/staff%2fplan.txt",
        "/app/staff%3B/plan.txt",
        "/app/staff%00/plan.txt",
        "/app/staff%20/plan.txt",
        "/app/%2573taff/plan.txt",
        "/app/staff/plan.txt/",
        "/app/staff//plan.txt",
        &long,
    ] {
        let r = get(s.worker, target, &[]);
        check!(
            !r.text().contains(FILE),
            "{target:.60} sends a guarded file: {}",
            r.code
        );
    }
}

/// A client whose token makes the Worker fetch the keys may leave before they are here.
/// `wrangler dev` does not drop the work of such a client, so this shows only that the keys come.
fn fetches_keys_for_a_client_that_left(s: &Servers) {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/jwt/vectors.json")).unwrap();
    let token = v["tokens"].as_object().unwrap().values().next().unwrap();
    let from = escape(&format!("http://{}/jwks-slow.json", s.upstream));
    let target = format!(
        "/worker/slow-keyset?from={from}&token={}",
        token.as_str().unwrap()
    );
    let mut gone = TcpStream::connect(s.worker).unwrap();
    write!(gone, "GET {target} HTTP/1.1\r\nHost: app.test\r\n\r\n").unwrap();
    std::thread::sleep(Duration::from_millis(500));
    drop(gone);
    std::thread::sleep(Duration::from_millis(500));
    let began = Instant::now();
    let r = get(s.worker, &target, &[]);
    check!(
        r.text() == "ichi" && began.elapsed() < Duration::from_secs(5),
        "after a client that left: {} {} in {:?}",
        r.code,
        r.text(),
        began.elapsed()
    );
}

/// Clients that send their body slowly do not keep others waiting.
fn waits_for_slow_bodies(s: &Servers) {
    let mut slow = Vec::new();
    for head in [
        "Content-Length: 1000\r\n\r\nabc",
        "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n",
    ] {
        for _ in 0..30 {
            let mut conn = TcpStream::connect(s.worker).unwrap();
            write!(conn, "POST /echo HTTP/1.1\r\nHost: app.test\r\n{head}").unwrap();
            slow.push(conn);
        }
    }
    std::thread::sleep(Duration::from_secs(1));
    let began = Instant::now();
    let r = get(s.worker, "/worker/env", &[]);
    check!(
        r.code == 200 && began.elapsed() < Duration::from_secs(2),
        "next to 60 slow bodies: {} in {:?}",
        r.code,
        began.elapsed()
    );
}

fn keeps_files_in_r2(s: &Servers) {
    let at = |key: &str| format!("/worker/r2?key={}", escape(key));
    let one = |r: &Reply, name: &str| r.headers.get(name).map_or("", |v| v[0].as_str()).to_owned();
    let picture: Vec<u8> = (0..MAX_BODY).map(|i| (i % 251) as u8).collect();
    let svg: &[u8] = b"<svg xmlns='http://www.w3.org/2000/svg'><script>1</script></svg>";
    let files: &[(&str, &str, &[u8])] = &[
        ("images/1.jpg", "image/jpeg", &picture),
        ("images/1.svg", "image/svg+xml", svg),
        (
            "pages/\u{e44}\u{e17}\u{e22} a/b?.html",
            "text/html; charset=utf-8",
            b"<p>x</p>",
        ),
        ("../wrangler.toml", "text/plain", b"a key is no path"),
        ("empty", "text/plain", b""),
        ("a.pdf", "application/pdf", b"%PDF"),
        ("not-a.pdf", "application/pdf, text/html", b"<p>x</p>"),
    ];
    for (key, kind, data) in files {
        let put = send(
            s.worker,
            "PUT",
            &at(key),
            data,
            &[&format!("Content-Type: {kind}")],
        );
        check!(put.code == 201, "put {key}: {} {}", put.code, put.text());
        let got = get(s.worker, &at(key), &[]);
        check!(
            got.code == 200 && got.body == *data && got.whole && one(&got, "content-type") == *kind,
            "{key}: {} {:?} {}",
            got.code,
            got.headers,
            got.text()
        );
        let through = get(
            s.worker,
            &format!("/worker/r2/through?key={}", escape(key)),
            &[],
        );
        check!(
            through.code == 200 && through.body == *data && through.whole,
            "{key} read on its way out: {} {} bytes",
            through.code,
            through.body.len()
        );
        let policy = if *kind == "application/pdf" {
            ""
        } else {
            "sandbox"
        };
        check!(
            one(&got, "content-security-policy") == policy
                && one(&got, "x-content-type-options") == "nosniff",
            "{key} can run as a page: {:?}",
            got.headers
        );
        let head = send(s.worker, "HEAD", &at(key), b"", &[]);
        check!(
            head.code == 200 && head.whole && one(&head, "etag") == one(&got, "etag"),
            "HEAD {key}: {} {:?}",
            head.code,
            head.headers
        );
        let read = get(
            s.worker,
            &format!("/worker/r2/read?key={}", escape(key)),
            &[],
        );
        let sum: u64 = data.iter().map(|b| u64::from(*b)).sum();
        check!(
            read.text() == format!("[{},{sum}]", data.len()),
            "read {key}: {}",
            read.text()
        );
    }
    let tag = one(&get(s.worker, &at("images/1.jpg"), &[]), "etag");
    check!(tag.len() > 2 && tag.starts_with('"'), "the tag: {tag}");
    for (held, code) in [
        (tag.clone(), 304),
        (format!("W/{tag}"), 304),
        (format!("\"other\", {tag}"), 304),
        ("*".to_owned(), 304),
        ("\"other\"".to_owned(), 200),
    ] {
        for method in ["GET", "HEAD"] {
            let held = format!("If-None-Match: {held}");
            let r = send(s.worker, method, &at("images/1.jpg"), b"", &[&held]);
            check!(
                r.code == code && r.body.is_empty() == (code == 304 || method == "HEAD"),
                "{method} {held}: {}",
                r.code
            );
            check!(one(&r, "etag") == tag, "{method} {held}: {:?}", r.headers);
        }
    }

    let change = send(
        s.worker,
        "PUT",
        &at("images/1.jpg"),
        b"new",
        &["Content-Type: image/png"],
    );
    let got = get(
        s.worker,
        &at("images/1.jpg"),
        &[&format!("If-None-Match: {tag}")],
    );
    check!(
        change.code == 201 && got.body == b"new" && one(&got, "content-type") == "image/png",
        "an object that was replaced: {} {}",
        got.code,
        got.text()
    );

    let long = "k".repeat(1025);
    for key in ["none", "", &long, "images/", "images/1.jpg/"] {
        for method in ["GET", "HEAD"] {
            let r = send(s.worker, method, &at(key), b"", &[]);
            check!(
                r.code == 404 && no_secret(&r),
                "{method} {key:?}: {}",
                r.code
            );
        }
        let read = get(s.worker, &format!("/worker/r2/read?key={key}"), &[]);
        check!(
            read.text() == "[null,null]",
            "read {key:?}: {}",
            read.text()
        );
    }
    let edge = "k".repeat(1024);
    let kind = "Content-Type: text/plain";
    for (key, headers, code) in [
        (edge.as_str(), &[kind][..], 201),
        (&long, &[kind], 500),
        ("", &[kind], 500),
        ("a", &[], 500),
    ] {
        let r = send(s.worker, "PUT", &at(key), b"x", headers);
        check!(
            r.code == code && no_secret(&r),
            "put to a key of {} bytes with {headers:?}: {} {}",
            key.len(),
            r.code,
            r.text()
        );
    }

    let gone = ["images/1.jpg", "images/1.svg", "none", "", &long];
    let r = send(s.worker, "DELETE", &at(&gone.join(",")), b"", &[]);
    check!(r.code == 204, "delete: {} {}", r.code, r.text());
    for (key, code) in [("images/1.jpg", 404), ("images/1.svg", 404), ("empty", 200)] {
        let r = get(s.worker, &at(key), &[]);
        check!(r.code == code, "{key} after a delete: {}", r.code);
    }
    let many = get(s.worker, "/worker/r2/many", &[]);
    check!(
        many.text() == "true",
        "delete 1,501: {} {}",
        many.code,
        many.text()
    );
    let later = get(s.worker, "/worker/r2/later?key=empty", &[]);
    check!(
        later.text() == "answered" && soon(|| get(s.worker, &at("empty"), &[]).code == 404),
        "a delete after the answer: {}",
        later.text()
    );

    let stored = get(s.worker, "/worker/r2/foreign", &[]);
    check!(
        stored.code == 200,
        "foreign: {} {}",
        stored.code,
        stored.text()
    );
    let bare = get(s.worker, &at("foreign/bare"), &[]);
    check!(
        bare.body == b"bare" && one(&bare, "content-type") == "application/octet-stream",
        "no content type: {:?}",
        bare.headers
    );
    let plain = get(s.worker, "/worker/gzip", &["Accept-Encoding: gzip"]);
    let gzip = get(s.worker, &at("foreign/gzip"), &["Accept-Encoding: gzip"]);
    for (what, r) in [("a handler", &plain), ("R2", &gzip)] {
        check!(
            r.body.len() == 25 && r.body.ends_with(b"\x05\0\0\0"),
            "gzip of {what} is packed once more: {:?} {:?}",
            r.headers,
            r.body
        );
    }
    check!(
        one(&gzip, "content-encoding") == "gzip"
            && one(&gzip, "cache-control") == "max-age=5"
            && one(&gzip, "content-disposition").starts_with("attachment"),
        "the headers it was stored with: {:?}",
        gzip.headers
    );
    let broken = get(s.worker, &at("foreign/broken"), &[]);
    check!(
        broken.code == 500 && !broken.headers.contains_key("x-in") && no_secret(&broken),
        "a content type of two lines: {} {:?}",
        broken.code,
        broken.headers
    );
    let large = get(s.worker, "/worker/r2/read?key=foreign/large", &[]);
    check!(
        large.code == 500,
        "read 32 MiB and 1: {} {}",
        large.code,
        large.text()
    );
    let large = get(s.worker, &at("foreign/large"), &[]);
    check!(
        large.whole && large.body.len() == (32 << 20) + 1,
        "send 32 MiB and 1: {} {}",
        large.code,
        large.body.len()
    );
    let none = get(s.worker, "/worker/r2/none", &[]);
    check!(
        none.code == 500 && no_secret(&none) && !none.text().contains("NO_SUCH"),
        "no bucket: {} {}",
        none.code,
        none.text()
    );
}

fn works_through_queues(s: &Servers) {
    let tasks = br#"[{"name":"one","fails":0},{"name":"two","fails":1},{"name":"three","fails":9},{"name":"four","fails":0}]"#;
    let r = send(s.worker, "POST", "/worker/queue", tasks, &[JSON]);
    check!(r.code == 204, "send: {} {}", r.code, r.text());
    let r = send(s.worker, "POST", "/worker/queue/typed", b"", &[]);
    check!(
        r.code == 204,
        "send what is no task: {} {}",
        r.code,
        r.text()
    );
    let r = get(s.worker, "/worker/queue/edges", &[]);
    check!(
        r.text() == "[[true,false,true,false,false,false,true,false],true]",
        "what a queue takes: {} {}",
        r.code,
        r.text()
    );
    let last = [
        "jobs-one-1",
        "jobs-two-2",
        "jobs-three-3",
        "jobs-four-1",
        "other-namethree,fails9",
        "other-fails9,namethree",
        "other-not a task",
        "other-text-127898",
        "other-null",
        "other-many0",
        "other-many249",
        "other-text-100000",
    ];
    let end = Instant::now() + Duration::from_secs(40);
    let missing = || -> Vec<_> {
        let either = |t: &&&str| {
            t.contains("namethree") && last.iter().any(|o| o.contains("namethree") && noted(s, o))
        };
        last.iter()
            .filter(|t| !noted(s, t))
            .filter(|t| !either(t))
            .collect()
    };
    while !missing().is_empty() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(100));
    }
    std::thread::sleep(Duration::from_secs(2));
    check!(
        missing().is_empty(),
        "messages that never came: {:?}",
        missing()
    );
    let seen = s.seen.lock().unwrap();
    let times = |text: &str| seen.iter().filter(|n| *n == text).count();
    for (text, n) in [
        ("jobs-one-1", 1),
        ("jobs-one-2", 0),
        ("jobs-two-1", 1),
        ("jobs-two-3", 0),
        ("jobs-three-4", 0),
        ("jobs-four-2", 0),
        ("other-never1", 0),
        ("other-text-100000", 5),
    ] {
        check!(times(text) == n, "{text}: {} times, want {n}", times(text));
    }
    let many = (0..250).filter(|i| times(&format!("other-many{i}")) == 1);
    check!(many.count() == 250, "250 messages do not come once each");
    let numbers = seen
        .iter()
        .any(|n| n.contains("9007199254740992,-9007199254740992,1.5"));
    check!(numbers, "numbers at the edge arrive as others");
}

/// One browser in a room of the hub.
struct Socket {
    ws: WebSocket<TcpStream>,
    protocol: Option<String>,
}

impl Socket {
    /// The status of the answer when it is no connection.
    fn open(s: &Servers, query: &str, headers: &[(&'static str, &str)]) -> Result<Self, u16> {
        let url = format!("ws://{}/worker/hub?{query}", s.worker);
        let mut req = url.into_client_request().unwrap();
        for (name, value) in headers {
            req.headers_mut().insert(*name, value.parse().unwrap());
        }
        let stream = TcpStream::connect(s.worker).unwrap();
        let wait = Some(Duration::from_secs(10));
        stream.set_read_timeout(wait).unwrap();
        match tungstenite::client(req, stream) {
            Ok((ws, res)) => Ok(Self {
                ws,
                protocol: res
                    .headers()
                    .get("sec-websocket-protocol")
                    .map(|v| v.to_str().unwrap().to_owned()),
            }),
            Err(tungstenite::HandshakeError::Failure(tungstenite::Error::Http(res))) => {
                Err(res.status().as_u16())
            }
            Err(err) => panic!("handshake: {err}"),
        }
    }

    fn join(s: &Servers, query: &str) -> Self {
        Self::open(s, query, &[]).unwrap_or_else(|code| panic!("{query}: {code}"))
    }

    fn say(&mut self, message: Message) {
        self.ws.send(message).unwrap();
    }

    /// The next message, or `closed <code> <reason>`.
    fn next(&mut self) -> String {
        match self.ws.read() {
            Ok(Message::Text(text)) => text.to_string(),
            Ok(Message::Close(Some(frame))) => {
                format!("closed {} {}", u16::from(frame.code), frame.reason)
            }
            other => format!("{other:?}"),
        }
    }
}

/// What the hub counts for a request of its routes.
fn hub(s: &Servers, method: &str, query: &str, body: &str) -> String {
    let target = format!("/worker/hub?{query}");
    let r = send(s.worker, method, &target, body.as_bytes(), &[JSON]);
    format!("{} {}", r.code, r.text())
}

fn connects_browsers(s: &Servers) {
    let own = format!("http://{}", s.worker);
    for (query, origin, want) in [
        ("room=o", own.as_str(), 0),
        ("room=o", "https://evil.test", 403),
        ("room=o", "null", 403),
        ("room=o&origins=https://a.test", "https://A.test", 0),
        ("room=o&origins=https://a.test", own.as_str(), 403),
        ("room=o&origins=https://a.test", "https://a.test.evil", 403),
        ("room=o&origins=*", "https://evil.test", 0),
        ("room=o&binding=NO_SUCH_BINDING", own.as_str(), 500),
        ("room=o&tags=1,2,3,4,5,6,7,8,9,10,11", own.as_str(), 500),
        ("room=o&tags=1,2,3,4,5,6,7,8,9,10", own.as_str(), 0),
    ] {
        let got = Socket::open(s, query, &[("origin", origin)]).err();
        check!(
            got.unwrap_or(0) == want,
            "a page of {origin} with {query}: {got:?}, want {want}"
        );
    }
    for headers in [&[][..], &["Upgrade: h2c", "Connection: Upgrade"]] {
        let r = get(s.worker, "/worker/hub?room=o", headers);
        check!(r.code == 426, "no WebSocket: {} {}", r.code, r.text());
    }
    let long = format!("room=o&tags={}", "x".repeat(256));
    check!(Socket::open(s, &long, &[]).is_ok(), "a tag of 256");
    check!(
        Socket::open(s, &format!("{long}x"), &[]).err() == Some(500),
        "a tag of 257"
    );
    for (offered, want) in [("staff", Some("staff")), ("staff, token", Some("staff"))] {
        let headers = [("sec-websocket-protocol", offered)];
        let got = Socket::open(s, "room=o", &headers).map(|w| w.protocol);
        check!(got == Ok(want.map(str::to_owned)), "{offered}: {got:?}");
    }

    let mut kitchen = Socket::join(s, "room=shop&tags=kitchen,menu,menu");
    let mut staff = Socket::join(s, "room=shop&tags=staff,menu");
    let mut guest = Socket::join(
        s,
        "room=shop&tags=%E0%B9%82%E0%B8%95%E0%B9%8A%E0%B8%B0%25%26",
    );
    let mut plain = Socket::join(s, "room=shop");
    let mut elsewhere = Socket::join(s, "room=other&tags=staff");
    check!(plain.protocol.is_none(), "a protocol nobody offered");
    for (query, body, want) in [
        ("room=shop&tags=kitchen", "1", "200 1"),
        ("room=shop&tags=menu,staff,kitchen", "2", "200 2"),
        ("room=shop&tags=nobody", "3", "200 0"),
        ("room=shop&tags=", "4", "200 0"),
        (
            "room=shop&tags=%E0%B9%82%E0%B8%95%E0%B9%8A%E0%B8%B0%25%26",
            "5",
            "200 1",
        ),
        ("room=shop", r#"{"all":"ทุกคน"}"#, "200 4"),
        ("room=empty", "6", "200 0"),
        ("room=other", "7", "200 1"),
    ] {
        let got = hub(s, "POST", query, body);
        check!(got == want, "send to {query}: {got}, want {want}");
    }
    let all = r#"{"all":"ทุกคน"}"#;
    for (who, socket, want) in [
        ("kitchen", &mut kitchen, &["1", "2", all][..]),
        ("staff", &mut staff, &["2", all]),
        ("guest", &mut guest, &["5", all]),
        ("plain", &mut plain, &[all]),
        ("elsewhere", &mut elsewhere, &["7"]),
    ] {
        for want in want {
            let got = socket.next();
            check!(got == *want, "{who} gets {got}, want {want}");
        }
    }

    plain.say(Message::text("hello"));
    plain.say(Message::binary(vec![0_u8; 200_000]));
    plain.say(Message::text("ping"));
    check!(plain.next() == "pong", "no pong");
    let large = format!("\"{}\"", "z".repeat(60_000));
    check!(
        hub(s, "POST", "room=shop", &large) == "200 4",
        "a large message"
    );
    for socket in [&mut kitchen, &mut staff, &mut guest, &mut plain] {
        check!(socket.next() == large, "a large message arrives changed");
    }

    let got = hub(s, "DELETE", "room=shop&tags=kitchen,staff", "");
    check!(got == "200 2", "disconnect: {got}");
    for socket in [&mut kitchen, &mut staff] {
        let got = socket.next();
        check!(got == "closed 4001 disconnected", "disconnected: {got}");
    }
    let _ = plain.ws.close(None);
    let got = plain.next();
    check!(got.starts_with("closed 1000"), "a browser leaves: {got}");
    let left = || hub(s, "POST", "room=shop", "8") == "200 1";
    check!(soon(left), "closed connections are still counted");

    let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
    let mut over = Socket::join(s, &format!("room=time&tags=u&until={}", now - 1));
    let mut later = Socket::join(s, &format!("room=time&tags=u&until={}", now + 600));
    let got = hub(s, "POST", "room=time&tags=u", "9");
    check!(got == "200 1", "one of two has expired: {got}");
    let got = [over.next(), later.next()];
    check!(got == ["closed 4001 expired", "9"], "expiry: {got:?}");
}

/// Cloudflare takes the room out of memory after some ten seconds without work.
fn wakes_a_sleeping_room(s: &Servers, sleeper: &mut Socket, since: Instant) {
    std::thread::sleep(Duration::from_secs(12).saturating_sub(since.elapsed()));
    sleeper.say(Message::text("ping"));
    check!(sleeper.next() == "pong", "no pong of a sleeping room");
    let got = hub(s, "POST", "room=sleep&tags=late", "1");
    check!(got == "200 1", "a room that slept: {got}");
    let got = sleeper.next();
    check!(got == "1", "a connection of a room that slept: {got}");
}

fn pushes(s: &Servers) {
    let browser = push::Browser::new();
    let service = format!("http://{}", s.upstream);
    let take = || -> Vec<serde_json::Value> {
        let mut seen = s.seen.lock().unwrap();
        let all = seen.iter().filter_map(|n| n.strip_prefix("push "));
        let all = all.map(|n| serde_json::from_str(n).unwrap()).collect();
        seen.retain(|n| !n.starts_with("push "));
        all
    };
    for (name, addr) in [("server", s.native), ("worker", s.worker)] {
        let push = |endpoint: &str, more: serde_json::Value| {
            let mut push = serde_json::json!({ "to": browser.subscription(endpoint), "body": "" });
            for (key, value) in more.as_object().unwrap() {
                push[key] = value.clone();
            }
            let r = send(addr, "POST", "/push", push.to_string().as_bytes(), &[JSON]);
            format!("{} {}", r.code, r.text())
        };
        let largest = "ก".repeat(1331);
        for body in ["", r#"{"title":"ออเดอร์ใหม่"}"#, &largest] {
            let more = serde_json::json!({ "body": body, "ttl": 300, "topic": "ticket-1_A" });
            let said = push(&format!("{service}/push/201"), more);
            check!(said == "200 sent", "{name}: push: {said}");
            for p in take() {
                let data: Vec<u8> = serde_json::from_value(p["body"].clone()).unwrap();
                let text = browser.open(&data);
                check!(text.as_deref() == Ok(body), "{name}: reads {text:?}");
                let h = &p["headers"];
                let rest = [&h[1], &h[2], &h[3], &h[4]];
                check!(
                    rest == ["300", "high", "ticket-1_A", "aes128gcm"],
                    "{name}: {h}"
                );
                let claims = push::claims(h[0].as_str().unwrap()).unwrap_or_default();
                let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
                let left = claims["exp"].as_u64().unwrap_or(0).saturating_sub(now);
                check!(
                    claims["aud"] == service.as_str()
                        && claims["sub"] == "mailto:admin@example.com"
                        && (3600..=86_400).contains(&left),
                    "{name}: claims {claims}"
                );
            }
        }
        for (code, want) in [
            (404, "gone"),
            (410, "gone"),
            (302, "refused 302 said"),
            (429, "refused 429 said"),
            (500, "refused 500 said"),
        ] {
            let said = push(&format!("{service}/push/{code}"), serde_json::json!({}));
            check!(said == format!("200 {want}"), "{name}: {code}: {said}");
        }
        let refused = take().len();
        check!(refused == 5, "{name}: {refused} requests for 5 messages");
        for endpoint in [
            "http://push.example.com/a",
            "https://10.0.0.1/",
            "https://169.254.169.254/latest",
            "http://user@127.0.0.1/",
        ] {
            let said = push(endpoint, serde_json::json!({}));
            check!(said.starts_with("200 error"), "{name}: {endpoint}: {said}");
        }
        for more in [
            serde_json::json!({ "body": "x".repeat(3994) }),
            serde_json::json!({ "topic": "a b" }),
            serde_json::json!({ "topic": "" }),
        ] {
            let said = push(&format!("{service}/push/201"), more);
            check!(said.starts_with("200 error"), "{name}: {said}");
        }
        check!(take().is_empty(), "{name}: what is refused was sent");
        let began = Instant::now();
        push(
            &format!("{service}/push/201"),
            serde_json::json!({ "times": 50 }),
        );
        println!("{name}: 50 messages in {:?}", began.elapsed());
        check!(take().len() == 50, "{name}: not 50 messages");
    }
}

fn checks_public_keys(s: &Servers) {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/jwt/vectors.json")).unwrap();
    let from = escape(&format!("http://{}/jwks.json", s.upstream));
    let fetch = |token: &str| format!("/keyset?from={from}&token={token}");
    let tokens = |of: &str| -> Vec<String> {
        let all = v[of].as_object().unwrap().values();
        all.map(|t| t.as_str().unwrap().to_owned()).collect()
    };
    std::thread::scope(|t| {
        for token in tokens("tokens") {
            t.spawn(move || {
                let r = get(s.worker, &fetch(&token), &[]);
                check!(r.text() == "ichi", "key set: {} {}", r.code, r.text());
            });
        }
    });
    let mut wrong = tokens("refused");
    for token in tokens("tokens") {
        let auth = format!("Authorization: Bearer {token}");
        let r = get(s.worker, "/signed", &[&auth]);
        check!(r.text() == "let in", "public key: {} {}", r.code, r.text());
        same(s, "GET", "/signed", b"", &[&auth]);
        same(s, "GET", &fetch(&token), b"", &[]);
        let (signed, signature) = token.rsplit_once('.').unwrap();
        let first = if signature.starts_with('B') { "C" } else { "B" };
        wrong.push(format!("{signed}.{first}{}", &signature[1..]));
        wrong.push(format!("{signed}."));
    }
    for token in wrong {
        let auth = format!("Authorization: Bearer {token}");
        let r = get(s.worker, "/signed", &[&auth]);
        check!(r.code == 401, "a wrong token: {} {token}", r.code);
        same(s, "GET", "/signed", b"", &[&auth]);
    }
    let r = get(
        s.worker,
        &fetch(v["refused"]["unknown kid"].as_str().unwrap()),
        &[],
    );
    check!(r.code == 401, "an unknown key: {}", r.code);
    let n = get(s.upstream, "/jwks-fetched", &[]);
    check!(
        n.text() == "2",
        "the key set was fetched {} times",
        n.text()
    );
}

fn hashes_passwords(s: &Servers) {
    let r = get(s.worker, "/worker/password", &[]);
    let want = concat!(
        "[true,false,false,false,false,true,true,",
        r#""55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"]"#
    );
    check!(r.text() == want, "pbkdf2: {} {}", r.code, r.text());
}

fn logs_what_went_wrong() {
    let log = std::fs::read_to_string(LOG).unwrap_or_default();
    check!(
        log.contains("goichi: handler error: 500 Internal Server Error: kept-from-clients"),
        "the log does not name the error of a handler"
    );
    check!(
        log.contains("[goichi] GET"),
        "the log has no line of Logger"
    );
}

fn answers(addr: SocketAddr) -> bool {
    let raw = b"GET / HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n";
    send_raw(addr, raw, false).is_ok_and(|r| r.code == 200 && r.body == b"home")
}

fn build() {
    let program = if cfg!(windows) {
        "worker-build.exe"
    } else {
        "worker-build"
    };
    let ok = Command::new(program)
        .arg("--release")
        .status()
        .expect("worker-build is on the PATH");
    assert!(ok.success(), "worker-build failed");
}

fn wrangler(port: u16, upstream: SocketAddr) -> Child {
    let log = std::fs::File::create(LOG).unwrap();
    let _ = std::fs::remove_dir_all(STATE);
    Command::new("node")
        .args(["node_modules/wrangler/bin/wrangler.js", "dev", "--local"])
        .args(["--ip", "127.0.0.1", "--port", &port.to_string()])
        .args(["--persist-to", STATE])
        .args(["--var", &format!("UPSTREAM:http://{upstream}")])
        .args([
            "--inspector-port",
            "0",
            "--show-interactive-dev-session=false",
        ])
        .envs([("WRANGLER_SEND_METRICS", "false"), ("CI", "1")])
        .stdin(Stdio::null())
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .expect("node is on the PATH")
}

fn stop(child: &mut Child) {
    let pid = child.id().to_string();
    let _ = if cfg!(windows) {
        Command::new("taskkill")
            .args(["/T", "/F", "/PID", &pid])
            .output()
    } else {
        Command::new("kill").args(["-INT", &pid]).output()
    };
    let _ = child.wait();
}

fn main() {
    if !Path::new("node_modules/wrangler").exists() {
        assert!(
            std::env::var_os("CI").is_none(),
            "wrangler is not installed"
        );
        println!("skipped: run npm ci --ignore-scripts here first");
        return;
    }
    build();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let listener = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let native = listener.local_addr().unwrap();
    rt.spawn(worker_test::app().serve(listener));
    let listener = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let upstream = listener.local_addr().unwrap();
    let seen = Seen::default();
    rt.spawn(worker_test::upstream(seen.clone()).serve(listener));
    let worker = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let mut child = wrangler(worker.port(), upstream);
    let end = Instant::now() + Duration::from_secs(90);
    while !answers(worker) && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(200));
    }
    let servers = Servers {
        native,
        worker,
        upstream,
        seen,
    };
    if answers(worker) {
        let mut sleeper = Socket::join(&servers, "room=sleep&tags=late");
        let since = Instant::now();
        answers_as_a_server(&servers);
        believes_the_runtime_only(&servers);
        keeps_state(&servers);
        keeps_clients_apart(&servers);
        streams(&servers);
        limits_a_body_of_unknown_length(&servers);
        queries_d1(&servers);
        calls_other_servers(&servers);
        works_after_the_answer(&servers);
        runs_on_a_schedule(&servers);
        limits_with_a_binding(&servers);
        serves_assets(&servers);
        guards_assets(&servers);
        waits_for_slow_bodies(&servers);
        fetches_keys_for_a_client_that_left(&servers);
        keeps_files_in_r2(&servers);
        works_through_queues(&servers);
        connects_browsers(&servers);
        pushes(&servers);
        wakes_a_sleeping_room(&servers, &mut sleeper, since);
        hashes_passwords(&servers);
        checks_public_keys(&servers);
        survives_a_panic(&servers);
        logs_what_went_wrong();
    } else {
        check!(false, "the Worker does not answer");
    }
    stop(&mut child);
    let failed = FAILED.load(Ordering::Relaxed);
    if failed > 0 {
        println!("{failed} checks failed; the log of the Worker is {LOG}");
        std::process::exit(1);
    }
    println!("the Worker answers as a server does");
}
