//! Sends the same requests to goichi on a port and to goichi in a Worker, which
//! `wrangler dev` runs on this machine. Needs `npm ci --ignore-scripts` here and
//! `worker-build` on the PATH.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use worker_test::{BIG, MAX_BODY, SECRET};

const LOG: &str = "build/wrangler.log";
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
    ];
    for (target, headers) in gets {
        same(s, "GET", target, b"", headers);
    }
    same(s, "HEAD", "/", b"", &[]);
    same(s, "HEAD", "/big", b"", &[]);
    same(s, "DELETE", "/", b"", &[]);
    same(s, "OPTIONS", "/order", b"", &[]);
    let preflight = [
        "Origin: https://site.test",
        "Access-Control-Request-Method: GET",
    ];
    same(s, "OPTIONS", "/cors", b"", &preflight);
    same(s, "OPTIONS", "/admin/data", b"", &preflight);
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
        env.text() == r#"{"known":true,"unknown":true}"#,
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

fn wrangler(port: u16) -> Child {
    let log = std::fs::File::create(LOG).unwrap();
    Command::new("node")
        .args(["node_modules/wrangler/bin/wrangler.js", "dev", "--local"])
        .args(["--ip", "127.0.0.1", "--port", &port.to_string()])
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
    let worker = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let mut child = wrangler(worker.port());
    let end = Instant::now() + Duration::from_secs(90);
    while !answers(worker) && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(200));
    }
    let servers = Servers { native, worker };
    if answers(worker) {
        answers_as_a_server(&servers);
        believes_the_runtime_only(&servers);
        keeps_state(&servers);
        keeps_clients_apart(&servers);
        streams(&servers);
        limits_a_body_of_unknown_length(&servers);
        queries_d1(&servers);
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
