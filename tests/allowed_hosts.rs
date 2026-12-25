//! `AllowedHosts` lets in the app's own names and nothing that looks like one.

mod common;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use goichi::App;
use goichi::middleware::AllowedHosts;
use goichi::ws::WebSocket;
use http_body_util::Empty;
use hyper::body::Bytes;
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn exchange(addr: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    let mut chunk = [0; 4096];
    let read = async {
        while let Ok(n @ 1..) = stream.read(&mut chunk).await {
            raw.extend_from_slice(&chunk[..n]);
            if raw.starts_with(b"HTTP/1.1 101") || raw.ends_with(b"}") {
                break;
            }
        }
    };
    let _ = tokio::time::timeout(Duration::from_secs(5), read).await;
    String::from_utf8_lossy(&raw).into_owned()
}

async fn get(addr: SocketAddr, target: &str, headers: &str) -> String {
    exchange(
        addr,
        &format!("GET {target} HTTP/1.1\r\n{headers}Connection: close\r\n\r\n"),
    )
    .await
}

fn reached(answer: &str) -> bool {
    answer.starts_with("HTTP/1.1 200") && answer.ends_with("reached")
}

async fn guarded(hosts: AllowedHosts) -> SocketAddr {
    let mut app = App::new();
    app.wrap(hosts);
    app.get("/", |c: goichi::Context| async move { c.text("reached") });
    app.get(
        "/healthz",
        |c: goichi::Context| async move { c.text("reached") },
    );
    app.get("/healthz/more", |c: goichi::Context| async move {
        c.text("reached")
    });
    app.get("/names", |c: goichi::Context| async move {
        c.text(format!("{:?} {}", c.header("host"), c.uri()))
    });
    common::start(app).await
}

#[tokio::test]
async fn only_own_names_are_let_in() {
    let asked = Arc::new(Mutex::new(Vec::new()));
    let seen = asked.clone();
    let hosts = [
        "App.example",
        "*.tenant.example",
        "203.0.113.5",
        "::1",
        "[2001:DB8:0::5]",
    ];
    let addr = guarded(AllowedHosts::new(hosts).or(move |host| {
        seen.lock().unwrap().push(host.to_owned());
        host == "customer.example"
    }))
    .await;

    for host in [
        "app.example",
        "APP.Example",
        "app.example:8080",
        "app.example.",
        "app.example.:443",
        "a.tenant.example",
        "a.b.tenant.example:1",
        "203.0.113.5",
        "203.0.113.5:80",
        "[::1]",
        "[::01]:8080",
        "[0:0:0:0:0:0:0:1]",
        "[2001:db8::5]",
        "customer.example",
        "CUSTOMER.example:9",
    ] {
        let answer = get(addr, "/", &format!("Host: {host}\r\n")).await;
        assert!(reached(&answer), "{host} is refused: {answer}");
    }
    for host in [
        "evil.example",
        "app.example.evil.example",
        "evilapp.example",
        "tenant.example",
        "eviltenant.example",
        ".tenant.example",
        "a..tenant.example",
        "evil.example#.tenant.example",
        "evil.example/.tenant.example",
        "evil.example?.tenant.example",
        "evil.example\\.tenant.example",
        "evil.example@a.tenant.example",
        "a.tenant.example@evil.example",
        "evil.example:80.tenant.example",
        "evil.example, a.tenant.example",
        "a%2etenant.example",
        "a.tenant.example%00",
        "app.example:80:80",
        "app.example:x",
        "app.example:-1",
        "app.example:123456",
        "app.example..",
        "b\u{fc}cher.tenant.example",
        "[::2]",
        "[::1",
        "[::1]x",
        "[::1%25eth0]",
        "[app.example]",
        "[203.0.113.5]",
        "::1",
        "::1:80",
        "203.0.113.50",
        "3405803781",
        "",
        "localhost",
        "127.0.0.1",
    ] {
        let answer = get(addr, "/", &format!("Host: {host}\r\n")).await;
        assert!(!reached(&answer), "{host} is let in");
    }

    let refusal = get(addr, "/", "Host: evil.example\r\n").await;
    assert!(refusal.starts_with("HTTP/1.1 403"), "{refusal}");
    assert!(
        refusal.ends_with(r#"{"error":"host not allowed"}"#),
        "{refusal}"
    );
    assert!(!reached(&get(addr, "/", "").await), "no Host is let in");
    for host in asked.lock().unwrap().iter() {
        let ip = host.parse::<std::net::Ipv6Addr>().is_ok();
        let name = host
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_'));
        assert!(ip || name && !host.ends_with('.'), "asked about {host}");
    }
}

#[tokio::test]
async fn the_host_in_the_request_line_counts() {
    let addr = guarded(AllowedHosts::new(["app.example"])).await;
    let own = "Host: app.example\r\n";
    let evil = "Host: evil.example\r\n";
    assert!(!reached(&get(addr, "http://evil.example/", own).await));
    assert!(!reached(
        &get(addr, "http://app.example@evil.example/", own).await
    ));
    assert!(reached(&get(addr, "http://app.example/", own).await));
    assert!(!reached(&get(addr, "/", &format!("{own}{evil}")).await));
    assert!(!reached(&get(addr, "/", &format!("{evil}{own}")).await));
    let names = get(addr, "http://app.example/names", evil).await;
    assert!(names.contains("app.example"), "{names}");
    assert!(!names.contains("evil"), "{names}");
}

#[tokio::test]
async fn the_authority_of_http2_is_checked() {
    let addr = guarded(AllowedHosts::new(["app.example"])).await;
    let io = TokioIo::new(TcpStream::connect(addr).await.unwrap());
    let (mut client, conn) = http2::handshake(TokioExecutor::new(), io).await.unwrap();
    tokio::spawn(conn);
    for (authority, host, want) in [
        ("app.example", None, 200),
        ("app.example:8080", None, 200),
        ("evil.example", None, 403),
        ("evil.example", Some("app.example"), 403),
    ] {
        let mut req = hyper::Request::get(format!("http://{authority}/"));
        if let Some(host) = host {
            req = req.header("host", host);
        }
        let req = req.body(Empty::<Bytes>::new()).unwrap();
        let status = client.send_request(req).await.unwrap().status();
        assert_eq!(status, want, "{authority} with Host {host:?}");
    }
}

#[tokio::test]
async fn skipped_paths_are_open_and_no_others() {
    let addr = guarded(AllowedHosts::new(["app.example"]).skip_paths(["/healthz"])).await;
    for (path, open) in [
        ("/healthz", true),
        ("/healthz?a=1", true),
        ("/healthz/more", false),
        ("/healthz/../", false),
        ("/?/healthz", false),
    ] {
        let answer = get(addr, path, "Host: evil.example\r\n").await;
        assert_eq!(reached(&answer), open, "{path}: {answer}");
    }
}

#[tokio::test]
async fn hosts_can_come_from_a_check_alone() {
    let addr = guarded(AllowedHosts::check(|host| host == "customer.example")).await;
    assert!(reached(
        &get(addr, "/", "Host: Customer.example:1\r\n").await
    ));
    assert!(!reached(&get(addr, "/", "Host: evil.example\r\n").await));
}

#[test]
fn entries_no_request_could_match_panic() {
    for host in [
        "",
        "*",
        "*.",
        "*.*.example",
        "a.*.example",
        ".example",
        "https://app.example",
        "app.example:443",
        "app.example/",
        "[::1]:80",
        "[::1",
        "::1%eth0",
        "*.::1",
        "b\u{fc}cher.example",
        " app.example",
    ] {
        let made = std::panic::catch_unwind(|| AllowedHosts::new([host]));
        assert!(made.is_err(), "{host:?} is taken");
    }
    assert!(std::panic::catch_unwind(|| AllowedHosts::new([""; 0])).is_err());
}

/// What a browser sends for a site that gave its own name the address of the
/// app: to the origin check of WebSockets that is the same host.
#[tokio::test]
async fn a_rebound_name_reaches_nothing() {
    for guard in [false, true] {
        let mut app = App::new();
        if guard {
            app.wrap(AllowedHosts::new(["app.example"]));
        }
        app.get(
            "/read",
            |c: goichi::Context| async move { c.text("private") },
        );
        app.ws("/ws", |_: goichi::Context, mut ws: WebSocket| async move {
            let _ = ws.send("private").await;
        });
        let addr = common::start(app).await;
        let port = addr.port();
        let upgrade = "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
        for (path, rest, open) in [
            ("/read", "Connection: close\r\n", "200"),
            ("/ws", upgrade, "101"),
        ] {
            for (host, let_in) in [("evil.example", !guard), ("app.example", true)] {
                let answer = exchange(
                    addr,
                    &format!("GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nOrigin: http://{host}:{port}\r\n{rest}\r\n"),
                )
                .await;
                let want = if let_in { open } else { "403" };
                assert!(
                    answer.starts_with(&format!("HTTP/1.1 {want}")),
                    "guard {guard}, {host}{path}: {answer}"
                );
                assert!(let_in || !answer.contains("private"), "{answer}");
            }
        }
    }
}
