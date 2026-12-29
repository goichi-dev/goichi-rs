//! A request names one host, whichever place middleware and handlers read.

mod common;

use std::net::SocketAddr;

use goichi::middleware::Cache;
use goichi::{App, Context, Response, Result};
use http_body_util::{BodyExt, Empty};
use hyper::body::Bytes;
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn links(c: Context) -> Result<Response> {
    let target = c.uri().authority().map(|a| a.host().to_owned());
    let header = c.header("host").map(str::to_owned);
    c.text(format!(
        "{} {}",
        target.is_none_or(|t| Some(t) == header),
        header.unwrap_or_default()
    ))
}

async fn app() -> SocketAddr {
    let mut app = App::new();
    app.wrap(Cache::new());
    app.get("/", links);
    common::start(app).await
}

async fn get(addr: SocketAddr, target: &str, hosts: &[&str]) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!("GET {target} HTTP/1.1\r\nConnection: close\r\n");
    for host in hosts {
        req.push_str(&format!("Host: {host}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await.unwrap();
    raw
}

#[tokio::test]
async fn the_target_wins_over_the_host_header() {
    let addr = app().await;
    let attack = get(addr, "http://evil/", &["victim"]).await;
    assert!(attack.ends_with("true evil"), "{attack}");
    let attack = get(addr, "http://user@evil/", &["victim"]).await;
    assert!(attack.ends_with("true evil"), "{attack}");
    let victim = get(addr, "/", &["victim"]).await;
    assert!(victim.contains("x-cache: MISS"), "{victim}");
    assert!(victim.ends_with("true victim"), "{victim}");
}

#[tokio::test]
async fn two_host_headers_are_refused() {
    let addr = app().await;
    let raw = get(addr, "/", &["victim", "evil"]).await;
    assert!(raw.starts_with("HTTP/1.1 400"), "{raw}");
    assert!(raw.contains("x-content-type-options"), "{raw}");
}

/// A `%` alone grows to `%25`, which can make a target longer than one may be. Middleware must
/// not see it as it came then: it would read another path than the proxy or handler behind it.
#[tokio::test]
async fn a_path_that_cannot_be_normalized_is_refused() {
    let mut app = App::new();
    app.wrap(|c: Context, next: goichi::Next| async move {
        if c.path().starts_with("/admin") {
            return Err(goichi::Error::new(hyper::StatusCode::FORBIDDEN, "no"));
        }
        Ok(next.run(c).await)
    });
    app.get(
        "/*path",
        |c: Context| async move { c.text(c.path().to_owned()) },
    );
    let addr = common::start(app).await;
    for path in ["/public/../admin/users/", "/%61dmin/users/", "//admin/"] {
        let short = get(addr, &format!("{path}%%%"), &["app"]).await;
        assert!(short.starts_with("HTTP/1.1 403"), "{path}");
        for len in 65_440..65_460 {
            let mut target = format!("{path}{}?", "%".repeat(40));
            target.push_str(&"q".repeat(len - target.len()));
            let raw = get(addr, &target, &["app"]).await;
            let status = raw.get(9..12).unwrap_or_default();
            assert!(["403", "414"].contains(&status), "{path} {len}: {status}");
        }
        let mut target = format!("{path}{}?", "%".repeat(40));
        target.push_str(&"q".repeat(65_490 - target.len()));
        let raw = get(addr, &target, &["app"]).await;
        assert!(raw.starts_with("HTTP/1.1 414"), "{path} {:.60}", raw);
    }
}

#[tokio::test]
async fn the_authority_wins_over_http2() {
    let addr = app().await;
    let io = TokioIo::new(TcpStream::connect(addr).await.unwrap());
    let (mut client, conn) = http2::handshake(TokioExecutor::new(), io).await.unwrap();
    tokio::spawn(conn);
    let req = hyper::Request::get("http://evil/")
        .header("host", "victim")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let res = client.send_request(req).await.unwrap();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body, "true evil");
    let victim = get(addr, "/", &["victim"]).await;
    assert!(victim.contains("x-cache: MISS"), "{victim}");
}
