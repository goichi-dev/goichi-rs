mod common;

use std::net::SocketAddr;

use common::send;
use goichi::middleware::{Cache, Compress, Idempotency};
use goichi::session::{self, MemoryStore, Sessions};
use goichi::{App, Context};
use http::HeaderValue;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const KEPT: [(&str, &str); 3] = [
    ("content-disposition", "attachment; filename=\"a.html\""),
    ("content-security-policy", "sandbox"),
    ("content-language", "th"),
];

async fn upload(c: Context) -> goichi::Result<goichi::Response> {
    let mut res = c.text("<script>alert(1)</script>")?;
    for (name, value) in KEPT {
        res.headers_mut()
            .insert(name, HeaderValue::from_static(value));
    }
    res.headers_mut()
        .insert("x-other", HeaderValue::from_static("1"));
    Ok(res)
}

#[tokio::test]
async fn an_answer_given_again_keeps_what_says_how_to_read_it() {
    let mut app = App::new();
    app.get("/cache", upload).wrap(Cache::new());
    app.post("/once", upload).wrap(Idempotency::new());
    let addr = common::start(app).await;
    for (method, path, again) in [
        ("GET", "/cache", ("x-cache", "HIT")),
        ("POST", "/once", ("idempotent-replayed", "true")),
    ] {
        let key = [("Idempotency-Key", "k1")];
        send(addr, method, path, &key).await;
        let r = send(addr, method, path, &key).await;
        assert_eq!(r.header(again.0), Some(again.1), "{path}");
        assert_eq!(r.header("x-other"), None, "{path}");
        for (name, value) in KEPT {
            assert_eq!(r.header(name), Some(value), "{path} {name}");
        }
    }
}

#[tokio::test]
async fn a_replay_of_a_compressed_answer_says_so() {
    let mut app = App::new();
    app.post(
        "/",
        |c: Context| async move { c.text("goichi ".repeat(2000)) },
    )
    .wrap(Idempotency::new())
    .wrap(Compress::default());
    let addr = common::start(app).await;
    let headers = [("Idempotency-Key", "k1"), ("Accept-Encoding", "gzip")];
    let (first, body) = raw(addr, &headers).await;
    let (again, same) = raw(addr, &headers).await;
    assert!(first.contains("content-encoding: gzip"), "{first}");
    assert!(again.contains("idempotent-replayed: true"), "{again}");
    assert!(again.contains("content-encoding: gzip"), "{again}");
    assert_eq!(body, same);
}

async fn raw(addr: SocketAddr, headers: &[(&str, &str)]) -> (String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = "POST / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n".to_owned();
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut all = Vec::new();
    stream.read_to_end(&mut all).await.unwrap();
    let end = all.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    (
        String::from_utf8_lossy(&all[..end]).to_ascii_lowercase(),
        all[end + 4..].to_vec(),
    )
}

#[tokio::test]
async fn the_answer_that_starts_a_session_is_not_kept_for_others() {
    let mut app = App::new();
    app.wrap(Sessions::new(MemoryStore::new()));
    app.get("/cart", |c: Context| async move {
        let s = session::get(&c);
        s.set("cart", "7")?;
        c.text("cart of the first visitor")
    })
    .wrap(Cache::new());
    app.get(
        "/plain",
        |c: Context| async move { c.text("the same for all") },
    )
    .wrap(Cache::new());
    let addr = common::start(app).await;
    let first = send(addr, "GET", "/cart", &[]).await;
    assert!(first.header("set-cookie").is_some());
    let second = send(addr, "GET", "/cart", &[]).await;
    assert_eq!(second.header("x-cache"), Some("MISS"));
    assert!(second.header("set-cookie").is_some());

    send(addr, "GET", "/plain", &[]).await;
    let plain = send(addr, "GET", "/plain", &[]).await;
    assert_eq!(plain.header("x-cache"), Some("HIT"));
}
