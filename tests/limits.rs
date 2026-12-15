mod common;

use std::io::Read;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::{send, start};
use futures_util::{SinkExt, StreamExt};
use goichi::middleware::{Compress, RateLimit, Timeout};
use goichi::sse::SseEvent;
use goichi::ws::{Message, WebSocket};
use goichi::{App, Context, StatusCode};
use http::Request;
use http_body_util::Empty;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::connect_async;

fn req(method: &str, path: &str, headers: &[(&str, &str)]) -> Request<Empty<Bytes>> {
    let mut req = Request::builder().method(method).uri(path);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    req.body(Empty::new()).unwrap()
}

fn get(path: &str, headers: &[(&str, &str)]) -> Request<Empty<Bytes>> {
    req("GET", path, headers)
}

fn big_json() -> String {
    let items: Vec<_> = (0..200)
        .map(|i| serde_json::json!({ "id": i, "name": format!("item number {i}") }))
        .collect();
    serde_json::to_string(&items).unwrap()
}

fn gunzip(data: &[u8]) -> String {
    let mut out = String::new();
    flate2::read::GzDecoder::new(data)
        .read_to_string(&mut out)
        .unwrap();
    out
}

fn header<'a>(res: &'a http::Response<Bytes>, name: &str) -> Option<&'a str> {
    res.headers().get(name).map(|v| v.to_str().unwrap())
}

#[tokio::test]
async fn rate_limit_answers_429_with_retry_after() {
    let mut app = App::new();
    app.wrap(RateLimit::new(2, Duration::from_secs(60)));
    app.get("/", |c: Context| async move { c.text("ok") });

    for _ in 0..2 {
        let res = app.test(get("/", &[])).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }
    let res = app.test(get("/", &[])).await.unwrap();
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(res.body(), r#"{"error":"too many requests, slow down"}"#);
    assert_eq!(header(&res, "retry-after"), Some("30"));
    assert_eq!(header(&res, "x-content-type-options"), Some("nosniff"));
}

#[tokio::test]
async fn spoofed_forwarding_headers_do_not_change_the_key() {
    let mut app = App::new();
    app.wrap(RateLimit::new(1, Duration::from_secs(60)));
    app.get("/", |c: Context| async move { c.text("ok") });
    let addr = start(app).await;

    assert_eq!(send(addr, "GET", "/", &[]).await.status, 200);
    for n in 0..20 {
        let fake = format!("203.0.113.{n}");
        let v6 = format!("2001:db8::{n}");
        let headers = [
            ("X-Forwarded-For", fake.as_str()),
            ("X-Real-IP", v6.as_str()),
            ("Forwarded", "for=198.51.100.1"),
            ("CF-Connecting-IP", fake.as_str()),
        ];
        let res = send(addr, "GET", "/", &headers).await;
        assert_eq!(res.status, 429, "spoof {n} escaped the limit");
        assert!(res.header("retry-after").is_some());
    }
}

#[tokio::test]
async fn trusted_proxy_uses_the_rightmost_untrusted_hop() {
    let mut app = App::new();
    app.wrap(RateLimit::new(1, Duration::from_secs(60)).trusted_proxies(["192.0.2.0/24"]));
    app.get("/", |c: Context| async move { c.text("ok") });

    let a = [("x-forwarded-for", "6.6.6.6, 198.51.100.1")];
    let b = [("x-forwarded-for", "6.6.6.7, 198.51.100.2")];
    let spoof = [("x-forwarded-for", "1.1.1.1, 198.51.100.1")];
    assert_eq!(app.test(get("/", &a)).await.unwrap().status(), 200);
    assert_eq!(app.test(get("/", &b)).await.unwrap().status(), 200);
    assert_eq!(app.test(get("/", &spoof)).await.unwrap().status(), 429);
}

#[tokio::test]
async fn custom_key_separates_clients() {
    let mut app = App::new();
    app.wrap(
        RateLimit::new(1, Duration::from_secs(60))
            .key(|c| c.header("x-user").unwrap_or("anon").to_owned()),
    );
    app.get("/", |c: Context| async move { c.text("ok") });

    for user in ["ann", "bob"] {
        let h = [("x-user", user)];
        assert_eq!(app.test(get("/", &h)).await.unwrap().status(), 200);
        assert_eq!(app.test(get("/", &h)).await.unwrap().status(), 429);
    }
}

#[tokio::test]
async fn timeout_answers_503_and_cancels_the_handler() {
    let finished = Arc::new(AtomicBool::new(false));
    let flag = finished.clone();
    let mut app = App::new();
    app.wrap(Timeout::new(Duration::from_millis(100)));
    app.get("/fast", |c: Context| async move { c.text("fast") });
    app.get("/slow", move |c: Context| {
        let flag = flag.clone();
        async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            flag.store(true, Ordering::SeqCst);
            c.text("late")
        }
    });

    assert_eq!(app.test(get("/fast", &[])).await.unwrap().body(), "fast");
    let started = Instant::now();
    let res = app.test(get("/slow", &[])).await.unwrap();
    assert!(started.elapsed() < Duration::from_millis(280));
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(res.body(), r#"{"error":"request timeout"}"#);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!finished.load(Ordering::SeqCst), "handler kept running");
}

#[tokio::test]
async fn late_handler_never_writes_a_second_response() {
    let mut app = App::new();
    app.wrap(Timeout::new(Duration::from_millis(100)));
    app.get("/slow", |c: Context| async move {
        tokio::time::sleep(Duration::from_millis(250)).await;
        c.text("late")
    });
    app.get("/fast", |c: Context| async move { c.text("fast") });
    let addr = start(app).await;

    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /slow HTTP/1.1\r\nHost: t\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    stream
        .write_all(b"GET /fast HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await.unwrap();
    assert_eq!(raw.matches("HTTP/1.1 ").count(), 2, "{raw}");
    let first = raw.find("HTTP/1.1 503").unwrap();
    let second = raw.find("HTTP/1.1 200").unwrap();
    assert!(first < second);
    assert!(raw.ends_with("fast"));
    assert!(!raw.contains("late"));
}

#[tokio::test]
async fn timeout_racing_a_panic() {
    let mut app = App::new();
    app.wrap(Timeout::new(Duration::from_millis(100)));
    app.get("/early", |_c: Context| async move {
        panic!("boom");
        #[allow(unreachable_code)]
        Ok(goichi::Response::default())
    });
    app.get("/late", |_c: Context| async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        panic!("late boom");
        #[allow(unreachable_code)]
        Ok(goichi::Response::default())
    });
    app.get("/ok", |c: Context| async move { c.text("ok") });

    let res = app.test(get("/early", &[])).await.unwrap();
    assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let res = app.test(get("/late", &[])).await.unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(app.test(get("/ok", &[])).await.unwrap().body(), "ok");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocking_handler_is_still_answered_on_time() {
    let mut app = App::new();
    app.wrap(Timeout::new(Duration::from_millis(100)));
    app.get("/block", |c: Context| async move {
        std::thread::sleep(Duration::from_millis(1500));
        c.text("late")
    });
    let started = Instant::now();
    let res = app.test(get("/block", &[])).await.unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(started.elapsed() < Duration::from_millis(1200));
}

async fn read_until(stream: &mut TcpStream, needle: &str) -> String {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    tokio::time::timeout(Duration::from_secs(5), async {
        while !String::from_utf8_lossy(&raw).contains(needle) {
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0, "stream closed before {needle:?}");
            raw.extend_from_slice(&buf[..n]);
        }
    })
    .await
    .expect("timed out reading the stream");
    String::from_utf8_lossy(&raw).into_owned()
}

#[tokio::test]
async fn sse_streams_past_the_deadline_and_is_not_compressed() {
    let mut app = App::new();
    app.wrap(Compress::new().min_size(1))
        .wrap(Timeout::new(Duration::from_millis(100)));
    app.get("/events", |c: Context| async move {
        c.sse(|s| async move {
            let pad = "x".repeat(4000);
            for name in ["first", "second", "third"] {
                s.send(&SseEvent::data(format!("{name} {pad}"))).await?;
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
            Ok(())
        })
    });
    let addr = start(app).await;

    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(
            b"GET /events HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip, deflate\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let started = Instant::now();
    let head = read_until(&mut stream, "data: first").await;
    assert!(started.elapsed() < Duration::from_millis(100));
    assert!(head.starts_with("HTTP/1.1 200"));
    assert!(head.contains("text/event-stream"));
    assert!(!head.to_ascii_lowercase().contains("content-encoding"));
    let rest = read_until(&mut stream, "data: third").await;
    assert!(started.elapsed() >= Duration::from_millis(250));
    assert!(rest.contains("data: third"));
}

async fn echo(_c: Context, mut ws: WebSocket) {
    while let Some(Ok(msg)) = ws.recv().await {
        match msg {
            Message::Text(text) => ws.send(format!("echo: {text}")).await.unwrap(),
            Message::Close(_) => break,
            _ => {}
        }
    }
}

#[tokio::test]
async fn websocket_survives_timeout_and_compress() {
    let mut app = App::new();
    app.wrap(Compress::new().min_size(1))
        .wrap(Timeout::new(Duration::from_millis(100)));
    app.ws("/ws", echo);
    let addr = start(app).await;

    let (mut socket, res) = connect_async(format!("ws://{addr}/ws")).await.unwrap();
    assert_eq!(res.status(), 101);
    assert!(res.headers().get("content-encoding").is_none());
    tokio::time::sleep(Duration::from_millis(300)).await;
    socket
        .send(tokio_tungstenite::tungstenite::Message::Text(
            "x".repeat(5000).into(),
        ))
        .await
        .unwrap();
    let reply = socket.next().await.unwrap().unwrap();
    assert_eq!(reply.into_text().unwrap().len(), 5006);
}

fn compress_app() -> App {
    let mut app = App::new();
    app.wrap(Compress::new());
    app.get("/json", |c: Context| async move {
        c.status(StatusCode::OK)
            .body("application/json", big_json())
    });
    app.get("/small", |c: Context| async move { c.text("tiny") });
    app.get("/huge", |c: Context| async move {
        c.text("goichi ".repeat(60_000))
    });
    app.get("/png", |c: Context| async move {
        c.status(StatusCode::OK).body("image/png", vec![b'a'; 5000])
    });
    app.get("/encoded", |c: Context| async move {
        let mut res = c
            .status(StatusCode::OK)
            .body("text/plain", "a".repeat(5000))?;
        res.headers_mut()
            .insert("content-encoding", "br".parse().unwrap());
        Ok(res)
    });
    app.get("/partial", |c: Context| async move {
        let mut res = c
            .status(StatusCode::PARTIAL_CONTENT)
            .body("text/plain", "a".repeat(5000))?;
        res.headers_mut()
            .insert("content-range", "bytes 0-4999/9000".parse().unwrap());
        Ok(res)
    });
    app.get("/notransform", |c: Context| async move {
        let mut res = c
            .status(StatusCode::OK)
            .body("text/plain", "a".repeat(5000))?;
        res.headers_mut()
            .insert("cache-control", "public, No-Transform".parse().unwrap());
        Ok(res)
    });
    app.get("/etag", |c: Context| async move {
        let mut res = c
            .status(StatusCode::OK)
            .body("text/plain", "a".repeat(5000))?;
        res.headers_mut().insert("etag", "\"v1\"".parse().unwrap());
        Ok(res)
    });
    app.get("/stream", |c: Context| async move {
        let chunks = futures_util::stream::iter((0..3).map(|_| {
            Ok::<_, std::convert::Infallible>(http_body::Frame::data(Bytes::from("a".repeat(5000))))
        }));
        c.status(StatusCode::OK).body(
            "text/plain",
            goichi::Body::new(http_body_util::StreamBody::new(chunks)),
        )
    });
    app
}

#[tokio::test]
async fn compresses_with_gzip_and_deflate_consistently() {
    let mut app = compress_app();
    let original = big_json();

    let res = app
        .test(get("/json", &[("accept-encoding", "gzip, deflate")]))
        .await
        .unwrap();
    assert_eq!(header(&res, "content-encoding"), Some("gzip"));
    assert_eq!(header(&res, "vary"), Some("Accept-Encoding"));
    assert_eq!(
        header(&res, "content-length").unwrap(),
        res.body().len().to_string()
    );
    assert!(res.body().len() < original.len());
    assert_eq!(gunzip(res.body()), original);

    let res = app
        .test(get(
            "/json",
            &[("accept-encoding", "gzip;q=0.2, deflate;q=0.9")],
        ))
        .await
        .unwrap();
    assert_eq!(header(&res, "content-encoding"), Some("deflate"));
    let mut out = String::new();
    flate2::read::ZlibDecoder::new(&res.body()[..])
        .read_to_string(&mut out)
        .unwrap();
    assert_eq!(out, original);
    assert_eq!(
        header(&res, "content-length").unwrap(),
        res.body().len().to_string()
    );

    let res = app
        .test(get("/huge", &[("accept-encoding", "gzip")]))
        .await
        .unwrap();
    assert_eq!(header(&res, "content-encoding"), Some("gzip"));
    assert_eq!(gunzip(res.body()), "goichi ".repeat(60_000));
    assert_eq!(
        header(&res, "content-length").unwrap(),
        res.body().len().to_string()
    );

    let res = app.test(get("/json", &[])).await.unwrap();
    assert_eq!(header(&res, "content-encoding"), None);
    assert_eq!(header(&res, "vary"), Some("Accept-Encoding"));
    assert_eq!(res.body(), original.as_bytes());
    assert_eq!(
        header(&res, "content-length").unwrap(),
        original.len().to_string()
    );
}

#[tokio::test]
async fn skips_what_must_not_be_compressed() {
    let mut app = compress_app();
    let gz = [("accept-encoding", "gzip")];
    for path in ["/small", "/png", "/notransform", "/stream"] {
        let res = app.test(get(path, &gz)).await.unwrap();
        assert_eq!(header(&res, "content-encoding"), None, "{path}");
        assert_eq!(res.status(), StatusCode::OK);
    }
    let res = app.test(get("/encoded", &gz)).await.unwrap();
    assert_eq!(header(&res, "content-encoding"), Some("br"));
    assert_eq!(res.body().len(), 5000);

    let res = app.test(get("/partial", &gz)).await.unwrap();
    assert_eq!(res.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(header(&res, "content-encoding"), None);
    assert_eq!(res.body().len(), 5000);

    let res = app.test(get("/stream", &gz)).await.unwrap();
    assert_eq!(res.body().len(), 15000);

    let res = app.test(req("HEAD", "/json", &gz)).await.unwrap();
    assert_eq!(header(&res, "content-encoding"), None);

    let res = app.test(get("/etag", &gz)).await.unwrap();
    assert_eq!(header(&res, "content-encoding"), Some("gzip"));
    assert_eq!(header(&res, "etag"), Some("W/\"v1\""));
}

#[tokio::test]
async fn hostile_accept_encoding_is_harmless() {
    let mut app = compress_app();
    let original = big_json();
    let huge = format!("{}gzip;q=0.5", "zz;q=0.1,".repeat(6000));
    let cases: &[(&str, Option<&str>)] = &[
        ("identity;q=0", None),
        ("*;q=0", None),
        ("*", Some("gzip")),
        ("gzip;q=0", None),
        ("gzip;q=abc", None),
        ("gzip;q=-1", None),
        ("gzip;q=1.5", None),
        ("gzip;q=NaN", None),
        ("gzip;q=0.0000001", None),
        (",,,;;;===,,,", None),
        ("gzip;q=0.001", Some("gzip")),
        ("br;q=1, gzip;q=0.1", Some("gzip")),
        (huge.as_str(), Some("gzip")),
    ];
    for (value, expected) in cases {
        let res = app
            .test(get("/json", &[("accept-encoding", value)]))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK, "{value:.40}");
        assert_eq!(header(&res, "content-encoding"), *expected, "{value:.40}");
        let body = if expected.is_some() {
            gunzip(res.body())
        } else {
            String::from_utf8(res.body().to_vec()).unwrap()
        };
        assert_eq!(body, original, "{value:.40}");
        assert_eq!(
            header(&res, "content-length").unwrap(),
            res.body().len().to_string()
        );
    }
}

struct Dir(std::path::PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn file_tree(tag: &str) -> (Dir, Vec<u8>) {
    let dir = std::env::temp_dir().join(format!("goichi-compress-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let big: Vec<u8> = (0..120_000u32)
        .flat_map(|i| format!("line {i} of the served file\n").into_bytes())
        .collect();
    std::fs::write(dir.join("big.txt"), &big).unwrap();
    std::fs::write(dir.join("small.txt"), "tiny").unwrap();
    std::fs::write(dir.join("image.png"), vec![b'a'; 50_000]).unwrap();
    (Dir(dir), big)
}

fn file_app(root: std::path::PathBuf) -> App {
    let mut app = App::new();
    app.wrap(Compress::new());
    let files = root.clone();
    app.get("/files/*path", move |c: Context| {
        let root = files.clone();
        async move {
            let path = c.param("path").unwrap_or_default();
            c.send_file(&root, &path).await
        }
    });
    app.get("/dl/*path", move |c: Context| {
        let root = root.clone();
        async move {
            let path = c.param("path").unwrap_or_default();
            c.download(&root, &path, "report.txt").await
        }
    });
    app
}

#[tokio::test]
async fn files_from_disk_are_compressed_as_a_stream() {
    let (dir, big) = file_tree("stream");
    let mut app = file_app(dir.0.clone());
    let expected = String::from_utf8(big.clone()).unwrap();

    let res = app
        .test(get("/files/big.txt", &[("accept-encoding", "gzip")]))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(header(&res, "content-encoding"), Some("gzip"));
    assert_eq!(header(&res, "content-length"), None);
    assert_eq!(header(&res, "transfer-encoding"), Some("chunked"));
    assert_eq!(header(&res, "accept-ranges"), None);
    assert_eq!(header(&res, "vary"), Some("Accept-Encoding"));
    assert!(header(&res, "last-modified").is_some());
    assert!(res.body().len() < big.len() / 3);
    assert_eq!(gunzip(res.body()), expected);

    let res = app
        .test(get("/files/big.txt", &[("accept-encoding", "deflate")]))
        .await
        .unwrap();
    assert_eq!(header(&res, "content-encoding"), Some("deflate"));
    let mut out = String::new();
    flate2::read::ZlibDecoder::new(&res.body()[..])
        .read_to_string(&mut out)
        .unwrap();
    assert_eq!(out, expected);

    let res = app
        .test(get("/dl/big.txt", &[("accept-encoding", "gzip")]))
        .await
        .unwrap();
    assert_eq!(header(&res, "content-encoding"), Some("gzip"));
    assert!(
        header(&res, "content-disposition")
            .unwrap()
            .starts_with("attachment")
    );
    assert_eq!(gunzip(res.body()), expected);

    let res = app.test(get("/files/big.txt", &[])).await.unwrap();
    assert_eq!(header(&res, "content-encoding"), None);
    assert_eq!(header(&res, "accept-ranges"), Some("bytes"));
    assert_eq!(header(&res, "vary"), Some("Accept-Encoding"));
    assert_eq!(
        header(&res, "content-length").unwrap(),
        big.len().to_string()
    );
    assert_eq!(res.body(), &big[..]);
}

#[tokio::test]
async fn file_ranges_and_conditionals_stay_identity() {
    let (dir, big) = file_tree("range");
    let mut app = file_app(dir.0.clone());
    let gz = ("accept-encoding", "gzip");

    let res = app
        .test(get("/files/big.txt", &[gz, ("range", "bytes=100-199")]))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(header(&res, "content-encoding"), None);
    assert_eq!(
        header(&res, "content-range").unwrap(),
        format!("bytes 100-199/{}", big.len())
    );
    assert_eq!(header(&res, "content-length"), Some("100"));
    assert_eq!(header(&res, "accept-ranges"), Some("bytes"));
    assert_eq!(res.body(), &big[100..200]);

    let full = app.test(get("/files/big.txt", &[gz])).await.unwrap();
    let modified = header(&full, "last-modified").unwrap().to_owned();

    let res = app
        .test(get(
            "/files/big.txt",
            &[
                gz,
                ("range", "bytes=0-9"),
                ("if-range", "Mon, 01 Jan 2001 00:00:00 GMT"),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(header(&res, "content-encoding"), None);
    assert_eq!(res.body(), &big[..]);

    let res = app
        .test(get("/files/big.txt", &[gz, ("range", "bytes=5000000-")]))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(header(&res, "content-encoding"), None);

    let res = app
        .test(get(
            "/files/big.txt",
            &[gz, ("if-modified-since", &modified)],
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(header(&res, "content-encoding"), None);

    let res = app
        .test(req("HEAD", "/files/big.txt", &[gz]))
        .await
        .unwrap();
    assert_eq!(header(&res, "content-encoding"), None);
    assert_eq!(
        header(&res, "content-length").unwrap(),
        big.len().to_string()
    );

    for path in ["/files/small.txt", "/files/image.png"] {
        let res = app.test(get(path, &[gz])).await.unwrap();
        assert_eq!(header(&res, "content-encoding"), None, "{path}");
        assert_eq!(header(&res, "accept-ranges"), Some("bytes"), "{path}");
    }
}

fn slow_file(tag: &str, lines: u64) -> Dir {
    let dir = std::env::temp_dir().join(format!("goichi-compress-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut data = Vec::new();
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    for _ in 0..lines {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        data.extend_from_slice(format!("{} {}\n", x % 100_000, x % 977).as_bytes());
    }
    std::fs::write(dir.join("data.txt"), data).unwrap();
    Dir(dir)
}

fn slow_app(root: std::path::PathBuf) -> App {
    let mut app = App::new();
    app.wrap(Compress::new().level(9));
    app.get("/ping", |c: Context| async move { c.text("pong") });
    app.get("/files/*path", move |c: Context| {
        let root = root.clone();
        async move {
            let path = c.param("path").unwrap_or_default();
            c.send_file(&root, &path).await
        }
    });
    app
}

async fn ping(addr: SocketAddr) -> Duration {
    let started = Instant::now();
    assert_eq!(send(addr, "GET", "/ping", &[]).await.body, "pong");
    started.elapsed()
}

fn median(mut times: Vec<Duration>) -> Duration {
    times.sort();
    times[times.len() / 2]
}

#[tokio::test]
async fn runtime_stays_responsive_while_a_file_is_compressed() {
    let dir = slow_file("responsive", 1_500_000);
    let addr = start(slow_app(dir.0.clone())).await;
    let mut idle = Vec::new();
    for _ in 0..20 {
        idle.push(ping(addr).await);
    }
    let idle = median(idle);

    let download = tokio::spawn(async move {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(
                b"GET /files/data.txt HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        raw.len()
    });

    tokio::time::sleep(Duration::from_millis(20)).await;
    let mut during = Vec::new();
    while !download.is_finished() {
        during.push(ping(addr).await);
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let received = download.await.unwrap();
    let pings = during.len();
    let worst = during.iter().max().copied().unwrap_or_default();
    let busy = median(during);
    eprintln!(
        "pings {pings}, idle median {idle:?}, median {busy:?}, worst {worst:?}, gzip bytes {received}"
    );
    assert!(received > 1000);
    assert!(
        pings >= 5,
        "only {pings} pings answered during the download"
    );
    assert!(
        busy < idle * 5 + Duration::from_millis(2),
        "median ping {busy:?} during the download, {idle:?} before it"
    );
}

#[tokio::test]
async fn client_disconnect_mid_download_is_harmless() {
    let dir = slow_file("disconnect", 1_500_000);
    let addr = start(slow_app(dir.0.clone())).await;

    for _ in 0..5 {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /files/data.txt HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\n\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).contains("content-encoding: gzip"));
        drop(stream);
    }
    let started = Instant::now();
    assert_eq!(send(addr, "GET", "/ping", &[]).await.body, "pong");
    assert!(started.elapsed() < Duration::from_millis(200));
}
