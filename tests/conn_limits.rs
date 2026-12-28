mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::{send, start};
use futures_util::SinkExt;
use futures_util::StreamExt;
use goichi::sse::SseEvent;
use goichi::ws::{Message, WebSocket};
use goichi::{App, Body, Config, Context, StatusCode};
use http_body::Frame;
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::connect_async;

fn config(read: u64, write: u64, idle: u64, max: usize) -> Config {
    Config {
        read_timeout: Duration::from_millis(read),
        write_timeout: Duration::from_millis(write),
        idle_timeout: Duration::from_millis(idle),
        max_connections: max,
        ..Config::default()
    }
}

struct Flag(Arc<AtomicBool>);

impl Drop for Flag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

fn app(config: Config, dropped: Arc<AtomicBool>, produced: Arc<AtomicUsize>) -> App {
    let mut app = App::with_config(config);
    app.get("/ping", |c: Context| async move { c.text("pong") });
    app.post("/echo", |mut c: Context| async move {
        let body = c.body().await?;
        c.text(String::from_utf8_lossy(&body).into_owned())
    });
    app.ws("/ws", |_c: Context, mut ws: WebSocket| async move {
        while let Some(Ok(msg)) = ws.recv().await {
            match msg {
                Message::Text(text) => {
                    if ws.send(format!("echo: {text}")).await.is_err() {
                        break;
                    }
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
    });
    app.get("/endless", move |c: Context| {
        let flag = Flag(dropped.clone());
        let produced = produced.clone();
        async move {
            let chunks = futures_util::stream::iter(0..u64::MAX).map(move |_| {
                let _keep = &flag;
                produced.fetch_add(1, Ordering::SeqCst);
                Ok::<_, std::convert::Infallible>(Frame::data(Bytes::from(vec![b'x'; 64 * 1024])))
            });
            c.status(StatusCode::OK).body(
                "application/octet-stream",
                Body::new(http_body_util::StreamBody::new(chunks)),
            )
        }
    });
    app.get("/events", |c: Context| async move {
        c.sse(|s| async move {
            s.send(&SseEvent::data("first")).await?;
            tokio::time::sleep(Duration::from_millis(900)).await;
            s.send(&SseEvent::data("second")).await?;
            Ok(())
        })
    });
    app
}

fn plain_app(config: Config) -> App {
    app(
        config,
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicUsize::new(0)),
    )
}

async fn closed_within(stream: &mut TcpStream, limit: Duration) -> bool {
    let mut buf = [0u8; 4096];
    let deadline = Instant::now() + limit;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(left, stream.read(&mut buf)).await {
            Err(_) => return false,
            Ok(Ok(0)) | Ok(Err(_)) => return true,
            Ok(Ok(_)) => continue,
        }
    }
}

#[tokio::test]
async fn slowloris_headers_are_cut_while_others_are_served() {
    let addr = start(plain_app(config(1000, 5000, 5000, 100))).await;

    let mut slow = TcpStream::connect(addr).await.unwrap();
    let started = Instant::now();
    let trickle = tokio::spawn(async move {
        let request = b"GET /ping HTTP/1.1\r\nHost: test\r\nX-Pad: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n\r\n";
        for byte in request {
            if slow.write_all(&[*byte]).await.is_err() {
                return (slow, true);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        (slow, false)
    });

    for _ in 0..5 {
        let t = Instant::now();
        assert_eq!(send(addr, "GET", "/ping", &[]).await.body, "pong");
        assert!(t.elapsed() < Duration::from_millis(200));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let (mut slow, write_failed) = trickle.await.unwrap();
    let closed = write_failed || closed_within(&mut slow, Duration::from_secs(2)).await;
    assert!(closed, "slowloris connection survived");
    let mut rest = Vec::new();
    let _ = slow.read_to_end(&mut rest).await;
    assert!(!String::from_utf8_lossy(&rest).contains("pong"));
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn a_new_connection_that_sends_nothing_is_closed() {
    let addr = start(plain_app(config(300, 5000, 5000, 100))).await;
    let mut silent = TcpStream::connect(addr).await.unwrap();
    let started = Instant::now();
    assert!(closed_within(&mut silent, Duration::from_secs(2)).await);
    assert!(started.elapsed() >= Duration::from_millis(250));
}

#[tokio::test]
async fn a_slow_body_gets_408_within_the_read_timeout() {
    let addr = start(plain_app(config(300, 5000, 5000, 100))).await;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(
            b"POST /echo HTTP/1.1
Host: test
Content-Length: 10

ab",
        )
        .await
        .unwrap();
    let started = Instant::now();
    let mut raw = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut raw)).await;
    assert!(read.is_ok(), "slow body was never cut");
    let text = String::from_utf8_lossy(&raw);
    assert!(text.starts_with("HTTP/1.1 408"), "{text}");
    assert!(text.contains("request timeout"), "{text}");
    assert!(started.elapsed() >= Duration::from_millis(250));

    let mut fast = TcpStream::connect(addr).await.unwrap();
    fast.write_all(
        b"POST /echo HTTP/1.1
Host: test
Content-Length: 5
Connection: close

hello",
    )
    .await
    .unwrap();
    let mut raw = Vec::new();
    fast.read_to_end(&mut raw).await.unwrap();
    assert!(String::from_utf8_lossy(&raw).ends_with("hello"));
}

#[tokio::test]
async fn websocket_outlives_the_idle_and_read_timeouts() {
    let addr = start(plain_app(config(300, 5000, 300, 100))).await;
    let (mut socket, res) = connect_async(format!("ws://{addr}/ws")).await.unwrap();
    assert_eq!(res.status(), 101);
    for round in 0..2 {
        tokio::time::sleep(Duration::from_millis(800)).await;
        socket
            .send(tokio_tungstenite::tungstenite::Message::text(format!(
                "hi {round}"
            )))
            .await
            .unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(2), socket.next())
            .await
            .expect("no echo")
            .unwrap()
            .unwrap();
        assert_eq!(reply.into_text().unwrap(), format!("echo: hi {round}"));
    }
}

async fn request_on(stream: &mut TcpStream) -> String {
    stream
        .write_all(b"GET /ping HTTP/1.1\r\nHost: test\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    let mut buf = [0u8; 1024];
    while !String::from_utf8_lossy(&raw).ends_with("pong") {
        let n = stream.read(&mut buf).await.unwrap();
        assert!(n > 0, "closed early");
        raw.extend_from_slice(&buf[..n]);
    }
    String::from_utf8_lossy(&raw).into_owned()
}

#[tokio::test]
async fn idle_keep_alive_connections_are_closed() {
    let addr = start(plain_app(config(5000, 5000, 400, 100))).await;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    assert!(request_on(&mut stream).await.contains("200 OK"));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(request_on(&mut stream).await.contains("200 OK"));
    let idle_from = Instant::now();
    assert!(closed_within(&mut stream, Duration::from_secs(2)).await);
    assert!(idle_from.elapsed() >= Duration::from_millis(350));
}

#[tokio::test]
async fn non_reading_client_is_cut_but_quiet_sse_survives() {
    let dropped = Arc::new(AtomicBool::new(false));
    let produced = Arc::new(AtomicUsize::new(0));
    let addr = start(app(
        config(5000, 500, 5000, 100),
        dropped.clone(),
        produced.clone(),
    ))
    .await;

    let mut lazy = TcpStream::connect(addr).await.unwrap();
    lazy.write_all(b"GET /endless HTTP/1.1\r\nHost: test\r\n\r\n")
        .await
        .unwrap();

    let mut sse = TcpStream::connect(addr).await.unwrap();
    sse.write_all(b"GET /events HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    sse.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw);
    assert!(text.contains("data: first"), "{text}");
    assert!(text.contains("data: second"), "{text}");

    let deadline = Instant::now() + Duration::from_secs(10);
    while !dropped.load(Ordering::SeqCst) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        dropped.load(Ordering::SeqCst),
        "stalled response was never cut"
    );
    let after = produced.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(produced.load(Ordering::SeqCst), after);
    drop(lazy);
}

#[tokio::test]
async fn connection_cap_holds_new_clients_until_a_slot_frees() {
    let addr = start(plain_app(config(5000, 5000, 5000, 2))).await;

    let mut first = TcpStream::connect(addr).await.unwrap();
    assert!(request_on(&mut first).await.contains("200 OK"));
    let mut second = TcpStream::connect(addr).await.unwrap();
    assert!(request_on(&mut second).await.contains("200 OK"));

    let waiting = tokio::spawn(async move {
        let started = Instant::now();
        let reply = send(addr, "GET", "/ping", &[]).await;
        (reply.body, started.elapsed())
    });
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(
        !waiting.is_finished(),
        "a third connection was served past the cap"
    );

    assert!(request_on(&mut first).await.contains("200 OK"));
    drop(first);
    let (body, waited) = waiting.await.unwrap();
    assert_eq!(body, "pong");
    assert!(waited >= Duration::from_millis(350));

    assert_eq!(send(addr, "GET", "/ping", &[]).await.body, "pong");
    drop(second);
}

async fn h2_client(
    addr: SocketAddr,
) -> (
    hyper::client::conn::http2::SendRequest<Empty<Bytes>>,
    tokio::task::JoinHandle<Result<(), hyper::Error>>,
) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
            .await
            .unwrap();
    (sender, tokio::spawn(conn))
}

#[tokio::test]
async fn idle_and_stalled_http2_connections_are_reaped() {
    let addr = start(plain_app(config(400, 5000, 400, 100))).await;

    let (mut sender, conn) = h2_client(addr).await;
    let req = http::Request::get(format!("http://{addr}/ping"))
        .body(Empty::<Bytes>::new())
        .unwrap();
    let res = sender.send_request(req).await.unwrap();
    assert_eq!(res.version(), http::Version::HTTP_2);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body, "pong");
    let idle_from = Instant::now();
    tokio::time::timeout(Duration::from_secs(3), conn)
        .await
        .expect("idle h2 connection was not closed")
        .unwrap()
        .ok();
    assert!(idle_from.elapsed() >= Duration::from_millis(350));

    let mut stalled = TcpStream::connect(addr).await.unwrap();
    stalled
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .unwrap();
    assert!(closed_within(&mut stalled, Duration::from_secs(3)).await);
}

#[test]
fn a_runtime_without_timers_is_refused_at_startup() {
    let (done, result) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_io()
            .build()
            .unwrap();
        let served = runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            plain_app(Config::default()).serve(listener).await
        });
        let _ = done.send(served);
    });
    let err = result
        .recv_timeout(Duration::from_secs(5))
        .expect("serve kept running without timers")
        .expect_err("serve accepted a runtime without timers");
    assert!(err.to_string().contains("no timers"), "{err}");
}

#[test]
#[should_panic(expected = "max_connections must be greater than zero")]
fn zero_limits_are_rejected() {
    App::with_config(config(1, 1, 1, 0));
}

#[test]
#[should_panic(expected = "write_timeout must be greater than zero")]
fn zero_timeouts_are_rejected() {
    App::with_config(config(1, 0, 1, 1));
}

async fn answers(stream: &mut TcpStream) -> bool {
    let ping = b"GET /ping HTTP/1.1\r\nHost: x\r\n\r\n";
    let mut buf = [0; 1024];
    stream.write_all(ping).await.is_ok()
        && matches!(
            tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await,
            Ok(Ok(n)) if n > 0
        )
}

#[tokio::test]
async fn one_address_has_its_share_of_the_connections() {
    let addr = start(app(
        Config {
            max_connections_per_ip: Some(2),
            ..config(5000, 5000, 5000, 100)
        },
        Arc::default(),
        Arc::default(),
    ))
    .await;
    let mut kept = TcpStream::connect(addr).await.unwrap();
    assert!(answers(&mut kept).await);
    let (mut socket, _) = connect_async(format!("ws://{addr}/ws")).await.unwrap();
    for _ in 0..3 {
        let mut third = TcpStream::connect(addr).await.unwrap();
        assert!(!answers(&mut third).await, "a third connection is served");
    }
    socket.send(Message::text("still here")).await.unwrap();
    assert_eq!(
        socket.next().await.unwrap().unwrap(),
        Message::text("echo: still here")
    );
    assert!(answers(&mut kept).await);
    drop(socket);
    let begun = Instant::now();
    loop {
        let mut next = TcpStream::connect(addr).await.unwrap();
        if answers(&mut next).await {
            break;
        }
        assert!(
            begun.elapsed() < Duration::from_secs(5),
            "the place of a closed WebSocket is lost"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn a_connection_ends_after_its_requests() {
    let config = Config {
        max_requests_per_connection: Some(3),
        ..config(5000, 5000, 5000, 100)
    };
    let addr = start(app(config, Arc::default(), Arc::default())).await;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let ping = "GET /ping HTTP/1.1\r\nHost: x\r\n\r\n".repeat(5);
    stream.write_all(ping.as_bytes()).await.unwrap();
    let mut got = String::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), stream.read_to_string(&mut got))
        .await
        .expect("the connection stays open");
    assert_eq!(got.matches("200 OK").count(), 3, "{got}");
    assert_eq!(got.matches("connection: close").count(), 1, "{got}");
    assert!(got.ends_with("pong"), "{got}");

    let (mut sender, conn) = h2_client(addr).await;
    for _ in 0..3 {
        let req = hyper::Request::get(format!("http://{addr}/ping"))
            .body(Empty::new())
            .unwrap();
        let res = sender.send_request(req).await.unwrap();
        assert_eq!(res.status(), 200);
        assert!(res.headers().get("connection").is_none());
        assert_eq!(
            &res.into_body().collect().await.unwrap().to_bytes()[..],
            b"pong"
        );
    }
    tokio::time::timeout(Duration::from_secs(3), conn)
        .await
        .expect("the HTTP/2 connection stays open")
        .unwrap()
        .unwrap();
}
