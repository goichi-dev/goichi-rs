mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::{send, start};
use futures_util::{SinkExt, StreamExt};
use goichi::ws::{Message, WebSocket};
use goichi::{App, Context};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::connect_async;

const HOUR: Duration = Duration::from_secs(3600);

#[derive(Clone, Default)]
struct Open(Arc<AtomicUsize>);

impl Open {
    fn enter(&self) -> Guard {
        self.0.fetch_add(1, Ordering::SeqCst);
        Guard(self.0.clone())
    }

    async fn reaches(&self, n: usize, limit: Duration) -> bool {
        let deadline = Instant::now() + limit;
        while self.0.load(Ordering::SeqCst) != n {
            if Instant::now() > deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        true
    }
}

struct Guard(Arc<AtomicUsize>);

impl Drop for Guard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn app(max: usize, wait: Duration, open: &Open) -> App {
    let mut app = App::new();
    app.get("/ping", |c: Context| async move { c.text("pong") });
    for path in ["/ws", "/other"] {
        let open = open.clone();
        app.ws(path, move |_c: Context, mut ws: WebSocket| {
            let open = open.clone();
            async move {
                let _open = open.enter();
                while let Some(Ok(message)) = ws.recv().await {
                    match message {
                        Message::Text(text) if text == "panic" => panic!("asked to"),
                        Message::Text(text) => ws.send(format!("echo: {text}")).await.unwrap(),
                        other => ws.send(format!("got {other:?}")).await.unwrap(),
                    }
                }
            }
        })
        .ws_max_connections(max)
        .ws_pong_wait(wait);
    }
    app
}

/// Opens a socket whose client never answers a ping.
async fn silent(addr: SocketAddr, path: &str) -> (u16, TcpStream) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
    }
    let status = std::str::from_utf8(&head[9..12]).unwrap().parse().unwrap();
    (status, stream)
}

#[tokio::test]
async fn a_route_keeps_no_more_sockets_open_than_its_limit() {
    let open = Open::default();
    let addr = start(app(2, HOUR, &open)).await;
    let (_, _first) = silent(addr, "/ws").await;
    let (_, second) = silent(addr, "/ws").await;

    let (over, _third) = silent(addr, "/ws").await;
    assert_eq!(over, 503);
    let refused = send(
        addr,
        "GET",
        "/ws",
        &[
            ("Connection", "Upgrade"),
            ("Upgrade", "websocket"),
            ("Sec-WebSocket-Version", "13"),
            ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
        ],
    )
    .await;
    assert_eq!(refused.status, 503);
    assert_eq!(refused.body, r#"{"error":"too many connections"}"#);
    assert_eq!(send(addr, "GET", "/ping", &[]).await.body, "pong");
    let (other, _kept) = silent(addr, "/other").await;
    assert_eq!(other, 101, "the routes share a limit");

    assert!(open.reaches(3, Duration::from_secs(5)).await);
    drop(second);
    assert!(open.reaches(2, Duration::from_secs(5)).await);
    let (again, _kept) = silent(addr, "/ws").await;
    assert_eq!(again, 101, "a closed socket kept its place");
}

#[tokio::test]
async fn many_at_once_do_not_pass_the_limit() {
    let open = Open::default();
    let addr = start(app(5, HOUR, &open)).await;
    let all = futures_util::future::join_all((0..60).map(|_| silent(addr, "/ws"))).await;
    let count = |status| all.iter().filter(|(s, _)| *s == status).count();
    assert_eq!((count(101), count(503)), (5, 55));
}

#[tokio::test]
async fn refused_and_failed_upgrades_and_panics_take_no_place() {
    let open = Open::default();
    let addr = start(app(1, HOUR, &open)).await;
    for _ in 0..5 {
        assert_eq!(send(addr, "GET", "/ws", &[]).await.status, 426);
        let (mut socket, _) = connect_async(format!("ws://{addr}/ws")).await.unwrap();
        socket.send(Message::text("panic")).await.unwrap();
        while let Some(Ok(_)) = socket.next().await {}
        assert!(open.reaches(0, Duration::from_secs(5)).await);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn a_client_that_answers_no_ping_is_gone() {
    let open = Open::default();
    let addr = start(app(10, Duration::from_millis(600), &open)).await;
    let started = Instant::now();
    let (_, mut stream) = silent(addr, "/ws").await;
    let mut seen = Vec::new();
    let end = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut seen)).await;
    assert!(end.is_ok(), "the socket stayed open");
    assert!(started.elapsed() >= Duration::from_millis(500));
    assert_eq!(seen, b"\x89\x06goichi");
    assert!(open.reaches(0, Duration::from_secs(5)).await);
}

#[tokio::test]
async fn a_quiet_client_that_answers_stays_and_the_handler_sees_no_pong() {
    let open = Open::default();
    let addr = start(app(10, Duration::from_millis(400), &open)).await;
    let (mut socket, _) = connect_async(format!("ws://{addr}/ws")).await.unwrap();
    let quiet = tokio::time::sleep(Duration::from_secs(2));
    tokio::pin!(quiet);
    let mut pings = 0;
    loop {
        tokio::select! {
            _ = &mut quiet => break,
            message = socket.next() => match message.unwrap().unwrap() {
                Message::Ping(_) => pings += 1,
                other => panic!("the handler answered {other:?}"),
            }
        }
    }
    assert!(pings >= 4, "{pings} pings");
    socket.send(Message::Pong("mine".into())).await.unwrap();
    socket.send(Message::text("still here")).await.unwrap();
    let mut texts = Vec::new();
    while texts.len() < 2 {
        if let Message::Text(text) = socket.next().await.unwrap().unwrap() {
            texts.push(text.to_string());
        }
    }
    assert!(texts[0].starts_with("got Pong"), "{texts:?}");
    assert_eq!(texts[1], "echo: still here");
}

#[tokio::test]
async fn a_message_that_takes_long_to_arrive_is_received() {
    let open = Open::default();
    let addr = start(app(10, Duration::from_millis(400), &open)).await;
    let (_, mut stream) = silent(addr, "/ws").await;
    stream
        .write_all(&[0x81, 0x80 | 20, 0, 0, 0, 0])
        .await
        .unwrap();
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(80)).await;
        stream.write_all(b"x").await.unwrap();
    }
    let answer = format!("echo: {}", "x".repeat(20)).into_bytes();
    let mut seen = Vec::new();
    while !seen.ends_with(&answer) {
        let byte = tokio::time::timeout(Duration::from_secs(5), stream.read_u8()).await;
        seen.push(byte.unwrap().expect("cut while it was sending"));
    }
}

#[tokio::test]
async fn a_handler_that_was_busy_does_not_lose_its_client() {
    let mut app = App::new();
    app.ws("/ws", |_c: Context, mut ws: WebSocket| async move {
        while let Some(Ok(message)) = ws.recv().await {
            if let Message::Text(text) = message {
                tokio::time::sleep(Duration::from_secs(1)).await;
                ws.send(text.to_string()).await.unwrap();
            }
        }
    })
    .ws_pong_wait(Duration::from_millis(300));
    let addr = start(app).await;
    let (mut socket, _) = connect_async(format!("ws://{addr}/ws")).await.unwrap();
    for n in ["one", "two", "three"] {
        socket.send(Message::text(n)).await.unwrap();
        loop {
            let message = tokio::time::timeout(Duration::from_secs(5), socket.next()).await;
            match message.unwrap().expect("the client was dropped").unwrap() {
                Message::Text(text) => {
                    assert_eq!(text, n);
                    break;
                }
                _ => continue,
            }
        }
    }
}

#[tokio::test]
async fn a_handler_that_mostly_sends_notices_a_client_that_left() {
    let open = Open::default();
    let entered = open.clone();
    let mut app = App::new();
    app.ws("/feed", move |_c: Context, mut ws: WebSocket| {
        let open = entered.clone();
        async move {
            let _open = open.enter();
            let mut tick = tokio::time::interval(Duration::from_millis(5));
            loop {
                tokio::select! {
                    _ = tick.tick() => if ws.send("news").await.is_err() { return },
                    m = ws.recv() => if m.is_none() { return },
                }
            }
        }
    })
    .ws_pong_wait(Duration::from_millis(600));
    let addr = start(app).await;

    let (mut stays, _) = connect_async(format!("ws://{addr}/feed")).await.unwrap();
    let reader = tokio::spawn(async move {
        let until = Instant::now() + Duration::from_secs(3);
        while Instant::now() < until {
            stays.next().await.expect("dropped").expect("dropped");
        }
    });
    let (_, mut gone) = silent(addr, "/feed").await;
    assert!(open.reaches(2, Duration::from_secs(5)).await);
    let mut seen = Vec::new();
    let end = tokio::time::timeout(Duration::from_secs(5), gone.read_to_end(&mut seen)).await;
    assert!(end.is_ok(), "a client that answers no ping stayed");
    assert!(open.reaches(1, Duration::from_secs(5)).await);
    reader.await.unwrap();
}

#[test]
#[should_panic(expected = "ws_max_connections must be greater than zero")]
fn a_limit_of_zero_is_rejected() {
    App::new()
        .ws("/ws", |_c: Context, _ws: WebSocket| async {})
        .ws_max_connections(0);
}

#[test]
#[should_panic(expected = "ws_pong_wait must be at least")]
fn a_wait_of_zero_is_rejected() {
    App::new()
        .ws("/ws", |_c: Context, _ws: WebSocket| async {})
        .ws_pong_wait(Duration::ZERO);
}
