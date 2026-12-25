//! An app that is asked to stop lets the running requests finish, and
//! nothing else holds it up.

mod common;

use std::convert::Infallible;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::send;
use futures_util::StreamExt;
use goichi::sse::SseEvent;
use goichi::ws::WebSocket;
use goichi::{App, Body, Config, Context, Stopper};
use http_body::Frame;
use http_body_util::StreamBody;
use hyper::body::Incoming;
use hyper::{Method, Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

/// Longer than a handler that does not listen may go on.
const CLEANUP: Duration = Duration::from_millis(1300);
/// More than a stream without an end gets to send after the stop.
const TICKS: u32 = 20;

struct Running {
    addr: SocketAddr,
    stopper: Stopper,
    served: JoinHandle<std::io::Result<()>>,
}

impl Running {
    async fn start(app: App) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stopper = app.stopper();
        Self {
            addr,
            stopper,
            served: tokio::spawn(app.serve(listener)),
        }
    }

    /// Stops the app and returns how long that took and what `serve` said.
    async fn stop(self) -> (Duration, std::io::Result<()>) {
        let start = Instant::now();
        self.stopper.stop();
        let served = tokio::time::timeout(Duration::from_secs(20), self.served)
            .await
            .expect("serve returns")
            .expect("serve does not panic");
        (start.elapsed(), served)
    }
}

fn slow(app: &mut App, path: &str, wait: Duration) {
    app.get(path, move |c: Context| async move {
        tokio::time::sleep(wait).await;
        c.text("done")
    });
}

async fn pause() {
    tokio::time::sleep(Duration::from_millis(150)).await;
}

#[tokio::test]
async fn a_running_request_finishes() {
    let mut app = App::new();
    slow(&mut app, "/slow", Duration::from_millis(700));
    let app = Running::start(app).await;
    let addr = app.addr;
    let answer = tokio::spawn(async move { send(addr, "GET", "/slow", &[]).await });
    pause().await;

    let stop = tokio::spawn(app.stop());
    pause().await;
    assert!(
        TcpStream::connect(addr).await.is_err(),
        "a new connection is refused"
    );
    let reply = answer.await.unwrap();
    assert_eq!((reply.status, reply.body.as_str()), (200, "done"));
    let (took, served) = stop.await.unwrap();
    served.unwrap();
    assert!(
        took >= Duration::from_millis(400),
        "returned after {took:?}"
    );
    assert!(took < Duration::from_secs(3), "returned after {took:?}");
}

#[tokio::test]
async fn a_running_request_ends_its_connection() {
    let mut app = App::new();
    slow(&mut app, "/slow", Duration::from_millis(500));
    let app = Running::start(app).await;
    let mut kept = TcpStream::connect(app.addr).await.unwrap();
    kept.write_all(b"GET /slow HTTP/1.1\r\nHost: test\r\n\r\n")
        .await
        .unwrap();
    pause().await;

    let (_, served) = app.stop().await;
    served.unwrap();
    let mut answer = String::new();
    kept.read_to_string(&mut answer).await.unwrap();
    let answer = answer.to_ascii_lowercase();
    assert!(answer.starts_with("http/1.1 200"), "{answer}");
    assert!(answer.contains("connection: close"), "{answer}");
    assert!(answer.ends_with("done"), "{answer}");
}

#[tokio::test]
async fn connections_without_a_request_do_not_hold_the_stop() {
    let mut app = App::new();
    slow(&mut app, "/", Duration::ZERO);
    let app = Running::start(app).await;

    let silent = TcpStream::connect(app.addr).await.unwrap();
    let mut idle = TcpStream::connect(app.addr).await.unwrap();
    idle.write_all(b"GET / HTTP/1.1\r\nHost: test\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0; 1024];
    assert!(idle.read(&mut buf).await.unwrap() > 0);
    let mut half = TcpStream::connect(app.addr).await.unwrap();
    half.write_all(b"GET / HTTP/1.1\r\nHost: te").await.unwrap();
    let mut dead = TcpStream::connect(app.addr).await.unwrap();
    dead.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
        .await
        .unwrap();
    pause().await;

    let (took, served) = app.stop().await;
    served.unwrap();
    assert!(took < Duration::from_secs(3), "returned after {took:?}");
    drop((silent, idle, half, dead));
}

#[tokio::test]
async fn a_request_that_does_not_end_is_cut() {
    let mut app = App::with_config(Config {
        shutdown_timeout: Duration::from_millis(400),
        ..Config::default()
    });
    app.get("/never", |_: Context| std::future::pending());
    let app = Running::start(app).await;
    let mut client = TcpStream::connect(app.addr).await.unwrap();
    client
        .write_all(b"GET /never HTTP/1.1\r\nHost: test\r\n\r\n")
        .await
        .unwrap();
    pause().await;

    let (took, served) = app.stop().await;
    assert_eq!(served.unwrap_err().kind(), ErrorKind::TimedOut);
    assert!(
        took >= Duration::from_millis(400),
        "returned after {took:?}"
    );
    assert!(took < Duration::from_secs(2), "returned after {took:?}");
}

#[tokio::test]
async fn without_a_limit_only_what_runs_is_an_error() {
    for (path, cut) in [("/", false), ("/never", true)] {
        let mut app = App::with_config(Config {
            shutdown_timeout: Duration::ZERO,
            ..Config::default()
        });
        slow(&mut app, "/", Duration::ZERO);
        app.get("/never", |_: Context| std::future::pending());
        let app = Running::start(app).await;
        let mut client = TcpStream::connect(app.addr).await.unwrap();
        client
            .write_all(format!("GET {path} HTTP/1.1\r\nHost: test\r\n\r\n").as_bytes())
            .await
            .unwrap();
        pause().await;

        let (took, served) = app.stop().await;
        assert_eq!(served.is_err(), cut, "{path}: {served:?}");
        assert!(took < Duration::from_millis(500), "{path}: {took:?}");
        let mut rest = Vec::new();
        let closed = tokio::time::timeout(Duration::from_millis(500), async {
            let _ = client.read_to_end(&mut rest).await;
        });
        closed.await.expect("the connection is closed");
    }
}

/// The handler is done long before a slow client has the whole answer.
#[tokio::test]
async fn an_answer_that_is_still_sent_is_finished_or_reported() {
    const PIECE: usize = 16 << 20;
    const LAST: usize = 300 << 10;

    async fn check(path: &str, read_on: bool) {
        let mut app = App::with_config(Config {
            shutdown_timeout: Duration::from_secs(2),
            ..Config::default()
        });
        app.get(
            "/whole",
            |c: Context| async move { c.text("x".repeat(PIECE)) },
        );
        app.get("/pieces", |_: Context| async move {
            let pieces =
                [PIECE, LAST].map(|n| Ok::<_, Infallible>(Frame::data(Bytes::from("x".repeat(n)))));
            let body = StreamBody::new(futures_util::stream::iter(pieces));
            Ok(Response::new(Body::new(body)))
        });
        let app = Running::start(app).await;
        let mut client = TcpStream::connect(app.addr).await.unwrap();
        client
            .write_all(format!("GET {path} HTTP/1.1\r\nHost: test\r\n\r\n").as_bytes())
            .await
            .unwrap();
        pause().await;

        let stop = tokio::spawn(app.stop());
        tokio::time::sleep(Duration::from_millis(1200)).await;
        let mut answer = Vec::new();
        if read_on {
            client.read_to_end(&mut answer).await.unwrap();
        }
        let (took, served) = stop.await.unwrap();
        let _ = client.read_to_end(&mut answer).await;
        let head = answer.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let sent = answer[head..].iter().filter(|b| **b == b'x').count();
        let whole = sent
            == if path == "/whole" {
                PIECE
            } else {
                PIECE + LAST
            };
        assert_eq!(
            served.is_ok(),
            whole,
            "{path}: {took:?}: {served:?}, {sent}"
        );
        // Windows takes a piece of any size at once and sends it on by itself.
        if read_on || cfg!(unix) {
            assert_eq!(whole, read_on, "{path}: {took:?}: {served:?}, {sent}");
        }
    }

    tokio::join!(
        check("/whole", true),
        check("/pieces", true),
        check("/whole", false),
        check("/pieces", false),
    );
}

#[tokio::test]
async fn an_app_stopped_before_it_listens_does_not_serve() {
    let mut app = App::new();
    slow(&mut app, "/", Duration::ZERO);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    app.stopper().stop();
    tokio::time::timeout(Duration::from_secs(2), app.serve(listener))
        .await
        .expect("serve returns")
        .unwrap();
}

#[tokio::test]
async fn an_event_stream_ends_and_its_handler_finishes() {
    let finished = Arc::new(AtomicBool::new(false));
    let mut app = App::new();
    let seen = finished.clone();
    app.get("/events", move |c: Context| {
        let seen = seen.clone();
        async move {
            c.sse(move |stream| async move {
                stream.send(&SseEvent::data("one")).await?;
                stream.closed().await;
                stream.send(&SseEvent::data("bye")).await?;
                tokio::time::sleep(CLEANUP).await;
                seen.store(true, Ordering::SeqCst);
                Ok(())
            })
        }
    });
    let app = Running::start(app).await;
    let addr = app.addr;
    let events = tokio::spawn(async move { send(addr, "GET", "/events", &[]).await });
    pause().await;

    let (took, served) = app.stop().await;
    served.unwrap();
    assert!(
        finished.load(Ordering::SeqCst),
        "the handler was cut after {took:?}"
    );
    let events = events.await.unwrap();
    assert!(events.body.contains("data: bye"), "{}", events.body);
    assert!(events.body.ends_with("0\r\n\r\n"), "{}", events.body);
}

#[tokio::test]
async fn an_event_stream_that_does_not_listen_is_dropped() {
    let mut app = App::new();
    app.get("/ticks", |c: Context| async move {
        c.sse(|stream| async move {
            loop {
                stream.send(&SseEvent::data("tick")).await?;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
    });
    app.get("/silent", |c: Context| async move {
        c.sse(|stream| async move {
            stream.send(&SseEvent::data("one")).await?;
            std::future::pending().await
        })
    });
    let app = Running::start(app).await;
    let addr = app.addr;
    let clients = ["/ticks", "/silent"]
        .map(|path| tokio::spawn(async move { send(addr, "GET", path, &[]).await }));
    pause().await;

    let (took, served) = app.stop().await;
    served.unwrap();
    assert!(took < Duration::from_secs(3), "returned after {took:?}");
    for client in clients {
        let events = client.await.unwrap().body;
        assert!(events.contains("data: "), "{events}");
        assert!(events.ends_with("0\r\n\r\n"), "{events}");
    }
}

/// A service that does not know of the stop. Its answer to a `GET` has no
/// end, as the open stream of an MCP client; the one to a `POST` has.
#[derive(Clone)]
struct Mounted;

impl tower_service::Service<Request<Incoming>> for Mounted {
    type Response = Response<Body>;
    type Error = Infallible;
    type Future = std::future::Ready<Result<Self::Response, Infallible>>;

    fn poll_ready(&mut self, _: &mut std::task::Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<Incoming>) -> Self::Future {
        let last = match *req.method() == Method::GET {
            true => u32::MAX,
            false => TICKS,
        };
        let ticks = futures_util::stream::unfold(0, move |n| async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            (n < last).then(|| {
                (
                    Ok::<_, Infallible>(Frame::data(Bytes::from("tick\n"))),
                    n + 1,
                )
            })
        });
        let mut res = Response::new(Body::new(StreamBody::new(ticks)));
        res.headers_mut()
            .insert("content-type", "text/event-stream".parse().unwrap());
        std::future::ready(Ok(res))
    }
}

#[tokio::test]
async fn a_mounted_event_stream_ends_but_a_long_answer_goes_on() {
    let mut app = App::new();
    app.mount("/mounted", Mounted);
    let app = Running::start(app).await;
    let addr = app.addr;
    let endless = tokio::spawn(async move { send(addr, "GET", "/mounted", &[]).await });
    let answer = tokio::spawn(async move { send(addr, "POST", "/mounted", &[]).await });
    pause().await;

    let (took, served) = app.stop().await;
    served.unwrap();
    assert!(took < Duration::from_secs(4), "returned after {took:?}");
    let endless = endless.await.unwrap().body;
    assert!(endless.ends_with("0\r\n\r\n"), "{endless}");
    assert!(
        endless.matches("tick").count() < TICKS as usize,
        "{endless}"
    );
    let answer = answer.await.unwrap().body;
    assert_eq!(answer.matches("tick").count(), TICKS as usize, "{answer}");
}

#[tokio::test]
async fn a_websocket_is_told_and_its_handler_finishes() {
    let finished = Arc::new(AtomicBool::new(false));
    let mut app = App::new();
    let seen = finished.clone();
    app.ws("/ws", move |_: Context, mut ws: WebSocket| {
        let seen = seen.clone();
        async move {
            while let Some(Ok(message)) = ws.recv().await {
                let _ = ws.send(message).await;
            }
            assert!(ws.recv().await.is_none());
            drop(ws);
            tokio::time::sleep(CLEANUP).await;
            seen.store(true, Ordering::SeqCst);
        }
    });
    let app = Running::start(app).await;
    let (mut client, _) = tokio_tungstenite::client_async(
        format!("ws://{}/ws", app.addr),
        TcpStream::connect(app.addr).await.unwrap(),
    )
    .await
    .unwrap();

    let told = tokio::spawn(async move {
        loop {
            match client.next().await {
                Some(Ok(Message::Close(frame))) => return frame.map(|f| f.code),
                Some(Ok(_)) => {}
                _ => return None,
            }
        }
    });
    pause().await;
    let (took, served) = app.stop().await;
    served.unwrap();
    assert!(
        finished.load(Ordering::SeqCst),
        "the handler was cut after {took:?}"
    );
    assert_eq!(told.await.unwrap(), Some(CloseCode::Away));
}

#[tokio::test]
async fn a_websocket_that_does_not_listen_is_dropped() {
    let mut app = App::new();
    app.ws("/ws", |_: Context, ws: WebSocket| async move {
        std::future::pending::<()>().await;
        drop(ws);
    });
    let app = Running::start(app).await;
    let client = tokio_tungstenite::client_async(
        format!("ws://{}/ws", app.addr),
        TcpStream::connect(app.addr).await.unwrap(),
    )
    .await
    .unwrap();
    pause().await;

    let (took, served) = app.stop().await;
    served.unwrap();
    assert!(took < Duration::from_secs(3), "returned after {took:?}");
    drop(client);
}

/// Behind the proxy nobody tells the two sides of a WebSocket.
#[cfg(feature = "proxy")]
#[tokio::test]
async fn a_proxied_websocket_does_not_hold_the_stop() {
    let mut upstream = App::new();
    upstream.ws("/ws", |_: Context, mut ws: WebSocket| async move {
        while let Some(Ok(_)) = ws.recv().await {}
    });
    let upstream = common::start(upstream).await;
    let mut app = App::new();
    let proxy = goichi::proxy::Proxy::builder([format!("http://{upstream}")]).build();
    app.proxy("/ws", proxy);
    let app = Running::start(app).await;
    let client = tokio_tungstenite::client_async(
        format!("ws://{}/ws", app.addr),
        TcpStream::connect(app.addr).await.unwrap(),
    )
    .await
    .unwrap();
    pause().await;

    let (took, served) = app.stop().await;
    served.unwrap();
    assert!(took < Duration::from_secs(3), "returned after {took:?}");
    drop(client);
}

#[tokio::test]
async fn http2_requests_finish_and_idle_connections_close() {
    let mut app = App::new();
    slow(&mut app, "/slow", Duration::from_millis(700));
    slow(&mut app, "/", Duration::ZERO);
    let app = Running::start(app).await;
    let connect = || async {
        let stream = TcpStream::connect(app.addr).await.unwrap();
        let (sender, conn) = hyper::client::conn::http2::handshake::<_, _, String>(
            TokioExecutor::new(),
            TokioIo::new(stream),
        )
        .await
        .unwrap();
        (sender, tokio::spawn(conn))
    };
    let request = |path: &str| {
        Request::get(format!("http://{}{path}", app.addr))
            .body(String::new())
            .unwrap()
    };
    let (mut idle, idle_conn) = connect().await;
    assert_eq!(idle.send_request(request("/")).await.unwrap().status(), 200);
    let (mut busy, _busy_conn) = connect().await;
    let answers = [
        tokio::spawn(busy.send_request(request("/slow"))),
        tokio::spawn(busy.send_request(request("/slow"))),
    ];
    pause().await;

    let (took, served) = app.stop().await;
    served.unwrap();
    assert!(took < Duration::from_secs(3), "returned after {took:?}");
    for answer in answers {
        assert_eq!(answer.await.unwrap().unwrap().status(), 200);
    }
    tokio::time::timeout(Duration::from_secs(1), idle_conn)
        .await
        .expect("the idle connection is closed")
        .unwrap()
        .expect("it is closed in order");
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn a_tls_handshake_does_not_hold_the_stop() {
    let app = App::new();
    let tls = goichi::tls::TlsConfig::from_pem(
        include_bytes!("tls/test-only-server.crt"),
        include_bytes!("tls/test-only-server.key"),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let stopper = app.stopper();
    let served = tokio::spawn(app.serve_tls(listener, tls));
    let mut client = TcpStream::connect(addr).await.unwrap();
    client.write_all(&[0x16, 0x03, 0x01]).await.unwrap();
    pause().await;

    stopper.stop();
    tokio::time::timeout(Duration::from_millis(500), served)
        .await
        .expect("serve returns at once")
        .unwrap()
        .unwrap();
}

/// SIGTERM and SIGINT stop the process as a `Stopper` does. The test starts
/// itself again as the app, since a signal reaches a whole process.
#[cfg(unix)]
#[tokio::test]
async fn signals_stop_the_app() {
    use std::io::{BufRead, BufReader, Read};
    use std::process::{Command, Stdio};

    const CHILD: &str = "GOICHI_STOP_TEST_CHILD";

    if std::env::var_os(CHILD).is_some() {
        let mut app = App::new();
        slow(&mut app, "/slow", Duration::from_millis(700));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        println!("\nlistening {}", listener.local_addr().unwrap());
        app.serve(listener).await.unwrap();
        println!("\nstopped in order");
        return;
    }

    for signal in ["-TERM", "-INT"] {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "signals_stop_the_app", "--nocapture"])
            .env(CHILD, "1")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let addr: SocketAddr = loop {
            let mut line = String::new();
            assert!(
                out.read_line(&mut line).unwrap() > 0,
                "the app did not start"
            );
            if let Some(addr) = line.trim().strip_prefix("listening ") {
                break addr.parse().unwrap();
            }
        };
        let answer = tokio::spawn(async move {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream
                .write_all(b"GET /slow HTTP/1.1\r\nHost: test\r\n\r\n")
                .await
                .unwrap();
            let mut answer = String::new();
            let _ = stream.read_to_string(&mut answer).await;
            answer
        });
        pause().await;
        let sent = Command::new("kill")
            .args([signal, &child.id().to_string()])
            .status()
            .unwrap();
        assert!(sent.success());
        let answer = answer.await.unwrap();
        assert!(answer.ends_with("done"), "{signal}: got {answer:?}");
        let mut rest = String::new();
        out.read_to_string(&mut rest).unwrap();
        assert!(rest.contains("stopped in order"), "{signal}: {rest}");
        assert!(child.wait().unwrap().success(), "{signal}");
    }
}
