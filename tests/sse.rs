mod common;

use std::time::Duration;

use common::{send, start};
use goichi::sse::{SseError, SseEvent};
use goichi::{App, Context};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

async fn open(addr: std::net::SocketAddr, path: &str) -> TcpStream {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    stream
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
    .expect("timed out reading the event stream");
    String::from_utf8(raw).unwrap()
}

#[tokio::test]
async fn streams_events_with_safe_fields() {
    let (report, mut reports) = mpsc::unbounded_channel::<Result<(), SseError>>();
    let mut app = App::new();
    app.get("/events", move |c: Context| {
        let report = report.clone();
        async move {
            let last = c.header("last-event-id").unwrap_or("0").to_owned();
            c.sse(move |s| async move {
                s.send(&SseEvent {
                    id: "1".into(),
                    event: "greeting".into(),
                    data: format!("after {last}\r\nsecond line\revent: forged"),
                    retry: Some(Duration::from_millis(2500)),
                })
                .await?;
                for bad in ["x\r\nevent: admin", "x\ny", "x\0"] {
                    let r = s
                        .send(&SseEvent {
                            id: bad.into(),
                            ..SseEvent::data("nope")
                        })
                        .await;
                    report.send(r).unwrap();
                    let r = s
                        .send(&SseEvent {
                            event: bad.into(),
                            ..SseEvent::data("nope")
                        })
                        .await;
                    report.send(r).unwrap();
                }
                s.send_json("json", &serde_json::json!({ "n": 1 })).await?;
                Ok(())
            })
        }
    });
    let addr = start(app).await;

    let mut stream = open(addr, "/events").await;
    let raw = read_until(&mut stream, "\r\n0\r\n\r\n").await;
    let (head, body) = raw.split_once("\r\n\r\n").unwrap();
    let head = head.to_ascii_lowercase();
    assert!(head.starts_with("http/1.1 200"));
    assert!(head.contains("content-type: text/event-stream; charset=utf-8"));
    assert!(head.contains("cache-control: no-cache"));
    assert!(head.contains("x-accel-buffering: no"));
    assert!(body.contains(
        "id: 1\nevent: greeting\nretry: 2500\ndata: after 0\ndata: second line\ndata: event: forged\n\n"
    ));
    assert!(body.contains("event: json\ndata: {\"n\":1}\n\n"));
    assert!(!body.contains("nope"));
    assert!(!body.contains("admin"));
    for _ in 0..6 {
        assert_eq!(reports.recv().await.unwrap(), Err(SseError::InvalidField));
    }
}

#[tokio::test]
async fn the_stream_learns_when_the_client_leaves() {
    let (gone, mut gone_rx) = mpsc::unbounded_channel::<(SseError, bool)>();
    let mut app = App::new();
    app.get("/ticks", move |c: Context| {
        let gone = gone.clone();
        async move {
            c.sse(move |s| async move {
                loop {
                    if let Err(err) = s.send(&SseEvent::data("tick")).await {
                        gone.send((err, s.is_closed())).unwrap();
                        return Err(err.into());
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
        }
    });
    let addr = start(app).await;

    let mut stream = open(addr, "/ticks").await;
    read_until(&mut stream, "data: tick").await;
    drop(stream);
    let (err, closed) = tokio::time::timeout(Duration::from_secs(5), gone_rx.recv())
        .await
        .expect("stream never noticed the client left")
        .unwrap();
    assert_eq!(err, SseError::Closed);
    assert!(closed);
}

#[tokio::test]
async fn closed_resolves_once_the_client_leaves() {
    let (gone, mut gone_rx) = mpsc::unbounded_channel::<()>();
    let mut app = App::new();
    app.get("/wait", move |c: Context| {
        let gone = gone.clone();
        async move {
            c.sse(move |s| async move {
                s.send(&SseEvent::data("hello")).await?;
                let ticker = s.clone();
                tokio::spawn(async move {
                    while ticker.send(&SseEvent::data("tick")).await.is_ok() {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                });
                s.closed().await;
                gone.send(()).unwrap();
                Ok(())
            })
        }
    });
    let addr = start(app).await;
    let mut stream = open(addr, "/wait").await;
    read_until(&mut stream, "data: hello").await;
    drop(stream);
    tokio::time::timeout(Duration::from_secs(5), gone_rx.recv())
        .await
        .expect("closed() never resolved")
        .unwrap();
}

#[tokio::test]
async fn a_panicking_stream_does_not_stop_the_server() {
    let mut app = App::new();
    app.get("/panic", |c: Context| async move {
        c.sse(|s| async move {
            s.send(&SseEvent::data("before")).await?;
            panic!("stream panic");
        })
    });
    app.get("/panic-now", |c: Context| async move {
        c.sse(|_| -> std::future::Ready<goichi::Result<()>> { panic!("sync panic") })
    });
    app.get("/ok", |c: Context| async move { c.text("still here") });
    let addr = start(app).await;

    let mut stream = open(addr, "/panic").await;
    let raw = read_until(&mut stream, "data: before").await;
    assert!(raw.contains("200"));
    let mut stream = open(addr, "/panic-now").await;
    read_until(&mut stream, "\r\n0\r\n\r\n").await;

    let res = send(addr, "GET", "/ok", &[]).await;
    assert_eq!((res.status, res.body.as_str()), (200, "still here"));
}
