mod common;

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::start;
use goichi::middleware::{
    Jwt, RejectedRecords, RequestId, RequestLog, RequestLogWriter, RequestRecord,
};
use goichi::{App, BoxError, BoxFuture, Context, Error, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

type Answer = Arc<dyn Fn(usize) -> BoxFuture<Result<(), BoxError>> + Send + Sync>;

#[derive(Clone)]
struct Memory {
    records: Arc<Mutex<Vec<RequestRecord>>>,
    calls: Arc<AtomicUsize>,
    answer: Answer,
}

impl Memory {
    fn new() -> Self {
        Self::answering(|_| Box::pin(async { Ok(()) }))
    }

    fn answering(
        answer: impl Fn(usize) -> BoxFuture<Result<(), BoxError>> + Send + Sync + 'static,
    ) -> Self {
        Self {
            records: Arc::default(),
            calls: Arc::default(),
            answer: Arc::new(answer),
        }
    }

    fn take(&self) -> Vec<RequestRecord> {
        std::mem::take(&mut self.records.lock().unwrap())
    }
}

impl RequestLogWriter for Memory {
    fn write(&self, records: Arc<[RequestRecord]>) -> BoxFuture<Result<(), BoxError>> {
        let this = self.clone();
        Box::pin(async move {
            let call = this.calls.fetch_add(1, Ordering::SeqCst) + 1;
            (this.answer)(call).await?;
            this.records.lock().unwrap().extend_from_slice(&records);
            Ok(())
        })
    }
}

async fn send(addr: std::net::SocketAddr, raw: &str) {
    let mut conn = tokio::net::TcpStream::connect(addr).await.unwrap();
    conn.write_all(raw.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    conn.read_to_end(&mut answer).await.unwrap();
}

async fn call(app: &mut App) {
    let req = http::Request::get("/").body(goichi::Body::empty()).unwrap();
    assert_eq!(app.test(req).await.unwrap().status(), 204);
}

fn request(method: &str, target: &str, headers: &str, body: &str) -> String {
    format!(
        "{method} {target} HTTP/1.1\r\nHost: a\r\nConnection: close\r\nAuthorization: Bearer hunter2\r\nCookie: s=hunter2\r\nContent-Length: {}\r\n{headers}\r\n{body}",
        body.len()
    )
}

#[tokio::test]
async fn a_record_says_what_happened_without_the_secrets() {
    let memory = Memory::new();
    let log = RequestLog::new(memory.clone())
        .bodies(true)
        .max_body(100)
        .secrets(["National-ID"])
        .skip_paths(["/healthz"])
        .skip(|c| c.path() == "/skip");
    let mut app = App::new();
    app.wrap(log.clone()).wrap(RequestId::new());
    app.post("/login/:id", |mut c: Context| async move {
        let _ = c.body().await?;
        RequestLog::note(&c, "user", c.param("id").unwrap_or_default());
        c.json(&serde_json::json!({ "access_token": "hunter2", "ok": true }))
    });
    app.post("/unread", |c: Context| async move { c.no_content() });
    app.get(
        "/reset/:token",
        |c: Context| async move { c.text("hunter2") },
    );
    app.get("/boom", |c: Context| async move {
        if c.path() == "/boom" {
            panic!("x");
        }
        c.no_content()
    });
    app.get("/fail", |_: Context| async move {
        Err::<goichi::Response, _>(Error::new(StatusCode::IM_A_TEAPOT, "no"))
    });
    app.get("/healthz", |c: Context| async move { c.text("ok") });
    app.get("/skip", |c: Context| async move { c.text("ok") });
    app.get("/me", |c: Context| async move { c.text("me") })
        .wrap(Jwt::new(SECRET));
    let addr = start(app).await;

    let json = "Content-Type: application/json; charset=utf-8\r\n";
    let form = "Content-Type: application/x-www-form-urlencoded\r\n";
    let long = format!(r#"{{"a":"{}","password":"hunter2"}}"#, "ก".repeat(100));
    let cut = format!(r#"{{"a":"{}"#, "ก".repeat(31));
    let cases = [
        (
            request(
                "POST",
                "/login/42?api_key=hunter2&x=1&code=hunter2",
                json,
                r#"{"user":"a","Password":"hunter2","nationalId":["hunter2"]}"#,
            ),
            (
                "/login/42",
                Some("api_key=***&x=1&code=***"),
                200,
                Some((r#"{"user":"a","Password":"***","nationalId":"***"}"#, false)),
            ),
        ),
        (
            request("GET", "/reset/hunter2", "", ""),
            ("/reset/***", None, 200, None),
        ),
        (request("GET", "/boom", "", ""), ("/boom", None, 500, None)),
        (request("GET", "/fail", "", ""), ("/fail", None, 418, None)),
        (request("GET", "/nope", "", ""), ("/nope", None, 404, None)),
        (request("GET", "/me", "", ""), ("/me", None, 401, None)),
        (request("GET", "/healthz", "", ""), ("", None, 0, None)),
        (request("GET", "/skip", "", ""), ("", None, 0, None)),
        (
            request(
                "POST",
                "/login/1",
                "Content-Type: text/plain\r\n",
                "hunter2",
            ),
            ("/login/1", None, 200, None),
        ),
        (
            request("POST", "/unread", json, r#"{"password":"hunter2"}"#),
            ("/unread", None, 204, None),
        ),
        (
            request(
                "POST",
                "/login/1",
                form,
                "user%5Bpassword%5D=hunter2&a=b&client%5fsecret=hunter2",
            ),
            (
                "/login/1",
                None,
                200,
                Some(("user%5Bpassword%5D=***&a=b&client%5fsecret=***", false)),
            ),
        ),
        (
            request("POST", "/login/1", json, r#"{"password":"hunter2"#),
            ("/login/1", None, 200, Some(("", true))),
        ),
        (
            request("POST", "/login/1", json, &long),
            ("/login/1", None, 200, Some((&cut, true))),
        ),
    ];
    for (raw, _) in &cases {
        send(addr, raw).await;
    }
    log.close().await;
    let records = memory.take();
    let want: Vec<_> = cases.iter().map(|c| c.1).filter(|w| w.2 != 0).collect();
    assert_eq!(records.len(), want.len());
    for (r, (path, query, status, body)) in records.iter().zip(want) {
        let kept = r.request_body.as_ref().map(|b| (b.text.as_str(), b.cut));
        assert_eq!(
            (r.path.as_str(), r.query.as_deref(), r.status, kept),
            (path, query, status, body)
        );
        assert!(!format!("{r:?}").contains("hunter2"), "{r:?}");
        assert!(r.request_id.is_some() && r.ip.is_some_and(|ip| ip.is_loopback()));
        assert_eq!(r.id[6] >> 4, 7);
    }
    assert_eq!(records[0].route.as_deref(), Some("/login/:id"));
    assert_eq!(records[0].notes, [("user".to_owned(), "42".to_owned())]);
    assert_eq!(records[0].request_bytes, Some(58));
    assert_eq!(
        records[0].response_body.as_ref().unwrap().text,
        r#"{"access_token":"***","ok":true}"#
    );
    assert_eq!(records[7].request_bytes, Some(22));
}

#[tokio::test]
async fn a_client_that_leaves_is_recorded() {
    let memory = Memory::new();
    let log = RequestLog::new(memory.clone());
    let mut app = App::new();
    app.wrap(log.clone());
    app.get("/slow", |c: Context| async move {
        tokio::time::sleep(Duration::from_secs(20)).await;
        c.no_content()
    });
    let addr = start(app).await;
    let mut conn = tokio::net::TcpStream::connect(addr).await.unwrap();
    conn.write_all(request("GET", "/slow", "", "").as_bytes())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(conn);
    tokio::time::timeout(Duration::from_secs(5), async {
        while log.stats().waiting + log.stats().written as usize == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    log.close().await;
    assert_eq!(memory.take()[0].status, 499);
}

struct Case {
    name: &'static str,
    writer: Memory,
    max_bytes: usize,
    requests: usize,
    after: u64,
    written: u64,
    dropped: u64,
    calls: usize,
    closes: u64,
}

#[tokio::test(start_paused = true)]
async fn requests_never_wait_and_every_record_is_counted() {
    let down = || Box::pin(async { Err("down".into()) }) as BoxFuture<Result<(), BoxError>>;
    let ok = || Box::pin(async { Ok(()) }) as BoxFuture<Result<(), BoxError>>;
    let case = |name, writer| Case {
        name,
        writer,
        max_bytes: 16 << 20,
        requests: 5,
        after: 5,
        written: 0,
        dropped: 0,
        calls: 1,
        closes: 0,
    };
    for c in [
        Case {
            requests: 1234,
            after: 2,
            written: 1234,
            calls: 3,
            ..case("full batches", Memory::new())
        },
        Case {
            requests: 10,
            after: 0,
            calls: 0,
            ..case("closed at once", Memory::new())
        },
        Case {
            requests: 700,
            after: 60,
            written: 700,
            calls: 5,
            ..case(
                "comes back",
                Memory::answering(move |n| if n < 4 { down() } else { ok() }),
            )
        },
        Case {
            max_bytes: 100 * 600,
            requests: 5000,
            after: 3600,
            dropped: 4900,
            calls: 124,
            closes: 5,
            ..case("stays away", Memory::answering(move |_| down()))
        },
        Case {
            closes: 5,
            ..case(
                "never answers",
                Memory::answering(|_| Box::pin(std::future::pending())),
            )
        },
        Case {
            written: 3,
            dropped: 2,
            ..case(
                "refuses some",
                Memory::answering(|_| {
                    Box::pin(async {
                        Err(RejectedRecords {
                            count: 2,
                            reason: "x".into(),
                        }
                        .into())
                    })
                }),
            )
        },
        Case {
            dropped: 5,
            ..case(
                "refuses more than there are",
                Memory::answering(|_| {
                    Box::pin(async {
                        Err(RejectedRecords {
                            count: 99,
                            reason: "x".into(),
                        }
                        .into())
                    })
                }),
            )
        },
        Case {
            after: 20,
            written: 5,
            calls: 2,
            ..case(
                "panics",
                Memory::answering(move |n| if n == 1 { panic!("x\n") } else { ok() }),
            )
        },
    ] {
        let log = RequestLog::new(c.writer.clone()).max_bytes(c.max_bytes);
        let mut app = App::new();
        app.wrap(log.clone());
        app.get("/", |c: Context| async move { c.no_content() });
        let start = tokio::time::Instant::now();
        for _ in 0..c.requests {
            call(&mut app).await;
        }
        assert_eq!(
            start.elapsed(),
            Duration::ZERO,
            "{}: requests waited",
            c.name
        );
        tokio::time::sleep(Duration::from_secs(c.after)).await;
        let stats = log.stats();
        assert_eq!(stats.written, c.written, "{}: {stats:?}", c.name);
        assert!(
            stats.dropped.abs_diff(c.dropped) < 20,
            "{}: {stats:?}",
            c.name
        );
        assert!(stats.waiting_bytes <= c.max_bytes, "{}: {stats:?}", c.name);
        assert_eq!(c.writer.calls.load(Ordering::SeqCst), c.calls, "{}", c.name);
        let start = tokio::time::Instant::now();
        log.close().await;
        log.close().await;
        assert!(
            start.elapsed() <= Duration::from_secs(c.closes),
            "{}: {:?}",
            c.name,
            start.elapsed()
        );
        call(&mut app).await;
        let stats = log.stats();
        assert_eq!((stats.waiting, stats.waiting_bytes), (0, 0), "{}", c.name);
        assert_eq!(
            stats.written + stats.dropped,
            c.requests as u64 + 1,
            "{}: {stats:?}",
            c.name
        );
        let mut ids: HashMap<[u8; 16], usize> = HashMap::new();
        for r in c.writer.take() {
            *ids.entry(r.id).or_default() += 1;
        }
        assert!(ids.values().all(|n| *n == 1), "{}: doubles", c.name);
    }
}

#[tokio::test(start_paused = true)]
async fn an_app_that_is_gone_takes_its_log_along() {
    let memory = Memory::new();
    let mut app = App::new();
    app.wrap(RequestLog::new(memory.clone()));
    app.get("/", |c: Context| async move { c.no_content() });
    call(&mut app).await;
    drop(app);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(memory.take().len(), 1);
}
