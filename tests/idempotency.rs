mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use common::Reply;
use goichi::middleware::{Claims, Idempotency, IdempotencyStore, Reserved};
use goichi::{App, Body, BoxError, BoxFuture, Context, Error, Method, Next, StatusCode};
use http_body_util::StreamBody;
use hyper::body::Frame;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> Reply {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await.unwrap();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap();
    let mut lines = head.lines();
    let status = lines
        .next()
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let headers = lines
        .filter_map(|l| l.split_once(": "))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    Reply {
        status,
        headers,
        body: body.to_owned(),
    }
}

async fn post(addr: SocketAddr, path: &str, key: &str, body: &str) -> Reply {
    request(
        addr,
        "POST",
        path,
        &[
            ("Idempotency-Key", key),
            ("Content-Type", "application/json"),
        ],
        body,
    )
    .await
}

/// An app whose routes count their runs; `/orders` answers 201 with a new id.
async fn app(idem: Idempotency) -> (SocketAddr, Arc<AtomicUsize>) {
    let runs = Arc::new(AtomicUsize::new(0));
    let mut app = App::new();
    app.wrap(idem);
    let n = runs.clone();
    app.post("/orders", move |mut c: Context| {
        let n = n.clone();
        async move {
            let body = c.body().await?;
            let id = n.fetch_add(1, Ordering::SeqCst) + 1;
            let mut res = c.status(StatusCode::CREATED).json(&serde_json::json!({
                "id": id,
                "got": String::from_utf8_lossy(&body),
            }))?;
            res.headers_mut()
                .insert("location", format!("/orders/{id}").parse().unwrap());
            res.headers_mut()
                .insert("x-other", "dropped".parse().unwrap());
            Ok(res)
        }
    });
    let n = runs.clone();
    app.patch("/orders", move |c: Context| {
        let n = n.clone();
        async move {
            n.fetch_add(1, Ordering::SeqCst);
            c.text("patched")
        }
    });
    let n = runs.clone();
    app.put("/orders", move |c: Context| {
        let n = n.clone();
        async move {
            n.fetch_add(1, Ordering::SeqCst);
            c.text("put")
        }
    });
    let n = runs.clone();
    app.post("/status/:code", move |c: Context| {
        let n = n.clone();
        async move {
            n.fetch_add(1, Ordering::SeqCst);
            let code: u16 = c.param("code").unwrap().parse().unwrap();
            c.status(StatusCode::from_u16(code).unwrap()).text("answer")
        }
    });
    let n = runs.clone();
    app.post("/fail", move |_c: Context| {
        let n = n.clone();
        async move {
            n.fetch_add(1, Ordering::SeqCst);
            Err::<goichi::Response, _>(Error::bad_request("bad input"))
        }
    });
    let n = runs.clone();
    app.post("/panic", move |_c: Context| {
        let n = n.clone();
        async move {
            n.fetch_add(1, Ordering::SeqCst);
            if n.load(Ordering::SeqCst) < 1000 {
                panic!("boom");
            }
            Ok(goichi::Response::new(Body::empty()))
        }
    });
    let n = runs.clone();
    app.post("/stream", move |_c: Context| {
        let n = n.clone();
        async move {
            n.fetch_add(1, Ordering::SeqCst);
            let chunks = futures_util::stream::iter([Ok::<_, BoxError>(Frame::data(
                Bytes::from_static(b"streamed"),
            ))]);
            Ok(goichi::Response::new(Body::new(StreamBody::new(chunks))))
        }
    });
    let n = runs.clone();
    app.post("/big", move |c: Context| {
        let n = n.clone();
        async move {
            n.fetch_add(1, Ordering::SeqCst);
            c.text("x".repeat(2000))
        }
    });
    let n = runs.clone();
    app.post("/slow", move |c: Context| {
        let n = n.clone();
        async move {
            tokio::time::sleep(Duration::from_millis(600)).await;
            let id = n.fetch_add(1, Ordering::SeqCst) + 1;
            c.text(format!("slow {id}"))
        }
    });
    let n = runs.clone();
    app.post("/upload", move |c: Context| {
        let n = n.clone();
        async move {
            let id = n.fetch_add(1, Ordering::SeqCst) + 1;
            c.text(format!("upload {id}"))
        }
    });
    (common::start(app).await, runs)
}

fn runs(n: &AtomicUsize) -> usize {
    n.load(Ordering::SeqCst)
}

#[tokio::test]
async fn a_retry_gets_the_first_answer() {
    let (addr, n) = app(Idempotency::new()).await;
    let first = post(addr, "/orders", "k-1", r#"{"item":"ข้าว"}"#).await;
    assert_eq!(first.status, 201);
    assert_eq!(first.header("location"), Some("/orders/1"));
    assert_eq!(first.header("idempotent-replayed"), None);
    let again = post(addr, "/orders", "k-1", r#"{"item":"ข้าว"}"#).await;
    assert_eq!(
        (again.status, again.body.as_str()),
        (201, first.body.as_str())
    );
    assert_eq!(again.header("location"), Some("/orders/1"));
    assert_eq!(again.header("content-type"), first.header("content-type"));
    assert_eq!(again.header("idempotent-replayed"), Some("true"));
    assert_eq!(again.header("x-other"), None);
    assert_eq!(again.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(runs(&n), 1);

    let quoted = post(addr, "/orders", "\"k-1\"", r#"{"item":"ข้าว"}"#).await;
    assert_eq!(
        quoted.header("idempotent-replayed"),
        Some("true"),
        "a quoted key is the same key"
    );
    assert!(
        post(addr, "/orders", "k-2", r#"{"item":"ข้าว"}"#)
            .await
            .body
            .contains("\"id\":2")
    );
    let charset = request(
        addr,
        "POST",
        "/orders",
        &[
            ("Idempotency-Key", "k-1"),
            ("Content-Type", "Application/JSON; charset=utf-8"),
        ],
        r#"{"item":"ข้าว"}"#,
    )
    .await;
    assert_eq!(charset.status, 201, "only the media type counts");

    request(addr, "POST", "/orders", &[], "{}").await;
    request(addr, "POST", "/orders", &[], "{}").await;
    assert_eq!(runs(&n), 4, "no key, no protection");
    request(addr, "PATCH", "/orders", &[("Idempotency-Key", "p")], "").await;
    let p = request(addr, "PATCH", "/orders", &[("Idempotency-Key", "p")], "").await;
    assert_eq!(
        (p.body.as_str(), p.header("idempotent-replayed")),
        ("patched", Some("true"))
    );
    request(addr, "PUT", "/orders", &[("Idempotency-Key", "p")], "").await;
    request(addr, "PUT", "/orders", &[("Idempotency-Key", "p")], "").await;
    assert_eq!(runs(&n), 7, "PUT is not covered by default");
}

#[tokio::test]
async fn a_key_reused_for_another_request_gets_422() {
    let (addr, n) = app(Idempotency::new()).await;
    post(addr, "/orders?a=1", "k", "{}").await;
    for (path, ct, body) in [
        ("/orders?a=1", "application/json", "{ }"),
        ("/orders?a=2", "application/json", "{}"),
        ("/orders", "application/json", "{}"),
        ("/orders?a=1", "text/plain", "{}"),
        ("/upload?a=1", "application/json", "{}"),
    ] {
        let r = request(
            addr,
            "POST",
            path,
            &[("Idempotency-Key", "k"), ("Content-Type", ct)],
            body,
        )
        .await;
        assert_eq!(r.status, 422, "{path} {ct} {body}");
        assert_eq!(
            r.body,
            r#"{"error":"Idempotency-Key was used for a different request"}"#
        );
    }
    let other_host = {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"POST /orders?a=1 HTTP/1.1\r\nHost: other\r\nConnection: close\r\nIdempotency-Key: k\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
            .await
            .unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.unwrap();
        raw
    };
    assert!(other_host.starts_with("HTTP/1.1 422"), "{other_host}");
    assert_eq!(runs(&n), 1);
}

#[tokio::test]
async fn a_retry_while_the_first_runs_gets_409() {
    let (addr, n) = app(Idempotency::new()).await;
    let first = tokio::spawn(async move { post(addr, "/slow", "k", "").await });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let busy = post(addr, "/slow", "k", "").await;
    assert_eq!(busy.status, 409);
    assert_eq!(
        busy.body,
        r#"{"error":"a request with this Idempotency-Key is in progress"}"#
    );
    assert_eq!(first.await.unwrap().body, "slow 1");
    assert_eq!(post(addr, "/slow", "k", "").await.body, "slow 1");
    assert_eq!(runs(&n), 1);

    let (addr, n) = app(Idempotency::new().lock_timeout(Duration::from_millis(200))).await;
    let first = tokio::spawn(async move { post(addr, "/slow", "k", "").await });
    tokio::time::sleep(Duration::from_millis(350)).await;
    assert_eq!(
        post(addr, "/slow", "k", "").await.body,
        "slow 2",
        "the lock ran out"
    );
    first.await.unwrap();
    assert_eq!(runs(&n), 2);
}

#[tokio::test]
async fn failures_are_not_kept() {
    let (addr, n) = app(Idempotency::new().max_body_size(1000)).await;
    let mut want = 0;
    for path in [
        "/status/500",
        "/status/503",
        "/status/408",
        "/status/429",
        "/fail",
        "/panic",
        "/stream",
        "/big",
    ] {
        for _ in 0..2 {
            let r = post(addr, path, "k", "").await;
            assert_eq!(r.header("idempotent-replayed"), None, "{path}");
        }
        want += 2;
        assert_eq!(runs(&n), want, "{path} ran once only");
    }
    for path in ["/status/400", "/status/404", "/status/200", "/status/302"] {
        post(addr, path, path, "").await;
        let r = post(addr, path, path, "").await;
        assert_eq!(r.header("idempotent-replayed"), Some("true"), "{path}");
        want += 1;
    }
    assert_eq!(runs(&n), want);
    let (addr, n) = app(Idempotency::new()).await;
    post(addr, "/big", "k", "").await;
    post(addr, "/big", "k", "").await;
    assert_eq!(runs(&n), 1, "2000 bytes are within the default");
}

#[tokio::test]
async fn bad_keys_get_400() {
    let (addr, n) = app(Idempotency::new()).await;
    let long = "a".repeat(256);
    for key in ["a b", "a,b", "\"\"", "\"a\\x\"", long.as_str()] {
        let r = post(addr, "/orders", key, "{}").await;
        assert_eq!(r.status, 400, "{key}");
        assert_eq!(r.body, r#"{"error":"malformed Idempotency-Key header"}"#);
    }
    let twice = request(
        addr,
        "POST",
        "/orders",
        &[("Idempotency-Key", "a"), ("Idempotency-Key", "a")],
        "{}",
    )
    .await;
    assert_eq!(twice.status, 400);
    assert_eq!(runs(&n), 0);

    let (addr, n) = app(Idempotency::new().required()).await;
    let r = request(addr, "POST", "/orders", &[], "{}").await;
    assert_eq!(
        (r.status, r.body.as_str()),
        (400, r#"{"error":"Idempotency-Key header is required"}"#)
    );
    assert_eq!(request(addr, "GET", "/orders", &[], "").await.status, 405);
    assert_eq!(post(addr, "/orders", "k", "{}").await.status, 201);
    assert_eq!(runs(&n), 1);

    let (addr, n) = app(Idempotency::new().required().methods([Method::PUT])).await;
    assert_eq!(
        request(addr, "POST", "/orders", &[], "{}").await.status,
        201
    );
    assert_eq!(request(addr, "PUT", "/orders", &[], "").await.status, 400);
    assert_eq!(runs(&n), 1);
}

#[tokio::test]
async fn keys_belong_to_their_sender() {
    let (addr, n) = app(Idempotency::new()).await;
    for auth in ["Bearer alice", "Bearer bob"] {
        let r = request(
            addr,
            "POST",
            "/orders",
            &[("Idempotency-Key", "k"), ("Authorization", auth)],
            "{}",
        )
        .await;
        assert_eq!(r.header("idempotent-replayed"), None, "{auth}");
    }
    let r = request(
        addr,
        "POST",
        "/orders",
        &[("Idempotency-Key", "k"), ("Authorization", "Bearer bob")],
        "{}",
    )
    .await;
    assert_eq!(r.header("idempotent-replayed"), Some("true"));
    post(addr, "/orders", "k", "{}").await;
    assert_eq!(runs(&n), 3, "no Authorization is its own scope");

    let (addr, n) =
        app(Idempotency::new().scope(|c| c.header("x-tenant").unwrap_or("").to_owned())).await;
    for tenant in ["a", "b", "a"] {
        request(
            addr,
            "POST",
            "/orders",
            &[("Idempotency-Key", "k"), ("X-Tenant", tenant)],
            "{}",
        )
        .await;
    }
    assert_eq!(runs(&n), 2);

    let runs_jwt = Arc::new(AtomicUsize::new(0));
    let mut app = App::new();
    app.wrap(|mut c: Context, next: Next| async move {
        if let Some(user) = c.header("x-user").map(str::to_owned) {
            let mut claims = serde_json::Map::new();
            claims.insert("sub".into(), user.into());
            claims.insert("iss".into(), "test".into());
            c.set(Claims(claims));
        }
        Ok(next.run(c).await)
    });
    app.wrap(Idempotency::new());
    let n = runs_jwt.clone();
    app.post("/orders", move |c: Context| {
        let n = n.clone();
        async move {
            n.fetch_add(1, Ordering::SeqCst);
            c.text("ok")
        }
    });
    let addr = common::start(app).await;
    for (user, auth) in [
        ("alice", "Bearer x"),
        ("alice", "Bearer y"),
        ("bob", "Bearer x"),
    ] {
        request(
            addr,
            "POST",
            "/orders",
            &[
                ("Idempotency-Key", "k"),
                ("X-User", user),
                ("Authorization", auth),
            ],
            "",
        )
        .await;
    }
    assert_eq!(
        runs(&runs_jwt),
        2,
        "the token's subject is the scope, not the header"
    );
}

#[tokio::test]
async fn a_new_multipart_boundary_is_the_same_request() {
    let (addr, n) = app(Idempotency::new()).await;
    let mut replayed = Vec::new();
    for b in ["AAAA", "BBBBBB"] {
        let body = format!(
            "--{b}\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nvalue\r\n--{b}--\r\n"
        );
        let ct = format!("multipart/form-data; boundary={b}");
        let r = request(
            addr,
            "POST",
            "/upload",
            &[("Idempotency-Key", "k"), ("Content-Type", &ct)],
            &body,
        )
        .await;
        replayed.push((r.status, r.header("idempotent-replayed").map(str::to_owned)));
    }
    assert_eq!(replayed, [(200, None), (200, Some("true".to_owned()))]);
    assert_eq!(runs(&n), 1);
    let body = "--CC\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nother\r\n--CC--\r\n";
    let r = request(
        addr,
        "POST",
        "/upload",
        &[
            ("Idempotency-Key", "k"),
            ("Content-Type", "multipart/form-data; boundary=CC"),
        ],
        body,
    )
    .await;
    assert_eq!(r.status, 422);
}

struct BrokenStore {
    slow: bool,
    panic: bool,
}

impl IdempotencyStore for BrokenStore {
    fn reserve(&self, _: String, _: String, _: Duration) -> BoxFuture<Result<Reserved, BoxError>> {
        let (slow, panic) = (self.slow, self.panic);
        Box::pin(async move {
            if panic {
                panic!("store bug");
            }
            if slow {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            Err("connection refused".into())
        })
    }
    fn save(&self, _: String, _: String, _: Bytes, _: Duration) -> BoxFuture<Result<(), BoxError>> {
        Box::pin(async { Ok(()) })
    }
    fn release(&self, _: String, _: String) -> BoxFuture<Result<(), BoxError>> {
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn a_failing_store_means_503_not_an_unprotected_run() {
    for (slow, panic) in [(false, false), (true, false), (false, true)] {
        let idem = Idempotency::new()
            .store(BrokenStore { slow, panic })
            .store_timeout(Duration::from_millis(200));
        let (addr, n) = app(idem).await;
        let t0 = std::time::Instant::now();
        let r = post(addr, "/orders", "k", "{}").await;
        assert_eq!(
            (r.status, r.body.as_str()),
            (503, r#"{"error":"try again later"}"#)
        );
        assert_eq!(r.header("retry-after"), Some("1"));
        assert!(t0.elapsed() < Duration::from_secs(2), "slow={slow}");
        assert_eq!(runs(&n), 0);
    }
}

#[tokio::test]
async fn a_full_memory_store_answers_503_and_old_answers_expire() {
    let (addr, n) = app(Idempotency::new().max_entries(1)).await;
    let first = tokio::spawn(async move { post(addr, "/slow", "a", "").await });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(post(addr, "/orders", "b", "{}").await.status, 503);
    first.await.unwrap();
    assert_eq!(
        post(addr, "/orders", "b", "{}").await.status,
        201,
        "a kept answer makes room"
    );
    assert_eq!(runs(&n), 2);

    let (addr, n) = app(Idempotency::new().ttl(Duration::from_millis(300))).await;
    post(addr, "/orders", "k", "{}").await;
    post(addr, "/orders", "k", "{}").await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let r = post(addr, "/orders", "k", "{}").await;
    assert_eq!(r.header("idempotent-replayed"), None);
    assert_eq!(runs(&n), 2);

    let (addr, n) = app(Idempotency::new().max_bytes(50)).await;
    post(addr, "/orders", "k", "{}").await;
    post(addr, "/orders", "k", "{}").await;
    assert_eq!(runs(&n), 2, "an answer over max_bytes is not kept");
}

#[tokio::test]
async fn two_api_keys_do_not_share_an_answer() {
    let (addr, n) = app(Idempotency::new()).await;
    let send = |headers: Vec<(&'static str, &'static str)>| async move {
        let mut all = vec![("Idempotency-Key", "k")];
        all.extend(headers);
        let r = request(addr, "POST", "/orders", &all, "{}").await;
        r.header("idempotent-replayed").is_some()
    };
    assert!(!send(vec![("X-API-Key", "a")]).await);
    assert!(send(vec![("X-API-Key", "a")]).await);
    assert!(!send(vec![("X-API-Key", "b")]).await, "another key");
    assert!(!send(vec![]).await, "no key");
    assert!(!send(vec![("Authorization", "a")]).await, "another header");
    assert!(!send(vec![("X-API-Key", "a"), ("Authorization", "x")]).await);
    assert_eq!(runs(&n), 5);
}
