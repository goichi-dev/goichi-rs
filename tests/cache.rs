mod common;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::Reply;
use goichi::middleware::{Cache, CacheStore, Jwt, Private};
use goichi::{App, Body, BoxError, BoxFuture, Context, Method, Next, StatusCode};
use http_body_util::StreamBody;
use hyper::body::Frame;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const SECRET: &str = "0123456789abcdef0123456789abcdef";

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

async fn get(addr: SocketAddr, path: &str) -> Reply {
    request(addr, "GET", path, &[], "").await
}

/// Routes that count their runs and answer with the count.
fn routes(app: &mut App, runs: &Arc<AtomicUsize>) {
    let count = |runs: &Arc<AtomicUsize>| runs.fetch_add(1, Ordering::SeqCst) + 1;
    let n = runs.clone();
    app.get("/n", move |c: Context| {
        let k = count(&n);
        async move {
            c.status(StatusCode::OK)
                .body("application/x-count", format!("run {k}"))
        }
    });
    let n = runs.clone();
    app.post("/n", move |mut c: Context| {
        let k = count(&n);
        async move {
            let body = c.body().await?;
            c.text(format!("run {k} {}", String::from_utf8_lossy(&body)))
        }
    });
    let n = runs.clone();
    app.get("/status/:code", move |c: Context| {
        let k = count(&n);
        async move {
            let code: u16 = c.param("code").unwrap().parse().unwrap();
            c.status(StatusCode::from_u16(code).unwrap())
                .text(format!("run {k}"))
        }
    });
    let n = runs.clone();
    app.get("/header/:name", move |c: Context| {
        let k = count(&n);
        async move {
            let name = c.param("name").unwrap();
            let value = c.query("v").unwrap_or_default();
            let mut res = c.text(format!("run {k}"))?;
            res.headers_mut().insert(
                hyper::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
            Ok(res)
        }
    });
    let n = runs.clone();
    app.get("/stream", move |_c: Context| {
        count(&n);
        async move {
            let chunks = futures_util::stream::iter([Ok::<_, BoxError>(Frame::data(
                Bytes::from_static(b"streamed"),
            ))]);
            Ok(goichi::Response::new(Body::new(StreamBody::new(chunks))))
        }
    });
    let n = runs.clone();
    app.get("/private", move |c: Context| {
        count(&n);
        async move {
            let mut res = c.text("mine")?;
            res.extensions_mut().insert(Private);
            Ok(res)
        }
    });
}

async fn app(cache: Cache) -> (SocketAddr, Arc<AtomicUsize>) {
    let runs = Arc::new(AtomicUsize::new(0));
    let mut app = App::new();
    app.wrap(cache);
    routes(&mut app, &runs);
    (common::start(app).await, runs)
}

fn runs(n: &AtomicUsize) -> usize {
    n.load(Ordering::SeqCst)
}

#[tokio::test]
async fn a_second_request_is_served_from_the_cache() {
    let (addr, n) = app(Cache::new()).await;
    let first = get(addr, "/n").await;
    assert_eq!(
        (first.body.as_str(), first.header("x-cache")),
        ("run 1", Some("MISS"))
    );
    let second = get(addr, "/n").await;
    assert_eq!(
        (
            second.status,
            second.body.as_str(),
            second.header("x-cache")
        ),
        (200, "run 1", Some("HIT"))
    );
    assert_eq!(second.header("content-type"), Some("application/x-count"));
    assert_eq!(second.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(get(addr, "/n?a=1").await.body, "run 2", "the query counts");
    assert_eq!(
        get(addr, "/N").await.body,
        "run 3",
        "the path as sent counts"
    );
    let head = request(addr, "HEAD", "/n", &[], "").await;
    assert_eq!((head.status, head.body.as_str()), (200, ""));
    assert_eq!(runs(&n), 4);
    assert_eq!(
        request(addr, "HEAD", "/n", &[], "").await.header("x-cache"),
        Some("HIT")
    );
    assert_eq!(runs(&n), 4);
    request(addr, "POST", "/n", &[], "x").await;
    request(addr, "POST", "/n", &[], "x").await;
    assert_eq!(runs(&n), 6, "POST is not cached by default");
}

#[tokio::test]
async fn requests_of_one_user_are_never_cached() {
    let (addr, n) = app(Cache::new()).await;
    for h in [
        ("Authorization", "Bearer x"),
        ("Cookie", "session=1"),
        ("Range", "bytes=0-1"),
    ] {
        for _ in 0..2 {
            let r = request(addr, "GET", "/n", &[h], "").await;
            assert_eq!(r.header("x-cache"), None, "{h:?}");
        }
    }
    assert_eq!(runs(&n), 6);
    assert_eq!(get(addr, "/n").await.header("x-cache"), Some("MISS"));
    for h in [("Authorization", "Bearer x"), ("Cookie", "session=1")] {
        let r = request(addr, "GET", "/n", &[h], "").await;
        assert_eq!(
            r.header("x-cache"),
            None,
            "a cached answer is not given to {h:?}"
        );
    }

    let runs2 = Arc::new(AtomicUsize::new(0));
    let mut app = App::new();
    app.wrap(|mut c: Context, next: Next| async move {
        if c.header("x-user").is_some() {
            c.set(Private);
        }
        Ok(next.run(c).await)
    });
    app.wrap(Cache::new());
    routes(&mut app, &runs2);
    let addr = common::start(app).await;
    request(addr, "GET", "/n", &[("X-User", "a")], "").await;
    request(addr, "GET", "/n", &[("X-User", "a")], "").await;
    assert_eq!(runs(&runs2), 2, "a request marked Private");

    let jwt = Jwt::new(SECRET).query_param("token");
    let token = jwt
        .sign(&serde_json::json!({"sub": "alice", "exp": 4_000_000_000u64}))
        .unwrap();
    let runs3 = Arc::new(AtomicUsize::new(0));
    let mut app = App::new();
    app.wrap(Cache::new());
    app.wrap(jwt);
    routes(&mut app, &runs3);
    let addr = common::start(app).await;
    let path = format!("/n?token={token}");
    assert_eq!(get(addr, &path).await.status, 200);
    assert_eq!(get(addr, &path).await.header("x-cache"), Some("MISS"));
    assert_eq!(runs(&runs3), 2, "Jwt inside the cache marks its answers");

    let runs4 = Arc::new(AtomicUsize::new(0));
    let mut app = App::new();
    app.wrap(Jwt::new(SECRET).query_param("token"));
    app.wrap(Cache::new());
    routes(&mut app, &runs4);
    let addr = common::start(app).await;
    get(addr, &path).await;
    assert_eq!(get(addr, &path).await.header("x-cache"), None);
    assert_eq!(runs(&runs4), 2, "a request Jwt let in before the cache");
}

#[tokio::test]
async fn only_plain_successful_answers_are_kept() {
    let (addr, n) = app(Cache::new()).await;
    let mut want = 0;
    for path in [
        "/status/404",
        "/status/500",
        "/status/206",
        "/status/302",
        "/status/199",
        "/header/set-cookie?v=a=1",
        "/header/cache-control?v=no-store",
        "/header/cache-control?v=PRIVATE",
        "/header/cache-control?v=max-age=0,no-cache",
        "/header/content-encoding?v=gzip",
        "/header/vary?v=Accept",
        "/stream",
        "/private",
    ] {
        get(addr, path).await;
        let again = get(addr, path).await;
        assert_ne!(again.header("x-cache"), Some("HIT"), "{path}");
        want += 2;
        assert_eq!(runs(&n), want, "{path}");
    }
    for path in [
        "/status/201",
        "/status/204",
        "/header/cache-control?v=public",
        "/header/x-other?v=1",
    ] {
        get(addr, path).await;
        let again = get(addr, path).await;
        assert_eq!(again.header("x-cache"), Some("HIT"), "{path}");
        want += 1;
    }
    assert_eq!(get(addr, "/status/201").await.status, 201);
    assert_eq!(runs(&n), want);
}

#[tokio::test]
async fn options_change_what_is_kept() {
    let (addr, n) = app(Cache::new().ttl(Duration::from_millis(300))).await;
    get(addr, "/n").await;
    get(addr, "/n").await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(get(addr, "/n").await.body, "run 2");

    let (addr, n2) = app(Cache::new().methods([Method::POST])).await;
    get(addr, "/n").await;
    get(addr, "/n").await;
    assert_eq!(runs(&n2), 2, "GET no longer cached");
    for body in ["a", "b", "a", "b"] {
        request(addr, "POST", "/n", &[], body).await;
    }
    assert_eq!(runs(&n2), 4, "the body is part of the key");
    for b in ["AAAA", "AAAA"] {
        let ct = format!("multipart/form-data; boundary={b}");
        request(
            addr,
            "POST",
            "/n",
            &[("Content-Type", &ct)],
            "--AAAA\r\n\r\nx\r\n--AAAA--\r\n",
        )
        .await;
    }
    assert_eq!(runs(&n2), 6, "multipart is not cached with the default key");

    let (addr, n3) = app(Cache::new().key(|c| c.path().to_owned())).await;
    get(addr, "/n?a=1").await;
    assert_eq!(get(addr, "/n?a=2").await.header("x-cache"), Some("HIT"));
    assert_eq!(runs(&n3), 1);

    let (addr, n4) = app(Cache::new().max_entries(1)).await;
    for path in ["/n", "/status/200", "/status/200", "/n"] {
        get(addr, path).await;
    }
    assert_eq!(runs(&n4), 3, "a full cache stores nothing new");

    let (addr, n5) = app(Cache::new().max_bytes(4)).await;
    get(addr, "/n").await;
    get(addr, "/n").await;
    assert_eq!(runs(&n5), 2, "a body over max_bytes is not kept");
    assert_eq!(runs(&n), 2);
}

#[derive(Clone, Default)]
struct SharedStore {
    values: Arc<Mutex<HashMap<String, Bytes>>>,
    calls: Arc<AtomicUsize>,
    mode: Arc<Mutex<&'static str>>,
}

impl CacheStore for SharedStore {
    fn get(&self, key: String) -> BoxFuture<Result<Option<Bytes>, BoxError>> {
        let s = self.clone();
        Box::pin(async move {
            s.calls.fetch_add(1, Ordering::SeqCst);
            let mode = *s.mode.lock().unwrap();
            match mode {
                "down" => Err("connection refused".into()),
                "panic" => panic!("store bug"),
                "slow" => {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    Ok(None)
                }
                _ => Ok(s.values.lock().unwrap().get(&key).cloned()),
            }
        })
    }

    fn set(&self, key: String, value: Bytes, _ttl: Duration) -> BoxFuture<Result<(), BoxError>> {
        let s = self.clone();
        Box::pin(async move {
            s.calls.fetch_add(1, Ordering::SeqCst);
            assert_eq!(key.len(), 64);
            assert!(key.bytes().all(|b| b.is_ascii_hexdigit()));
            s.values.lock().unwrap().insert(key, value);
            Ok(())
        })
    }
}

#[tokio::test]
async fn instances_share_a_store() {
    let store = SharedStore::default();
    let (a, na) = app(Cache::new().store(store.clone())).await;
    let (b, nb) = app(Cache::new().store(store.clone())).await;
    assert_eq!(get(a, "/n").await.body, "run 1");
    let hit = get(b, "/n").await;
    assert_eq!(
        (hit.body.as_str(), hit.header("x-cache")),
        ("run 1", Some("HIT"))
    );
    assert_eq!(hit.header("content-type"), Some("application/x-count"));
    assert_eq!((runs(&na), runs(&nb)), (1, 0));

    for v in store.values.lock().unwrap().values_mut() {
        let mut bad = v.to_vec();
        bad[4] = b'\n';
        *v = Bytes::from(bad);
    }
    assert_eq!(get(b, "/n").await.body, "run 1", "a bad value is ignored");
    assert_eq!(runs(&nb), 1);

    let (c, nc) = app(Cache::new().store(store.clone()).max_bytes(4)).await;
    get(c, "/status/200").await;
    get(c, "/status/200").await;
    assert_eq!(runs(&nc), 2, "with a store max_bytes caps each body");
}

#[tokio::test]
async fn a_store_that_is_down_slows_nothing() {
    let store = SharedStore::default();
    *store.mode.lock().unwrap() = "slow";
    let (addr, n) = app(Cache::new()
        .store(store.clone())
        .store_timeout(Duration::from_millis(100)))
    .await;
    let t0 = Instant::now();
    assert_eq!(get(addr, "/n").await.body, "run 1");
    assert!(t0.elapsed() < Duration::from_secs(1));
    let calls = store.calls.load(Ordering::SeqCst);
    for _ in 0..5 {
        assert_eq!(get(addr, "/n").await.header("x-cache"), Some("MISS"));
    }
    assert_eq!(
        store.calls.load(Ordering::SeqCst),
        calls,
        "left alone after a failure"
    );
    assert!(t0.elapsed() < Duration::from_secs(1));
    *store.mode.lock().unwrap() = "down";
    tokio::time::sleep(Duration::from_millis(1100)).await;
    get(addr, "/n").await;
    let calls = store.calls.load(Ordering::SeqCst);
    get(addr, "/n").await;
    assert_eq!(store.calls.load(Ordering::SeqCst), calls);
    *store.mode.lock().unwrap() = "up";
    tokio::time::sleep(Duration::from_millis(1100)).await;
    get(addr, "/n").await;
    assert_eq!(get(addr, "/n").await.header("x-cache"), Some("HIT"));
    assert_eq!(runs(&n), 9);
}

#[tokio::test]
async fn a_panicking_store_leaves_answers_uncached() {
    let store = SharedStore::default();
    *store.mode.lock().unwrap() = "panic";
    let (addr, n) = app(Cache::new().store(store.clone())).await;
    let r = get(addr, "/n").await;
    assert_eq!((r.status, r.body.as_str()), (200, "run 1"));
    assert_eq!(get(addr, "/n").await.body, "run 2");
    assert_eq!(runs(&n), 2);
}

#[tokio::test]
async fn an_answer_to_an_api_key_is_not_kept() {
    async fn api_key(c: Context, next: Next) -> goichi::Result<goichi::Response> {
        match c.header("x-api-key") {
            Some("a" | "b") => Ok(next.run(c).await),
            _ => Err(goichi::Error::unauthorized()),
        }
    }
    let mut app = App::new();
    app.wrap(Cache::new());
    app.wrap(api_key);
    app.get("/me", |c: Context| async move {
        let key = c.header("x-api-key").unwrap_or("").to_owned();
        c.text(key)
    });
    let addr = common::start(app).await;
    for key in ["a", "b"] {
        let r = request(addr, "GET", "/me", &[("X-API-Key", key)], "").await;
        assert_eq!((r.status, r.body.as_str()), (200, key));
    }
    let r = request(addr, "GET", "/me", &[], "").await;
    assert_eq!(r.status, 401, "{}", r.body);
}
