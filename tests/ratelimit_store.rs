mod common;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::send;
use goichi::middleware::{RateLimit, RateLimitStore};
use goichi::{App, BoxError, BoxFuture, Context};

#[derive(Clone, Default)]
struct MemStore {
    counts: Arc<Mutex<HashMap<String, (u64, Instant)>>>,
    calls: Arc<AtomicUsize>,
}

impl RateLimitStore for MemStore {
    fn add(&self, key: String, window: Duration) -> BoxFuture<Result<(u64, Duration), BoxError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut counts = self.counts.lock().unwrap();
        let now = Instant::now();
        let entry = counts.entry(key).or_insert((0, now + window));
        if now >= entry.1 {
            *entry = (0, now + window);
        }
        entry.0 += 1;
        let answer = (entry.0, entry.1 - now);
        Box::pin(async move { Ok(answer) })
    }
}

#[derive(Clone, Copy)]
enum Fault {
    Error,
    Slow,
    Panic,
    Zero,
}

#[derive(Clone)]
struct Broken {
    fault: Fault,
    calls: Arc<AtomicUsize>,
}

impl RateLimitStore for Broken {
    fn add(&self, _: String, window: Duration) -> BoxFuture<Result<(u64, Duration), BoxError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let fault = self.fault;
        if let Fault::Panic = fault {
            panic!("store bug");
        }
        Box::pin(async move {
            match fault {
                Fault::Error => Err("redis down".into()),
                Fault::Slow => {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    Ok((1, window))
                }
                Fault::Zero => Ok((0, window)),
                Fault::Panic => unreachable!(),
            }
        })
    }
}

async fn server(limit: RateLimit) -> SocketAddr {
    let mut app = App::new();
    app.wrap(limit);
    app.get("/", |c: Context| async move { c.text("ok") });
    common::start(app).await
}

#[tokio::test]
async fn instances_share_one_budget() {
    let store = MemStore::default();
    let limit = || RateLimit::new(3, Duration::from_secs(60)).store("api", store.clone());
    let (one, two) = (server(limit()).await, server(limit()).await);
    for addr in [one, two, one] {
        assert_eq!(send(addr, "GET", "/", &[]).await.status, 200);
    }
    let over = send(two, "GET", "/", &[]).await;
    assert_eq!(over.status, 429);
    assert_eq!(over.body, r#"{"error":"too many requests, slow down"}"#);
    let retry: u64 = over.header("retry-after").unwrap().parse().unwrap();
    assert!((59..=60).contains(&retry), "{retry}");

    let keys: Vec<String> = store.counts.lock().unwrap().keys().cloned().collect();
    assert_eq!(keys, ["api:i00000000000000000000ffff7f000001"]);
}

#[tokio::test]
async fn named_keys_are_hashed_as_in_go() {
    let store = MemStore::default();
    let addr = server(
        RateLimit::new(5, Duration::from_secs(60))
            .key(|c| c.header("x-user").unwrap_or_default().to_owned())
            .store("login", store.clone()),
    )
    .await;
    send(addr, "GET", "/", &[("x-user", "user-1")]).await;
    send(addr, "GET", "/", &[]).await;
    let mut keys: Vec<String> = store.counts.lock().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "login:i00000000000000000000ffff7f000001",
            "login:kc6c289e49e9c05b2145860387b73bcb1",
        ]
    );
}

#[tokio::test]
async fn sends_rate_limit_headers() {
    let addr = server(RateLimit::new(2, Duration::from_secs(10)).headers(true)).await;
    let first = send(addr, "GET", "/", &[]).await;
    assert_eq!(first.header("ratelimit-limit"), Some("2"));
    assert_eq!(first.header("ratelimit-remaining"), Some("1"));
    assert_eq!(first.header("ratelimit-reset"), Some("5"));
    send(addr, "GET", "/", &[]).await;
    let over = send(addr, "GET", "/", &[]).await;
    assert_eq!(over.status, 429);
    assert_eq!(over.header("ratelimit-remaining"), Some("0"));
    assert!(over.header("retry-after").is_some());

    let store = MemStore::default();
    let addr = server(
        RateLimit::new(2, Duration::from_secs(10))
            .store("h", store)
            .headers(true),
    )
    .await;
    let first = send(addr, "GET", "/", &[]).await;
    assert_eq!(first.header("ratelimit-remaining"), Some("1"));
    assert_eq!(first.header("ratelimit-reset"), Some("10"));

    let plain = server(RateLimit::new(2, Duration::from_secs(10))).await;
    assert!(
        send(plain, "GET", "/", &[])
            .await
            .header("ratelimit-limit")
            .is_none()
    );
}

#[tokio::test]
async fn a_failing_store_falls_back_to_local_counting() {
    for fault in [Fault::Error, Fault::Slow, Fault::Panic, Fault::Zero] {
        let calls = Arc::new(AtomicUsize::new(0));
        let addr = server(
            RateLimit::new(2, Duration::from_secs(60))
                .store(
                    "api",
                    Broken {
                        fault,
                        calls: calls.clone(),
                    },
                )
                .store_timeout(Duration::from_millis(50)),
        )
        .await;
        let start = Instant::now();
        assert_eq!(send(addr, "GET", "/", &[]).await.status, 200);
        assert_eq!(send(addr, "GET", "/", &[]).await.status, 200);
        assert_eq!(send(addr, "GET", "/", &[]).await.status, 429);
        assert!(start.elapsed() < Duration::from_secs(1));
        assert_eq!(calls.load(Ordering::SeqCst), 1, "asked again too soon");
        tokio::time::sleep(Duration::from_millis(1100)).await;
        send(addr, "GET", "/", &[]).await;
        assert_eq!(calls.load(Ordering::SeqCst), 2, "never asked again");
    }
}

#[test]
#[should_panic(expected = "needs a name")]
fn a_store_needs_a_name() {
    let _ = RateLimit::default().store("", MemStore::default());
}

#[test]
#[should_panic(expected = "needs a store")]
fn store_timeout_needs_a_store() {
    let _ = RateLimit::default().store_timeout(Duration::from_secs(1));
}
