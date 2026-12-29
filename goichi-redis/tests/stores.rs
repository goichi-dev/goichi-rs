mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use common::{header, redis, send, text};
use goichi::middleware::{Cache, Idempotency, IdempotencyStore, RateLimit, Reserved};
use goichi::session::{self, Sessions, Store as _};
use goichi::{App, Context, StatusCode};

const SLOW_NETWORK: Duration = Duration::from_secs(2);

#[tokio::test]
async fn instances_share_one_rate_limit() {
    let Some(r) = redis().await else { return };
    let store = goichi_redis::ratelimit::Store::new(r.conn.clone()).prefix(&r.prefix);
    let app = || {
        let mut app = App::new();
        app.wrap(
            RateLimit::new(2, Duration::from_secs(60))
                .store("api", store.clone())
                .store_timeout(SLOW_NETWORK),
        );
        app.get("/", |c: Context| async move { c.text("ok") });
        app
    };
    let (mut a, mut b) = (app(), app());
    assert_eq!(send(&mut a, "GET", "/", &[], "").await.status(), 200);
    assert_eq!(send(&mut b, "GET", "/", &[], "").await.status(), 200);
    assert_eq!(send(&mut a, "GET", "/", &[], "").await.status(), 429);
    assert_eq!(send(&mut b, "GET", "/", &[], "").await.status(), 429);

    let keys = r.keys().await;
    assert_eq!(keys.len(), 1, "{keys:?}");
    let rest = keys[0].strip_prefix(&format!("{}api:i", r.prefix)).unwrap();
    assert_eq!(rest.len(), 32);
    assert!(rest.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(r.get(&keys[0]).await.unwrap(), b"4");
    let ttl = r.pttl(&keys[0]).await;
    assert!((1..=60_000).contains(&ttl), "{ttl}");
    r.cleanup().await;
}

#[tokio::test]
async fn a_window_ends_by_itself() {
    let Some(r) = redis().await else { return };
    let store = goichi_redis::ratelimit::Store::new(r.conn.clone()).prefix(&r.prefix);
    let mut app = App::new();
    app.wrap(
        RateLimit::new(1, Duration::from_millis(400))
            .store("short", store)
            .store_timeout(SLOW_NETWORK),
    );
    app.get("/", |c: Context| async move { c.text("ok") });
    assert_eq!(send(&mut app, "GET", "/", &[], "").await.status(), 200);
    assert_eq!(send(&mut app, "GET", "/", &[], "").await.status(), 429);
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(send(&mut app, "GET", "/", &[], "").await.status(), 200);
    r.cleanup().await;
}

fn session_app(store: goichi_redis::session::Store) -> App {
    let mut app = App::new();
    app.wrap(Sessions::new(store));
    app.post("/login", |c: Context| async move {
        let s = session::get(&c);
        s.regenerate();
        s.set("user", "ann")?;
        c.text("in")
    });
    app.get("/me", |c: Context| async move {
        let user: Option<String> = session::get(&c).get("user")?;
        c.text(user.unwrap_or_default())
    });
    app.post("/logout", |c: Context| async move {
        session::get(&c).destroy();
        c.text("out")
    });
    app
}

#[tokio::test]
async fn instances_share_sessions() {
    let Some(r) = redis().await else { return };
    let store = goichi_redis::session::Store::new(r.conn.clone()).prefix(&r.prefix);
    let (mut a, mut b) = (session_app(store.clone()), session_app(store.clone()));

    let res = send(&mut a, "POST", "/login", &[], "").await;
    let cookie = header(&res, "set-cookie")
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let id = cookie.strip_prefix("session=").unwrap();
    let key = format!("{}{id}", r.prefix);
    assert!(r.get(&key).await.is_some());
    let ttl = r.pttl(&key).await;
    assert!((1..=30 * 60 * 1000).contains(&ttl), "{ttl}");

    let me = send(&mut b, "GET", "/me", &[("cookie", &cookie)], "").await;
    assert_eq!(text(&me), "ann");
    send(&mut b, "POST", "/logout", &[("cookie", &cookie)], "").await;
    assert!(r.get(&key).await.is_none());
    let me = send(&mut a, "GET", "/me", &[("cookie", &cookie)], "").await;
    assert_eq!(text(&me), "");

    let updated = store
        .update(
            "missing".into(),
            Bytes::from_static(b"x"),
            Duration::from_secs(60),
        )
        .await
        .unwrap();
    assert!(!updated);
    assert!(r.get(&format!("{}missing", r.prefix)).await.is_none());
    store
        .set("gone".into(), Bytes::from_static(b"x"), Duration::ZERO)
        .await
        .unwrap();
    assert!(r.keys().await.is_empty());
}

#[tokio::test]
async fn instances_share_cached_answers() {
    let Some(r) = redis().await else { return };
    let store = goichi_redis::cache::Store::new(r.conn.clone()).prefix(&r.prefix);
    let runs = Arc::new(AtomicUsize::new(0));
    let app = || {
        let runs = runs.clone();
        let mut app = App::new();
        app.get("/n", move |c: Context| {
            let n = runs.fetch_add(1, Ordering::SeqCst) + 1;
            async move { c.text(format!("run {n}")) }
        })
        .wrap(
            Cache::new()
                .ttl(Duration::from_secs(5))
                .store(store.clone())
                .store_timeout(SLOW_NETWORK),
        );
        app
    };
    let (mut a, mut b) = (app(), app());
    let first = send(&mut a, "GET", "/n", &[], "").await;
    assert_eq!(
        (text(&first), header(&first, "x-cache")),
        ("run 1".into(), Some("MISS"))
    );
    let second = send(&mut b, "GET", "/n", &[], "").await;
    assert_eq!(
        (text(&second), header(&second, "x-cache")),
        ("run 1".into(), Some("HIT"))
    );
    assert_eq!(runs.load(Ordering::SeqCst), 1);

    let keys = r.keys().await;
    assert_eq!(keys.len(), 1, "{keys:?}");
    let ttl = r.pttl(&keys[0]).await;
    assert!((1..=5_000).contains(&ttl), "{ttl}");
    r.cleanup().await;
}

#[tokio::test]
async fn instances_share_idempotency_keys() {
    let Some(r) = redis().await else { return };
    let store = goichi_redis::idempotency::Store::new(r.conn.clone()).prefix(&r.prefix);
    let runs = Arc::new(AtomicUsize::new(0));
    let app = || {
        let runs = runs.clone();
        let mut app = App::new();
        app.post("/orders", move |c: Context| {
            let n = runs.fetch_add(1, Ordering::SeqCst) + 1;
            async move { c.status(StatusCode::CREATED).text(format!("order {n}")) }
        })
        .wrap(
            Idempotency::new()
                .store(store.clone())
                .store_timeout(SLOW_NETWORK),
        );
        app
    };
    let (mut a, mut b) = (app(), app());
    let key = [("idempotency-key", "k-1")];
    let first = send(&mut a, "POST", "/orders", &key, "{}").await;
    assert_eq!(
        (first.status(), text(&first)),
        (StatusCode::CREATED, "order 1".into())
    );
    let retry = send(&mut b, "POST", "/orders", &key, "{}").await;
    assert_eq!(
        (retry.status(), text(&retry)),
        (StatusCode::CREATED, "order 1".into())
    );
    assert_eq!(header(&retry, "idempotent-replayed"), Some("true"));
    let other = send(&mut b, "POST", "/orders", &key, "{\"x\":1}").await;
    assert_eq!(other.status(), 422);
    assert_eq!(runs.load(Ordering::SeqCst), 1);

    let keys = r.keys().await;
    assert_eq!(keys.len(), 1, "{keys:?}");
    assert_eq!(r.get(&keys[0]).await.unwrap()[0], b'A');
    r.cleanup().await;
}

#[tokio::test]
async fn a_key_is_held_by_one_token() {
    let Some(r) = redis().await else { return };
    let store = goichi_redis::idempotency::Store::new(r.conn.clone()).prefix(&r.prefix);
    let lock = Duration::from_secs(5);
    let raw = format!("{}k", r.prefix);

    assert!(matches!(
        store.reserve("k".into(), "t1".into(), lock).await.unwrap(),
        Reserved::Held
    ));
    assert_eq!(r.get(&raw).await.unwrap(), b"Lt1");
    assert!(
        matches!(
            store.reserve("k".into(), "t1".into(), lock).await.unwrap(),
            Reserved::Held
        ),
        "a client that asks again after a lost answer still holds it"
    );
    assert!(matches!(
        store.reserve("k".into(), "t2".into(), lock).await.unwrap(),
        Reserved::Busy
    ));
    store.release("k".into(), "t2".into()).await.unwrap();
    assert!(r.get(&raw).await.is_some(), "another token cannot free it");
    let answer = Bytes::from_static(b"\x00\xff binary \x01");
    store
        .save(
            "k".into(),
            "t2".into(),
            answer.clone(),
            Duration::from_secs(60),
        )
        .await
        .unwrap();
    assert_eq!(r.get(&raw).await.unwrap(), b"Lt1", "nor save over it");
    store
        .save(
            "k".into(),
            "t1".into(),
            answer.clone(),
            Duration::from_secs(60),
        )
        .await
        .unwrap();
    match store.reserve("k".into(), "t3".into(), lock).await.unwrap() {
        Reserved::Answer(got) => assert_eq!(got, answer),
        _ => panic!("expected the answer"),
    }
    let ttl = r.pttl(&raw).await;
    assert!((5_001..=60_000).contains(&ttl), "{ttl}");

    store.release("k".into(), "t1".into()).await.unwrap();
    assert!(r.get(&raw).await.is_some(), "an answer is not released");
    r.cleanup().await;

    assert!(matches!(
        store.reserve("k".into(), "t1".into(), lock).await.unwrap(),
        Reserved::Held
    ));
    store.release("k".into(), "t1".into()).await.unwrap();
    assert!(r.get(&raw).await.is_none());

    let _: () = redis::cmd("SET")
        .arg(&raw)
        .arg("junk")
        .query_async(&mut r.conn.clone())
        .await
        .unwrap();
    assert!(store.reserve("k".into(), "t1".into(), lock).await.is_err());
    r.cleanup().await;
}
