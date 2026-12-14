mod common;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use common::{Reply, send};
use goichi::session::{self, MemoryStore, Sessions, Store};
use goichi::{App, BoxError, BoxFuture, Context, SameSite};

fn routes(app: &mut App) {
    app.post("/login", |c: Context| async move {
        let s = session::get(&c);
        s.regenerate();
        s.set("user", &c.query("user").unwrap_or_default())?;
        c.text("in")
    });
    app.get("/me", |c: Context| async move {
        let user: Option<String> = session::get(&c).get("user")?;
        c.text(user.unwrap_or_default())
    });
    app.post("/note", |c: Context| async move {
        session::get(&c).set("note", "hello")?;
        c.text("ok")
    });
    app.post("/forget", |c: Context| async move {
        session::get(&c).delete("note");
        c.text("ok")
    });
    app.post("/logout", |c: Context| async move {
        session::get(&c).destroy();
        c.text("out")
    });
    app.post("/set-unset", |c: Context| async move {
        let s = session::get(&c);
        s.set("note", "x")?;
        s.delete("note");
        c.text("ok")
    });
    app.post("/relogin", |c: Context| async move {
        let s = session::get(&c);
        s.destroy();
        s.set("user", "again")?;
        c.text("ok")
    });
    app.post("/slow-note", |c: Context| async move {
        let s = session::get(&c);
        tokio::time::sleep(Duration::from_millis(400)).await;
        s.set("note", "late")?;
        c.text("ok")
    });
}

async fn server(sessions: Sessions) -> SocketAddr {
    let mut app = App::new();
    app.wrap(sessions);
    routes(&mut app);
    common::start(app).await
}

fn cookies(r: &Reply) -> Vec<&str> {
    r.headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .map(|(_, v)| v.as_str())
        .collect()
}

/// The session ID set by `r`, checking it is the only session cookie.
fn id_of(r: &Reply) -> String {
    let set = cookies(r);
    assert_eq!(set.len(), 1, "{set:?}");
    let value = set[0].strip_prefix("session=").unwrap();
    value.split(';').next().unwrap().to_owned()
}

async fn with(addr: SocketAddr, method: &str, path: &str, id: &str) -> Reply {
    let cookie = format!("session={id}");
    send(addr, method, path, &[("Cookie", &cookie)]).await
}

#[tokio::test]
async fn a_session_starts_only_when_something_is_stored() {
    let store = MemoryStore::new();
    let addr = server(Sessions::new(store.clone())).await;
    let r = send(addr, "GET", "/me", &[]).await;
    assert_eq!((r.body.as_str(), cookies(&r).len()), ("", 0));
    assert!(store.is_empty());

    let login = send(addr, "POST", "/login?user=alice", &[]).await;
    let id = id_of(&login);
    assert_eq!(id.len(), 43);
    assert_eq!(
        cookies(&login)[0],
        format!("session={id}; Path=/; HttpOnly; SameSite=Lax")
    );
    assert_eq!(store.len(), 1);
    let me = with(addr, "GET", "/me", &id).await;
    assert_eq!(me.body, "alice");
    assert!(
        cookies(&me).is_empty(),
        "a read soon after a write is not saved"
    );

    let note = with(addr, "POST", "/note", &id).await;
    assert_eq!(id_of(&note), id, "a change keeps the ID");
    let forget = with(addr, "POST", "/forget", &id).await;
    assert_eq!(id_of(&forget), id);
    assert_eq!(store.len(), 1);
    let again = with(addr, "POST", "/forget", &id).await;
    assert!(cookies(&again).is_empty(), "nothing changed");
}

#[tokio::test]
async fn an_id_the_store_does_not_know_is_never_adopted() {
    let store = MemoryStore::new();
    let addr = server(Sessions::new(store.clone())).await;
    let planted = "A".repeat(43);
    assert_eq!(with(addr, "GET", "/me", &planted).await.body, "");
    let r = with(addr, "POST", "/note", &planted).await;
    let id = id_of(&r);
    assert_ne!(id, planted);
    assert_eq!(store.len(), 1);
    assert!(store.get(planted).await.unwrap().is_none());

    for bad in [
        format!("{id}x"),
        id[..42].to_owned(),
        format!("{}+", &id[..42]),
        format!("\"{id}\"x"),
    ] {
        assert_eq!(with(addr, "GET", "/me", &bad).await.body, "", "{bad}");
    }
}

#[tokio::test]
async fn regenerate_and_destroy_end_the_old_id() {
    let store = MemoryStore::new();
    let addr = server(Sessions::new(store.clone())).await;
    let first = id_of(&send(addr, "POST", "/login?user=alice", &[]).await);
    with(addr, "POST", "/note", &first).await;
    let second = id_of(&with(addr, "POST", "/login?user=bob", &first).await);
    assert_ne!(first, second);
    assert_eq!(
        with(addr, "GET", "/me", &first).await.body,
        "",
        "the old ID is gone"
    );
    assert_eq!(with(addr, "GET", "/me", &second).await.body, "bob");
    assert_eq!(store.len(), 1);

    let out = with(addr, "POST", "/logout", &second).await;
    assert_eq!(
        cookies(&out),
        [
            "session=; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; SameSite=Lax"
        ]
    );
    assert!(store.is_empty());
    assert_eq!(with(addr, "GET", "/me", &second).await.body, "");
    let anon = send(addr, "POST", "/logout", &[]).await;
    assert!(cookies(&anon).is_empty(), "no cookie to clear");
}

#[tokio::test]
async fn a_request_still_running_cannot_bring_back_an_ended_session() {
    let store = MemoryStore::new();
    let addr = server(Sessions::new(store.clone())).await;
    let id = id_of(&send(addr, "POST", "/login?user=alice", &[]).await);
    let slow_id = id.clone();
    let slow = tokio::spawn(async move { with(addr, "POST", "/slow-note", &slow_id).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    with(addr, "POST", "/logout", &id).await;
    let late = slow.await.unwrap();
    assert!(cookies(&late).is_empty(), "{:?}", cookies(&late));
    assert!(store.is_empty());
    assert_eq!(with(addr, "GET", "/me", &id).await.body, "");
}

#[tokio::test]
async fn sessions_end_when_idle_or_too_old() {
    let store = MemoryStore::new();
    let addr = server(Sessions::new(store.clone()).idle_timeout(Duration::from_secs(4))).await;
    let id = id_of(&send(addr, "POST", "/login?user=alice", &[]).await);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let touched = with(addr, "GET", "/me", &id).await;
    assert_eq!(touched.body, "alice");
    assert_eq!(
        id_of(&touched),
        id,
        "a quarter of the idle time passed: saved again"
    );

    let addr = server(Sessions::new(store.clone()).idle_timeout(Duration::from_secs(1))).await;
    let id = id_of(&send(addr, "POST", "/login?user=bob", &[]).await);
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert_eq!(
        with(addr, "GET", "/me", &id).await.body,
        "",
        "idle too long"
    );

    let addr = server(
        Sessions::new(store.clone())
            .idle_timeout(Duration::from_secs(60))
            .absolute_timeout(Duration::from_secs(3)),
    )
    .await;
    let id = id_of(&send(addr, "POST", "/login?user=carol", &[]).await);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(with(addr, "POST", "/note", &id).await.status, 200);
    assert_eq!(with(addr, "GET", "/me", &id).await.body, "carol");
    tokio::time::sleep(Duration::from_millis(2000)).await;
    assert_eq!(
        with(addr, "GET", "/me", &id).await.body,
        "",
        "too old however active"
    );
}

#[tokio::test]
async fn the_cookie_follows_the_options() {
    let addr = server(
        Sessions::new(MemoryStore::new())
            .cookie_name("sid")
            .cookie_path("/app")
            .cookie_domain("example.com")
            .same_site(SameSite::Strict)
            .secure(),
    )
    .await;
    let r = send(addr, "POST", "/note", &[]).await;
    let set = cookies(&r);
    assert_eq!(set.len(), 1);
    assert!(set[0].starts_with("sid="), "{}", set[0]);
    assert!(
        set[0].ends_with("; Path=/app; Domain=example.com; HttpOnly; Secure; SameSite=Strict"),
        "{}",
        set[0]
    );
    let id = set[0][4..47].to_owned();
    let me = send(
        addr,
        "POST",
        "/note",
        &[("Cookie", &format!("session={id}; sid={id}"))],
    )
    .await;
    assert_eq!(cookies(&me)[0][4..47], id, "read from its own name");

    let addr = server(Sessions::new(MemoryStore::new())).await;
    let r = send(addr, "POST", "/note", &[("X-Forwarded-Proto", "https")]).await;
    assert!(cookies(&r)[0].contains("; Secure"), "{:?}", cookies(&r));
}

#[derive(Clone, Default)]
struct FlakyStore {
    inner: MemoryStore,
    down: Arc<AtomicBool>,
    asked: Arc<Mutex<Vec<String>>>,
    ttls: Arc<Mutex<Vec<Duration>>>,
}

impl Store for FlakyStore {
    fn get(&self, id: String) -> BoxFuture<Result<Option<Bytes>, BoxError>> {
        self.asked.lock().unwrap().push(id.clone());
        if self.down.load(Ordering::SeqCst) {
            return Box::pin(async { Err("connection refused".into()) });
        }
        self.inner.get(id)
    }
    fn set(&self, id: String, data: Bytes, ttl: Duration) -> BoxFuture<Result<(), BoxError>> {
        self.ttls.lock().unwrap().push(ttl);
        if self.down.load(Ordering::SeqCst) {
            return Box::pin(async { Err("connection refused".into()) });
        }
        self.inner.set(id, data, ttl)
    }
    fn update(&self, id: String, data: Bytes, ttl: Duration) -> BoxFuture<Result<bool, BoxError>> {
        self.inner.update(id, data, ttl)
    }
    fn delete(&self, id: String) -> BoxFuture<Result<(), BoxError>> {
        self.inner.delete(id)
    }
}

#[tokio::test]
async fn a_failing_store_is_an_error_not_a_lost_session() {
    let store = FlakyStore::default();
    let down = store.down.clone();
    let addr = server(Sessions::new(store)).await;
    let id = id_of(&send(addr, "POST", "/login?user=alice", &[]).await);
    down.store(true, Ordering::SeqCst);
    let r = with(addr, "GET", "/me", &id).await;
    assert_eq!(
        (r.status, r.body.as_str()),
        (500, r#"{"error":"internal server error"}"#)
    );
    let r = send(addr, "POST", "/note", &[]).await;
    assert_eq!(r.status, 500, "a session that cannot be saved");
    assert!(cookies(&r).is_empty());
    down.store(false, Ordering::SeqCst);
    assert_eq!(with(addr, "GET", "/me", &id).await.body, "alice");

    let mut app = App::new();
    routes(&mut app);
    let addr = common::start(app).await;
    assert_eq!(
        send(addr, "GET", "/me", &[]).await.status,
        500,
        "no middleware"
    );
}

#[tokio::test]
async fn malformed_ids_never_reach_the_store() {
    let store = FlakyStore::default();
    let addr = server(Sessions::new(store.clone())).await;
    let good = "A".repeat(43);
    for bad in [
        "A".repeat(42),
        "A".repeat(44),
        format!("{}+", "A".repeat(42)),
        format!("{}.", "A".repeat(42)),
        String::new(),
    ] {
        with(addr, "GET", "/me", &bad).await;
    }
    with(addr, "GET", "/me", &good).await;
    assert_eq!(*store.asked.lock().unwrap(), [good]);
}

#[tokio::test]
async fn stored_sessions_past_their_time_are_deleted() {
    let store = MemoryStore::new();
    let addr = server(Sessions::new(store.clone())).await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let idle = "I".repeat(43);
    let old = "O".repeat(43);
    let fine = "F".repeat(43);
    for (id, c, t) in [
        (&idle, now, now - 1801),
        (&old, now - 86_401, now),
        (&fine, now - 86_000, now - 1700),
    ] {
        let data = format!(r#"{{"c":{c},"t":{t},"v":{{"user":"x"}}}}"#);
        store
            .set(id.clone(), Bytes::from(data), Duration::from_secs(3600))
            .await
            .unwrap();
    }
    assert_eq!(
        with(addr, "GET", "/me", &idle).await.body,
        "",
        "idle too long"
    );
    assert_eq!(with(addr, "GET", "/me", &old).await.body, "", "too old");
    assert_eq!(with(addr, "GET", "/me", &fine).await.body, "x");
    assert_eq!(store.len(), 1);
    assert!(store.get(fine).await.unwrap().is_some());
}

#[tokio::test]
async fn what_a_request_leaves_decides_what_is_stored() {
    let store = FlakyStore::default();
    let addr = server(
        Sessions::new(store.clone())
            .idle_timeout(Duration::from_secs(600))
            .absolute_timeout(Duration::from_secs(60)),
    )
    .await;
    let r = send(addr, "POST", "/set-unset", &[]).await;
    assert!(cookies(&r).is_empty(), "nothing left to store");
    assert!(store.inner.is_empty());

    let id = id_of(&send(addr, "POST", "/login?user=alice", &[]).await);
    let again = with(addr, "POST", "/relogin", &id).await;
    let new_id = id_of(&again);
    assert_ne!(new_id, id);
    assert_eq!(with(addr, "GET", "/me", &new_id).await.body, "again");
    assert_eq!(with(addr, "GET", "/me", &id).await.body, "");
    assert_eq!(store.inner.len(), 1);
    let ttls = store.ttls.lock().unwrap().clone();
    assert!(
        ttls.iter()
            .all(|t| *t <= Duration::from_secs(60) && *t >= Duration::from_secs(58)),
        "the store keeps a session no longer than its absolute end: {ttls:?}"
    );
}
