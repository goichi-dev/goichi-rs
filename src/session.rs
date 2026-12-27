//! Per-visitor state on the server, identified by a random ID in a cookie.
//!
//! ```no_run
//! use goichi::session::{self, MemoryStore, Sessions};
//! use goichi::{App, Context, Response, Result};
//!
//! async fn login(c: Context) -> Result<Response> {
//!     // ... check the password
//!     let s = session::get(&c);
//!     s.regenerate();
//!     s.set("user_id", &42)?;
//!     c.no_content()
//! }
//!
//! let mut app = App::new();
//! app.wrap(Sessions::new(MemoryStore::new()));
//! app.post("/login", login);
//! ```
//!
//! A session is created only when a handler stores something in it, so
//! anonymous traffic costs the store nothing. The ID is 256 random bits made
//! by the server: an ID the store does not know is ignored, never adopted, so
//! an attacker cannot plant one (session fixation). Call `regenerate`
//! whenever the privilege of the session changes, such as on login, to give
//! it a new ID. Once `destroy` or `regenerate` has ended an ID, a request
//! still running with it cannot bring it back: what it stores is dropped.
//!
//! Sessions are stored as goichi (Go) stores them, so instances of both can
//! share a store.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::cookie::set_cookie;
use crate::rt::{Instant, SystemTime, UNIX_EPOCH};
use crate::{
    BoxError, BoxFuture, Context, Cookie, Error, Middleware, Next, Response, Result, SameSite,
};

const ID_BYTES: usize = 32;
const ID_LEN: usize = 43;
const DEFAULT_IDLE: Duration = Duration::from_secs(30 * 60);
const DEFAULT_ABSOLUTE: Duration = Duration::from_secs(24 * 3600);
const EXPIRE_PER_CALL: usize = 8;

/// Keeps encoded sessions by ID. Implementations must be safe for concurrent
/// use.
pub trait Store: Send + Sync + 'static {
    /// The data of session `id`, or `None` when the store does not hold it
    /// or it has expired.
    fn get(&self, id: String) -> BoxFuture<Result<Option<Bytes>, BoxError>>;
    /// Stores a new session.
    fn set(&self, id: String, data: Bytes, ttl: Duration) -> BoxFuture<Result<(), BoxError>>;
    /// Replaces the data and ttl of a session the store still holds, and
    /// returns `false`, storing nothing, when it does not. The check and the
    /// write must be one atomic step, or a request that ends after a logout
    /// would bring the session back.
    fn update(&self, id: String, data: Bytes, ttl: Duration) -> BoxFuture<Result<bool, BoxError>>;
    /// Deletes session `id`.
    fn delete(&self, id: String) -> BoxFuture<Result<(), BoxError>>;
}

/// Middleware that loads the session before the handler and saves it after.
#[derive(Clone)]
pub struct Sessions {
    inner: Arc<Settings>,
}

#[derive(Clone)]
struct Settings {
    store: Arc<dyn Store>,
    cookie_name: String,
    cookie_domain: String,
    cookie_path: String,
    same_site: SameSite,
    secure: bool,
    idle: Duration,
    absolute: Duration,
}

impl std::fmt::Debug for Sessions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = &self.inner;
        f.debug_struct("Sessions")
            .field("cookie_name", &s.cookie_name)
            .field("idle_timeout", &s.idle)
            .field("absolute_timeout", &s.absolute)
            .finish_non_exhaustive()
    }
}

impl Sessions {
    /// Sessions kept in `store`, in a cookie named `session` with path `/`,
    /// `SameSite=Lax` and `HttpOnly`, ending after 30 minutes unused or 24
    /// hours after they began.
    pub fn new(store: impl Store) -> Self {
        Self {
            inner: Arc::new(Settings {
                store: Arc::new(store),
                cookie_name: "session".to_owned(),
                cookie_domain: String::new(),
                cookie_path: "/".to_owned(),
                same_site: SameSite::Lax,
                secure: false,
                idle: DEFAULT_IDLE,
                absolute: DEFAULT_ABSOLUTE,
            }),
        }
    }

    fn with(self, change: impl FnOnce(&mut Settings)) -> Self {
        let mut s = (*self.inner).clone();
        change(&mut s);
        Self { inner: Arc::new(s) }
    }

    /// The cookie name. Defaults to `session`.
    pub fn cookie_name(self, name: impl Into<String>) -> Self {
        let name = name.into();
        self.with(|s| {
            if !name.is_empty() {
                s.cookie_name = name;
            }
        })
    }

    /// The domain the cookie is sent to. Defaults to this host only.
    pub fn cookie_domain(self, domain: impl Into<String>) -> Self {
        let domain = domain.into();
        self.with(|s| s.cookie_domain = domain)
    }

    /// The path the cookie is sent for. Defaults to `/`.
    pub fn cookie_path(self, path: impl Into<String>) -> Self {
        let path = path.into();
        self.with(|s| {
            if !path.is_empty() {
                s.cookie_path = path;
            }
        })
    }

    /// The `SameSite` attribute, `Lax` by default.
    pub fn same_site(self, same_site: SameSite) -> Self {
        self.with(|s| s.same_site = same_site)
    }

    /// Sends the cookie over HTTPS only on every request. It is set on
    /// HTTPS requests without this.
    pub fn secure(self) -> Self {
        self.with(|s| s.secure = true)
    }

    /// Ends a session not used for this long. Defaults to 30 minutes.
    pub fn idle_timeout(self, idle: Duration) -> Self {
        self.with(|s| {
            if !idle.is_zero() {
                s.idle = idle;
            }
        })
    }

    /// Ends a session this long after it began, however active it is.
    /// Defaults to 24 hours.
    pub fn absolute_timeout(self, absolute: Duration) -> Self {
        self.with(|s| {
            if !absolute.is_zero() {
                s.absolute = absolute;
            }
        })
    }
}

/// The current visitor's session, from `session::get`. Clones share it. It is
/// only valid during the request it was taken from; what it stores after the
/// response was saved is dropped.
#[derive(Clone, Default)]
pub struct Session(Arc<Mutex<State>>);

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Session")
    }
}

#[derive(Default)]
struct State {
    id: String,
    old_id: String,
    created: i64,
    touched: i64,
    values: Map<String, Value>,
    dirty: bool,
    regenerated: bool,
    destroyed: bool,
}

/// The request's session.
///
/// # Panics
///
/// When the `Sessions` middleware does not run on the route.
pub fn get(c: &Context) -> Session {
    c.get::<Session>()
        .cloned()
        .expect("session: the Sessions middleware is not installed on this route")
}

impl Session {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether the answer may hold what this visitor's session does.
    pub(crate) fn changed(&self) -> bool {
        let s = self.state();
        !s.id.is_empty() || s.dirty || s.regenerated || s.destroyed
    }

    /// The session ID, or `""` for a session not saved yet.
    pub fn id(&self) -> String {
        self.state().id.clone()
    }

    /// The value stored under `key`, decoded from JSON, or `None` when there
    /// is no such key.
    pub fn get<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>> {
        let Some(value) = self.state().values.get(key).cloned() else {
            return Ok(None);
        };
        Ok(Some(serde_json::from_value(value)?))
    }

    /// Stores `value`, encoded as JSON, under `key`.
    pub fn set<T: Serialize + ?Sized>(&self, key: &str, value: &T) -> Result<()> {
        let value = serde_json::to_value(value)?;
        let mut s = self.state();
        s.values.insert(key.to_owned(), value);
        s.destroyed = false;
        s.dirty = true;
        Ok(())
    }

    /// Removes `key`.
    pub fn delete(&self, key: &str) {
        let mut s = self.state();
        if s.values.remove(key).is_some() {
            s.dirty = true;
        }
    }

    /// Gives the session a new ID and removes the old one from the store,
    /// keeping its values. Call it on login and on any change of privilege.
    pub fn regenerate(&self) {
        let mut s = self.state();
        if !s.id.is_empty() && s.old_id.is_empty() {
            s.old_id = std::mem::take(&mut s.id);
        }
        s.id.clear();
        s.regenerated = true;
        s.dirty = true;
    }

    /// Deletes the session from the store and clears the cookie, as on
    /// logout.
    pub fn destroy(&self) {
        let mut s = self.state();
        if !s.id.is_empty() && s.old_id.is_empty() {
            s.old_id = std::mem::take(&mut s.id);
        }
        let old_id = std::mem::take(&mut s.old_id);
        *s = State {
            old_id,
            destroyed: true,
            ..State::default()
        };
    }
}

impl Middleware for Sessions {
    fn call(&self, mut c: Context, next: Next) -> BoxFuture<Result<Response>> {
        let cfg = self.inner.clone();
        Box::pin(async move {
            let cookie = c.cookie(&cfg.cookie_name).map(str::to_owned);
            let https = c.is_https();
            let session = load(&cfg, cookie.as_deref()).await?;
            c.set(session.clone());
            let mut res = next.run(c).await;
            save(
                &cfg,
                &session,
                &mut res,
                https,
                cookie.is_some_and(|v| !v.is_empty()),
            )
            .await?;
            Ok(res)
        })
    }
}

fn store_error(err: BoxError) -> Error {
    Error::internal(format!("session store: {err}"))
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn secs(d: Duration) -> i64 {
    i64::try_from(d.as_secs()).unwrap_or(i64::MAX)
}

async fn load(cfg: &Settings, cookie: Option<&str>) -> Result<Session> {
    let session = Session::default();
    let Some(id) = cookie.filter(|id| valid_id(id)) else {
        return Ok(session);
    };
    let Some(data) = cfg.store.get(id.to_owned()).await.map_err(store_error)? else {
        return Ok(session);
    };
    let Some((created, touched, values)) = decode(&data) else {
        return Ok(session);
    };
    let now = now_unix();
    if now.saturating_sub(created) >= secs(cfg.absolute)
        || now.saturating_sub(touched) >= secs(cfg.idle)
    {
        let _ = cfg.store.delete(id.to_owned()).await;
        return Ok(session);
    }
    {
        let mut s = session.state();
        s.id = id.to_owned();
        s.created = created;
        s.touched = touched;
        s.values = values;
    }
    Ok(session)
}

pub(crate) fn decode(data: &[u8]) -> Option<(i64, i64, Map<String, Value>)> {
    let Value::Object(mut rec) = serde_json::from_slice(data).ok()? else {
        return None;
    };
    let created = rec.get("c").and_then(Value::as_i64).unwrap_or(0);
    let touched = rec.get("t").and_then(Value::as_i64).unwrap_or(0);
    let values = match rec.remove("v") {
        Some(Value::Object(v)) => v,
        None | Some(Value::Null) => Map::new(),
        Some(_) => return None,
    };
    Some((created, touched, values))
}

pub(crate) fn encode(created: i64, touched: i64, values: &Map<String, Value>) -> Result<Bytes> {
    let mut rec = Map::new();
    rec.insert("c".into(), created.into());
    rec.insert("t".into(), touched.into());
    if !values.is_empty() {
        rec.insert("v".into(), Value::Object(values.clone()));
    }
    Ok(serde_json::to_vec(&rec)?.into())
}

async fn save(
    cfg: &Settings,
    session: &Session,
    res: &mut Response,
    https: bool,
    had_cookie: bool,
) -> Result<()> {
    let (old_id, destroyed) = {
        let mut s = session.state();
        (std::mem::take(&mut s.old_id), s.destroyed)
    };
    if !old_id.is_empty() {
        cfg.store.delete(old_id).await.map_err(store_error)?;
    }
    if destroyed {
        if had_cookie {
            write_cookie(cfg, res, https, "", -1)?;
        }
        return Ok(());
    }
    let now = now_unix();
    let (id, data, ttl, created) = {
        let mut s = session.state();
        if !s.dirty && (s.id.is_empty() || now.saturating_sub(s.touched) < secs(cfg.idle) / 4) {
            return Ok(());
        }
        let created = s.id.is_empty();
        if created {
            if s.values.is_empty() && !s.regenerated {
                return Ok(());
            }
            s.id = new_id();
        }
        if s.created == 0 {
            s.created = now;
        }
        s.touched = now;
        let ttl = secs(cfg.idle).min(s.created.saturating_add(secs(cfg.absolute)) - now);
        if ttl <= 0 {
            return Ok(());
        }
        s.dirty = false;
        (
            s.id.clone(),
            encode(s.created, s.touched, &s.values)?,
            ttl,
            created,
        )
    };
    let ttl = Duration::from_secs(ttl as u64);
    if created {
        cfg.store
            .set(id.clone(), data, ttl)
            .await
            .map_err(store_error)?;
    } else if !cfg
        .store
        .update(id.clone(), data, ttl)
        .await
        .map_err(store_error)?
    {
        return Ok(());
    }
    write_cookie(cfg, res, https, &id, 0)
}

fn write_cookie(
    cfg: &Settings,
    res: &mut Response,
    https: bool,
    value: &str,
    max_age: i64,
) -> Result<()> {
    let cookie = Cookie {
        name: cfg.cookie_name.clone(),
        value: value.to_owned(),
        path: cfg.cookie_path.clone(),
        domain: cfg.cookie_domain.clone(),
        max_age,
        same_site: cfg.same_site,
        secure: cfg.secure,
        ..Cookie::default()
    };
    set_cookie(res, &cookie, https)
}

fn new_id() -> String {
    let mut bytes = [0u8; ID_BYTES];
    getrandom::fill(&mut bytes).expect("session: no system randomness");
    URL_SAFE_NO_PAD.encode(bytes)
}

fn valid_id(id: &str) -> bool {
    id.len() == ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Keeps sessions in this process. They are lost on restart and not shared
/// between instances; use a shared store for more than one. Expired sessions
/// are removed a few at a time as the store is used. There is no cap on how
/// many it holds: where a route stores something for visitors who are not
/// logged in, every request without a cookie adds one for the idle timeout,
/// so put a rate limit in front of such routes or use a store with limits.
#[derive(Clone, Default)]
pub struct MemoryStore {
    inner: Arc<Mutex<Memory>>,
}

impl std::fmt::Debug for MemoryStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryStore")
            .field("len", &self.len())
            .finish()
    }
}

#[derive(Default)]
struct Memory {
    items: HashMap<String, (Bytes, Instant)>,
    queue: BTreeSet<(Instant, String)>,
}

impl Memory {
    fn expire(&mut self, now: Instant) {
        for _ in 0..EXPIRE_PER_CALL {
            match self.queue.first() {
                Some((at, _)) if *at <= now => {
                    if let Some((_, id)) = self.queue.pop_first() {
                        self.items.remove(&id);
                    }
                }
                _ => return,
            }
        }
    }

    fn remove(&mut self, id: &str) {
        if let Some((_, at)) = self.items.remove(id) {
            self.queue.remove(&(at, id.to_owned()));
        }
    }

    fn put(&mut self, id: String, data: Bytes, expires: Instant) {
        self.remove(&id);
        self.queue.insert((expires, id.clone()));
        self.items.insert(id, (data, expires));
    }
}

impl MemoryStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// How many sessions the store holds, expired ones not yet removed
    /// included.
    pub fn len(&self) -> usize {
        self.lock().items.len()
    }

    /// Whether the store holds no session.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Memory> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Store for MemoryStore {
    fn get(&self, id: String) -> BoxFuture<Result<Option<Bytes>, BoxError>> {
        let now = Instant::now();
        let mut m = self.lock();
        m.expire(now);
        let out = match m.items.get(&id) {
            Some((data, at)) if now < *at => Some(data.clone()),
            Some(_) => {
                m.remove(&id);
                None
            }
            None => None,
        };
        Box::pin(async move { Ok(out) })
    }

    fn set(&self, id: String, data: Bytes, ttl: Duration) -> BoxFuture<Result<(), BoxError>> {
        let now = Instant::now();
        let mut m = self.lock();
        m.expire(now);
        m.put(id, data, now + ttl);
        Box::pin(async { Ok(()) })
    }

    fn update(&self, id: String, data: Bytes, ttl: Duration) -> BoxFuture<Result<bool, BoxError>> {
        let now = Instant::now();
        let mut m = self.lock();
        m.expire(now);
        let held = match m.items.get(&id) {
            Some((_, at)) if now < *at => true,
            Some(_) => {
                m.remove(&id);
                false
            }
            None => false,
        };
        if held {
            m.put(id, data, now + ttl);
        }
        Box::pin(async move { Ok(held) })
    }

    fn delete(&self, id: String) -> BoxFuture<Result<(), BoxError>> {
        self.lock().remove(&id);
        Box::pin(async { Ok(()) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_43_url_safe_characters() {
        let id = new_id();
        assert!(valid_id(&id), "{id}");
        assert_ne!(new_id(), id);
        for bad in [
            "",
            "short",
            &format!("{id}x"),
            &id.replacen(|_| true, "+", 1),
            &id.replacen(|_| true, ".", 1),
        ] {
            assert!(!valid_id(bad), "{bad}");
        }
    }

    #[test]
    fn the_go_format_is_read_and_written() {
        let (c, t, v) =
            decode(r#"{"c":100,"t":200,"v":{"user_id":42,"name":"\u0e01"}}"#.as_bytes()).unwrap();
        assert_eq!(
            (c, t, v["user_id"].as_i64(), v["name"].as_str()),
            (100, 200, Some(42), Some("ก"))
        );
        assert_eq!(
            &encode(c, t, &v).unwrap()[..],
            r#"{"c":100,"t":200,"v":{"name":"ก","user_id":42}}"#.as_bytes()
        );
        assert_eq!(&encode(1, 2, &Map::new()).unwrap()[..], br#"{"c":1,"t":2}"#);
        assert!(decode(br#"{"c":1,"t":2}"#).unwrap().2.is_empty());
        for bad in [&b"[]"[..], b"not json", br#"{"v":[1]}"#] {
            assert!(decode(bad).is_none());
        }
    }

    #[tokio::test]
    async fn the_memory_store_expires_and_updates_only_what_it_holds() {
        let m = MemoryStore::new();
        let long = Duration::from_secs(60);
        assert!(
            !m.update("a".into(), Bytes::from_static(b"x"), long)
                .await
                .unwrap()
        );
        assert!(m.is_empty());
        m.set("a".into(), Bytes::from_static(b"1"), long)
            .await
            .unwrap();
        assert!(
            m.update("a".into(), Bytes::from_static(b"2"), long)
                .await
                .unwrap()
        );
        assert_eq!(m.get("a".into()).await.unwrap().as_deref(), Some(&b"2"[..]));
        m.delete("a".into()).await.unwrap();
        assert!(
            !m.update("a".into(), Bytes::from_static(b"3"), long)
                .await
                .unwrap()
        );
        assert_eq!(m.get("a".into()).await.unwrap(), None);

        for i in 0..20 {
            m.set(format!("s{i}"), Bytes::new(), Duration::from_millis(1))
                .await
                .unwrap();
        }
        m.set("keep".into(), Bytes::new(), long).await.unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert_eq!(m.get("s19".into()).await.unwrap(), None);
        assert_eq!(m.get("s0".into()).await.unwrap(), None);
        assert!(!m.update("s19".into(), Bytes::new(), long).await.unwrap());
        for _ in 0..3 {
            m.get("keep".into()).await.unwrap();
        }
        assert_eq!(m.len(), 1);
        assert_eq!(m.lock().queue.len(), 1);
    }
}
