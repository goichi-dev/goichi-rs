use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use bytes::Bytes;
use hyper::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE, COOKIE, HOST, HeaderValue, RANGE,
    SET_COOKIE, VARY,
};
use hyper::{Method, StatusCode};
use sha2::{Digest, Sha256};

use crate::chain::Failed;
use crate::middleware::{Claims, kept};
use crate::rt::Instant;
use crate::session::Session;
use crate::{Body, BoxError, BoxFuture, Context, Middleware, Next, Response, Result};

const DEFAULT_TTL: Duration = Duration::from_secs(30);
const DEFAULT_MAX_ENTRIES: usize = 10_000;
const DEFAULT_MAX_BYTES: usize = 64 << 20;
const DEFAULT_STORE_TIMEOUT: Duration = Duration::from_millis(100);
const STORE_REST: Duration = Duration::from_secs(1);
const SWEEP_EVERY: Duration = Duration::from_secs(60);
const VALUE_VERSION: u8 = 1;
const VALUE_HEADERS: u8 = 2; // as 1, with the kept headers before the body

type KeyFn = dyn Fn(&Context) -> String + Send + Sync;

/// Marks a request or a response as belonging to one user, so `Cache` never
/// serves or keeps it. Authentication middleware of your own sets it on the
/// request with `c.set(Private)`, or a handler on its response with
/// `res.extensions_mut().insert(Private)`. `Jwt` marks every response it let
/// through.
#[derive(Clone, Copy, Debug, Default)]
pub struct Private;

/// Tells a `Cache` outside the middleware that marks the request `Private`,
/// since the request does not come back to it.
#[derive(Clone, Default)]
pub(crate) struct PrivateSeen(Arc<AtomicBool>);

impl PrivateSeen {
    pub(crate) fn mark(&self) {
        self.0.store(true, Ordering::Release);
    }

    fn marked(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// Keeps cached responses outside the process, so every instance of an app
/// serves the same ones. Keys are SHA-256 hashes in hex and values are
/// opaque, in the format goichi (Go) uses, so instances of both can share a
/// store.
pub trait CacheStore: Send + Sync + 'static {
    /// The value of `key`, or `None` when it has none.
    fn get(&self, key: String) -> BoxFuture<Result<Option<Bytes>, BoxError>>;
    /// Stores `value` under `key` for `ttl`.
    fn set(&self, key: String, value: Bytes, ttl: Duration) -> BoxFuture<Result<(), BoxError>>;
}

/// Keeps successful responses in memory and serves them again until their
/// TTL ends, marked `X-Cache: HIT` (a response that ran is `X-Cache: MISS`).
/// Only the status, the body, `Location` and what says how to read the body
/// are kept: `Content-Type`, `Content-Disposition`, `Content-Security-Policy`
/// and `Content-Language`.
///
/// A request carrying `Authorization`, `X-API-Key`, a `Cookie` or `Range`, or
/// marked `Private`, is never served from or stored in the cache, since its
/// response may belong to one user. A response is not stored when it is not
/// `2xx`, is `206`, sets a cookie, carries `Cache-Control` `no-store`,
/// `private` or `no-cache`, has a `Content-Encoding` or a `Vary` header, is
/// streamed or a file, is marked `Private`, or when the visitor's session
/// changed. Place `Compress` and `Cors` outside `Cache` so they run on every response. Once `max_entries` or
/// `max_bytes` is reached, new responses are not stored until expired ones
/// are removed.
///
/// With a store, everything that can write to it can choose what the app
/// answers from cache: give it a database of its own and keep it out of
/// reach of clients.
#[derive(Clone)]
pub struct Cache {
    inner: Arc<Inner>,
}

struct Inner {
    ttl: Duration,
    key: Option<Arc<KeyFn>>,
    methods: Vec<Method>,
    max_entries: usize,
    max_bytes: usize,
    store: Option<Arc<dyn CacheStore>>,
    store_timeout: Duration,
    memory: MemoryCache,
    remote: Remote,
}

impl std::fmt::Debug for Cache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let i = &self.inner;
        f.debug_struct("Cache")
            .field("ttl", &i.ttl)
            .field("methods", &i.methods)
            .field("max_entries", &i.max_entries)
            .field("max_bytes", &i.max_bytes)
            .field("store", &i.store.is_some())
            .finish_non_exhaustive()
    }
}

impl Default for Cache {
    fn default() -> Self {
        Self::new()
    }
}

impl Cache {
    /// Caches `GET` and `HEAD` answers in memory for 30 seconds.
    pub fn new() -> Self {
        Self::build(Settings {
            ttl: DEFAULT_TTL,
            key: None,
            methods: vec![Method::GET, Method::HEAD],
            max_entries: DEFAULT_MAX_ENTRIES,
            max_bytes: DEFAULT_MAX_BYTES,
            store: None,
            store_timeout: DEFAULT_STORE_TIMEOUT,
        })
    }

    fn settings(&self) -> Settings {
        let i = &self.inner;
        Settings {
            ttl: i.ttl,
            key: i.key.clone(),
            methods: i.methods.clone(),
            max_entries: i.max_entries,
            max_bytes: i.max_bytes,
            store: i.store.clone(),
            store_timeout: i.store_timeout,
        }
    }

    fn build(s: Settings) -> Self {
        Self {
            inner: Arc::new(Inner {
                memory: MemoryCache::new(s.max_entries, s.max_bytes),
                remote: Remote::default(),
                ttl: s.ttl,
                key: s.key,
                methods: s.methods,
                max_entries: s.max_entries,
                max_bytes: s.max_bytes,
                store: s.store,
                store_timeout: s.store_timeout,
            }),
        }
    }

    fn with(self, change: impl FnOnce(&mut Settings)) -> Self {
        let mut s = self.settings();
        change(&mut s);
        Self::build(s)
    }

    /// How long a response is served from the cache. Defaults to 30 seconds.
    pub fn ttl(self, ttl: Duration) -> Self {
        self.with(|s| {
            if !ttl.is_zero() {
                s.ttl = ttl;
            }
        })
    }

    /// Names the cache slot of a request. Two requests with the same name get
    /// the same answer, so it must hold everything the answer depends on.
    /// Defaults to method, host, path and query, and for methods other than
    /// `GET` and `HEAD` the body; with the default a multipart request of
    /// those methods is not cached.
    pub fn key(self, key: impl Fn(&Context) -> String + Send + Sync + 'static) -> Self {
        let key: Arc<KeyFn> = Arc::new(key);
        self.with(|s| s.key = Some(key))
    }

    /// The methods that may be cached. Defaults to `GET` and `HEAD`.
    pub fn methods(self, methods: impl IntoIterator<Item = Method>) -> Self {
        let methods: Vec<Method> = methods.into_iter().collect();
        self.with(|s| {
            if !methods.is_empty() {
                s.methods = methods;
            }
        })
    }

    /// Caps the number of responses cached in memory. Defaults to 10000; a
    /// store keeps as many as it holds.
    pub fn max_entries(self, entries: usize) -> Self {
        self.with(|s| {
            if entries > 0 {
                s.max_entries = entries;
            }
        })
    }

    /// Caps the total size of cached bodies, 64 MiB by default. With a store
    /// it caps each body instead.
    pub fn max_bytes(self, bytes: usize) -> Self {
        self.with(|s| {
            if bytes > 0 {
                s.max_bytes = bytes;
            }
        })
    }

    /// Keeps responses in `store` instead of in memory. A store that fails or
    /// does not answer within `store_timeout` is left alone for a second and
    /// requests run uncached meanwhile, so a cache that is down slows nothing.
    pub fn store(self, store: impl CacheStore) -> Self {
        let store: Arc<dyn CacheStore> = Arc::new(store);
        self.with(|s| s.store = Some(store))
    }

    /// Bounds each call to the store. Defaults to 100 ms.
    pub fn store_timeout(self, timeout: Duration) -> Self {
        self.with(|s| {
            if !timeout.is_zero() {
                s.store_timeout = timeout;
            }
        })
    }
}

struct Settings {
    ttl: Duration,
    key: Option<Arc<KeyFn>>,
    methods: Vec<Method>,
    max_entries: usize,
    max_bytes: usize,
    store: Option<Arc<dyn CacheStore>>,
    store_timeout: Duration,
}

impl Middleware for Cache {
    fn call(&self, mut c: Context, next: Next) -> BoxFuture<Result<Response>> {
        let inner = self.inner.clone();
        Box::pin(async move {
            let h = c.headers();
            let plain = *c.method() == Method::GET || *c.method() == Method::HEAD;
            if !inner.methods.contains(c.method())
                || h.contains_key(AUTHORIZATION)
                || h.contains_key("x-api-key")
                || h.contains_key(COOKIE)
                || h.contains_key(RANGE)
                || c.get::<Private>().is_some()
                || c.get::<Claims>().is_some()
                || (inner.key.is_none() && !plain && is_multipart(h.get(CONTENT_TYPE)))
            {
                return Ok(next.run(c).await);
            }

            let mut key = match &inner.key {
                Some(f) => f(&c),
                None => default_key(&c),
            };
            if inner.key.is_none() && !plain {
                let body = c.body().await?;
                key.push('\n');
                key.push_str(&hex(&Sha256::digest(&body)));
            }
            let now = Instant::now();
            let hit = match &inner.store {
                Some(store) => {
                    key = hex(&Sha256::digest(key.as_bytes()));
                    inner
                        .remote
                        .get(store, &key, inner.store_timeout, now)
                        .await
                }
                None => inner.memory.get(&key, now),
            };
            if let Some(e) = hit {
                return Ok(e.response());
            }

            let session = c.get::<Session>().cloned();
            let private = c.get::<PrivateSeen>().cloned().unwrap_or_default();
            let mut c = c;
            c.set(private.clone());
            let mut res = next.run(c).await;
            res.headers_mut()
                .insert("x-cache", HeaderValue::from_static("MISS"));
            let status = res.status();
            let h = res.headers();
            if !status.is_success()
                || status == StatusCode::PARTIAL_CONTENT
                || h.contains_key(VARY)
                || h.contains_key(CONTENT_ENCODING)
                || h.contains_key(SET_COOKIE)
                || h.get_all(CACHE_CONTROL)
                    .iter()
                    .any(|v| no_store(v.as_bytes()))
                || res.extensions().get::<Private>().is_some()
                || res.extensions().get::<Failed>().is_some()
                || private.marked()
                || session.is_some_and(|s| s.changed())
            {
                return Ok(res);
            }
            let Some(body) = res.body().buffered() else {
                return Ok(res);
            };
            let entry = Entry {
                status: status.as_u16(),
                content_type: h.get(CONTENT_TYPE).cloned(),
                headers: kept::keep(h, true),
                body,
                expires: now + inner.ttl,
            };
            match &inner.store {
                Some(store) => {
                    if entry.body.len() <= inner.max_bytes {
                        inner
                            .remote
                            .set(
                                store,
                                key,
                                entry.encode(),
                                inner.ttl,
                                inner.store_timeout,
                                now,
                            )
                            .await;
                    }
                }
                None => inner.memory.set(key, entry),
            }
            Ok(res)
        })
    }
}

fn default_key(c: &Context) -> String {
    let host = c
        .headers()
        .get(HOST)
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
        .or_else(|| c.uri().authority().map(|a| a.as_str().to_owned()))
        .unwrap_or_default();
    format!(
        "{}\n{}\n{}?{}",
        c.method(),
        host,
        c.uri().path(),
        c.uri().query().unwrap_or("")
    )
}

fn is_multipart(ct: Option<&HeaderValue>) -> bool {
    ct.and_then(|v| v.to_str().ok()).is_some_and(|v| {
        v.trim_start()
            .to_ascii_lowercase()
            .starts_with("multipart/")
    })
}

fn no_store(cc: &[u8]) -> bool {
    let cc = cc.to_ascii_lowercase();
    [&b"no-store"[..], b"private", b"no-cache"]
        .iter()
        .any(|t| cc.windows(t.len()).any(|w| w == *t))
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 15) as usize] as char);
    }
    s
}

#[derive(Clone)]
pub(crate) struct Entry {
    status: u16,
    content_type: Option<HeaderValue>,
    headers: Vec<u8>,
    body: Bytes,
    expires: Instant,
}

impl Entry {
    fn size(&self) -> usize {
        self.headers.len() + self.body.len()
    }

    fn response(&self) -> Response {
        let mut res = Response::new(Body::from(self.body.clone()));
        *res.status_mut() = StatusCode::from_u16(self.status).unwrap_or(StatusCode::OK);
        if let Some(ct) = &self.content_type {
            res.headers_mut().insert(CONTENT_TYPE, ct.clone());
        }
        kept::put(res.headers_mut(), &self.headers);
        res.headers_mut()
            .insert("x-cache", HeaderValue::from_static("HIT"));
        res
    }

    pub(crate) fn encode(&self) -> Bytes {
        let ct = self
            .content_type
            .as_ref()
            .map(|v| v.as_bytes())
            .unwrap_or_default();
        let mut b = Vec::with_capacity(1 + 30 + ct.len() + self.headers.len() + self.body.len());
        b.push(if self.headers.is_empty() {
            VALUE_VERSION
        } else {
            VALUE_HEADERS
        });
        uvarint(&mut b, u64::from(self.status));
        uvarint(&mut b, ct.len() as u64);
        b.extend_from_slice(ct);
        if !self.headers.is_empty() {
            uvarint(&mut b, self.headers.len() as u64);
            b.extend_from_slice(&self.headers);
        }
        b.extend_from_slice(&self.body);
        b.into()
    }

    pub(crate) fn decode(raw: &Bytes, expires: Instant) -> Option<Self> {
        let version = *raw.first()?;
        if version != VALUE_VERSION && version != VALUE_HEADERS {
            return None;
        }
        let mut rest = &raw[1..];
        let status = read_uvarint(&mut rest)?;
        if !(200..=299).contains(&status) || status == 206 {
            return None;
        }
        let size = usize::try_from(read_uvarint(&mut rest)?).ok()?;
        if size > rest.len() {
            return None;
        }
        let (ct, mut body) = rest.split_at(size);
        if ct.iter().any(|&b| b < 0x20 || b == 0x7f) {
            return None;
        }
        let content_type = if ct.is_empty() {
            None
        } else {
            Some(HeaderValue::from_bytes(ct).ok()?)
        };
        let mut headers = Vec::new();
        if version == VALUE_HEADERS {
            let size = usize::try_from(read_uvarint(&mut body)?).ok()?;
            if size > body.len() {
                return None;
            }
            headers = body[..size].to_vec();
            body = &body[size..];
        }
        Some(Self {
            status: status as u16,
            content_type,
            headers,
            body: raw.slice(raw.len() - body.len()..),
            expires,
        })
    }
}

fn uvarint(b: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        b.push(v as u8 | 0x80);
        v >>= 7;
    }
    b.push(v as u8);
}

fn read_uvarint(b: &mut &[u8]) -> Option<u64> {
    let mut v: u64 = 0;
    for (i, &byte) in b.iter().enumerate().take(10) {
        if i == 9 && byte > 1 {
            return None;
        }
        v |= u64::from(byte & 0x7f) << (7 * i);
        if byte < 0x80 {
            *b = &b[i + 1..];
            return Some(v);
        }
    }
    None
}

struct MemoryCache {
    state: RwLock<MemoryState>,
    next_sweep: Mutex<Instant>,
    max_count: usize,
    max_bytes: usize,
}

#[derive(Default)]
struct MemoryState {
    entries: HashMap<String, Entry>,
    size: usize,
}

impl MemoryCache {
    fn new(max_count: usize, max_bytes: usize) -> Self {
        Self {
            state: RwLock::new(MemoryState::default()),
            next_sweep: Mutex::new(Instant::now() + SWEEP_EVERY),
            max_count,
            max_bytes,
        }
    }

    fn get(&self, key: &str, now: Instant) -> Option<Entry> {
        self.maybe_sweep(now);
        let s = self.state.read().unwrap_or_else(|e| e.into_inner());
        s.entries.get(key).filter(|e| now < e.expires).cloned()
    }

    fn set(&self, key: String, entry: Entry) {
        let mut s = self.state.write().unwrap_or_else(|e| e.into_inner());
        if let Some(old) = s.entries.remove(&key) {
            s.size -= old.size();
        }
        if s.entries.len() >= self.max_count || s.size + entry.size() > self.max_bytes {
            return;
        }
        s.size += entry.size();
        s.entries.insert(key, entry);
    }

    fn maybe_sweep(&self, now: Instant) {
        {
            let Ok(mut next) = self.next_sweep.try_lock() else {
                return;
            };
            if now < *next {
                return;
            }
            *next = now + SWEEP_EVERY;
        }
        let mut s = self.state.write().unwrap_or_else(|e| e.into_inner());
        let mut freed = 0;
        s.entries.retain(|_, e| {
            let keep = now < e.expires;
            if !keep {
                freed += e.size();
            }
            keep
        });
        s.size -= freed;
    }
}

#[derive(Default)]
struct Remote {
    rest_until: AtomicU64,
    epoch: std::sync::OnceLock<Instant>,
}

impl Remote {
    fn nanos(&self, now: Instant) -> u64 {
        let epoch = *self.epoch.get_or_init(Instant::now);
        u64::try_from(now.saturating_duration_since(epoch).as_nanos()).unwrap_or(u64::MAX)
    }

    fn resting(&self, now: Instant) -> bool {
        self.nanos(now) < self.rest_until.load(Ordering::Relaxed)
    }

    fn failed(&self, now: Instant, err: &str) {
        let n = self.nanos(now);
        let until = n.saturating_add(STORE_REST.as_nanos() as u64);
        if self.rest_until.swap(until, Ordering::Relaxed) <= n {
            crate::rt::log_line!("goichi: cache store: {}", err.escape_debug());
        }
    }

    async fn get(
        &self,
        store: &Arc<dyn CacheStore>,
        key: &str,
        timeout: Duration,
        now: Instant,
    ) -> Option<Entry> {
        if self.resting(now) {
            return None;
        }
        match super::call_store(timeout, || store.get(key.to_owned())).await {
            Ok(Some(raw)) => Entry::decode(&raw, now + Duration::from_secs(1)),
            Ok(None) => None,
            Err(err) => {
                self.failed(now, &err.to_string());
                None
            }
        }
    }

    async fn set(
        &self,
        store: &Arc<dyn CacheStore>,
        key: String,
        value: Bytes,
        ttl: Duration,
        timeout: Duration,
        now: Instant,
    ) {
        if self.resting(now) {
            return;
        }
        if let Err(err) = super::call_store(timeout, || store.set(key, value, ttl)).await {
            self.failed(now, &err.to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(status: u16, ct: &'static str, body: &'static [u8]) -> Entry {
        Entry {
            status,
            content_type: (!ct.is_empty()).then(|| HeaderValue::from_static(ct)),
            headers: Vec::new(),
            body: Bytes::from_static(body),
            expires: Instant::now(),
        }
    }

    #[test]
    fn values_round_trip_and_bad_ones_are_refused() {
        let e = entry(203, "text/plain; charset=utf-8", b"hello");
        let raw = e.encode();
        let back = Entry::decode(&raw, Instant::now()).unwrap();
        assert_eq!(back.status, 203);
        assert_eq!(back.content_type.unwrap(), "text/plain; charset=utf-8");
        assert_eq!(&back.body[..], b"hello");
        for cut in 0..raw.len() - 5 {
            assert!(
                Entry::decode(&raw.slice(..cut), Instant::now()).is_none(),
                "cut {cut}"
            );
        }
        for status in [199, 206, 300, 404] {
            assert!(Entry::decode(&entry(status, "", b"x").encode(), Instant::now()).is_none());
        }
        let mut bad = vec![1, 200, 1, 4];
        bad.extend_from_slice(b"a\nbcd");
        assert!(Entry::decode(&Bytes::from(bad), Instant::now()).is_none());
        let mut tab = vec![1, 200, 1, 3];
        tab.extend_from_slice(b"a\tbbody");
        assert!(Entry::decode(&Bytes::from(tab), Instant::now()).is_none());
        let mut del = vec![1, 200, 1, 1, 0x7f];
        del.extend_from_slice(b"body");
        assert!(Entry::decode(&Bytes::from(del), Instant::now()).is_none());
        let mut v2 = raw.to_vec();
        v2[0] = 2;
        assert!(Entry::decode(&Bytes::from(v2), Instant::now()).is_none());
    }

    #[test]
    fn the_go_format_is_read() {
        let go = Bytes::from_static(b"\x01\xc8\x01\x04textbody");
        let e = Entry::decode(&go, Instant::now()).unwrap();
        assert_eq!(
            (e.status, e.content_type.unwrap(), &e.body[..]),
            (200, HeaderValue::from_static("text"), &b"body"[..])
        );
        let go = Bytes::from_static(b"\x02\xc8\x01\x04text\x14Content-Language:th\nbody");
        let e = Entry::decode(&go, Instant::now()).unwrap();
        assert_eq!(
            (&e.headers[..], &e.body[..]),
            (&b"Content-Language:th\n"[..], &b"body"[..])
        );
        assert_eq!(e.encode(), go);
        for cut in 0..go.len() - 4 {
            assert!(Entry::decode(&go.slice(..cut), Instant::now()).is_none());
        }
    }

    #[test]
    fn no_store_tokens_are_found_in_any_case() {
        for v in [
            "no-store",
            "Private",
            "max-age=0, NO-CACHE",
            "public, private",
        ] {
            assert!(no_store(v.as_bytes()), "{v}");
        }
        for v in ["public, max-age=60", "", "immutable"] {
            assert!(!no_store(v.as_bytes()), "{v}");
        }
    }

    #[test]
    fn the_memory_cache_is_bounded_and_sweeps() {
        let m = MemoryCache::new(2, 10);
        let later = Instant::now() + Duration::from_secs(600);
        let e = |b: &'static [u8], expires| Entry {
            expires,
            ..entry(200, "", b)
        };
        m.set("a".into(), e(b"12345", later));
        m.set("b".into(), e(b"123456", later));
        assert!(m.get("b", Instant::now()).is_none(), "over max_bytes");
        m.set("b".into(), e(b"12345", later));
        m.set("c".into(), e(b"1", later));
        assert!(m.get("c", Instant::now()).is_none(), "over max_entries");
        m.set("a".into(), e(b"1", later));
        assert_eq!(
            m.state.read().unwrap().size,
            6,
            "a replaced entry frees its bytes"
        );
        m.set("b".into(), e(b"1", Instant::now()));
        assert!(
            m.get("b", Instant::now() + Duration::from_millis(1))
                .is_none(),
            "expired"
        );
        m.maybe_sweep(Instant::now() + SWEEP_EVERY * 2);
        let s = m.state.read().unwrap();
        assert_eq!((s.entries.len(), s.size), (1, 1));
    }
}
