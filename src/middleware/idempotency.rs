use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use hyper::header::{CONTENT_TYPE, HOST, HeaderValue, LOCATION, RETRY_AFTER};
use hyper::{HeaderMap, Method, StatusCode};
use sha2::{Digest, Sha256};

use crate::chain::Failed;
use crate::context::json_error;
use crate::forwarded::{Cidr, client_ip};
use crate::middleware::Claims;
use crate::rt::Instant;
use crate::{Body, BoxError, BoxFuture, Context, Middleware, Next, Response, Result};

const MAX_KEY: usize = 255;
const DEFAULT_TTL: Duration = Duration::from_secs(24 * 3600);
const DEFAULT_LOCK: Duration = Duration::from_secs(60);
const DEFAULT_STORE_TIMEOUT: Duration = Duration::from_secs(1);
const DEFAULT_MAX_BODY: usize = 1 << 20;
const DEFAULT_MAX_ENTRIES: usize = 10_000;
const DEFAULT_MAX_BYTES: usize = 64 << 20;

type ScopeFn = dyn Fn(&Context) -> String + Send + Sync;

/// What `IdempotencyStore::reserve` found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reserved {
    /// The key was free and is now held by the caller's token.
    Held,
    /// Another request holds the key.
    Busy,
    /// The key already has an answer, as `save` was given it.
    Answer(Bytes),
}

/// Keeps the keys and answers of `Idempotency`. A key is a SHA-256 hash in
/// hex, a token a random value of the request holding the key, and an answer
/// an opaque value the store keeps as it is. The format of keys and answers
/// is the one goichi (Go) uses, so instances of both can share a store.
pub trait IdempotencyStore: Send + Sync + 'static {
    /// Holds `key` for `token` until `lock` passes, unless it has an answer
    /// or another request holds it.
    fn reserve(
        &self,
        key: String,
        token: String,
        lock: Duration,
    ) -> BoxFuture<Result<Reserved, BoxError>>;
    /// Keeps `answer` for `key` until `ttl` passes, if `token` still holds it.
    fn save(
        &self,
        key: String,
        token: String,
        answer: Bytes,
        ttl: Duration,
    ) -> BoxFuture<Result<(), BoxError>>;
    /// Frees `key`, if `token` still holds it.
    fn release(&self, key: String, token: String) -> BoxFuture<Result<(), BoxError>>;
}

/// Runs a request carrying an `Idempotency-Key` header once and answers a
/// retry with the same key with the first answer, marked by an
/// `Idempotent-Replayed: true` header. Only the status, the body, `Location`
/// and what says how to read the body are kept: `Content-Type`,
/// `Content-Disposition`, `Content-Security-Policy`, `Content-Language` and
/// `Content-Encoding`.
///
/// A retry while the first request runs gets `409`, and the key reused for a
/// different request (method, host, path, query, media type or body) gets
/// `422`. A missing key passes through unless `required`, a malformed one
/// gets `400`. Answers of `1xx`, `408`, `429` or `5xx`, handler errors,
/// panics and streamed bodies are not kept, so the client may try again.
/// While the store fails, or the memory store holds only requests in flight,
/// the request gets `503` rather than run without protection.
///
/// Place it after authentication, so the scope sees who sent the request,
/// and behind a rate limit: every key is kept for the TTL.
#[derive(Clone)]
pub struct Idempotency {
    inner: Arc<Inner>,
}

struct Inner {
    methods: Vec<Method>,
    required: bool,
    scope: Option<Arc<ScopeFn>>,
    trusted: Vec<Cidr>,
    ttl: Duration,
    lock: Duration,
    max_body: usize,
    store: Arc<dyn IdempotencyStore>,
    store_timeout: Duration,
    max_entries: usize,
    max_bytes: usize,
    own_store: bool,
}

impl std::fmt::Debug for Idempotency {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let i = &self.inner;
        f.debug_struct("Idempotency")
            .field("methods", &i.methods)
            .field("required", &i.required)
            .field("ttl", &i.ttl)
            .field("lock", &i.lock)
            .finish_non_exhaustive()
    }
}

impl Default for Idempotency {
    fn default() -> Self {
        Self::new()
    }
}

impl Idempotency {
    /// The middleware for `POST` and `PATCH`, keeping answers in memory for
    /// 24 hours.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Inner {
                methods: vec![Method::POST, Method::PATCH],
                required: false,
                scope: None,
                trusted: Vec::new(),
                ttl: DEFAULT_TTL,
                lock: DEFAULT_LOCK,
                max_body: DEFAULT_MAX_BODY,
                store: Arc::new(MemoryStore::new(DEFAULT_MAX_ENTRIES, DEFAULT_MAX_BYTES)),
                store_timeout: DEFAULT_STORE_TIMEOUT,
                max_entries: DEFAULT_MAX_ENTRIES,
                max_bytes: DEFAULT_MAX_BYTES,
                own_store: true,
            }),
        }
    }

    fn with(self, change: impl FnOnce(&mut Inner)) -> Self {
        let i = &self.inner;
        let mut next = Inner {
            methods: i.methods.clone(),
            required: i.required,
            scope: i.scope.clone(),
            trusted: i.trusted.clone(),
            ttl: i.ttl,
            lock: i.lock,
            max_body: i.max_body,
            store: i.store.clone(),
            store_timeout: i.store_timeout,
            max_entries: i.max_entries,
            max_bytes: i.max_bytes,
            own_store: i.own_store,
        };
        change(&mut next);
        if next.own_store {
            next.store = Arc::new(MemoryStore::new(next.max_entries, next.max_bytes));
        }
        Self {
            inner: Arc::new(next),
        }
    }

    /// The methods it applies to. Defaults to `POST` and `PATCH`.
    pub fn methods(self, methods: impl IntoIterator<Item = Method>) -> Self {
        let methods: Vec<Method> = methods.into_iter().collect();
        self.with(|i| {
            if !methods.is_empty() {
                i.methods = methods;
            }
        })
    }

    /// Answers `400` to a request without an `Idempotency-Key`.
    pub fn required(self) -> Self {
        self.with(|i| i.required = true)
    }

    /// Says whose key it is; the same key from two scopes names two requests.
    /// Defaults to the subject and issuer of a token `Jwt` checked, else the
    /// `Authorization` and `X-API-Key` headers, else the client's address. With
    /// sessions, or a key in another header, return the user.
    pub fn scope(self, scope: impl Fn(&Context) -> String + Send + Sync + 'static) -> Self {
        let scope: Arc<ScopeFn> = Arc::new(scope);
        self.with(|i| i.scope = Some(scope))
    }

    /// Reverse proxies whose `X-Forwarded-For` the default scope may believe
    /// for the client's address, as with `RateLimit::trusted_proxies`.
    ///
    /// # Panics
    ///
    /// When an entry is not a valid address or network.
    pub fn trusted_proxies<I, S>(self, proxies: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let trusted: Vec<Cidr> = proxies
            .into_iter()
            .map(|p| {
                let p = p.as_ref();
                Cidr::parse(p).unwrap_or_else(|| panic!("Idempotency: invalid trusted proxy {p:?}"))
            })
            .collect();
        self.with(|i| i.trusted = trusted)
    }

    /// How long an answer is kept. Defaults to 24 hours.
    pub fn ttl(self, ttl: Duration) -> Self {
        self.with(|i| {
            if !ttl.is_zero() {
                i.ttl = ttl;
            }
        })
    }

    /// How long a request holds its key before a retry may run again. Make
    /// it longer than the slowest handler. Defaults to one minute.
    pub fn lock_timeout(self, lock: Duration) -> Self {
        self.with(|i| {
            if !lock.is_zero() {
                i.lock = lock;
            }
        })
    }

    /// The largest answer kept, 1 MiB by default. A larger one is not kept
    /// and a retry runs again.
    pub fn max_body_size(self, size: usize) -> Self {
        self.with(|i| {
            if size > 0 {
                i.max_body = size;
            }
        })
    }

    /// Keeps keys for all instances, in Redis or a database. Defaults to
    /// memory, bounded by `max_entries` and `max_bytes`.
    pub fn store(self, store: impl IdempotencyStore) -> Self {
        let store: Arc<dyn IdempotencyStore> = Arc::new(store);
        self.with(|i| {
            i.store = store;
            i.own_store = false;
        })
    }

    /// Bounds each call to the store. Defaults to one second.
    pub fn store_timeout(self, timeout: Duration) -> Self {
        self.with(|i| {
            if !timeout.is_zero() {
                i.store_timeout = timeout;
            }
        })
    }

    /// Bounds the memory store: 10000 keys by default. When it is full the
    /// oldest answers make room; while every key belongs to a request in
    /// flight, new keys get `503`.
    pub fn max_entries(self, entries: usize) -> Self {
        self.with(|i| {
            if entries > 0 {
                i.max_entries = entries;
            }
        })
    }

    /// Bounds the answers in the memory store: 64 MiB by default.
    pub fn max_bytes(self, bytes: usize) -> Self {
        self.with(|i| {
            if bytes > 0 {
                i.max_bytes = bytes;
            }
        })
    }
}

impl Middleware for Idempotency {
    fn call(&self, mut c: Context, next: Next) -> BoxFuture<Result<Response>> {
        let inner = self.inner.clone();
        Box::pin(async move {
            if !inner.methods.contains(c.method()) {
                return Ok(next.run(c).await);
            }
            let mut raw = c.headers().get_all("idempotency-key").iter();
            let Some(first) = raw.next() else {
                if inner.required {
                    return Ok(json_error(
                        StatusCode::BAD_REQUEST,
                        "Idempotency-Key header is required",
                    ));
                }
                return Ok(next.run(c).await);
            };
            let idem = if raw.next().is_some() {
                None
            } else {
                parse_key(first.as_bytes())
            };
            let Some(idem) = idem else {
                return Ok(json_error(
                    StatusCode::BAD_REQUEST,
                    "malformed Idempotency-Key header",
                ));
            };

            let scope = match &inner.scope {
                Some(f) => f(&c),
                None => default_scope(&c, &inner.trusted),
            };
            let mut sum = Sha256::new();
            sum.update(Sha256::digest(scope.as_bytes()));
            sum.update(&idem);
            let key = hex(&sum.finalize());
            let body = c.body().await?;
            let fp = fingerprint(&c, &body);
            let token = new_token();

            let reserved = super::call_store(inner.store_timeout, || {
                inner.store.reserve(key.clone(), token.clone(), inner.lock)
            })
            .await;
            let answer = match reserved {
                Ok(Reserved::Held) => None,
                Ok(Reserved::Busy) => {
                    return Ok(json_error(
                        StatusCode::CONFLICT,
                        "a request with this Idempotency-Key is in progress",
                    ));
                }
                Ok(Reserved::Answer(stored)) => match Answer::decode(&stored) {
                    Some(a) => Some(a),
                    None => return Ok(unavailable(Some("stored answer is malformed"))),
                },
                Err(err) if err.is::<Full>() => return Ok(unavailable(None)),
                Err(err) => return Ok(unavailable(Some(&err.to_string()))),
            };
            if let Some(a) = answer {
                if a.fingerprint != fp {
                    return Ok(json_error(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "Idempotency-Key was used for a different request",
                    ));
                }
                return Ok(a.replay());
            }

            let mut guard = Release {
                store: Some(inner.store.clone()),
                key: key.clone(),
                token: token.clone(),
                timeout: inner.store_timeout,
            };
            let res = next.run(c).await;
            let status = res.status().as_u16();
            let kept = (200..500).contains(&status)
                && status != 408
                && status != 429
                && res.extensions().get::<Failed>().is_none();
            let Some(body) = res
                .body()
                .buffered()
                .filter(|b| kept && b.len() <= inner.max_body)
            else {
                return Ok(res);
            };
            guard.store = None;
            let stored = Answer {
                fingerprint: fp,
                status,
                content_type: header_bytes(res.headers(), CONTENT_TYPE),
                location: header_bytes(res.headers(), LOCATION),
                headers: super::kept::keep(res.headers(), false),
                body,
            }
            .encode();
            let saved = super::call_store(inner.store_timeout, || {
                inner.store.save(key, token, stored, inner.ttl)
            })
            .await;
            match saved {
                Ok(()) => {}
                Err(err) if err.is::<Full>() => {}
                Err(err) => log_store_error(&err.to_string()),
            }
            Ok(res)
        })
    }
}

/// Frees the key when the request ends without an answer to keep, also when
/// the client goes away and the request is dropped.
struct Release {
    store: Option<Arc<dyn IdempotencyStore>>,
    key: String,
    token: String,
    timeout: Duration,
}

impl Drop for Release {
    fn drop(&mut self) {
        let Some(store) = self.store.take() else {
            return;
        };
        let key = std::mem::take(&mut self.key);
        let token = std::mem::take(&mut self.token);
        let timeout = self.timeout;
        let release = async move {
            if let Err(err) = super::call_store(timeout, || store.release(key, token)).await {
                log_store_error(&err.to_string());
            }
        };
        #[cfg(target_family = "wasm")]
        worker::wasm_bindgen_futures::spawn_local(release);
        #[cfg(not(target_family = "wasm"))]
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(release);
        }
    }
}

fn header_bytes(headers: &HeaderMap, name: hyper::header::HeaderName) -> Vec<u8> {
    headers
        .get(name)
        .map(|v| v.as_bytes().to_vec())
        .unwrap_or_default()
}

fn log_store_error(msg: &str) {
    crate::rt::log_line!("goichi: idempotency store: {}", msg.escape_debug());
}

fn unavailable(log: Option<&str>) -> Response {
    if let Some(msg) = log {
        log_store_error(msg);
    }
    let mut res = json_error(StatusCode::SERVICE_UNAVAILABLE, "try again later");
    res.headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from_static("1"));
    res
}

fn default_scope(c: &Context, trusted: &[Cidr]) -> String {
    if let Some(claims) = c.get::<Claims>()
        && let Some(sub) = claims.subject().filter(|s| !s.is_empty())
    {
        let iss = claims.get("iss").and_then(|v| v.as_str()).unwrap_or("");
        return format!("jwt\n{iss}\n{sub}");
    }
    let sent = |name| c.headers().get(name).map_or(&b""[..], |v| v.as_bytes());
    let (auth, key) = (sent("authorization"), sent("x-api-key"));
    if !auth.is_empty() || !key.is_empty() {
        return format!(
            "sent\n\"\"\"{}\"\"{}\"",
            auth.escape_ascii(),
            key.escape_ascii()
        );
    }
    format!("ip\n{}", client_ip(c.remote_addr(), c.headers(), trusted))
}

/// Reads the header as a structured-field string, or as a bare token for
/// clients that send one unquoted.
pub(crate) fn parse_key(raw: &[u8]) -> Option<Vec<u8>> {
    let v = raw.trim_ascii();
    let key = if v.len() >= 2 && v[0] == b'"' && v[v.len() - 1] == b'"' {
        let inner = &v[1..v.len() - 1];
        let mut out = Vec::with_capacity(inner.len());
        let mut i = 0;
        while i < inner.len() {
            match inner[i] {
                b'\\' => {
                    let next = *inner.get(i + 1)?;
                    if next != b'"' && next != b'\\' {
                        return None;
                    }
                    out.push(next);
                    i += 2;
                }
                b'"' => return None,
                ch if !(0x20..=0x7e).contains(&ch) => return None,
                ch => {
                    out.push(ch);
                    i += 1;
                }
            }
        }
        out
    } else {
        if v.iter()
            .any(|&ch| ch <= 0x20 || ch > 0x7e || ch == b'"' || ch == b',')
        {
            return None;
        }
        v.to_vec()
    };
    (!key.is_empty() && key.len() <= MAX_KEY).then_some(key)
}

/// Hashes what makes two requests the same: method, host, path, query, media
/// type and body. A multipart body is hashed with its boundary replaced, since
/// a retry is often sent with a new one.
fn fingerprint(c: &Context, body: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    let mut field = |b: &[u8]| {
        h.update(b.len().to_string());
        h.update(b":");
        h.update(b);
    };
    field(c.method().as_str().as_bytes());
    let host = c
        .headers()
        .get(HOST)
        .map(|v| v.as_bytes())
        .or_else(|| c.uri().authority().map(|a| a.as_str().as_bytes()))
        .unwrap_or_default();
    field(host);
    field(c.uri().path().as_bytes());
    field(c.uri().query().unwrap_or("").as_bytes());
    let content_type = c
        .headers()
        .get(CONTENT_TYPE)
        .map(|v| v.as_bytes())
        .unwrap_or_default();
    let media = content_type
        .split(|&b| b == b';')
        .next()
        .unwrap_or_default();
    field(&media.trim_ascii().to_ascii_lowercase());
    match multipart_boundary(c.headers()) {
        Some(boundary) => field(&replace_boundary(body, &boundary)),
        None => field(body),
    }
    h.finalize().into()
}

fn multipart_boundary(headers: &HeaderMap) -> Option<Vec<u8>> {
    let ct = headers.get(CONTENT_TYPE)?.to_str().ok()?;
    let (media, params) = ct.split_once(';')?;
    if !media.trim().to_ascii_lowercase().starts_with("multipart/") {
        return None;
    }
    params.split(';').find_map(|p| {
        let (name, value) = p.split_once('=')?;
        if !name.trim().eq_ignore_ascii_case("boundary") {
            return None;
        }
        let value = value.trim().trim_matches('"');
        (!value.is_empty()).then(|| format!("--{value}").into_bytes())
    })
}

fn replace_boundary(body: &[u8], boundary: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len());
    let mut i = 0;
    while i < body.len() {
        if body[i..].starts_with(boundary) {
            out.extend_from_slice(b"--\0");
            i += boundary.len();
        } else {
            out.push(body[i]);
            i += 1;
        }
    }
    out
}

fn new_token() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("idempotency: no system randomness");
    hex(&bytes)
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

pub(crate) struct Answer {
    fingerprint: [u8; 32],
    status: u16,
    content_type: Vec<u8>,
    location: Vec<u8>,
    headers: Vec<u8>,
    body: Bytes,
}

impl Answer {
    pub(crate) fn encode(&self) -> Bytes {
        let mut b = Vec::with_capacity(
            1 + 32
                + 40
                + self.content_type.len()
                + self.location.len()
                + self.headers.len()
                + self.body.len(),
        );
        // 2 is 1 with the kept headers before the body
        b.push(if self.headers.is_empty() { 1 } else { 2 });
        b.extend_from_slice(&self.fingerprint);
        uvarint(&mut b, u64::from(self.status));
        uvarint(&mut b, self.content_type.len() as u64);
        b.extend_from_slice(&self.content_type);
        uvarint(&mut b, self.location.len() as u64);
        b.extend_from_slice(&self.location);
        if !self.headers.is_empty() {
            uvarint(&mut b, self.headers.len() as u64);
            b.extend_from_slice(&self.headers);
        }
        b.extend_from_slice(&self.body);
        b.into()
    }

    pub(crate) fn decode(b: &Bytes) -> Option<Self> {
        if b.len() < 33 || !matches!(b[0], 1 | 2) {
            return None;
        }
        let fingerprint: [u8; 32] = b[1..33].try_into().ok()?;
        let mut rest = &b[33..];
        let status = read_uvarint(&mut rest)?;
        if !(200..=499).contains(&status) {
            return None;
        }
        let mut field = || -> Option<Vec<u8>> {
            let size = usize::try_from(read_uvarint(&mut rest)?).ok()?;
            if size > rest.len() {
                return None;
            }
            let (value, tail) = rest.split_at(size);
            rest = tail;
            Some(value.to_vec())
        };
        let content_type = field()?;
        let location = field()?;
        let headers = if b[0] == 2 { field()? } else { Vec::new() };
        let body = b.slice(b.len() - rest.len()..);
        Some(Self {
            fingerprint,
            status: status as u16,
            content_type,
            location,
            headers,
            body,
        })
    }

    fn replay(self) -> Response {
        let mut res = Response::new(Body::from(self.body));
        *res.status_mut() = StatusCode::from_u16(self.status).unwrap_or(StatusCode::OK);
        let headers = res.headers_mut();
        if let Ok(v) = HeaderValue::from_bytes(&self.content_type)
            && !self.content_type.is_empty()
        {
            headers.insert(CONTENT_TYPE, v);
        }
        if let Ok(v) = HeaderValue::from_bytes(&self.location)
            && !self.location.is_empty()
        {
            headers.insert(LOCATION, v);
        }
        super::kept::put(headers, &self.headers);
        headers.insert("idempotent-replayed", HeaderValue::from_static("true"));
        res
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

#[derive(Debug)]
struct Full;

impl std::fmt::Display for Full {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("idempotency: memory store full")
    }
}

impl std::error::Error for Full {}

struct Entry {
    token: String,
    answer: Option<Bytes>,
    expires: Instant,
}

#[derive(Default)]
struct MemoryState {
    entries: HashMap<String, Entry>,
    answered: VecDeque<String>,
    size: usize,
}

/// The default store, for one instance. When it is full the oldest answers
/// make room, so keys sent in bulk cannot shut the others out; only keys of
/// requests in flight are never dropped.
struct MemoryStore {
    state: Mutex<MemoryState>,
    max_count: usize,
    max_bytes: usize,
}

impl MemoryStore {
    fn new(max_count: usize, max_bytes: usize) -> Self {
        Self {
            state: Mutex::new(MemoryState::default()),
            max_count,
            max_bytes,
        }
    }

    fn reserve_now(
        &self,
        key: String,
        token: String,
        lock: Duration,
    ) -> Result<Reserved, BoxError> {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if let Some(e) = s.entries.get(&key) {
            if now < e.expires {
                return Ok(match &e.answer {
                    Some(a) => Reserved::Answer(a.clone()),
                    None => Reserved::Busy,
                });
            }
            s.remove(&key);
        }
        if !self.make_room(&mut s, now, 1, 0) {
            return Err(Box::new(Full));
        }
        s.entries.insert(
            key,
            Entry {
                token,
                answer: None,
                expires: now + lock,
            },
        );
        Ok(Reserved::Held)
    }

    fn save_now(
        &self,
        key: String,
        token: &str,
        answer: Bytes,
        ttl: Duration,
    ) -> Result<(), BoxError> {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match s.entries.get(&key) {
            Some(e) if e.token == token && e.answer.is_none() => {}
            _ => return Ok(()),
        }
        let now = Instant::now();
        self.make_room(&mut s, now, 0, answer.len());
        if s.size + answer.len() > self.max_bytes {
            s.remove(&key);
            return Err(Box::new(Full));
        }
        s.size += answer.len();
        if let Some(e) = s.entries.get_mut(&key) {
            e.answer = Some(answer);
            e.expires = now + ttl;
        }
        s.answered.push_back(key);
        Ok(())
    }

    fn release_now(&self, key: &str, token: &str) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if s.entries
            .get(key)
            .is_some_and(|e| e.token == token && e.answer.is_none())
        {
            s.remove(key);
        }
    }

    /// Drops expired and then the oldest answers until there is room for
    /// `keys` more keys and `extra` more bytes. Answers expire in the order
    /// they were saved, since they share one TTL.
    fn make_room(&self, s: &mut MemoryState, now: Instant, keys: usize, extra: usize) -> bool {
        while let Some(oldest) = s.answered.front() {
            let expired = s
                .entries
                .get(oldest)
                .is_none_or(|e| e.answer.is_none() || now >= e.expires);
            if !(s.entries.len() + keys > self.max_count
                || s.size + extra > self.max_bytes
                || expired)
            {
                break;
            }
            let key = s.answered.pop_front().unwrap_or_default();
            if s.entries.get(&key).is_some_and(|e| e.answer.is_some()) {
                s.remove(&key);
            }
        }
        if s.answered.len() > 2 * self.max_count {
            let entries = &s.entries;
            let kept: VecDeque<String> = s
                .answered
                .iter()
                .filter(|k| entries.get(*k).is_some_and(|e| e.answer.is_some()))
                .cloned()
                .collect();
            s.answered = kept;
        }
        if s.entries.len() + keys <= self.max_count {
            return true;
        }
        let expired: Vec<String> = s
            .entries
            .iter()
            .filter(|(_, e)| now >= e.expires)
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired {
            s.remove(&k);
        }
        s.entries.len() + keys <= self.max_count
    }
}

impl MemoryState {
    fn remove(&mut self, key: &str) {
        if let Some(e) = self.entries.remove(key) {
            self.size -= e.answer.map_or(0, |a| a.len());
        }
    }
}

impl IdempotencyStore for MemoryStore {
    fn reserve(
        &self,
        key: String,
        token: String,
        lock: Duration,
    ) -> BoxFuture<Result<Reserved, BoxError>> {
        let out = self.reserve_now(key, token, lock);
        Box::pin(async move { out })
    }

    fn save(
        &self,
        key: String,
        token: String,
        answer: Bytes,
        ttl: Duration,
    ) -> BoxFuture<Result<(), BoxError>> {
        let out = self.save_now(key, &token, answer, ttl);
        Box::pin(async move { out })
    }

    fn release(&self, key: String, token: String) -> BoxFuture<Result<(), BoxError>> {
        self.release_now(&key, &token);
        Box::pin(async { Ok(()) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_read_as_strings_or_tokens() {
        for (raw, want) in [
            (&b"abc-123"[..], Some(&b"abc-123"[..])),
            (b" \"a b\\\"c\\\\\" ", Some(b"a b\"c\\")),
            (b"\"\"", None),
            (b"", None),
            (b"a b", None),
            (b"a,b", None),
            (b"\"a\\x\"", None),
            (b"\"a\"b\"", None),
            (b"\"a\\\"", None),
            (b"\xe0\xb8\x81", None),
        ] {
            assert_eq!(parse_key(raw).as_deref(), want, "{raw:?}");
        }
        assert!(parse_key(&[b'a'; 255]).is_some());
        assert!(parse_key(&[b'a'; 256]).is_none());
    }

    #[test]
    fn answers_round_trip_and_bad_ones_are_refused() {
        let a = Answer {
            fingerprint: [7; 32],
            status: 201,
            content_type: b"application/json".to_vec(),
            location: b"/orders/1".to_vec(),
            headers: b"Content-Language:th\n".to_vec(),
            body: Bytes::from_static(b"{\"id\":1}"),
        };
        let enc = a.encode();
        let back = Answer::decode(&enc).unwrap();
        assert_eq!(back.fingerprint, [7; 32]);
        assert_eq!(back.status, 201);
        assert_eq!(back.content_type, b"application/json");
        assert_eq!(back.location, b"/orders/1");
        assert_eq!(back.headers, b"Content-Language:th\n");
        assert_eq!(&back.body[..], b"{\"id\":1}");
        for cut in 0..enc.len() - a.body.len() {
            assert!(Answer::decode(&enc.slice(..cut)).is_none(), "cut {cut}");
        }
        for status in [199u16, 500] {
            let bad = Answer {
                status,
                ..Answer::decode(&enc).unwrap()
            }
            .encode();
            assert!(Answer::decode(&bad).is_none());
        }
        let mut v3 = enc.to_vec();
        v3[0] = 3;
        assert!(Answer::decode(&Bytes::from(v3)).is_none());
    }

    #[test]
    fn the_go_format_is_read() {
        let mut go = vec![1u8];
        go.extend_from_slice(&[9; 32]);
        go.extend_from_slice(&[0xc9, 0x01, 4]);
        go.extend_from_slice(b"text");
        go.push(0);
        go.extend_from_slice(b"hi");
        let a = Answer::decode(&Bytes::from(go)).unwrap();
        assert_eq!(
            (a.status, &a.content_type[..], &a.location[..], &a.body[..]),
            (201, &b"text"[..], &b""[..], &b"hi"[..])
        );
    }

    #[test]
    fn a_full_memory_store_drops_old_answers_but_never_requests_in_flight() {
        let m = MemoryStore::new(3, 10);
        let lock = Duration::from_secs(60);
        let ttl = Duration::from_secs(60);
        assert_eq!(
            m.reserve_now("a".into(), "t".into(), lock).unwrap(),
            Reserved::Held
        );
        m.save_now("a".into(), "t", Bytes::from_static(b"12345"), ttl)
            .unwrap();
        assert_eq!(
            m.reserve_now("b".into(), "t".into(), lock).unwrap(),
            Reserved::Held
        );
        assert_eq!(
            m.reserve_now("c".into(), "t".into(), lock).unwrap(),
            Reserved::Held
        );
        assert_eq!(
            m.reserve_now("d".into(), "t".into(), lock).unwrap(),
            Reserved::Held
        );
        assert_eq!(
            m.reserve_now("a".into(), "t".into(), lock)
                .unwrap_err()
                .to_string(),
            "idempotency: memory store full"
        );
        assert_eq!(
            m.reserve_now("b".into(), "u".into(), lock).unwrap(),
            Reserved::Busy
        );
        m.release_now("b", "other");
        assert_eq!(
            m.reserve_now("b".into(), "u".into(), lock).unwrap(),
            Reserved::Busy
        );
        m.release_now("b", "t");
        assert_eq!(
            m.reserve_now("e".into(), "t".into(), lock).unwrap(),
            Reserved::Held
        );
        assert!(
            m.save_now("e".into(), "t", Bytes::from(vec![0; 11]), ttl)
                .is_err()
        );
        assert_eq!(m.state.lock().unwrap().size, 0);
        m.save_now("c".into(), "wrong", Bytes::from_static(b"x"), ttl)
            .unwrap();
        assert_eq!(
            m.reserve_now("c".into(), "t".into(), lock).unwrap(),
            Reserved::Busy
        );
    }

    #[test]
    fn a_new_boundary_is_the_same_body() {
        let mut h1 = HeaderMap::new();
        h1.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("multipart/form-data; boundary=AAA"),
        );
        let mut h2 = HeaderMap::new();
        h2.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("multipart/form-data; boundary=\"BBBB\""),
        );
        let b1 = replace_boundary(b"--AAA\r\nx\r\n--AAA--", &multipart_boundary(&h1).unwrap());
        let b2 = replace_boundary(
            b"--BBBB\r\nx\r\n--BBBB--",
            &multipart_boundary(&h2).unwrap(),
        );
        assert_eq!(b1, b2);
        let b3 = replace_boundary(
            b"--BBBB\r\ny\r\n--BBBB--",
            &multipart_boundary(&h2).unwrap(),
        );
        assert_ne!(b1, b3);
        let mut plain = HeaderMap::new();
        plain.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/json; boundary=AAA"),
        );
        assert!(multipart_boundary(&plain).is_none());
    }
}
