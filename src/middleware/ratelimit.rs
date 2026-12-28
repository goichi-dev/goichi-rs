use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::net::{IpAddr, Ipv6Addr};
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use futures_util::FutureExt;
use hyper::StatusCode;
use hyper::header::{HeaderName, HeaderValue, RETRY_AFTER};
use sha2::{Digest, Sha256};

use crate::context::json_error;
use crate::forwarded::{Cidr, canonical, client_ip};
use crate::rt::Instant;
use crate::{BoxError, BoxFuture, Context, Middleware, Next, Response, Result};

const SHARDS: usize = 16;
const DEFAULT_LIMIT: u32 = 100;
const DEFAULT_WINDOW: Duration = Duration::from_secs(60);
const DEFAULT_MAX_KEYS: usize = 100_000;
const FULL_PURGE_INTERVAL: u64 = 1_000_000_000;
const DEFAULT_STORE_TIMEOUT: Duration = Duration::from_millis(250);
const STORE_RETRY: u64 = 1_000_000_000;

type KeyFn = Arc<dyn Fn(&Context) -> String + Send + Sync>;

/// Counts requests for `RateLimit` in a place several instances share, such
/// as Redis. Implementations must be safe for concurrent use.
pub trait RateLimitStore: Send + Sync + 'static {
    /// Counts one request for `key` and returns how many the current window
    /// holds, this one included, and how long the window still lasts. The
    /// first request of a key starts a window of length `window`; later ones
    /// do not extend it.
    fn add(
        &self,
        key: String,
        window: Duration,
    ) -> BoxFuture<std::result::Result<(u64, Duration), BoxError>>;
}

#[derive(Clone)]
struct Shared {
    name: String,
    store: Arc<dyn RateLimitStore>,
    timeout: Duration,
}

/// Limits how many requests each client may make, answering the rest with
/// `429 Too Many Requests`, `{"error":"too many requests, slow down"}` and a
/// `Retry-After` header giving the seconds until the next request will be
/// accepted.
///
/// Each client gets `limit` requests per `window` on average and may spend
/// up to `burst` of them at once (by default `burst` equals `limit`); the
/// allowance refills evenly over the window rather than resetting all at
/// once.
///
/// Clients are told apart by the address of their TCP connection. Headers
/// such as `X-Forwarded-For` and `X-Real-IP` are ignored, because any client
/// can set them; behind a reverse proxy, list the proxy's addresses with
/// `trusted_proxies`. IPv6 clients are grouped by their `/64` network, since
/// one host usually owns a whole `/64` and could otherwise rotate addresses
/// to escape the limit. IPv4-mapped IPv6 addresses count as the IPv4 address.
///
/// Memory is bounded: a client's entry disappears once its allowance has
/// refilled, and at most `max_keys` clients (100 000 by default) are tracked.
/// When that many are active, clients not yet tracked share a single
/// allowance until entries expire, so a flood from many addresses slows new
/// clients down instead of exhausting memory. Keys from `key` are stored as
/// a 128-bit keyed hash, so long keys cost no extra memory.
///
/// With `store`, the instances of an app count together in fixed windows:
/// `limit` requests per `window`, burst ignored. While the store fails or
/// takes longer than `store_timeout`, each instance counts for itself as
/// above, asks the store again once a second, and writes the failure to
/// standard error once.
///
/// `RateLimit::default()` allows 100 requests per minute per client.
#[derive(Clone)]
pub struct RateLimit {
    inner: Arc<Inner>,
}

struct Inner {
    interval: u64,
    burst_offset: u64,
    limit: u32,
    window: Duration,
    burst: u32,
    max_keys: usize,
    key_fn: Option<KeyFn>,
    trusted: Vec<Cidr>,
    base: Instant,
    hashers: [RandomState; 3],
    shards: Vec<Mutex<Shard>>,
    overflow: Mutex<u64>,
    shared: Option<Shared>,
    headers: bool,
    retry_at: AtomicU64,
}

struct Verdict {
    over: bool,
    remaining: u64,
    reset: u64,
}

#[derive(Default)]
struct Shard {
    map: HashMap<Key, u64>,
    last_purge: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Key {
    Ip(IpAddr),
    Hashed(u128),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Decision {
    Allow,
    Deny(u64),
}

impl std::fmt::Debug for RateLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RateLimit")
            .field("limit", &self.inner.limit)
            .field("window", &self.inner.window)
            .field("burst", &self.inner.burst)
            .field("max_keys", &self.inner.max_keys)
            .field("trusted_proxies", &self.inner.trusted)
            .field("custom_key", &self.inner.key_fn.is_some())
            .field("store", &self.inner.shared.as_ref().map(|s| &s.name))
            .field("headers", &self.inner.headers)
            .finish()
    }
}

impl Default for RateLimit {
    fn default() -> Self {
        Self::new(DEFAULT_LIMIT, DEFAULT_WINDOW)
    }
}

impl RateLimit {
    /// Allows each client `limit` requests per `window`, with bursts of up
    /// to `limit`.
    ///
    /// # Panics
    ///
    /// When `limit` is zero or `window` is zero: neither describes a working
    /// limit, and silently treating them as "unlimited" would be unsafe.
    pub fn new(limit: u32, window: Duration) -> Self {
        assert!(limit > 0, "RateLimit: limit must be greater than zero");
        assert!(
            !window.is_zero(),
            "RateLimit: window must be greater than zero"
        );
        Self::build(Settings {
            limit,
            window,
            burst: limit,
            max_keys: DEFAULT_MAX_KEYS,
            key_fn: None,
            trusted: Vec::new(),
            shared: None,
            headers: false,
        })
    }

    /// Counts in `store` for all instances of the app together, as goichi
    /// (Go)'s `middleware/redislimit` does in Redis. `name` tells this limit
    /// from the others in the store; limits with the same name share their
    /// counters. Keys are `<name>:i<hex>` for a client address (16 bytes,
    /// IPv4 as IPv4-mapped IPv6, IPv6 cut to its `/64`) and `<name>:k<hex>`
    /// for the first 16 bytes of the SHA-256 of a `key`, as goichi (Go)
    /// writes them, so instances of both can share a store.
    ///
    /// # Panics
    ///
    /// When `name` is empty.
    pub fn store(self, name: &str, store: impl RateLimitStore) -> Self {
        assert!(!name.is_empty(), "RateLimit: a store needs a name");
        let mut s = self.settings();
        let timeout = s
            .shared
            .as_ref()
            .map_or(DEFAULT_STORE_TIMEOUT, |sh| sh.timeout);
        s.shared = Some(Shared {
            name: name.to_owned(),
            store: Arc::new(store),
            timeout,
        });
        Self::build(s)
    }

    /// How long to wait for the store before counting locally, 250
    /// milliseconds by default.
    ///
    /// # Panics
    ///
    /// When no store is set or `timeout` is zero.
    pub fn store_timeout(self, timeout: Duration) -> Self {
        assert!(
            !timeout.is_zero(),
            "RateLimit: store_timeout must be greater than zero"
        );
        let mut s = self.settings();
        s.shared
            .as_mut()
            .expect("RateLimit: store_timeout needs a store")
            .timeout = timeout;
        Self::build(s)
    }

    /// Sends `RateLimit-Limit`, `RateLimit-Remaining` and `RateLimit-Reset`
    /// (seconds) with every answer. `Retry-After` is always sent with a `429`.
    pub fn headers(self, on: bool) -> Self {
        let mut s = self.settings();
        s.headers = on;
        Self::build(s)
    }

    /// How many requests a client may make at once before the even rate
    /// applies.
    ///
    /// # Panics
    ///
    /// When `burst` is zero.
    pub fn burst(self, burst: u32) -> Self {
        assert!(burst > 0, "RateLimit: burst must be greater than zero");
        let mut s = self.settings();
        s.burst = burst;
        Self::build(s)
    }

    /// The most clients tracked at once. Clients beyond it share one
    /// allowance until tracked entries expire.
    ///
    /// # Panics
    ///
    /// When `max_keys` is zero.
    pub fn max_keys(self, max_keys: usize) -> Self {
        assert!(
            max_keys > 0,
            "RateLimit: max_keys must be greater than zero"
        );
        let mut s = self.settings();
        s.max_keys = max_keys;
        Self::build(s)
    }

    /// Identifies clients by the string `key` returns instead of by address,
    /// for example a user ID set by authentication middleware. Requests that
    /// return the same string share one allowance; an empty string falls
    /// back to the client's address.
    ///
    /// Avoid keys taken straight from request headers or the query string
    /// unless they are verified: a client can change them on every request.
    pub fn key<F>(self, key: F) -> Self
    where
        F: Fn(&Context) -> String + Send + Sync + 'static,
    {
        let mut s = self.settings();
        s.key_fn = Some(Arc::new(key));
        Self::build(s)
    }

    /// Reverse proxies whose `X-Forwarded-For` may be believed, as addresses
    /// (`10.0.0.5`, `::1`) or networks (`10.0.0.0/8`, `fd00::/8`).
    ///
    /// Only when the connection comes from one of them is
    /// `X-Forwarded-For` read, from right to left, and the first address
    /// that is not a trusted proxy becomes the client. Entries further left
    /// were written by the client and are never used. `X-Real-IP` is never
    /// read.
    ///
    /// # Panics
    ///
    /// When an entry is not a valid address or network.
    pub fn trusted_proxies<I, S>(self, proxies: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut s = self.settings();
        s.trusted = proxies
            .into_iter()
            .map(|p| {
                let p = p.as_ref();
                Cidr::parse(p).unwrap_or_else(|| panic!("RateLimit: invalid trusted proxy {p:?}"))
            })
            .collect();
        Self::build(s)
    }

    fn settings(&self) -> Settings {
        let i = &self.inner;
        Settings {
            limit: i.limit,
            window: i.window,
            burst: i.burst,
            max_keys: i.max_keys,
            key_fn: i.key_fn.clone(),
            trusted: i.trusted.clone(),
            shared: i.shared.clone(),
            headers: i.headers,
        }
    }

    fn build(s: Settings) -> Self {
        let window = u64::try_from(s.window.as_nanos()).unwrap_or(u64::MAX);
        let interval = (window / u64::from(s.limit)).max(1);
        Self {
            inner: Arc::new(Inner {
                interval,
                burst_offset: interval.saturating_mul(u64::from(s.burst)),
                limit: s.limit,
                window: s.window,
                burst: s.burst,
                max_keys: s.max_keys,
                key_fn: s.key_fn,
                trusted: s.trusted,
                base: Instant::now(),
                hashers: [RandomState::new(), RandomState::new(), RandomState::new()],
                shards: (0..SHARDS).map(|_| Mutex::default()).collect(),
                overflow: Mutex::new(0),
                shared: s.shared,
                headers: s.headers,
                retry_at: AtomicU64::new(0),
            }),
        }
    }
}

struct Settings {
    limit: u32,
    window: Duration,
    burst: u32,
    max_keys: usize,
    key_fn: Option<KeyFn>,
    trusted: Vec<Cidr>,
    shared: Option<Shared>,
    headers: bool,
}

impl Inner {
    fn identify(&self, c: &Context) -> (Key, String) {
        let named = self.key_fn.as_ref().map(|f| f(c)).filter(|k| !k.is_empty());
        if let Some(raw) = named {
            let hi = self.hashers[0].hash_one(raw.as_bytes());
            let lo = self.hashers[1].hash_one(raw.as_bytes());
            let shared = if self.shared.is_some() {
                format!("k{}", hex(&Sha256::digest(raw.as_bytes())[..16]))
            } else {
                String::new()
            };
            return (Key::Hashed((u128::from(hi) << 64) | u128::from(lo)), shared);
        }
        let ip = group(client_ip(c.remote_addr(), c.headers(), &self.trusted));
        let shared = if self.shared.is_some() {
            let bytes = match ip {
                IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
                IpAddr::V6(v6) => v6.octets(),
            };
            format!("i{}", hex(&bytes))
        } else {
            String::new()
        };
        (Key::Ip(ip), shared)
    }

    fn local(&self, key: Key, now: u64) -> Verdict {
        match self.check_full(key, now) {
            (Decision::Allow, tat) => {
                let used = tat.saturating_sub(now);
                Verdict {
                    over: false,
                    remaining: self.burst_offset.saturating_sub(used) / self.interval,
                    reset: used,
                }
            }
            (Decision::Deny(wait), _) => Verdict {
                over: true,
                remaining: 0,
                reset: wait,
            },
        }
    }

    async fn counted(&self, shared: &Shared, store_key: String, key: Key, now: u64) -> Verdict {
        let at = self.retry_at.load(Ordering::Acquire);
        if at != 0
            && (now < at
                || self
                    .retry_at
                    .compare_exchange(
                        at,
                        now.saturating_add(STORE_RETRY),
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_err())
        {
            return self.local(key, now);
        }
        let full = format!("{}:{store_key}", shared.name);
        let call =
            std::panic::catch_unwind(AssertUnwindSafe(|| shared.store.add(full, self.window)));
        let err = match call {
            Ok(future) => {
                match crate::rt::timeout(shared.timeout, AssertUnwindSafe(future).catch_unwind())
                    .await
                {
                    Ok(Ok(Ok((count, left)))) if count > 0 => {
                        self.retry_at.store(0, Ordering::Release);
                        let left =
                            u64::try_from(left.min(self.window).as_nanos()).unwrap_or(u64::MAX);
                        let limit = u64::from(self.limit);
                        return Verdict {
                            over: count > limit,
                            remaining: limit.saturating_sub(count),
                            reset: left,
                        };
                    }
                    Ok(Ok(Ok((count, _)))) => format!("the store counted {count}"),
                    Ok(Ok(Err(err))) => err.to_string(),
                    Ok(Err(_)) => "the store panicked".to_owned(),
                    Err(_) => "no answer in time".to_owned(),
                }
            }
            Err(_) => "the store panicked".to_owned(),
        };
        if self
            .retry_at
            .swap(now.saturating_add(STORE_RETRY), Ordering::AcqRel)
            == 0
        {
            crate::rt::log_line!(
                "goichi: rate limit {:?}: the store failed, this instance counts alone: {:?}",
                shared.name,
                err
            );
        }
        self.local(key, now)
    }

    fn now(&self) -> u64 {
        u64::try_from(self.base.elapsed().as_nanos())
            .unwrap_or(u64::MAX)
            .saturating_add(1)
    }

    #[cfg(test)]
    fn check(&self, key: Key, now: u64) -> Decision {
        self.check_full(key, now).0
    }

    fn check_full(&self, key: Key, now: u64) -> (Decision, u64) {
        let shard_cap = self.max_keys.div_ceil(SHARDS);
        let index = (self.hashers[2].hash_one(key) as usize) % SHARDS;
        let mut shard = lock(&self.shards[index]);
        let window = u64::try_from(self.window.as_nanos()).unwrap_or(u64::MAX);
        if now.saturating_sub(shard.last_purge) >= window {
            shard.purge(now);
        }
        let stored = match shard.map.get(&key) {
            Some(&tat) => tat,
            None => {
                if shard.map.len() >= shard_cap
                    && now.saturating_sub(shard.last_purge) >= FULL_PURGE_INTERVAL.min(window)
                {
                    shard.purge(now);
                }
                if shard.map.len() >= shard_cap {
                    drop(shard);
                    let mut overflow = lock(&self.overflow);
                    let (decision, tat) = self.gcra(*overflow, now);
                    *overflow = tat;
                    return (decision, tat);
                }
                0
            }
        };
        let (decision, tat) = self.gcra(stored, now);
        if decision == Decision::Allow {
            shard.map.insert(key, tat);
        }
        (decision, tat)
    }

    fn gcra(&self, stored: u64, now: u64) -> (Decision, u64) {
        let new_tat = stored.max(now).saturating_add(self.interval);
        let allow_at = new_tat.saturating_sub(self.burst_offset);
        if allow_at > now {
            (Decision::Deny(allow_at - now), stored)
        } else {
            (Decision::Allow, new_tat)
        }
    }
}

impl Shard {
    fn purge(&mut self, now: u64) {
        self.map.retain(|_, tat| *tat > now);
        self.last_purge = now;
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn retry_after_secs(nanos: u64) -> u64 {
    nanos.div_ceil(1_000_000_000).max(1)
}

pub(crate) fn too_many(retry_after: u64) -> Response {
    let mut res = json_error(
        StatusCode::TOO_MANY_REQUESTS,
        "too many requests, slow down",
    );
    res.headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from(retry_after));
    res
}

/// The clients that share one limit: an IPv4 address or an IPv6 `/64`.
pub(crate) fn group(ip: IpAddr) -> IpAddr {
    match canonical(ip) {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !u128::from(u64::MAX))),
        v4 => v4,
    }
}

impl Middleware for RateLimit {
    fn call(&self, c: Context, next: Next) -> BoxFuture<Result<Response>> {
        let inner = self.inner.clone();
        Box::pin(async move {
            let (key, store_key) = inner.identify(&c);
            let now = inner.now();
            let verdict = match &inner.shared {
                Some(shared) => inner.counted(shared, store_key, key, now).await,
                None => inner.local(key, now),
            };
            let reset = retry_after_secs(verdict.reset);
            let mut res = if verdict.over {
                too_many(reset)
            } else {
                next.run(c).await
            };
            if inner.headers {
                let h = res.headers_mut();
                h.insert(
                    HeaderName::from_static("ratelimit-limit"),
                    HeaderValue::from(inner.limit),
                );
                h.insert(
                    HeaderName::from_static("ratelimit-remaining"),
                    HeaderValue::from(verdict.remaining),
                );
                h.insert(
                    HeaderName::from_static("ratelimit-reset"),
                    HeaderValue::from(reset),
                );
            }
            Ok(res)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    use hyper::header::HeaderMap;

    const SEC: u64 = 1_000_000_000;

    impl Inner {
        fn tracked(&self) -> usize {
            self.shards.iter().map(|s| lock(s).map.len()).sum()
        }
    }

    fn ip(s: &str) -> Key {
        Key::Ip(group(s.parse().unwrap()))
    }

    fn peer(s: &str) -> Option<SocketAddr> {
        Some(SocketAddr::new(s.parse().unwrap(), 4000))
    }

    fn xff(values: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for v in values {
            h.append("x-forwarded-for", HeaderValue::from_str(v).unwrap());
        }
        h.insert("x-real-ip", HeaderValue::from_static("6.6.6.6"));
        h
    }

    fn cidrs(list: &[&str]) -> Vec<Cidr> {
        list.iter().map(|c| Cidr::parse(c).unwrap()).collect()
    }

    #[test]
    fn allows_burst_then_reports_exact_retry_after() {
        let rl = RateLimit::new(2, Duration::from_secs(10)).inner;
        let k = ip("192.0.2.1");
        assert_eq!(rl.check(k, SEC), Decision::Allow);
        assert_eq!(rl.check(k, SEC), Decision::Allow);
        assert_eq!(rl.check(k, SEC), Decision::Deny(5 * SEC));
        assert_eq!(retry_after_secs(5 * SEC), 5);
        assert_eq!(rl.check(k, 3 * SEC), Decision::Deny(3 * SEC));
        assert_eq!(rl.check(k, 6 * SEC), Decision::Allow);
        assert_eq!(rl.check(k, 6 * SEC), Decision::Deny(5 * SEC));
        assert_eq!(rl.check(ip("192.0.2.2"), 6 * SEC), Decision::Allow);
    }

    #[test]
    fn denied_requests_do_not_extend_the_wait() {
        let rl = RateLimit::new(1, Duration::from_secs(60)).inner;
        let k = ip("192.0.2.1");
        assert_eq!(rl.check(k, SEC), Decision::Allow);
        for t in 1..50 {
            assert_eq!(rl.check(k, t * SEC), Decision::Deny((61 - t) * SEC));
        }
        assert_eq!(rl.check(k, 61 * SEC), Decision::Allow);
    }

    #[test]
    fn burst_option_changes_the_allowance() {
        let rl = RateLimit::new(10, Duration::from_secs(10)).burst(3).inner;
        let k = ip("192.0.2.1");
        for _ in 0..3 {
            assert_eq!(rl.check(k, SEC), Decision::Allow);
        }
        assert_eq!(rl.check(k, SEC), Decision::Deny(SEC));
    }

    #[test]
    fn retry_after_rounds_up_to_whole_seconds() {
        assert_eq!(retry_after_secs(1), 1);
        assert_eq!(retry_after_secs(SEC), 1);
        assert_eq!(retry_after_secs(SEC + 1), 2);
        assert_eq!(retry_after_secs(0), 1);
    }

    #[test]
    fn spoofed_forwarding_headers_are_ignored_by_default() {
        let headers = xff(&["1.2.3.4", "5.6.7.8"]);
        assert_eq!(
            client_ip(peer("203.0.113.9"), &headers, &[]),
            "203.0.113.9".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            client_ip(peer("203.0.113.9"), &headers, &cidrs(&["10.0.0.0/8"])),
            "203.0.113.9".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn trusted_proxy_takes_the_rightmost_untrusted_hop() {
        let trusted = cidrs(&["10.0.0.0/8", "::1"]);
        let headers = xff(&["6.6.6.6, 198.51.100.7", "10.1.2.3"]);
        assert_eq!(
            client_ip(peer("10.0.0.1"), &headers, &trusted),
            "198.51.100.7".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            client_ip(peer("::1"), &xff(&["198.51.100.8"]), &trusted),
            "198.51.100.8".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            client_ip(peer("10.0.0.1"), &xff(&["junk, 10.9.9.9"]), &trusted),
            "10.9.9.9".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            client_ip(peer("10.0.0.1"), &xff(&["198.51.100.1, junk"]), &trusted),
            "10.0.0.1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            client_ip(peer("10.0.0.1"), &HeaderMap::new(), &trusted),
            "10.0.0.1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            client_ip(peer("10.0.0.1"), &xff(&["10.0.0.7, 10.0.0.8"]), &trusted),
            "10.0.0.7".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn missing_peer_shares_one_key() {
        assert_eq!(
            client_ip(None, &xff(&["1.2.3.4"]), &[]),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        );
    }

    #[test]
    fn ipv6_rotation_within_a_64_shares_one_allowance() {
        let rl = RateLimit::new(3, Duration::from_secs(60)).inner;
        for host in [
            "2001:db8:1:2::1",
            "2001:db8:1:2::ffff",
            "2001:db8:1:2:dead:beef:0:1",
        ] {
            assert_eq!(rl.check(ip(host), SEC), Decision::Allow);
        }
        assert!(matches!(
            rl.check(ip("2001:db8:1:2:aaaa::9"), SEC),
            Decision::Deny(_)
        ));
        assert_eq!(rl.check(ip("2001:db8:1:3::1"), SEC), Decision::Allow);
        assert_eq!(ip("::ffff:192.0.2.1"), ip("192.0.2.1"));
    }

    #[test]
    fn many_distinct_keys_stay_under_the_cap() {
        let rl = RateLimit::new(5, Duration::from_secs(60))
            .max_keys(1000)
            .inner;
        let cap = 1000usize.div_ceil(SHARDS) * SHARDS;
        let mut denied = 0;
        for n in 0..50_000u32 {
            let v6 = Ipv6Addr::from((u128::from(n) + 1) << 64);
            if rl.check(Key::Ip(IpAddr::V6(v6)), SEC) != Decision::Allow {
                denied += 1;
            }
        }
        assert!(rl.tracked() <= cap, "tracked {}", rl.tracked());
        assert!(denied > 0);
        for n in 0..400u32 {
            let v6 = Ipv6Addr::from((u128::from(n) + 100_000) << 64);
            assert_eq!(
                rl.check(Key::Ip(IpAddr::V6(v6)), 100 * SEC),
                Decision::Allow,
                "expired entries make room"
            );
        }
        assert!(rl.tracked() <= cap);
    }

    #[test]
    fn custom_keys_are_hashed_to_fixed_size() {
        let rl = RateLimit::new(1, Duration::from_secs(60))
            .key(|_| String::new())
            .max_keys(64)
            .inner;
        for n in 0..10_000 {
            let raw = format!("{n}{}", "x".repeat(10_000));
            let key = Key::Hashed(u128::from(rl.hashers[0].hash_one(raw.as_bytes())));
            rl.check(key, SEC);
        }
        assert!(rl.tracked() <= 64);
    }

    #[test]
    fn parses_trusted_networks_strictly() {
        assert!(
            Cidr::parse("10.0.0.0/8")
                .unwrap()
                .contains("10.200.0.1".parse().unwrap())
        );
        assert!(
            !Cidr::parse("10.0.0.0/8")
                .unwrap()
                .contains("11.0.0.1".parse().unwrap())
        );
        assert!(
            Cidr::parse("fd00::/8")
                .unwrap()
                .contains("fdff::1".parse().unwrap())
        );
        assert!(
            Cidr::parse("10.0.0.1")
                .unwrap()
                .contains("::ffff:10.0.0.1".parse().unwrap())
        );
        assert!(
            Cidr::parse("0.0.0.0/0")
                .unwrap()
                .contains("8.8.8.8".parse().unwrap())
        );
        assert!(
            !Cidr::parse("0.0.0.0/0")
                .unwrap()
                .contains("::2".parse().unwrap())
        );
        for bad in [
            "",
            "10.0.0.0/33",
            "10.0.0.0/",
            "10.0.0.0/+8",
            "::/129",
            "host",
            "1.2.3.4/8/8",
        ] {
            assert!(Cidr::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    #[should_panic(expected = "limit must be greater than zero")]
    fn zero_limit_panics() {
        RateLimit::new(0, Duration::from_secs(1));
    }

    #[test]
    #[should_panic(expected = "window must be greater than zero")]
    fn zero_window_panics() {
        RateLimit::new(1, Duration::ZERO);
    }

    #[test]
    #[should_panic(expected = "invalid trusted proxy")]
    fn invalid_proxy_panics() {
        RateLimit::default().trusted_proxies(["10.0.0.0/99"]);
    }

    #[test]
    fn default_is_a_working_limit() {
        let rl = RateLimit::default().inner;
        let k = ip("192.0.2.1");
        for _ in 0..100 {
            assert_eq!(rl.check(k, SEC), Decision::Allow);
        }
        assert!(matches!(rl.check(k, SEC), Decision::Deny(_)));
    }
}
