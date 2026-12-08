use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use hyper::StatusCode;
use hyper::header::{HeaderMap, HeaderValue, RETRY_AFTER};

use crate::context::json_error;
use crate::{BoxFuture, Context, Middleware, Next, Response, Result};

const SHARDS: usize = 16;
const DEFAULT_LIMIT: u32 = 100;
const DEFAULT_WINDOW: Duration = Duration::from_secs(60);
const DEFAULT_MAX_KEYS: usize = 100_000;
const FULL_PURGE_INTERVAL: u64 = 1_000_000_000;

type KeyFn = Arc<dyn Fn(&Context) -> String + Send + Sync>;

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cidr {
    addr: IpAddr,
    prefix: u8,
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
        })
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
    /// return the same string share one allowance.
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
}

impl Inner {
    fn key(&self, c: &Context) -> Key {
        match &self.key_fn {
            Some(f) => {
                let raw = f(c);
                let hi = self.hashers[0].hash_one(raw.as_bytes());
                let lo = self.hashers[1].hash_one(raw.as_bytes());
                Key::Hashed((u128::from(hi) << 64) | u128::from(lo))
            }
            None => Key::Ip(group(client_ip(
                c.remote_addr(),
                c.headers(),
                &self.trusted,
            ))),
        }
    }

    fn now(&self) -> u64 {
        u64::try_from(self.base.elapsed().as_nanos())
            .unwrap_or(u64::MAX)
            .saturating_add(1)
    }

    fn check(&self, key: Key, now: u64) -> Decision {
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
                    return decision;
                }
                0
            }
        };
        let (decision, tat) = self.gcra(stored, now);
        if decision == Decision::Allow {
            shard.map.insert(key, tat);
        }
        decision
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

fn retry_after_secs(nanos: u64) -> u64 {
    nanos.div_ceil(1_000_000_000).max(1)
}

fn client_ip(peer: Option<SocketAddr>, headers: &HeaderMap, trusted: &[Cidr]) -> IpAddr {
    let Some(peer) = peer.map(|p| canonical(p.ip())) else {
        return IpAddr::V6(Ipv6Addr::UNSPECIFIED);
    };
    if !is_trusted(peer, trusted) {
        return peer;
    }
    let mut client = peer;
    let mut hops: Vec<&str> = Vec::new();
    for value in headers.get_all("x-forwarded-for") {
        let Ok(value) = value.to_str() else {
            return client;
        };
        hops.extend(value.split(','));
    }
    for hop in hops.iter().rev() {
        let Ok(ip) = hop.trim().parse::<IpAddr>() else {
            return client;
        };
        client = canonical(ip);
        if !is_trusted(client, trusted) {
            return client;
        }
    }
    client
}

fn is_trusted(ip: IpAddr, trusted: &[Cidr]) -> bool {
    trusted.iter().any(|c| c.contains(ip))
}

fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

fn group(ip: IpAddr) -> IpAddr {
    match canonical(ip) {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !u128::from(u64::MAX))),
        v4 => v4,
    }
}

impl Cidr {
    fn parse(text: &str) -> Option<Self> {
        let (addr, prefix) = match text.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (text, None),
        };
        let addr = canonical(addr.trim().parse::<IpAddr>().ok()?);
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
                p.parse::<u8>().ok().filter(|&p| p <= max)?
            }
            Some(_) => return None,
            None => max,
        };
        Some(Self { addr, prefix })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, canonical(ip)) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => masked(
                u128::from(u32::from(net)),
                u128::from(u32::from(ip)),
                32,
                self.prefix,
            ),
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                masked(u128::from(net), u128::from(ip), 128, self.prefix)
            }
            _ => false,
        }
    }
}

fn masked(net: u128, ip: u128, bits: u8, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    let shift = u32::from(bits - prefix);
    (net >> shift) == (ip >> shift)
}

impl Middleware for RateLimit {
    fn call(&self, c: Context, next: Next) -> BoxFuture<Result<Response>> {
        let inner = self.inner.clone();
        Box::pin(async move {
            let key = inner.key(&c);
            match inner.check(key, inner.now()) {
                Decision::Allow => Ok(next.run(c).await),
                Decision::Deny(wait) => {
                    let mut res = json_error(
                        StatusCode::TOO_MANY_REQUESTS,
                        "too many requests, slow down",
                    );
                    res.headers_mut()
                        .insert(RETRY_AFTER, HeaderValue::from(retry_after_secs(wait)));
                    Ok(res)
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
