use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

/// How a proxy picks an upstream for each request or connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Balance {
    /// Cycle through the healthy targets in order.
    #[default]
    RoundRobin,
    /// Pick a healthy target at random.
    Random,
    /// Pick the healthy target with the fewest requests in flight.
    LeastConn,
    /// Send the same client IP to the same healthy target.
    IpHash,
}

/// One upstream behind a proxy.
#[derive(Clone, Debug)]
pub struct Target {
    pub(crate) address: String,
    pub(crate) weight: u32,
}

impl Target {
    /// An upstream at `address`: a base URL such as `http://10.0.0.5:8080`
    /// for the HTTP proxy, or `host:port` for the TCP proxy.
    pub fn new(address: impl Into<String>) -> Self {
        Self {
            address: address.into().trim_end_matches('/').to_owned(),
            weight: 1,
        }
    }

    /// How many shares of the traffic this target gets relative to the
    /// others. Defaults to 1; 0 is treated as 1.
    pub fn weight(mut self, weight: u32) -> Self {
        self.weight = weight.max(1);
        self
    }
}

impl<S: Into<String>> From<S> for Target {
    fn from(address: S) -> Self {
        Self::new(address)
    }
}

/// Background probing of a proxy's targets. A target that fails
/// `fail_threshold` probes in a row leaves the rotation until it passes
/// `success_threshold` in a row.
#[derive(Clone, Debug)]
pub struct HealthCheck {
    pub(crate) path: String,
    pub(crate) interval: Duration,
    pub(crate) timeout: Duration,
    pub(crate) fail_threshold: u32,
    pub(crate) success_threshold: u32,
}

impl HealthCheck {
    /// Probes `path` (HTTP proxy) every 10 seconds with a 2-second timeout;
    /// 3 failures take a target out, 1 success brings it back. The TCP
    /// proxy ignores `path` and probes by connecting.
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            interval: Duration::from_secs(10),
            timeout: Duration::from_secs(2),
            fail_threshold: 3,
            success_threshold: 1,
        }
    }

    /// Time between probes.
    pub fn interval(mut self, interval: Duration) -> Self {
        self.interval = interval;
        self
    }

    /// Deadline for one probe.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Consecutive failures that take a target out of rotation.
    pub fn fail_threshold(mut self, n: u32) -> Self {
        self.fail_threshold = n.max(1);
        self
    }

    /// Consecutive successes that bring a target back.
    pub fn success_threshold(mut self, n: u32) -> Self {
        self.success_threshold = n.max(1);
        self
    }
}

pub(crate) struct Upstream {
    pub address: String,
    weight: u32,
    healthy: AtomicBool,
    pub active: AtomicI64,
    fails: AtomicU32,
    passes: AtomicU32,
}

impl Upstream {
    pub fn healthy(&self) -> bool {
        self.healthy.load(Ordering::Relaxed)
    }

    pub fn record(&self, ok: bool, check: &HealthCheck) {
        if ok {
            self.fails.store(0, Ordering::Relaxed);
            let passes = self.passes.fetch_add(1, Ordering::Relaxed) + 1;
            if passes >= check.success_threshold {
                self.healthy.store(true, Ordering::Relaxed);
            }
        } else {
            self.passes.store(0, Ordering::Relaxed);
            let fails = self.fails.fetch_add(1, Ordering::Relaxed) + 1;
            if fails >= check.fail_threshold {
                self.healthy.store(false, Ordering::Relaxed);
            }
        }
    }
}

/// Counts a request or connection on its upstream until dropped, so one whose
/// client went away is not counted forever.
pub(crate) struct Active(Arc<Upstream>);

impl Active {
    pub fn on(upstream: &Arc<Upstream>) -> Self {
        upstream.active.fetch_add(1, Ordering::Relaxed);
        Self(upstream.clone())
    }

    pub fn address(&self) -> &str {
        &self.0.address
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(crate) struct Pool {
    pub upstreams: Vec<Arc<Upstream>>,
    balance: Balance,
    counter: AtomicU64,
}

impl Pool {
    pub fn new(targets: Vec<Target>, balance: Balance) -> Self {
        assert!(
            !targets.is_empty(),
            "proxy: at least one target is required"
        );
        Self {
            upstreams: targets
                .into_iter()
                .map(|t| {
                    Arc::new(Upstream {
                        address: t.address,
                        weight: t.weight,
                        healthy: AtomicBool::new(true),
                        active: AtomicI64::new(0),
                        fails: AtomicU32::new(0),
                        passes: AtomicU32::new(0),
                    })
                })
                .collect(),
            balance,
            counter: AtomicU64::new(0),
        }
    }

    pub fn pick(&self, key: &str, skip: &[usize]) -> Option<usize> {
        let pool: Vec<usize> = self
            .upstreams
            .iter()
            .enumerate()
            .filter(|(i, u)| u.healthy() && !skip.contains(i))
            .flat_map(|(i, u)| std::iter::repeat_n(i, u.weight as usize))
            .collect();
        if pool.is_empty() {
            return None;
        }
        let index = match self.balance {
            Balance::RoundRobin => {
                pool[(self.counter.fetch_add(1, Ordering::Relaxed) % pool.len() as u64) as usize]
            }
            Balance::Random => pool[random() as usize % pool.len()],
            Balance::LeastConn => *pool
                .iter()
                .min_by_key(|&&i| self.upstreams[i].active.load(Ordering::Relaxed))
                .expect("pool is not empty"),
            Balance::IpHash => pool[(fnv1a(key) % pool.len() as u64) as usize],
        };
        Some(index)
    }
}

fn fnv1a(s: &str) -> u64 {
    s.bytes().fold(0xcbf29ce484222325, |hash, b| {
        (hash ^ u64::from(b)).wrapping_mul(0x100000001b3)
    })
}

fn random() -> u64 {
    let mut bytes = [0u8; 8];
    let _ = getrandom::fill(&mut bytes);
    u64::from_le_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool(balance: Balance) -> Pool {
        Pool::new(
            vec![
                Target::new("a"),
                Target::new("b").weight(2),
                Target::new("c"),
            ],
            balance,
        )
    }

    #[test]
    fn round_robin_honours_weight_and_health() {
        let p = pool(Balance::RoundRobin);
        let picks: Vec<usize> = (0..8).map(|_| p.pick("", &[]).unwrap()).collect();
        assert_eq!(picks, [0, 1, 1, 2, 0, 1, 1, 2]);
        p.upstreams[1].healthy.store(false, Ordering::Relaxed);
        assert!((0..6).all(|_| p.pick("", &[]).unwrap() != 1));
        assert_eq!(p.pick("", &[0, 2]), None);
    }

    #[test]
    fn ip_hash_is_sticky_and_least_conn_prefers_idle() {
        let p = pool(Balance::IpHash);
        let first = p.pick("10.0.0.1", &[]);
        assert!((0..5).all(|_| p.pick("10.0.0.1", &[]) == first));

        let p = pool(Balance::LeastConn);
        p.upstreams[0].active.store(3, Ordering::Relaxed);
        p.upstreams[1].active.store(1, Ordering::Relaxed);
        assert_eq!(p.pick("", &[]), Some(2));
    }

    #[test]
    fn health_thresholds() {
        let p = pool(Balance::RoundRobin);
        let check = HealthCheck::new("/").fail_threshold(2).success_threshold(2);
        let u = &p.upstreams[0];
        u.record(false, &check);
        assert!(u.healthy());
        u.record(false, &check);
        assert!(!u.healthy());
        u.record(true, &check);
        assert!(!u.healthy());
        u.record(true, &check);
        assert!(u.healthy());
    }
}
