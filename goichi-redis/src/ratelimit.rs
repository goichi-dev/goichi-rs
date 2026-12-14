//! Counters for `RateLimit::store`, so every instance of an app enforces one
//! limit together.
//!
//! Each client is one counter, `ratelimit:<name>:<client>` by default, that
//! Redis expires by itself.

use std::sync::LazyLock;
use std::time::Duration;

use goichi::middleware::RateLimitStore;
use goichi::{BoxError, BoxFuture};
use redis::Script;
use redis::aio::{ConnectionLike, ConnectionManager};

static ADD: LazyLock<Script> = LazyLock::new(|| {
    Script::new(
        r"
local n = redis.call('INCR', KEYS[1])
local left = redis.call('PTTL', KEYS[1])
if left < 0 then
	redis.call('PEXPIRE', KEYS[1], ARGV[1])
	left = tonumber(ARGV[1])
end
return {n, left}
",
    )
});

/// A `RateLimitStore` on a Redis connection. The counter and its expiry are
/// set in one step: a counter left without an expiry would lock its client
/// out for good.
#[derive(Clone, Debug)]
pub struct Store<C = ConnectionManager> {
    conn: C,
    prefix: String,
}

impl<C> Store<C>
where
    C: ConnectionLike + Clone + Send + Sync + 'static,
{
    /// A store on `conn` with the prefix `ratelimit:`.
    pub fn new(conn: C) -> Self {
        Self {
            conn,
            prefix: "ratelimit:".to_owned(),
        }
    }

    /// Sets the key prefix, `ratelimit:` by default.
    pub fn prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }
}

impl<C> RateLimitStore for Store<C>
where
    C: ConnectionLike + Clone + Send + Sync + 'static,
{
    fn add(&self, key: String, window: Duration) -> BoxFuture<Result<(u64, Duration), BoxError>> {
        let mut conn = self.conn.clone();
        let key = format!("{}{key}", self.prefix);
        let ms = window
            .as_nanos()
            .div_ceil(1_000_000)
            .clamp(1, u128::from(u64::MAX)) as u64;
        Box::pin(async move {
            let out: Vec<i64> = ADD.key(key).arg(ms).invoke_async(&mut conn).await?;
            let [n, left] = out[..] else {
                return Err("goichi-redis: unexpected answer from Redis".into());
            };
            Ok((
                u64::try_from(n).unwrap_or(0),
                Duration::from_millis(u64::try_from(left).unwrap_or(0)),
            ))
        })
    }
}
