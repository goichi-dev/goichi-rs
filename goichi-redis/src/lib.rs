//! Redis stores for [goichi](https://crates.io/crates/goichi), so every
//! instance of an app shares one set of rate-limit counters, sessions, cached
//! responses, idempotency keys and pub/sub messages.
//!
//! ```no_run
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! use std::time::Duration;
//!
//! use goichi::middleware::{Cache, Idempotency, RateLimit};
//! use goichi::session::Sessions;
//! use goichi::App;
//! use goichi_redis::redis::aio::ConnectionManager;
//!
//! let client = goichi_redis::redis::Client::open("redis://127.0.0.1/")?;
//! let conn = ConnectionManager::new(client.clone()).await?;
//!
//! let mut app = App::new();
//! app.wrap(
//!     RateLimit::new(100, Duration::from_secs(60))
//!         .store("api", goichi_redis::ratelimit::Store::new(conn.clone())),
//! )
//! .wrap(Sessions::new(goichi_redis::session::Store::new(conn.clone())));
//! app.post("/orders", |c: goichi::Context| async move { c.text("ok") })
//!     .wrap(Idempotency::new().store(goichi_redis::idempotency::Store::new(conn.clone())));
//! app.get("/prices", |c: goichi::Context| async move { c.text("42") })
//!     .wrap(Cache::new().store(goichi_redis::cache::Store::new(conn)));
//! # Ok(())
//! # }
//! ```
//!
//! Keys, scripts and messages are the ones goichi (Go) uses, so apps written
//! with either share the same Redis: `ratelimit:`, `session:`, `cache:`,
//! `idempotency:` and `pubsub:` by default. Give each app sharing a Redis
//! database its own prefix with `prefix`.
//!
//! The stores take any async connection that can be cloned: a
//! [`ConnectionManager`](redis::aio::ConnectionManager), which reconnects by
//! itself, a [`MultiplexedConnection`](redis::aio::MultiplexedConnection),
//! which does not, or a cluster connection with the `redis` crate's
//! `cluster-async` feature. For Redis Sentinel there is
//! `sentinel::Connection`, with the feature `sentinel`. Needs Redis 7.0 or later.
//! Every key is used alone, so each command reaches one slot of a cluster.

pub mod cache;
pub mod idempotency;
pub mod pubsub;
pub mod ratelimit;
#[cfg(feature = "sentinel")]
pub mod sentinel;
pub mod session;

use std::time::Duration;

pub use redis;

const MAX_MILLIS: u64 = i64::MAX as u64 / 2;

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis())
        .unwrap_or(MAX_MILLIS)
        .clamp(1, MAX_MILLIS)
}

fn millis_up(d: Duration) -> u64 {
    u64::try_from(d.as_nanos().div_ceil(1_000_000))
        .unwrap_or(MAX_MILLIS)
        .clamp(1, MAX_MILLIS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn millis_stay_within_what_redis_accepts() {
        assert_eq!(millis(Duration::ZERO), 1);
        assert_eq!(millis(Duration::from_micros(1500)), 1);
        assert_eq!(millis_up(Duration::from_micros(1500)), 2);
        assert_eq!(millis(Duration::from_secs(60)), 60_000);
        assert_eq!(millis(Duration::MAX), MAX_MILLIS);
        assert_eq!(millis_up(Duration::MAX), MAX_MILLIS);
        assert!(MAX_MILLIS < i64::MAX as u64);
    }
}
