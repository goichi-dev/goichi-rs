//! Responses of `Cache` in Redis, so every instance of an app serves the same
//! ones.
//!
//! Each response is one string key, `cache:<hash>` by default, that Redis
//! expires by itself after the TTL. While Redis is down the app runs
//! uncached. Whatever can write to this Redis can choose what the app answers
//! from cache: keep it out of reach of clients.

use std::time::Duration;

use bytes::Bytes;
use goichi::middleware::CacheStore;
use goichi::{BoxError, BoxFuture};
use redis::aio::{ConnectionLike, ConnectionManager};

use crate::millis;

/// A `CacheStore` on a Redis connection.
#[derive(Clone, Debug)]
pub struct Store<C = ConnectionManager> {
    conn: C,
    prefix: String,
}

impl<C> Store<C>
where
    C: ConnectionLike + Clone + Send + Sync + 'static,
{
    /// A store on `conn` with the prefix `cache:`.
    pub fn new(conn: C) -> Self {
        Self {
            conn,
            prefix: "cache:".to_owned(),
        }
    }

    /// Sets the key prefix, `cache:` by default.
    pub fn prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }
}

impl<C> CacheStore for Store<C>
where
    C: ConnectionLike + Clone + Send + Sync + 'static,
{
    fn get(&self, key: String) -> BoxFuture<Result<Option<Bytes>, BoxError>> {
        let mut conn = self.conn.clone();
        let key = format!("{}{key}", self.prefix);
        Box::pin(async move {
            let value: Option<Vec<u8>> = redis::cmd("GET").arg(key).query_async(&mut conn).await?;
            Ok(value.map(Bytes::from))
        })
    }

    fn set(&self, key: String, value: Bytes, ttl: Duration) -> BoxFuture<Result<(), BoxError>> {
        let mut conn = self.conn.clone();
        let key = format!("{}{key}", self.prefix);
        Box::pin(async move {
            redis::cmd("SET")
                .arg(key)
                .arg(&value[..])
                .arg("PX")
                .arg(millis(ttl))
                .query_async::<()>(&mut conn)
                .await?;
            Ok(())
        })
    }
}
