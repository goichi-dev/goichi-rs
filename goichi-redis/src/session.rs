//! Sessions in Redis, so every instance of an app sees the same sessions and
//! they survive a restart.
//!
//! Each session is one string key, `session:<id>` by default, that Redis
//! expires by itself.

use std::time::Duration;

use bytes::Bytes;
use goichi::{BoxError, BoxFuture};
use redis::aio::{ConnectionLike, ConnectionManager};

use crate::millis;

/// A `goichi::session::Store` on a Redis connection.
#[derive(Clone, Debug)]
pub struct Store<C = ConnectionManager> {
    conn: C,
    prefix: String,
}

impl<C> Store<C>
where
    C: ConnectionLike + Clone + Send + Sync + 'static,
{
    /// A store on `conn` with the prefix `session:`.
    pub fn new(conn: C) -> Self {
        Self {
            conn,
            prefix: "session:".to_owned(),
        }
    }

    /// Sets the key prefix, `session:` by default.
    pub fn prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }

    fn key(&self, id: &str) -> String {
        format!("{}{id}", self.prefix)
    }
}

impl<C> goichi::session::Store for Store<C>
where
    C: ConnectionLike + Clone + Send + Sync + 'static,
{
    fn get(&self, id: String) -> BoxFuture<Result<Option<Bytes>, BoxError>> {
        let mut conn = self.conn.clone();
        let key = self.key(&id);
        Box::pin(async move {
            let data: Option<Vec<u8>> = redis::cmd("GET").arg(key).query_async(&mut conn).await?;
            Ok(data.map(Bytes::from))
        })
    }

    fn set(&self, id: String, data: Bytes, ttl: Duration) -> BoxFuture<Result<(), BoxError>> {
        let mut conn = self.conn.clone();
        let key = self.key(&id);
        Box::pin(async move {
            if ttl.is_zero() {
                redis::cmd("DEL")
                    .arg(key)
                    .query_async::<()>(&mut conn)
                    .await?;
                return Ok(());
            }
            redis::cmd("SET")
                .arg(key)
                .arg(&data[..])
                .arg("PX")
                .arg(millis(ttl))
                .query_async::<()>(&mut conn)
                .await?;
            Ok(())
        })
    }

    fn update(&self, id: String, data: Bytes, ttl: Duration) -> BoxFuture<Result<bool, BoxError>> {
        let mut conn = self.conn.clone();
        let key = self.key(&id);
        Box::pin(async move {
            if ttl.is_zero() {
                redis::cmd("DEL")
                    .arg(key)
                    .query_async::<()>(&mut conn)
                    .await?;
                return Ok(false);
            }
            let done: Option<String> = redis::cmd("SET")
                .arg(key)
                .arg(&data[..])
                .arg("XX")
                .arg("PX")
                .arg(millis(ttl))
                .query_async(&mut conn)
                .await?;
            Ok(done.is_some())
        })
    }

    fn delete(&self, id: String) -> BoxFuture<Result<(), BoxError>> {
        let mut conn = self.conn.clone();
        let key = self.key(&id);
        Box::pin(async move {
            redis::cmd("DEL")
                .arg(key)
                .query_async::<()>(&mut conn)
                .await?;
            Ok(())
        })
    }
}
