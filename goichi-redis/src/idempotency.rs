//! Keys and answers of `Idempotency` in Redis, so a retry that reaches another
//! instance of the app gets the first answer too.
//!
//! Each key is one string, `idempotency:<hash>` by default, that Redis expires
//! by itself: after the lock timeout while the request runs, after the TTL
//! once it has an answer.

use std::sync::LazyLock;
use std::time::Duration;

use bytes::Bytes;
use goichi::middleware::{IdempotencyStore, Reserved};
use goichi::{BoxError, BoxFuture};
use redis::Script;
use redis::aio::{ConnectionLike, ConnectionManager};

use crate::millis;

// A client may send a command again when the answer was lost, so the key can be this
// token's already.
static RESERVE: LazyLock<Script> = LazyLock::new(|| {
    Script::new(
        r"
local v = redis.call('GET', KEYS[1])
if v and v ~= 'L' .. ARGV[1] then return v end
redis.call('SET', KEYS[1], 'L' .. ARGV[1], 'PX', ARGV[2])
return false
",
    )
});

static SAVE: LazyLock<Script> = LazyLock::new(|| {
    Script::new(
        r"
if redis.call('GET', KEYS[1]) == 'L' .. ARGV[1] then
	redis.call('SET', KEYS[1], 'A' .. ARGV[2], 'PX', ARGV[3])
end
return 0
",
    )
});

static RELEASE: LazyLock<Script> = LazyLock::new(|| {
    Script::new(
        r"
if redis.call('GET', KEYS[1]) == 'L' .. ARGV[1] then
	redis.call('DEL', KEYS[1])
end
return 0
",
    )
});

/// An `IdempotencyStore` on a Redis connection.
#[derive(Clone, Debug)]
pub struct Store<C = ConnectionManager> {
    conn: C,
    prefix: String,
}

impl<C> Store<C>
where
    C: ConnectionLike + Clone + Send + Sync + 'static,
{
    /// A store on `conn` with the prefix `idempotency:`.
    pub fn new(conn: C) -> Self {
        Self {
            conn,
            prefix: "idempotency:".to_owned(),
        }
    }

    /// Sets the key prefix, `idempotency:` by default.
    pub fn prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }
}

impl<C> IdempotencyStore for Store<C>
where
    C: ConnectionLike + Clone + Send + Sync + 'static,
{
    fn reserve(
        &self,
        key: String,
        token: String,
        lock: Duration,
    ) -> BoxFuture<Result<Reserved, BoxError>> {
        let mut conn = self.conn.clone();
        let key = format!("{}{key}", self.prefix);
        Box::pin(async move {
            let value: Option<Vec<u8>> = RESERVE
                .key(key)
                .arg(token)
                .arg(millis(lock))
                .invoke_async(&mut conn)
                .await?;
            match value.as_deref() {
                None => Ok(Reserved::Held),
                Some([b'L', ..]) => Ok(Reserved::Busy),
                Some([b'A', ..]) => Ok(Reserved::Answer(
                    Bytes::from(value.unwrap_or_default()).slice(1..),
                )),
                Some(_) => Err("goichi-redis: unexpected value in Redis".into()),
            }
        })
    }

    fn save(
        &self,
        key: String,
        token: String,
        answer: Bytes,
        ttl: Duration,
    ) -> BoxFuture<Result<(), BoxError>> {
        let mut conn = self.conn.clone();
        let key = format!("{}{key}", self.prefix);
        Box::pin(async move {
            SAVE.key(key)
                .arg(token)
                .arg(&answer[..])
                .arg(millis(ttl))
                .invoke_async::<()>(&mut conn)
                .await?;
            Ok(())
        })
    }

    fn release(&self, key: String, token: String) -> BoxFuture<Result<(), BoxError>> {
        let mut conn = self.conn.clone();
        let key = format!("{}{key}", self.prefix);
        Box::pin(async move {
            RELEASE
                .key(key)
                .arg(token)
                .invoke_async::<()>(&mut conn)
                .await?;
            Ok(())
        })
    }
}
