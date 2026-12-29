# goichi-redis

Redis stores for [goichi](https://crates.io/crates/goichi), the experimental
Rust web framework: every instance of an app shares one set of rate-limit
counters, sessions, cached responses, Idempotency-Key answers and pub/sub
messages.

| Module | Implements | Redis keys (default prefix) |
|---|---|---|
| `ratelimit::Store` | `goichi::middleware::RateLimitStore` | `ratelimit:<name>:<client>`, one counter per window |
| `session::Store` | `goichi::session::Store` | `session:<id>` |
| `cache::Store` | `goichi::middleware::CacheStore` | `cache:<hash>` |
| `idempotency::Store` | `goichi::middleware::IdempotencyStore` | `idempotency:<hash>` |
| `pubsub::Broker` | `goichi::pubsub::Broker` | channels `pubsub:<topic>` |

Keys, scripts and messages are those of the goichi (Go) modules
`session/redisstore`, `middleware/redislimit`, `middleware/rediscache`,
`middleware/redisidempotency` and `pubsub/redisbroker`, so a Go and a Rust app
with the same prefixes share limits, sessions, cached answers, idempotency keys
and messages. Redis expires every key by itself.

## Install

```toml
[dependencies]
goichi = "0.0.20"
goichi-redis = "0.0.11"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

## Use

```rust
use std::sync::Arc;
use std::time::Duration;

use goichi::middleware::{Cache, Idempotency, RateLimit};
use goichi::pubsub::{Config, Hub};
use goichi::session::Sessions;
use goichi::{App, Context};
use goichi_redis::redis::aio::ConnectionManager;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = goichi_redis::redis::Client::open("redis://127.0.0.1/")?;
    let conn = ConnectionManager::new(client.clone()).await?;

    let mut app = App::new();
    app.wrap(
        RateLimit::new(100, Duration::from_secs(60))
            .store("api", goichi_redis::ratelimit::Store::new(conn.clone())),
    )
    .wrap(Sessions::new(goichi_redis::session::Store::new(conn.clone())));
    app.get("/prices", |c: Context| async move { c.text("42") })
        .wrap(Cache::new().store(goichi_redis::cache::Store::new(conn.clone())));
    app.post("/orders", |c: Context| async move { c.text("ok") })
        .wrap(Idempotency::new().store(goichi_redis::idempotency::Store::new(conn)));

    let _hub = Hub::new(Config {
        broker: Some(Arc::new(goichi_redis::pubsub::Broker::new(client))),
        ..Config::default()
    });
    app.listen("127.0.0.1:8080").await?;
    Ok(())
}
```

The stores take any async connection that can be cloned: a
`ConnectionManager`, which reconnects by itself, a `MultiplexedConnection`, or
a cluster connection with the `redis` crate's `cluster-async` feature. Each
command uses one key, so it reaches one slot of a cluster. The pub/sub
`Broker` takes a `redis::Client`; in a cluster give it a client of any one
node, since Redis passes a `PUBLISH` to the subscribers of every node. The
`redis` crate is re-exported as `goichi_redis::redis`.

Give each app that shares a Redis database its own prefixes with `prefix`,
none the start of another. While Redis fails or is slow, `RateLimit` counts
in each instance alone, `Cache` runs uncached and `Idempotency` answers `503`,
each after its `store_timeout`. `Sessions` has no timeout of its own: a request
with a session cookie waits for the connection (with a `ConnectionManager`,
until it gives up reconnecting) and then gets `500`.

`goichi-redis` 0.0.x works with one goichi version only, the one in its
`Cargo.toml`: use the pair released together.

Whatever can write to this Redis can forge sessions, cached answers and
idempotent replays: give the app a Redis or database of its own, with a
password, out of reach of clients.

## Tests

The integration tests need a Redis and are skipped without one. Give them an
empty Redis of their own: they list keys and disconnect every pub/sub client
of that server (`CLIENT KILL TYPE pubsub`).

```bash
GOICHI_REDIS_URL=redis://127.0.0.1:6379/ cargo test -p goichi-redis
```

## Licence

MIT, as goichi.
