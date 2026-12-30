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
goichi = "0.0.24"
goichi-redis = "0.0.16"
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
`redis` crate is re-exported as `goichi_redis::redis`. Needs Redis 7.0 or later.

## TLS

The feature `tls` lets a client take a `rediss://` address. It checks the certificate
against the authorities of the system, or against your own with
`redis::Client::build_with_tls`:

```toml
goichi-redis = { version = "0.0.16", features = ["tls"] }
```

An app that has a second crypto provider of `rustls` in its dependencies chooses one
first, with `CryptoProvider::install_default`.

## Redis Sentinel

With the feature `sentinel` the stores and the `Broker` follow a failover. Give
them a `sentinel::Connection`:

```toml
goichi-redis = { version = "0.0.16", features = ["sentinel"] }
```

```rust
use goichi_redis::redis::ConnectionAddr;
use goichi_redis::redis::sentinel::{SentinelClientBuilder, SentinelServerType};
use goichi_redis::{pubsub, sentinel, session};

let sentinels = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    .map(|host| ConnectionAddr::Tcp(host.to_owned(), 26379));
let client = SentinelClientBuilder::new(sentinels, "mymaster", SentinelServerType::Master)?
    .set_client_to_sentinel_password(sentinel_password)
    .set_client_to_redis_password(redis_password)
    .build()?;

let conn = sentinel::Connection::new(client);
let store = session::Store::new(conn.clone());
let broker = pubsub::Broker::sentinel(conn);
```

- While there is no master, commands fail at once. How long that lasts is up to
  the Sentinels: `down-after-milliseconds`, then a second or two for the vote.
- Redis answers before its replicas have a write, so a failover can lose the last
  sessions, counts and idempotency keys. `min-replicas-to-write 1` in `redis.conf`
  makes a master that is cut off from its replicas refuse writes; it does not close
  the gap. Messages sent during the failover are lost.
- The app sends its Redis password to the address a Sentinel names. Give the
  Sentinels a password of their own, keep them out of reach of clients, or use TLS.
- A Sentinel or a server that goes silent is left after a second.
- A Redis user of its own for the app must be allowed `ROLE`, with which the client makes
  sure that it is at a master. This is enough for the stores and the `Broker`:
  `+get +set +del +incr +pttl +pexpire +eval +evalsha +script|load +publish +psubscribe
  +punsubscribe +ping +role`, on the keys and channels of the prefixes. Redis
  does not copy users to its replicas: make the user on every node.

Over TLS, with the feature `tls` as well, a server without the right certificate
gets no password, neither in the place of a Sentinel nor of the master:

```rust
use goichi_redis::redis::{ConnectionAddr, TlsCertificates, TlsMode};

let certificates = || TlsCertificates { client_tls: None, root_cert: Some(ca_pem.clone()) };
let sentinels = ["10.0.0.1", "10.0.0.2", "10.0.0.3"].map(|host| ConnectionAddr::TcpTls {
    host: host.to_owned(),
    port: 26379,
    insecure: false,
    tls_params: None,
});
let client = SentinelClientBuilder::new(sentinels, "mymaster", SentinelServerType::Master)?
    .set_client_to_sentinel_password(sentinel_password)
    .set_client_to_sentinel_certificates(certificates())
    .set_client_to_redis_password(redis_password)
    .set_client_to_redis_tls_mode(TlsMode::Secure)
    .set_client_to_redis_certificates(certificates())
    .build()?;
```

Set both sides: TLS to the Sentinels alone leaves the connection to Redis, and its
password, in clear text. The certificate of a node must name the address that the
Sentinels tell.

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

The failover tests start servers of their own from a `redis-server` program:

```bash
GOICHI_REDIS_SERVER=$(command -v redis-server) cargo test -p goichi-redis --features sentinel --test sentinel
```

## Licence

MIT, as goichi.
