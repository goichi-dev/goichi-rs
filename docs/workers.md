# goichi on Cloudflare Workers

The feature `workers` serves an `App` as a Worker, compiled to WebAssembly.

```toml
[package]
name = "my-worker"
version = "0.1.0"
edition = "2024"

[lib]
crate-type = ["cdylib"]

[dependencies]
goichi = { version = "0.0.19", features = ["workers"] }
worker = { version = "0.10", features = ["http"] }
serde_json = "1"

[profile.release]
codegen-units = 1
lto = true
opt-level = "s"
```

```rust
use std::sync::LazyLock;

use goichi::workers::Worker;
use goichi::{App, Context, Response, Result};
use worker::{Env, HttpRequest, HttpResponse, event};

static APP: LazyLock<Worker> = LazyLock::new(|| {
    let mut app = App::new();
    app.get("/hello/:name", hello);
    app.into_worker()
});

async fn hello(c: Context) -> Result<Response> {
    let name = c.param("name").unwrap_or_default();
    c.json(&serde_json::json!({ "message": format!("Hello, {name}") }))
}

#[event(start)]
fn start() {
    APP.warm();
}

#[event(fetch)]
async fn fetch(req: HttpRequest, env: Env, _: worker::Context) -> worker::Result<HttpResponse> {
    APP.fetch(req, env).await
}
```

`wrangler.toml` names the entry point and how to build it:

```toml
name = "my-worker"
main = "build/index.js"
compatibility_date = "2026-09-01"

[build]
command = "worker-build --release"
```

```sh
rustup target add wasm32-unknown-unknown
cargo install worker-build --version 0.10.0 --locked
npx wrangler dev
```

The crate `worker` needs Rust 1.91. An app that runs on a server only does not enable the feature and gets none of
its dependencies.

## Bindings

A handler reads variables, secrets and bindings from the `Env` of its request:

```rust
use worker::Env;

async fn greeting(c: Context) -> Result<Response> {
    let env = c.get::<Env>().ok_or_else(|| Error::internal("not in a Worker"))?;
    let text = env.var("GREETING").map_err(|e| Error::internal(e.to_string()))?;
    c.text(text.to_string())
}
```

The futures of the crate `worker` are not `Send`, and those of a handler must be. Wrap what waits for a binding in
`worker::send::SendFuture::new(async { .. })`; a Worker has one thread, so nothing is lost by it.

## Queries to D1

The feature `d1` (it includes `workers`) adds `goichi::d1`. You write the SQL; values go in with `bind`, and rows come back
as your own types:

```rust
use goichi::d1::{self, Db, ErrorKind};
use goichi::{Context, Error, Response, Result, StatusCode, Validate};
use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize)]
struct Order {
    id: i64,
    customer: String,
    note: Option<String>,
}

#[derive(Deserialize, Serialize, Validate)]
struct NewOrder {
    #[validate(required, max = 20)]
    code: String,
    #[validate(required, max = 100)]
    customer: String,
}

async fn search(c: Context) -> Result<Response> {
    let db = Db::of(&c, "DB")?;
    let orders: Vec<Order> = db
        .query("SELECT id, customer, note FROM orders WHERE closed = 0")
        .push_if(c.query("name").as_deref().map(d1::contains), " AND customer LIKE ? ESCAPE '\\'")
        .push(" ORDER BY id DESC")
        .page(1, 20)
        .all()
        .await?;
    c.json(&orders)
}

async fn create(mut c: Context) -> Result<Response> {
    let new: NewOrder = c.bind().await?;
    let db = Db::of(&c, "DB")?;
    let id: Option<i64> = match db.insert("orders", &new).push(" RETURNING id").one().await {
        Err(err) if err.kind() == ErrorKind::Duplicate => {
            return Err(Error::new(StatusCode::CONFLICT, "this code is taken"));
        }
        other => other?,
    };
    c.json(&serde_json::json!({ "id": id }))
}
```

- `one` reads one row or `None`, and more than one row is an error; `all` reads every row; `run` is for a statement
  that writes and says how many rows it changed.
- A struct takes the columns by name, a tuple by place, and `i64` or `String` a query with one column.
- `insert`, `insert_all` and `update` write the fields of a struct, never the keys of a map that a client sent.
- `batch` runs statements that write in one request to D1, all of them or none, in place of a transaction. With
  `must_change` a statement that changes no row undoes the batch, such as a stock that is too low.
- A list is one value: `IN (SELECT value FROM json_each(?))` with `d1::list(ids)`. A statement takes 100 values.
- The text of a statement is `&'static str`, so nothing from a request can become SQL.
- Errors instead of wrong data: an integer above 2^53 in either direction (keep such numbers as text), a number that is
  not finite, `NULL` for a field that is no `Option`, a field without its column, and two columns with one name.
- A handler that returns such an error with `?` answers `500` and its text goes to the log only.

In a scheduled event there is no `Context`: use `Db::new(env.d1("DB")?)`.

## What is different in a Worker

- **Memory is not shared by all requests.** Cloudflare runs several copies of a Worker and ends them when it likes.
  `RateLimit`, `Sessions`, `Cache` and `Idempotency` with their store in memory work inside one copy only: a rate limit
  lets more through than it says, and a session may be gone at the next request. Give them a store outside the Worker,
  or use the rate limiting rules of Cloudflare.
- `Context::remote_addr` is the address in `CF-Connecting-IP`, which Cloudflare sets itself, with port 0.
  `Context::is_https` follows the URL of the request. `X-Forwarded-For` and `X-Forwarded-Proto` from the client are
  not believed.
- **A panic ends the copy of the Worker.** Its client gets an error page of Cloudflare with status 500 and the next
  request starts a new copy, so what was in memory is gone. On a server the client gets goichi's JSON answer.
- The clock stands still while code runs and moves on when it waits, by design of Cloudflare: `Logger` shows
  `0µs` for a handler that waits for nothing.
- What goichi and `Logger` write to standard error on a server is in the log of the Worker.
- `Config::read_timeout` and `Config::body_limit` work. The other limits of `Config` are Cloudflare's.
- `App::listen`, `ws`, `sse`, `pubsub`, `Compress`, `send_file`, `download`, `save_upload` and `App::test` do not exist there.
  Cloudflare compresses answers itself, and `send_embedded` sends files that were compiled in. Any other stream works
  with `Body::new`.
- The features `tls`, `autotls`, `proxy`, `mqtt`, `httpclient`, `grpc`, `connect` and `mcp` do not compile there. `graphql` does.

## CPU time and size

Measured on Cloudflare in December 2026 with a small JSON API that sends two queries to D1 for each request: 200 KB gzipped, and 2 ms of CPU
for the median request, 7 ms at most in 24 requests that came ten at a time. The free plan allows 3 MB and 10 ms.

`Worker::warm` in `#[event(start)]` matters for that: it sends one request through the app while the Worker starts, so
that the code is compiled before the first client comes. Without it some first requests took up to 41 ms.
Read `cpuTime` in `wrangler tail --format json` for yours; `wrangler dev` does not show it.

## Tests

`worker-test/` in the repository sends the same requests to goichi on a port and to goichi in a Worker and compares the
answers. It runs in CI:

```sh
cd worker-test
npm ci --ignore-scripts
cargo test
```
