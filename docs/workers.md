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
