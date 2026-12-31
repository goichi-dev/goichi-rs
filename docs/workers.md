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
goichi = { version = "0.0.25", features = ["workers"] }
worker = { version = "0.10", features = ["http"] }
serde_json = "1"

[profile.release]
codegen-units = 1
lto = true
opt-level = "s"
```

```rust
use std::sync::LazyLock;

use goichi::workers::{WebRequest, WebResponse, Worker};
use goichi::{App, Context, Response, Result};
use worker::{Env, event};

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
async fn fetch(req: WebRequest, env: Env, ctx: worker::Context) -> worker::Result<WebResponse> {
    APP.fetch(req, env, ctx).await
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

`Context::env` gives a handler the variables, secrets and bindings of the Worker. An error of the crate `worker` can go on
with `?`: the client gets a `500` and the log the reason.

```rust
async fn greeting(c: Context) -> Result<Response> {
    let text = c.env()?.var("GREETING")?.to_string();
    c.text(text)
}
```

`workers::env` has them without a request, for what an app needs while it is built. That is before the first request, so the
database and the other bindings cannot be called there:

```rust
static APP: LazyLock<Worker> = LazyLock::new(|| {
    let secret = workers::env().secret("JWT_SECRET").expect("set JWT_SECRET");
    let mut app = App::new();
    app.group("/api").wrap(Jwt::new(secret.to_string()));
    // ...
    app.into_worker()
});
```

Without the secret this Worker answers no request: set it with `wrangler secret put`, and in `.dev.vars` for `wrangler dev`.

The futures of the crate `worker` are not `Send`, and those of a handler must be. Wrap what waits for a binding in
`worker::send::SendFuture::new(async { .. })`; a Worker has one thread, so nothing is lost by it.

## Work after the answer

`Context::wait_until` goes on with work after the client has its answer. Cloudflare gives it 30 seconds:

```rust
async fn cancel(c: Context) -> Result<Response> {
    let token = c.env()?.secret("LINE_TOKEN")?.to_string();
    c.wait_until(async move {
        if let Err(err) = notify(&token, "Your booking was cancelled").await {
            worker::console_error!("notify: {err}");
        }
    });
    c.no_content()
}
```

It takes values with it, not the `Context`, and logs its own errors, as nobody else sees them.

## Work on a schedule

A cron trigger calls a function of its own, which no request from outside can reach:

```toml
[triggers]
crons = ["*/15 * * * *"]
```

```rust
#[event(scheduled)]
async fn scheduled(event: worker::ScheduledEvent, env: Env, _: worker::ScheduleContext) {
    if let Err(err) = send_reminders(&env).await {
        worker::console_error!("{}: {err}", event.cron());
    }
}
```

`curl "http://127.0.0.1:8787/cdn-cgi/handler/scheduled?cron=*/15+*+*+*+*"` runs it under `wrangler dev`.

## Requests to other servers

With the feature `httpclient`, `goichi::httpclient` works as it does on a server, `https://` included, and sends its requests
with the `fetch` of the Worker:

```rust
use goichi::httpclient::{Client, Config, Request};

static LINE: LazyLock<Client> = LazyLock::new(|| {
    Client::new(Config {
        allow_hosts: vec!["api.line.me".into()],
        ..Config::default()
    })
});

async fn notify(token: &str, text: &str) -> Result<()> {
    let req = Request::post("https://api.line.me/v2/bot/message/push")
        .header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "to": USER, "messages": [{ "type": "text", "text": text }] }))?;
    let res = LINE.send(req).await?;
    if !res.ok() {
        return Err(Error::internal(format!("LINE answers {}", res.status)));
    }
    Ok(())
}
```

Three things differ from a server. `max_conns_per_host`, `idle_timeout` and `http2` are Cloudflare's to decide. The answer
arrives unpacked when it was compressed. And the client sees no address of a name, only one written in the URL: it refuses
private ones there and `localhost`, and leaves names to Cloudflare's network. For a URL that a user supplied set
`allow_hosts`, or add `global_fetch_strictly_public` to `compatibility_flags`, without which `fetch` to a name in your own zone goes
past the rules you set for it.

### An API that takes minutes

An API that thinks for minutes needs a longer timeout and a place to wait. A cron run and a queue consumer have 15 minutes, a
request has the time its client stays, and waiting costs no CPU. This asks Claude from a queue:

```rust
static CLAUDE: LazyLock<Client> = LazyLock::new(|| {
    Client::new(Config {
        allow_hosts: vec!["api.anthropic.com".into()],
        timeout: Duration::from_secs(600),
        ..Config::default()
    })
});

#[derive(Deserialize)]
struct Answer {
    stop_reason: String,
    content: Vec<Block>,
}

#[derive(Deserialize)]
struct Block {
    #[serde(default)]
    text: String,
}

async fn ask(env: &Env, question: &str) -> Result<String> {
    let req = Request::post("https://api.anthropic.com/v1/messages")
        .header("x-api-key", env.secret("ANTHROPIC_KEY")?.to_string())
        .header("anthropic-version", "2026-10-21")
        .json(&json!({
            "model": "claude-opus-5-6",
            "max_tokens": 16000,
            "messages": [{ "role": "user", "content": question }],
        }))?;
    let res = CLAUDE.send(req).await?;
    if !res.ok() {
        return Err(Error::internal(format!("Claude answers {}", res.status)));
    }
    let answer: Answer = res.json().map_err(|e| Error::internal(e.to_string()))?;
    if answer.stop_reason != "end_turn" {
        return Err(Error::internal(format!("Claude stopped: {}", answer.stop_reason)));
    }
    Ok(answer.content.into_iter().map(|b| b.text).collect())
}
```

`429` and `5xx` are worth another try, which the queue gives when its consumer returns an error; the other `4xx` fail the same way again. A
file goes to `POST /v1/files` as `multipart/form-data` with the part `file`, and `DELETE /v1/files/:id` removes it. Keep the key
in a secret (`wrangler secret put ANTHROPIC_KEY`) and out of what you log.

## Push notifications

The feature `webpush` works in a Worker as on a server, see the [README](../README.md#push-notifications). It needs no
`httpclient-tls` here. A message to many subscribers is best sent from a queue, a few to each message.

A Worker does not see which address a name leads to, so an endpoint under a name of your own network is called, if the Worker can
reach it. Name the push services you take in `allow_hosts`, or set the compatibility flag `global_fetch_strictly_public`.

## Rate limits

`workers::RateLimiter` limits each client with a rate limiting binding, which counts for all copies of the Worker in a
Cloudflare location:

```toml
[[ratelimits]]
name = "API_LIMIT"
namespace_id = "1001"
simple = { limit = 100, period = 60 }
```

```rust
let mut api = app.group("/api");
api.wrap(RateLimiter::new("API_LIMIT"));
api.get("/orders", orders)
    .wrap(RateLimiter::new("ORDERS_LIMIT").key(|c| user_id(c)));
```

It answers as `RateLimit` does. The count is not exact, by design of Cloudflare: for an exact one, such as five tries of a
password, count in D1 too.

## Static files

`workers::assets` answers with the static assets of the Worker. HTML gets a `Content-Security-Policy` that permits the app's own files only; set your own
header for pages that load fonts, images or scripts from elsewhere. As `not_found` it serves a single page app next to the API:

```toml
[assets]
directory = "dist"
binding = "ASSETS"
not_found_handling = "single-page-application"
run_worker_first = true
```

```rust
app.not_found(|c: Context| async move {
    if c.path().starts_with("/api/") {
        return Err(Error::new(StatusCode::NOT_FOUND, "not found"));
    }
    workers::assets(c, "ASSETS").await
});
```

With `run_worker_first = ["/api/*"]` Cloudflare sends the other files itself, which costs no request, but then without your
middleware: no `Jwt` guards them, and pages have none of the security headers unless a file `_headers` in `dist` sets them.

## Files in R2

`workers::Bucket` keeps files in a bucket of Cloudflare R2:

```toml
[[r2_buckets]]
binding = "IMAGES"
bucket_name = "my-images"
```

```rust
use goichi::workers::Bucket;

async fn upload(mut c: Context) -> Result<Response> {
    let kind = c.header("content-type").unwrap_or_default().to_owned();
    if !["image/jpeg", "image/png"].contains(&kind.as_str()) {
        return Err(Error::bad_request("send a JPEG or a PNG"));
    }
    let name = c.param("name").unwrap_or_default();
    let key = format!("images/{}/{name}", user_id(&c)?);
    let data = c.body().await?;
    Bucket::of(&c, "IMAGES")?.put(&key, data, &kind).await?;
    c.no_content()
}

async fn image(c: Context) -> Result<Response> {
    let (user, name) = (c.param("user"), c.param("name"));
    let key = format!("images/{}/{}", user.unwrap_or_default(), name.unwrap_or_default());
    Bucket::of(&c, "IMAGES")?.send(&c, &key).await
}
```

`put` writes over what is there, so keep the files of one user under a name that no other can choose, here `user_id` of your
login. `send` answers `404` without an object and `304` when the client has it already, and does not read the file into memory. All but
PDF files get `Content-Security-Policy: sandbox`, so that HTML or SVG somebody uploaded runs no scripts on your site; set the
header on the answer for pages of your own. `get` reads up to 32 MiB into memory, `delete` takes any number of keys. Lists,
parts of an object and uploads in parts are in `c.env()?.bucket("IMAGES")`.

## Queues

`workers::Queue` sends messages and `workers::consume` works through them:

```rust
use goichi::workers::{self, Job, Queue};
use worker::MessageBatch;

#[derive(Serialize, Deserialize)]
struct Mail {
    to: String,
    order: i64,
}

async fn order(c: Context) -> Result<Response> {
    // ...
    Queue::of(&c, "MAILS")?.send(&Mail { to, order }).await?;
    c.no_content()
}

async fn mail(env: Env, job: Job<Mail>) -> Result<()> {
    // ...
}

#[event(queue)]
async fn queue(batch: MessageBatch<()>, env: Env, _: worker::Context) -> worker::Result<()> {
    workers::consume(&batch, |job| mail(env.clone(), job)).await;
    Ok(())
}
```

```toml
[[queues.producers]]
binding = "MAILS"
queue = "my-mails"

[[queues.consumers]]
queue = "my-mails"
max_retries = 3
dead_letter_queue = "my-lost-mails"
```

The event needs the feature `queue` of the crate `worker`.

Messages are worked through one after the other. An error has that message alone delivered again, up to `max_retries`
times, after which it goes to the dead letter queue, or is gone without one. A message can arrive twice, so work that must not be done
twice has to look at the message. `batch.queue()` tells several queues apart. A panic is not caught, so the rest of its batch can come again
with it: return an error instead.

A message is JSON of up to 127,900 bytes. Its integers must fit a number of JavaScript, up to 2^53: `send` refuses larger
ones, which would arrive changed. Send those as strings.

## Passwords

`workers::pbkdf2` and `workers::verify_pbkdf2` compute PBKDF2 with SHA-256 in the runtime, which takes far less CPU time than
WebAssembly. Cloudflare allows 100 000 iterations at most, which `wrangler dev` does not check. That is less than the 600 000
OWASP recommends for this hash: ask for long passwords, limit the rate of logins, and run the password through HMAC with a
secret of the Worker first, so that a stolen database alone is no use.

```rust
let mut salt = [0; 16];
getrandom::fill(&mut salt).map_err(|e| Error::internal(e.to_string()))?;
let hash = workers::pbkdf2(password.as_bytes(), &salt, 100_000).await?;

let same = workers::verify_pbkdf2(tried.as_bytes(), &salt, 100_000, &hash).await?;
```

## Messages to browsers

`workers::Hub` (feature `hub`) keeps WebSockets open and sends to them from any request, cron run or queue:

```rust
use goichi::workers::{Connection, Hub};

async fn live(c: Context) -> Result<Response> {
    let user = signed_in(&c)?;
    let connection = Connection::new()
        .tags(["staff".to_owned(), format!("user-{}", user.id)])
        .until(user.exp);
    Hub::of(&c, "HUB", "shop")?.connect(&c, connection).await
}

async fn order(c: Context) -> Result<Response> {
    // ...
    Hub::of(&c, "HUB", "shop")?
        .send(["staff"], &json!({ "event": "order", "id": id }))
        .await?;
    c.no_content()
}
```

```toml
[[durable_objects.bindings]]
name = "HUB"
class_name = "GoichiHub"

[[migrations]]
tag = "v1"
new_sqlite_classes = ["GoichiHub"]
```

A room is one Durable Object that all of its messages go through. It sleeps while nothing is sent, with its
connections open. Browsers reach a room by the route you give them only: check who asks before `connect`, and take the
tags from what you know about the user, not from the request. A page of any site can open a WebSocket with the cookies of
yours, so only pages of the request's own host may connect unless you list others.

What a browser sends is dropped, but for the text `ping`, which the room answers `pong` without waking up. A browser that
was away has missed what was sent meanwhile, so load the state again after every connect. A connection that has expired
gets no message and is closed with the code `4001` when the next one would be sent on it; one that `disconnect` closes gets
the same code.

A room does not count the connections of a user, and each text a browser sends other than `ping` wakes it: put a
`workers::RateLimiter` before `connect`, with the user as its key.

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
        .push_if(c.query("name"), " AND instr(lower(customer), lower(?)) > 0")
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
  and use `workers::RateLimiter` for a rate limit.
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
- The features `tls`, `autotls`, `proxy`, `mqtt`, `httpclient-tls`, `grpc`, `connect` and `mcp` do not compile there. `graphql`, `httpclient` and
  `jwt-keys` do; there `Jwt` checks public keys with the WebCrypto of the runtime.

## CPU time and size

Measured on Cloudflare in December 2026 with a small JSON API that sends two queries to D1 for each request: 200 KB gzipped, and 2 ms of CPU
for the median request, 7 ms at most in 24 requests that came ten at a time. The free plan allows 3 MB and 10 ms.

`Worker::warm` in `#[event(start)]` matters for that: it sends one request through the app while the Worker starts, so
that the code is compiled before the first client comes. Without it some first requests took up to 41 ms.
Read `cpuTime` in `wrangler tail --format json` for yours; `wrangler dev` does not show it.

What the other functions took there, as medians of 1 to 8 requests on the same day. Single requests took up to three times
as long, mostly in the minutes after a deploy:

| | CPU |
|---|---|
| a file from R2 or the static assets, 4 MB as well as 100 KB | 1 to 3 ms |
| reading the body of a request | 1 ms up to 100 KB, 3 ms for 1 MB, 10 ms for 4 MB |
| storing 1 MB in R2 | 2 ms |
| a message to the browsers of a `Hub` | under 1 ms in the Durable Object |
| a push notification | about 4 ms for each subscriber |

A queue hands over up to ten messages in one event, and their CPU counts together: set `max_batch_size` for work that takes
several milliseconds. Cloudflare cut off none of these, the longest of which took 60 ms, but the free plan promises 10 ms only.

## Tests

`worker-test/` in the repository sends the same requests to goichi on a port and to goichi in a Worker and compares the
answers. It runs in CI:

```sh
cd worker-test
npm ci --ignore-scripts
cargo test
```
