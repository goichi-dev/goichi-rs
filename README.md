# goichi-rs

[![CI](https://github.com/goichi-dev/goichi-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/goichi-dev/goichi-rs/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

goichi-rs brings the idea of the Go framework
[goichi](https://github.com/goichi-dev/goichi) to Rust: a batteries-included web
framework where one application serves many protocols through one middleware
and authentication model, with safe and correct HTTP defaults out of the box.

It is built on [hyper](https://hyper.rs) and [tokio](https://tokio.rs), the same
foundation as axum, so the HTTP engine underneath is the one the Rust ecosystem
already trusts. goichi-rs adds the layer on top.

> **Status: experimental (0.0.x).** The API will change without notice. Do not
> use it in production yet.

## What works today

- Routing with `:name` parameters and a trailing `*name` catch-all. Static
  segments beat parameters, which beat the catch-all. The catch-all also matches an
  empty rest, and one without a name is read with `param("*")`.
- By default a trailing slash is ignored and literal segments match without
  regard to ASCII case. Parameter values keep their original casing and are
  percent-decoded.
- The path is normalized before routing: encoded unreserved characters and
  `%2F` are decoded, `.` and `..` segments resolved and empty segments
  dropped. Routes, middleware and a proxied upstream see the same path, so
  `/api/%61dmin` or `/api/x/../admin` meet the rules written for `/api/admin`.
- Correct HTTP by default: automatic `OPTIONS`, `405` with an `Allow` header,
  and `HEAD` served from the matching `GET`.
- Secure by default: a panicking handler returns `500` and the server keeps
  running, security headers are set on every response, request bodies are
  capped, and server errors never leak their message to the client.
- HTTP/1.1 and HTTP/2 on the same port.
- Middleware as plain `async fn(Context, Next)`, on the app, on route groups
  and on single routes. App middleware also sees `404`, `405` and `OPTIONS`
  answers, and errors and panics are already responses when they reach it.
- Built-in middleware: `Jwt` (HMAC, or the public keys of an identity
  provider with the feature `jwt-keys`; `exp` required, `no_auth` routes exempt), `KeyAuth` and `BasicAuth` (compared in constant time), `Csrf` (no tokens),
  `Cors` (no origin allowed until listed; preflight answered before
  auth), `RequestId`, `Logger` (a line, or a record for a log of your own), `RequestLog` (a record of every request in batches to a database,
  secrets masked, memory bounded), `Prometheus`, `ETag`, `Favicon`, `RateLimit` (per client address, spoofed
  forwarding headers ignored, bounded memory), `Timeout` (streams keep
  flowing past the deadline), `Compress` (gzip/deflate, files streamed
  through the encoder, never SSE or other streams), `Webhook` (HMAC
  signatures of Standard Webhooks, GitHub, Stripe, Slack and LINE),
  `Idempotency` (an `Idempotency-Key` retry gets the first answer) and
  `Cache` (never answers of one user; memory or a shared store).
- Server-side sessions (`goichi::session`) in a cookie with a 256-bit ID the
  server makes, never one a client plants.
- Pub/sub (`goichi::pubsub`): a `Hub` delivers messages by topic to
  WebSocket and SSE handlers, across instances with a `Broker`; a slow
  subscriber is ended, never allowed to hold up the others.
- Forms and file uploads (`goichi::upload`): `form_value` never reads the URL,
  and `save_upload` stores a file under a random name after checking its
  type from the content, never from the name the client sent.
- Request checks (`#[derive(Validate)]`): rules on the fields, the same ones and the same messages as
  goichi in Go. A misspelt rule does not compile.
- Cookies with safe defaults, file serving and downloads that cannot leave
  their root, open-redirect-proof redirects, server-sent events, and
  `app.test` to run requests through the whole app without a port.
- Streaming response bodies, and `app.mount(prefix, service)` for any `tower`
  service behind the same middleware. A mounted service needs the body
  unread: middleware that reads it (`Webhook`, `Idempotency` with a key,
  `Cache` for methods other than `GET` and `HEAD`) turns its requests into `500`s, while
  `app.proxy` forwards a body that was read.
- Web Push notifications to browsers without a service in between (feature `webpush`), encrypted and signed.
- Outgoing HTTP client (feature `httpclient`, `https://` with
  `httpclient-tls`): `httpclient::Client` is safe to point at a URL a user
  supplied, refusing private, loopback and metadata addresses (SSRF) on every
  address a name resolves to, with limits on time, answer size and redirects.
- Reverse proxy (feature `proxy`): `app.proxy("/api", proxy)` with round
  robin, random, least-connection or IP-hash balancing, weights, health
  checks, retries and WebSocket passthrough (`https://` upstreams with
  feature `proxy-tls`); `TcpProxy` does the same for
  raw TCP (Postgres, MySQL, Redis), with hooks on each connection and its
  bytes.
- MQTT broker (feature `mqtt`): `app.mqtt(Mqtt::new(":1883").jwt(jwt))` runs an
  embedded MQTT 3.1.1 and MQTT 5 broker beside the HTTP server, with TLS
  (feature `tls`), topic handlers, a
  `Publisher` for application code and the same `Jwt` checking CONNECT.
- MCP (feature `mcp`): `app.mcp("/mcp", factory)` serves a Model Context
  Protocol server (rmcp, Streamable HTTP) behind the same middleware.
- GraphQL (feature `graphql`): `app.graphql("/graphql", schema)` with
  async-graphql; resolvers read the verified `Claims` from the context.
- gRPC (feature `grpc`): `app.grpc(tonic_service)` behind the same
  middleware; a rejected token reaches the client as `UNAUTHENTICATED`.
- ConnectRPC (feature `connect`): `app.connect(router)` serves a `connectrpc`
  router to Connect, gRPC and gRPC-Web clients behind the same middleware.
- HTTPS (feature `tls`): `app.listen_tls(":443", TlsConfig::from_pem_files(..)?)`
  with rustls, HTTP/2 and HTTP/1.1 through ALPN, TLS 1.2+ only, a handshake
  timeout, optional client certificates, HSTS on TLS responses, and
  `App::https_redirect` for the plain port. Feature `autotls` gets and renews
  certificates from Let's Encrypt.
- Connection limits on by default: read, write and idle timeouts (goichi's
  60 s / 60 s / 120 s) against slowloris and stalled clients, and at most
  10 000 connections at once.
- WebSocket routes (`app.ws`) that go through the same middleware as REST, so
  one `Jwt` protects both; browsers can pass the token as a query parameter.
- Typed handlers (`app.post_typed`): a struct says what comes from the path, the query,
  the headers and the body, it is checked before the handler runs, and the
  API reference is written from it.
- API reference generated from the routes: an OpenAPI 3 document at
  `/docs/openapi.json` and a page at `/docs` (Scalar, or Swagger UI).

- Cloudflare Workers (feature `workers`): the same routes and middleware as a
  Worker, compiled to WebAssembly, with queries to D1 (feature `d1`), files in R2, queues, and
  WebSockets that every copy of the Worker sends to (feature `hub`).
  See [docs/workers.md](docs/workers.md).

## Performance

[goichi-bench](https://github.com/goichi-dev/goichi-bench#go-and-rust-goichi-goichi-rs-and-axum)
measures goichi-rs against axum and the Go goichi on the same six REST routes.
On its 2027-01-01 run (40 rounds, goichi-rs 0.0.25) goichi-rs spent 4–7% more server CPU
per request than axum on four routes, and 3% less on three path parameters and
6% less on a JSON request body, while setting security headers on every response that
axum does not. It spent 6–11% more than goichi (Go) on five routes and the same on the sixth.

## Redis

The crate [`goichi-redis`](goichi-redis) implements the store traits on Redis:
the rate-limit, session, cache and Idempotency-Key stores and the pub/sub
broker, with the keys and messages of goichi (Go)'s Redis modules, so Go and
Rust apps can share one Redis.

## MongoDB

The crate [`goichi-mongo`](goichi-mongo) writes the [request log](#a-record-of-every-request) to MongoDB
4.4 or later. For everything else use the official [`mongodb`](https://crates.io/crates/mongodb) crate in your
handlers: keep one `Client` for the app, set `timeoutMS` or `serverSelectionTimeoutMS` in its address, as a query waits
30 seconds for a server that is gone otherwise, and read the JSON of a client into types. `{"password": {"$ne": null}}` matches
every user when it reaches a filter as `serde_json::Value` or `Document`; a `String` field refuses it.

## OpenTelemetry

The crate [`goichi-otel`](goichi-otel) records a server span for each request,
named after its route, and passes the trace on to proxied upstreams.

## Install

```toml
[dependencies]
goichi = "0.0.25"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
serde_json = "1"
```

Requires Rust 1.89 or later.

## Quick start

```rust
use goichi::{App, Context, Error, Response, Result, StatusCode};

async fn hello(c: Context) -> Result<Response> {
    let name = c.param("name").unwrap_or_default();
    c.json(&serde_json::json!({ "message": format!("Hello, {name}") }))
}

async fn create_user(mut c: Context) -> Result<Response> {
    let body: serde_json::Value = c.bind_json().await?;
    let name = body["name"]
        .as_str()
        .ok_or_else(|| Error::bad_request("name is required"))?;
    c.status(StatusCode::CREATED)
        .json(&serde_json::json!({ "id": 1, "name": name }))
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let mut app = App::new();
    app.get("/hello/:name", hello)
        .post("/users", create_user)
        .get("/files/*path", |c: Context| async move {
            c.text(c.param("path").unwrap_or_default())
        });
    app.listen(":3000").await
}
```

The full program is [`examples/hello.rs`](examples/hello.rs):

```bash
cargo run --example hello
```

```text
$ curl localhost:3000/HELLO/WorlD/
{"message":"Hello, WorlD"}

$ curl -X POST localhost:3000/users -d '{"name":"ichi"}'
{"id":1,"name":"ichi"}                                  # 201 Created

$ curl -X POST localhost:3000/users -d '{}'
{"error":"name is required"}                            # 400 Bad Request

$ curl localhost:3000/files/a/b/c.txt
a/b/c.txt

$ curl -X DELETE localhost:3000/hello/x
{"error":"method not allowed"}                          # 405, Allow: GET, HEAD, OPTIONS

$ curl localhost:3000/boom
{"error":"internal server error"}                       # 500, and the server keeps serving
```

### Typed handlers

For an API that takes and returns JSON, let the handler say what it needs. goichi reads it from the request and checks it, so
the handler gets values that are right, and the API reference shows them:

```rust
use goichi::schemars::JsonSchema;
use goichi::{App, Context, Error, Input, Result, Validate};

/// What a client sends to change an order.
#[derive(Input, Validate)]
struct ChangeOrder {
    #[input(path)]
    id: u64,
    #[input(query)]
    notify: Option<bool>,
    #[input(header = "X-Tenant")]
    tenant: String,
    #[validate(gte = 1, lte = 99)]
    quantity: i64,
}

#[derive(serde::Serialize, JsonSchema)]
struct Order {
    id: u64,
    quantity: i64,
}

async fn change(_: Context, input: ChangeOrder) -> Result<Order> {
    if input.id == 0 {
        return Err(Error::not_found("order"));
    }
    Ok(Order {
        id: input.id,
        quantity: input.quantity,
    })
}

app.put_typed("/orders/:id", change);
```

A field without `input` comes from the body, JSON or a form, and a field is read from its place only: an `id` in the body never
reaches `id` above. A value that is missing or does not fit gets `400`, one that breaks a rule `422`. `Option` and `#[serde(default)]` make
a field optional. A handler that reads nothing takes `()`.

| returned | answer |
|---|---|
| a type with `Serialize` and `JsonSchema` | JSON, `201` for `POST` and `200` otherwise |
| `String`, `&'static str` | `text/plain` |
| `Vec<u8>` | `application/octet-stream` |
| `()` | `204` without a body |
| `Answer<T>` | as `T`, with a status, headers and cookies of its own |

Files, streams, redirects and WebSockets stay with the handlers that return a `Response`; both kinds go together in one app and
under the same middleware. The derive macro of `JsonSchema` needs the crate `schemars` 1 in `Cargo.toml`, or `#[schemars(crate = "goichi::schemars")]` on
the struct. The full program is [`examples/docs.rs`](examples/docs.rs).

### Your own answers to errors

goichi answers every error as `{"error":"..."}`. `on_error` writes that answer instead, for errors of handlers and
middleware, panics and what goichi refuses itself. `not_found` and `method_not_allowed` answer with the request at hand:

```rust
app.on_error(|err, reply| {
    reply.json(&serde_json::json!({
        "code": err.status().as_u16(),
        "message": err.client_message(),
    }))
});
app.not_found(|c: Context| async move { c.text(format!("nothing at {}", c.path())) });
```

`client_message` is the message of a `4xx` error and only the name of the status for a `5xx` one; `message` can hold
internal details. Headers that a middleware set, such as `Retry-After`, are kept. App middleware runs before
`not_found`, so behind `Jwt` a client needs a token to reach it.

Middleware of a group runs for its routes only, so an unknown path below `/admin` is a `404` for anyone. `guard_unknown` puts
such paths behind the group's middleware too, and `Group::not_found` answers them its own way:

```rust
let mut admin = app.group("/admin");
admin.wrap(Jwt::new(secret));
admin.get("/users", users);
admin.guard_unknown(); // /admin/none is a 401 without a token too
```

## Middleware

A middleware is any `async fn(Context, Next) -> Result<Response>`. Call
`next.run(c)` to go on, or return early to answer the request yourself.

```rust
use goichi::{App, Context, Error, Next, Response, Result};

#[derive(Clone)]
struct User(String);

async fn api_key(mut c: Context, next: Next) -> Result<Response> {
    if c.route().is_some_and(|r| r.no_auth()) {
        return Ok(next.run(c).await);
    }
    let user = match c.header("x-api-key") {
        Some("secret") => User("ichi".into()),
        _ => return Err(Error::unauthorized()),
    };
    c.set(user);
    Ok(next.run(c).await)
}

async fn me(c: Context) -> Result<Response> {
    let user = c.get::<User>().map(|u| u.0.clone()).unwrap_or_default();
    c.json(&serde_json::json!({ "user": user }))
}

let mut app = App::new();
app.wrap(timing);                           // every request, 404s included

let mut api = app.group("/api");
api.wrap(api_key);                          // every route under /api
api.get("/me", me).wrap(tag);               // this route only
api.get("/health", health).no_auth();       // api_key lets it through
```

Middleware runs outside-in: app, then group, then sub-group, then route. See
[`examples/middleware.rs`](examples/middleware.rs) for the full program.

## Built-in middleware

```rust
use goichi::middleware::{Claims, Cors, Jwt, Logger, RequestId};

let mut app = App::new();
app.wrap(RequestId::new())
    .wrap(Logger::new())
    .wrap(Cors::new().allow_origins(["http://localhost:5173"]))
    .wrap(Jwt::new(SECRET));                // SECRET: at least 32 bytes

app.post("/login", login).no_auth();        // issues Jwt::new(SECRET).sign(...)
app.get("/me", me);                         // c.get::<Claims>() holds the token's claims
```

```text
$ curl -i localhost:3000/me
HTTP/1.1 401 Unauthorized
www-authenticate: Bearer
{"error":"missing bearer token"}

$ curl -H "Authorization: Bearer $TOKEN" localhost:3000/me
{"user":"ichi"}
```

```text
[goichi] GET    /me                            401  46µs  4e03b50d9eb4c18c028ee40200a17b94
[goichi] POST   /login                         200  229µs  866cac3789d43e48633553712a85d648
```

- **`Jwt`** accepts one HMAC algorithm (HS256 by default, HS384, HS512) and
  rejects `alg: none` and any other algorithm. Tokens need an `exp` in the
  future; `nbf` is honoured, and `issuer` and `audience` check who a token is from
  and for. Requests that match no route need a token too, so
  anonymous callers cannot probe which paths exist.
- **`Cors`** allows no origin until you list one, refuses `"*"` and `"null"` together with
  credentials, and answers preflight requests itself, so register it before
  `Jwt`.
- **`RequestId`** keeps a client's `X-Request-ID` only when it is short and
  plain; anything else is replaced, so it cannot inject text into logs.

The full program is [`examples/auth.rs`](examples/auth.rs).

### Tokens of an identity provider

With the feature `jwt-keys`, `Jwt` checks tokens that a provider signed with its private key: RSA (`RS*`, `PS*`), ECDSA
(`ES*`) and Ed25519. `Jwt::jwks` fetches the provider's key set and needs `httpclient-tls` on a server, `httpclient` in a
Worker:

```rust
let jwt = Jwt::jwks("https://auth.example.com/.well-known/jwks.json")
    .issuer("https://auth.example.com/")
    .audience("my-api");
app.wrap(jwt);
```

- **Set `audience`.** A provider signs the tokens of all its applications with the same keys, so without it a token
  for another application gets in.
- The set is fetched for the first token, again after an hour, and when a token names a key it does not hold, but at most
  once a minute. When the provider does not answer, the keys held stay in use.
- `Jwt::public_key(PublicKey::from_pem(pem)?)` takes a key you have, `Jwt::public_keys` several by their `kid`.
- A key accepts the algorithms of its kind only, so a token signed by HMAC with the public key as secret is refused.
- A provider inside your network needs `jwks_client` with a client whose `allow_networks` names it.
- `jwt.check(&token).await` checks a token outside the middleware; `verify` and `sign` are for a secret.

### Rate limiting, timeouts and compression

```rust
use std::time::Duration;
use goichi::middleware::{Compress, RateLimit, Timeout};

app.wrap(RateLimit::new(100, Duration::from_secs(60)))  // 100 per minute per client
    .wrap(Timeout::new(Duration::from_secs(10)))
    .wrap(Compress::new());
```

```text
$ curl -i localhost:3000/me      # the 101st request within a minute
HTTP/1.1 429 Too Many Requests
retry-after: 1
{"error":"too many requests, slow down"}
```

- **`RateLimit`** gives each client `limit` requests per `window`, refilled
  evenly, with bursts up to `burst` (default: `limit`). The client is the TCP
  peer address: `X-Forwarded-For` and `X-Real-IP` are ignored unless the
  connection comes from an address listed in `trusted_proxies`, and then the
  rightmost address that is not a trusted proxy is used. IPv6 clients are
  grouped by `/64`. Idle entries expire and at most `max_keys` (100 000)
  clients are tracked; past that, new clients share one allowance instead of
  growing memory. `.key(|c| ...)` limits by anything else, such as a user ID;
  an empty key falls back to the address. `.headers(true)` sends
  `RateLimit-Limit`, `RateLimit-Remaining` and `RateLimit-Reset`.
  `.store("api", store)` counts for all instances together in fixed windows
  through a `RateLimitStore` (such as Redis), with goichi (Go)'s keys, so both
  can share the counters; while the store fails or takes longer than
  `store_timeout` (250 ms) each instance counts alone, asks again once a
  second and logs the failure once. `RateLimit::default()` is 100 requests
  per minute; a zero limit or window panics instead of meaning "unlimited".
- **`Timeout`** answers `503 {"error":"request timeout"}` when the response
  is not ready in time and cancels the handler, which can never send a late
  second response. The deadline covers the response head only, so
  server-sent events, WebSocket upgrades, gRPC streams and streamed files
  keep going. `Timeout::default()` is 30 seconds.
- **`Compress`** gzips (or deflates, if the client prefers it) complete
  bodies and files from `send_file` / `download` of at least 1024 bytes with
  a text, JSON, JavaScript, XML or SVG type, following `Accept-Encoding`
  q-values. Files are compressed as they stream, never read whole. It never
  touches other streaming bodies, `text/event-stream`, `HEAD`, `Range`
  requests (they get the identity bytes), `204`/`206`/`304` responses or
  responses that already have a `Content-Encoding`. Compressed responses
  drop `Accept-Ranges`, and everything compressible gets
  `Vary: Accept-Encoding`. Do not compress responses that mix a secret (CSRF
  token, session data) with text an attacker controls: the compressed size
  can leak the secret (BREACH).

### Allowed hosts

```rust
use goichi::middleware::AllowedHosts;

app.wrap(AllowedHosts::new(["example.com", "*.example.com"]).skip_paths(["/healthz"]));
```

`AllowedHosts` answers only requests sent to the app's own names and the rest
with `403`. Use it for an app on a private network or a developer's machine,
where a site could otherwise point its own name at the app's address and read
the answers from a visitor's browser (DNS rebinding; the origin check of
WebSockets takes such a site for the same host), and for one that builds links
from the `Host` header, such as those in a password-reset mail. `*.example.com`
does not cover `example.com`. Any port is accepted. Behind a proxy, list the
name the proxy sends. Names not known at startup, such as customers' domains,
go through `.or(|host| ...)`, or `AllowedHosts::check(|host| ...)` when there
are no others. `skip_paths` answers a path for any host. It is not
authentication: a client that is not a browser can send any `Host`.

### Keys, passwords and requests from other sites

```rust
use goichi::middleware::{BasicAuth, Csrf, KeyAuth};

app.wrap(Csrf::new());
app.group("/partner").wrap(KeyAuth::new(partner_keys));
app.group("/admin").wrap(BasicAuth::new([("ichi", admin_password)]));
```

- **`Csrf`** refuses with `403` what a browser sends from another site to change something, for apps that know their
  visitors by a cookie. It reads `Sec-Fetch-Site` and `Origin`, so forms need no tokens. `GET`, `HEAD` and `OPTIONS`
  always pass: do not change state there. List other origins of your own with `.trust(["https://admin.example.com"])`.
- **`KeyAuth`** asks for a key in `X-API-Key`, or in the header given with `.header(..)`, and never reads one from the URL.
- **`BasicAuth`** asks for a user name and password, for which browsers show a window. Serve it over HTTPS only. The handler
  finds the name with `c.get::<BasicUser>()`.
- An empty key or password, as from an environment variable that is not set, lets nobody in. `KeyAuth::check` and
  `BasicAuth::check` take a function instead of a list.
- `no_auth` is about `Jwt` only, so a route of an app behind `Jwt` can ask for a key instead:
  `app.get("/metrics", metrics).no_auth().wrap(KeyAuth::new(keys))`.

### Webhook signatures

```rust
use goichi::middleware::{Webhook, WebhookScheme};

app.post("/hooks/line", on_line)
    .wrap(Webhook::new([std::env::var("LINE_CHANNEL_SECRET")?]).scheme(WebhookScheme::line()));
```

`Webhook` accepts a request only when its body is signed with one of the
secrets and answers everything else with `401`. Schemes: `standard()`
(Standard Webhooks, used by Svix and others; the default, `whsec_` secrets
decoded), `github()`, `stripe()`, `slack()`, `line()`, or `custom(..)` for
any other sender. Signatures are compared in constant time, a request signed
with any listed secret passes so a secret can be rotated, and a signature or
timestamp header sent twice is refused. Signed timestamps must be within five
minutes either way (`tolerance`). GitHub and LINE sign no timestamp, so a
captured request can be sent again: drop repeats by their delivery or event
ID. The handler reads the same body with `c.body()`.

### Idempotency-Key

```rust
use goichi::middleware::Idempotency;

app.wrap(jwt).wrap(Idempotency::new());   // after authentication
```

A `POST` or `PATCH` carrying an `Idempotency-Key` header runs once; a retry
with the same key gets the first answer (status, body, `Location` and what says
how to read the body: `Content-Type`, `Content-Disposition`,
`Content-Security-Policy`, `Content-Language`, `Content-Encoding`) with `Idempotent-Replayed: true`. A retry while the first request
runs gets `409`, the key reused for a different request (method, host, path,
query, media type or body; a new multipart boundary does not count) gets
`422`, and a malformed key `400`. Answers of `1xx`, `408`, `429` or `5xx`,
handler errors, panics, streamed bodies and answers over `max_body_size`
(1 MiB) are not kept, so the client may try again.

Keys belong to their sender: the subject and issuer of the token `Jwt`
checked, else the `Authorization` and `X-API-Key` headers, else the client's
address (`trusted_proxies` as for `RateLimit`), or what `scope(..)` returns. Answers
are kept 24 hours (`ttl`), and a key is held for one minute while its request
runs (`lock_timeout`). The memory store keeps 10000 keys and 64 MiB of answers
(`max_entries`, `max_bytes`), dropping the oldest answers when full; for
several instances give `store(..)` an `IdempotencyStore`. It uses the keys
and answer format of goichi (Go), so both can share one store. While the
store fails, or holds only requests in flight, requests get `503` rather than
run without protection. Place it behind a rate limit: every key is kept for
the TTL. Put `Compress` and `Cors` outside it, so a replay has their headers
for the client that asks.

### A record of every request

`RequestLog` hands a record of each request to a `RequestLogWriter`: time, duration, method, path, query, route,
status, address, user agent, request ID and sizes, and with `bodies` what was read and answered. The crate
[`goichi-mongo`](goichi-mongo) has one for MongoDB; for another place it is a trait with one method.

```rust
let requests = RequestLog::new(writer)
    .bodies(true)
    .secrets(["national_id"])
    .skip_paths(["/healthz"]);

let mut app = App::new();
app.wrap(requests.clone());
app.listen(":3000").await?;
requests.close().await;
```

- A request never waits for it. Records go into a queue and one task writes them, up to 500 at a time and a
  second later at most.
- Its memory is bounded: the queue takes 16 MiB (`max_bytes`). While the database is away the records wait
  there; what does not fit is dropped, counted in `stats()` and reported once a minute on standard error.
- Secrets are masked in JSON, forms, the query and route parameters: names that contain `password`, `secret`,
  `api_key` or `credential` or end in `token`, some more such as `otp` and `pin`, and your `secrets`. Headers are not
  kept, and neither are bodies of other types, compressed ones and streams. A secret inside a text, such as a
  password written into a GraphQL query, is not seen.
- Bodies are personal data: leave `bodies` off unless you need them, name what must not be stored and limit who can
  read the log. A body longer than 64 KiB (`max_body`) is cut and marked.
- `RequestLog::note(&c, "user", id)` in a handler or in middleware behind it adds a value of your own.
- Wrap it around what may answer by itself, such as `Jwt`, and inside `Compress`.
- A client that leaves before its answer is recorded with status `499`.

Not in a Worker, which has no place for the queue.

### Response cache

```rust
use goichi::middleware::Cache;

app.get("/products", list_products).wrap(Cache::new().ttl(Duration::from_secs(60)));
```

`Cache` keeps successful answers (status, body, `Location`, `Content-Type`,
`Content-Disposition`, `Content-Security-Policy` and `Content-Language`) and serves
them again until the TTL (30 s) ends, marked `X-Cache: HIT`; an answer that
ran is `X-Cache: MISS`. Only `GET` and `HEAD` by default (`methods`); the key
is method, host, path and query, plus the body for other methods (`key(..)`
to choose).

It never serves or keeps a request with `Authorization`, `X-API-Key`, a
`Cookie` or `Range`, one `Jwt` let in, or one marked `Private` (`c.set(Private)` in your
own authentication). It does not keep answers other than `2xx`, `206`,
answers that set a cookie, carry `Cache-Control` `no-store`, `private` or
`no-cache`, a `Content-Encoding` or a `Vary`, streams and files, answers
to a visitor whose session changed, or answers
marked `Private` (`res.extensions_mut().insert(Private)`; `Jwt` inside the
cache marks its answers). Put `Compress` and `Cors` outside it.

Memory holds 10000 answers and 64 MiB (`max_entries`, `max_bytes`). For
several instances give `store(..)` a `CacheStore`; it uses goichi (Go)'s keys
and values, so both can share one. A store that fails or is slower than
`store_timeout` (100 ms) is left alone for a second while requests run
uncached. Whatever can write to the store chooses what the app answers from
cache: give it a database of its own.

## WebSocket

```rust
use goichi::middleware::{Claims, Jwt};
use goichi::ws::{Message, WebSocket};

async fn echo(c: Context, mut ws: WebSocket) {
    let user = c.get::<Claims>().and_then(Claims::subject).unwrap_or_default().to_owned();
    while let Some(Ok(Message::Text(text))) = ws.recv().await {
        if ws.send(format!("{user}: {text}")).await.is_err() {
            return;
        }
    }
}

let mut app = App::new();
app.wrap(Jwt::new(SECRET).query_param("token"));   // wss://host/echo?token=...
app.ws("/echo", echo);
```

The upgrade request runs through the app's middleware like any other route:
without a valid token the client gets `401` and no socket. A plain `GET` gets
`426 Upgrade Required`. Messages are capped at 16 MiB. The full program is
[`examples/ws.rs`](examples/ws.rs).

A page of another site gets `403`, so it cannot use the cookies of your visitors. List
the sites that may connect, your own too, also when a proxy in front changes `Host`:

```rust
app.ws("/echo", echo).ws_origins(["https://app.example.com"]);
```

A route keeps at most 10 000 sockets open; over that the upgrade gets `503`. A client that
is silent for 60 seconds and does not answer a ping is taken for gone: `recv` returns `None`.
Browsers and WebSocket libraries answer pings by themselves. Both can be changed:

```rust
app.ws("/echo", echo)
    .ws_max_connections(500)
    .ws_pong_wait(Duration::from_secs(20));
```

The client is only looked after while the handler waits in `recv`, so one that mostly sends
waits for both, as in the `tokio::select!` of the
[`pubsub` docs](https://docs.rs/goichi/latest/goichi/pubsub/).

## Cookies

```rust
use goichi::{Cookie, SameSite};

app.post("/login", |c: Context| async move {
    let mut res = c.text("welcome")?;
    c.set_cookie(&mut res, &Cookie::new("sid", "opaque-session-id"))?;
    Ok(res)
});
app.get("/me", |c: Context| async move {
    let sid = c.cookie("sid").unwrap_or_default().to_owned();
    c.text(sid)
});
app.post("/logout", |c: Context| async move {
    let mut res = c.no_content()?;
    c.clear_cookie(&mut res, &["sid"]);
    Ok(res)
});
```

Every default is the safe choice: `HttpOnly` unless `script_readable` is set,
`SameSite=Lax`, `Path=/`, and `Secure` whenever the request arrived over HTTPS.
`__Host-` and `__Secure-` names, `SameSite::None` and `partitioned` always add
`Secure`, and a `__Host-` cookie must keep `Path=/` and no domain. A negative
`max_age` deletes the cookie. `set_cookie` returns an error and sets nothing
for a name that is not a token, a value with characters a cookie cannot carry
(encode such values first), name and value over 4096 bytes, or a path or domain
with a control character or `;`. A response carries one cookie per name.

HTTPS is detected from a TLS connection served by `listen_tls` (which cannot
be faked), the request URI's scheme or the first `X-Forwarded-Proto` value
(`c.is_https()`). On plain connections clients can send that header, so it is
only used to add protection and never to allow anything; check `c.tls()` when
you need the real thing.

## Sessions

```rust
use goichi::session::{self, MemoryStore, Sessions};

app.wrap(Sessions::new(MemoryStore::new()));

app.post("/login", |c: Context| async move {
    // ... check the password
    let s = session::get(&c);
    s.regenerate();                 // a new ID on every change of privilege
    s.set("user_id", &42)?;
    c.no_content()
});
app.get("/me", |c: Context| async move {
    let id: Option<u64> = session::get(&c).get("user_id")?;
    c.json(&id)
});
```

A session starts only when a handler stores something, so anonymous traffic
costs the store nothing. Its ID is 256 random bits made by the server: an ID
the store does not know is ignored, never adopted (session fixation), and a
malformed one never reaches the store. `regenerate` gives a new ID and
deletes the old one; `destroy` deletes the session and clears the cookie.
Once either has ended an ID, a request still running with it cannot bring it
back: the store's `update` stores only sessions it still holds.

The cookie is `session`, `Path=/`, `HttpOnly`, `SameSite=Lax`, and `Secure`
on HTTPS requests (`cookie_name`, `cookie_path`, `cookie_domain`,
`same_site`, `secure`). Sessions end after 30 minutes unused or 24 hours after
they began (`idle_timeout`, `absolute_timeout`). `MemoryStore` serves one
instance; for more, implement `session::Store`. Sessions are stored as goichi
(Go) stores them, so both can share a store. A store that fails is a `500`,
never a silently lost session.

## Files

```rust
app.get("/static/*path", |c: Context| async move {
    let path = c.param("path").unwrap_or_default();
    c.send_file("./public", &path).await
});
app.get("/reports/:id", |c: Context| async move {
    let id = c.param("id").unwrap_or_default();
    c.download("./reports", &format!("{id}.pdf"), "รายงาน.pdf").await
});

const ASSETS: &[(&str, &[u8])] = &[("index.html", include_bytes!("../web/index.html"))];
app.get("/app/*path", |c: Context| async move {
    let path = c.param("path").unwrap_or_default();
    c.send_embedded(ASSETS, &path).await
});
```

The name can never leave the root: `..`, absolute paths, backslashes, colons,
NUL and other control characters, Windows device names (`CON`, `nul.txt`) and
symbolic links or junctions that lead outside the root are refused. A refused,
missing, directory or non-regular name gets the same `404 {"error":"not found"}`.
Files are streamed, with a `Content-Type` from the extension (falling back to
`application/octet-stream`), `Last-Modified` and `304` for `If-Modified-Since`,
and single `bytes=` ranges (`206`, or `416`; several ranges get the whole
file; `If-Range` is compared by date). `download` adds a `Content-Disposition`
with the last path element of the filename in an ASCII form and an RFC 5987
UTF-8 form. Serve user uploads with `download`: inline, an uploaded HTML or
SVG file would run as a page of your site.

## Request checks

Write the rules next to the fields, and `c.bind()` answers a body that breaks one with `422`:

```rust
use goichi::Validate;

#[derive(serde::Deserialize, Validate)]
struct NewOrder {
    #[validate(required, max = 100)]
    customer: String,
    #[validate(email)]
    contact: Option<String>,
    #[validate(one_of = ["web", "app"])]
    channel: String,
    #[validate(min = 1, max = 50)]
    items: Vec<Item>,
}

#[derive(serde::Deserialize, Validate)]
struct Item {
    #[validate(required)]
    sku: String,
    #[validate(gte = 1, lte = 99)]
    quantity: u32,
}

app.post("/orders", |mut c: Context| async move {
    let order: NewOrder = c.bind().await?;
    c.status(StatusCode::CREATED).text(order.customer)
});
```

```json
{"error":"validation failed: customer is required; items[0].quantity must be >= 1"}
```

The rules are `required`, `omitempty`, `email`, `url`, `uuid`, `numeric`, `alpha`, `alphanum`, `min`, `max`,
`len`, `gt`, `gte`, `lt`, `lte` and `one_of`; `goichi::validate` in the
[reference](https://docs.rs/goichi/latest/goichi/validate/) says what each passes. A rule that does not exist, and one
that makes no sense for the type of its field, is a compile error. An empty string passes the rules for a form, such as
`email` and `url`, but not `one_of`: add `required` when there has to be a value.

`bind` reads a `multipart/form-data` or `application/x-www-form-urlencoded` body as a form and any other as
JSON, and `c.bind_query()` reads the query string:

```rust
#[derive(serde::Deserialize, Validate)]
struct Search {
    #[validate(required, max = 100)]
    text: String,
    #[validate(gte = 1)]
    page: Option<u32>,          // left out or empty: None
    #[serde(default)]
    tag: Vec<String>,           // ?tag=a&tag=b
}

app.get("/search", |c: Context| async move {
    let search: Search = c.bind_query()?;
    c.text(search.text)
});
```

A field a client may leave out is an `Option` or has `#[serde(default)]`; a box that is not ticked in a browser is
left out. A value of the wrong type is a `400` that names the field. A form is text, so a struct inside a field with `#[serde(flatten)]` can
take texts only from it, no numbers. Files are read with `c.form_file()`.

A type that holds rules is checked wherever it is a field, also in an `Option`, a list or a map, but not in a tuple or a variant of an enum. For a rule of
your own, such as an end that has to be after a start, implement `Validate` by hand. `value.validate()` checks a value that did not come from
a body, and `c.bind_json()` reads one without checking it. With `#[derive(JsonSchema)]` on the same struct the API
reference shows `required`, `email` and `url`.

## Forms and uploads

```rust
use goichi::upload::UploadRules;

app.post("/avatar", |mut c: Context| async move {
    let title = c.form_value("title").await?.unwrap_or_default();
    let file = c
        .form_file("avatar")
        .await?
        .ok_or_else(|| Error::bad_request("avatar is required"))?;
    let rules = UploadRules {
        types: vec!["image/png".into(), "image/jpeg".into()],
        ..UploadRules::default()           // max_size 10 MiB
    };
    let name = c.save_upload(&file, "./uploads", &rules).await?;
    c.json(&serde_json::json!({ "title": title, "file": name }))
});
```

`form`, `form_value` and `form_file` read `multipart/form-data` and
`application/x-www-form-urlencoded` bodies, never the URL query, so a link
cannot fill in for a form field. The whole body is read first and is capped by
`Config::body_limit` (4 MiB by default): raise it for larger uploads. A form of
more than 10 000 urlencoded fields or 1000 multipart parts is a `400`.

`save_upload` never uses the client's file name. It names the file with 128
random bits and an extension from the detected type (`.png`, `.jpg`, `.pdf`,
..., `.bin` when there is none), so a name cannot leave the directory,
overwrite a file or choose an executable extension. The type comes from the
first 512 bytes, by the same algorithm as Go's `http.DetectContentType`
(`upload::detect_content_type`), never from the name or the `Content-Type` the
client sent; nothing is accepted while `types` is empty. The file is created
new, never over an existing file or link, with mode `0600` on Unix. A file
over `max_size` is a `413` `upload too large`, a type not allowed a `415`
`upload type not allowed`, and nothing is left behind on any error. SVG is
not a recognised type, HTML is seen as `text/html`, and office documents (docx,
xlsx) as `application/zip`: an uploaded SVG or HTML file served inline would run as
a page of your site.

## Redirects

```rust
app.get("/continue", |c: Context| async move {
    let next = c.query("next").unwrap_or_default();
    c.redirect(&next, StatusCode::SEE_OTHER)    // "/orders/7" only
});
app.get("/pay", |c: Context| async move {
    c.redirect_external("https://pay.example.com/checkout", &["pay.example.com"], StatusCode::FOUND)
});
```

`redirect` accepts only a local path, so a `?next=` parameter cannot send a user
to another site: `//evil.com`, `/\evil.com`, any scheme, control characters,
and the same forms hidden under up to four rounds of percent-encoding are
refused with `400`. `redirect_external` needs an `http` or `https` URL whose
host (and port, when the entry gives one) is on the allow list, and refuses
user information, `\`, `@`, `%` and non-ASCII characters in the authority. Only
`301`, `302`, `303`, `307` and `308` are accepted.

## HTTPS

Enable the `tls` feature and serve TLS yourself, no proxy needed:

```toml
goichi = { version = "0.0.25", features = ["tls"] }
```

```rust
use goichi::tls::TlsConfig;

let tls = TlsConfig::from_pem_files("cert.pem", "key.pem")?;   // or from_pem(bytes, bytes)
tokio::try_join!(
    App::https_redirect(443).listen(":80"),     // 308 to https://same-host/same-path
    app.listen_tls(":443", tls),
)?;
```

- rustls with the `aws-lc-rs` provider (post-quantum key exchange preferred),
  TLS 1.3 and 1.2 only, rustls' default cipher suites, ALPN `h2` and
  `http/1.1`, no 0-RTT. A key that does not match the certificate, or an
  unreadable PEM, is an error from `from_pem*`, before the server starts.
- A client has 10 seconds (`handshake_timeout`) to finish the handshake; a
  stalled or failed handshake only drops that connection, and failures are
  reported at most once a minute so scanners cannot flood the log.
- On TLS connections `c.tls()` is `Some` (negotiated ALPN, SNI host name),
  `c.is_https()` is `true` without trusting any header, cookies get `Secure`,
  and responses get `Strict-Transport-Security: max-age=63072000;
  includeSubDomains` unless the handler set its own (`.hsts(None)` turns it
  off; `preload` is left out on purpose).
- `.client_ca_pem(ca)` requires client certificates signed by that CA (mutual
  TLS). `TlsConfig::from_rustls(server_config)` takes a `rustls::ServerConfig`
  you built yourself.
- `App::https_redirect(port)` checks the request's host strictly and answers
  `400` to anything else, so the redirect cannot be pointed elsewhere.

Building the `tls` feature compiles `aws-lc-sys`, which needs a C compiler (on
Windows with the GNU toolchain, a working MinGW `gcc` on `PATH`). See
[`examples/tls.rs`](examples/tls.rs).

### Certificates from Let's Encrypt

The `autotls` feature gets certificates from Let's Encrypt or another ACME CA
and renews them, as goichi (Go)'s `autotls` module:

```rust
use goichi::autotls::AutoTls;

let certs = AutoTls::builder(["example.com", "www.example.com"])
    .cache_dir("/var/lib/myapp/certs")
    .email("ops@example.com")
    .accept_tos(true) // the CA's terms of service
    .build()?;
let port80 = certs.clone();
tokio::spawn(async move { port80.listen_http("0.0.0.0:80").await }); // optional: HTTP-01, http -> https
app.listen_tls(":443", certs.tls_config()).await?;
```

- Certificates are obtained in the background from the first `tls_config`
  call and renewed 30 days (`renew_before`) before they expire. A handshake
  never waits for the CA: a name without a certificate yet fails at once.
  `certs.obtain().await` waits until every name has one, or returns the error.
- Only the names given to `builder` are sent to the CA, one request per name
  at a time; after a failed request the next waits from a minute, doubling up
  to an hour, so a broken setup cannot spend the CA's rate limits. Names are
  checked as the CA will (no IPs, wildcards or dotless names; write
  internationalized names as `xn--`).
- The CA proves each name over port 443 itself (TLS-ALPN-01), so port 80 may
  stay closed. While `listen_http` runs, names are proven over port 80
  (HTTP-01) and other `GET` and `HEAD` requests for the listed names get `301` to
  https, other methods `400`; any other host gets `404`.
- Certificates are ECDSA P-256, kept with the account key in `cache_dir`
  (required, files `0600`). `directory_url` must be https; try new settings
  against `autotls::LETS_ENCRYPT_STAGING` first. Built on
  [`instant-acme`](https://crates.io/crates/instant-acme) and `rcgen`.

## Pub/sub

```rust
use goichi::pubsub::{Config, Hub};

let hub = Hub::new(Config::default());     // or Config { broker: Some(..), .. }

// in a WebSocket or SSE handler
let mut sub = hub.subscribe(["room:kitchen"])?;
while let Some(m) = sub.recv().await {
    // m.topic, m.data
}

// anywhere
hub.publish("room:kitchen", "dinner is ready").await?;
```

Delivery is at most once. `publish` never waits for a subscriber: one that
falls `buffer` (64) messages behind is ended with `Error::Slow`, so it cannot
hold up the others and never misses a message without knowing (`err()` after
`recv` returns `None`). Messages are shared, not copied, between subscribers.
Topics are at most 256 bytes and messages 1 MiB (`max_topic_length`,
`max_message_size`). Dropping a `Subscription` ends it; `hub.close().await` ends
them all.

A `Broker` carries messages to the other instances of the app: implement
`publish` and `run`, which passes every message from elsewhere to `Deliver`
and returns when it loses its connection; the hub calls it again after 1 s,
doubling up to 30 s, reports its errors to `on_error` and catches its panics.
Messages from other instances are lost while the broker is disconnected.

## Server-sent events

```rust
use goichi::sse::SseEvent;

app.get("/events", |c: Context| async move {
    c.sse(|stream| async move {
        let mut ticks = tokio::time::interval(std::time::Duration::from_secs(1));
        loop {
            tokio::select! {
                _ = ticks.tick() => stream.send(&SseEvent::data("tick")).await?,
                _ = stream.closed() => return Ok(()),
            }
        }
    })
});
```

The response is `text/event-stream; charset=utf-8` with `Cache-Control:
no-cache` and `X-Accel-Buffering: no`. Each line of `data` becomes its own
`data:` field, so data cannot forge fields or events; an `id` or `event` with
CR, LF or NUL is refused with `SseError::InvalidField`. A `: ping` comment goes
out every 15 seconds. Once the client has gone, `send` fails with
`SseError::Closed` and `closed()` resolves; `closed()` also resolves when the
app [stops](#stopping-the-server). A panic in the stream task is logged and never stops the
server.

## Testing

`app.test(request)` sends a request through the whole app (HTTP parsing,
middleware, router, error handling, security headers) in memory, without
binding a port, and returns the response with its body read:

```rust
#[tokio::test]
async fn says_hello() {
    let mut app = App::new();
    app.get("/hello/:name", hello);
    let req = goichi::http::Request::get("/hello/ichi").body(String::new()).unwrap();
    let res = app.test(req).await.unwrap();
    assert_eq!(res.status(), 200);
}
```

It gives up after 5 seconds (`test_timeout` takes another limit). A request
without `Host` is sent with `Host: example.com`, and the first call finalises
the routes.

## GraphQL

Enable the `graphql` feature and hand `app.graphql` an async-graphql schema:

```rust
use async_graphql::{Context, EmptyMutation, EmptySubscription, Object, Schema};

struct Query;

#[Object]
impl Query {
    async fn me(&self, ctx: &Context<'_>) -> Option<String> {
        ctx.data_opt::<Claims>().and_then(Claims::subject).map(str::to_owned)
    }
}

let mut app = App::new();
app.wrap(Jwt::new(SECRET));
app.graphql("/graphql", Schema::new(Query, EmptyMutation, EmptySubscription));
```

`POST /graphql` runs behind the middleware like any route; `GET /graphql`
opens the GraphiQL explorer. A query of more than 10 000 tokens is
refused before it is parsed, and one of more than 1000 fields before it is validated, so a large query cannot
hold a worker for seconds; set depth and complexity limits on the schema
(`limit_depth`, `limit_complexity`). See [`examples/graphql.rs`](examples/graphql.rs).

## HTTP client

```toml
goichi = { version = "0.0.25", features = ["httpclient-tls"] }   # or "httpclient" for http:// only
```

```rust
use goichi::httpclient::{Client, Config, Request};

let client = Client::new(Config {
    allow_networks: vec!["10.1.0.0/16".into()],   // your own services, besides the Internet
    max_redirects: 3,
    ..Config::default()
});

let res = client.get("https://api.example.com/users/1").await?;
let user: User = res.json()?;

let res = client
    .send(Request::post(url).header("Authorization", "Bearer t").json(&order)?)
    .await?;
if !res.ok() { /* any status is an answer, not an error */ }
```

Unless told otherwise the client connects to public addresses only, which is
what stops server-side request forgery: private, loopback, link-local, CGNAT
and other reserved ranges, IPv6 outside `2000::/3`, cloud metadata addresses
(`169.254.169.254`, Azure's `168.63.129.16`) and IPv4 hidden in IPv4-mapped or
NAT64 IPv6 addresses are refused, whatever name led to them. The check runs on
every address a name resolves to, right before connecting to it, so DNS
rebinding gains nothing. `allow_networks` adds your own networks and
`allow_hosts` (`"api.example.com"`, `"*.example.com"`) narrows the names.

Each request is limited: 30 s in all, redirects and reading the answer
included (`timeout`), a 10 MiB answer (`max_response_size`, also enforced
on answers with no `Content-Length`), 512 requests in flight per host
(`max_conns_per_host`), and no redirects unless `max_redirects` is set. A
redirect from `https` to `http` is refused, and on the way to another origin
only `Accept`, `Accept-Language` and `User-Agent` are kept, so tokens stay
with the server they are for. URLs with a user name or password, a non-ASCII
host (write it in its `xn--` form) or a `CONNECT` method are refused, and so
are `Host`, `Content-Length` and the headers that steer the connection.
Errors name the method and the host but never the path or query, which may
hold secrets; `err.kind()` tells `Forbidden`, `TooLarge`, `Redirect`,
`Timeout`, `Connection` and `Invalid` apart. HTTPS uses the system's root
certificates, TLS 1.2 and later, or your own `rustls::ClientConfig` (`tls`);
`http2: true` speaks HTTP/2 to servers that offer it.

## Push notifications

The feature `webpush` reaches browsers that allowed notifications, also while no page of the site is open. It needs no
account with anybody, and works in a Cloudflare Worker too:

```toml
goichi = { version = "0.0.25", features = ["webpush", "httpclient-tls"] }
```

```rust
use goichi::webpush::{Config, Error, Message, Sender, Urgency};

let push = Sender::new(Config {
    private_key: std::env::var("VAPID_PRIVATE_KEY")?,
    subject: "mailto:admin@example.com".into(),
    ..Config::default()
})?;

let message = Message::new(r#"{"title":"A new order"}"#)
    .ttl(Duration::from_secs(300))
    .urgency(Urgency::High);
match push.send(&subscription, &message).await {
    Err(Error::Gone) => { /* the user took the permission back: delete the subscription */ }
    other => other?,
}
```

`webpush::new_key` makes the private key, once: subscriptions belong to it. A page passes `push.public_key()` as
`applicationServerKey` to `pushManager.subscribe` and sends you the result, which `webpush::Subscription` reads from its JSON.
The body is encrypted for that browser, up to 3,993 bytes, and reaches the `push` event of its service worker as it is.

The URL in a subscription comes from the client. `send` calls `https` only and no address outside the public Internet;
`allow_hosts` narrows it to the push services you name. Store a subscription for a signed-in user only, and only a few for each: every one
costs a request.

## Reverse proxy

```rust
use goichi::proxy::{Balance, HealthCheck, Proxy, Target};

let users = Proxy::builder([
        Target::new("http://10.0.0.5:8080"),
        Target::new("http://10.0.0.6:8080").weight(2),
    ])
    .balance(Balance::LeastConn)
    .strip_prefix("/api")
    .health_check(HealthCheck::new("/health"))
    .retries(1)
    .build();

let mut app = App::new();
app.wrap(Jwt::new(SECRET));
app.proxy("/api", users);                  // /api and everything under it
```

The proxy runs behind the app's middleware, so the upstreams sit behind the
same `Jwt`, `Cors` and logging. It sets `X-Forwarded-For`, `X-Real-IP`,
`X-Forwarded-Host` and `X-Forwarded-Proto` from the connection it really
received and drops the client's own forwarding claims, unless that connection
comes from one of `trusted_proxies` (then the chain is extended). It drops hop-by-hop headers, streams
bodies both ways and passes WebSocket upgrades through, and no other upgrade, such as
`h2c`. With `retries(n)` (0 by
default) a request without a body, or whose body middleware has read, is tried on
another target; `POST` and `PATCH` only when the first could not be connected to, so
that nothing is done twice. An unreachable upstream gives `502`, a
slow one `504`, and one that falls silent in the middle of an answer is cut after `stream_timeout` (60 s). With the `proxy-tls` feature, `https://` targets work too,
verified against the system's root certificates, or against your own
`rustls::ClientConfig` passed to `tls_config` (a private CA, client
certificates); without it an `https://` target panics at `build`.

`Proxy::select` picks the upstream of each request by its name, here by tenant:

```rust
let tenants = Proxy::select(
        |c: &Context| c.header("x-tenant").map(str::to_owned),
        [("north", ["http://10.0.1.5:8080"]), ("south", ["http://10.0.2.5:8080"])],
    )
    .target_host()                          // Host: 10.0.1.5:8080, not the client's
    .request_headers(|_, headers| {
        headers.insert("x-api-key", HeaderValue::from_static(KEY));
    })
    .build();
app.proxy("/tenant", tenants.clone());
tenants.set_upstream("east", ["http://10.0.3.5:8080"]);   // also while the app runs
```

A name that is not listed gets `404`, so a client's value reaches no address of its own choosing. Check that the caller may
use the upstream it names. To change answers, wrap the route of the proxy.

`TcpProxy` balances raw TCP connections the same way, probing targets by
connecting to them:

```rust
use goichi::proxy::{HealthCheck, TcpProxy};

TcpProxy::builder(["10.0.0.7:5432", "10.0.0.8:5432"])
    .health_check(HealthCheck::new(""))
    .retries(1)
    .max_connections(500)
    .idle_timeout(Duration::from_secs(300))
    .on_connect(|c| async move {
        if !allowed(c.peer_addr().ip()) {
            return Err("not from here".into());   // closed, no upstream is asked
        }
        Ok(())
    })
    .on_close(|c| async move {
        println!("{} {} up {} down", c.peer_addr(), c.sent(), c.received());
    })
    .build()
    .listen(":5432")
    .await?;
```

`on_client_data` and `on_upstream_data` get the bytes on their way and return those to send on, or an error that closes the
connection; `set` and `get` keep a value between the hooks of one connection. The bytes come as the network brings them: a hook that looks for
a command has to put the pieces together first, since a client can send the command in two. `on_error` gets what went wrong, which is logged otherwise.

With the feature `proxy-tls`, `.tls()` speaks TLS to the upstreams and checks their certificates, and `listen_tls` takes TLS from the clients. Both
start with TLS from the first byte; a Postgres or MySQL client that changes to TLS later does so with the upstream itself, through the proxy.
A stop closes the open connections; `stopper()` stops the proxy from code.

## MQTT

```rust
use goichi::mqtt::Mqtt;

let jwt = Jwt::new(SECRET);
let broker = Mqtt::new(":1883")
    .jwt(jwt.clone())                      // token as the CONNECT password
    .subscribe("sensors/+/temp", |topic, payload| async move {
        println!("{topic}: {}", String::from_utf8_lossy(&payload));
    });
let publisher = broker.publisher();

let mut app = App::new();
app.wrap(jwt);
app.mqtt(broker);                          // starts with the app
app.post("/alerts/:room", move |c: Context| {
    let publisher = publisher.clone();
    async move {
        publisher.publish(format!("alerts/{}", c.param("room").unwrap_or_default()), "fire");
        c.no_content()
    }
});
```

The broker is rumqttd, embedded and listening on its own port. Clients send
a token the app's `Jwt` accepts as their CONNECT password. Without `.jwt`
anyone may connect, so such a broker must listen on a loopback address
(`127.0.0.1:1883`): `start`, and so `listen`, fails otherwise. Call
`.allow_anonymous()` to serve other machines without a token, on a network
you trust. Handlers receive every message on matching topics, and a
`Publisher` sends from HTTP handlers or anywhere else.

Every port speaks MQTT 3.1.1 and MQTT 5; the version is read from each
client's CONNECT, and clients of both versions share the same topics. rumqttd's
router keeps the topics, sessions and QoS state, while goichi accepts the
connections: a client gets 10 seconds to finish TLS and send CONNECT, the
token is checked before a session exists, packets larger than `max_payload`
close the connection, and `max_connections` counts sockets that have not sent
CONNECT yet. A client that vanishes without DISCONNECT has its will published
(after the MQTT 5 will delay); QoS 2 wills are delivered at QoS 1.

With the `tls` feature, `.tls(TlsConfig::from_pem_files("cert.pem", "key.pem")?)`
serves MQTT over TLS on every address of the broker, with the same TLS
versions, handshake timeout and optional client certificates as HTTPS.
`.v5(addr)` adds a second address.

## MCP

Enable the `mcp` feature and pass `app.mcp` a function that builds your rmcp
server handler:

```rust
#[tool_router]
impl Tools {
    #[tool(description = "Returns the caller's user name")]
    async fn whoami(&self, Extension(parts): Extension<goichi::http::request::Parts>) -> String {
        parts.extensions.get::<Claims>().and_then(Claims::subject).unwrap_or_default().to_owned()
    }
}

let mut app = App::new();
app.wrap(Jwt::new(SECRET));
app.mcp("/mcp", Tools::new);
```

The same `Jwt` that guards REST guards the MCP endpoint, and tools find the
verified `Claims` in the request parts. `app.mcp` keeps rmcp's defaults, which
accept only loopback `Host` headers against DNS rebinding; for a public host
build a `StreamableHttpService` with your `allowed_hosts` and pass it to
`app.mcp_service`. See [`examples/mcp.rs`](examples/mcp.rs).

## gRPC

Enable the `grpc` feature and hand `app.grpc` any tonic service:

```toml
goichi = { version = "0.0.25", features = ["grpc"] }
tonic = "0.14"
```

```rust
let mut app = App::new();
app.wrap(Logger::new()).wrap(Jwt::new(SECRET));
app.grpc(EchoServer::new(EchoService));     // served at /echo.Echo/*
app.get("/health", health).no_auth();       // REST on the same port
```

The call passes through the same middleware as REST. `Jwt` reads the
`authorization` metadata, and the service finds the verified `Claims` in
`request.extensions()`. Anything the middleware rejects (`401`, `404`, ...)
reaches gRPC clients as a gRPC status, not an HTTP error; a `RateLimit`
rejection arrives as `UNAVAILABLE` with `retry-after` and
`grpc-retry-pushback-ms` metadata. gRPC needs HTTP/2,
which every goichi server speaks on its one port. See
[`examples/grpc.rs`](examples/grpc.rs).

## ConnectRPC

Enable the `connect` feature and serve a router built with the official
[`connectrpc`](https://crates.io/crates/connectrpc) crate; generate the service
code with `connectrpc-build`:

```toml
goichi = { version = "0.0.25", features = ["connect"] }
connectrpc = "0.10"
```

```rust
let mut app = App::new();
app.wrap(Jwt::new(SECRET));
app.connect(Arc::new(EchoService).register(connectrpc::Router::new()));
```

Each method is served at `/<package.Service>/<Method>` to Connect (JSON or
binary), gRPC and gRPC-Web clients, behind the same middleware as REST. The
handler finds the verified `Claims` in `ctx.extensions()`. A request the
middleware rejects keeps its HTTP status (`401` and so on), from which Connect
clients derive the error code; gRPC clients get a gRPC status. To tune limits,
compression or interceptors, build a `ConnectRpcService` and `app.mount` it at
`/<package.Service>`.

## API reference

Describe routes as you register them; request and response types come from
[schemars](https://graham.cool/schemars/) (`schemars = "1"`,
`#[derive(JsonSchema)]`), and their doc comments become field descriptions.

```rust
use goichi::{App, Docs, StatusCode};

let mut app = App::new();
app.docs(Docs::new("Users API").bearer_auth());     // .swagger_ui() for Swagger UI

let mut users = app.group("/users");
users.get("/:id", get_user)
    .summary("Get a user")
    .tags(["users"])
    .response::<User>();
users.post("/", create_user)
    .request::<NewUser>()
    .response_at::<User>(StatusCode::CREATED);
app.get("/health", health).no_auth();               // shown without a lock
app.get("/internal", internal).hide_doc();          // left out
```

The page and the document stay reachable behind `Jwt`. The full program is
[`examples/docs.rs`](examples/docs.rs).

## Routing options

```rust
use goichi::{App, Config, RoutingConfig};

let app = App::with_config(Config {
    routing: RoutingConfig { strict_slash: true, case_sensitive: true },
    ..Config::default()
});
```

## Connection limits

```rust
use std::time::Duration;
use goichi::{App, Config};

let app = App::with_config(Config {
    read_timeout: Duration::from_secs(30),
    write_timeout: Duration::from_secs(30),
    idle_timeout: Duration::from_secs(60),
    max_connections: 5_000,
    ..Config::default()
});
```

- `read_timeout` (default 60 s) bounds how long a client may take to send its
  request headers, and separately its body when `c.body()` / `c.bind()`
  reads it (`408` when it runs out), so slowloris clients cannot hold sockets.
- `write_timeout` (default 60 s) applies to each write the client leaves
  blocked by not reading; long downloads and quiet SSE streams keep going.
- `idle_timeout` (default 120 s) closes keep-alive connections (HTTP/1.1 and
  HTTP/2) that sit idle between requests. Timers stop while a handler runs,
  and WebSocket connections are not subject to the read or idle deadline.
- `max_connections` (default 10 000, TLS handshakes included) makes the
  server stop accepting until a connection closes. Open WebSockets are counted
  for each route instead (`ws_max_connections`), so they cannot use it up.
- None of them can be switched off: a zero value panics in `App::with_config`.
- `max_connections_per_ip` (off by default) closes the connections of one address above that number, open WebSockets
  included. Leave it off behind a reverse proxy, where all clients come from one address.
- `max_requests_per_connection` (off by default) closes a connection after that many requests.

## Security headers

Every answer gets `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy` and `X-XSS-Protection`, and HTML gets
`Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline';` as well: a page loads files of the app itself only, and a script
that got into the page as text does not run. A page that needs more, such as fonts or images of another site, sends a policy of its own, which stays:

```rust
app.wrap(|c: Context, next: Next| async move {
    let mut res = next.run(c).await;
    let policy = "default-src 'self'; img-src 'self' https://images.example";
    res.headers_mut().insert("content-security-policy", HeaderValue::from_static(policy));
    Ok(res)
});
```

`Config::security_headers` turns all of them off.

## Stopping the server

`listen` stops on Ctrl-C and on SIGTERM, which systemd, Docker and Kubernetes send. New
connections are refused at once, the requests that are running have
`Config::shutdown_timeout` (default 5 s) to finish, and then `listen` returns. What the app
opened itself is closed after it:

```rust
app.listen(":3000").await?;
pool.close().await;
```

It returns an error of kind `TimedOut` when requests had to be cut. To stop from code, take a
handle before `listen`:

```rust
let stopper = app.stopper();
tokio::spawn(async move {
    let _ = service_stopped.await;
    stopper.stop();
});
```

An event stream or a WebSocket never ends by itself, so its handler is told: `closed()` of a
stream resolves, and `recv()` of a WebSocket sends the client a close frame (1001) and returns
`None`. A handler that waits for neither is dropped after a second. The open streams of an MCP
server, a mounted service or a proxy end after a second too.

## Errors

Handlers return `goichi::Result<Response>`. An `Error` with a `4xx` status is
sent to the client as `{"error": "<message>"}`. Any other error is logged on the
server, and the client only sees the generic reason for its status.

## Related projects

- [goichi](https://github.com/goichi-dev/goichi) — the original Go framework.
- [goichi-examples](https://github.com/goichi-dev/goichi-examples) — runnable
  examples for the Go framework.

## License

[MIT](LICENSE)
