# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

While the version is `0.0.x`, any release may contain breaking changes.

## [Unreleased]

## [0.0.25] - 2026-12-31

### Security

- `Cors` asked `allow_origin_fn` about any text in `Origin`, and sent it back when the function allowed it. A check by pattern or
  by suffix can be led past with characters some browsers keep in a host name, such as `https://app.example.com'.evil.example`.
  The function is only asked about a scheme, a host of letters, digits, `-`, `.` and `_` or an IP address, and a port.

### Added

- `Group::not_found` and `Group::guard_unknown`: a group answers the paths and methods below it that no route takes, behind its
  own middleware. A client without a token could tell by a `404` which paths do not exist.
- `Config::require_content_type`: `bind` and `bind_json` refuse a body that does not say it is JSON. By default it is still
  tried as JSON.

## [0.0.24] - 2026-12-30

### Added

- `middleware::RequestLog`: a record of every request, with the bodies when asked, handed in batches to a `RequestLogWriter`.
  Requests never wait for it, the values of secret names are masked, and the queue is bounded by its size: what does not
  fit while the writer is away is dropped and counted.
- The crate `goichi-mongo` writes that log to MongoDB 4.4 or later; it has [a changelog of its own](goichi-mongo/CHANGELOG.md).

### Changed

- Each request costs less: the end of a request no longer polls its HTTP/1 connection a second time, the security headers
  are not built again for every response, and the address of the client is kept once for each connection.

### Fixed

- An HTTP/2 connection could be closed as idle in the moment its last request ended, when that request had run longer than
  `Config::idle_timeout`.

## [0.0.23] - 2026-12-29

### Security

- A request target that got longer than 65,534 bytes when its path was normalized reached middleware, handlers and the
  proxy as the client sent it: `/public/../admin/` with many lone `%` and a long query passed a check for `/admin` by path.
  Such a request is answered `414` now. All versions up to 0.0.22 have this on a server; Cloudflare takes no URL that long.
- In a Worker, `Jwt` fetched a key set as part of the request that asked for it. Where the runtime drops the work of a client
  that has left, others could not fetch the keys for 15 seconds, so that good tokens were refused and withdrawn keys stayed
  in use. The fetch goes on without the client now.
- `httpclient` panicked on an `https` URL of exactly 65,535 bytes, which a redirect or a user of the app can name. It is an
  error now.
- In a Worker a client that sent nothing yet made the app take 256 KB for its body; it is 16 KB now.
- `Debug` of `webpush::Subscription` and `webpush::Keys` shows neither the endpoint nor the keys.

## [0.0.22] - 2026-12-29

### Changed

- **Breaking for Workers:** `Worker::fetch` takes and returns the types of the runtime. In the function with
  `#[event(fetch)]`, `HttpRequest` becomes `goichi::workers::WebRequest` and `HttpResponse` becomes
  `goichi::workers::WebResponse`.

### Fixed

- In a Worker the bodies of requests and answers went through the program in small pieces. A file of 4 MB from R2 took
  223 ms of CPU and takes 2 ms now, and reading 1 MB from a client 3 ms instead of 32 ms. Static assets and the answers
  `httpclient` reads gain as well.

## [0.0.21] - 2026-12-29

### Added

- `webpush`, behind the feature of the same name, sends Web Push notifications to browsers, from a server and from a
  Cloudflare Worker.
- `workers::env` reads variables and secrets while the app is built, such as the key of `Jwt`.
- `workers::Hub`, behind the feature `hub`, keeps WebSockets open in a Durable Object that sleeps between messages, and
  sends to all of them or to those with a tag.
- `workers::Queue` sends messages to a queue of Cloudflare, and `workers::consume` works through them, each delivered again
  on its own when it fails.
- `workers::Bucket` stores, reads, deletes and sends files in a bucket of Cloudflare R2.

### Fixed

- In a Worker an answer with a `Content-Encoding` that a handler set was packed a second time by the runtime.

## [0.0.20] - 2026-12-29

### Added

- **OpenTelemetry**: the new crate `goichi-otel` records a server span for each request and passes the trace on to
  proxied upstreams.
- `Error::of` gives a middleware the error a response was made from, with the message the client does not get.
- `TrustedProxies` finds the address of the client behind the reverse proxies you name, as `RateLimit` does.

### Fixed

- A request takes less CPU again: 0.0.19 needed up to 6% more instructions for each than 0.0.18, and two thirds of that
  are gone. The memory for a request had outgrown what glibc hands out fast, and connections waited for
  `max_requests_per_connection` without one being set.

## [0.0.19] - 2026-12-28

### Added

- **An app runs as a Cloudflare Worker**, compiled to WebAssembly, with the new feature `workers`:
  `App::into_worker` and `workers::Worker`. Routes, middleware, sessions, streams and GraphQL answer
  as they do on a server; what needs a socket does not compile there. See `docs/workers.md`.
- **Request checks**: `#[derive(Validate)]` with rules on the fields, such as `#[validate(required, max = 100)]`, and
  `Context::bind`, which reads a JSON body or a form and answers one that breaks a rule with `422`;
  `Context::bind_query` does the same for the query string. The rules and their
  messages are those of goichi in Go; a rule that does not exist or does not fit its field does not compile. The
  derive macro comes from the new crate `goichi-macros`. See `goichi::validate`.
- **Typed handlers**: `App::get_typed`, `post_typed` and the like add a handler that takes a struct and returns its answer,
  `async fn(Context, ChangeOrder) -> Result<Order>`. `#[derive(Input)]` marks the fields that come from the path, the query
  or a header, the others come from the body, and all of them are checked before the handler runs. `Answer` sets a status,
  headers and cookies. The API reference shows parameters, body and answers without a word more, and the
  rules of `Validate` in them, such as `maxLength`. What no request could fill panics when the route is added.
- `Csrf` refuses requests that change something and come from another site, `KeyAuth` asks for an API key and
  `BasicAuth` for a user name and password, as the middleware of goichi in Go.
- `App::on_error` writes the answer to every error, `App::not_found` and `App::method_not_allowed` those to an unknown
  path and method. `Error::client_message` is the message a client may see.
- **Queries to Cloudflare D1** with the new feature `d1`: `goichi::d1::Db` binds values, reads rows into your own types,
  writes a struct with `insert`, `insert_all` and `update`, and runs a `batch` that is written whole or not at all.
  What D1 changes without a word, such as an integer above 2^53, is an error. See `docs/workers.md`.
- **More for an app in a Worker:** `Context::env` and `Context::wait_until`, the middleware `workers::RateLimiter` on
  Cloudflare's rate limiting, `workers::assets` for static files and single page apps, `workers::pbkdf2` for passwords, and
  `httpclient` sends its requests with `fetch`. `docs/workers.md` also shows work on a schedule.
- `App::health_check` answers a path with `200 OK`, without a token, and `Config::security_headers` turns goichi's
  security headers off.
- `Prometheus` counts requests by method, route and status, with the metric names of goichi in Go.
- `ETag` answers `304` when the client has the body already, and `Favicon` answers `/favicon.ico`.
- `Logger::to` hands each request to a function of yours, such as for a log in JSON; `skip_paths` and `skip` leave
  requests out.
- `Jwt` checks `issuer` and `audience`, allows a `leeway`, and reads the token from another `header` or a `cookie`.
- **`Jwt` checks tokens of an identity provider** with its public keys, with the new feature `jwt-keys`: `Jwt::public_key`
  and `public_keys` with keys from PEM or JWK, and `Jwt::jwks` with the key set at a URL, which follows the provider
  when it changes keys. RSA, ECDSA and Ed25519, on a server and in a Worker. `Jwt::check` is `verify` for both kinds of key.
- **`Proxy::select`** picks the upstream of each request by its name, such as by tenant, and `set_upstream` and
  `remove_upstream` change them while the app runs. `ProxyBuilder::request_headers` changes the headers that go upstream, and
  `target_host` sends the target's own host. Health checks of all targets run at the same time.
- **Hooks in `TcpProxy`**: `on_connect` can refuse a client before an upstream is asked, `on_client_data` and
  `on_upstream_data` see, change or stop the bytes, `on_close` knows how many went through and `on_error` gets what went wrong,
  which went unsaid before and is logged now. `idle_timeout` and `max_connections` limit connections, `tls` and
  `tls_config` speak TLS to the upstreams, `listen_tls` and `serve_tls` to the clients, and `stopper` stops the proxy from code.
- `Config::max_connections_per_ip` and `Config::max_requests_per_connection`, both off by default.
- `ProxyBuilder::stream_timeout` cuts an answer whose upstream falls silent in the middle of it, after 60 seconds by default.
- `Cors::allow_origin_fn` decides on origins that are not listed, and `expose_headers` lets a page read more headers.
- `Inbound` names the type of a request body, for the `tower` services behind `App::mount`.

### Changed

- **HTML gets a `Content-Security-Policy`**, `default-src 'self'; style-src 'self' 'unsafe-inline';`, as in goichi for Go. A page with
  scripts written into it, or with files from another site, needs a policy of its own: a header the app sets stays. Pages that come
  through `Proxy` are left as they are.
- Over HTTP/2 a handler finds the host in the header `Host`, as over HTTP/1. HTTP/2 names it elsewhere, and it was missing.
- The API reference shows an answer as it is written and a request as it is read. A type that is not the same in both, such as one with
  `#[serde(skip_serializing)]`, is there twice, the one of the answers as `<name>Output`.
- An upstream of `Proxy` may be silent for 60 seconds in the middle of an answer, where it had no limit. An event stream
  that is quiet for longer needs `stream_timeout`, or a comment line now and then.
- `TcpProxy` closes its open connections and ends its health checks when it stops, and `build` panics for a target that is not `host:port`, such as
  one with `tcp://`, to which no connection was possible.

### Security

- `Logger` wrote bytes above ASCII in a path as the client sent them, and some of them steer a terminal. It encodes them now. Affects 0.0.1 to
  0.0.18.
- Behind `Jwt` a preflight request without a token told which paths exist: it got `204` for those and `404` for others. It gets `204` for each now.
  Affects 0.0.1 to 0.0.18.
- The pages of the API reference loaded the newest Scalar and Swagger UI from a CDN, whatever it held. They ask for one version now, which the
  browser checks against a hash, and Scalar's own services, which take a copy of the API document, are off. Affects 0.0.1 to 0.0.18.
- `Cors` took the origin `"null"` together with `allow_credentials(true)`, which let any site read answers as the
  signed-in user, as every site can send it from a sandboxed frame. It panics now, as with `"*"`. Affects 0.0.1 to 0.0.18;
  an app that does not list `"null"` is not affected.

### Fixed

- `Proxy` lost the host of a client that speaks HTTP/2: the upstream got its own address as `Host` and no `X-Forwarded-Host`. It also sends the
  cookies of such a client in one header now, as HTTP/1 asks.
- `Balance::LeastConn` counted a request on its upstream until the answer began, and not until it ended. Long downloads, event streams and
  WebSockets count now.
- The API reference calls an unnamed catch-all `wildcard`; its path was `/files/{}`, which is not valid.
- `httpclient` sends `Content-Length: 0` with a `POST`, `PUT` or `PATCH` that has no body. Some servers answered `411`
  without it.

## [0.0.18] - 2026-12-27

### Added

- `App::stopper` returns a handle that stops the app from code, for a test, a Windows service
  or a route of your own, and `Config::shutdown_timeout` (5 seconds) is the time that running
  requests have to finish.
- `Route::ws_max_connections` and `Route::ws_pong_wait` set the two limits of a WebSocket route
  described under Fixed.

### Changed

- When the app stops, `listen` returns after the running requests have finished, and with
  `TimedOut` when some had to be cut. `WebSocket::recv` sends the client a close frame with code
  1001 and returns `None`. The handler of a WebSocket or event stream that does not notice the
  stop is dropped after a second, and the open event stream of an MCP server, a mounted service
  or a proxy ends then.
- `Config` has a new field: end a literal that names every field with `..Config::default()`.

### Fixed

- **SIGTERM ended the process at once.** systemd, Docker and Kubernetes stop an app with it, so
  every deploy cut the requests that were running. Ctrl-C cut them too: `listen` returned without
  waiting. `proxy::TcpProxy` listens for SIGTERM as well.
- **Nothing limited the open WebSockets of an app, and one whose client had vanished stayed open
  for good.** `max_connections` never counted them. A route keeps at most 10 000 open now and
  answers `503` over that, and `WebSocket::recv` pings a silent client and returns `None` when it
  sends nothing for 60 seconds. A client that does not answer pings and is silent for longer needs
  a longer `ws_pong_wait`.

## [0.0.17] - 2026-12-26

### Added

- `middleware::AllowedHosts` answers only requests sent to the app's own names, against DNS
  rebinding and made-up `Host` headers, for every protocol but MQTT.

### Fixed

- A gRPC call that middleware refuses keeps the headers of middleware, such as
  `Access-Control-Allow-Credentials`, the whole `Vary`, `Set-Cookie` and `WWW-Authenticate`. A
  page that calls gRPC-Web with cookies could not read the refusal.

## [0.0.16] - 2026-12-24

### Security

- `Cache` leaves a request with an `X-API-Key` header alone, as it does one with
  `Authorization`. An app that checks the key in middleware of its own, as the README shows,
  and does not mark the request or the answer `Private` had the answer to one key served to
  others, and with `Cache` outside the check to clients without a key.
- `Idempotency` tells clients apart by the `X-API-Key` header too. Two keys used from one
  address shared their answers unless `scope` was set.
  The default scope of clients who send `Authorization` changes with it: with a store that
  outlives the upgrade, a retry sent after it runs again. To share a store with goichi (Go),
  use v0.26.0 or later of it.
- **`Cache` gave an answer again without its `Content-Disposition` and `Content-Security-Policy`.**
  A user's file sent as an attachment from a handler's own code opened as a page of the site from
  the second request on. Both are kept now, as are `Content-Language` and `Location`; the replays
  of `Idempotency` keep them too. `send_file` and `download` were never cached. On an older version
  leave `Cache` off such routes, or set `Cache-Control: no-store` on them.
- **`Cache` behind `Sessions` kept the answer to a visitor's first request** when the handler had
  just started a session, and gave it to the next visitor without a cookie. An answer whose session
  changed is not kept now. On an older version put `Cache` outside `Sessions`, or mark such
  answers `Private`.
- **`Cache` outside your own authentication kept the answer of a request it marked `Private`**
  with `c.set(Private)`, as the README shows, and gave it to other users and to clients who had
  not signed in. The mark counts on both sides of `Cache` now. `Jwt` and requests with
  `Authorization`, `X-API-Key` or a cookie were not affected. On an older version put `Cache`
  inside the authentication, or mark the answer with `res.extensions_mut().insert(Private)`.
- **A request could name two hosts**: one in its target (`GET http://a/ HTTP/1.1`, or `:authority`
  over HTTP/2) and one in `Host`. `Cache` kept the answer under the second, so a handler that
  builds links from `c.uri().authority()` could have links to another host kept for everybody.
  `Host` names the host of the target now, as RFC 9112 asks, and a request with two `Host`
  headers gets `400`. On an older version read the host from `Host` where it is there.

### Fixed

- `Idempotency` outside `Compress` replayed the compressed bytes without `Content-Encoding`,
  which the client could not read.
- `Idempotency` answered `503` to a retry whose first answer goichi (Go) v0.26.0 had kept with
  headers in a shared store.

## [0.0.15] - 2026-12-24

### Security

- **A path could pass a check made for another path and then reach it behind the proxy**:
  `/api/%%361dmin` was decoded once, to `/api/%61dmin`. A middleware that refuses
  `/api/admin` let it through, and the upstream read `/api/admin`. `/api/%2%65%2%65/x` left
  the proxied prefix the same way. A `%` that starts no escape is now passed on as `%25`,
  as in goichi (Go). Routes, `Jwt` and other middleware that does not look at the path
  were not affected.

### Fixed

- A number with a fraction could lose its last digit when it was read: `10.5e300` in a
  JSON body or a session came back as `1.0500000000000001e301`. `serde_json` reads every
  number exactly now (its feature `float_roundtrip`).
- **`HEAD` over HTTP/2 failed in the client** on a route served by `GET`: the answer had
  the body of the `GET`, which HTTP/2 does not allow, and the client reset the stream. It
  has the headers alone now, with the `Content-Length` of the body, as over HTTP/1.
- A `204` or `304` a handler gave a body was sent with it over HTTP/2, and a `205` over
  HTTP/1 too. HTTP does not allow a body there: it is dropped now.

## [0.0.14] - 2026-12-24

### Security

- **A middleware given to `App::proxy(...).wrap(...)` did not run for the prefix itself**:
  with `app.proxy("/api", p).wrap(Jwt::new(SECRET))`, a request for `/api` or `/api/` reached
  the upstream without a token, while `/api/x` was refused. Every version with the proxy has
  it. A middleware on the app or on a group was not affected. Options set on the returned
  route now apply to the prefix and to everything under it.

### Changed

- A middleware given to `App::graphql(...).wrap(...)` runs for the explorer page too, not
  only for queries. `Jwt` still leaves the page open.

### Fixed

- **A route with the parameter syntax of another router is refused** (behaviour change):
  `/:id?`, `/:id<int>` and `/:a-:b` panic when they are registered, as in goichi (Go). The
  whole text was taken as the name, so `param("id")` found nothing and the check on the type
  was not made. The panic says what to write instead. A name with any of
  `? + * : < > ( ) { }` in it is refused.

## [0.0.13] - 2026-12-23

### Security

- **`Jwt` let a request without a token reach a handler** when it was an `OPTIONS`
  with an `Access-Control-Request-Method` header and the route answers every method:
  `App::grpc`, `connect`, `mcp`, `mount`, `proxy` and `any`. A gRPC method could be
  called that way with no token at all. Such a request now gets a `204`, with the
  headers of a `Cors` that follows, and the handler does not run.
- **The proxy passed on an upgrade to any protocol**, so a client could ask an upstream
  that supports it for `h2c` and then send it requests that no middleware saw. Only a
  WebSocket upgrade is passed on, as in goichi (Go).
- **An MQTT client could stop the app's own handlers and publisher** by connecting
  with the client ID they used, such as `goichi-sub-0`: a broker drops the older of
  two clients with one ID. Their IDs are random now.

### Changed

- **A WebSocket route refuses pages of another site** with `403`: the `Origin` a browser
  sends must be the host of the request, or one that the new `Route::ws_origins` lists.
  Any site could open one before, with the cookies the browser had for the app where
  `SameSite` let it. Clients that send no `Origin` are not affected. Behind a proxy that
  changes `Host`, list your origins.

### Fixed

- An `Mqtt` handler stopped for good after a burst of more than 200 messages it had
  not taken yet. It gets all of them now, and those after them.
- The proxy sends a `POST` or `PATCH` to another target only when the first could not
  be connected to. With `retries` it also did so after a timeout, when the first might
  have carried it out.
- `Balance::LeastConn` counted a request whose client left before the answer as active
  for good, which kept traffic away from that target.
- `TcpProxy` waits 50 ms after a failed accept, as `App` does, instead of trying again
  at once in a loop.

## [0.0.12] - 2026-12-22

### Fixed

- `Context::status` with a status outside 200-599 (a 1xx, or 600-999, which
  `StatusCode` accepts) no longer reaches the client: `json`, `text` and
  `body` fail with a `500` and the status in the server log, as goichi (Go)
  does since its `Context.Status` fix.
- A catch-all route matches an empty rest, as in goichi (Go) v0.24.0:
  `/files/*path` answers `/files/` and, without `strict_slash`, also `/files`,
  with `path` empty; `/*` answers `/`. A route of its own for that path still
  wins.
- The proxy's `strip_prefix` is cut without regard to ASCII case when the
  matched route starts with it, as the router matched it: `/Api/admin` on a
  proxy at `/api` with `strip_prefix("/api")` reaches the upstream as `/admin`.
  It was sent as `/Api/admin`. The prefix is also cut only at a segment
  boundary: `/apiary` stays `/apiary` instead of becoming `/ary`. Parity with
  goichi (Go) v0.24.1.

### Changed

- The value of an unnamed catch-all, such as `/files/*`, is read with
  `param("*")` instead of `param("")`, as in goichi (Go) v0.24.0.

## [0.0.11] - 2026-12-21

### Added

- Redis stores in a crate of their own, [`goichi-redis`](goichi-redis), with
  its own changelog: rate-limit, session, cache and Idempotency-Key stores
  and a pub/sub broker, sharing Redis with goichi (Go)'s Redis modules.
- Feature `autotls`: `autotls::AutoTls` gets certificates from Let's Encrypt
  or another ACME CA and renews them, over TLS-ALPN-01 on the TLS port or
  HTTP-01 with `listen_http`, as goichi (Go)'s `autotls` module. Certificates
  are obtained in the background, never during a handshake; only the listed
  names are sent to the CA, one request per name at a time, with a backoff
  from a minute up to an hour after a failure. ECDSA P-256, kept in the
  required `cache_dir`.
- TLS connections that negotiated `acme-tls/1` are closed after the
  handshake instead of being served HTTP.

### Changed

- Feature `connect` uses `connectrpc` 0.10: regenerate Connect code with
  `connectrpc-build` 0.10 and depend on `connectrpc = "0.10"`.

## [0.0.10] - 2026-12-14

### Added

- `RateLimit::store(name, store)` counts for every instance together in
  fixed windows through a `middleware::RateLimitStore`, with goichi (Go)'s
  key format (`<name>:i<hex>` / `<name>:k<sha256 prefix>`), so both can share
  counters. A store that fails, panics or takes longer than `store_timeout`
  (250 ms) is left alone for a second while each instance counts alone; the
  failure is logged once. `RateLimit::headers(true)` sends `RateLimit-Limit`,
  `RateLimit-Remaining` and `RateLimit-Reset`. As in goichi (Go) v0.20.
- `pubsub::Hub` delivers messages by topic to subscriptions in this process
  and, through a `pubsub::Broker`, to the other instances of the app. At most
  once; `publish` never waits: a subscriber `buffer` (64) messages behind is
  ended with `Error::Slow` before it can see a later message, and dropping
  the last `Hub` ends every subscription with `Error::Closed`. Topics up to 256 bytes, messages up to 1 MiB
  (also from the broker). The broker is run again after 1 s doubling to 30 s,
  its panics caught and its errors passed to `on_error`. As in goichi (Go)
  v0.22, not released yet.
- `httpclient::Client` (feature `httpclient`; `https://` with
  `httpclient-tls`) calls other HTTP servers and is safe to point at a URL a
  user supplied: it connects to public addresses only unless `allow_networks`
  says otherwise, checked on every address a name resolves to right before
  connecting (SSRF, DNS rebinding, IPv4-mapped and NAT64 addresses), with
  `allow_hosts`, a 30 s limit on the whole request, a 10 MiB answer limit, at
  most 512 requests in flight per host, redirects only when
  `max_redirects` is set (never https to http; credentials dropped on the way
  to another origin) and errors that never show the path or query. As in
  goichi (Go) v0.20.
- `Context::form`, `form_value` and `form_file` read submitted forms,
  `multipart/form-data` or `application/x-www-form-urlencoded`, from the body
  only, never the URL, and at most 10 000 urlencoded fields or 1000
  multipart parts (`400 too many form fields`). `Context::save_upload` stores an uploaded file under a
  random name with an extension from its detected type, checked against
  `upload::UploadRules` (`types`, judged from the content; `max_size`,
  10 MiB by default): `413` `upload too large`, `415` `upload type not
  allowed`, nothing left behind on error, mode `0600` on Unix.
  `upload::detect_content_type` is Go's `http.DetectContentType`. As in
  goichi (Go) v0.17.
- `middleware::Webhook` checks the HMAC-SHA256 signature of a webhook body
  and answers `401` otherwise, with schemes for Standard Webhooks (default),
  GitHub, Stripe, Slack and LINE, or one of your own (`WebhookScheme::custom`).
  Constant-time comparison, several secrets for rotation, a header sent twice
  refused, signed timestamps within `tolerance` (five minutes). As in goichi
  (Go) v0.22, not released yet.
- `middleware::Idempotency` runs a request with an `Idempotency-Key` once
  and answers a retry with the first answer (`Idempotent-Replayed: true`);
  `409` while the first runs, `422` for the key reused on another request,
  `503` while the store fails, panics or times out. Keys are scoped to the token's subject, the
  `Authorization` header or the client. Memory store by default, or any
  `IdempotencyStore`, in goichi (Go)'s format. As in goichi (Go) v0.22, not released yet.
- `middleware::Cache` keeps successful answers in memory, or in any
  `CacheStore` shared by instances (goichi (Go)'s format; a store that fails
  or panics is left alone for a second), and serves them with `X-Cache: HIT`. Requests
  with `Authorization`, a `Cookie`, `Range`, a token `Jwt` checked or the new
  `middleware::Private` marker are never cached. As in goichi (Go) v0.17 and
  v0.22, not released yet.
- `goichi::session`: server-side sessions with `Sessions` middleware,
  `session::get`, `Session::{get, set, delete, regenerate, destroy}`,
  idle and absolute timeouts, `MemoryStore` and the `Store` trait, in
  goichi (Go)'s format. IDs are made by the server and never adopted from a
  client. As in goichi (Go) v0.17.

### Security

- **Path rules in front of the proxy could be passed.** Routing compared the
  raw path while an upstream decodes it, so `/api/%61dmin`, `/api/x/../admin`,
  `%2e%2e` segments or `/api/admin%2Fx` reached the upstream as `/api/admin`
  past a group or middleware guarding `/api/admin` (goichi GHSA-m3r2-7wmp-m6vp
  in Go). The path is now normalized before routing: encoded unreserved
  characters and `%2F` decoded, dot segments resolved, empty segments dropped;
  characters outside ASCII are kept as sent.
- **One GraphQL request could hold a worker for seconds.** A 4 MB query took
  5.6 s of CPU to parse and validate (goichi GHSA-mq7x-hpf5-vgqr in Go). A
  query of more than 10 000 tokens or 1000 fields is now refused first.
- **A panic in an MQTT `subscribe` handler ended the subscription.** One
  message that made the handler panic stopped every later message on that
  filter (goichi GHSA-7fv3-9jj3-gwcw in Go). The panic is now logged and the
  next message is handled.

### Changed

- A `RateLimit::key` that returns an empty string falls back to the client's
  address, as in goichi (Go), instead of putting every such request in one
  budget.
- `Jwt` marks the responses it let through `Private`.
- `Context::body` keeps the body once read, so middleware that reads it (as
  `Webhook` does) leaves it for the handler, and `app.proxy` forwards it.
  `into_request`, and so `app.mount`, still fails once the body was read.
- A parameter can no longer hold `/` sent as `%2F`: it now separates segments,
  as in goichi (Go). `/./` and `//` in a path are removed, so `/files/./a`
  serves `/files/a`.

## [0.0.9] - 2026-12-10

### Added

- **MQTT over TLS and both protocol versions on one port.** goichi now accepts
  broker connections itself and hands sessions to rumqttd's router: every port
  reads the version from CONNECT and speaks MQTT 3.1.1 and MQTT 5, and
  `Mqtt::tls` (feature `tls`) serves MQTTS with `TlsConfig`. The TLS handshake
  runs per connection with its timeout, so a silent client cannot hold up
  others (rumqttd's own TLS runs it inside the accept loop with no timeout,
  and is not used).

### Changed

- `Mqtt::start` binds its addresses itself and returns the error when one is
  taken; before, rumqttd bound them on its own thread and only logged it.
- A client gets 10 seconds (was 60) to send CONNECT, the token is checked
  before a session is created, and `max_connections` also counts sockets that
  have not sent CONNECT. `Mqtt::v5(addr)` now adds a second address that
  speaks both versions.
- Wills are published by goichi when a client vanishes, after the MQTT 5 will
  delay; a QoS 2 will is delivered at QoS 1.

## [0.0.8] - 2026-12-10

### Added

- **ConnectRPC**, behind the new `connect` feature: `App::connect` serves a
  `connectrpc::Router` (the official `connectrpc` crate) at its method paths,
  answering Connect, gRPC and gRPC-Web clients behind the app's middleware.
  Handlers read `Claims` from `RequestContext::extensions`.
- **MQTT 5**: `Mqtt::v5(addr)` accepts MQTT 5 clients on a second port
  (rumqttd serves one protocol version per port), with the same `jwt`, limits
  and handlers; messages flow between MQTT 3.1.1 and MQTT 5 clients. Its
  address follows the same loopback rule for a broker without `jwt`.
- **HTTPS upstreams for the HTTP proxy**, behind the new `proxy-tls` feature
  (`hyper-rustls`, aws-lc-rs). `https://` targets are verified against the
  system's root certificates by default; `ProxyBuilder::tls_config` takes a
  `rustls::ClientConfig` for a private CA or client certificates. Health
  checks and WebSocket passthrough work over TLS too. Without the feature an
  `https://` target panics at `build` instead of failing every request.

### Changed

- Requires `serde` 1.0.230; 1.0.229 was yanked from crates.io.

### Security

- **The HTTP proxy no longer passes on forwarding headers a client made up.**
  It appended to the client's `X-Forwarded-For`, so the upstream saw a forged
  address at the left of the chain, kept the client's `X-Forwarded-Proto`, so a
  plain-HTTP client could make the upstream believe the request came over
  HTTPS, set `http` on requests that arrived over TLS, and passed `Forwarded`,
  `CF-Connecting-IP`, `True-Client-IP`, `X-Forwarded-User` and the like through
  untouched. Now `X-Forwarded-For` and `X-Real-IP` are the connection's peer,
  `X-Forwarded-Proto` reflects TLS, and the client's claims are dropped, unless
  the peer is listed in the new `ProxyBuilder::trusted_proxies`; from such a
  proxy the chain is extended and its headers are kept. Headers that spell
  these names with `_` are always dropped. `IpHash` now balances on the same
  trusted-aware client address. goichi (Go) fixed the same in v0.13.0.

## [0.0.7] - 2026-12-10

### Security

- **An `Mqtt` broker without `jwt` listens only on a loopback address.**
  Without a token check any client may connect, publish to and read every
  topic, and `Mqtt::new(":1883")` listens on every interface, so such a broker
  was open to every machine that could reach the port. `start`, and so
  `App::listen`, now returns an `InvalidInput` error for a broker with no `jwt`
  on an address other than loopback, unless the new `allow_anonymous` is
  called. goichi (Go) v0.13.0 made the same change.

  **Upgrading:** a broker that serves other machines without a token needs
  `.allow_anonymous()`; otherwise listen on `127.0.0.1` or set `.jwt(...)`.

## [0.0.6] - 2026-12-10

### Security

- **`serde_json` 1.0.157 or later is required.** Earlier 1.0.15x releases are
  affected by RUSTSEC-2026-0649, RUSTSEC-2026-0650 (a stack overflow on
  untrusted input, which a JSON request body is) and RUSTSEC-2026-0659. The
  requirement used to be 1.0.154, so a project whose lockfile already held an
  affected version kept it when it added goichi.

## [0.0.5] - 2026-12-08

### Fixed

- `App::serve` / `listen` (and the TLS variants) on a tokio runtime built
  without timers (`enable_io` only) panicked on every connection and never
  answered. They now return an error at startup saying to enable timers
  (`enable_all` / `enable_time`, as `#[tokio::main]` does), which the
  connection timeouts from 0.0.4 need.

## [0.0.4] - 2026-12-08

### Added

- HTTPS served by the app (feature `tls`, rustls + tokio-rustls with the
  `aws-lc-rs` provider): `App::listen_tls` / `App::serve_tls` with a
  `TlsConfig` from PEM files, PEM bytes or a prebuilt `rustls::ServerConfig`.
  TLS 1.3 and 1.2 only, ALPN `h2` and `http/1.1`, a 10-second handshake
  timeout, optional client certificates (`client_ca_pem`), and certificate /
  key mismatches reported at startup. Failed handshakes drop only their
  connection and are logged at most once a minute.
- `Context::tls` returns the connection's `TlsInfo` (ALPN, SNI host name);
  `Context::is_https` is `true` on TLS connections without looking at headers,
  so cookies get `Secure` there. Responses on TLS connections carry
  `Strict-Transport-Security: max-age=63072000; includeSubDomains` unless the
  handler set one (`TlsConfig::hsts` changes or removes it); plain connections
  never get it.
- `App::https_redirect(port)`: an app for the plain port that answers every
  request with `308` to the same host, path and query over HTTPS, refusing
  malformed hosts with `400`.
- Connection limits against denial of service, as new `Config` fields:
  `read_timeout` (60 s for a client to send its request headers, counted from
  accepting a new connection, and separately for the whole body read by
  `Context::body` / `Context::bind_json`, which then fails with
  `408 {"error":"request timeout"}`; stops slowloris), `write_timeout` (60 s
  for each write blocked by a client that does not read, so long downloads
  and quiet SSE streams are not cut), `idle_timeout` (120 s between requests
  on keep-alive HTTP/1.1 and HTTP/2 connections) and `max_connections`
  (10 000, TLS handshakes in progress included; at the limit the server stops
  accepting and new clients wait in the operating system's backlog). The
  defaults match goichi's `ReadTimeout` / `WriteTimeout` / `IdleTimeout`.
  The timers stop while a request is being handled, and upgraded connections
  (WebSocket) are not subject to the read or idle deadline.

### Changed

- Every connection now gets the default timeouts and connection limit above;
  before, a connection could stay open, idle or trickling bytes, for ever.
  `App::with_config` panics when any of the four new fields is zero: they
  cannot be switched off.
- A failed `accept` waits 50 ms before trying again instead of spinning, so
  running out of file descriptors does not burn a CPU core.

## [0.0.3] - 2026-12-08

### Added

- `RateLimit` middleware: per-client limits (`limit` per `window`, refilled
  evenly, configurable `burst`) answered with `429 {"error":"too many
  requests, slow down"}` (as goichi) and `Retry-After`; a rate-limited gRPC
  call gets `UNAVAILABLE` with `retry-after` and `grpc-retry-pushback-ms`
  metadata. Clients are keyed by the TCP peer address,
  never by `X-Forwarded-For` / `X-Real-IP` unless the peer is listed in
  `trusted_proxies` (then the rightmost untrusted hop); IPv6 is grouped by
  `/64`; `key` takes a custom key function. Idle entries expire and the number
  of tracked clients is capped (`max_keys`, 100 000), so a flood from many
  addresses cannot exhaust memory. The default is 100 requests per minute.
- `Timeout` middleware: `503 {"error":"request timeout"}` when the response
  head is not ready in time; the handler's task is aborted and can never send
  a second response. Streaming bodies (SSE, WebSocket, gRPC, files) are not
  cut. The default is 30 seconds.
- `Compress` middleware: gzip or deflate by `Accept-Encoding` q-values for
  complete bodies and for files from `send_file` / `download` (compressed as
  they stream, never read whole, one chunk at a time on tokio's blocking pool
  so the async threads stay free; a client that disconnects stops the work
  after the chunk in progress) of at least 1024 bytes with a compressible
  type; skips other streaming bodies, `text/event-stream`, `HEAD`, `Range` /
  `If-Range` requests, `1xx`/`204`/`206`/`304`, `Content-Range`, existing
  `Content-Encoding` and `Cache-Control: no-transform`; adds
  `Vary: Accept-Encoding`, drops `Accept-Ranges` and weakens a strong `ETag`
  on compressed responses. New dependency: `flate2` (pure-Rust `miniz_oxide`
  backend).

### Changed

- gRPC error responses made from an HTTP error keep its `Retry-After`, and
  add `grpc-retry-pushback-ms` from it.

## [0.0.2] - 2026-12-08

### Added

- `goichi::http` re-exports the `http` crate, so types such as
  `http::request::Parts` (for MCP tools) need no `http` dependency of your own.

## [0.0.1] - 2026-12-08

First release on crates.io.

### Changed

- The minimum Rust version is now 1.89, which `async-graphql` 7.2 requires.
- Route matching finds a literal segment by binary search instead of scanning
  every sibling, walks the path without collecting its segments, and copies a
  parameter value once (no copy at all for its name), so large route tables and
  routes with several parameters cost less per request.

- **Breaking:** `Body` is now a boxed streaming body instead of
  `Full<Bytes>`, so responses can stream and carry trailers (needed for gRPC
  and proxying). Build one with `Body::from(..)` or `Body::new(any_body)`.
- **Breaking:** `RouteInfo::method` returns `Option<&Method>`; `None` marks a
  route that takes every method.

### Added

- Cookies: `Context::cookie`, `Context::set_cookie` with a `Cookie` whose
  defaults are `HttpOnly`, `SameSite=Lax`, `Path=/` and `Secure` over HTTPS
  (always for `__Host-`/`__Secure-` names, `SameSite::None` and partitioned
  cookies), `Context::clear_cookie` and `Context::is_https`. Invalid names,
  values, oversized cookies and injectable paths or domains are refused.
- Files: `Context::send_file`, `Context::download` and their in-memory
  counterparts `send_embedded` / `download_embedded`, streamed, with
  `Last-Modified` / `304`, single byte ranges and a safe
  `Content-Disposition`. Names cannot leave the root (`..`, absolute paths,
  backslashes, NUL, Windows device names, symlinks and junctions), and every
  refusal is the same `404`.
- Redirects: `Context::redirect` for local paths only (encoded and
  double-encoded `//` and `/\` refused) and `Context::redirect_external` for
  allow-listed hosts.
- Server-sent events: `Context::sse` with `sse::SseStream`, `sse::SseEvent`
  and `sse::SseError`; line-split data, refused CR/LF/NUL in `id` and `event`,
  a 15-second `: ping`, client-gone and shutdown signals, and caught panics.
- `App::test` and `App::test_timeout` run a request through the whole app in
  memory, without a port.
- Reverse proxy (feature `proxy`): `App::proxy(prefix, Proxy)` forwards a
  path prefix to upstream HTTP services behind the middleware chain, with
  `Balance::{RoundRobin, Random, LeastConn, IpHash}`, weighted `Target`s,
  background `HealthCheck`s, retries for bodiless requests, path rewriting,
  forwarding headers, streamed bodies and WebSocket passthrough.
- `proxy::TcpProxy`: a layer-4 proxy that pipes TCP connections to
  upstreams with the same balancing, retries on connect failure and
  connect-probe health checks.
- `Context::remote_addr` and `Context::uri`.
- MQTT (feature `mqtt`): `App::mqtt(Mqtt)` runs an embedded rumqttd
  MQTT 3.1.1 broker beside the HTTP server, with `subscribe` handlers, a
  `Publisher`, and `Jwt` verifying the CONNECT password.
- MCP (feature `mcp`): `App::mcp(path, factory)` serves an rmcp server
  handler over Streamable HTTP behind the middleware chain; tools read
  `Claims` from the request parts. `App::mcp_service` takes a configured
  `StreamableHttpService`. `rmcp` is re-exported as `goichi::rmcp`.
- GraphQL (feature `graphql`): `App::graphql(path, schema)` executes
  `POST path` (JSON only, so HTML forms cannot post queries cross-site)
  behind the middleware chain and serves the GraphiQL explorer at `GET path`
  without auth. `Claims` and `RequestIdValue` are added to the request data
  for resolvers.
- gRPC (feature `grpc`): `App::grpc` / `Group::grpc` serve a tonic service at
  `/<package.Service>/*` behind the middleware chain. For gRPC requests, an
  error answered before the service runs becomes a trailers-only gRPC status
  (`401` -> `UNAUTHENTICATED`, `403` -> `PERMISSION_DENIED`, `404` ->
  `UNIMPLEMENTED`, ...).
- `App::mount` / `Group::mount` serve a `tower` service (a tonic server,
  another router) under a prefix, behind the app's middleware, with the full
  path and the middleware's extensions intact.
- `App::any` / `Group::any` for a handler that takes every method.
- `Reply::body` for any content type and body, streaming included;
  `Context::into_request` hands the request on to another service.

- Middleware: any `async fn(Context, Next) -> Result<Response>`, or a type
  implementing `Middleware`. `App::wrap` runs it for every request, including
  `404`, `405` and automatic `OPTIONS` answers; `App::group` /
  `Group::group` give a path prefix with middleware of its own; `Route::wrap`
  adds middleware to one route. `Next::run` returns the response with errors
  and panics already converted, so outer middleware sees the real status.
- WebSocket: `App::ws` / `Group::ws` register an endpoint whose upgrade
  request runs through the normal middleware chain, then hand the handler the
  `Context` (claims, params) and a `ws::WebSocket` with `recv`, `send` and
  `close`. Non-upgrade requests get `426`. Messages are capped at 16 MiB.
- `Jwt::query_param` accepts the token from a query parameter when no
  `Authorization` header is sent, for browser WebSocket clients.
- `Context::query` reads decoded query-string parameters.
- Generated API reference: `App::docs(Docs::new(..))` serves an OpenAPI 3.0
  document at `<path>/openapi.json` and a Scalar or Swagger UI page at
  `<path>` (default `/docs`), both exempt from auth. Routes take `summary`,
  `description`, `tags`, `request::<T>`, `response::<T>`, `response_at`,
  `response_empty` and `hide_doc`; schemas come from `schemars`, which is
  re-exported as `goichi::schemars`. `bearer_auth` marks every route except
  `no_auth` ones as needing a token.
- Built-in middleware in `goichi::middleware`: `Jwt` (HS256/384/512 bearer
  tokens, `exp` required, `Claims` on the context, `Jwt::sign` to issue),
  `Cors` (no origins by default, preflight answered before auth, `"*"` with
  credentials refused), `RequestId` (validated or generated `X-Request-ID`)
  and `Logger`.
- `Route::no_auth`, and `Context::route` to read the matched route's pattern,
  method and `no_auth` flag from middleware.
- `Context::set` / `Context::get` to pass typed values from middleware to the
  handler, and `Context::headers_mut`.

- `App` with `get`, `post`, `put`, `patch`, `delete` and `route`, served on
  hyper with HTTP/1.1 and HTTP/2 on one port.
- Router with `:name` parameters and a trailing `*name` catch-all; static beats
  parameter beats catch-all. Trailing slashes and the case of literal segments
  are ignored by default (`RoutingConfig`). Parameter values are percent-decoded.
- Automatic `OPTIONS`, `405` with an `Allow` header, and `HEAD` served from `GET`.
- `Context` with `param`, `header`, `body` (capped by `Config::body_limit`),
  `bind_json`, and `json` / `text` / `status(...)` responses.
- `Error` type: `4xx` messages reach the client, other errors are logged and
  answered generically. Panicking handlers return `500` and the server keeps
  running. Security headers on every response.
