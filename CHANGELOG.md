# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

While the version is `0.0.x`, any release may contain breaking changes.

## [Unreleased]

### Added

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
