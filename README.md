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
  segments beat parameters, which beat the catch-all.
- By default a trailing slash is ignored and literal segments match without
  regard to ASCII case. Parameter values keep their original casing and are
  percent-decoded.
- Correct HTTP by default: automatic `OPTIONS`, `405` with an `Allow` header,
  and `HEAD` served from the matching `GET`.
- Secure by default: a panicking handler returns `500` and the server keeps
  running, security headers are set on every response, request bodies are
  capped, and server errors never leak their message to the client.
- HTTP/1.1 and HTTP/2 on the same port.

## Planned

Following goichi: a middleware model shared by every protocol (CORS, logging,
request ID, rate limiting, JWT), WebSocket, OpenAPI generated from routes,
gRPC/ConnectRPC, GraphQL, MQTT, MCP, and an HTTP/TCP reverse proxy.

## Install

```toml
[dependencies]
goichi = { git = "https://github.com/goichi-dev/goichi-rs" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
serde_json = "1"
```

Requires Rust 1.88 or later.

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

## Routing options

```rust
use goichi::{App, Config, RoutingConfig};

let app = App::with_config(Config {
    routing: RoutingConfig { strict_slash: true, case_sensitive: true },
    ..Config::default()
});
```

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
