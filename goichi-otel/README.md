# goichi-otel

OpenTelemetry tracing for [goichi](https://crates.io/crates/goichi), the experimental
Rust web framework: a server span for every request, and the trace passed on to
proxied upstreams. Names and attributes are those of the module `otel` of goichi in Go.

## Install

```toml
[dependencies]
goichi = "0.0.23"
goichi-otel = "0.0.4"
opentelemetry = "0.33"
opentelemetry_sdk = "0.33"
opentelemetry-otlp = "0.33"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

## Use

```rust
use goichi::{App, Context};
use goichi_otel::Tracing;
use opentelemetry::global;
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::SdkTracerProvider;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let exporter = opentelemetry_otlp::SpanExporter::builder().with_http().build()?;
    let provider = SdkTracerProvider::builder()
        .with_batch_exporter(exporter)
        .build();
    global::set_tracer_provider(provider.clone());
    global::set_text_map_propagator(TraceContextPropagator::new());

    let mut app = App::new();
    app.wrap(Tracing::new().skip_paths(["/healthz"]));
    app.get("/users/:id", |c: Context| async move { c.text("ok") }); // span "GET /users/:id"
    app.listen("127.0.0.1:8080").await?;
    provider.shutdown()?;
    Ok(())
}
```

- Register `Tracing` before other middleware, so that the span covers them.
- Spans are named after the pattern of the route, not the path, so names stay few.
- Recorded: method, route, path, scheme, client address, user agent (first 256 bytes) and status, and for a `5xx` the
  message of the error, which the client does not get. Never the query string, other headers or a body.
- `trusted_proxies(["10.0.0.0/8"])` finds the client behind a reverse proxy. Without it the address of the connection is
  recorded.
- `public_endpoint(true)` starts a new trace for each request and only links the caller's. Turn it on for a server that
  untrusted clients reach.
- `skip_paths` and `skip` leave requests out.

## Spans of your own

The span of the request is the active one while the handler runs, so `tracer.start("...")` makes a child of it. Work on
another task, which includes a handler behind goichi's `Timeout`, takes the trace from `goichi_otel::context(&c)`:

```rust
let cx = goichi_otel::context(&c);
tokio::spawn(async { /* spans here belong to the request */ }.with_context(cx));
```

## gRPC

The span of a call is named after its method, such as `shop.Orders/Place`, ends with the last message and has
`rpc.method` and `rpc.status_code`. A call that middleware refuses, or to a method that does not exist, keeps
the name of its route, since a client can make up any method.

## Proxied upstreams

With goichi's feature `proxy`, the upstream joins the trace:

```rust
let tracing = Tracing::new();
let orders = Proxy::builder(["http://orders:8080"])
    .request_headers(tracing.proxy_headers())
    .build();
app.wrap(tracing);
app.proxy("/orders", orders);
```

## What it does not do yet

- Except for gRPC, the span ends when the answer is ready to be sent: the time a stream or a WebSocket goes on is not in it.
- gRPC-Web and Connect calls get the span of their HTTP request, without the status of the call.
- It is made for servers and has not been tried in a Cloudflare Worker.

## Licence

MIT, as goichi.
