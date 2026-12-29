use std::net::SocketAddr;
use std::time::Duration;

use goichi::middleware::{Jwt, Timeout};
use goichi::proxy::Proxy;
use goichi::{App, Context, Error, StatusCode};
use goichi_otel::Tracing;
use opentelemetry::propagation::text_map_propagator::FieldIter;
use opentelemetry::propagation::{
    Extractor, Injector, TextMapCompositePropagator, TextMapPropagator,
};
use opentelemetry::trace::{
    FutureExt, SpanId, SpanKind, Status, TraceContextExt, TraceId, Tracer, TracerProvider,
};
use opentelemetry_sdk::propagation::{BaggagePropagator, TraceContextPropagator};
use opentelemetry_sdk::trace::{InMemorySpanExporter, Sampler, SdkTracerProvider, SpanData};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const PARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
const TRACE: &str = "4bf92f3577b34da6a3ce929d0e0e4736";

struct Spans {
    exporter: InMemorySpanExporter,
    provider: SdkTracerProvider,
}

impl Spans {
    fn new(sampler: Sampler) -> Self {
        let exporter = InMemorySpanExporter::default();
        let provider = SdkTracerProvider::builder()
            .with_simple_exporter(exporter.clone())
            .with_sampler(sampler)
            .build();
        Self { exporter, provider }
    }

    fn tracing(&self) -> Tracing {
        Tracing::new()
            .tracer_provider(self.provider.clone())
            .propagator(TextMapCompositePropagator::new(vec![
                Box::new(TraceContextPropagator::new()),
                Box::new(BaggagePropagator::new()),
            ]))
    }

    fn all(&self) -> Vec<SpanData> {
        self.exporter.get_finished_spans().unwrap()
    }

    fn one(&self) -> SpanData {
        let mut all = self.all();
        assert_eq!(all.len(), 1, "{all:?}");
        self.exporter.reset();
        all.remove(0)
    }
}

fn attr(span: &SpanData, key: &str) -> Option<String> {
    let mut found = span.attributes.iter().filter(|kv| kv.key.as_str() == key);
    let value = found.next().map(|kv| kv.value.to_string());
    assert!(found.next().is_none(), "{key} is there twice");
    value
}

async fn start(app: App) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(app.serve(listener));
    addr
}

async fn send(addr: SocketAddr, line: &str, headers: &[(&str, &str)]) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!("{line} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await.unwrap();
    raw
}

#[tokio::test]
async fn records_what_a_request_was() {
    let spans = Spans::new(Sampler::AlwaysOn);
    let mut app = App::new();
    app.wrap(spans.tracing().skip_paths(["/healthz"]));
    app.get("/users/:id", |c: Context| async move { c.text("ok") });
    app.get("/healthz", |c: Context| async move { c.text("ok") });
    app.get("/private", |c: Context| async move { c.text("ok") })
        .wrap(Jwt::new("0123456789abcdef0123456789abcdef"));
    let addr = start(app).await;

    let agent = "a".repeat(400);
    let headers = [
        ("User-Agent", agent.as_str()),
        ("X-Forwarded-For", "9.9.9.9"),
        ("Authorization", "Bearer secret"),
    ];
    send(addr, "GET /users/7?token=secret", &headers).await;
    let span = spans.one();
    assert_eq!(span.name, "GET /users/:id");
    assert_eq!(span.span_kind, SpanKind::Server);
    assert_eq!(span.parent_span_id, SpanId::INVALID);
    assert_eq!(span.status, Status::Unset);
    for (key, want) in [
        ("http.request.method", "GET"),
        ("http.route", "/users/:id"),
        ("url.path", "/users/7"),
        ("url.scheme", "http"),
        ("client.address", "127.0.0.1"),
        ("user_agent.original", &agent[..256]),
        ("http.response.status_code", "200"),
    ] {
        assert_eq!(attr(&span, key).as_deref(), Some(want), "{key}");
    }
    assert!(!format!("{span:?}").contains("secret"));

    send(addr, "GET /healthz", &[]).await;
    assert!(spans.all().is_empty());

    send(addr, "BREW /none/42", &[]).await;
    let span = spans.one();
    assert_eq!(span.name, "HTTP");
    assert_eq!(
        attr(&span, "http.request.method").as_deref(),
        Some("_OTHER")
    );
    assert_eq!(attr(&span, "http.route"), None);
    assert_eq!(
        attr(&span, "http.response.status_code").as_deref(),
        Some("404")
    );
    assert_eq!(span.status, Status::Unset);

    send(addr, "GET /private", &[]).await;
    let span = spans.one();
    assert_eq!(
        attr(&span, "http.response.status_code").as_deref(),
        Some("401")
    );
}

#[tokio::test]
async fn a_failure_is_an_error_with_its_reason() {
    for own in [false, true] {
        let spans = Spans::new(Sampler::AlwaysOn);
        let mut app = App::new();
        app.wrap(spans.tracing());
        if own {
            app.on_error(|err, reply| reply.text(err.client_message()));
        }
        app.get("/db", |_: Context| async {
            Err::<goichi::Response, _>(Error::internal("the database is gone"))
        });
        app.get("/panics", |_: Context| async { panic!("x") });
        app.get("/mine", |c: Context| async move {
            c.status(StatusCode::SERVICE_UNAVAILABLE).text("later")
        });
        let addr = start(app).await;

        let answer = send(addr, "GET /db", &[]).await;
        assert!(!answer.contains("database"), "{answer}");
        let span = spans.one();
        assert_eq!(span.status, Status::error("the database is gone"));
        assert_eq!(attr(&span, "error.type").as_deref(), Some("500"));

        send(addr, "GET /panics", &[]).await;
        let span = spans.one();
        assert_eq!(attr(&span, "error.type").as_deref(), Some("500"));
        assert!(matches!(span.status, Status::Error { .. }));

        send(addr, "GET /mine", &[]).await;
        let span = spans.one();
        assert_eq!(span.status, Status::error(""));
        assert_eq!(attr(&span, "error.type").as_deref(), Some("503"));
    }
}

#[tokio::test]
async fn joins_the_trace_of_the_caller_unless_the_endpoint_is_public() {
    for public in [false, true] {
        let spans = Spans::new(Sampler::AlwaysOn);
        let mut app = App::new();
        app.wrap(spans.tracing().public_endpoint(public));
        app.get("/", |c: Context| async move { c.text("ok") });
        let addr = start(app).await;
        send(addr, "GET /", &[("traceparent", PARENT)]).await;
        let span = spans.one();
        let caller = TraceId::from_hex(TRACE).unwrap();
        assert_eq!(span.span_context.trace_id() == caller, !public);
        assert_eq!(span.parent_span_id == SpanId::INVALID, public);
        assert_eq!(span.links.len(), usize::from(public));
        if public {
            assert_eq!(span.links[0].span_context.trace_id(), caller);
        }

        for bad in [
            "",
            "x",
            "00-0-0-0",
            "00-00000000000000000000000000000000-0000000000000000-01",
        ] {
            send(addr, "GET /", &[("traceparent", bad)]).await;
            let span = spans.one();
            assert_eq!(span.parent_span_id, SpanId::INVALID, "{bad:?}");
            assert!(span.links.is_empty(), "{bad:?}");
        }
    }
}

#[tokio::test]
async fn spans_of_a_handler_are_children() {
    let spans = Spans::new(Sampler::AlwaysOn);
    let mut app = App::new();
    app.wrap(spans.tracing()).wrap(spans.tracing());
    let tracer = spans.provider.tracer("test");
    let here = tracer.clone();
    app.get("/here", move |c: Context| {
        let tracer = here.clone();
        async move {
            tokio::time::sleep(Duration::from_millis(5)).await;
            drop(tracer.start("child"));
            c.text("ok")
        }
    });
    app.get("/spawned", move |c: Context| {
        let tracer = tracer.clone();
        async move {
            let cx = goichi_otel::context(&c);
            let work = async move { drop(tracer.start("child")) };
            tokio::spawn(work.with_context(cx)).await.unwrap();
            c.text("ok")
        }
    })
    .wrap(Timeout::new(Duration::from_secs(5)));
    let addr = start(app).await;
    for path in ["/here", "/spawned"] {
        send(addr, &format!("GET {path}"), &[]).await;
        let all = spans.all();
        spans.exporter.reset();
        assert_eq!(all.len(), 2, "{path}: {all:?}");
        let (child, request) = (&all[0], &all[1]);
        assert_eq!(child.name, "child");
        assert_eq!(
            child.parent_span_id,
            request.span_context.span_id(),
            "{path}"
        );
        assert_eq!(
            child.span_context.trace_id(),
            request.span_context.trace_id()
        );
    }
}

#[tokio::test]
async fn requests_side_by_side_keep_their_traces() {
    let spans = Spans::new(Sampler::AlwaysOn);
    let mut app = App::new();
    app.wrap(spans.tracing());
    app.get("/:n", |c: Context| async move {
        let before = opentelemetry::Context::current()
            .span()
            .span_context()
            .clone();
        for _ in 0..5 {
            tokio::time::sleep(Duration::from_millis(2)).await;
            assert_eq!(
                opentelemetry::Context::current().span().span_context(),
                &before
            );
        }
        c.text(before.trace_id().to_string())
    });
    let addr = start(app).await;
    let one = |n: u32| async move {
        let trace = format!("{:032x}", n + 1);
        let parent = format!("00-{trace}-00f067aa0ba902b7-01");
        let answer = send(addr, &format!("GET /{n}"), &[("traceparent", &parent)]).await;
        assert!(answer.ends_with(&trace), "{answer}");
    };
    let all: Vec<_> = (0..100).map(|n| tokio::spawn(one(n))).collect();
    for task in all {
        task.await.unwrap();
    }
    assert_eq!(spans.all().len(), 100);
    assert!(
        !opentelemetry::Context::current()
            .span()
            .span_context()
            .is_valid()
    );
}

#[tokio::test]
async fn a_client_that_leaves_ends_the_span() {
    let spans = Spans::new(Sampler::AlwaysOn);
    let mut app = App::new();
    app.wrap(spans.tracing());
    app.get("/slow", |c: Context| async move {
        tokio::time::sleep(Duration::from_secs(30)).await;
        c.text("late")
    });
    let addr = start(app).await;
    let mut gone = TcpStream::connect(addr).await.unwrap();
    gone.write_all(b"GET /slow HTTP/1.1\r\nHost: t\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(spans.all().is_empty());
    drop(gone);
    for _ in 0..200 {
        if !spans.all().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let span = spans.one();
    assert_eq!(attr(&span, "error.type").as_deref(), Some("canceled"));
    assert_eq!(attr(&span, "http.response.status_code"), None);
}

#[tokio::test]
async fn finds_the_client_behind_a_trusted_proxy() {
    let spans = Spans::new(Sampler::AlwaysOn);
    let mut app = App::new();
    app.wrap(spans.tracing().trusted_proxies(["127.0.0.0/8", "10.0.0.1"]));
    app.get("/", |c: Context| async move { c.text("ok") });
    let addr = start(app).await;
    let forwarded = ("X-Forwarded-For", "1.1.1.1, 203.0.113.9, 10.0.0.1");
    send(addr, "GET /", &[forwarded]).await;
    let span = spans.one();
    assert_eq!(
        attr(&span, "client.address").as_deref(),
        Some("203.0.113.9")
    );
}

async fn upstream() -> SocketAddr {
    let mut app = App::new();
    app.any("/*", |c: Context| async move {
        let of = |name| c.header(name).unwrap_or("none").to_owned();
        c.text(format!(
            "{}|{}|{}",
            of("traceparent"),
            of("tracestate"),
            of("baggage")
        ))
    });
    start(app).await
}

#[tokio::test]
async fn an_upstream_joins_the_trace() {
    let upstream = upstream().await;
    let client = [
        ("traceparent", PARENT),
        ("tracestate", "a=b"),
        ("baggage", "who=client"),
    ];
    for (public, sampler) in [
        (false, Sampler::AlwaysOn),
        (true, Sampler::AlwaysOn),
        (true, Sampler::AlwaysOff),
    ] {
        let sampled = matches!(sampler, Sampler::AlwaysOn);
        let spans = Spans::new(sampler);
        let tracing = spans
            .tracing()
            .public_endpoint(public)
            .skip_paths(["/skipped"]);
        let proxy = Proxy::builder([format!("http://{upstream}")])
            .request_headers(tracing.proxy_headers())
            .build();
        let mut app = App::new();
        app.wrap(tracing);
        app.proxy("/", proxy);
        let addr = start(app).await;

        let answer = send(addr, "GET /x", &client).await;
        let got = answer.rsplit("\r\n").next().unwrap().to_owned();
        let parts: Vec<_> = got.split('|').collect();
        let ids: Vec<_> = parts[0].split('-').collect();
        assert_eq!(ids[3], if sampled { "01" } else { "00" }, "{got}");
        if sampled {
            let span = spans.one();
            assert_eq!(ids[1], span.span_context.trace_id().to_string());
            assert_eq!(ids[2], span.span_context.span_id().to_string());
        } else {
            assert!(spans.all().is_empty());
        }
        assert_eq!(ids[1] == TRACE, !public, "{got}");
        let rest = if public {
            ["none", "none"]
        } else {
            ["a=b", "who=client"]
        };
        assert_eq!(parts[1..], rest, "{got}");

        let answer = send(addr, "GET /skipped", &client).await;
        assert_eq!(answer.contains(TRACE), !public, "{answer}");
        assert_eq!(answer.contains("who=client"), !public, "{answer}");
    }
}

/// A propagator with a header of its own, as those of B3 and Jaeger have.
#[derive(Debug)]
struct Own([String; 1]);

impl TextMapPropagator for Own {
    fn inject_context(&self, cx: &opentelemetry::Context, injector: &mut dyn Injector) {
        let span = cx.span().span_context().clone();
        if span.is_valid() {
            injector.set(&self.0[0], span.trace_id().to_string());
        }
    }

    fn extract_with_context(
        &self,
        cx: &opentelemetry::Context,
        _: &dyn Extractor,
    ) -> opentelemetry::Context {
        cx.clone()
    }

    fn fields(&self) -> FieldIter<'_> {
        FieldIter::new(&self.0)
    }
}

#[tokio::test]
async fn a_public_endpoint_drops_the_headers_of_any_propagator() {
    let mut app = App::new();
    app.any("/*", |c: Context| async move {
        c.text(c.header("x-own-trace").unwrap_or("none").to_owned())
    });
    let upstream = start(app).await;
    for public in [false, true] {
        let spans = Spans::new(Sampler::AlwaysOn);
        let tracing = spans
            .tracing()
            .propagator(Own(["x-own-trace".to_owned()]))
            .public_endpoint(public)
            .skip_paths(["/skipped"]);
        let proxy = Proxy::builder([format!("http://{upstream}")])
            .request_headers(tracing.proxy_headers())
            .build();
        let mut app = App::new();
        app.wrap(tracing);
        app.proxy("/", proxy);
        let addr = start(app).await;
        let client = [("x-own-trace", "client")];
        let body = |answer: String| answer.rsplit("\r\n").next().unwrap().to_owned();

        let got = body(send(addr, "GET /x", &client).await);
        assert_eq!(got, spans.one().span_context.trace_id().to_string());
        let got = body(send(addr, "GET /skipped", &client).await);
        assert_eq!(got, if public { "none" } else { "client" });
    }
}
