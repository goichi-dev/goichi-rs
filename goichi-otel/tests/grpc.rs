#[path = "../../tests/grpc/echo.rs"]
mod echo;

use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use bytes::Bytes;
use echo::echo_client::EchoClient;
use echo::echo_server::{Echo, EchoServer};
use echo::{SayReply, SayRequest};
use goichi::http::{HeaderMap, HeaderValue};
use goichi::middleware::Jwt;
use goichi::{App, Body, BoxError, Context, StatusCode};
use goichi_otel::Tracing;
use http_body::Frame;
use opentelemetry::trace::{Status as SpanStatus, Tracer, TracerProvider};
use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracer, SdkTracerProvider, SpanData};
use tokio::net::TcpListener;
use tonic::{Code, Request, Response, Status};

struct EchoService;

#[tonic::async_trait]
impl Echo for EchoService {
    async fn say(&self, request: Request<SayRequest>) -> Result<Response<SayReply>, Status> {
        let text = request.into_inner().text;
        match text.as_str() {
            "" => Err(Status::invalid_argument("text is empty")),
            "broken" => Err(Status::internal("it broke")),
            "panic" => panic!("x"),
            _ => Ok(Response::new(SayReply {
                text,
                user: String::new(),
            })),
        }
    }
}

fn spans() -> (InMemorySpanExporter, SdkTracerProvider) {
    let exporter = InMemorySpanExporter::default();
    let provider = SdkTracerProvider::builder()
        .with_simple_exporter(exporter.clone())
        .build();
    (exporter, provider)
}

async fn start(app: App) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(app.serve(listener));
    addr
}

async fn finished(exporter: &InMemorySpanExporter, n: usize) -> Vec<SpanData> {
    for _ in 0..200 {
        if exporter.get_finished_spans().unwrap().len() >= n {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let all = exporter.get_finished_spans().unwrap();
    assert_eq!(all.len(), n, "{all:?}");
    exporter.reset();
    all
}

fn attr(span: &SpanData, key: &str) -> Option<String> {
    let found = span.attributes.iter().find(|kv| kv.key.as_str() == key);
    found.map(|kv| kv.value.to_string())
}

#[tokio::test]
async fn a_call_has_its_method_and_status() {
    let (exporter, provider) = spans();
    let mut app = App::new();
    app.wrap(Tracing::new().tracer_provider(provider));
    app.grpc(EchoServer::new(EchoService));
    let addr = start(app).await;
    let mut client = EchoClient::connect(format!("http://{addr}")).await.unwrap();
    for (text, code, name, error) in [
        ("hi", Code::Ok, "OK", false),
        ("", Code::InvalidArgument, "INVALID_ARGUMENT", false),
        ("broken", Code::Internal, "INTERNAL", true),
    ] {
        let got = client.say(SayRequest { text: text.into() }).await;
        assert_eq!(got.map_or_else(|s| s.code(), |_| Code::Ok), code);
        let span = finished(&exporter, 1).await.remove(0);
        assert_eq!(span.name, "echo.Echo/Say");
        assert_eq!(attr(&span, "rpc.system.name").as_deref(), Some("grpc"));
        assert_eq!(attr(&span, "rpc.method").as_deref(), Some("echo.Echo/Say"));
        assert_eq!(attr(&span, "rpc.status_code").as_deref(), Some(name));
        assert_eq!(attr(&span, "error.type").as_deref(), error.then_some(name));
        assert_eq!(span.status != SpanStatus::Unset, error, "{text}");
    }

    client
        .say(SayRequest {
            text: "panic".into(),
        })
        .await
        .unwrap_err();
    let span = finished(&exporter, 1).await.remove(0);
    assert_eq!(attr(&span, "error.type").as_deref(), Some("500"));
    assert!(matches!(span.status, SpanStatus::Error { .. }));
}

#[tokio::test]
async fn a_method_the_client_made_up_names_no_span() {
    for guarded in [false, true] {
        let (exporter, provider) = spans();
        let mut app = App::new();
        app.wrap(Tracing::new().tracer_provider(provider));
        if guarded {
            app.wrap(Jwt::new("0123456789abcdef0123456789abcdef"));
        }
        app.grpc(EchoServer::new(EchoService));
        let addr = start(app).await;
        let channel = tonic::transport::Endpoint::new(format!("http://{addr}")).unwrap();
        let mut client = tonic::client::Grpc::new(channel.connect().await.unwrap());
        client.ready().await.unwrap();
        let path = "/echo.Echo/MadeUp".parse().unwrap();
        let codec = tonic_prost::ProstCodec::<SayRequest, SayReply>::default();
        let request = Request::new(SayRequest::default());
        let status = client.unary(request, path, codec).await.unwrap_err();
        let want = if guarded {
            Code::Unauthenticated
        } else {
            Code::Unimplemented
        };
        assert_eq!(status.code(), want);
        let span = finished(&exporter, 1).await.remove(0);
        assert!(!span.name.contains("MadeUp"), "{}", span.name);
        assert!(span.name.starts_with("POST /echo.Echo"), "{}", span.name);
        assert_eq!(attr(&span, "rpc.method"), None);
    }
}

/// Two messages with a pause between them, then the trailers, or none.
struct Slow {
    left: u8,
    sleep: Pin<Box<tokio::time::Sleep>>,
    tracer: SdkTracer,
    trailers: bool,
}

impl http_body::Body for Slow {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        std::task::ready!(self.sleep.as_mut().poll(cx));
        self.sleep = Box::pin(tokio::time::sleep(Duration::from_millis(60)));
        match self.left {
            0 => Poll::Ready(None),
            1 => {
                self.left = 0;
                let mut trailers = HeaderMap::new();
                trailers.insert("grpc-status", HeaderValue::from_static("0"));
                Poll::Ready(self.trailers.then(|| Ok(Frame::trailers(trailers))))
            }
            _ => {
                self.left -= 1;
                drop(self.tracer.start("message"));
                Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"\0\0\0\0\0")))))
            }
        }
    }
}

#[tokio::test]
async fn a_stream_is_followed_to_its_end() {
    for (trailers, leaves, want) in [
        (true, false, Some("OK")),
        (false, false, Some("UNKNOWN")),
        (true, true, None),
    ] {
        let (exporter, provider) = spans();
        let tracer = provider.tracer("test");
        let mut app = App::new();
        app.wrap(Tracing::new().tracer_provider(provider));
        app.post("/slow.Slow/Watch", move |c: Context| {
            let body = Slow {
                left: 3,
                sleep: Box::pin(tokio::time::sleep(Duration::ZERO)),
                tracer: tracer.clone(),
                trailers,
            };
            async move {
                c.status(StatusCode::OK)
                    .body("application/grpc", Body::new(body))
            }
        });
        let addr = start(app).await;
        let channel = tonic::transport::Endpoint::new(format!("http://{addr}")).unwrap();
        let mut client = tonic::client::Grpc::new(channel.connect().await.unwrap());
        client.ready().await.unwrap();
        let path = "/slow.Slow/Watch".parse().unwrap();
        let codec = tonic_prost::ProstCodec::<SayRequest, SayReply>::default();
        let request = Request::new(SayRequest::default());
        let answer = client.server_streaming(request, path, codec).await;
        let mut stream = answer.unwrap().into_inner();
        stream.message().await.unwrap().unwrap();
        if leaves {
            drop(stream);
            drop(client);
        } else {
            while let Ok(Some(_)) = stream.message().await {}
        }
        let mut all = finished(&exporter, if leaves { 2 } else { 3 }).await;
        let call = all.pop().unwrap();
        assert_eq!(attr(&call, "rpc.status_code").as_deref(), want);
        if leaves {
            assert_eq!(attr(&call, "error.type").as_deref(), Some("canceled"));
        } else {
            assert_eq!(call.name, "slow.Slow/Watch");
            let took = call.end_time.duration_since(call.start_time).unwrap();
            assert!(took >= Duration::from_millis(100), "{took:?}");
        }
        for message in all {
            assert_eq!(message.name, "message");
            assert_eq!(message.parent_span_id, call.span_context.span_id());
        }
    }
}
