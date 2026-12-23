mod common;
#[path = "grpc/echo.rs"]
mod echo;

use std::time::{SystemTime, UNIX_EPOCH};

use common::start;
use echo::echo_client::EchoClient;
use echo::echo_server::{Echo, EchoServer};
use echo::{SayReply, SayRequest};
use goichi::App;
use goichi::middleware::{Claims, Jwt, RateLimit, RequestId};
use tonic::{Code, Request, Response, Status};

const SECRET: &str = "0123456789abcdef0123456789abcdef";

struct EchoService;

#[tonic::async_trait]
impl Echo for EchoService {
    async fn say(&self, request: Request<SayRequest>) -> Result<Response<SayReply>, Status> {
        let user = request
            .extensions()
            .get::<Claims>()
            .and_then(|c| c.subject())
            .unwrap_or("anonymous")
            .to_owned();
        let text = request.into_inner().text;
        if text.is_empty() {
            return Err(Status::invalid_argument("text is empty"));
        }
        Ok(Response::new(SayReply { text, user }))
    }
}

fn token() -> String {
    let exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 60;
    Jwt::new(SECRET)
        .sign(&serde_json::json!({ "sub": "ichi", "exp": exp }))
        .unwrap()
}

async fn client() -> EchoClient<tonic::transport::Channel> {
    let mut app = App::new();
    app.wrap(RequestId::new()).wrap(Jwt::new(SECRET));
    app.grpc(EchoServer::new(EchoService));
    app.get("/rest", |c: goichi::Context| async move { c.text("rest") });
    let addr = start(app).await;
    EchoClient::connect(format!("http://{addr}")).await.unwrap()
}

fn with_token(text: &str, token: Option<&str>) -> Request<SayRequest> {
    let mut req = Request::new(SayRequest { text: text.into() });
    if let Some(token) = token {
        req.metadata_mut()
            .insert("authorization", format!("Bearer {token}").parse().unwrap());
    }
    req
}

#[tokio::test]
async fn grpc_call_passes_the_shared_jwt() {
    let mut client = client().await;
    let token = token();
    let reply = client.say(with_token("hi", Some(&token))).await.unwrap();
    assert!(reply.metadata().get("x-request-id").is_some());
    let reply = reply.into_inner();
    assert_eq!((reply.text.as_str(), reply.user.as_str()), ("hi", "ichi"));
}

#[tokio::test]
async fn rejected_token_is_a_grpc_status() {
    let mut client = client().await;
    let status = client.say(with_token("hi", None)).await.unwrap_err();
    assert_eq!(status.code(), Code::Unauthenticated);
    let status = client
        .say(with_token("hi", Some("forged")))
        .await
        .unwrap_err();
    assert_eq!(status.code(), Code::Unauthenticated);
}

#[tokio::test]
async fn service_errors_pass_through() {
    let mut client = client().await;
    let token = token();
    let status = client.say(with_token("", Some(&token))).await.unwrap_err();
    assert_eq!(status.code(), Code::InvalidArgument);
    assert_eq!(status.message(), "text is empty");
}

#[tokio::test]
async fn rate_limited_call_carries_retry_after() {
    let mut app = App::new();
    app.wrap(RateLimit::new(1, std::time::Duration::from_secs(60)));
    app.grpc(EchoServer::new(EchoService));
    let addr = start(app).await;
    let mut client = EchoClient::connect(format!("http://{addr}")).await.unwrap();

    client.say(with_token("hi", None)).await.unwrap();
    let status = client.say(with_token("hi", None)).await.unwrap_err();
    assert_eq!(status.code(), Code::Unavailable);
    assert_eq!(status.message(), "too many requests");
    let retry: u64 = status
        .metadata()
        .get("retry-after")
        .unwrap()
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((59..=60).contains(&retry), "{retry}");
    let pushback = status
        .metadata()
        .get("grpc-retry-pushback-ms")
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(pushback, (retry * 1000).to_string());
}

#[tokio::test]
async fn a_preflight_lookalike_needs_a_token() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut app = App::new();
    app.wrap(Jwt::new(SECRET));
    app.grpc(EchoServer::new(EchoService));
    let addr = start(app).await;
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut req = b"OPTIONS /echo.Echo/Say HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\
        Access-Control-Request-Method: POST\r\nContent-Type: application/grpc\r\n\
        Content-Length: 9\r\n\r\n"
        .to_vec();
    req.extend_from_slice(b"\0\0\0\0\x04\x0a\x02hi");
    stream.write_all(&req).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let raw = String::from_utf8_lossy(&raw);
    assert!(!raw.contains("anonymous"), "{raw}");
}
