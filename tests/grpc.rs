mod common;
#[path = "grpc/echo.rs"]
mod echo;

use std::time::{SystemTime, UNIX_EPOCH};

use common::start;
use echo::echo_client::EchoClient;
use echo::echo_server::{Echo, EchoServer};
use echo::{SayReply, SayRequest};
use goichi::App;
use goichi::middleware::{Claims, Jwt, RequestId};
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
