mod common;
#[path = "grpc/echo.rs"]
mod grpc_echo;

#[allow(
    dead_code,
    unused_imports,
    unused_qualifications,
    clippy::all,
    non_camel_case_types
)]
mod echo {
    include!("connect/echo.mod.rs");
}

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use common::start;
use connectrpc::{ConnectError, RequestContext, Router, ServiceRequest, ServiceResult};
use echo::{Echo, EchoExt, SayReply, SayRequest};
use goichi::App;
use goichi::middleware::{Claims, Jwt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const SECRET: &str = "0123456789abcdef0123456789abcdef";

struct EchoService;

impl Echo for EchoService {
    #[allow(refining_impl_trait)]
    async fn say(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SayRequest>,
    ) -> ServiceResult<SayReply> {
        let user = ctx
            .extensions()
            .get::<Claims>()
            .and_then(|c| c.subject())
            .unwrap_or("anonymous")
            .to_owned();
        let text = request.text.to_owned();
        if text.is_empty() {
            return Err(ConnectError::invalid_argument("text is empty"));
        }
        Ok(SayReply {
            text,
            user,
            ..Default::default()
        }
        .into())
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

async fn server() -> SocketAddr {
    let mut app = App::new();
    app.wrap(Jwt::new(SECRET));
    app.connect(Arc::new(EchoService).register(Router::new()));
    app.get("/rest", |c: goichi::Context| async move { c.text("rest") });
    start(app).await
}

async fn post_json(addr: SocketAddr, path: &str, body: &str, token: Option<&str>) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let auth = token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\nContent-Type: application/json\r\nConnect-Protocol-Version: 1\r\n{auth}Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let raw = String::from_utf8_lossy(&raw).into_owned();
    let status = raw[9..12].parse().unwrap();
    let (head, mut rest) = raw.split_once("\r\n\r\n").unwrap();
    if !head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        return (status, rest.to_owned());
    }
    let mut body = String::new();
    while let Some((size, tail)) = rest.split_once("\r\n") {
        let size = usize::from_str_radix(size.trim(), 16).unwrap();
        if size == 0 {
            break;
        }
        body.push_str(&tail[..size]);
        rest = &tail[size + 2..];
    }
    (status, body)
}

#[tokio::test]
async fn connect_unary_passes_the_shared_jwt() {
    let addr = server().await;
    let token = token();
    let (status, body) = post_json(addr, "/echo.Echo/Say", r#"{"text":"hi"}"#, Some(&token)).await;
    assert_eq!(status, 200, "{body}");
    let reply: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(reply["text"], "hi");
    assert_eq!(reply["user"], "ichi");

    let (status, body) = post_json(addr, "/echo.Echo/Say", r#"{"text":""}"#, Some(&token)).await;
    assert_eq!(status, 400, "{body}");
    let error: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(error["code"], "invalid_argument");

    let (status, _) = post_json(addr, "/echo.Echo/Say", r#"{"text":"hi"}"#, None).await;
    assert_eq!(status, 401);
    let (status, _) = post_json(addr, "/echo.Echo/Nope", "{}", Some(&token)).await;
    assert_eq!(status, 404);
}

#[tokio::test]
async fn grpc_clients_reach_the_same_router() {
    use grpc_echo::echo_client::EchoClient;
    let addr = server().await;
    let mut client = EchoClient::connect(format!("http://{addr}")).await.unwrap();
    let mut req = tonic::Request::new(grpc_echo::SayRequest { text: "hi".into() });
    req.metadata_mut().insert(
        "authorization",
        format!("Bearer {}", token()).parse().unwrap(),
    );
    let reply = client.say(req).await.unwrap().into_inner();
    assert_eq!((reply.text.as_str(), reply.user.as_str()), ("hi", "ichi"));

    let denied = client
        .say(tonic::Request::new(grpc_echo::SayRequest {
            text: "hi".into(),
        }))
        .await
        .unwrap_err();
    assert_eq!(denied.code(), tonic::Code::Unauthenticated);
}

#[tokio::test]
async fn a_preflight_lookalike_never_reaches_connect() {
    let addr = server().await;
    let json: &[u8] = br#"{"text":"hi"}"#;
    let proto: &[u8] = b"\x0a\x02hi";
    let framed: &[u8] = b"\0\0\0\0\x04\x0a\x02hi";
    for (content_type, body) in [
        ("application/json", json),
        ("application/proto", proto),
        ("application/grpc", framed),
        ("application/grpc-web+proto", framed),
        ("application/connect+proto", framed),
    ] {
        let mut req = format!(
            "OPTIONS /echo.Echo/Say HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\
             Access-Control-Request-Method: POST\r\nConnect-Protocol-Version: 1\r\n\
             Content-Type: {content_type}\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        req.extend_from_slice(body);
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(&req).await.unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        let raw = String::from_utf8_lossy(&raw);
        assert!(!raw.contains("anonymous"), "{content_type}: {raw}");
        let refused = if content_type.starts_with("application/grpc") {
            raw.contains("grpc-status: ")
        } else {
            raw.starts_with("HTTP/1.1 204")
        };
        assert!(refused, "{content_type}: {raw}");
    }
}
