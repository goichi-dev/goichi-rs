mod common;

use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use common::start;
use goichi::App;
use goichi::middleware::{Claims, Jwt};
use rmcp::handler::server::tool::{Extension, ToolRouter};
use rmcp::{ServerHandler, tool, tool_handler, tool_router};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const SECRET: &str = "0123456789abcdef0123456789abcdef";

#[derive(Clone)]
struct Tools {
    #[allow(dead_code)]
    tool_router: ToolRouter<Self>,
}

#[tool_router]
impl Tools {
    fn new() -> Self {
        Self {
            tool_router: Self::tool_router(),
        }
    }

    #[tool(description = "Returns the caller's user name")]
    async fn whoami(&self, Extension(parts): Extension<http::request::Parts>) -> String {
        parts
            .extensions
            .get::<Claims>()
            .and_then(|c| c.subject())
            .unwrap_or("anonymous")
            .to_owned()
    }
}

#[tool_handler]
impl ServerHandler for Tools {}

struct Reply {
    status: u16,
    session: Option<String>,
    messages: Vec<Value>,
}

async fn post(addr: SocketAddr, host: &str, body: Value, headers: &[(&str, &str)]) -> Reply {
    request(addr, "POST", host, body, headers).await
}

async fn request(
    addr: SocketAddr,
    method: &str,
    host: &str,
    body: Value,
    headers: &[(&str, &str)],
) -> Reply {
    let body = body.to_string();
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!(
        "{method} /mcp HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(&body);
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await.unwrap();
    let (head, rest) = raw.split_once("\r\n\r\n").unwrap();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    let session = head
        .lines()
        .find_map(|l| l.strip_prefix("mcp-session-id: "))
        .map(str::to_owned);
    let messages = rest
        .lines()
        .filter_map(|l| l.strip_prefix("data:"))
        .chain(rest.lines().filter(|l| l.starts_with('{')))
        .filter_map(|l| serde_json::from_str(l.trim()).ok())
        .collect();
    Reply {
        status,
        session,
        messages,
    }
}

fn token() -> String {
    let exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 60;
    Jwt::new(SECRET)
        .sign(&json!({ "sub": "ichi", "exp": exp }))
        .unwrap()
}

async fn server() -> SocketAddr {
    let mut app = App::new();
    app.wrap(Jwt::new(SECRET));
    app.mcp("/mcp", Tools::new);
    start(app).await
}

fn initialize() -> Value {
    json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "test", "version": "0" }
        }
    })
}

#[tokio::test]
async fn tool_call_sees_claims_from_the_shared_jwt() {
    let addr = server().await;
    let host = format!("127.0.0.1:{}", addr.port());
    let bearer = format!("Bearer {}", token());
    let auth = [("authorization", bearer.as_str())];

    let init = post(addr, &host, initialize(), &auth).await;
    assert_eq!(init.status, 200, "{:?}", init.messages);
    let session = init.session.expect("session id");
    assert!(init.messages[0]["result"]["serverInfo"].is_object());

    let with_session = [
        ("authorization", bearer.as_str()),
        ("mcp-session-id", session.as_str()),
    ];
    let notified = post(
        addr,
        &host,
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        &with_session,
    )
    .await;
    assert_eq!(notified.status, 202);

    let call = post(
        addr,
        &host,
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": { "name": "whoami", "arguments": {} } }),
        &with_session,
    )
    .await;
    assert_eq!(call.status, 200);
    let text = call.messages[0]["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert_eq!(text, "ichi");
}

#[tokio::test]
async fn rejects_missing_token_and_foreign_host() {
    let addr = server().await;
    let host = format!("127.0.0.1:{}", addr.port());
    assert_eq!(post(addr, &host, initialize(), &[]).await.status, 401);

    let bearer = format!("Bearer {}", token());
    let foreign = post(
        addr,
        "evil.example",
        initialize(),
        &[("authorization", bearer.as_str())],
    )
    .await;
    assert_eq!(foreign.status, 403);
}

#[tokio::test]
async fn a_preflight_lookalike_never_reaches_mcp() {
    let addr = server().await;
    let host = format!("127.0.0.1:{}", addr.port());
    let bearer = format!("Bearer {}", token());
    let init = post(
        addr,
        &host,
        initialize(),
        &[("authorization", bearer.as_str())],
    )
    .await;
    let session = init.session.expect("session id");

    let ask = ("access-control-request-method", "POST");
    let opened = request(addr, "OPTIONS", &host, initialize(), &[ask]).await;
    assert_eq!((opened.status, opened.messages.len()), (204, 0));
    assert_eq!(opened.session, None);

    let call = json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": { "name": "whoami", "arguments": {} } });
    let with_session = [ask, ("mcp-session-id", session.as_str())];
    let called = request(addr, "OPTIONS", &host, call, &with_session).await;
    assert_eq!((called.status, called.messages.len()), (204, 0));
}
