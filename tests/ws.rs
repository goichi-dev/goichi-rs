mod common;

use std::time::{SystemTime, UNIX_EPOCH};

use common::{send, start};
use futures_util::{SinkExt, StreamExt};
use goichi::middleware::{Claims, Jwt};
use goichi::ws::{Message, WebSocket};
use goichi::{App, Context};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Error as WsError;

const SECRET: &str = "0123456789abcdef0123456789abcdef";

async fn echo(c: Context, mut ws: WebSocket) {
    let user = c
        .get::<Claims>()
        .and_then(|c| c.subject())
        .unwrap_or("anonymous")
        .to_owned();
    let room = c.param("room").unwrap_or_default();
    ws.send(format!("hello {user} in {room}")).await.unwrap();
    while let Some(Ok(msg)) = ws.recv().await {
        match msg {
            Message::Text(text) => ws.send(format!("echo: {text}")).await.unwrap(),
            Message::Close(_) => break,
            _ => {}
        }
    }
}

fn app() -> App {
    let mut app = App::new();
    app.wrap(Jwt::new(SECRET).query_param("token"));
    app.ws("/rooms/:room", echo);
    app.ws("/open", echo).no_auth();
    app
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

#[tokio::test]
async fn upgrades_through_middleware_and_echoes() {
    let addr = start(app()).await;
    let url = format!("ws://{addr}/rooms/lobby?token={}", token());
    let (mut socket, res) = connect_async(url).await.unwrap();
    assert_eq!(res.status(), 101);

    let first = socket.next().await.unwrap().unwrap();
    assert_eq!(first.into_text().unwrap(), "hello ichi in lobby");
    socket.send(Message::text("ping")).await.unwrap();
    let reply = socket.next().await.unwrap().unwrap();
    assert_eq!(reply.into_text().unwrap(), "echo: ping");
    socket.close(None).await.unwrap();
}

#[tokio::test]
async fn rejects_upgrade_without_token() {
    let addr = start(app()).await;
    match connect_async(format!("ws://{addr}/rooms/lobby")).await {
        Err(WsError::Http(res)) => assert_eq!(res.status(), 401),
        other => panic!("expected 401, got {other:?}"),
    }
    match connect_async(format!("ws://{addr}/rooms/lobby?token=forged")).await {
        Err(WsError::Http(res)) => assert_eq!(res.status(), 401),
        other => panic!("expected 401, got {other:?}"),
    }
}

#[tokio::test]
async fn no_auth_socket_and_plain_get() {
    let addr = start(app()).await;
    let (mut socket, _) = connect_async(format!("ws://{addr}/open")).await.unwrap();
    let first = socket.next().await.unwrap().unwrap();
    assert_eq!(first.into_text().unwrap(), "hello anonymous in ");

    let res = send(addr, "GET", "/open", &[]).await;
    assert_eq!(res.status, 426);
    assert_eq!(res.header("upgrade"), Some("websocket"));
}

async fn upgrade(addr: std::net::SocketAddr, path: &str, origins: &[&str]) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: app.test:8080\r\nConnection: Upgrade\r\n\
         Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
    );
    for o in origins {
        req.push_str(&format!("Origin: {o}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut head = [0; 12];
    stream.read_exact(&mut head).await.unwrap();
    std::str::from_utf8(&head[9..]).unwrap().parse().unwrap()
}

#[tokio::test]
async fn pages_of_other_sites_are_refused() {
    let mut app = App::new();
    app.ws("/own", echo);
    app.ws("/listed", echo)
        .ws_origins(["https://a.test", "https://b.test"]);
    app.group("/g").ws("/any", echo).ws_origins(["*"]);
    app.ws("/none", echo).ws_origins(Vec::<String>::new());
    let addr = start(app).await;

    for (path, origins, want) in [
        ("/own", &[][..], 101),
        ("/own", &["http://app.test:8080"], 101),
        ("/own", &["https://APP.test:8080"], 101),
        ("/own", &["https://evil.test"], 403),
        ("/own", &["https://app.test:8080.evil.test"], 403),
        ("/own", &["https://evil.test/app.test:8080"], 403),
        ("/own", &["https://app.test:8080@evil.test"], 403),
        ("/own", &["http://app.test"], 403),
        ("/own", &["null"], 403),
        ("/own", &[""], 403),
        ("/own", &["app.test:8080"], 403),
        ("/own", &["http://app.test:8080", "https://evil.test"], 403),
        ("/listed", &["https://a.test"], 101),
        ("/listed", &["https://B.test"], 101),
        ("/listed", &["http://a.test"], 403),
        ("/listed", &["http://app.test:8080"], 403),
        ("/listed", &[], 101),
        ("/g/any", &["https://evil.test"], 101),
        ("/g/any", &["null"], 101),
        ("/none", &["https://evil.test"], 403),
        ("/none", &["http://app.test:8080"], 101),
    ] {
        assert_eq!(
            upgrade(addr, path, origins).await,
            want,
            "{path} {origins:?}"
        );
    }
}
