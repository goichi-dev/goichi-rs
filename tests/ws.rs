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
