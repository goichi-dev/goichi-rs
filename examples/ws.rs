use std::time::{SystemTime, UNIX_EPOCH};

use goichi::middleware::{Claims, Jwt, Logger};
use goichi::ws::{Message, WebSocket};
use goichi::{App, Context, Response, Result};

const SECRET: &str = "change-me-to-32-or-more-random-bytes!";

async fn token(c: Context) -> Result<Response> {
    let exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    let token = Jwt::new(SECRET).sign(&serde_json::json!({ "sub": "ichi", "exp": exp }))?;
    c.text(token)
}

async fn echo(c: Context, mut ws: WebSocket) {
    let user = c
        .get::<Claims>()
        .and_then(Claims::subject)
        .unwrap_or_default()
        .to_owned();
    if ws.send(format!("welcome, {user}")).await.is_err() {
        return;
    }
    while let Some(Ok(message)) = ws.recv().await {
        if let Message::Text(text) = message
            && ws.send(format!("{user}: {text}")).await.is_err()
        {
            return;
        }
    }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let mut app = App::new();
    app.wrap(Logger::new())
        .wrap(Jwt::new(SECRET).query_param("token"));

    app.get("/token", token).no_auth();
    app.ws("/echo", echo);

    app.listen(":3000").await
}
