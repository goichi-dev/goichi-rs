use std::time::{SystemTime, UNIX_EPOCH};

use goichi::middleware::{Claims, Cors, Jwt, Logger, RequestId};
use goichi::{App, Context, Error, Response, Result};

const SECRET: &str = "change-me-to-32-or-more-random-bytes!";

async fn login(mut c: Context) -> Result<Response> {
    let body: serde_json::Value = c.bind_json().await?;
    let user = body["user"]
        .as_str()
        .ok_or_else(|| Error::bad_request("user is required"))?;
    let exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    let token = Jwt::new(SECRET).sign(&serde_json::json!({ "sub": user, "exp": exp }))?;
    c.json(&serde_json::json!({ "token": token }))
}

async fn me(c: Context) -> Result<Response> {
    let user = c
        .get::<Claims>()
        .and_then(Claims::subject)
        .unwrap_or_default();
    c.json(&serde_json::json!({ "user": user }))
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let mut app = App::new();
    app.wrap(RequestId::new())
        .wrap(Logger::new())
        .wrap(Cors::new().allow_origins(["http://localhost:5173"]))
        .wrap(Jwt::new(SECRET));

    app.post("/login", login).no_auth();
    app.get("/me", me);

    app.listen(":3000").await
}
