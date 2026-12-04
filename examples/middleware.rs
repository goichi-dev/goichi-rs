use std::time::Instant;

use goichi::{App, Context, Error, Next, Response, Result};

#[derive(Clone)]
struct User(String);

async fn timing(c: Context, next: Next) -> Result<Response> {
    let start = Instant::now();
    let method = c.method().clone();
    let path = c.path().to_owned();
    let mut res = next.run(c).await;
    let took = start.elapsed().as_micros().to_string();
    res.headers_mut().insert("x-took-us", took.parse().unwrap());
    eprintln!("{method} {path} -> {}", res.status());
    Ok(res)
}

async fn api_key(mut c: Context, next: Next) -> Result<Response> {
    if c.route().is_some_and(|r| r.no_auth()) {
        return Ok(next.run(c).await);
    }
    let user = match c.header("x-api-key") {
        Some("secret") => User("ichi".into()),
        _ => return Err(Error::unauthorized()),
    };
    c.set(user);
    Ok(next.run(c).await)
}

async fn tag(c: Context, next: Next) -> Result<Response> {
    let mut res = next.run(c).await;
    res.headers_mut()
        .insert("x-route-middleware", "yes".parse().unwrap());
    Ok(res)
}

async fn me(c: Context) -> Result<Response> {
    let user = c.get::<User>().map(|u| u.0.clone()).unwrap_or_default();
    let pattern = c.route().map(|r| r.path().to_owned()).unwrap_or_default();
    c.json(&serde_json::json!({ "user": user, "route": pattern }))
}

async fn health(c: Context) -> Result<Response> {
    c.text("ok")
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let mut app = App::new();
    app.wrap(timing);

    let mut api = app.group("/api");
    api.wrap(api_key);
    api.get("/me", me).wrap(tag);
    api.get("/health", health).no_auth();
    api.group("/v2").get("/me", me);

    app.listen(":3000").await
}
