use std::sync::LazyLock;
use std::time::Duration;

use goichi::Context;
use goichi::httpclient::{Client, Config};
use goichi::middleware::Logger;
use goichi::workers::{self, RateLimiter, WebRequest, WebResponse, Worker};
use serde_json::json;
use worker::{Env, ScheduleContext, ScheduledEvent, event};

use crate::sleep;

pub async fn note(upstream: &str, text: &str) {
    let client = Client::new(Config {
        allow_networks: vec!["127.0.0.1/32".into()],
        ..Config::default()
    });
    if let Err(err) = client.get(&format!("{upstream}/note/{text}")).await {
        worker::console_error!("note: {err}");
    }
}

/// The last is a vector of RFC 7914.
async fn password(c: Context) -> goichi::Result<goichi::Response> {
    let hash = workers::pbkdf2(b"passwd", b"salt", 1).await?;
    let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    c.json(&json!([
        workers::verify_pbkdf2(b"passwd", b"salt", 1, &hash).await?,
        workers::verify_pbkdf2(b"passwd", b"salt", 1, &hash[..31]).await?,
        workers::verify_pbkdf2(b"passwd", b"salt", 1, b"").await?,
        workers::verify_pbkdf2(b"Passwd", b"salt", 1, &hash).await?,
        workers::verify_pbkdf2(b"passwd", b"Salt", 1, &hash).await?,
        workers::pbkdf2(b"passwd", b"salt", 0).await.is_err(),
        workers::pbkdf2(b"passwd", b"salt", 100_000).await.is_ok(),
        hex,
    ]))
}

static APP: LazyLock<Worker> = LazyLock::new(|| {
    let mut app = crate::app();
    app.wrap(Logger::new());
    let early = workers::env().var("SECRET").map(|v| v.to_string());
    let early = early.is_ok_and(|v| v == "kept-from-clients");
    app.get("/worker/env", move |c: Context| async move {
        let env = c.env()?;
        let var = |name| env.var(name).ok().map(|v| v.to_string());
        c.json(&json!({
            "known": var("SECRET").as_deref() == Some("kept-from-clients"),
            "unknown": var("NONE").is_none() && workers::env().var("NONE").is_err(),
            "early": early,
        }))
    })
    .get("/worker/d1", crate::d1::check)
    .get("/worker/d1/fails", crate::d1::fails)
    .get("/worker/panic", |_: Context| async {
        panic!("kept-from-clients")
    });
    app.get("/worker/later", |c: Context| async move {
        let upstream = c.env()?.var("UPSTREAM")?.to_string();
        let text = c.query("text").unwrap_or_default();
        c.wait_until(async move {
            sleep(Duration::from_millis(700)).await;
            note(&upstream, &text).await;
        });
        c.text("answered")
    })
    .get("/worker/limited", |c: Context| async move { c.text("ok") })
    .wrap(RateLimiter::new("LIMIT"));
    app.get(
        "/worker/limited/by",
        |c: Context| async move { c.text("ok") },
    )
    .wrap(
        RateLimiter::new("LIMIT")
            .key(|c| c.query("user").unwrap_or_default())
            .retry_after(Duration::from_millis(9500)),
    );
    app.get(
        "/worker/limited/none",
        |c: Context| async move { c.text("ok") },
    )
    .wrap(RateLimiter::new("NO_SUCH_BINDING"));
    crate::r2::routes(&mut app);
    crate::queue::routes(&mut app);
    crate::hub::routes(&mut app);
    app.wrap(|c: Context, next: goichi::Next| async move {
        if c.path().starts_with("/app/staff") && c.header("x-key") != Some("staff") {
            return Err(goichi::Error::new(goichi::StatusCode::UNAUTHORIZED, "no"));
        }
        Ok(next.run(c).await)
    });
    app.get("/worker/slow-keyset", crate::keys::slow_keyset);
    app.get("/worker/password", password)
        .any("/worker/files/*rest", |c: Context| {
            workers::assets(c, "ASSETS")
        })
        .get("/worker/files-of-nothing", |c: Context| {
            workers::assets(c, "NO_SUCH_BINDING")
        });
    app.not_found(|c: Context| async move {
        if c.path().starts_with("/app") {
            return workers::assets(c, "ASSETS").await;
        }
        c.text(format!("nothing at {}", c.path()))
    });
    app.into_worker()
});

#[event(start)]
fn start() {
    APP.warm();
}

#[event(fetch)]
async fn fetch(req: WebRequest, env: Env, ctx: worker::Context) -> worker::Result<WebResponse> {
    APP.fetch(req, env, ctx).await
}

#[event(scheduled)]
async fn scheduled(event: ScheduledEvent, env: Env, _: ScheduleContext) {
    let cron = event.cron().replace([' ', '/', '*'], "_");
    if let Ok(upstream) = env.var("UPSTREAM") {
        note(&upstream.to_string(), &format!("cron-{cron}")).await;
    }
}
