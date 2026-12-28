use std::sync::LazyLock;

use goichi::Context;
use goichi::middleware::Logger;
use goichi::workers::Worker;
use serde_json::json;
use worker::{Env, HttpRequest, HttpResponse, event};

static APP: LazyLock<Worker> = LazyLock::new(|| {
    let mut app = crate::app();
    app.wrap(Logger::new());
    app.get("/worker/env", |c: Context| async move {
        let env = c.get::<Env>();
        let var = |name| env.and_then(|e| e.var(name).ok()).map(|v| v.to_string());
        c.json(&json!({
            "known": var("SECRET").as_deref() == Some("kept-from-clients"),
            "unknown": var("NONE").is_none(),
        }))
    })
    .get("/worker/d1", crate::d1::check)
    .get("/worker/d1/fails", crate::d1::fails)
    .get("/worker/panic", |_: Context| async {
        panic!("kept-from-clients")
    });
    app.into_worker()
});

#[event(start)]
fn start() {
    APP.warm();
}

#[event(fetch)]
async fn fetch(req: HttpRequest, env: Env, _: worker::Context) -> worker::Result<HttpResponse> {
    APP.fetch(req, env).await
}
