//! The server that the requests of `out` and the work of the Worker reach. It keeps what came.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use goichi::{App, Context, Cookie, Error, StatusCode};
use serde_json::{Value, json};

pub type Seen = Arc<Mutex<Vec<String>>>;

pub fn upstream(seen: Seen) -> App {
    let mut app = App::new();
    let v: Value = serde_json::from_str(include_str!("../../tests/jwt/vectors.json")).unwrap();
    let keys: Vec<Value> = v["jwks"].as_object().unwrap().values().cloned().collect();
    let fetched = Arc::new(AtomicUsize::new(0));
    let count = fetched.clone();
    app.get("/jwks.json", move |c: Context| {
        fetched.fetch_add(1, Ordering::Relaxed);
        let set = json!({ "keys": keys });
        async move { c.json(&set) }
    });
    app.get("/jwks-fetched", move |c: Context| {
        let n = count.load(Ordering::Relaxed);
        async move { c.json(&n) }
    });
    app.any("/echo", |mut c: Context| async move {
        let headers: Vec<Value> = [
            "accept",
            "authorization",
            "content-type",
            "content-length",
            "cookie",
            "user-agent",
            "x-in",
        ]
        .iter()
        .filter_map(|n| Some(json!([n, c.header(n)?])))
        .collect();
        let body = c.body().await?;
        c.json(&json!({
            "method": c.method().as_str(),
            "query": c.uri().query(),
            "headers": headers,
            "body": String::from_utf8_lossy(&body),
        }))
    });
    app.any("/to", |c: Context| async move {
        let code = c.query("code").and_then(|v| v.parse().ok()).unwrap_or(302);
        let to = c.query("to").unwrap_or_default();
        let status = StatusCode::from_u16(code).map_err(|e| Error::internal(e.to_string()))?;
        let mut res = c.status(status).text("moved")?;
        let to = to
            .parse()
            .map_err(|_| Error::bad_request("no header value"))?;
        res.headers_mut().insert("location", to);
        Ok(res)
    });
    app.get("/cookies", |c: Context| async move {
        let mut res = c.text("cookies")?;
        c.set_cookie(&mut res, &Cookie::new("a", "1"))?;
        c.set_cookie(&mut res, &Cookie::new("b", "2"))?;
        Ok(res)
    });
    app.get("/size/:n", |c: Context| async move {
        let n = c.param("n").and_then(|v| v.parse().ok()).unwrap_or(0);
        c.text("x".repeat(n))
    });
    app.get("/status/:code", |c: Context| async move {
        let code = c.param("code").and_then(|v| v.parse().ok()).unwrap_or(0);
        let status = StatusCode::from_u16(code).map_err(|e| Error::internal(e.to_string()))?;
        c.status(status).text("status")
    });
    app.get("/slow", |c: Context| async move {
        tokio::time::sleep(Duration::from_secs(3)).await;
        c.text("late")
    });
    let pushed = seen.clone();
    app.post("/push/:code", move |mut c: Context| {
        let seen = pushed.clone();
        async move {
            let body = c.body().await?;
            let headers: Vec<Option<&str>> = [
                "authorization",
                "ttl",
                "urgency",
                "topic",
                "content-encoding",
            ]
            .iter()
            .map(|n| c.header(n))
            .collect();
            let push = json!({ "headers": headers, "body": body.to_vec() });
            seen.lock().unwrap().push(format!("push {push}"));
            let code = c.param("code").and_then(|v| v.parse().ok()).unwrap_or(0);
            let status = StatusCode::from_u16(code).map_err(|e| Error::internal(e.to_string()))?;
            c.status(status).text("said")
        }
    });
    app.get("/note/:text", move |c: Context| {
        let seen = seen.clone();
        async move {
            seen.lock()
                .unwrap()
                .push(c.param("text").unwrap_or_default().to_owned());
            c.text("noted")
        }
    });
    app
}
