//! Requests to another server, the same from a port and from a Worker.

use std::time::Duration;

use goichi::httpclient::{Client, Config, Request};
use goichi::{Context, Method, Response, Result};
use serde_json::json;

/// Sends what the query says and answers with what came of it.
pub async fn out(mut c: Context) -> Result<Response> {
    let mut config = Config {
        timeout: Duration::from_secs(1),
        max_response_size: 1000,
        ..Config::default()
    };
    match c.query("who").as_deref() {
        Some("public") => {}
        Some("one-host") => {
            config.allow_networks = vec!["127.0.0.0/8".into()];
            config.allow_hosts = vec!["localhost".into()];
        }
        _ => {
            config.allow_networks = vec!["127.0.0.0/8".into()];
            config.max_redirects = 2;
        }
    }
    let method = c.query("method").unwrap_or_else(|| "GET".into());
    let method = Method::from_bytes(method.as_bytes()).unwrap_or(Method::GET);
    let mut req = Request::new(method, c.query("to").unwrap_or_default());
    for header in c.query("headers").unwrap_or_default().split('|') {
        if let Some((name, value)) = header.split_once('=') {
            req = req.header(name, value);
        }
    }
    if c.method() == Method::POST {
        req = req.body(c.body().await?);
    }
    match Client::new(config).send(req).await {
        Ok(res) => c.json(&json!({
            "status": res.status.as_u16(),
            "location": res.header("location"),
            "cookies": res.header_values("set-cookie"),
            "size": res.body.len(),
            "body": String::from_utf8_lossy(&res.body),
        })),
        Err(err) => c.json(&json!({ "error": format!("{:?}", err.kind()) })),
    }
}
