#![allow(dead_code)]

use bytes::Bytes;
use goichi::App;
use goichi::http::{Request, Response};
use http_body_util::Full;
use redis::aio::ConnectionManager;

pub struct Redis {
    pub client: redis::Client,
    pub conn: ConnectionManager,
    pub prefix: String,
}

pub async fn redis() -> Option<Redis> {
    let Ok(url) = std::env::var("GOICHI_REDIS_URL") else {
        eprintln!("skipped: set GOICHI_REDIS_URL to run the Redis tests");
        return None;
    };
    let client = redis::Client::open(url).expect("GOICHI_REDIS_URL is not a Redis URL");
    let conn = ConnectionManager::new(client.clone())
        .await
        .expect("GOICHI_REDIS_URL is set but Redis did not answer");
    let mut id = [0u8; 8];
    getrandom::fill(&mut id).unwrap();
    let prefix = id.iter().map(|b| format!("{b:02x}")).collect::<String>();
    Some(Redis {
        client,
        conn,
        prefix: format!("test:{prefix}:"),
    })
}

impl Redis {
    pub async fn get(&self, key: &str) -> Option<Vec<u8>> {
        redis::cmd("GET")
            .arg(key)
            .query_async(&mut self.conn.clone())
            .await
            .unwrap()
    }

    pub async fn pttl(&self, key: &str) -> i64 {
        redis::cmd("PTTL")
            .arg(key)
            .query_async(&mut self.conn.clone())
            .await
            .unwrap()
    }

    pub async fn keys(&self) -> Vec<String> {
        let mut keys: Vec<String> = redis::cmd("KEYS")
            .arg(format!("{}*", self.prefix))
            .query_async(&mut self.conn.clone())
            .await
            .unwrap();
        keys.sort();
        keys
    }

    pub async fn cleanup(&self) {
        for key in self.keys().await {
            let _: () = redis::cmd("DEL")
                .arg(key)
                .query_async(&mut self.conn.clone())
                .await
                .unwrap();
        }
    }
}

pub fn req(method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> Request<Full<Bytes>> {
    let mut req = Request::builder().method(method).uri(path);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    req.body(Full::new(Bytes::copy_from_slice(body.as_bytes())))
        .unwrap()
}

pub async fn send(
    app: &mut App,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> Response<Bytes> {
    app.test(req(method, path, headers, body)).await.unwrap()
}

pub fn text(res: &Response<Bytes>) -> String {
    String::from_utf8_lossy(res.body()).into_owned()
}

pub fn header<'a>(res: &'a Response<Bytes>, name: &str) -> Option<&'a str> {
    res.headers().get(name).and_then(|v| v.to_str().ok())
}
