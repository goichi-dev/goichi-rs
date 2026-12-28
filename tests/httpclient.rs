mod common;

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use goichi::httpclient::{Client, Config, ErrorKind, Request};
use goichi::{App, Context, Method, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn local() -> Config {
    Config {
        allow_networks: vec!["127.0.0.1/32".into(), "::1/128".into()],
        ..Config::default()
    }
}

async fn upstream() -> SocketAddr {
    let mut app = App::new();
    app.get("/hello", |c: Context| async move {
        let ua = c.header("user-agent").unwrap_or_default().to_owned();
        let auth = c.header("authorization").unwrap_or_default().to_owned();
        let mut res = c.text(format!("ua={ua} auth={auth}"))?;
        res.headers_mut()
            .append("set-cookie", "a=1".parse().unwrap());
        res.headers_mut()
            .append("set-cookie", "b=2".parse().unwrap());
        Ok(res)
    });
    app.post("/echo", |mut c: Context| async move {
        let ct = c.header("content-type").unwrap_or_default().to_owned();
        let body = c.body().await?;
        c.text(format!("{ct} {}", String::from_utf8_lossy(&body)))
    });
    app.get("/to/*rest", |c: Context| async move {
        let rest = c.param("rest").unwrap_or_default();
        let mut res = c.status(StatusCode::FOUND).text("")?;
        res.headers_mut().insert(
            "location",
            match rest.strip_prefix("http:/") {
                Some(r) => format!("http://{}", r.trim_start_matches('/')),
                None => format!("/{}", rest.trim_start_matches('/')),
            }
            .parse()
            .unwrap(),
        );
        Ok(res)
    });
    app.post("/see-other", |c: Context| async move {
        let mut res = c.status(StatusCode::SEE_OTHER).text("")?;
        res.headers_mut()
            .insert("location", "/method".parse().unwrap());
        Ok(res)
    });
    app.get("/method", |c: Context| async move {
        let ct = c.header("content-type").unwrap_or_default().to_owned();
        c.text(format!("{} ct={ct}", c.method()))
    });
    app.any("/length", |c: Context| async move {
        c.text(c.header("content-length").unwrap_or("none"))
    });
    app.get("/loop", |c: Context| async move {
        let mut res = c.status(StatusCode::FOUND).text("")?;
        res.headers_mut()
            .insert("location", "/loop".parse().unwrap());
        Ok(res)
    });
    app.get("/big", |c: Context| async move { c.text("x".repeat(2048)) });
    app.get("/slow", |c: Context| async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        c.text("late")
    });
    common::start(app).await
}

async fn raw_upstream(answer: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let _ = stream.write_all(answer).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn refuses_loopback_by_default() {
    let addr = upstream().await;
    let client = Client::new(Config::default());
    for url in [
        format!("http://{addr}/hello"),
        format!("http://localhost:{}/hello", addr.port()),
    ] {
        let err = client.get(&url).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Forbidden, "{url}: {err}");
        assert!(!err.to_string().contains("/hello"), "{err}");
    }
}

#[tokio::test]
async fn reaches_allowed_networks() {
    let addr = upstream().await;
    let client = Client::new(local());
    let res = client.get(&format!("http://{addr}/hello")).await.unwrap();
    assert!(res.ok());
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.body, "ua=goichi auth=");
    assert_eq!(res.header("set-cookie"), Some("a=1"));
    assert_eq!(res.header_values("set-cookie"), ["a=1", "b=2"]);

    let res = client
        .send(Request::get(format!("http://{addr}/hello")).header("User-Agent", "mine"))
        .await
        .unwrap();
    assert_eq!(res.body, "ua=mine auth=");

    let res = client
        .post_json(&format!("http://{addr}/echo"), &serde_json::json!({"a": 1}))
        .await
        .unwrap();
    assert_eq!(res.body, r#"application/json {"a":1}"#);
}

#[tokio::test]
async fn allow_hosts_limits_names() {
    let addr = upstream().await;
    let client = Client::new(Config {
        allow_hosts: vec!["localhost".into()],
        ..local()
    });
    let err = client
        .get(&format!("http://{addr}/hello"))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Forbidden);
    assert!(err.to_string().contains("allow_hosts"), "{err}");
    let res = client
        .get(&format!("http://localhost:{}/hello", addr.port()))
        .await
        .unwrap();
    assert!(res.ok());
}

#[tokio::test]
async fn redirects() {
    let addr = upstream().await;
    let port = addr.port();
    let url = |to: &str| format!("http://{addr}/to/{to}");

    let res = Client::new(local()).get(&url("/hello")).await.unwrap();
    assert_eq!(res.status, StatusCode::FOUND);

    let client = Client::new(Config {
        max_redirects: 3,
        ..local()
    });
    let same = client
        .send(Request::get(url("/hello")).header("Authorization", "Bearer t"))
        .await
        .unwrap();
    assert_eq!(same.body, "ua=goichi auth=Bearer t");

    let other = client
        .send(
            Request::get(url(&format!("http://localhost:{port}/hello")))
                .header("Authorization", "Bearer t"),
        )
        .await
        .unwrap();
    assert_eq!(other.body, "ua=goichi auth=");

    let err = client
        .get(&format!("http://{addr}/loop"))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Redirect);
    assert!(err.to_string().contains("more than 3"), "{err}");

    let res = client
        .send(
            Request::post(format!("http://{addr}/see-other"))
                .header("Content-Type", "text/plain")
                .body("data"),
        )
        .await
        .unwrap();
    assert_eq!(res.body, "GET ct=");

    let only_v4 = Client::new(Config {
        max_redirects: 3,
        allow_networks: vec!["127.0.0.1/32".into()],
        ..Config::default()
    });
    let err = only_v4
        .get(&url(&format!("http://[::1]:{port}/hello")))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Forbidden, "{err}");
}

#[tokio::test]
async fn limits_the_answer() {
    let addr = upstream().await;
    let client = Client::new(Config {
        max_response_size: 1024,
        ..local()
    });
    let err = client.get(&format!("http://{addr}/big")).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::TooLarge);

    static UNTIL_CLOSE: &[u8] = &[b'x'; 4096];
    let mut answer = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
    answer.extend_from_slice(UNTIL_CLOSE);
    let answer: &'static [u8] = answer.leak();
    let raw = raw_upstream(answer).await;
    let err = client.get(&format!("http://{raw}/")).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::TooLarge);

    let fits = Client::new(local());
    let res = fits.get(&format!("http://{raw}/")).await.unwrap();
    assert_eq!(res.body.len(), 4096);
}

#[tokio::test]
async fn times_out() {
    let addr = upstream().await;
    let client = Client::new(Config {
        timeout: Duration::from_millis(100),
        ..local()
    });
    let err = client
        .get(&format!("http://{addr}/slow"))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Timeout);
}

#[tokio::test]
async fn caps_requests_per_host() {
    let addr = upstream().await;
    let client = Client::new(Config {
        max_conns_per_host: 1,
        ..local()
    });
    let url = format!("http://{addr}/slow");
    let start = Instant::now();
    let (a, b) = tokio::join!(client.get(&url), client.get(&url));
    assert!(a.unwrap().ok() && b.unwrap().ok());
    assert!(
        start.elapsed() >= Duration::from_millis(600),
        "{:?}",
        start.elapsed()
    );

    let free = Client::new(local());
    let start = Instant::now();
    let (a, b) = tokio::join!(free.get(&url), free.get(&url));
    assert!(a.unwrap().ok() && b.unwrap().ok());
    assert!(
        start.elapsed() < Duration::from_millis(550),
        "{:?}",
        start.elapsed()
    );
}

#[cfg(not(feature = "httpclient-tls"))]
#[tokio::test]
async fn https_needs_the_feature() {
    let err = Client::new(Config::default())
        .get("https://example.com/")
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Invalid);
}

#[tokio::test]
async fn an_empty_post_says_so() {
    let addr = upstream().await;
    let client = Client::new(local());
    for (method, want) in [
        (Method::POST, "0"),
        (Method::PUT, "0"),
        (Method::PATCH, "0"),
        (Method::GET, "none"),
        (Method::DELETE, "none"),
    ] {
        let req = Request::new(method.clone(), format!("http://{addr}/length"));
        let res = client.send(req).await.unwrap();
        assert_eq!(res.body, want, "{method}");
    }
}
