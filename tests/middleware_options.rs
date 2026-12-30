mod common;

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use common::{send, start};
use goichi::middleware::{
    Claims, Compress, Cors, ETag, Favicon, Jwt, LogRecord, Logger, RequestId,
};
use goichi::{App, Body, Config, Context, Error, StatusCode};

const SECRET: &str = "0123456789abcdef0123456789abcdef";

#[tokio::test]
async fn etag_saves_the_transfer() {
    let mut app = App::new();
    app.wrap(Compress::new()).wrap(ETag::new());
    app.get(
        "/data",
        |c: Context| async move { c.text("data ".repeat(500)) },
    )
    .post("/data", |c: Context| async move { c.text("stored") });
    app.get("/own", |c: Context| async move {
        let mut res = c.text("x")?;
        res.headers_mut().insert("etag", "\"v7\"".parse().unwrap());
        Ok(res)
    });
    app.get("/missing", |c: Context| async move {
        c.status(StatusCode::NOT_FOUND).text("none")
    });
    app.get("/stream", |c: Context| async move {
        let body = http_body_util::StreamBody::new(futures_util::stream::iter([Ok::<
            _,
            std::convert::Infallible,
        >(
            http_body::Frame::data(bytes::Bytes::from_static(b"s")),
        )]));
        c.status(StatusCode::OK).body("text/plain", Body::new(body))
    });
    let addr = start(app).await;

    let first = send(addr, "GET", "/data", &[]).await;
    let tag = first.header("etag").unwrap().to_owned();
    assert!(tag.starts_with("W/\"1xg-"), "{tag}");
    assert_eq!(first.body.len(), 2500);
    let head = send(addr, "HEAD", "/data", &[]).await;
    assert_eq!(head.header("etag"), Some(tag.as_str()));
    let small = send(addr, "GET", "/missing", &[]).await;
    assert_eq!((small.status, small.header("etag")), (404, None));
    assert_eq!(send(addr, "GET", "/stream", &[]).await.header("etag"), None);
    assert_eq!(send(addr, "POST", "/data", &[]).await.header("etag"), None);

    let strong = tag.trim_start_matches("W/").to_owned();
    let listed = format!("\"a\", {tag} , \"b\"");
    for held in [tag.as_str(), &strong, &listed, "*"] {
        for method in ["GET", "HEAD"] {
            let res = send(addr, method, "/data", &[("if-none-match", held)]).await;
            assert_eq!((res.status, res.body.as_str()), (304, ""), "{held}");
            assert_eq!(res.header("etag"), Some(tag.as_str()));
        }
    }
    for held in ["\"other\"", "", "W/", &strong[..strong.len() - 1]] {
        let res = send(addr, "GET", "/data", &[("if-none-match", held)]).await;
        assert_eq!(res.status, 200, "{held}");
    }
    let two = [("if-none-match", "\"a\""), ("if-none-match", "\"v7\"")];
    assert_eq!(send(addr, "GET", "/own", &two).await.status, 304);
    let post = send(addr, "POST", "/data", &[("if-none-match", "*")]).await;
    assert_eq!((post.status, post.body.as_str()), (200, "stored"));
}

#[tokio::test]
async fn favicon_answers_before_jwt() {
    let mut app = App::new();
    app.wrap(Favicon::new()).wrap(Jwt::new(SECRET));
    app.post("/favicon.ico", |c: Context| async move { c.text("posted") });
    let addr = start(app).await;
    let res = send(addr, "GET", "/favicon.ico", &[]).await;
    assert_eq!(
        (res.status, res.header("content-type")),
        (200, Some("image/svg+xml"))
    );
    assert!(res.body.starts_with("<svg"));
    assert_eq!(send(addr, "POST", "/favicon.ico", &[]).await.status, 401);
    assert_eq!(send(addr, "GET", "/favicon.ico/x", &[]).await.status, 401);
}

#[tokio::test]
async fn cors_asks_the_function() {
    let asked = Arc::new(Mutex::new(Vec::new()));
    let seen = asked.clone();
    let mut app = App::new();
    app.wrap(
        Cors::new()
            .allow_origins(["https://listed.test"])
            .allow_origin_fn(move |o| {
                seen.lock().unwrap().push(o.to_owned());
                o == "null" || o.ends_with(".app.test")
            })
            .expose_headers(["Content-Disposition", "X-Total"])
            .allow_credentials(true),
    );
    app.get("/", |c: Context| async move { c.text("ok") });
    let addr = start(app).await;
    for (origin, allowed) in [
        ("https://listed.test", true),
        ("https://a.app.test", true),
        ("https://evil.test", false),
        ("null", false),
    ] {
        let res = send(addr, "GET", "/", &[("origin", origin)]).await;
        let want = allowed.then_some(origin);
        assert_eq!(res.header("access-control-allow-origin"), want, "{origin}");
        assert_eq!(
            res.header("access-control-expose-headers"),
            allowed.then_some("Content-Disposition, X-Total")
        );
        assert_eq!(res.header("vary"), Some("Origin"));
        let ask = [("origin", origin), ("access-control-request-method", "PUT")];
        let res = send(addr, "OPTIONS", "/", &ask).await;
        assert_eq!(res.header("access-control-allow-origin"), want, "{origin}");
    }
    let asked = asked.lock().unwrap();
    assert!(!asked.iter().any(|o| o == "null" || o.contains("listed")));
}

#[test]
#[should_panic(expected = "allow_credentials cannot be combined")]
fn cors_refuses_null_with_credentials() {
    Cors::new().allow_origins(["null"]).allow_credentials(true);
}

#[tokio::test]
async fn logger_hands_over_records() {
    let log: Arc<Mutex<Vec<LogRecord>>> = Arc::default();
    let sink = log.clone();
    let mut app = App::new();
    app.wrap(RequestId::new()).wrap(
        Logger::new()
            .skip_paths(["/healthz"])
            .skip(|c| c.header("x-probe").is_some())
            .to(move |r| sink.lock().unwrap().push(r.clone())),
    );
    app.get("/users/:id", |c: Context| async move { c.text("ok") });
    app.get("/healthz", |c: Context| async move { c.text("ok") });
    app.get("/fails", |_: Context| async { Err(Error::internal("x")) });
    app.get("/panics", |_: Context| async { panic!("x") });
    let addr = start(app).await;
    send(addr, "GET", "/users/7?token=secret", &[]).await;
    send(addr, "GET", "/healthz", &[]).await;
    send(addr, "GET", "/users/8", &[("x-probe", "1")]).await;
    send(addr, "GET", "/fails", &[]).await;
    send(addr, "GET", "/panics", &[]).await;
    send(addr, "GET", "/none", &[]).await;
    let log = log.lock().unwrap();
    let got: Vec<_> = log
        .iter()
        .map(|r| (r.path.as_str(), r.route.as_deref(), r.status.as_u16()))
        .collect();
    assert_eq!(
        got,
        [
            ("/users/7", Some("/users/:id"), 200),
            ("/fails", Some("/fails"), 500),
            ("/panics", Some("/panics"), 500),
            ("/none", None, 404),
        ]
    );
    assert!(log.iter().all(|r| r.request_id.is_some()));
    assert!(log[0].ip.unwrap().is_loopback());
}

#[tokio::test]
async fn jwt_reads_a_header_or_a_cookie() {
    let exp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let claims = serde_json::json!({ "sub": "ichi", "exp": exp.as_secs() + 60 });
    let token = Jwt::new(SECRET).sign(&claims).unwrap();
    let whoami = |c: Context| async move {
        let sub = c.get::<Claims>().and_then(|c| c.subject()).unwrap_or("");
        c.text(sub.to_owned())
    };
    let mut app = App::new();
    app.get("/header", whoami)
        .wrap(Jwt::new(SECRET).header("X-Token"));
    app.get("/cookie", whoami)
        .wrap(Jwt::new(SECRET).cookie("session"));
    app.get("/plain", whoami).wrap(Jwt::new(SECRET));
    let addr = start(app).await;
    let bearer = format!("Bearer {token}");
    let cookie = format!("a=1; session={token}");
    let forged = format!("session={token}x");
    for (path, name, value, want) in [
        ("/header", "x-token", &token, 200),
        ("/header", "x-token", &bearer, 200),
        ("/header", "authorization", &bearer, 401),
        ("/cookie", "cookie", &cookie, 200),
        ("/cookie", "cookie", &forged, 401),
        ("/cookie", "authorization", &bearer, 200),
        ("/plain", "cookie", &cookie, 401),
        ("/plain", "authorization", &token, 401),
    ] {
        let res = send(addr, "GET", path, &[(name, value)]).await;
        assert_eq!(res.status, want, "{path} {name}: {}", res.body);
        assert_eq!(res.body == "ichi", want == 200);
    }
    let both = [
        ("authorization", "Bearer nope"),
        ("cookie", cookie.as_str()),
    ];
    assert_eq!(send(addr, "GET", "/cookie", &both).await.status, 401);
}

#[tokio::test]
async fn health_check_needs_no_token() {
    let mut app = App::new();
    app.wrap(Jwt::new(SECRET)).health_check("/healthz");
    let addr = start(app).await;
    let res = send(addr, "GET", "/healthz", &[]).await;
    assert_eq!((res.status, res.body.as_str()), (200, "OK"));
    assert_eq!(send(addr, "HEAD", "/healthz", &[]).await.status, 200);
    for (method, path) in [("POST", "/healthz"), ("GET", "/healthz/x"), ("GET", "/")] {
        let res = send(addr, method, path, &[]).await;
        assert_eq!(res.status, 401, "{method} {path}");
    }
}

#[tokio::test]
async fn security_headers_can_be_left_out() {
    for on in [true, false] {
        let mut app = App::with_config(Config {
            security_headers: on,
            ..Config::default()
        });
        app.get("/", |c: Context| async move { c.text("ok") });
        let addr = start(app).await;
        for path in ["/", "/none"] {
            let res = send(addr, "GET", path, &[]).await;
            for name in [
                "x-content-type-options",
                "x-frame-options",
                "referrer-policy",
                "x-xss-protection",
            ] {
                assert_eq!(res.header(name).is_some(), on, "{path} {name}");
            }
        }
    }
}

#[tokio::test]
async fn cors_asks_only_about_what_is_written_as_an_origin() {
    let mut app = App::new();
    app.wrap(Cors::new().allow_origin_fn(|_| true));
    app.get("/", |c: Context| async move { c.text("ok") });
    let addr = start(app).await;
    for (origin, asked) in [
        ("https://app.example.com", true),
        ("http://localhost:5173", true),
        ("HTTPS://A.TEST", true),
        ("http://[::1]:8080", true),
        ("http://[::ffff:1.2.3.4]", true),
        ("capacitor://localhost", true),
        ("chrome-extension://abcdef", true),
        ("https://my_app.test", true),
        ("null", false),
        ("foo", false),
        ("https://", false),
        ("://a.test", false),
        ("1x://a.test", false),
        ("https://a.test/", false),
        ("https://a.test/x", false),
        ("https://u@a.test", false),
        ("https://a.test'.evil.test", false),
        ("https://a.test`.evil.test", false),
        ("https://a.test{.evil.test", false),
        ("https://a.test%60.evil.test", false),
        ("https://a.test https://b.test", false),
        ("https://a.test:", false),
        ("https://a.test:x", false),
        ("https://a.test:123456", false),
        ("https://a.test:1:2", false),
        ("http://[::1", false),
        ("http://[]", false),
        ("http://[::1]x", false),
        ("http://[::1]:", false),
        ("https://\u{e01}.test", false),
    ] {
        let res = send(addr, "GET", "/", &[("origin", origin)]).await;
        let want = asked.then_some(origin);
        assert_eq!(res.header("access-control-allow-origin"), want, "{origin}");
    }
    let long = format!("https://{}.test", "a".repeat(320));
    let res = send(addr, "GET", "/", &[("origin", &long)]).await;
    assert_eq!(res.header("access-control-allow-origin"), None);
}
