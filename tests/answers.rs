//! The app's own answers to unknown paths, wrong methods and errors.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::{send, start};
use goichi::middleware::{
    AllowedHosts, BasicAuth, BasicUser, Cache, Compress, Cors, Csrf, Jwt, KeyAuth, RateLimit,
    Timeout,
};
use goichi::{
    App, Config, Context, Error, Next, Reply, Response, Result, StatusCode, TrustedProxies,
};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SECRET: &str = "0123456789abcdef0123456789abcdef";

fn own(err: &Error, reply: Reply) -> Result<Response> {
    reply.json(&json!({ "own": err.client_message() }))
}

fn routes(app: &mut App) {
    app.get("/ok", |c: Context| async move { c.text("ok") })
        .get("/fails", |_: Context| async {
            Err::<Response, _>(Error::internal("secret-table"))
        })
        .get("/taken", |_: Context| async {
            Err::<Response, _>(Error::new(StatusCode::CONFLICT, "TAKEN"))
        })
        .get("/panics", |_: Context| async { panic!("secret-table") })
        .get("/mine", |c: Context| async move {
            c.status(StatusCode::CONFLICT).text("mine")
        });
}

async fn app(change: impl FnOnce(&mut App)) -> std::net::SocketAddr {
    let mut app = App::new();
    routes(&mut app);
    change(&mut app);
    start(app).await
}

#[tokio::test]
async fn unknown_paths_and_methods_get_the_apps_answer() {
    let addr = app(|app| {
        app.not_found(|c: Context| async move {
            match c.path() {
                "/moved" => c.redirect("/ok", StatusCode::FOUND),
                "/fails" => unreachable!(),
                "/broken" => Err(Error::internal("secret-table")),
                path => c.text(format!("nothing at {path}")),
            }
        })
        .method_not_allowed(|c: Context| async move { c.text(format!("no {}", c.method())) });
    })
    .await;

    let r = send(addr, "GET", "/none", &[]).await;
    assert_eq!((r.status, r.body.as_str()), (404, "nothing at /none"));
    assert_eq!(r.header("x-content-type-options"), Some("nosniff"));
    let r = send(addr, "HEAD", "/none", &[]).await;
    assert_eq!((r.status, r.body.as_str()), (404, ""));
    assert_eq!(send(addr, "GET", "/moved", &[]).await.status, 302);
    let r = send(addr, "GET", "/broken", &[]).await;
    assert_eq!(r.status, 500);
    assert!(!r.body.contains("secret"));

    let r = send(addr, "DELETE", "/ok", &[]).await;
    assert_eq!((r.status, r.body.as_str()), (405, "no DELETE"));
    assert_eq!(r.header("allow"), Some("GET, HEAD, OPTIONS"));
    let r = send(addr, "OPTIONS", "/ok", &[]).await;
    assert_eq!((r.status, r.body.as_str()), (204, ""));
    assert_eq!(r.header("allow"), Some("GET, HEAD, OPTIONS"));
}

#[tokio::test]
async fn a_stranger_does_not_reach_the_answer_for_unknown_paths() {
    let ran = Arc::new(AtomicUsize::new(0));
    let count = ran.clone();
    let addr = app(|app| {
        app.wrap(Jwt::new(SECRET)).not_found(move |c: Context| {
            count.fetch_add(1, Ordering::SeqCst);
            async move { c.text("nothing") }
        });
    })
    .await;
    assert_eq!(send(addr, "GET", "/none", &[]).await.status, 401);
    let preflight = [("Access-Control-Request-Method", "GET")];
    let mut answers = Vec::new();
    for path in ["/none", "/ok", "/"] {
        let r = send(addr, "OPTIONS", path, &preflight).await;
        assert_eq!((r.status, r.body.as_str()), (204, ""), "{path}");
        answers.push(r.header("allow").map(str::to_owned));
    }
    assert_eq!(answers, [None, None, None]);
    assert_eq!(ran.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_failure_the_app_answers_with_200_is_not_kept() {
    let ran = Arc::new(AtomicUsize::new(0));
    let count = ran.clone();
    let mut app = App::new();
    app.wrap(Cache::new());
    app.on_error(|err: &Error, reply: Reply| {
        let mut res = reply.json(&json!({ "ok": false, "why": err.client_message() }))?;
        *res.status_mut() = StatusCode::OK;
        Ok(res)
    });
    app.get("/report", move |c: Context| {
        let first = count.fetch_add(1, Ordering::SeqCst) == 0;
        async move {
            if first {
                return Err(Error::internal("the database is away"));
            }
            c.text("good")
        }
    });
    let addr = start(app).await;
    let r = send(addr, "GET", "/report", &[]).await;
    assert_eq!(r.status, 200);
    assert!(r.body.contains("\"ok\":false"), "{}", r.body);
    for _ in 0..2 {
        assert_eq!(send(addr, "GET", "/report", &[]).await.body, "good");
    }
    assert_eq!(ran.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn every_error_gets_the_apps_answer() {
    let addr = app(|app| {
        app.on_error(own);
    })
    .await;
    for (method, path, status, message) in [
        ("GET", "/none", 404, "not found"),
        ("DELETE", "/ok", 405, "method not allowed"),
        ("GET", "/fails", 500, "internal server error"),
        ("GET", "/taken", 409, "TAKEN"),
        ("GET", "/panics", 500, "internal server error"),
    ] {
        let r = send(addr, method, path, &[]).await;
        assert_eq!(r.status, status, "{path}");
        assert_eq!(r.body, json!({ "own": message }).to_string(), "{path}");
        assert_eq!(r.header("content-type"), Some("application/json"));
        let length = r.body.len().to_string();
        assert_eq!(r.header("content-length"), Some(length.as_str()));
        assert_eq!(r.header("allow").is_some(), status == 405);
    }
    let r = send(addr, "GET", "/mine", &[]).await;
    assert_eq!((r.status, r.body.as_str()), (409, "mine"));
    let r = send(addr, "GET", "/ok", &[]).await;
    assert_eq!((r.status, r.body.as_str()), (200, "ok"));
    let two_hosts = send(addr, "GET", "/ok", &[("Host", "other")]).await;
    assert_eq!(two_hosts.status, 400);
    assert_eq!(two_hosts.body, r#"{"own":"malformed request"}"#);

    let grpc = [("Content-Type", "application/grpc")];
    let r = send(addr, "POST", "/none", &grpc).await;
    assert_eq!((r.header("grpc-status"), r.body.as_str()), (Some("12"), ""));
}

#[tokio::test]
async fn what_middleware_refuses_gets_the_apps_answer_and_keeps_its_headers() {
    async fn check(
        addr: std::net::SocketAddr,
        headers: &[(&str, &str)],
        status: u16,
    ) -> common::Reply {
        let r = send(addr, "POST", "/none", headers).await;
        assert_eq!(r.status, status, "{}", r.body);
        assert!(r.body.starts_with(r#"{"own":""#), "{}", r.body);
        r
    }
    let guarded = |guard: fn(&mut App)| {
        app(move |app| {
            app.on_error(own);
            guard(app);
        })
    };
    let addr = guarded(|app| {
        app.wrap(Jwt::new(SECRET));
    })
    .await;
    let r = check(addr, &[], 401).await;
    assert_eq!(r.header("www-authenticate"), Some("Bearer"));
    let addr = guarded(|app| {
        app.wrap(BasicAuth::new([("a", "b")]));
    })
    .await;
    let r = check(addr, &[], 401).await;
    assert_eq!(
        r.header("www-authenticate"),
        Some(r#"Basic realm="Restricted", charset="UTF-8""#)
    );
    let addr = guarded(|app| {
        app.wrap(KeyAuth::new(["k"]));
    })
    .await;
    check(addr, &[], 401).await;
    let addr = guarded(|app| {
        app.wrap(Csrf::new());
    })
    .await;
    check(addr, &[("Origin", "https://evil.test")], 403).await;
    let addr = guarded(|app| {
        app.wrap(AllowedHosts::new(["app.test"]));
    })
    .await;
    check(addr, &[], 403).await;
    let addr = guarded(|app| {
        app.wrap(RateLimit::new(1, Duration::from_secs(60)));
    })
    .await;
    check(addr, &[], 404).await;
    let r = check(addr, &[], 429).await;
    assert!(r.header("retry-after").is_some());

    let addr = guarded(|app| {
        app.wrap(Compress::new().min_size(1))
            .wrap(Cors::new().allow_origins(["https://a.test"]))
            .wrap(Cache::new())
            .wrap(Timeout::new(Duration::from_millis(100)));
        app.get("/slow", |c: Context| async move {
            tokio::time::sleep(Duration::from_secs(5)).await;
            c.text("late")
        });
    })
    .await;
    let r = send(addr, "GET", "/slow", &[("Origin", "https://a.test")]).await;
    assert_eq!(r.status, 503);
    assert_eq!(r.body, r#"{"own":"service unavailable"}"#);
    assert_eq!(
        r.header("access-control-allow-origin"),
        Some("https://a.test")
    );
}

#[tokio::test]
async fn middleware_sees_the_answer_the_client_gets() {
    async fn length(c: Context, next: Next) -> Result<Response> {
        let mut res = next.run(c).await;
        let body = http_body_util::BodyExt::collect(std::mem::take(res.body_mut()));
        let body = body.await.unwrap().to_bytes();
        res.headers_mut().insert("x-seen", body.len().into());
        *res.body_mut() = body.into();
        Ok(res)
    }
    let addr = app(|app| {
        app.on_error(own).wrap(length);
    })
    .await;
    let r = send(addr, "GET", "/none", &[]).await;
    assert_eq!(r.header("x-seen"), Some(r.body.len().to_string().as_str()));
}

#[tokio::test]
async fn an_answer_that_fails_falls_back_to_goichis() {
    fn panics(_: &Error, _: Reply) -> Result<Response> {
        panic!("secret-table")
    }
    fn fails(_: &Error, _: Reply) -> Result<Response> {
        Err(Error::bad_request("secret-table"))
    }
    for broken in [panics, fails] {
        let addr = app(|app| {
            app.on_error(broken);
        })
        .await;
        let r = send(addr, "GET", "/none", &[]).await;
        assert_eq!(
            (r.status, r.body.as_str()),
            (404, r#"{"error":"not found"}"#)
        );
    }
}

fn basic(user: &str, password: &str) -> String {
    use base64::Engine;
    let text = format!("{user}:{password}");
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(text)
    )
}

#[tokio::test]
async fn basic_auth_lets_in_its_users_only() {
    async fn who(c: Context) -> Result<Response> {
        let user = c.get::<BasicUser>().map(|u| u.0.clone());
        c.text(user.unwrap_or_default())
    }
    let users = [("ichi", "p:ä"), ("empty", "")];
    let mut own = App::new();
    own.wrap(BasicAuth::new(users).realm("ห้อง"));
    own.get("/", who).no_auth();
    let own = start(own).await;
    let mut asked = App::new();
    asked.wrap(BasicAuth::check(|u, p| u == "ichi" && p == "p:ä"));
    asked.get("/", who);
    let asked = start(asked).await;
    let mut none = App::new();
    none.wrap(BasicAuth::new([("ichi", "")]));
    none.get("/", who);
    let none = start(none).await;

    let get = async |addr, value: &str| send(addr, "GET", "/", &[("Authorization", value)]).await;
    for addr in [own, asked] {
        let r = get(addr, &basic("ichi", "p:ä")).await;
        assert_eq!((r.status, r.body.as_str()), (200, "ichi"));
        let lower = basic("ichi", "p:ä").replace("Basic", "bAsIc");
        assert_eq!(get(addr, &lower).await.status, 200);
    }
    for bad in [
        basic("ichi", ""),
        basic("ichi", "p"),
        basic("Ichi", "p:ä"),
        basic("empty", ""),
        basic("nobody", "goichi-basicauth-no-such-user"),
        basic("", ""),
        "Basic".into(),
        "Basic ".into(),
        "Basic aWNoaQ==".into(),
        "Basic !!".into(),
        "Basic /w==".into(),
        "Bearer x".into(),
        basic("ichi", "p:ä").replace("Basic ", "Basic"),
    ] {
        for addr in [own, asked, none] {
            assert_eq!(get(addr, &bad).await.status, 401, "{bad}");
        }
    }
    assert_eq!(get(none, &basic("ichi", "p:ä")).await.status, 401);
    let r = send(asked, "GET", "/", &[]).await;
    assert_eq!(r.body, r#"{"error":"unauthorized"}"#);
    let shown = format!("{:?}", BasicAuth::new([("ichi", "secret-password")]));
    assert!(!shown.contains("secret-password"));
}

#[tokio::test]
async fn key_auth_lets_in_its_keys_only() {
    let mut one = App::new();
    one.wrap(KeyAuth::new(["first", "", "second"]));
    routes(&mut one);
    let one = start(one).await;
    let mut other = App::new();
    other.wrap(KeyAuth::check(|key| key == "first").header("X-Partner"));
    routes(&mut other);
    let other = start(other).await;
    let mut none = App::new();
    none.wrap(KeyAuth::new([""]));
    routes(&mut none);
    let none = start(none).await;

    let get = async |addr, name, key| send(addr, "GET", "/ok", &[(name, key)]).await.status;
    assert_eq!(get(one, "X-API-Key", "first").await, 200);
    assert_eq!(get(one, "x-api-key", "second").await, 200);
    assert_eq!(get(other, "X-Partner", "first").await, 200);
    assert_eq!(get(other, "X-API-Key", "first").await, 401);
    for bad in ["", "firs", "first,second", "First", "firstt"] {
        for addr in [one, other, none] {
            assert_eq!(get(addr, "X-API-Key", bad).await, 401, "{bad}");
            assert_eq!(get(addr, "X-Partner", bad).await, 401, "{bad}");
        }
    }
    assert_eq!(send(one, "GET", "/ok?key=first", &[]).await.status, 401);
    let shown = format!("{:?}", KeyAuth::new(["secret-key"]));
    assert!(!shown.contains("secret-key"));
}

#[tokio::test]
async fn a_cache_keeps_nothing_of_a_client_that_was_let_in() {
    for outside in [true, false] {
        let mut app = App::new();
        if outside {
            app.wrap(Cache::new());
        }
        app.wrap(KeyAuth::new(["one", "two"]));
        if !outside {
            app.wrap(Cache::new());
        }
        app.get("/me", |c: Context| async move {
            c.text(c.header("x-api-key").unwrap_or_default().to_owned())
        });
        let addr = start(app).await;
        for key in ["one", "two"] {
            let r = send(addr, "GET", "/me", &[("X-API-Key", key)]).await;
            assert_eq!(r.body, key, "a cache outside: {outside}");
        }
        assert_eq!(send(addr, "GET", "/me", &[]).await.status, 401);
    }
}

#[tokio::test]
async fn html_gets_a_content_security_policy() {
    fn pages(config: Config) -> App {
        let mut app = App::with_config(config);
        app.get("/page", |c: Context| async move {
            c.status(StatusCode::OK)
                .body("Text/HTML; charset=utf-8", "<p>")
        });
        app.get("/own", |c: Context| async move {
            let mut res = c.status(StatusCode::OK).body("text/html", "<p>")?;
            res.headers_mut()
                .insert("content-security-policy", "default-src *".parse().unwrap());
            Ok(res)
        });
        app.get("/text", |c: Context| async move { c.text("<p>") });
        app
    }
    let policy = "content-security-policy";
    let addr = start(pages(Config::default())).await;
    for (path, want) in [
        (
            "/page",
            Some("default-src 'self'; style-src 'self' 'unsafe-inline';"),
        ),
        ("/own", Some("default-src *")),
        ("/text", None),
        ("/none", None),
    ] {
        let res = send(addr, "GET", path, &[]).await;
        assert_eq!(res.header(policy), want, "{path}");
    }
    let addr = start(pages(Config {
        security_headers: false,
        ..Config::default()
    }))
    .await;
    let res = send(addr, "GET", "/page", &[]).await;
    assert_eq!(res.header(policy), None);
}

#[tokio::test]
async fn a_middleware_reads_the_error_behind_an_answer() {
    for owned in [false, true] {
        let addr = app(|app| {
            if owned {
                app.on_error(own);
            }
            app.wrap(|c: Context, next: Next| async move {
                let mut res = next.run(c).await;
                let why = Error::of(&res).map_or("none", |e| e.message()).to_owned();
                res.headers_mut().insert("x-why", why.parse().unwrap());
                Ok(res)
            });
        })
        .await;
        for (path, why) in [
            ("/ok", "none"),
            ("/mine", "none"),
            ("/fails", "secret-table"),
            ("/taken", "TAKEN"),
            ("/unknown", "not found"),
        ] {
            let res = send(addr, "GET", path, &[]).await;
            assert_eq!(res.header("x-why"), Some(why), "{path} {owned}");
            assert!(!res.body.contains("secret-table"), "{path} {owned}");
        }
    }
}

#[tokio::test]
async fn an_error_is_still_known_when_on_error_fails() {
    for panics in [false, true] {
        let addr = app(|app| {
            app.on_error(move |_: &Error, _: Reply| {
                assert!(!panics, "no answer");
                Err(Error::internal("no answer"))
            });
            app.wrap(|c: Context, next: Next| async move {
                let mut res = next.run(c).await;
                let why = Error::of(&res).map_or("none", |e| e.message()).to_owned();
                res.headers_mut().insert("x-why", why.parse().unwrap());
                Ok(res)
            });
        })
        .await;
        let res = send(addr, "GET", "/fails", &[]).await;
        assert_eq!(res.status, 500, "{panics}");
        assert_eq!(res.header("x-why"), Some("secret-table"), "{panics}");
        assert!(!res.body.contains("secret-table"), "{panics}");
    }
}

#[tokio::test]
async fn trusted_proxies_name_the_client() {
    let forwarded = [("X-Forwarded-For", "1.1.1.1, 203.0.113.9")];
    for (trusted, want) in [
        (vec![], "127.0.0.1"),
        (vec!["10.0.0.0/8"], "127.0.0.1"),
        (vec!["127.0.0.0/8"], "203.0.113.9"),
        (vec!["127.0.0.1", "203.0.113.0/24"], "1.1.1.1"),
    ] {
        let proxies = TrustedProxies::new(trusted);
        let addr = app(|app| {
            app.get("/ip", move |c: Context| {
                let ip = proxies.client_ip(&c).unwrap();
                async move { c.text(ip.to_string()) }
            });
        })
        .await;
        assert_eq!(send(addr, "GET", "/ip", &forwarded).await.body, want);
    }
}

fn token() -> String {
    let exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 60;
    Jwt::new(SECRET)
        .sign(&json!({ "sub": "ichi", "exp": exp }))
        .unwrap()
}

async fn seen(addr: std::net::SocketAddr, method: &str, path: &str, known: bool) -> (u16, String) {
    let bearer = format!("Bearer {}", token());
    let headers = [("authorization", bearer.as_str())];
    let r = send(addr, method, path, &headers[..usize::from(known)]).await;
    (r.status, r.body)
}

#[tokio::test]
async fn a_group_answers_unknown_paths_behind_its_middleware() {
    let ran = Arc::new(AtomicUsize::new(0));
    let count = ran.clone();
    let addr = app(|app| {
        app.not_found(|c: Context| async move { c.text("app") })
            .method_not_allowed(|c: Context| async move { c.text("app method") });
        let mut open = app.group("/open");
        open.wrap(Jwt::new(SECRET));
        open.get("/a", |c: Context| async move { c.text("a") });
        let mut api = app.group("/api/:tenant");
        api.wrap(Jwt::new(SECRET));
        api.get("/a", |c: Context| async move { c.text("a") });
        api.not_found(move |c: Context| {
            count.fetch_add(1, Ordering::SeqCst);
            async move { c.text(format!("api of {}", c.param("tenant").unwrap_or_default())) }
        });
        let mut inner = api.group("/inner");
        inner.get("/b", |c: Context| async move { c.text("b") });
        inner.guard_unknown();
    })
    .await;
    let is = |status: u16, body: &str| (status, body.to_owned());

    for path in [
        "/api/x",
        "/api/x/",
        "/api/x/none",
        "/API/x/none/more",
        "/api/x/inner",
        "/api/x/inner/none",
    ] {
        for method in ["GET", "POST", "HEAD"] {
            assert_eq!(
                seen(addr, method, path, false).await.0,
                401,
                "{method} {path}"
            );
        }
    }
    for method in ["DELETE", "POST"] {
        assert_eq!(seen(addr, method, "/api/x/a", false).await.0, 401);
        assert_eq!(
            seen(addr, method, "/api/x/a", true).await,
            is(405, "app method")
        );
    }
    assert_eq!(ran.load(Ordering::SeqCst), 0);

    assert_eq!(
        seen(addr, "GET", "/api/x/none", true).await,
        is(404, "api of x")
    );
    assert_eq!(seen(addr, "GET", "/api/x", true).await, is(404, "api of x"));
    assert_eq!(
        seen(addr, "GET", "/api/x/inner/none", true).await,
        is(404, "app")
    );
    assert_eq!(seen(addr, "GET", "/api/x/a", true).await, is(200, "a"));
    assert_eq!(
        seen(addr, "GET", "/api/x/inner/b", true).await,
        is(200, "b")
    );
    assert_eq!(seen(addr, "GET", "/api", false).await, is(404, "app"));
    assert_eq!(
        seen(addr, "GET", "/apis/x/none", false).await,
        is(404, "app")
    );
    assert_eq!(seen(addr, "GET", "/open/none", false).await, is(404, "app"));
    let r = send(
        addr,
        "DELETE",
        "/api/x/a",
        &[("authorization", &format!("Bearer {}", token()))],
    )
    .await;
    assert_eq!(r.header("allow"), Some("GET, HEAD, OPTIONS"));
}

#[tokio::test]
async fn a_group_without_an_answer_of_the_app_gives_goichis() {
    let addr = app(|app| {
        let mut all = app.group("/");
        all.wrap(Jwt::new(SECRET));
        all.guard_unknown();
    })
    .await;
    assert_eq!(seen(addr, "GET", "/none", false).await.0, 401);
    assert_eq!(seen(addr, "GET", "/", false).await.0, 401);
    let none = (404, r#"{"error":"not found"}"#.to_owned());
    assert_eq!(seen(addr, "GET", "/none", true).await, none);
    assert_eq!(seen(addr, "GET", "/", true).await, none);
    assert_eq!(
        seen(addr, "GET", "/ok", false).await,
        (200, "ok".to_owned())
    );
    let no = (405, r#"{"error":"method not allowed"}"#.to_owned());
    assert_eq!(seen(addr, "POST", "/ok", true).await, no);
}

#[tokio::test]
#[should_panic(expected = "registered twice")]
async fn two_groups_cannot_answer_for_one_prefix() {
    let mut app = App::new();
    app.group("/api").guard_unknown();
    app.group("/api/").guard_unknown();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    app.serve(listener).await.unwrap();
}

#[tokio::test]
async fn a_body_must_say_it_is_json_when_the_app_asks() {
    async fn post(addr: std::net::SocketAddr, path: &str, kind: Option<&str>, body: &str) -> u16 {
        let len = body.len().to_string();
        let mut headers = vec![("content-length", len.as_str())];
        headers.extend(kind.map(|k| ("content-type", k)));
        let sent = format!("{path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n");
        let mut raw = format!("POST {sent}");
        for (name, value) in headers {
            raw.push_str(&format!("{name}: {value}\r\n"));
        }
        raw.push_str("\r\n");
        raw.push_str(body);
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(raw.as_bytes()).await.unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.unwrap();
        answer.split(' ').nth(1).unwrap().parse().unwrap()
    }
    #[derive(serde::Deserialize, goichi::Validate)]
    struct Named {
        name: String,
    }
    for strict in [true, false] {
        let mut app = App::with_config(Config {
            require_content_type: strict,
            ..Config::default()
        });
        app.post("/bind", |mut c: Context| async move {
            let named: Named = c.bind().await?;
            c.text(named.name)
        })
        .post("/json", |mut c: Context| async move {
            let named: Named = c.bind_json().await?;
            c.text(named.name)
        });
        let addr = start(app).await;
        let json = r#"{"name":"a"}"#;
        for (kind, is_json) in [
            (Some("application/json"), true),
            (Some("Application/JSON; charset=utf-8"), true),
            (Some("application/problem+json"), true),
            (Some("application/+json"), false),
            (Some("application/jsonx"), false),
            (Some("text/plain"), false),
            (Some("text/json"), false),
            (Some("text/plain; application/json"), false),
            (Some("json"), false),
            (Some(""), false),
            (None, false),
        ] {
            let want = if is_json || !strict { 200 } else { 400 };
            for path in ["/bind", "/json"] {
                assert_eq!(post(addr, path, kind, json).await, want, "{path} {kind:?}");
            }
        }
        let form = Some("application/x-www-form-urlencoded");
        assert_eq!(post(addr, "/bind", form, "name=a").await, 200);
    }
}

#[tokio::test]
async fn unknown_paths_pass_the_middleware_of_every_group_around_them_in_order() {
    fn step(name: &'static str) -> impl goichi::Middleware {
        move |c: Context, next: Next| async move {
            let mut res = next.run(c).await;
            let before = res
                .headers()
                .get("x-steps")
                .map_or("", |v| v.to_str().unwrap());
            let steps = format!("{name}{before}").parse().unwrap();
            res.headers_mut().insert("x-steps", steps);
            Ok(res)
        }
    }
    for strict_slash in [false, true] {
        let mut app = App::with_config(Config {
            routing: goichi::RoutingConfig {
                strict_slash,
                ..Default::default()
            },
            ..Config::default()
        });
        let mut outer = app.group("/a");
        outer.wrap(step("1"));
        let mut inner = outer.group("/b");
        inner.wrap(step("2"));
        inner.get("/known", |c: Context| async move { c.text("known") });
        inner.guard_unknown();
        let addr = start(app).await;
        for path in ["/a/b/known", "/a/b/none", "/a/b", "/a/b/"] {
            let r = send(addr, "GET", path, &[]).await;
            assert_eq!(r.header("x-steps"), Some("12"), "{path} {strict_slash}");
        }
        let r = send(addr, "GET", "/a/none", &[]).await;
        assert_eq!((r.status, r.header("x-steps")), (404, None));
    }
}
