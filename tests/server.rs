mod common;

use common::{send, start};
use goichi::{App, Context, Error, Next, Response, Result};

fn mark(
    name: &'static str,
) -> impl Fn(Context, Next) -> goichi::BoxFuture<Result<Response>> + Send + Sync {
    move |c, next| {
        Box::pin(async move {
            let mut res = next.run(c).await;
            let trail = match res.headers().get("x-trail") {
                Some(v) => format!("{name},{}", v.to_str().unwrap()),
                None => name.to_owned(),
            };
            res.headers_mut().insert("x-trail", trail.parse().unwrap());
            Ok(res)
        })
    }
}

async fn ok(c: Context) -> Result<Response> {
    c.text("ok")
}

async fn boom(_: Context) -> Result<Response> {
    panic!("boom")
}

#[tokio::test]
async fn middleware_runs_app_then_group_then_route() {
    let mut app = App::new();
    app.wrap(mark("app"));
    let mut api = app.group("/api");
    api.wrap(mark("group"));
    api.group("/v1")
        .wrap(mark("sub"))
        .get("/x", ok)
        .wrap(mark("route"));
    let addr = start(app).await;

    let res = send(addr, "GET", "/api/v1/x", &[]).await;
    assert_eq!(res.status, 200);
    assert_eq!(res.header("x-trail"), Some("app,group,sub,route"));
}

#[tokio::test]
async fn app_middleware_sees_unmatched_requests() {
    let mut app = App::new();
    app.wrap(mark("app"));
    app.get("/x", ok);
    let addr = start(app).await;

    let missing = send(addr, "GET", "/nope", &[]).await;
    assert_eq!(
        (missing.status, missing.header("x-trail")),
        (404, Some("app"))
    );
    let wrong = send(addr, "DELETE", "/x", &[]).await;
    assert_eq!((wrong.status, wrong.header("x-trail")), (405, Some("app")));
    assert_eq!(wrong.header("allow"), Some("GET, HEAD, OPTIONS"));
    let options = send(addr, "OPTIONS", "/x", &[]).await;
    assert_eq!(
        (options.status, options.header("x-trail")),
        (204, Some("app"))
    );
}

#[tokio::test]
async fn panics_and_errors_become_responses_middleware_can_see() {
    let mut app = App::new();
    app.wrap(mark("app"));
    app.get("/boom", boom);
    app.get("/err", |_: Context| async {
        Err::<Response, _>(Error::internal("db password is hunter2"))
    });
    app.get("/after", ok);
    let addr = start(app).await;

    let res = send(addr, "GET", "/boom", &[]).await;
    assert_eq!((res.status, res.header("x-trail")), (500, Some("app")));
    assert_eq!(res.body, r#"{"error":"internal server error"}"#);
    let res = send(addr, "GET", "/err", &[]).await;
    assert_eq!(res.status, 500);
    assert!(!res.body.contains("hunter2"));
    assert_eq!(send(addr, "GET", "/after", &[]).await.status, 200);
}

#[tokio::test]
async fn middleware_reads_route_info_and_passes_values() {
    #[derive(Clone)]
    struct User(&'static str);

    async fn auth(mut c: Context, next: Next) -> Result<Response> {
        if !c.route().is_some_and(|r| r.no_auth()) {
            if c.header("x-key") != Some("k") {
                return Err(Error::unauthorized());
            }
            c.set(User("ichi"));
        }
        Ok(next.run(c).await)
    }

    async fn me(c: Context) -> Result<Response> {
        let user = c.get::<User>().map(|u| u.0).unwrap_or("nobody");
        let route = c.route().unwrap().path().to_owned();
        c.text(format!("{user} {route}"))
    }

    let mut app = App::new();
    app.wrap(auth);
    app.get("/users/:id", me);
    app.get("/public", me).no_auth();
    let addr = start(app).await;

    assert_eq!(send(addr, "GET", "/users/1", &[]).await.status, 401);
    let res = send(addr, "GET", "/users/1", &[("x-key", "k")]).await;
    assert_eq!(res.body, "ichi /users/:id");
    let res = send(addr, "GET", "/public", &[]).await;
    assert_eq!(res.body, "nobody /public");
}

#[tokio::test]
async fn security_headers_on_every_response() {
    let addr = start(App::new()).await;
    let res = send(addr, "GET", "/nope", &[]).await;
    assert_eq!(res.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(res.header("x-frame-options"), Some("DENY"));
}

#[tokio::test]
async fn query_parameters_are_decoded() {
    let mut app = App::new();
    app.get("/search", |c: Context| async move {
        let q = c.query("q").unwrap_or_default();
        let page = c.query("page").unwrap_or_else(|| "none".into());
        let flag = c
            .query("flag")
            .map(|f| format!("[{f}]"))
            .unwrap_or_default();
        c.text(format!("{q}|{page}|{flag}"))
    });
    let addr = start(app).await;

    let res = send(addr, "GET", "/search?q=hello+world%21&flag&q=second", &[]).await;
    assert_eq!(res.body, "hello world!|none|[]");
}

#[tokio::test]
async fn answers_that_have_no_body_are_sent_without_one() {
    use http_body_util::{BodyExt, Empty};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    let mut app = App::new();
    app.get("/text", |c: Context| async move { c.text("hello") });
    for (path, status) in [("/204", 204), ("/205", 205), ("/304", 304)] {
        app.get(path, move |c: Context| async move {
            let mut res = c.text("not allowed here")?;
            *res.status_mut() = goichi::StatusCode::from_u16(status).unwrap();
            Ok(res)
        });
    }
    let addr = start(app).await;
    for path in ["/204", "/205", "/304"] {
        let res = send(addr, "GET", path, &[]).await;
        assert_eq!(format!("/{}", res.status), path);
        assert_eq!(res.body, "", "{path}");
    }
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
            .await
            .unwrap();
    tokio::spawn(conn);
    for (method, body) in [("HEAD", ""), ("GET", "hello")] {
        let req = hyper::Request::builder()
            .method(method)
            .uri(format!("http://{addr}/text"))
            .body(Empty::<bytes::Bytes>::new())
            .unwrap();
        let res = sender.send_request(req).await.unwrap();
        assert_eq!(res.status(), 200, "{method}");
        assert_eq!(res.headers()["content-length"], "5", "{method}");
        let got = res.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(got, body, "{method}");
    }
    for path in ["/204", "/205", "/304"] {
        let req = hyper::Request::get(format!("http://{addr}{path}"))
            .body(Empty::<bytes::Bytes>::new())
            .unwrap();
        let res = sender.send_request(req).await.unwrap();
        assert_eq!(format!("/{}", res.status().as_u16()), path);
        assert!(!res.headers().contains_key("content-length"), "{path}");
        let got = res.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(got, "", "{path}");
    }
}
