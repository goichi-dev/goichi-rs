use std::net::SocketAddr;

use goichi::{App, Context, Error, Next, Response, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn start(app: App) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(app.serve(listener));
    addr
}

struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

async fn send(addr: SocketAddr, method: &str, path: &str, headers: &[(&str, &str)]) -> Reply {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await.unwrap();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap();
    let mut lines = head.lines();
    let status = lines
        .next()
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let headers = lines
        .filter_map(|l| l.split_once(": "))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    Reply {
        status,
        headers,
        body: body.to_owned(),
    }
}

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
