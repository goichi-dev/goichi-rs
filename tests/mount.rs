mod common;

use std::convert::Infallible;
use std::future::{Ready, ready};
use std::task::{Context as TaskContext, Poll};

use bytes::Bytes;
use common::{send, start};
use goichi::{App, Body, Context, Next, Response, Result, StatusCode};
use http_body_util::{Full, StreamBody};
use hyper::body::{Frame, Incoming};

#[derive(Clone)]
struct Echo;

impl tower_service::Service<hyper::Request<Incoming>> for Echo {
    type Response = hyper::Response<Full<Bytes>>;
    type Error = Infallible;
    type Future = Ready<std::result::Result<Self::Response, Infallible>>;

    fn poll_ready(&mut self, _: &mut TaskContext<'_>) -> Poll<std::result::Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: hyper::Request<Incoming>) -> Self::Future {
        let tag = req.extensions().get::<Tag>().map(|t| t.0).unwrap_or("none");
        let body = format!("{} {} tag={tag}", req.method(), req.uri().path());
        ready(Ok(hyper::Response::new(Full::new(Bytes::from(body)))))
    }
}

#[derive(Clone)]
struct Tag(&'static str);

async fn tag(mut c: Context, next: Next) -> Result<Response> {
    c.set(Tag("from-middleware"));
    Ok(next.run(c).await)
}

#[tokio::test]
async fn mounted_service_gets_full_path_and_extensions() {
    let mut app = App::new();
    app.wrap(tag);
    app.mount("/svc", Echo);
    app.get(
        "/svc/special",
        |c: Context| async move { c.text("route wins") },
    );
    let addr = start(app).await;

    let res = send(addr, "POST", "/svc/pkg.Service/Method", &[]).await;
    assert_eq!(res.body, "POST /svc/pkg.Service/Method tag=from-middleware");
    assert_eq!(
        send(addr, "GET", "/svc/special", &[]).await.body,
        "route wins"
    );
    assert_eq!(send(addr, "DELETE", "/svc/special", &[]).await.status, 405);
    assert_eq!(send(addr, "GET", "/other", &[]).await.status, 404);
}

#[tokio::test]
async fn any_route_takes_every_method() {
    let mut app = App::new();
    app.any("/hook", |c: Context| async move {
        c.text(c.method().as_str().to_owned())
    });
    let addr = start(app).await;
    for method in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
        assert_eq!(send(addr, method, "/hook", &[]).await.body, method);
    }
}

#[tokio::test]
async fn streams_a_body() {
    let mut app = App::new();
    app.get("/stream", |c: Context| async move {
        let chunks = ["one ", "two ", "three"]
            .into_iter()
            .map(|s| Ok::<_, Infallible>(Frame::data(Bytes::from_static(s.as_bytes()))));
        let body = Body::new(StreamBody::new(futures_util::stream::iter(chunks)));
        c.status(StatusCode::OK).body("text/plain", body)
    });
    let addr = start(app).await;

    let res = send(addr, "GET", "/stream", &[]).await;
    assert_eq!(res.header("transfer-encoding"), Some("chunked"));
    assert!(res.body.contains("one ") && res.body.contains("three"));
}
