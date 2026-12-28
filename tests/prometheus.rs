mod common;

use std::time::Duration;

use common::{send, start};
use goichi::middleware::{Jwt, Prometheus};
use goichi::{App, Context, StatusCode};
use tokio::io::AsyncWriteExt;

fn app(metrics: &Prometheus) -> App {
    let mut app = App::new();
    app.wrap(metrics.clone());
    app.get("/users/:id", |c: Context| async move { c.text("ok") });
    app.get("/teapot", |c: Context| async move {
        c.status(StatusCode::from_u16(799).unwrap()).text("odd")
    });
    app.get("/panics", |_: Context| async { panic!("x") });
    app.get("/slow", |c: Context| async move {
        tokio::time::sleep(Duration::from_secs(30)).await;
        c.text("late")
    });
    app.get("/private", |c: Context| async move { c.text("ok") })
        .wrap(Jwt::new("0123456789abcdef0123456789abcdef"));
    let metrics = metrics.clone();
    app.get("/metrics", move |c: Context| {
        let metrics = metrics.clone();
        async move { metrics.answer(c) }
    });
    app
}

#[tokio::test]
async fn counts_by_route_and_status() {
    let metrics = Prometheus::with_buckets([0.5, 20.0]);
    let addr = start(app(&metrics)).await;
    for (method, path) in [
        ("GET", "/users/1"),
        ("GET", "/users/2?x=y"),
        ("HEAD", "/users/3"),
        ("GET", "/none/1"),
        ("BREW", "/none/2"),
        ("STIR", "/none/3"),
        ("GET", "/teapot"),
        ("GET", "/panics"),
        ("GET", "/private"),
    ] {
        send(addr, method, path, &[]).await;
    }
    let res = send(addr, "GET", "/metrics", &[]).await;
    assert_eq!(
        res.header("content-type"),
        Some("text/plain; version=0.0.4; charset=utf-8")
    );
    for line in [
        r#"http_requests_total{method="GET",route="/users/:id",status="200"} 2"#,
        r#"http_requests_total{method="HEAD",route="/users/:id",status="200"} 1"#,
        r#"http_requests_total{method="GET",route="unmatched",status="404"} 1"#,
        r#"http_requests_total{method="OTHER",route="unmatched",status="404"} 2"#,
        r#"http_requests_total{method="GET",route="/teapot",status="500"} 1"#,
        r#"http_requests_total{method="GET",route="/panics",status="500"} 1"#,
        r#"http_requests_total{method="GET",route="/private",status="401"} 1"#,
        r#"http_request_duration_seconds_bucket{method="GET",route="/users/:id",le="0.5"} 2"#,
        r#"http_request_duration_seconds_bucket{method="GET",route="/users/:id",le="20"} 2"#,
        r#"http_request_duration_seconds_bucket{method="GET",route="/users/:id",le="+Inf"} 2"#,
        r#"http_request_duration_seconds_count{method="GET",route="/users/:id"} 2"#,
        "http_requests_in_flight 1",
    ] {
        assert!(res.body.lines().any(|l| l == line), "{line}\n{}", res.body);
    }
    assert!(!res.body.contains("/none"));
    assert_eq!((metrics.total(), metrics.in_flight()), (10, 0));
}

#[tokio::test]
async fn a_client_that_leaves_is_counted_once() {
    let metrics = Prometheus::new();
    let addr = start(app(&metrics)).await;
    let mut gone = tokio::net::TcpStream::connect(addr).await.unwrap();
    gone.write_all(b"GET /slow HTTP/1.1\r\nHost: t\r\n\r\n")
        .await
        .unwrap();
    let until = async |n: u64| {
        for _ in 0..200 {
            if metrics.in_flight() == n {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    };
    assert!(until(1).await);
    drop(gone);
    assert!(until(0).await, "the request still counts as running");
    let line = r#"http_requests_total{method="GET",route="/slow",status="other"} 1"#;
    assert!(metrics.render().contains(line), "{}", metrics.render());
}

#[test]
#[should_panic(expected = "increasing order")]
fn buckets_out_of_order_panic() {
    Prometheus::with_buckets([1.0, 0.5]);
}
