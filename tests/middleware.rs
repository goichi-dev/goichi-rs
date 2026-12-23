mod common;

use std::time::{SystemTime, UNIX_EPOCH};

use common::{send, start};
use goichi::middleware::{Claims, Cors, Jwt, Logger, RequestId};
use goichi::{App, Context, Response, Result};

const SECRET: &str = "0123456789abcdef0123456789abcdef";

fn exp_in(seconds: u64) -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + seconds
}

async fn whoami(c: Context) -> Result<Response> {
    let sub = c
        .get::<Claims>()
        .and_then(|c| c.subject())
        .unwrap_or("anonymous")
        .to_owned();
    c.text(sub)
}

fn app() -> App {
    let mut app = App::new();
    app.wrap(RequestId::new())
        .wrap(Logger::new().color(false))
        .wrap(Cors::new().allow_origins(["https://app.example"]))
        .wrap(Jwt::new(SECRET));
    app.get("/me", whoami);
    app.get("/public", whoami).no_auth();
    app
}

#[tokio::test]
async fn jwt_guards_routes_and_hands_over_claims() {
    let addr = start(app()).await;
    let token = Jwt::new(SECRET)
        .sign(&serde_json::json!({ "sub": "ichi", "exp": exp_in(60) }))
        .unwrap();

    let res = send(addr, "GET", "/me", &[]).await;
    assert_eq!(res.status, 401);
    assert_eq!(res.header("www-authenticate"), Some("Bearer"));
    assert_eq!(res.body, r#"{"error":"missing bearer token"}"#);

    let res = send(addr, "GET", "/me", &[("authorization", "Bearer nope")]).await;
    assert_eq!(
        (res.status, res.body.as_str()),
        (401, r#"{"error":"invalid token"}"#)
    );

    let bearer = format!("Bearer {token}");
    let res = send(addr, "GET", "/me", &[("authorization", &bearer)]).await;
    assert_eq!((res.status, res.body.as_str()), (200, "ichi"));

    let res = send(addr, "GET", "/public", &[]).await;
    assert_eq!((res.status, res.body.as_str()), (200, "anonymous"));

    assert_eq!(send(addr, "GET", "/does-not-exist", &[]).await.status, 401);
    assert_eq!(
        send(
            addr,
            "GET",
            "/does-not-exist",
            &[("authorization", &bearer)]
        )
        .await
        .status,
        404
    );
}

#[tokio::test]
async fn cors_answers_preflight_before_auth() {
    let addr = start(app()).await;
    let preflight = [
        ("origin", "https://app.example"),
        ("access-control-request-method", "POST"),
    ];

    let res = send(addr, "OPTIONS", "/me", &preflight).await;
    assert_eq!(res.status, 204);
    assert_eq!(
        res.header("access-control-allow-origin"),
        Some("https://app.example")
    );
    assert!(
        res.header("access-control-allow-methods")
            .unwrap()
            .contains("POST")
    );
    assert_eq!(res.header("vary"), Some("Origin"));

    let res = send(
        addr,
        "OPTIONS",
        "/me",
        &[
            ("origin", "https://evil.example"),
            ("access-control-request-method", "POST"),
        ],
    )
    .await;
    assert_eq!(res.status, 204);
    assert_eq!(res.header("access-control-allow-origin"), None);

    let res = send(addr, "GET", "/public", &[("origin", "https://app.example")]).await;
    assert_eq!(
        res.header("access-control-allow-origin"),
        Some("https://app.example")
    );
    let res = send(addr, "GET", "/me", &[("origin", "https://app.example")]).await;
    assert_eq!(res.status, 401);
    assert_eq!(
        res.header("access-control-allow-origin"),
        Some("https://app.example")
    );
}

#[tokio::test]
async fn request_id_is_kept_generated_or_replaced() {
    let addr = start(app()).await;

    let res = send(addr, "GET", "/public", &[("x-request-id", "trace-42")]).await;
    assert_eq!(res.header("x-request-id"), Some("trace-42"));

    let res = send(addr, "GET", "/public", &[]).await;
    let id = res.header("x-request-id").unwrap();
    assert_eq!(id.len(), 32);

    let res = send(addr, "GET", "/public", &[("x-request-id", "evil value")]).await;
    assert_ne!(res.header("x-request-id"), Some("evil value"));
    assert_eq!(res.header("x-request-id").unwrap().len(), 32);
}

#[test]
#[should_panic(expected = "allow_credentials")]
fn cors_refuses_wildcard_with_credentials() {
    let _ = Cors::new().allow_origins(["*"]).allow_credentials(true);
}

#[tokio::test]
async fn a_preflight_without_a_token_never_reaches_a_handler() {
    let mut app = App::new();
    app.wrap(Jwt::new(SECRET))
        .wrap(Cors::new().allow_origins(["https://app.example"]));
    app.any("/any", |c: Context| async move { c.text("ran") });
    app.any("/open", |c: Context| async move { c.text("ran") })
        .no_auth();
    let addr = start(app).await;

    let ask = ("access-control-request-method", "POST");
    let origin = ("origin", "https://app.example");
    let res = send(addr, "OPTIONS", "/any", &[ask]).await;
    assert_eq!((res.status, res.body.as_str()), (204, ""));
    let res = send(addr, "OPTIONS", "/any", &[ask, origin]).await;
    assert_eq!(res.status, 204);
    assert_eq!(
        res.header("access-control-allow-origin"),
        Some("https://app.example")
    );
    let forged = ("authorization", "Bearer nope");
    for headers in [vec![], vec![ask, forged]] {
        let res = send(addr, "OPTIONS", "/any", &headers).await;
        assert_eq!(res.status, 401, "{headers:?}");
    }

    let token = Jwt::new(SECRET)
        .sign(&serde_json::json!({ "sub": "ichi", "exp": exp_in(60) }))
        .unwrap();
    let bearer = format!("Bearer {token}");
    let res = send(addr, "OPTIONS", "/any", &[("authorization", &bearer)]).await;
    assert_eq!((res.status, res.body.as_str()), (200, "ran"));
    let res = send(addr, "OPTIONS", "/open", &[]).await;
    assert_eq!((res.status, res.body.as_str()), (200, "ran"));
}

#[tokio::test]
async fn a_preflight_without_a_token_never_reaches_a_grouped_handler() {
    let mut app = App::new();
    let mut group = app.group("/group");
    group.wrap(Jwt::new(SECRET));
    group.any("/any", |c: Context| async move { c.text("ran") });
    let addr = start(app).await;
    let ask = ("access-control-request-method", "POST");
    let res = send(addr, "OPTIONS", "/group/any", &[ask]).await;
    assert_eq!((res.status, res.body.as_str()), (204, ""));
}
