mod common;

use std::time::{SystemTime, UNIX_EPOCH};

use async_graphql::{Context, EmptyMutation, EmptySubscription, Object, Schema};
use common::{send, start};
use goichi::App;
use goichi::middleware::{Claims, Jwt};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const SECRET: &str = "0123456789abcdef0123456789abcdef";

struct Query;

#[Object]
impl Query {
    async fn hello(&self, name: String) -> String {
        format!("Hello, {name}")
    }

    async fn me(&self, ctx: &Context<'_>) -> Option<String> {
        ctx.data_opt::<Claims>()
            .and_then(|c| c.subject())
            .map(str::to_owned)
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

async fn app() -> std::net::SocketAddr {
    let schema = Schema::new(Query, EmptyMutation, EmptySubscription);
    let mut app = App::new();
    app.wrap(Jwt::new(SECRET));
    app.graphql("/graphql", schema);
    start(app).await
}

async fn post(addr: std::net::SocketAddr, body: &str, headers: &[(&str, &str)]) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!(
        "POST /graphql HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await.unwrap();
    let status = raw.split(' ').nth(1).unwrap().parse().unwrap();
    let body = raw.split_once("\r\n\r\n").unwrap().1.to_owned();
    (status, body)
}

#[tokio::test]
async fn executes_queries_with_claims_in_context() {
    let addr = app().await;
    let bearer = format!("Bearer {}", token());
    let query = json!({ "query": "{ hello(name: \"goichi\") me }" }).to_string();
    let (status, body) = post(
        addr,
        &query,
        &[
            ("content-type", "application/json"),
            ("authorization", &bearer),
        ],
    )
    .await;
    assert_eq!(status, 200);
    let body: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body["data"]["hello"], "Hello, goichi");
    assert_eq!(body["data"]["me"], "ichi");
}

#[tokio::test]
async fn query_errors_come_back_as_graphql_errors() {
    let addr = app().await;
    let bearer = format!("Bearer {}", token());
    let query = json!({ "query": "{ nope }" }).to_string();
    let (status, body) = post(
        addr,
        &query,
        &[
            ("content-type", "application/json"),
            ("authorization", &bearer),
        ],
    )
    .await;
    assert_eq!(status, 200);
    let body: Value = serde_json::from_str(&body).unwrap();
    assert!(
        body["errors"][0]["message"]
            .as_str()
            .unwrap()
            .contains("nope")
    );
}

#[tokio::test]
async fn needs_token_and_json_but_the_explorer_is_open() {
    let addr = app().await;
    let query = json!({ "query": "{ me }" }).to_string();
    let (status, _) = post(addr, &query, &[("content-type", "application/json")]).await;
    assert_eq!(status, 401);

    let bearer = format!("Bearer {}", token());
    let (status, _) = post(
        addr,
        &query,
        &[("content-type", "text/plain"), ("authorization", &bearer)],
    )
    .await;
    assert_eq!(status, 415);

    let page = send(addr, "GET", "/graphql", &[]).await;
    assert_eq!(page.status, 200);
    assert!(page.body.to_lowercase().contains("graphiql"));
}

#[tokio::test]
async fn refuses_a_query_with_too_many_fields_before_running_it() {
    let addr = app().await;
    let bearer = format!("Bearer {}", token());
    let headers = [
        ("content-type", "application/json"),
        ("authorization", bearer.as_str()),
    ];
    let fields =
        |n: usize| json!({ "query": format!("{{ {} }}", vec!["me"; n].join(" ")) }).to_string();

    let (status, body) = post(addr, &fields(1000), &headers).await;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["data"]["me"],
        "ichi"
    );

    let (status, body) = post(addr, &fields(1001), &headers).await;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["errors"][0]["message"],
        "query has 1001 fields, the limit is 1000"
    );

    let start = std::time::Instant::now();
    let (_, body) = post(addr, &fields(1_200_000), &headers).await;
    assert!(body.contains("more than 10000 tokens"), "{body}");
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "a 3 MB query took {:?}",
        start.elapsed()
    );
}
