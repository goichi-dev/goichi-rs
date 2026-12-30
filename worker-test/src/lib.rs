//! One set of routes for goichi on a port and goichi in a Cloudflare Worker.

#[cfg(target_family = "wasm")]
mod d1;
#[cfg(target_family = "wasm")]
mod hub;
mod keys;
mod out;
mod push;
#[cfg(target_family = "wasm")]
mod queue;
#[cfg(target_family = "wasm")]
mod r2;
#[cfg(not(target_family = "wasm"))]
mod upstream;
#[cfg(target_family = "wasm")]
mod worker_app;

use std::sync::Mutex;
use std::time::Duration;

#[cfg(not(target_family = "wasm"))]
pub use upstream::{Seen, upstream};

use async_graphql::{EmptyMutation, EmptySubscription, Object, Schema};
use bytes::Bytes;
use futures_util::stream;
use goichi::middleware::{
    AllowedHosts, BasicAuth, BasicUser, Cache, Cors, Csrf, ETag, Favicon, Idempotency, Jwt,
    KeyAuth, Logger, Prometheus, RateLimit, RequestId, Timeout, Webhook,
};
use goichi::schemars::JsonSchema;
use goichi::session::{self, MemoryStore, Sessions};
use goichi::{
    Answer, App, Body, Config, Context, Cookie, Docs, Error, Input, Next, Response, Result,
    StatusCode, Validate,
};
use http_body::Frame;
use http_body_util::StreamBody;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const MAX_BODY: usize = 64 << 10;
pub const SECRET: &str = "0123456789abcdef0123456789abcdef";
pub const BIG: usize = 3 << 20;

static LAST_LOG: Mutex<String> = Mutex::new(String::new());
static BIG_FILE: &[u8] = &[b'g'; BIG];

#[derive(Serialize, Deserialize, Validate)]
struct Order {
    #[validate(required, max = 10)]
    item: String,
    #[validate(gte = 1, lte = 99)]
    count: i64,
}

/// Read from every place a request has.
#[derive(Input, Validate)]
struct Change {
    #[input(path)]
    id: u64,
    #[input(query)]
    #[serde(default)]
    tag: Vec<String>,
    #[input(header)]
    x_tenant: String,
    #[validate(required, max = 10)]
    item: String,
    #[validate(gte = 1, lte = 99)]
    count: Option<i64>,
}

#[derive(Serialize, JsonSchema)]
#[schemars(crate = "goichi::schemars")]
struct Changed {
    id: u64,
    tag: Vec<String>,
    tenant: String,
    item: String,
    count: Option<i64>,
}

async fn change(c: Context, i: Change) -> Result<Answer<Changed>> {
    let answer = Answer::new(Changed {
        id: i.id,
        tag: i.tag,
        tenant: i.x_tenant,
        item: i.item,
        count: i.count,
    });
    answer
        .header("X-Changed", "yes")?
        .cookie(&c, &Cookie::new("changed", "1"))
}

struct Query;

#[Object]
impl Query {
    async fn hello(&self, name: String) -> String {
        format!("Hello, {name}")
    }
}

#[cfg(not(target_family = "wasm"))]
pub async fn sleep(d: Duration) {
    tokio::time::sleep(d).await;
}

#[cfg(target_family = "wasm")]
pub async fn sleep(d: Duration) {
    worker::send::SendFuture::new(worker::Delay::from(d)).await;
}

async fn echo(c: Context) -> Result<Response> {
    c.json(&json!({
        "method": c.method().as_str(),
        "path": c.path(),
        "name": c.param("name"),
        "rest": c.param("rest"),
        "q": c.query("q"),
    }))
}

async fn count(c: Context) -> Result<Response> {
    let s = session::get(&c);
    let n = s.get::<i64>("n")?.unwrap_or_default() + 1;
    s.set("n", &n)?;
    c.json(&n)
}

fn events(c: &Context, broken: bool) -> Result<Response> {
    let body = stream::unfold(0, move |i| async move {
        if i == 4 {
            return None;
        }
        if i > 0 {
            sleep(Duration::from_millis(300)).await;
        }
        if broken && i == 2 {
            return Some((Err("kept-from-clients".into()), 4));
        }
        let frame = Frame::data(Bytes::from(format!("data: {i}\n\n")));
        Some((Ok::<_, goichi::BoxError>(frame), i + 1))
    });
    c.status(StatusCode::OK)
        .body("text/event-stream", Body::new(StreamBody::new(body)))
}

pub fn app() -> App {
    let mut app = App::with_config(Config {
        body_limit: MAX_BODY,
        ..Config::default()
    });
    app.on_error(|err, reply| reply.json(&json!({ "error": err.client_message(), "own": true })))
        .not_found(|c: Context| async move { c.text(format!("nothing at {}", c.path())) });
    app.post("/change", |c: Context| async move { c.text("changed") })
        .wrap(Csrf::new());
    app.get("/key", |c: Context| async move { c.text("with a key") })
        .wrap(KeyAuth::new(["partner"]));
    app.get("/user", |c: Context| async move {
        c.text(c.get::<BasicUser>().map_or("", |u| &u.0))
    })
    .wrap(BasicAuth::new([("ichi", "pass")]));
    app.get("/", |c: Context| async move { c.text("home") })
        .post("/", |c: Context| async move { c.text("posted") })
        .get("/echo/:name", echo)
        .get("/files/*rest", echo)
        .get("/who", |c: Context| async move {
            let ip = c.remote_addr().map(|a| a.ip().is_loopback());
            c.json(&json!({ "loopback": ip, "https": c.is_https() }))
        })
        .get("/header", |c: Context| async move {
            c.text(c.header("x-in").unwrap_or("none"))
        })
        .get("/cookie", |c: Context| async move {
            c.json(&json!([c.cookie("a"), c.cookie("b")]))
        })
        .get("/set", |c: Context| async move {
            let mut res = c.text("set")?;
            let mut open = Cookie::new("two", "2");
            open.script_readable = true;
            c.set_cookie(&mut res, &Cookie::new("one", "1"))?;
            c.set_cookie(&mut res, &open)?;
            Ok(res)
        })
        .get("/status/:code", |c: Context| async move {
            let code = c.param("code").and_then(|v| v.parse().ok()).unwrap_or(0);
            let status = StatusCode::from_u16(code).map_err(|e| Error::internal(e.to_string()))?;
            c.status(status).text("status")
        })
        .get("/redirect", |c: Context| async move {
            c.redirect(&c.query("to").unwrap_or_default(), StatusCode::FOUND)
        })
        .get("/error", |_: Context| async {
            Err(Error::internal("kept-from-clients"))
        })
        .get("/empty", |c: Context| async move { c.no_content() })
        .post("/order", |mut c: Context| async move {
            let order: Order = c.bind().await?;
            c.status(StatusCode::CREATED).json(&order)
        })
        .get("/order", |c: Context| async move {
            let order: Order = c.bind_query()?;
            c.json(&order)
        })
        .post("/any", |mut c: Context| async move {
            let v: Value = c.bind_json().await?;
            c.json(&v)
        })
        .post("/body", |mut c: Context| async move {
            let body = c.body().await?;
            let sum: u64 = body.iter().map(|b| u64::from(*b)).sum();
            c.json(&json!({ "size": body.len(), "sum": sum }))
        })
        .post("/form", |mut c: Context| async move {
            let a = c.form_value("a").await?;
            c.json(&a)
        })
        .get("/big", |c: Context| async move {
            c.send_embedded(&[("big.txt", BIG_FILE)], "big.txt").await
        })
        .get("/wait/:name", |c: Context| async move {
            sleep(Duration::from_millis(300)).await;
            c.text(c.param("name").unwrap_or_default())
        })
        .get("/events", |c: Context| async move { events(&c, false) })
        .get(
            "/broken-stream",
            |c: Context| async move { events(&c, true) },
        )
        .graphql(
            "/graphql",
            Schema::new(Query, EmptyMutation, EmptySubscription),
        );
    app.get("/slow", |c: Context| async move {
        sleep(Duration::from_secs(3)).await;
        c.text("late")
    })
    .wrap(Timeout::new(Duration::from_millis(200)));
    app.get("/admin/data", |c: Context| async move {
        c.text("for the admin")
    })
    .wrap(Jwt::new(SECRET));
    let mut guarded = app.group("/guarded/:of");
    guarded.wrap(Jwt::new(SECRET));
    guarded
        .get("/data", |c: Context| async move { c.text("data") })
        .not_found(|c: Context| async move {
            c.text(format!("not of {}", c.param("of").unwrap_or_default()))
        });
    app.get("/names", |c: Context| async move { c.text("ok") })
        .wrap(AllowedHosts::new(["app.test"]));
    app.get("/cors", |c: Context| async move { c.text("ok") })
        .wrap(Cors::new().allow_origins(["https://site.test"]));
    app.get("/limited", |c: Context| async move { c.text("ok") })
        .wrap(RateLimit::new(3, Duration::from_secs(3600)));
    app.post("/hook", |mut c: Context| async move {
        let size = c.body().await?.len();
        c.json(&size)
    })
    .wrap(Webhook::new([
        "whsec_MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
    ]));
    app.get("/count", count)
        .wrap(Sessions::new(MemoryStore::new()));
    app.get("/cached", |c: Context| async move {
        c.json(&json!({ "q": c.query("q") }))
    })
    .wrap(Cache::new());
    app.post("/pay", |c: Context| async move {
        sleep(Duration::from_millis(300)).await;
        c.status(StatusCode::CREATED).text("paid")
    })
    .wrap(Idempotency::new());
    app.get("/id", |c: Context| async move { c.text("ok") })
        .wrap(RequestId::new());
    push::routes(&mut app);
    app.get("/out", out::out).post("/out", out::out);
    options(&mut app);
    app.get("/refused", |c: Context| async move { c.text("never") })
        .wrap(|_: Context, _: Next| async { Err(Error::forbidden()) });
    app
}

fn options(app: &mut App) {
    app.docs(Docs::new("Worker").path("/reference"));
    app.put_typed("/typed/:id", change)
        .delete_typed("/typed", |_, (): ()| async { Ok(()) })
        .get_typed("/typed", |_, (): ()| async { Ok("typed") });
    app.wrap(Favicon::new()).health_check("/healthz");
    app.get("/tagged", |c: Context| async move {
        c.text(c.query("q").unwrap_or_default())
    })
    .wrap(ETag::new());
    app.get("/token", |c: Context| async move { c.text("let in") })
        .wrap(
            Jwt::new(SECRET)
                .cookie("session")
                .issuer("https://id.test")
                .audience("shop"),
        );
    app.get("/cors-asked", |c: Context| async move { c.text("ok") })
        .wrap(
            Cors::new()
                .allow_origin_fn(|o| o.ends_with(".site.test"))
                .expose_headers(["X-Total"])
                .allow_credentials(true),
        );
    app.get("/logged/:id", |c: Context| async move { c.text("ok") })
        .wrap(Logger::new().to(|r| {
            let line = format!("{} {} {:?} {}", r.method, r.path, r.route, r.status);
            *LAST_LOG.lock().unwrap() = line;
        }));
    app.get("/last-log", |c: Context| async move {
        let line = LAST_LOG.lock().unwrap().clone();
        c.text(line)
    });
    app.get("/signed", |c: Context| async move { c.text("let in") })
        .wrap(keys::known().issuer("https://id.test").audience("shop"));
    app.get("/keyset", keys::keyset);
    let metrics = Prometheus::new();
    app.get("/counted/:id", |c: Context| async move {
        match c.param("id").as_deref() {
            Some("1") => c.text("one"),
            _ => Err(Error::not_found("order")),
        }
    })
    .wrap(metrics.clone());
    app.get("/counts", move |c: Context| {
        let all = metrics.render();
        let steady = all.lines().filter(|l| !l.contains("_seconds_sum"));
        let steady = steady.collect::<Vec<_>>().join("\n");
        async move { c.text(steady) }
    });
}
