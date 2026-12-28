mod common;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use goichi::http::{Request, Response as HttpResponse};
use goichi::middleware::Jwt;
use goichi::schemars::JsonSchema;
use goichi::validate::Checker;
use goichi::{
    Answer, App, Context, Cookie, Docs, Error, Input, Method, Result, StatusCode, Validate,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const JSON: (&str, &str) = ("content-type", "application/json");
const FORM: (&str, &str) = ("content-type", "application/x-www-form-urlencoded");

#[derive(Debug, Serialize, JsonSchema)]
struct Order {
    id: u64,
    item: String,
}

fn order() -> Order {
    Order {
        id: 1,
        item: "tea".into(),
    }
}

async fn send(
    app: &mut App,
    method: &str,
    path: &str,
    body: &str,
    headers: &[(&str, &str)],
) -> HttpResponse<Bytes> {
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "x");
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    app.test(req.body(body.to_owned()).unwrap()).await.unwrap()
}

fn text(res: &HttpResponse<Bytes>) -> String {
    String::from_utf8(res.body().to_vec()).unwrap()
}

async fn answer(
    app: &mut App,
    method: &str,
    path: &str,
    body: &str,
    headers: &[(&str, &str)],
) -> (u16, String) {
    let res = send(app, method, path, body, headers).await;
    (res.status().as_u16(), text(&res))
}

async fn spec(app: &mut App) -> Value {
    let res = send(app, "GET", "/docs/openapi.json", "", &[]).await;
    serde_json::from_slice(res.body()).unwrap()
}

#[tokio::test]
async fn the_status_follows_the_method_and_the_answer() {
    let mut app = App::new();
    for method in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
        let method = Method::from_bytes(method.as_bytes()).unwrap();
        app.typed(method.clone(), "/json", |_, (): ()| async { Ok(order()) });
        app.typed(method.clone(), "/none", |_, (): ()| async { Ok(()) });
        app.typed(method.clone(), "/text", |_, (): ()| async {
            Ok("tea".to_owned())
        });
        app.typed(method.clone(), "/fixed", |_, (): ()| async { Ok("tea") });
        app.typed(method, "/bytes", |_, (): ()| async { Ok(vec![0u8, 255]) });
    }
    for method in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
        let usual = if method == "POST" { 201 } else { 200 };
        for (path, status, body, kind) in [
            (
                "/json",
                usual,
                &b"{\"id\":1,\"item\":\"tea\"}"[..],
                Some("application/json"),
            ),
            ("/none", 204, b"", None),
            ("/text", usual, b"tea", Some("text/plain; charset=utf-8")),
            ("/fixed", usual, b"tea", Some("text/plain; charset=utf-8")),
            ("/bytes", usual, &[0, 255], Some("application/octet-stream")),
        ] {
            let res = send(&mut app, method, path, "", &[]).await;
            assert_eq!(res.status(), status, "{method} {path}");
            assert_eq!(&res.body()[..], body, "{method} {path}");
            let got = res.headers().get("content-type");
            assert_eq!(got.map(|v| v.to_str().unwrap()), kind, "{method} {path}");
        }
    }
    let head = send(&mut app, "HEAD", "/json", "", &[]).await;
    assert_eq!((head.status().as_u16(), head.body().len()), (200, 0));
}

#[derive(Input, Validate)]
struct Everything {
    #[input(path)]
    id: u64,
    #[input(query)]
    page: Option<u32>,
    #[input(query = "tag")]
    #[serde(default)]
    tags: Vec<String>,
    #[input(header)]
    x_tenant: String,
    #[input(header = "X-Roles")]
    #[serde(default)]
    roles: Vec<u8>,
    #[validate(required, max = 5)]
    name: String,
    #[serde(default)]
    note: String,
}

fn everything() -> (App, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let mut app = App::new();
    app.post_typed("/orders/:id", move |_, i: Everything| {
        seen.fetch_add(1, Ordering::SeqCst);
        async move {
            Ok(json!([
                i.id, i.page, i.tags, i.x_tenant, i.roles, i.name, i.note
            ]))
        }
    });
    (app, calls)
}

#[tokio::test]
async fn each_field_is_read_from_its_place() {
    let (mut app, _) = everything();
    let tenant = ("x-tenant", "a");
    let full = answer(
        &mut app,
        "POST",
        "/orders/7?page=2&tag=a%20b&tag=c",
        r#"{"name":"tea","note":"n"}"#,
        &[JSON, tenant, ("x-roles", "1, 2"), ("x-roles", "3")],
    )
    .await;
    assert_eq!(
        full,
        (201, r#"[7,2,["a b","c"],"a",[1,2,3],"tea","n"]"#.into())
    );
    let least = answer(
        &mut app,
        "POST",
        "/orders/7",
        r#"{"name":"tea"}"#,
        &[tenant],
    )
    .await;
    assert_eq!(least, (201, r#"[7,null,[],"a",[],"tea",""]"#.into()));
    let form = answer(
        &mut app,
        "POST",
        "/orders/7?page=",
        "name=tea&page=9",
        &[FORM, tenant],
    )
    .await;
    assert_eq!(form, (201, r#"[7,null,[],"a",[],"tea",""]"#.into()));
}

#[tokio::test]
async fn a_client_cannot_send_a_field_from_another_place() {
    let (mut app, calls) = everything();
    let planted = r#"{"name":"tea","id":99,"page":99,"tags":["x"],"tag":["x"],"x_tenant":"evil","x-tenant":"evil","X-Roles":[9],"roles":[9]}"#;
    let got = answer(&mut app, "POST", "/orders/7", planted, &[("x-tenant", "a")]).await;
    assert_eq!(got, (201, r#"[7,null,[],"a",[],"tea",""]"#.into()));
    for (path, body, headers) in [
        ("/orders/7", planted, &[][..]),
        ("/orders/7?x-tenant=evil&x_tenant=evil", planted, &[]),
        ("/orders/x?id=7", planted, &[("x-tenant", "a")]),
        (
            "/orders/7?name=tea",
            "",
            &[("x-tenant", "a"), ("name", "tea")],
        ),
    ] {
        let got = answer(&mut app, "POST", path, body, headers).await;
        assert_eq!(got.0, 400, "{path}: {}", got.1);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_bad_request_never_reaches_the_handler() {
    let (mut app, calls) = everything();
    let tenant = ("x-tenant", "a");
    let good = r#"{"name":"tea"}"#;
    for (path, body, headers, want) in [
        (
            "/orders/x",
            good,
            &[tenant][..],
            (400, "invalid value for field id"),
        ),
        (
            "/orders/7?page=-1",
            good,
            &[tenant],
            (400, "invalid value for field page"),
        ),
        ("/orders/7", good, &[], (400, "missing field x-tenant")),
        (
            "/orders/7",
            good,
            &[tenant, ("x-roles", "1,secret")],
            (400, "invalid value for field X-Roles"),
        ),
        ("/orders/7", "{", &[tenant], (400, "invalid JSON body")),
        ("/orders/7", "", &[tenant], (400, "missing field name")),
        (
            "/orders/7",
            r#" ["tea"]"#,
            &[tenant],
            (400, "invalid JSON body"),
        ),
        ("/orders/7", "null", &[tenant], (400, "invalid JSON body")),
        (
            "/orders/7",
            r#"{"name":""}"#,
            &[tenant],
            (422, "validation failed: name is required"),
        ),
        (
            "/orders/7",
            r#"{"name":"toolong"}"#,
            &[tenant],
            (422, "validation failed: name must be at most 5 characters"),
        ),
    ] {
        let got = answer(&mut app, "POST", path, body, headers).await;
        assert_eq!(
            got,
            (want.0, json!({ "error": want.1 }).to_string()),
            "{path} {body}"
        );
    }
    let mut req = Request::post("/orders/7").body(good.to_owned()).unwrap();
    let odd = goichi::http::HeaderValue::from_bytes(b"\xff\xfe").unwrap();
    req.headers_mut().insert("x-tenant", odd);
    req.headers_mut().insert("host", "x".parse().unwrap());
    let res = app.test(req).await.unwrap();
    assert_eq!(res.status(), 400);
    assert_eq!(
        text(&res),
        r#"{"error":"invalid value for field x-tenant"}"#
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[derive(Input, Validate)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Named {
    #[input(path)]
    order_id: String,
    #[input(query)]
    #[validate(gte = 1)]
    page_size: i64,
    #[input(header = "X-Key")]
    #[validate(max = 3)]
    api_key: String,
    #[validate(required)]
    first_name: String,
    #[serde(rename = "type")]
    r#type: Option<String>,
}

#[tokio::test]
async fn names_are_those_the_client_sends() {
    let mut app = App::new();
    app.group("/api")
        .put_typed("/orders/:orderId", |_, i: Named| async move {
            Ok(json!([
                i.order_id,
                i.page_size,
                i.api_key,
                i.first_name,
                i.r#type
            ]))
        });
    let with_key = [("x-key", "k")];
    let ok = answer(
        &mut app,
        "PUT",
        "/api/orders/a%2Fb%20c?pageSize=5",
        r#"{"firstName":"i","type":"t"}"#,
        &with_key,
    );
    assert_eq!(ok.await.0, 404, "%2F is a slash to goichi");
    let ok = answer(
        &mut app,
        "PUT",
        "/api/orders/a%20c?pageSize=5",
        r#"{"firstName":"i","type":"t"}"#,
        &with_key,
    );
    assert_eq!(ok.await, (200, r#"["a c",5,"k","i","t"]"#.into()));
    let bad = answer(
        &mut app,
        "PUT",
        "/api/orders/a?pageSize=0",
        r#"{"firstName":""}"#,
        &[("x-key", "long")],
    );
    assert_eq!(
        bad.await,
        (
            422,
            json!({ "error": "validation failed: pageSize must be >= 1; X-Key must be at most 3 characters; firstName is required" })
                .to_string()
        )
    );
    for (path, body) in [
        (
            "/api/orders/a?pageSize=5",
            r#"{"firstName":"i","orderId":"b"}"#,
        ),
        ("/api/orders/a?pageSize=5&debug=1", r#"{"firstName":"i"}"#),
    ] {
        let got = answer(&mut app, "PUT", path, body, &with_key).await;
        assert_eq!(got.0, 400, "{path}");
    }
}

#[tokio::test]
async fn a_handler_that_reads_nothing_leaves_the_body_alone() {
    #[derive(Input, Validate)]
    struct OnlyPath {
        #[input(path)]
        id: u8,
    }
    #[derive(Input, Validate)]
    struct Optional {
        reason: Option<String>,
    }
    let mut app = App::new();
    app.post_typed("/ping", |_, (): ()| async { Ok("pong") })
        .post_typed("/ping/:id", |mut c: Context, i: OnlyPath| async move {
            Ok(format!("{} {}", i.id, c.body().await?.len()))
        })
        .delete_typed("/ping", |_, i: Optional| async move {
            Ok(i.reason.unwrap_or_else(|| "none".into()))
        });
    for body in ["{", "not json", ""] {
        assert_eq!(
            answer(&mut app, "POST", "/ping", body, &[JSON]).await,
            (201, "pong".into())
        );
        assert_eq!(
            answer(&mut app, "POST", "/ping/3", body, &[JSON]).await,
            (201, format!("3 {}", body.len()))
        );
    }
    for (body, want) in [
        ("", (200, "none")),
        ("{}", (200, "none")),
        (r#"{"reason":"late"}"#, (200, "late")),
        ("{", (400, r#"{"error":"invalid JSON body"}"#)),
    ] {
        let got = answer(&mut app, "DELETE", "/ping", body, &[]).await;
        assert_eq!(got, (want.0, want.1.to_owned()), "{body}");
    }
}

#[tokio::test]
async fn errors_go_the_usual_way() {
    let mut app = App::new();
    app.get_typed("/missing", |_, (): ()| async {
        Err::<Order, _>(Error::not_found("order"))
    })
    .get_typed("/broken", |_, (): ()| async {
        Err::<Answer<Order>, _>(Error::internal("db password"))
    })
    .get_typed("/panic", |_, (): ()| async {
        if true {
            panic!("db password");
        }
        Ok(())
    });
    for (path, status, body) in [
        ("/missing", 404, "order not found"),
        ("/broken", 500, "internal server error"),
        ("/panic", 500, "internal server error"),
    ] {
        let got = answer(&mut app, "GET", path, "", &[]).await;
        assert_eq!(got, (status, json!({ "error": body }).to_string()));
    }
    app.on_error(|err, reply| reply.json(&json!({ "own": err.client_message() })));
    let mut own = App::new();
    own.on_error(|err, reply| reply.json(&json!({ "own": err.client_message() })))
        .post_typed("/x/:id", |_, i: OnlyId| async move { Ok(i.id) });
    let got = answer(&mut own, "POST", "/x/y", "", &[]).await;
    assert_eq!(got, (400, r#"{"own":"invalid value for field id"}"#.into()));
}

#[derive(Input, Validate)]
struct OnlyId {
    #[input(path)]
    id: u64,
}

#[tokio::test]
async fn an_answer_sets_status_headers_and_cookies() {
    let mut app = App::new();
    app.post_typed("/jobs", |c: Context, (): ()| async move {
        Answer::new(order())
            .status(StatusCode::ACCEPTED)
            .header("Location", "/jobs/1")?
            .cookie(&c, &Cookie::new("a", "1"))?
            .cookie(&c, &Cookie::new("b", "2"))
    })
    .post_typed("/usual", |_, (): ()| async { Ok(Answer::new("t")) })
    .get_typed("/split", |_, (): ()| async {
        Answer::new("t").header("X-Name", "a\r\nX-Evil: 1")
    })
    .get_typed("/name", |_, (): ()| async {
        Answer::new("t").header("bad name", "a")
    })
    .get_typed("/status/:id", |_, i: OnlyId| async move {
        let status = StatusCode::from_u16(i.id as u16).unwrap();
        Ok(Answer::new(order()).status(status))
    })
    .get_typed("/none/:id", |_, i: OnlyId| async move {
        let status = StatusCode::from_u16(i.id as u16).unwrap();
        Ok(Answer::new(()).status(status))
    });
    let res = send(&mut app, "POST", "/jobs", "", &[]).await;
    assert_eq!(res.status(), 202);
    assert_eq!(res.headers()["location"], "/jobs/1");
    assert_eq!(res.headers()["content-type"], "application/json");
    assert_eq!(res.headers().get_all("set-cookie").iter().count(), 2);
    assert_eq!(
        answer(&mut app, "POST", "/usual", "", &[]).await,
        (201, "t".into())
    );
    for path in ["/split", "/name"] {
        let res = send(&mut app, "GET", path, "", &[]).await;
        assert_eq!(res.status(), 500, "{path}");
        assert!(!res.headers().contains_key("x-evil"));
    }
    for (status, want, empty) in [
        (200, 200, false),
        (404, 404, false),
        (599, 599, false),
        (204, 204, true),
        (205, 205, true),
        (304, 304, true),
        (100, 500, false),
        (101, 500, false),
        (199, 500, false),
        (600, 500, false),
        (999, 500, false),
    ] {
        for (path, empty) in [("status", empty), ("none", want != 500)] {
            let path = format!("/{path}/{status}");
            let res = send(&mut app, "GET", &path, "", &[]).await;
            assert_eq!(res.status(), want, "{path}");
            assert_eq!(res.body().is_empty(), empty, "{path}");
            assert_eq!(!res.headers().contains_key("content-type"), empty, "{path}");
        }
    }
}

#[tokio::test]
async fn middleware_runs_before_anything_is_read() {
    let mut app = App::new();
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    app.wrap(Jwt::new("0123456789abcdef0123456789abcdef"));
    app.post_typed("/x/:id", move |_, i: Everything| {
        seen.fetch_add(1, Ordering::SeqCst);
        async move { Ok(i.id) }
    })
    .get_typed("/open", |_, (): ()| async { Ok("open") })
    .no_auth();
    let got = answer(&mut app, "POST", "/x/not-a-number", "{", &[]).await;
    assert_eq!(got.0, 401);
    assert_eq!(answer(&mut app, "GET", "/open", "", &[]).await.0, 200);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_rule_of_the_app_runs_too() {
    #[derive(Input)]
    struct Stay {
        from: u32,
        to: u32,
    }
    impl Validate for Stay {
        fn check(&self, checker: &mut Checker) {
            if self.to <= self.from {
                checker.field("to", |checker| checker.fail("must be after from"));
            }
        }
    }
    let mut app = App::new();
    app.post_typed("/stays", |_, s: Stay| async move { Ok(s.to - s.from) });
    let got = answer(&mut app, "POST", "/stays", r#"{"from":2,"to":1}"#, &[]).await;
    assert_eq!(
        got,
        (
            422,
            r#"{"error":"validation failed: to must be after from"}"#.into()
        )
    );
    let got = answer(&mut app, "POST", "/stays", r#"{"from":2,"to":5}"#, &[]).await;
    assert_eq!(got, (201, "3".into()));
}

#[derive(Deserialize, JsonSchema, Validate)]
struct Line {
    #[validate(required, max = 8)]
    sku: String,
    #[validate(gt = 0, lte = 99)]
    quantity: u32,
    /// Lines that go with this one.
    #[serde(default)]
    #[validate(max = 3)]
    with: Vec<Line>,
}

/// What a client sends to change an order.
#[derive(Input, Validate)]
struct Change {
    /// The number of the order.
    #[input(path)]
    #[validate(gte = 1)]
    id: u64,
    /// How many to show.
    #[input(query)]
    #[validate(min = 1, max = 100)]
    limit: Option<u32>,
    #[input(query)]
    #[validate(one_of = ["asc", "desc"])]
    sort: String,
    #[input(header = "X-Tenant")]
    tenant: String,
    #[input(header)]
    authorization: Option<String>,
    #[validate(required, email)]
    contact: String,
    #[validate(required)]
    phone: Option<String>,
    #[validate(omitempty, min = 3, max = 9)]
    #[serde(default)]
    nick: String,
    #[validate(required, max = 5)]
    lines: Vec<Line>,
    #[serde(default)]
    first: Option<Line>,
    #[validate(one_of = [1, 2])]
    #[serde(default)]
    kind: Option<i32>,
    #[validate(required)]
    agreed: bool,
    #[validate(gte = 0.5, lt = 2.5)]
    weight: f64,
    #[validate(uuid)]
    key: Option<String>,
}

#[tokio::test]
async fn the_api_reference_is_written_from_the_types() {
    let mut app = App::new();
    app.docs(Docs::new("Orders"));
    app.put_typed("/orders/:id/:part", |_, _: Change| async { Ok(order()) })
        .summary("Change an order")
        .response_at::<Order>(StatusCode::ACCEPTED);
    app.get_typed("/text", |_, (): ()| async { Ok("t") });
    app.delete_typed("/bytes", |_, (): ()| async { Ok(vec![1u8]) });
    app.post_typed("/none", |_, (): ()| async { Ok(()) });
    let spec = spec(&mut app).await;
    let op = &spec["paths"]["/orders/{id}/{part}"]["put"];
    assert_eq!(op["summary"], "Change an order");
    assert_eq!(
        op["parameters"],
        json!([
            { "name": "id", "in": "path", "required": true, "description": "The number of the order.",
              "schema": { "type": "integer", "format": "uint64", "minimum": 1 } },
            { "name": "part", "in": "path", "required": true, "schema": { "type": "string" } },
            { "name": "limit", "in": "query", "required": false, "description": "How many to show.",
              "schema": { "type": "integer", "format": "uint32", "minimum": 1, "maximum": 100, "nullable": true } },
            { "name": "sort", "in": "query", "required": true,
              "schema": { "type": "string", "enum": ["asc", "desc"] } },
            { "name": "X-Tenant", "in": "header", "required": true, "schema": { "type": "string" } },
        ])
    );
    assert_eq!(op["requestBody"]["required"], true);
    assert_eq!(
        op["requestBody"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/ChangeBody"
    );
    let codes: Vec<&String> = op["responses"].as_object().unwrap().keys().collect();
    assert_eq!(codes, ["200", "202", "400", "422"]);
    assert_eq!(
        op["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/Order"
    );
    assert_eq!(
        op["responses"]["422"]["content"]["application/json"]["schema"]["required"],
        json!(["error"])
    );

    let body = &spec["components"]["schemas"]["ChangeBody"];
    assert_eq!(
        body["description"],
        "What a client sends to change an order."
    );
    let mut required: Vec<&str> = body["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    required.sort_unstable();
    assert_eq!(required, ["agreed", "contact", "lines", "phone", "weight"]);
    let field = |name: &str| body["properties"][name].clone();
    assert!(field("id").is_null() && field("limit").is_null() && field("tenant").is_null());
    assert_eq!(
        field("contact"),
        json!({ "type": "string", "format": "email", "minLength": 1 })
    );
    assert_eq!(field("phone"), json!({ "type": "string" }));
    assert_eq!(
        field("nick"),
        json!({ "type": "string", "default": "", "anyOf": [{ "enum": [""] }, { "minLength": 3, "maxLength": 9 }] })
    );
    assert_eq!(
        field("lines"),
        json!({ "type": "array", "items": { "$ref": "#/components/schemas/Line" }, "minItems": 1, "maxItems": 5 })
    );
    assert_eq!(field("kind")["enum"], json!([1, 2, null]));
    assert_eq!(
        field("agreed"),
        json!({ "type": "boolean", "enum": [true] })
    );
    assert_eq!(
        field("weight"),
        json!({ "type": "number", "format": "double", "minimum": 0.5, "maximum": 2.5, "exclusiveMaximum": true })
    );
    assert_eq!(field("key")["format"], "uuid");

    let line = &spec["components"]["schemas"]["Line"]["properties"];
    assert_eq!(
        line["sku"],
        json!({ "type": "string", "minLength": 1, "maxLength": 8 })
    );
    assert_eq!(
        line["quantity"],
        json!({ "type": "integer", "format": "uint32", "minimum": 0, "exclusiveMinimum": true, "maximum": 99 })
    );
    assert_eq!(line["with"]["maxItems"], 3);

    let paths = &spec["paths"];
    assert_eq!(
        paths["/text"]["get"]["responses"],
        json!({ "200": { "description": "OK", "content": { "text/plain": { "schema": { "type": "string" } } } } })
    );
    assert_eq!(
        paths["/bytes"]["delete"]["responses"]["200"]["content"]["application/octet-stream"]["schema"]
            ["format"],
        "binary"
    );
    assert_eq!(
        paths["/none"]["post"]["responses"],
        json!({ "204": { "description": "No Content" } })
    );
    assert!(!spec.to_string().contains("x-goichi"));
}

#[tokio::test]
async fn a_catch_all_has_a_name_in_the_reference() {
    #[derive(Input, Validate)]
    struct Rest {
        #[input(path = "*")]
        rest: String,
    }
    let mut app = App::new();
    app.docs(Docs::new("Files"));
    app.get_typed("/files/*", |_, i: Rest| async move { Ok(i.rest) });
    let got = answer(&mut app, "GET", "/files/a/b%20c", "", &[]).await;
    assert_eq!(got, (200, "a/b c".into()));
    let spec = spec(&mut app).await;
    let op = &spec["paths"]["/files/{wildcard}"]["get"];
    assert_eq!(op["parameters"][0]["name"], "wildcard");
    assert_eq!(op["parameters"].as_array().unwrap().len(), 1);
}

fn panics(add: impl FnOnce(&mut App)) -> String {
    let mut app = App::new();
    let err = catch_unwind(AssertUnwindSafe(|| add(&mut app))).unwrap_err();
    err.downcast_ref::<String>().cloned().unwrap_or_default()
}

#[test]
fn an_input_no_request_can_fill_panics_when_the_route_is_added() {
    #[derive(Input, Validate)]
    struct Body {
        name: String,
    }
    #[derive(Input, Validate)]
    struct Header {
        #[input(header = "bad name")]
        h: String,
    }
    #[derive(Input, Validate)]
    struct Map {
        #[input(query)]
        m: std::collections::BTreeMap<String, String>,
    }
    #[derive(Input, Validate)]
    struct Lines {
        #[input(query)]
        l: Vec<Line>,
    }
    #[derive(Input, Validate)]
    struct List {
        #[input(path)]
        id: Vec<String>,
    }
    async fn any<T: Input>(_: Context, input: T) -> Result<()> {
        drop(input);
        Ok(())
    }
    let ids = |i: OnlyId| i.id;
    let _ = (ids, |b: Body, h: Header, m: Map, l: Lines, i: List| {
        drop((b.name, h.h, m.m, l.l, i.id));
    });
    let _ = |l: Line| drop((l.sku, l.quantity, l.with));
    let message = panics(|app| {
        app.group("/v1/:di").get_typed("/x", any::<OnlyId>);
    });
    assert!(message.contains("GET /v1/:di/x") && message.contains("`id`"));
    assert!(
        panics(|app| {
            app.get_typed("/x", any::<Body>);
        })
        .contains("has no body")
    );
    assert!(
        panics(|app| {
            app.post_typed("/x", any::<Header>);
        })
        .contains("`bad name`")
    );
    for message in [
        panics(|app| {
            app.get_typed("/x", any::<Map>);
        }),
        panics(|app| {
            app.get_typed("/x", any::<Lines>);
        }),
        panics(|app| {
            app.get_typed("/x/:id", any::<List>);
        }),
    ] {
        assert!(message.contains("cannot fill"), "{message}");
    }
}

mod same_names {
    use super::*;

    #[derive(Deserialize, Validate, Input)]
    #[schemars(crate = "goichi::schemars", inline)]
    pub struct Bill {
        #[input(path)]
        pub id: u64,
        pub content: BillBody,
        pub amount: u32,
    }

    #[derive(Deserialize, Serialize, JsonSchema)]
    pub struct BillBody {
        pub text: String,
    }

    pub fn two_forms(app: &mut App) {
        fn one(app: &mut App) {
            #[derive(Deserialize, Validate, Input)]
            struct Form {
                first: String,
            }
            app.post_typed("/one", |_, form: Form| async { Ok(form.first) });
        }
        #[derive(Deserialize, Validate, Input)]
        struct Form {
            second: String,
        }
        one(app);
        app.post_typed("/two", |_, form: Form| async { Ok(form.second) });
    }

    #[derive(Deserialize, Serialize, Validate, Input, JsonSchema)]
    pub struct Comment {
        #[validate(required)]
        pub text: String,
        #[serde(default)]
        pub replies: Vec<Comment>,
    }

    #[derive(Deserialize, Serialize, Validate, Input, JsonSchema)]
    pub struct User {
        #[serde(skip_deserializing)]
        pub id: u64,
        pub name: String,
        #[serde(skip_serializing)]
        pub password: String,
        pub friends: Vec<Friend>,
    }

    #[derive(Deserialize, Serialize, JsonSchema)]
    pub struct Friend {
        #[serde(rename(serialize = "since", deserialize = "from"))]
        pub since: String,
    }
}

fn body_of<'a>(spec: &'a Value, path: &str) -> &'a Value {
    let schema =
        &spec["paths"][path]["post"]["requestBody"]["content"]["application/json"]["schema"];
    follow(spec, schema)
}

fn follow<'a>(spec: &'a Value, schema: &'a Value) -> &'a Value {
    match schema["$ref"].as_str() {
        Some(to) => spec.pointer(&to[1..]).unwrap_or_else(|| panic!("{to}")),
        None => schema,
    }
}

fn members(schema: &Value) -> Vec<&str> {
    let mut names: Vec<&str> = schema["properties"]
        .as_object()
        .unwrap_or_else(|| panic!("{schema}"))
        .keys()
        .map(String::as_str)
        .collect();
    names.sort_unstable();
    names
}

#[tokio::test]
async fn two_types_of_one_name_are_told_apart() {
    use same_names::*;

    let mut app = App::new();
    app.docs(Docs::new("Bills"));
    app.post_typed("/bills/:id", |_, bill: Bill| async move {
        let _ = (bill.id, bill.amount);
        Ok(bill.content)
    });
    two_forms(&mut app);
    app.post_typed("/comments", |_, comment: Comment| async { Ok(comment) });
    let spec = spec(&mut app).await;
    let bill = body_of(&spec, "/bills/{id}");
    assert_eq!(members(bill), ["amount", "content"]);
    assert_eq!(
        members(follow(&spec, &bill["properties"]["content"])),
        ["text"]
    );
    assert_eq!(members(body_of(&spec, "/one")), ["first"]);
    assert_eq!(members(body_of(&spec, "/two")), ["second"]);
    let comment = body_of(&spec, "/comments");
    let replies = follow(&spec, &comment["properties"]["replies"]["items"]);
    assert_eq!(replies, comment);
}

#[tokio::test]
async fn an_answer_is_shown_as_it_is_written() {
    use same_names::*;

    let mut app = App::new();
    app.docs(Docs::new("Users"));
    app.post_typed("/users", |_, user: User| async { Ok(user) });
    let spec = spec(&mut app).await;
    let request = body_of(&spec, "/users");
    assert_eq!(members(request), ["friends", "name", "password"]);
    let friend = follow(&spec, &request["properties"]["friends"]["items"]);
    assert_eq!(members(friend), ["from"]);
    let answer = &spec["paths"]["/users"]["post"]["responses"]["201"];
    let answer = follow(&spec, &answer["content"]["application/json"]["schema"]);
    assert_eq!(members(answer), ["friends", "id", "name"]);
    let friend = follow(&spec, &answer["properties"]["friends"]["items"]);
    assert_eq!(members(friend), ["since"]);
    let names: Vec<&String> = spec["components"]["schemas"]
        .as_object()
        .unwrap()
        .keys()
        .collect();
    assert_eq!(names, ["Friend", "FriendOutput", "User", "UserOutput"]);
}
