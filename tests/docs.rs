mod common;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::{send, start};
use goichi::schemars::JsonSchema;
use goichi::{App, Context, Docs, Response, Result, StatusCode};
use serde_json::Value;
use sha2::{Digest, Sha256};

#[derive(JsonSchema)]
#[allow(dead_code)]
struct Item {
    id: u64,
    name: String,
}

async fn ok(c: Context) -> Result<Response> {
    c.text("ok")
}

fn app(docs: Docs) -> App {
    let mut app = App::new();
    app.docs(docs);
    app.get("/items/:id", ok)
        .summary("Get an item")
        .tags(["items"])
        .response::<Item>();
    app.post("/items", ok)
        .request::<Item>()
        .response_at::<Item>(StatusCode::CREATED);
    app.get("/health", ok).no_auth();
    app.get("/internal", ok).hide_doc();
    app.get("/files/*rest", ok);
    app
}

#[tokio::test]
async fn serves_spec_built_from_routes() {
    let addr = start(app(Docs::new("Items").version("2.1.0").bearer_auth())).await;
    let res = send(addr, "GET", "/docs/openapi.json", &[]).await;
    assert_eq!(res.status, 200);
    assert_eq!(res.header("content-type"), Some("application/json"));
    let spec: Value = serde_json::from_str(&res.body).unwrap();

    assert_eq!(spec["openapi"], "3.0.3");
    assert_eq!(spec["info"]["title"], "Items");
    assert_eq!(spec["info"]["version"], "2.1.0");

    let get = &spec["paths"]["/items/{id}"]["get"];
    assert_eq!(get["summary"], "Get an item");
    assert_eq!(get["tags"][0], "items");
    assert_eq!(get["parameters"][0]["name"], "id");
    assert_eq!(
        get["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/Item"
    );
    assert_eq!(get["responses"]["401"]["description"], "Unauthorized");

    let post = &spec["paths"]["/items"]["post"];
    assert_eq!(
        post["requestBody"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/Item"
    );
    assert!(post["responses"]["201"].is_object());

    assert_eq!(
        spec["paths"]["/health"]["get"]["security"],
        serde_json::json!([])
    );
    assert!(spec["paths"]["/internal"].is_null());
    assert!(spec["paths"]["/docs"].is_null());
    assert_eq!(
        spec["paths"]["/files/{rest}"]["get"]["parameters"][0]["name"],
        "rest"
    );

    let item = &spec["components"]["schemas"]["Item"];
    assert_eq!(item["properties"]["id"]["type"], "integer");
    assert_eq!(
        spec["components"]["securitySchemes"]["bearer"]["scheme"],
        "bearer"
    );
    assert_eq!(spec["security"][0]["bearer"], serde_json::json!([]));
}

#[tokio::test]
async fn serves_the_page_and_honours_options() {
    let addr = start(app(Docs::new("Items").path("/reference/").swagger_ui())).await;
    let page = send(addr, "GET", "/reference", &[]).await;
    assert_eq!(page.status, 200);
    assert_eq!(
        page.header("content-type"),
        Some("text/html; charset=utf-8")
    );
    assert!(page.body.contains("swagger-ui"));
    assert_eq!(page.body.matches("integrity=\"sha384-").count(), 2);
    let script = page.body.rsplit_once("<script>").unwrap().1;
    let script = script.split_once("</script>").unwrap().0;
    let hash = STANDARD.encode(Sha256::digest(script));
    let policy = page.header("content-security-policy").unwrap();
    assert!(
        policy.contains(&format!(
            "script-src 'self' https://cdn.jsdelivr.net 'sha256-{hash}';"
        )),
        "{policy}"
    );
    assert!(page.body.contains("/reference/openapi.json"));

    let spec: Value =
        serde_json::from_str(&send(addr, "GET", "/reference/openapi.json", &[]).await.body)
            .unwrap();
    assert!(spec.get("security").is_none());
    assert!(spec["paths"]["/items/{id}"]["get"]["responses"]["401"].is_null());
    assert_eq!(send(addr, "GET", "/docs", &[]).await.status, 404);
}

#[tokio::test]
async fn docs_stay_reachable_behind_jwt() {
    let mut app = app(Docs::new("Items").bearer_auth());
    app.wrap(goichi::middleware::Jwt::new(
        "0123456789abcdef0123456789abcdef",
    ));
    let addr = start(app).await;
    assert_eq!(send(addr, "GET", "/docs", &[]).await.status, 200);
    assert_eq!(
        send(addr, "GET", "/docs/openapi.json", &[]).await.status,
        200
    );
    assert_eq!(send(addr, "GET", "/items/1", &[]).await.status, 401);
}
