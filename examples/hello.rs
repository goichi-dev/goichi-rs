use goichi::{App, Context, Error, Response, Result, StatusCode};

async fn hello(c: Context) -> Result<Response> {
    let name = c.param("name").unwrap_or_default();
    c.json(&serde_json::json!({ "message": format!("Hello, {name}") }))
}

async fn create_user(mut c: Context) -> Result<Response> {
    let body: serde_json::Value = c.bind_json().await?;
    let name = body["name"]
        .as_str()
        .ok_or_else(|| Error::bad_request("name is required"))?;
    c.status(StatusCode::CREATED)
        .json(&serde_json::json!({ "id": 1, "name": name }))
}

async fn boom(_: Context) -> Result<Response> {
    panic!("something went wrong")
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let mut app = App::new();
    app.get("/hello/:name", hello)
        .post("/users", create_user)
        .get("/files/*path", |c: Context| async move {
            c.text(c.param("path").unwrap_or_default())
        })
        .get("/boom", boom);
    app.listen(":3000").await
}
