use goichi::workers::{Connection, Hub};
use goichi::{App, Context, Response, Result};
use serde_json::{Value, json};

fn hub(c: &Context) -> Result<Hub> {
    let binding = c.query("binding").unwrap_or_else(|| "HUB".to_owned());
    Hub::of(c, &binding, &c.query("room").unwrap_or_default())
}

fn list(c: &Context, name: &str) -> Vec<String> {
    let listed = c.query(name).unwrap_or_default();
    let listed = listed.split(',').filter(|v| !v.is_empty());
    listed.map(str::to_owned).collect()
}

async fn connect(c: Context) -> Result<Response> {
    let mut connection = Connection::new()
        .tags(list(&c, "tags"))
        .protocol("staff")
        .origins(list(&c, "origins"));
    if let Some(until) = c.query("until") {
        connection = connection.until(until.parse().unwrap_or_default());
    }
    hub(&c)?.connect(&c, connection).await
}

async fn send(mut c: Context) -> Result<Response> {
    let message: Value = c.bind_json().await?;
    let hub = hub(&c)?;
    let count = match c.query("tags") {
        Some(_) => hub.send(list(&c, "tags"), &message).await?,
        None => hub.send_all(&message).await?,
    };
    c.json(&json!(count))
}

async fn disconnect(c: Context) -> Result<Response> {
    let count = hub(&c)?.disconnect(list(&c, "tags")).await?;
    c.json(&json!(count))
}

pub fn routes(app: &mut App) {
    app.get("/worker/hub", connect);
    app.post("/worker/hub", send);
    app.delete("/worker/hub", disconnect);
}
