# goichi-mongo

Writes the request log of [goichi](https://crates.io/crates/goichi), the
experimental Rust web framework, to MongoDB: one document for each request, in
batches and behind the answers. The documents are those of the goichi (Go)
module `middleware/mongolog`, so a Go and a Rust app can share a collection.

It needs MongoDB 4.4 or later.

## Install

```toml
[dependencies]
goichi = "0.0.24"
goichi-mongo = "0.0.1"
mongodb = "3.10"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

## Use

```rust,no_run
use std::time::Duration;

use goichi::middleware::RequestLog;
use goichi::{App, Context};
use goichi_mongo::Writer;
use goichi_mongo::mongodb::Client;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = Client::with_uri_str(std::env::var("MONGO_URI")?).await?;
    let writer = Writer::new(client.database("app").collection("requests"));
    writer.keep_for(Duration::from_secs(90 * 24 * 3600)).await?;

    let requests = RequestLog::new(writer)
        .bodies(true)
        .secrets(["national_id"])
        .skip_paths(["/healthz"]);

    let mut app = App::new();
    app.wrap(requests.clone());
    app.get("/hello/:name", |c: Context| async move {
        let name = c.param("name").unwrap_or_default();
        RequestLog::note(&c, "user", name.clone());
        c.text(format!("Hello, {name}"))
    });
    app.listen(":3000").await?;

    requests.close().await;
    client.shutdown().await;
    Ok(())
}
```

- `_id` is the ID of the record, so a batch that is sent again after a failover
  leaves no doubles. A record MongoDB refuses, as a validator of the collection
  does, is dropped and counted; the others go in.
- Bodies are stored as text, never as documents: what a client sent does not
  become a field or an operator in the database.
- Records are kept for ever unless `keep_for` was called.
- On MongoDB 4.4 a write counts before another member of the replica set has it,
  and the last records are lost with a primary that dies. Ask for majority there
  (`w=majority` in the address), the default from MongoDB 5.0 on.
- A primary that hangs instead of dying can hold a majority write for about a
  minute after the failover. The records wait in memory meanwhile: when 16 MiB
  is not enough for a minute of your traffic, raise `RequestLog::max_bytes`.
- The `mongodb` crate is used with its feature `bson-3`. With it `mongodb::bson`
  is `bson` 3 in the whole app, also where the app asks for `bson-2`.

The tests kill, freeze and step down the primary of a replica set under load, on
MongoDB 4.4 and on the newest version, and count that each request is there once.
