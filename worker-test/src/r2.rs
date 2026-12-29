use goichi::workers::Bucket;
use goichi::{App, Body, Context, Error, Response, Result, StatusCode};
use serde_json::json;
use worker::HttpMetadata;

const GZIPPED: &[u8] = &[
    0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 7, 0, 0x86, 0xa6, 0x10, 0x36,
    5, 0, 0, 0,
];

fn key(c: &Context) -> String {
    c.query("key").unwrap_or_default()
}

async fn put(mut c: Context) -> Result<Response> {
    let body = c.body().await?;
    let kind = c.header("content-type").unwrap_or_default().to_owned();
    Bucket::of(&c, "FILES")?.put(&key(&c), body, &kind).await?;
    c.status(StatusCode::CREATED).text("stored")
}

async fn send(c: Context) -> Result<Response> {
    Bucket::of(&c, "FILES")?.send(&c, &key(&c)).await
}

async fn read(c: Context) -> Result<Response> {
    let data = Bucket::of(&c, "FILES")?.get(&key(&c)).await?;
    let sum = |data: Vec<u8>| data.iter().map(|b| u64::from(*b)).sum::<u64>();
    c.json(&json!([data.as_ref().map(Vec::len), data.map(sum)]))
}

async fn delete(c: Context) -> Result<Response> {
    let keys = key(&c);
    Bucket::of(&c, "FILES")?.delete(keys.split(',')).await?;
    c.no_content()
}

/// Over what one request to R2 can delete.
async fn delete_many(c: Context) -> Result<Response> {
    let bucket = Bucket::of(&c, "FILES")?;
    bucket.put("many/1500", "x", "text/plain").await?;
    bucket
        .delete((0..1501).map(|i| format!("many/{i}")))
        .await?;
    bucket.delete([""; 0]).await?;
    c.json(&bucket.get("many/1500").await?.is_none())
}

/// Objects as another program stores them.
async fn foreign(c: Context) -> Result<Response> {
    let raw = c.env()?.bucket("FILES")?;
    worker::send::SendFuture::new(async {
        raw.put("foreign/bare", b"bare".to_vec()).execute().await?;
        raw.put("foreign/gzip", GZIPPED.to_vec())
            .http_metadata(HttpMetadata {
                content_type: Some("text/plain".into()),
                content_encoding: Some("gzip".into()),
                content_disposition: Some("attachment; filename=\"a.txt\"".into()),
                cache_control: Some("max-age=5".into()),
                ..HttpMetadata::default()
            })
            .execute()
            .await?;
        raw.put("foreign/broken", b"x".to_vec())
            .http_metadata(HttpMetadata {
                content_type: Some("text/html\r\nx-in: 1".into()),
                ..HttpMetadata::default()
            })
            .execute()
            .await?;
        raw.put("foreign/large", vec![b'l'; (32 << 20) + 1])
            .execute()
            .await?;
        Ok::<_, worker::Error>(())
    })
    .await?;
    c.text("stored")
}

pub fn routes(app: &mut App) {
    app.put("/worker/r2", put)
        .get("/worker/r2", send)
        .delete("/worker/r2", delete)
        .get("/worker/r2/read", read)
        .get("/worker/r2/many", delete_many)
        .get("/worker/r2/foreign", foreign)
        .get("/worker/r2/through", |c: Context| async move {
            Ok(send(c).await?.map(Body::new))
        })
        .get("/worker/r2/none", |c: Context| async move {
            Bucket::of(&c, "NO_SUCH_BINDING")?.send(&c, "a").await
        })
        .get("/worker/r2/later", |c: Context| async move {
            let bucket = Bucket::of(&c, "FILES")?;
            let key = key(&c);
            c.wait_until(async move {
                if let Err(err) = bucket.delete([key]).await {
                    worker::console_error!("r2: {err}");
                }
            });
            c.text("answered")
        })
        .get("/worker/gzip", |c: Context| async move {
            let mut res = c
                .status(StatusCode::OK)
                .body("text/plain", GZIPPED.to_vec())?;
            let value = "gzip".parse().map_err(|_| Error::internal("header"))?;
            res.headers_mut().insert("content-encoding", value);
            Ok(res)
        });
}
