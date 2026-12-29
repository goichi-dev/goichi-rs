use hyper::header::{CONTENT_SECURITY_POLICY, CONTENT_TYPE, ETAG, HeaderValue, IF_NONE_MATCH};
use hyper::{HeaderMap, Method, StatusCode};
use worker::send::{SendFuture, SendWrapper};

use crate::middleware::etag_matches;
use crate::{Body, Context, Error, Response, Result};

const MAX_READ: u64 = 32 << 20;
const MAX_KEY: usize = 1024;
const MAX_DELETE: usize = 1000;
const OCTET_STREAM: &str = "application/octet-stream";
const PDF: &str = "application/pdf";

/// A bucket of Cloudflare R2, which stores files under keys.
///
/// ```toml
/// [[r2_buckets]]
/// binding = "IMAGES"
/// bucket_name = "my-images"
/// ```
///
/// ```ignore
/// async fn image(c: Context) -> Result<Response> {
///     let key = format!("images/{}", c.param("name").unwrap_or_default());
///     let mut res = Bucket::of(&c, "IMAGES")?.send(&c, &key).await?;
///     res.headers_mut().insert(
///         "cache-control",
///         HeaderValue::from_static("public, max-age=86400"),
///     );
///     Ok(res)
/// }
/// ```
///
/// What it leaves out, such as lists, parts of an object and uploads in parts, is in
/// `c.env()?.bucket("IMAGES")`.
#[derive(Clone, Debug)]
pub struct Bucket(SendWrapper<worker::Bucket>);

impl Bucket {
    /// The bucket that `wrangler.toml` binds to `binding`, for the request of `c`.
    pub fn of(c: &Context, binding: &str) -> Result<Self> {
        Ok(Self::new(c.env()?.bucket(binding)?))
    }

    /// A bucket outside of a request, such as in a scheduled event.
    pub fn new(bucket: worker::Bucket) -> Self {
        Self(SendWrapper::new(bucket))
    }

    /// Stores `data` under `key`, in the place of what is there. `content_type` is what `send`
    /// tells a browser later, so check one that a client sent against the types you take.
    pub async fn put(&self, key: &str, data: impl Into<Vec<u8>>, content_type: &str) -> Result<()> {
        if !possible(key) {
            return Err(Error::internal("r2: a key has 1 to 1024 bytes"));
        }
        if content_type.is_empty() || HeaderValue::from_str(content_type).is_err() {
            return Err(Error::internal("r2: put needs a valid content type"));
        }
        let put = self
            .0
            .put(key, data.into())
            .http_metadata(worker::HttpMetadata {
                content_type: Some(content_type.to_owned()),
                ..Default::default()
            });
        SendFuture::new(put.execute()).await?;
        Ok(())
    }

    /// Reads an object into memory, `None` when there is none. One over 32 MiB is an error, as a
    /// Worker has 128 MB for all its requests: `send` has no such limit.
    pub async fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        if !possible(key) {
            return Ok(None);
        }
        SendFuture::new(async {
            let Some(object) = self.0.get(key).execute().await? else {
                return Ok(None);
            };
            if object.size() > MAX_READ {
                return Err(Error::internal(format!(
                    "r2: the object has {} bytes and get reads {MAX_READ}",
                    object.size()
                )));
            }
            match object.body() {
                Some(body) => Ok(Some(body.bytes().await?)),
                None => Ok(None),
            }
        })
        .await
    }

    /// Deletes objects. A key without one is no error. Over 1,000 keys go in several requests to R2,
    /// of which the first can succeed when a later one fails.
    pub async fn delete<K: AsRef<str>>(&self, keys: impl IntoIterator<Item = K>) -> Result<()> {
        let keys: Vec<String> = keys
            .into_iter()
            .map(|key| key.as_ref().to_owned())
            .filter(|key| possible(key))
            .collect();
        for some in keys.chunks(MAX_DELETE) {
            SendFuture::new(
                self.0
                    .delete_multiple(some.iter().map(String::as_str).collect()),
            )
            .await?;
        }
        Ok(())
    }

    /// Answers with an object as it is stored, without reading it into memory, and with `304`
    /// when the client has it already. When there is none it is the error `404`.
    ///
    /// The answer has the content type and the other headers the object was stored with. Anything but a PDF gets
    /// `Content-Security-Policy: sandbox`, so that HTML or SVG somebody uploaded cannot run
    /// scripts as a page of your site; an `<img>` is not affected. Set headers of your own on the
    /// answer. Parts of an object (`Range`) are not sent.
    pub async fn send(&self, c: &Context, key: &str) -> Result<Response> {
        let not_found = || Error::new(StatusCode::NOT_FOUND, "not found");
        if !possible(key) {
            return Err(not_found());
        }
        let head = c.method() == Method::HEAD;
        let held: Vec<_> = c.headers().get_all(IF_NONE_MATCH).iter().cloned().collect();
        SendFuture::new(async {
            let found = if head {
                self.0.head(key).await?
            } else {
                self.0.get(key).execute().await?
            };
            let object = found.ok_or_else(not_found)?;
            let stored = worker::web_sys::Headers::new().map_err(worker::Error::from)?;
            object.write_http_metadata(worker::Headers(stored.clone()))?;
            let mut headers = HeaderMap::from(worker::Headers(stored));
            headers
                .entry(CONTENT_TYPE)
                .or_insert(HeaderValue::from_static(OCTET_STREAM));
            let tag = HeaderValue::try_from(object.http_etag())
                .map_err(|err| Error::internal(err.to_string()))?;
            headers.insert(ETAG, tag);
            if !headers[CONTENT_TYPE]
                .as_bytes()
                .eq_ignore_ascii_case(PDF.as_bytes())
            {
                headers.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static("sandbox"));
            }
            let mut res = Response::new(Body::empty());
            if etag_matches(&held, &headers) {
                *res.status_mut() = StatusCode::NOT_MODIFIED;
            } else if let Some(body) = object.body()
                && let worker::ResponseBody::Stream(stream) = body.response_body()?
            {
                *res.body_mut() = Body::new(worker::Body::new(stream));
            }
            *res.headers_mut() = headers;
            Ok(res)
        })
        .await
    }
}

/// Whether R2 can have an object of this key. It refuses others with an error, which a client
/// could cause.
fn possible(key: &str) -> bool {
    (1..=MAX_KEY).contains(&key.len())
}
