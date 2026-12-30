use std::any::Any;
use std::sync::Arc;
use std::time::Duration;

use crate::body::ReadError;
use crate::chain::{OnError, Refusal};
use crate::conn::ConnState;
use crate::middleware::{Private, PrivateSeen};
use crate::router::Params;
#[cfg(not(target_family = "wasm"))]
use crate::upload::UploadRules;
use crate::upload::{Form, FormFile, MAX_FIELDS};
use crate::{Body, Error, Response, Result, RouteInfo, Validate};
use bytes::Bytes;
use hyper::header::{CONTENT_TYPE, HeaderValue};
use hyper::http::request::Parts;
use hyper::{HeaderMap, Method, Request, StatusCode};
use serde::Serialize;
use serde::de::DeserializeOwned;

static JSON: HeaderValue = HeaderValue::from_static("application/json");
static TEXT: HeaderValue = HeaderValue::from_static("text/plain; charset=utf-8");

#[cfg(feature = "proxy")]
pub(crate) enum RequestBody {
    Incoming(crate::Inbound),
    Read(Bytes),
}

/// The request a handler receives, plus helpers to build its response.
pub struct Context {
    parts: Parts,
    body: Option<crate::Inbound>,
    read: Option<Bytes>,
    form: Option<Arc<Form>>,
    params: Params,
    route: Option<Arc<RouteInfo>>,
    body_limit: usize,
    read_timeout: Duration,
    conn: Arc<ConnState>,
    on_error: Option<OnError>,
    require_content_type: bool,
}

impl Context {
    pub(crate) fn new(
        req: Request<crate::Inbound>,
        params: Params,
        route: Option<Arc<RouteInfo>>,
        body_limit: usize,
        read_timeout: Duration,
        conn: Arc<ConnState>,
    ) -> Self {
        let (parts, body) = req.into_parts();
        Self {
            parts,
            body: Some(body),
            read: None,
            form: None,
            params,
            route,
            body_limit,
            read_timeout,
            conn,
            on_error: None,
            require_content_type: false,
        }
    }

    pub(crate) fn set_on_error(&mut self, on_error: Option<OnError>) {
        self.on_error = on_error;
    }

    pub(crate) fn set_require_content_type(&mut self, on: bool) {
        self.require_content_type = on;
    }

    pub(crate) fn on_error(&self) -> Option<&OnError> {
        self.on_error.as_ref()
    }

    pub(crate) fn conn(&self) -> &Arc<ConnState> {
        &self.conn
    }

    /// A query-string parameter, decoded. When the name repeats, the first
    /// value wins.
    pub fn query(&self, name: &str) -> Option<String> {
        self.parts.uri.query()?.split('&').find_map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            (decode_form(key) == name).then(|| decode_form(value))
        })
    }

    /// Turns the context back into the request it came from, for handing
    /// to another service. Values set with `set` are in its extensions.
    /// Fails when the body has already been read, also by middleware such as
    /// `Webhook`, `Idempotency` or `Cache` (for methods other than `GET` and
    /// `HEAD`).
    pub fn into_request(self) -> Result<Request<crate::Inbound>> {
        let body = self
            .body
            .ok_or_else(|| Error::internal("request body already read"))?;
        Ok(Request::from_parts(self.parts, body))
    }

    #[cfg(feature = "proxy")]
    pub(crate) fn into_request_any(self) -> Request<RequestBody> {
        let body = match (self.body, self.read) {
            (Some(body), _) => RequestBody::Incoming(body),
            (None, read) => RequestBody::Read(read.unwrap_or_default()),
        };
        Request::from_parts(self.parts, body)
    }

    pub(crate) fn take_upgrade(&mut self) -> Option<hyper::upgrade::OnUpgrade> {
        self.parts.extensions.remove::<hyper::upgrade::OnUpgrade>()
    }

    /// The route this request matched, or `None` when it matched no route
    /// (a `404`, `405` or automatic `OPTIONS` answer).
    pub fn route(&self) -> Option<&RouteInfo> {
        self.route.as_deref()
    }

    /// A value stored on this request by `set`, usually by middleware.
    pub fn get<T: Send + Sync + 'static>(&self) -> Option<&T> {
        self.parts.extensions.get::<T>()
    }

    /// Stores a value on this request, replacing any earlier value of the
    /// same type. Middleware uses it to hand data, such as verified claims,
    /// to the handler.
    pub fn set<T: Clone + Send + Sync + 'static>(&mut self, value: T) {
        if (&value as &dyn Any).is::<Private>()
            && let Some(seen) = self.get::<PrivateSeen>()
        {
            seen.mark();
        }
        self.parts.extensions.insert(value);
    }

    /// Mutable access to the request headers, for middleware that rewrites
    /// them before the handler runs.
    pub fn headers_mut(&mut self) -> &mut HeaderMap {
        &mut self.parts.headers
    }

    /// The request method.
    pub fn method(&self) -> &Method {
        &self.parts.method
    }

    /// The address of the client's TCP connection. Behind a reverse proxy
    /// this is the proxy, not the end user.
    pub fn remote_addr(&self) -> Option<std::net::SocketAddr> {
        self.conn.peer
    }

    /// The TLS connection the request arrived on, or `None` on a plain
    /// connection. Unlike `is_https`, it cannot be claimed by the client.
    pub fn tls(&self) -> Option<&crate::tls::TlsInfo> {
        self.parts
            .extensions
            .get::<Arc<crate::tls::TlsInfo>>()
            .map(|tls| &**tls)
    }

    /// The request URI, path and query included.
    pub fn uri(&self) -> &hyper::Uri {
        &self.parts.uri
    }

    /// The request path, as sent by the client.
    pub fn path(&self) -> &str {
        self.parts.uri.path()
    }

    /// The request headers.
    pub fn headers(&self) -> &HeaderMap {
        &self.parts.headers
    }

    /// A request header as text, if present and valid.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.parts.headers.get(name).and_then(|v| v.to_str().ok())
    }

    /// A route parameter, such as `id` in `/users/:id`, percent-decoded.
    /// When a route uses the same name twice, the last value wins.
    pub fn param(&self, name: &str) -> Option<String> {
        self.params
            .iter()
            .rev()
            .find(|(k, _)| &**k == name)
            .map(|(_, v)| v.clone())
    }

    /// Reads the whole request body. It is capped at the configured body
    /// limit and must arrive within the configured read timeout, or the
    /// request fails with `408`. Once read it is kept, so middleware and the
    /// handler after it get the same bytes.
    pub async fn body(&mut self) -> Result<Bytes> {
        if let Some(read) = &self.read {
            return Ok(read.clone());
        }
        let body = self
            .body
            .take()
            .ok_or_else(|| Error::internal("request body already read"))?;
        let read = crate::body::whole(body, self.body_limit);
        let Ok(result) = crate::rt::timeout(self.read_timeout, read).await else {
            return Err(Error::new(StatusCode::REQUEST_TIMEOUT, "request timeout"));
        };
        let bytes = result.map_err(|err| match err {
            ReadError::TooLarge => {
                Error::new(StatusCode::PAYLOAD_TOO_LARGE, "request body too large")
            }
            ReadError::Broken => Error::bad_request("could not read request body"),
        })?;
        #[cfg(not(target_family = "wasm"))]
        if let Some(trace) = self.get::<crate::middleware::Traced>() {
            trace.read(&bytes);
        }
        self.read = Some(bytes.clone());
        Ok(bytes)
    }

    /// Tells `trace` the body once something has read it.
    #[cfg(not(target_family = "wasm"))]
    pub(crate) fn trace(&mut self, trace: crate::middleware::Traced) {
        if let Some(read) = &self.read {
            trace.read(read);
        }
        self.set(trace);
    }

    /// The size of a body that was not read yet, when the client said it.
    #[cfg(not(target_family = "wasm"))]
    pub(crate) fn body_size(&self) -> Option<u64> {
        http_body::Body::size_hint(self.body.as_ref()?).exact()
    }

    /// Reads the request body as JSON into `T`, without checking its rules as `bind` does. With
    /// `Config::require_content_type` a body that does not say it is JSON fails with `400`.
    pub async fn bind_json<T: DeserializeOwned>(&mut self) -> Result<T> {
        if self.require_content_type && !self.header(CONTENT_TYPE.as_str()).is_some_and(is_json) {
            return Err(Error::bad_request("the Content-Type is not JSON"));
        }
        let bytes = self.body().await?;
        serde_json::from_slice(&bytes).map_err(|_| Error::bad_request("invalid JSON body"))
    }

    /// Reads the request body into `T` and checks its rules; see `goichi::validate`. A
    /// body that cannot be read fails with `400`, and one that breaks a rule with `422`
    /// and the list of what is wrong.
    ///
    /// A `multipart/form-data` or `application/x-www-form-urlencoded` body is read as a form and
    /// any other as JSON. In a form, a field that is sent empty is `None` for an `Option`, a list takes every value of a
    /// repeated field, and a field that may be left out needs `Option` or `#[serde(default)]`: a browser sends nothing for a box
    /// that is not ticked. Files are not read into `T`; get them with `form_file`.
    pub async fn bind<T: DeserializeOwned + Validate>(&mut self) -> Result<T> {
        let value: T = self.read_body().await?;
        value.validate()?;
        Ok(value)
    }

    /// Whether the body is a form by its content type.
    pub(crate) fn has_form(&self) -> bool {
        self.header(CONTENT_TYPE.as_str())
            .is_some_and(crate::upload::is_form)
    }

    /// Reads a form or JSON, without checking rules.
    pub(crate) async fn read_body<T: DeserializeOwned>(&mut self) -> Result<T> {
        if self.has_form() {
            let form = self.form().await?;
            crate::values::read(form.pairs().map(|(k, v)| (k.into(), v.into())))
        } else {
            self.bind_json().await
        }
    }

    /// Reads the query string into `T` and checks its rules, as `bind` does for a form.
    pub fn bind_query<T: DeserializeOwned + Validate>(&self) -> Result<T> {
        let value: T = self.read_query()?;
        value.validate()?;
        Ok(value)
    }

    /// Reads the query string, without checking rules.
    pub(crate) fn read_query<T: DeserializeOwned>(&self) -> Result<T> {
        let query = self.parts.uri.query().unwrap_or("");
        let pairs = query.split('&').filter(|pair| !pair.is_empty());
        if pairs.clone().count() > MAX_FIELDS {
            return Err(Error::bad_request("too many query parameters"));
        }
        crate::values::read(pairs.map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            (decode_form(key).into(), decode_form(value).into())
        }))
    }

    /// The submitted form, read from the body: `multipart/form-data` or
    /// `application/x-www-form-urlencoded`, and empty for any other content
    /// type. The URL query is never part of it. Reads the whole body, so the
    /// body limit applies; a malformed multipart body fails with `400`.
    pub async fn form(&mut self) -> Result<Arc<Form>> {
        if let Some(form) = &self.form {
            return Ok(form.clone());
        }
        let body = self.body().await?;
        let content_type = self.header(CONTENT_TYPE.as_str()).map(str::to_owned);
        let form = Arc::new(crate::upload::parse(content_type.as_deref(), body).await?);
        self.form = Some(form.clone());
        Ok(form)
    }

    /// The first value of form field `name`; see `form`. Unlike `query` it
    /// never reads the URL, so a link cannot fill in for a form field.
    pub async fn form_value(&mut self, name: &str) -> Result<Option<String>> {
        Ok(self.form().await?.value(name).map(str::to_owned))
    }

    /// The first file uploaded as form field `name` of a multipart form.
    /// Store it with `save_upload`.
    pub async fn form_file(&mut self, name: &str) -> Result<Option<FormFile>> {
        Ok(self.form().await?.file(name).cloned())
    }

    /// Stores an uploaded file in `dir` under a new random name and returns
    /// that name. The client's file name is never used, so it cannot reach
    /// outside `dir`, overwrite a file or pick an executable extension; the
    /// extension comes from the detected type (`.bin` when there is none for
    /// it). The type is detected from the first 512 bytes as
    /// `upload::detect_content_type` does, which recognises common images,
    /// audio, video, PDF, ZIP and text but not SVG, office documents or
    /// anything it reports as `application/octet-stream`. The file is
    /// created new, never over an existing file or link, readable by the
    /// owner only on Unix (mode `0600`).
    ///
    /// A file over `rules.max_size` fails with `413` `upload too large`, a
    /// type not in `rules.types` with `415` `upload type not allowed`;
    /// nothing is left in `dir` on any error.
    #[cfg(not(target_family = "wasm"))]
    pub async fn save_upload(
        &self,
        file: &FormFile,
        dir: impl AsRef<std::path::Path>,
        rules: &UploadRules,
    ) -> Result<String> {
        crate::upload::save(file, dir.as_ref(), rules).await
    }

    /// Starts a response with the given status. A status outside 200-599
    /// cannot be a final answer, so finishing the response fails with a `500`
    /// and the message goes to the server log.
    pub fn status(&self, status: StatusCode) -> Reply {
        Reply { status }
    }

    /// A `200 OK` JSON response.
    pub fn json<T: Serialize + ?Sized>(&self, value: &T) -> Result<Response> {
        self.status(StatusCode::OK).json(value)
    }

    /// A `200 OK` plain-text response.
    pub fn text(&self, body: impl Into<String>) -> Result<Response> {
        self.status(StatusCode::OK).text(body)
    }

    /// A `204 No Content` response.
    pub fn no_content(&self) -> Result<Response> {
        Ok(empty(StatusCode::NO_CONTENT))
    }
}

/// A response whose status is set and whose body is still to come.
pub struct Reply {
    status: StatusCode,
}

impl Reply {
    pub(crate) fn new(status: StatusCode) -> Self {
        Self { status }
    }

    fn final_status(&self) -> Result<StatusCode> {
        if (200..=599).contains(&self.status.as_u16()) {
            Ok(self.status)
        } else {
            Err(Error::internal(format!(
                "status {} is outside 200-599",
                self.status.as_u16()
            )))
        }
    }

    /// Finishes the response with a JSON body.
    pub fn json<T: Serialize + ?Sized>(self, value: &T) -> Result<Response> {
        let status = self.final_status()?;
        let body = serde_json::to_vec(value)?;
        Ok(with_body(status, JSON.clone(), body.into()))
    }

    /// Finishes the response with a plain-text body.
    pub fn text(self, body: impl Into<String>) -> Result<Response> {
        Ok(with_body(
            self.final_status()?,
            TEXT.clone(),
            body.into().into(),
        ))
    }

    pub(crate) fn empty(self) -> Result<Response> {
        Ok(empty(self.final_status()?))
    }

    /// Finishes the response with any body and content type, including a
    /// streaming `Body::new(..)`.
    pub fn body(self, content_type: &str, body: impl Into<Body>) -> Result<Response> {
        let status = self.final_status()?;
        let content_type = HeaderValue::from_str(content_type)
            .map_err(|_| Error::internal("invalid content type"))?;
        let mut res = Response::new(body.into());
        *res.status_mut() = status;
        res.headers_mut().insert(CONTENT_TYPE, content_type);
        Ok(res)
    }
}

pub(crate) fn decode_form(raw: &str) -> String {
    crate::router::decode(&raw.replace('+', " "))
}

/// Whether a content type is `application/json` or `application/<name>+json`.
fn is_json(content_type: &str) -> bool {
    let kind = content_type.split(';').next().unwrap_or("").trim();
    let Some((app, name)) = kind.split_once('/') else {
        return false;
    };
    let name = name.to_ascii_lowercase();
    app.eq_ignore_ascii_case("application")
        && (name == "json" || name.strip_suffix("+json").is_some_and(|n| !n.is_empty()))
}

pub(crate) fn with_body(status: StatusCode, content_type: HeaderValue, body: Bytes) -> Response {
    let mut res = Response::new(body.into());
    *res.status_mut() = status;
    res.headers_mut().insert(CONTENT_TYPE, content_type);
    res
}

pub(crate) fn empty(status: StatusCode) -> Response {
    let mut res = Response::new(crate::Body::empty());
    *res.status_mut() = status;
    res
}

pub(crate) fn json_error(status: StatusCode, message: &str) -> Response {
    let body = serde_json::to_vec(&serde_json::json!({ "error": message })).unwrap_or_default();
    let mut res = with_body(status, JSON.clone(), body.into());
    res.extensions_mut()
        .insert(Refusal(Arc::new(Error::new(status, message))));
    res
}
