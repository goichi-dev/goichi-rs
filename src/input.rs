use std::any::{Any, TypeId};
use std::borrow::Cow;
use std::future::Future;

use hyper::header::{HeaderName, HeaderValue, SET_COOKIE};
use hyper::{Method, StatusCode};
use schemars::JsonSchema;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::chain::BoxHandler;
use crate::context::{Reply, empty};
use crate::describe::InputDocs;
use crate::docs::{SchemaFn, schema_of};
use crate::{BoxFuture, Context, Cookie, Error, Response, Result, Validate};

/// What a typed handler reads from a request: the second argument of a handler given to `App::typed`,
/// `App::post_typed` and the like. Derive it together with `Validate`:
///
/// ```
/// use goichi::schemars::JsonSchema;
/// use goichi::{App, Context, Error, Input, Result, Validate};
///
/// #[derive(Input, Validate)]
/// struct ChangeOrder {
///     #[input(path)]
///     id: u64,
///     #[input(query)]
///     notify: Option<bool>,
///     #[input(header = "X-Tenant")]
///     tenant: String,
///     /// How many to send.
///     #[validate(min = 1, max = 99)]
///     quantity: i64,
/// }
///
/// #[derive(serde::Serialize, JsonSchema)]
/// # #[schemars(crate = "goichi::schemars")]
/// struct Order {
///     id: u64,
///     quantity: i64,
/// }
///
/// async fn change(_: Context, input: ChangeOrder) -> Result<Order> {
///     if input.id == 0 {
///         return Err(Error::not_found("order"));
///     }
///     Ok(Order { id: input.id, quantity: input.quantity })
/// }
///
/// let mut app = App::new();
/// app.put_typed("/orders/:id", change);
/// ```
///
/// | field | read from |
/// |---|---|
/// | `#[input(path)]` | the path parameter of that name; a name the route does not have panics when the route is added |
/// | `#[input(query)]` | the query string; a list takes every value of a repeated name |
/// | `#[input(header)]` | the request header, `x-tenant` for a field `x_tenant`; a list takes what is separated by commas |
/// | none | the body, JSON or a form, as `Context::bind` reads it |
///
/// `#[input(query = "q")]` gives the name when it is not that of the field. A field is read from its place and no other:
/// an `id` in the body does not reach a field marked `path`.
///
/// Leave a field out with `Option` or `#[serde(default)]`; a request without one of the others gets `400`, as does a value
/// that does not fit its type. Then the rules of `Validate` are checked, and a request that breaks one gets `422`. A body that is empty counts
/// as one without fields. A struct without fields from the body leaves the body alone, and a handler that reads nothing takes `()`.
///
/// The fields need no other derive, but a struct inside of one needs `Deserialize` and `JsonSchema`, and `Validate` if it has rules.
/// Attributes of `serde` such as `rename_all` on the struct and `rename` or `default` on a field work.
pub trait Input: Validate + Sized + Send + 'static {
    /// Reads the parts of the request, without checking the rules.
    fn read(c: &mut Context) -> impl Future<Output = Result<Self>> + Send;

    /// What the API reference says about it.
    #[doc(hidden)]
    fn docs() -> InputDocs {
        InputDocs::default()
    }
}

impl Input for () {
    async fn read(_: &mut Context) -> Result<Self> {
        Ok(())
    }
}

/// What a typed handler returns.
///
/// | type | answer |
/// |---|---|
/// | a type with `Serialize` and `JsonSchema` | JSON, `201` for `POST` and `200` for other methods |
/// | `String`, `&'static str` | `text/plain` |
/// | `Vec<u8>` | `application/octet-stream` |
/// | `()` | `204` without a body |
/// | `Answer<T>` | as `T`, with a status, headers and cookies of its own |
///
/// For anything else, such as a file, a stream or a redirect, use a handler that returns a `Response`.
#[diagnostic::on_unimplemented(
    message = "a typed handler cannot return `{Self}`",
    note = "it returns a type with `serde::Serialize` and `goichi::schemars::JsonSchema`, a `String`, a `Vec<u8>`, `()` or an `Answer` of one",
    note = "a handler that returns a `Response` is added with `get`, `post` and the like"
)]
pub trait Output: Send + 'static {
    #[doc(hidden)]
    fn content() -> Content;

    #[doc(hidden)]
    fn respond(self, status: StatusCode) -> Result<Response>;
}

/// How an answer is written and what the API reference says about it.
#[doc(hidden)]
#[derive(Clone, Copy, Debug)]
pub enum Content {
    Json(SchemaFn),
    Text,
    Bytes,
    Empty,
}

impl<T: Serialize + JsonSchema + Send + 'static> Output for T {
    fn content() -> Content {
        let id = TypeId::of::<T>();
        if is_text(id) {
            Content::Text
        } else if id == TypeId::of::<Vec<u8>>() {
            Content::Bytes
        } else if id == TypeId::of::<()>() {
            Content::Empty
        } else {
            Content::Json(schema_of::<T>())
        }
    }

    fn respond(self, status: StatusCode) -> Result<Response> {
        let reply = Reply::new(status);
        let id = TypeId::of::<T>();
        if id == TypeId::of::<()>() || matches!(status.as_u16(), 204 | 205 | 304) {
            return reply.empty();
        }
        if id == TypeId::of::<Vec<u8>>() {
            return reply.body(
                "application/octet-stream",
                take::<T, Vec<u8>>(self).unwrap_or_default(),
            );
        }
        if id == TypeId::of::<String>() {
            return reply.text(take::<T, String>(self).unwrap_or_default());
        }
        if is_text(id) {
            return reply.text(take::<T, &'static str>(self).unwrap_or_default());
        }
        reply.json(&self)
    }
}

fn is_text(id: TypeId) -> bool {
    id == TypeId::of::<String>() || id == TypeId::of::<&'static str>()
}

fn take<T: 'static, U: 'static>(value: T) -> Option<U> {
    let mut slot = Some(value);
    (&mut slot as &mut dyn Any)
        .downcast_mut::<Option<U>>()?
        .take()
}

/// The answer of a typed handler that sets its own status, headers or cookies.
///
/// ```
/// use goichi::{Answer, App, Context, Result, StatusCode};
///
/// async fn start(_: Context, (): ()) -> Result<Answer<&'static str>> {
///     Answer::new("started")
///         .status(StatusCode::ACCEPTED)
///         .header("Location", "/jobs/7")
/// }
///
/// let mut app = App::new();
/// app.post_typed("/jobs", start);
/// ```
///
/// The API reference shows the type under the usual status of the method; add the others with `Route::response_at`.
#[derive(Debug)]
pub struct Answer<T> {
    status: Option<StatusCode>,
    head: Response,
    body: T,
}

impl<T> Answer<T> {
    /// An answer with `body` and the usual status of the method.
    pub fn new(body: T) -> Self {
        Self {
            status: None,
            head: empty(StatusCode::OK),
            body,
        }
    }

    /// Sets the status. One outside 200-599 cannot be a final answer, so the client gets `500` for it. With `204`, `205`
    /// and `304` no body is sent.
    pub fn status(mut self, status: StatusCode) -> Self {
        self.status = Some(status);
        self
    }

    /// Sets a header, in place of one of the same name. It fails when the name or the value cannot be sent, such as a
    /// value with a line break.
    pub fn header(mut self, name: &str, value: impl AsRef<str>) -> Result<Self> {
        let name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| Error::internal("invalid header name"))?;
        let value = HeaderValue::from_str(value.as_ref())
            .map_err(|_| Error::internal(format!("invalid value for header {name}")))?;
        self.head.headers_mut().insert(name, value);
        Ok(self)
    }

    /// Sets a cookie, as `Context::set_cookie` does.
    pub fn cookie(mut self, c: &Context, cookie: &Cookie) -> Result<Self> {
        c.set_cookie(&mut self.head, cookie)?;
        Ok(self)
    }
}

impl<T: Output> Output for Answer<T> {
    fn content() -> Content {
        T::content()
    }

    fn respond(self, status: StatusCode) -> Result<Response> {
        let mut res = self.body.respond(self.status.unwrap_or(status))?;
        for (name, value) in self.head.headers() {
            if name == SET_COOKIE {
                res.headers_mut().append(name, value.clone());
            } else {
                res.headers_mut().insert(name, value.clone());
            }
        }
        Ok(res)
    }
}

pub(crate) fn default_status(method: &Method, content: Content) -> StatusCode {
    match content {
        Content::Empty => StatusCode::NO_CONTENT,
        _ if method == Method::POST => StatusCode::CREATED,
        _ => StatusCode::OK,
    }
}

pub(crate) fn handler<F, Fut, In, Out>(method: &Method, handler: F) -> BoxHandler
where
    F: Fn(Context, In) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Out>> + Send + 'static,
    In: Input,
    Out: Output,
{
    let status = default_status(method, Out::content());
    let handler = std::sync::Arc::new(handler);
    std::sync::Arc::new(move |mut c| {
        let handler = handler.clone();
        Box::pin(async move {
            let input = In::read(&mut c).await?;
            input.validate()?;
            handler(c, input).await?.respond(status)
        }) as BoxFuture<_>
    })
}

type Pairs<'a> = Vec<(Cow<'a, str>, Cow<'a, str>)>;

pub fn path<T: DeserializeOwned>(c: &Context, names: &[&'static str]) -> Result<T> {
    let mut pairs: Pairs<'_> = Vec::with_capacity(names.len());
    for name in names {
        if let Some(value) = c.param(name) {
            pairs.push(((*name).into(), value.into()));
        }
    }
    crate::values::read(pairs.into_iter())
}

pub fn query<T: DeserializeOwned>(c: &Context) -> Result<T> {
    c.read_query()
}

pub fn header<T: DeserializeOwned>(c: &Context, names: &[&'static str]) -> Result<T> {
    let mut pairs: Pairs<'_> = Vec::with_capacity(names.len());
    for name in names {
        for value in c.headers().get_all(*name) {
            let value = std::str::from_utf8(value.as_bytes())
                .map_err(|_| Error::bad_request(format!("invalid value for field {name}")))?;
            pairs.push(((*name).into(), value.into()));
        }
    }
    crate::values::read_headers(pairs.into_iter())
}

pub async fn body<T: DeserializeOwned>(c: &mut Context) -> Result<T> {
    let sent = c.body().await?;
    if sent.is_empty() {
        return crate::values::read(std::iter::empty());
    }
    if !c.has_form() && sent.trim_ascii_start().first() != Some(&b'{') {
        return Err(Error::bad_request("invalid JSON body"));
    }
    c.read_body().await
}
