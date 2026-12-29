//! Serves an app as a Cloudflare Worker, compiled to WebAssembly.

use std::future::Future;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use hyper::header::{CONTENT_ENCODING, CONTENT_LENGTH, HeaderName, HeaderValue};
use hyper::{HeaderMap, Request, StatusCode, Version};
use worker::js_sys::futures::{JsFuture, spawn_local};
use worker::js_sys::{Promise, Reflect, Uint8Array};
use worker::send::SendFuture;
use worker::wasm_bindgen::prelude::wasm_bindgen;
use worker::wasm_bindgen::{self, JsCast, JsValue};
use worker::{EncodeBody, ResponseBody, web_sys};

use crate::app::{RemoteAddr, Server};
use crate::chain::Found;
use crate::conn::ConnState;
use crate::{App, Body, Context, Error, Inbound, Result};

mod bucket;
#[cfg(feature = "hub")]
mod hub;
mod limiter;
mod password;
mod queue;

pub use bucket::Bucket;
#[cfg(feature = "hub")]
pub use hub::{Connection, GoichiHub, Hub};
pub use limiter::RateLimiter;
#[cfg(feature = "jwt-keys")]
pub(crate) use password::subtle;
pub use password::{pbkdf2, verify_pbkdf2};
pub use queue::{Job, Queue, consume};

pub use worker;
/// What `#[event(fetch)]` is given: a request of the runtime.
pub use worker::web_sys::Request as WebRequest;
/// What `#[event(fetch)]` gives back: an answer of the runtime.
pub use worker::web_sys::Response as WebResponse;

#[wasm_bindgen(module = "cloudflare:workers")]
extern "C" {
    #[wasm_bindgen(thread_local_v2, js_name = env)]
    static ENV: worker::Env;
    #[wasm_bindgen(catch, js_name = waitUntil)]
    fn wait_until(work: &Promise) -> std::result::Result<(), JsValue>;
}

#[wasm_bindgen]
extern "C" {
    type Files;
    #[wasm_bindgen(method, catch)]
    fn fetch(this: &Files, req: &web_sys::Request) -> std::result::Result<Promise, JsValue>;
}

/// `Context::wait_until` for what has no `Context`.
#[cfg(feature = "httpclient")]
pub(crate) fn keep(work: impl Future<Output = ()> + 'static) {
    let work = worker::js_sys::futures::future_to_promise(async move {
        work.await;
        Ok(JsValue::UNDEFINED)
    });
    // Outside of an event it runs all the same, for as long as the runtime lets it.
    let _ = wait_until(&work);
}

/// The variables, secrets and bindings of the Worker without a request, such as the key of a
/// [`Jwt`](crate::middleware::Jwt) while the app is built. Bindings such as a database can be
/// used only in an event.
///
/// ```ignore
/// static APP: LazyLock<Worker> = LazyLock::new(|| {
///     let secret = workers::env().secret("JWT_SECRET").expect("set JWT_SECRET");
///     let mut app = App::new();
///     app.wrap(Jwt::new(secret.to_string()));
///     app.into_worker()
/// });
/// ```
pub fn env() -> worker::Env {
    ENV.with(Clone::clone)
}

/// An app that is ready to answer the requests of a Worker.
pub struct Worker(Arc<Server>);

impl App {
    /// Finalises the routes, as `serve` does on a server.
    pub fn into_worker(self) -> Worker {
        Worker(Arc::new(Server::build(self)))
    }
}

impl Worker {
    /// Sends a request for no route through the app while the Worker starts,
    /// so that its first request finds the code compiled. Call it from
    /// `#[event(start)]`. Middleware sees no `worker::Env` then.
    pub fn warm(&self) {
        let mut req = Request::new(Inbound::new(Body::empty()));
        *req.uri_mut() = hyper::Uri::from_static("/goichi-warm-up");
        let mut answer = std::pin::pin!(self.0.handle(req, ConnState::new()));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let _ = answer.as_mut().poll(&mut cx);
    }

    /// Answers one request. Handlers get the bindings of the Worker with
    /// `Context::env`. The answer is one of the runtime, so that a file of R2 or of the static
    /// assets is sent without passing through the program.
    pub async fn fetch(
        &self,
        req: WebRequest,
        env: worker::Env,
        ctx: worker::Context,
    ) -> worker::Result<WebResponse> {
        let mut req = request(&req)?;
        let peer = req
            .headers()
            .get("cf-connecting-ip")
            .and_then(|v| v.to_str().ok()?.parse().ok())
            .unwrap_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        req.extensions_mut()
            .insert(RemoteAddr(SocketAddr::new(peer, 0)));
        req.extensions_mut().insert(env);
        req.extensions_mut().insert(Arc::new(ctx));
        let res = self.0.handle(req, ConnState::new()).await;
        let (mut parts, body) = res.into_parts();
        let encode = match parts.extensions.remove::<EncodeBody>() {
            None if parts.headers.contains_key(CONTENT_ENCODING) => EncodeBody::Manual,
            set => set.unwrap_or(EncodeBody::Automatic),
        };
        let headers = web_headers(&parts.headers)?;
        let mut init = worker::ResponseBuilder::new()
            .with_status(parts.status.as_u16())
            .with_headers(worker::Headers(headers))
            .with_encode_body(encode);
        if let Some(socket) = parts.extensions.remove::<worker::WebSocket>() {
            init = init.with_websocket(socket);
        }
        let init = init.into();
        Ok(match body.into_native()? {
            ResponseBody::Empty => web_sys::Response::new_with_opt_str_and_init(None, &init),
            ResponseBody::Body(bytes) => {
                let bytes = Uint8Array::from(&*bytes);
                web_sys::Response::new_with_opt_buffer_source_and_init(Some(&bytes), &init)
            }
            ResponseBody::Stream(stream) => {
                web_sys::Response::new_with_opt_readable_stream_and_init(Some(&stream), &init)
            }
        }?)
    }
}

/// In a Worker only.
impl Context {
    /// The variables, secrets and bindings of the Worker.
    ///
    /// ```ignore
    /// let token = c.env()?.secret("TOKEN")?.to_string();
    /// ```
    pub fn env(&self) -> Result<&worker::Env> {
        self.get()
            .ok_or_else(|| Error::internal("no worker::Env: this is not a request of a Worker"))
    }

    /// Goes on with `work` after the client has its answer, such as sending a message nobody
    /// waits for. Cloudflare gives it 30 seconds. It takes values with it, not the `Context`, and
    /// has to log its own errors: nobody else sees them.
    ///
    /// ```ignore
    /// let token = c.env()?.secret("TOKEN")?.to_string();
    /// c.wait_until(async move {
    ///     if let Err(err) = notify(&token, "A new order").await {
    ///         worker::console_error!("notify: {err}");
    ///     }
    /// });
    /// ```
    pub fn wait_until(&self, work: impl Future<Output = ()> + 'static) {
        match self.get::<Arc<worker::Context>>() {
            Some(ctx) => ctx.wait_until(work),
            None => spawn_local(work),
        }
    }
}

/// Answers a request with a file of the static assets of the Worker, by the name of their
/// binding. As `App::not_found` it serves what no route takes, the start page of a single page
/// app included, which keeps its status `200` there:
///
/// ```ignore
/// app.not_found(|c: Context| workers::assets(c, "ASSETS"));
/// ```
///
/// A method other than `GET` and `HEAD` is answered `404`.
pub async fn assets(c: Context, binding: &str) -> Result<crate::Response> {
    if ![hyper::Method::GET, hyper::Method::HEAD].contains(c.method()) {
        return Err(Error::new(StatusCode::NOT_FOUND, "not found"));
    }
    let files = c.env()?.assets(binding)?;
    let init = web_sys::RequestInit::new();
    init.set_method(c.method().as_str());
    init.set_headers(web_headers(c.headers())?.as_ref());
    init.set_redirect(web_sys::RequestRedirect::Manual);
    let req = WebRequest::new_with_str_and_init(&c.uri().to_string(), &init);
    let req = req.map_err(worker::Error::from)?;
    let answer = SendFuture::new(async move {
        let files = JsValue::from(files).unchecked_into::<Files>();
        JsFuture::from(files.fetch(&req)?).await
    });
    let answer = answer.await.map_err(worker::Error::from)?;
    let answer: web_sys::Response = answer.dyn_into().map_err(worker::Error::from)?;
    let mut res = self::answer(&answer)?;
    res.extensions_mut().insert(Found);
    res.extensions_mut().insert(EncodeBody::Automatic);
    Ok(res)
}

/// A request of the runtime. Its body stays there until something reads it.
fn request(from: &WebRequest) -> worker::Result<Request<Inbound>> {
    let mut req = Request::builder()
        .method(&*from.method())
        .uri(from.url())
        .extension(worker::AbortSignal::from(from.signal()));
    if let Some(cf) = worker::Request::from(Clone::clone(from)).cf() {
        let of = |from: &JsValue, name: &str| Reflect::get(from, &name.into()).unwrap_or_default();
        let protocol = of(&of(from.as_ref(), "cf"), "httpProtocol");
        let version = match protocol.as_string().as_deref() {
            Some("HTTP/1.0") => Version::HTTP_10,
            Some("HTTP/2") => Version::HTTP_2,
            Some("HTTP/3") => Version::HTTP_3,
            _ => Version::HTTP_11,
        };
        req = req.version(version).extension(cf.clone());
    }
    let mut req = req.body(())?;
    *req.headers_mut() = headers(from.headers())?;
    let len = length(req.headers());
    let body = from.body().map(|stream| Body::native(stream, len));
    Ok(req.map(|()| Inbound::new(body.unwrap_or_default())))
}

/// An answer of the runtime, whose body stays there until something reads it.
pub(crate) fn answer(from: &WebResponse) -> worker::Result<crate::Response> {
    let headers = headers(from.headers())?;
    // The runtime unpacks a body, so its length is not the one the server gave.
    let len = length(&headers).filter(|_| !headers.contains_key(CONTENT_ENCODING));
    let body = from.body().map(|stream| Body::native(stream, len));
    let mut res = crate::Response::new(body.unwrap_or_default());
    *res.status_mut() = StatusCode::from_u16(from.status())?;
    *res.headers_mut() = headers;
    Ok(res)
}

fn headers(from: web_sys::Headers) -> worker::Result<HeaderMap> {
    let mut headers = HeaderMap::new();
    for (name, value) in worker::Headers(from).entries() {
        headers.append(
            HeaderName::from_bytes(name.as_bytes())?,
            HeaderValue::from_bytes(value.as_bytes())?,
        );
    }
    Ok(headers)
}

fn web_headers(from: &HeaderMap) -> worker::Result<web_sys::Headers> {
    let headers = web_sys::Headers::new()?;
    for (name, value) in from {
        let value = std::str::from_utf8(value.as_bytes()).map_err(|err| err.to_string())?;
        headers.append(name.as_str(), value)?;
    }
    Ok(headers)
}

fn length(headers: &HeaderMap) -> Option<u64> {
    headers.get(CONTENT_LENGTH)?.to_str().ok()?.parse().ok()
}

impl From<worker::Error> for Error {
    fn from(err: worker::Error) -> Self {
        Self::internal(err.to_string())
    }
}
