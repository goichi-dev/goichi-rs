//! Serves an app as a Cloudflare Worker, compiled to WebAssembly.

use std::future::Future;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use hyper::header::CONTENT_ENCODING;
use hyper::{Request, Response};
use worker::EncodeBody;
use worker::js_sys::futures::spawn_local;
use worker::send::SendFuture;
use worker::wasm_bindgen;
use worker::wasm_bindgen::prelude::wasm_bindgen;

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

#[wasm_bindgen(module = "cloudflare:workers")]
extern "C" {
    #[wasm_bindgen(thread_local_v2, js_name = env)]
    static ENV: worker::Env;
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
    /// `Context::env`.
    pub async fn fetch(
        &self,
        req: worker::HttpRequest,
        env: worker::Env,
        ctx: worker::Context,
    ) -> worker::Result<worker::HttpResponse> {
        let mut req = req.map(|body| Inbound::new(Body::new(body)));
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
        if parts.headers.contains_key(CONTENT_ENCODING)
            && parts.extensions.get::<EncodeBody>().is_none()
        {
            parts.extensions.insert(EncodeBody::Manual);
        }
        let body = match body.buffered() {
            Some(bytes) if bytes.is_empty() => worker::Body::empty(),
            Some(bytes) => worker::Body::from_stream(futures_util::stream::once(async move {
                Ok::<_, std::convert::Infallible>(bytes)
            }))?,
            None => worker::Body::from_stream(http_body_util::BodyDataStream::new(body))?,
        };
        Ok(Response::from_parts(parts, body))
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
        return Err(Error::new(hyper::StatusCode::NOT_FOUND, "not found"));
    }
    let files = c.env()?.assets(binding)?;
    let mut req = c.into_request()?.map(|_| Body::empty());
    req.extensions_mut().insert(worker::RequestRedirect::Manual);
    let res = SendFuture::new(files.fetch_request(req)).await?;
    let mut res = res.map(Body::new);
    res.extensions_mut().insert(Found);
    res.extensions_mut().insert(EncodeBody::Automatic);
    Ok(res)
}

impl From<worker::Error> for Error {
    fn from(err: worker::Error) -> Self {
        Self::internal(err.to_string())
    }
}
