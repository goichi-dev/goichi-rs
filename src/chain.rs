use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::Arc;

use futures_util::FutureExt;
use hyper::StatusCode;
use hyper::header::{ALLOW, HeaderValue};

use crate::context::{empty, json_error};
use crate::{Context, Error, Response, Result};

/// A boxed, sendable future, as middleware and handlers return.
pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

pub(crate) type BoxHandler = Arc<dyn Fn(Context) -> BoxFuture<Result<Response>> + Send + Sync>;
pub(crate) type BoxMiddleware = Arc<dyn Middleware>;

/// Marks a response made from a handler error or a panic.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Failed;

/// Code that runs around a handler.
///
/// Any `async fn(Context, Next) -> Result<Response>` is a middleware. Call
/// `next.run(c)` to continue the chain, or return without calling it to
/// answer the request yourself.
///
/// Middleware registered with `App::wrap` runs for every request the app
/// receives, including those that end in `404`, `405` or an automatic
/// `OPTIONS` answer, and including every protocol the app serves.
pub trait Middleware: Send + Sync + 'static {
    /// Handles the request, usually by calling `next.run(c)`.
    fn call(&self, c: Context, next: Next) -> BoxFuture<Result<Response>>;
}

impl<F, Fut> Middleware for F
where
    F: Fn(Context, Next) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Response>> + Send + 'static,
{
    fn call(&self, c: Context, next: Next) -> BoxFuture<Result<Response>> {
        Box::pin(self(c, next))
    }
}

#[derive(Clone)]
pub(crate) enum Endpoint {
    Handler(BoxHandler),
    NotFound,
    Allow { allow: Arc<str>, options: bool },
    Preflight,
}

/// The rest of the middleware chain, ending in the handler.
pub struct Next {
    chain: Arc<[BoxMiddleware]>,
    index: usize,
    endpoint: Endpoint,
}

impl Next {
    pub(crate) fn new(chain: Arc<[BoxMiddleware]>, endpoint: Endpoint) -> Self {
        Self {
            chain,
            index: 0,
            endpoint,
        }
    }

    /// The rest of the middleware, ending in an empty `204` instead of the
    /// handler, so an unauthenticated preflight cannot reach the handler.
    pub(crate) fn preflight(self) -> Self {
        Self {
            endpoint: Endpoint::Preflight,
            ..self
        }
    }

    /// Runs the rest of the chain and returns its response.
    ///
    /// Errors and panics further down the chain are already turned into
    /// responses here, so the middleware that called `run` always sees the
    /// status the client will get.
    pub fn run(self, c: Context) -> BoxFuture<Response> {
        Box::pin(async move {
            match self.chain.get(self.index).cloned() {
                Some(middleware) => {
                    let next = Next {
                        chain: self.chain,
                        index: self.index + 1,
                        endpoint: self.endpoint,
                    };
                    settle(move || middleware.call(c, next)).await
                }
                None => match self.endpoint {
                    Endpoint::Handler(handler) => settle(move || handler(c)).await,
                    Endpoint::NotFound => json_error(StatusCode::NOT_FOUND, "not found"),
                    Endpoint::Preflight => empty(StatusCode::NO_CONTENT),
                    Endpoint::Allow { allow, options } => {
                        let mut res = if options {
                            empty(StatusCode::NO_CONTENT)
                        } else {
                            json_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed")
                        };
                        if let Ok(value) = HeaderValue::from_str(&allow) {
                            res.headers_mut().insert(ALLOW, value);
                        }
                        res
                    }
                },
            }
        })
    }
}

pub(crate) fn compose(chain: Vec<BoxMiddleware>, handler: BoxHandler) -> BoxHandler {
    if chain.is_empty() {
        return handler;
    }
    let chain: Arc<[BoxMiddleware]> = chain.into();
    Arc::new(move |c| {
        let next = Next::new(chain.clone(), Endpoint::Handler(handler.clone()));
        Box::pin(async move { Ok(next.run(c).await) })
    })
}

async fn settle<F>(start: F) -> Response
where
    F: FnOnce() -> BoxFuture<Result<Response>>,
{
    let outcome = match std::panic::catch_unwind(AssertUnwindSafe(start)) {
        Ok(future) => AssertUnwindSafe(future).catch_unwind().await,
        Err(panic) => Err(panic),
    };
    match outcome {
        Ok(Ok(res)) => res,
        Ok(Err(err)) => error_response(&err),
        Err(_) => {
            crate::rt::log_line!("goichi: handler panicked");
            let mut res = json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal server error");
            res.extensions_mut().insert(Failed);
            res
        }
    }
}

pub(crate) fn error_response(err: &Error) -> Response {
    if !err.status().is_client_error() {
        crate::rt::log_line!("goichi: handler error: {}", err.to_string().escape_debug());
    }
    let mut res = json_error(err.status(), &err.client_message());
    res.extensions_mut().insert(Failed);
    res
}
