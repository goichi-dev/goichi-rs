use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::Arc;

use futures_util::FutureExt;
use hyper::StatusCode;
use hyper::header::{ALLOW, CONTENT_LENGTH, CONTENT_TYPE, HeaderValue};

use crate::context::{empty, json_error};
use crate::{Context, Error, Response, Result};

/// A boxed, sendable future, as middleware and handlers return.
pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

pub(crate) type BoxHandler = Arc<dyn Fn(Context) -> BoxFuture<Result<Response>> + Send + Sync>;
pub(crate) type BoxMiddleware = Arc<dyn Middleware>;
pub(crate) type OnError = Arc<dyn Fn(&Error) -> Result<Response> + Send + Sync>;

/// Marks a response made from a handler error or a panic.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Failed;

/// Marks a `200` that answers an unknown path on purpose, such as the page of a single page app.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Found;

/// Marks the answer of an upstream of `Proxy`, whose pages goichi knows nothing about.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Proxied;

/// The error a response of goichi's own was made from, for `App::on_error`.
#[derive(Clone, Debug)]
pub(crate) struct Refusal(pub(crate) Arc<Error>);

/// The error `App::on_error` has answered, for `Error::of`.
#[derive(Clone, Debug)]
pub(crate) struct Answered(pub(crate) Arc<Error>);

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
    NotFound(Option<BoxHandler>),
    Allow {
        allow: Arc<str>,
        options: bool,
        handler: Option<BoxHandler>,
    },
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
        Box::pin(self.answer(c))
    }

    /// Every request makes this future once for each middleware and once for the handler, so it
    /// holds one `Context` and no more: see `the_future_of_a_request_stays_small`. An `async fn`
    /// would keep its parameters twice.
    #[allow(clippy::manual_async_fn)]
    fn answer(self, c: Context) -> impl Future<Output = Response> + Send {
        async move {
            let on_error = c.on_error().cloned();
            let res = match self.chain.get(self.index).cloned() {
                Some(middleware) => {
                    let next = Next {
                        chain: self.chain,
                        index: self.index + 1,
                        endpoint: self.endpoint,
                    };
                    settle(begin(move || middleware.call(c, next))).await
                }
                None => match self.endpoint {
                    Endpoint::Handler(handler) => settle(begin(move || handler(c))).await,
                    Endpoint::NotFound(None) => json_error(StatusCode::NOT_FOUND, "not found"),
                    Endpoint::NotFound(Some(handler)) => {
                        Box::pin(with_status(handler, c, StatusCode::NOT_FOUND)).await
                    }
                    Endpoint::Preflight => empty(StatusCode::NO_CONTENT),
                    Endpoint::Allow {
                        allow,
                        options,
                        handler,
                    } => {
                        let status = StatusCode::METHOD_NOT_ALLOWED;
                        let mut res = match handler {
                            _ if options => empty(StatusCode::NO_CONTENT),
                            Some(handler) => Box::pin(with_status(handler, c, status)).await,
                            None => json_error(status, "method not allowed"),
                        };
                        if let Ok(value) = HeaderValue::from_str(&allow) {
                            res.headers_mut().insert(ALLOW, value);
                        }
                        res
                    }
                },
            };
            match on_error {
                Some(on_error) => answer_error(&on_error, res),
                None => res,
            }
        }
    }
}

pub(crate) async fn with_status(handler: BoxHandler, c: Context, status: StatusCode) -> Response {
    let mut res = settle(begin(move || handler(c))).await;
    if res.status() == StatusCode::OK && res.extensions().get::<Found>().is_none() {
        *res.status_mut() = status;
    }
    res
}

/// Lets the app write the answer to an error in place of goichi. What a middleware said in
/// headers, such as `Retry-After`, stays.
pub(crate) fn answer_error(on_error: &OnError, mut res: Response) -> Response {
    let Some(Refusal(err)) = res.extensions_mut().remove() else {
        return res;
    };
    let own = std::panic::catch_unwind(AssertUnwindSafe(|| on_error(&err)));
    res.extensions_mut().insert(Answered(err));
    let mut own = match own {
        Ok(Ok(own)) => own,
        Ok(Err(err)) => {
            crate::rt::log_line!("goichi: App::on_error: {}", err.to_string().escape_debug());
            return res;
        }
        Err(_) => {
            crate::rt::log_line!("goichi: App::on_error panicked");
            return res;
        }
    };
    let (parts, _) = res.into_parts();
    for name in parts.headers.keys() {
        if name != CONTENT_TYPE && name != CONTENT_LENGTH && !own.headers().contains_key(name) {
            for value in parts.headers.get_all(name) {
                own.headers_mut().append(name.clone(), value.clone());
            }
        }
    }
    own.extensions_mut().extend(parts.extensions);
    if own.status().is_success() {
        own.extensions_mut().insert(Failed);
    }
    own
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

type Begun = std::thread::Result<BoxFuture<Result<Response>>>;

fn begin(start: impl FnOnce() -> BoxFuture<Result<Response>>) -> Begun {
    std::panic::catch_unwind(AssertUnwindSafe(start))
}

async fn settle(begun: Begun) -> Response {
    let outcome = match begun {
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
    let own = Error::new(err.status(), err.message());
    res.extensions_mut().insert(Refusal(Arc::new(own)));
    res.extensions_mut().insert(Failed);
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    fn future_size<A, B, F>(_: fn(A, B) -> F) -> usize {
        size_of::<F>()
    }

    /// glibc keeps freed blocks of up to 1032 bytes at hand for each thread. Larger ones, as in
    /// 0.0.19, take the slow way through `malloc` with every request.
    #[test]
    fn the_future_of_a_request_stays_small() {
        let size = future_size(Next::answer);
        let context = size_of::<Context>();
        assert!(size < 2 * context, "{size} bytes, a Context has {context}");
        assert!(size <= 1024, "{size} bytes");
    }
}
