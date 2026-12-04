use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;

use futures_util::FutureExt;
use hyper::body::Incoming;
use hyper::header::{ALLOW, HeaderName, HeaderValue};
use hyper::service::service_fn;
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use tokio::net::TcpListener;

use crate::context::{empty, json_error};
use crate::router::{BoxHandler, Router};
use crate::{Context, Response, Result};

const SECURITY_HEADERS: [(&str, &str); 4] = [
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "DENY"),
    ("referrer-policy", "no-referrer"),
    ("x-xss-protection", "0"),
];

/// How paths are matched against routes.
#[derive(Clone, Debug, Default)]
pub struct RoutingConfig {
    /// Treat `/users` and `/users/` as different paths.
    pub strict_slash: bool,
    /// Match literal path segments case-sensitively.
    pub case_sensitive: bool,
}

/// Application settings.
#[derive(Clone, Debug)]
pub struct Config {
    /// How paths are matched against routes.
    pub routing: RoutingConfig,
    /// The largest request body a handler may read, in bytes.
    pub body_limit: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            routing: RoutingConfig::default(),
            body_limit: 4 * 1024 * 1024,
        }
    }
}

/// A Goichi application: its routes and settings.
pub struct App {
    router: Router,
    body_limit: usize,
}

impl Default for App {
    fn default() -> Self {
        Self::new()
    }
}

impl App {
    /// Creates an application with the default settings.
    pub fn new() -> Self {
        Self::with_config(Config::default())
    }

    /// Creates an application with the given settings.
    pub fn with_config(config: Config) -> Self {
        Self {
            router: Router::new(config.routing.strict_slash, config.routing.case_sensitive),
            body_limit: config.body_limit,
        }
    }

    /// Registers a handler for `method` on `path`.
    ///
    /// Paths support `:name` parameters and a trailing `*name` catch-all.
    /// Static segments take priority over parameters, which take priority
    /// over the catch-all.
    ///
    /// # Panics
    ///
    /// When the path does not start with `/`, when the same method and path
    /// are registered twice, or when two routes give the same position
    /// different parameter names.
    pub fn route<F, Fut>(&mut self, method: Method, path: &str, handler: F) -> &mut Self
    where
        F: Fn(Context) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Response>> + Send + 'static,
    {
        assert!(
            path.starts_with('/'),
            "route {path}: path must start with /"
        );
        let handler: BoxHandler = Arc::new(move |c| Box::pin(handler(c)));
        self.router.insert(method, path, handler);
        self
    }

    /// Registers a `GET` handler. `HEAD` requests are served by it too.
    pub fn get<F, Fut>(&mut self, path: &str, handler: F) -> &mut Self
    where
        F: Fn(Context) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Response>> + Send + 'static,
    {
        self.route(Method::GET, path, handler)
    }

    /// Registers a `POST` handler.
    pub fn post<F, Fut>(&mut self, path: &str, handler: F) -> &mut Self
    where
        F: Fn(Context) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Response>> + Send + 'static,
    {
        self.route(Method::POST, path, handler)
    }

    /// Registers a `PUT` handler.
    pub fn put<F, Fut>(&mut self, path: &str, handler: F) -> &mut Self
    where
        F: Fn(Context) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Response>> + Send + 'static,
    {
        self.route(Method::PUT, path, handler)
    }

    /// Registers a `PATCH` handler.
    pub fn patch<F, Fut>(&mut self, path: &str, handler: F) -> &mut Self
    where
        F: Fn(Context) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Response>> + Send + 'static,
    {
        self.route(Method::PATCH, path, handler)
    }

    /// Registers a `DELETE` handler.
    pub fn delete<F, Fut>(&mut self, path: &str, handler: F) -> &mut Self
    where
        F: Fn(Context) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Response>> + Send + 'static,
    {
        self.route(Method::DELETE, path, handler)
    }

    /// Binds `addr` and serves until Ctrl-C. A Go-style `":3000"` listens on
    /// every interface.
    pub async fn listen(self, addr: &str) -> io::Result<()> {
        let addr = match addr.strip_prefix(':') {
            Some(port) => format!("0.0.0.0:{port}"),
            None => addr.to_owned(),
        };
        self.serve(TcpListener::bind(addr).await?).await
    }

    /// Serves on an already bound listener until Ctrl-C.
    pub async fn serve(self, listener: TcpListener) -> io::Result<()> {
        let app = Arc::new(self);
        let shutdown = tokio::signal::ctrl_c();
        tokio::pin!(shutdown);
        loop {
            let stream = tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok((stream, _)) => stream,
                    Err(err) => {
                        eprintln!("goichi: accept failed: {err}");
                        continue;
                    }
                },
                _ = &mut shutdown => return Ok(()),
            };
            let _ = stream.set_nodelay(true);
            let app = app.clone();
            tokio::spawn(async move {
                let service = service_fn(move |req| {
                    let app = app.clone();
                    async move { Ok::<_, Infallible>(app.handle(req).await) }
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    }

    async fn handle(&self, req: Request<Incoming>) -> Response {
        let mut res = self.dispatch(req).await;
        let headers = res.headers_mut();
        for (name, value) in SECURITY_HEADERS {
            headers
                .entry(HeaderName::from_static(name))
                .or_insert(HeaderValue::from_static(value));
        }
        res
    }

    async fn dispatch(&self, req: Request<Incoming>) -> Response {
        let Some(found) = self.router.find(req.uri().path()) else {
            return json_error(StatusCode::NOT_FOUND, "not found");
        };
        let method = req.method();
        let handler = found
            .handlers
            .iter()
            .find(|(m, _)| m == method)
            .or_else(|| {
                (method == Method::HEAD)
                    .then(|| found.handlers.iter().find(|(m, _)| m == Method::GET))
                    .flatten()
            });

        let Some((_, handler)) = handler else {
            let allow = allow_header(found.handlers.iter().map(|(m, _)| m));
            let mut res = if method == Method::OPTIONS {
                empty(StatusCode::NO_CONTENT)
            } else {
                json_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed")
            };
            if let Ok(value) = HeaderValue::from_str(&allow) {
                res.headers_mut().insert(ALLOW, value);
            }
            return res;
        };

        let handler = handler.clone();
        let ctx = Context::new(req, found.params, self.body_limit);
        run(handler, ctx).await
    }
}

async fn run(handler: BoxHandler, ctx: Context) -> Response {
    let outcome = match std::panic::catch_unwind(AssertUnwindSafe(|| handler(ctx))) {
        Ok(future) => AssertUnwindSafe(future).catch_unwind().await,
        Err(panic) => Err(panic),
    };
    match outcome {
        Ok(Ok(res)) => res,
        Ok(Err(err)) => {
            if !err.status().is_client_error() {
                eprintln!("goichi: handler error: {err}");
            }
            json_error(err.status(), &err.client_message())
        }
        Err(_) => {
            eprintln!("goichi: handler panicked");
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
        }
    }
}

fn allow_header<'a>(methods: impl Iterator<Item = &'a Method>) -> String {
    let mut list: Vec<&str> = methods.map(Method::as_str).collect();
    if list.contains(&"GET") && !list.contains(&"HEAD") {
        list.push("HEAD");
    }
    if !list.contains(&"OPTIONS") {
        list.push("OPTIONS");
    }
    list.join(", ")
}
