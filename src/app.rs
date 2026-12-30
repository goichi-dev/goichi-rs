#[cfg(not(target_family = "wasm"))]
use std::convert::Infallible;
use std::future::Future;
#[cfg(not(target_family = "wasm"))]
use std::io;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use hyper::header::{
    ACCEPT_RANGES, CONTENT_DISPOSITION, CONTENT_ENCODING, CONTENT_LANGUAGE, CONTENT_LENGTH,
    CONTENT_LOCATION, CONTENT_RANGE, CONTENT_SECURITY_POLICY, CONTENT_TYPE, ETAG, HOST, HeaderName,
    HeaderValue, LAST_MODIFIED, REFERRER_POLICY, STRICT_TRANSPORT_SECURITY, TRAILER,
    TRANSFER_ENCODING, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS, X_XSS_PROTECTION,
};
#[cfg(not(target_family = "wasm"))]
use hyper::service::service_fn;
use hyper::{Method, Request, StatusCode, Version};
#[cfg(not(target_family = "wasm"))]
use hyper_util::rt::{TokioExecutor, TokioIo};
#[cfg(not(target_family = "wasm"))]
use hyper_util::server::conn::auto;
#[cfg(not(target_family = "wasm"))]
use tokio::net::TcpListener;
#[cfg(not(target_family = "wasm"))]
use tokio::sync::{Semaphore, mpsc};

use crate::chain::{
    BoxHandler, BoxMiddleware, Endpoint, Next, OnError, Proxied, answer_error, compose, with_status,
};
#[cfg(not(target_family = "wasm"))]
use crate::conn::{ActiveBody, Guarded, Open, PerIp};
use crate::conn::{ConnState, Limits};
use crate::context::{json_error, with_body};
use crate::docs::Docs;
use crate::route::{GroupEntry, Route, RouteEntry, RouteInfo, TypedDocs};
use crate::router::{Params, Router};
#[cfg(not(target_family = "wasm"))]
use crate::stop::{self, Stopping};
use crate::stop::{Stop, Stopper};
use crate::tls::TlsInfo;
use crate::{BoxFuture, Context, Middleware, Response, Result};

#[cfg(not(target_family = "wasm"))]
const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);
#[cfg(not(target_family = "wasm"))]
const CUT_WAIT: Duration = Duration::from_secs(1);

static SECURITY_HEADERS: [(HeaderName, HeaderValue); 4] = [
    (X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")),
    (X_FRAME_OPTIONS, HeaderValue::from_static("DENY")),
    (REFERRER_POLICY, HeaderValue::from_static("no-referrer")),
    (X_XSS_PROTECTION, HeaderValue::from_static("0")),
];
const CONTENT_POLICY: &str = "default-src 'self'; style-src 'self' 'unsafe-inline';";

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
    /// Whether `Context::bind` and `Context::bind_json` refuse a body that does not say it is JSON,
    /// with `application/json` or a type that ends in `+json`; forms stay as they are. The
    /// default is `false`: any body that is no form is read as JSON. A page of another site can
    /// send `text/plain` without a preflight, so this also closes one way to forge requests of an
    /// app with cookies.
    pub require_content_type: bool,
    /// How long a client may take to send a request: from the first byte
    /// to the end of its headers (and, on a new connection, from accepting
    /// it), and separately the whole body read by `Context::body` or
    /// `Context::bind_json`. Defeats slowloris-style trickling. The default
    /// is 60 seconds, as goichi's `ReadTimeout`.
    pub read_timeout: Duration,
    /// How long one write to the client may stay blocked because the client
    /// is not reading. It applies to each write, not to the whole response,
    /// so long downloads and quiet server-sent event streams are not cut.
    /// The default is 60 seconds, as goichi's `WriteTimeout`.
    pub write_timeout: Duration,
    /// How long a connection may sit idle between requests before it is
    /// closed. The default is 120 seconds, as goichi's `IdleTimeout`.
    pub idle_timeout: Duration,
    /// The most connections served at once, TLS handshakes in progress
    /// included. When it is reached the server stops accepting until one
    /// closes; new clients wait in the operating system's backlog. The
    /// default is 10 000. Open WebSockets are not counted here but for each
    /// route, by `Route::ws_max_connections`.
    pub max_connections: usize,
    /// The most open connections from one address, WebSockets included; one
    /// more is closed at once. The addresses of an IPv6 `/64` count as one,
    /// as in `RateLimit`. The default is `None`, no limit. It looks at the
    /// connection only, so behind a reverse proxy all clients share the place
    /// of the proxy.
    pub max_connections_per_ip: Option<usize>,
    /// Closes a connection after this many requests, so that clients spread
    /// again over the instances behind a balancer. The default is `None`, no
    /// limit.
    pub max_requests_per_connection: Option<usize>,
    /// How long the requests that are running may go on once the app was
    /// asked to stop. What still runs then is cut and `App::listen` returns
    /// an error. The default is 5 seconds, as goichi's `Listen`; zero cuts
    /// at once.
    pub shutdown_timeout: Duration,
    /// Whether every answer gets `X-Content-Type-Options`, `X-Frame-Options`,
    /// `Referrer-Policy` and `X-XSS-Protection`, and over TLS
    /// `Strict-Transport-Security`. HTML also gets a `Content-Security-Policy`
    /// that lets a page load from the app itself only, and run no script that
    /// is written into it. A header the app sets itself stays, so a page that
    /// needs more sends its own policy. The default is `true`. Turn it off
    /// when a proxy in front adds them, or when no browser reads the answers.
    pub security_headers: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            routing: RoutingConfig::default(),
            body_limit: 4 * 1024 * 1024,
            require_content_type: false,
            read_timeout: Duration::from_secs(60),
            write_timeout: Duration::from_secs(60),
            idle_timeout: Duration::from_secs(120),
            max_connections: 10_000,
            max_connections_per_ip: None,
            max_requests_per_connection: None,
            shutdown_timeout: Duration::from_secs(5),
            security_headers: true,
        }
    }
}

/// A Goichi application: its routes, middleware and settings.
pub struct App {
    router: Router,
    pub(crate) routes: Vec<RouteEntry>,
    groups: Vec<GroupEntry>,
    middleware: Vec<BoxMiddleware>,
    answers: Answers,
    docs: Vec<Docs>,
    #[cfg(feature = "mqtt")]
    mqtt: Vec<crate::mqtt::Mqtt>,
    body_limit: usize,
    require_content_type: bool,
    unknown: Vec<Unknown>,
    security_headers: bool,
    limits: Limits,
    max_connections: usize,
    max_connections_per_ip: Option<usize>,
    shutdown_timeout: Duration,
    stop: Stop,
    #[cfg(not(target_family = "wasm"))]
    pub(crate) tester: Option<Arc<Server>>,
}

/// The app's own answers in place of goichi's.
#[derive(Clone, Default)]
struct Answers {
    not_found: Option<BoxHandler>,
    method_not_allowed: Option<BoxHandler>,
    on_error: Option<OnError>,
}

/// A group that answers what none of its routes takes.
struct Unknown {
    prefix: String,
    group: usize,
    not_found: Option<BoxHandler>,
}

/// The answers of those groups, by the path below their prefix.
struct Areas {
    router: Router,
    answers: Vec<Answers>,
}

/// Routes sharing a path prefix and middleware. Created by `App::group`.
pub struct Group<'a> {
    pub(crate) app: &'a mut App,
    prefix: String,
    id: usize,
}

macro_rules! registration {
    ($ty:ty) => {
        impl $ty {
            /// Registers a handler for `method` on `path`.
            ///
            /// Paths support `:name` parameters and a trailing `*name`
            /// catch-all, which also matches an empty rest (`/files/*name`
            /// answers `/files/`, and `/files` unless `strict_slash`); an
            /// unnamed `*` is read with `param("*")`. Static segments take
            /// priority over parameters, which take priority over the
            /// catch-all.
            ///
            /// # Panics
            ///
            /// When the path does not start with `/`, when the same method
            /// and path are registered twice, or when two routes give the
            /// same position different parameter names.
            pub fn route<F, Fut>(
                &mut self,
                method: Method,
                path: &str,
                handler: F,
            ) -> Route<'_, Self>
            where
                F: Fn(Context) -> Fut + Send + Sync + 'static,
                Fut: Future<Output = Result<Response>> + Send + 'static,
            {
                let handler: BoxHandler = Arc::new(move |c| Box::pin(handler(c)) as BoxFuture<_>);
                let id = self.add(Some(method), path, handler);
                Route::new(self, id)
            }

            /// Registers a WebSocket endpoint at `path`. The upgrade request
            /// runs through the same middleware as any other `GET` route;
            /// once it is accepted, `handler` gets the request context and
            /// the open socket. Requests that are not WebSocket upgrades get
            /// `426 Upgrade Required`, and pages of another site `403` unless
            /// `Route::ws_origins` lists them. Left out of the API reference.
            #[cfg(not(target_family = "wasm"))]
            pub fn ws<F, Fut>(&mut self, path: &str, handler: F) -> Route<'_, Self>
            where
                F: Fn(Context, crate::ws::WebSocket) -> Fut + Send + Sync + 'static,
                Fut: Future<Output = ()> + Send + 'static,
            {
                let id = self.add(Some(Method::GET), path, crate::ws::handler(handler));
                let route = Route::new(self, id);
                route.hide_doc()
            }

            /// Registers a handler for every method on `path`. A route for a
            /// specific method on the same path takes priority. Left out of
            /// the API reference.
            pub fn any<F, Fut>(&mut self, path: &str, handler: F) -> Route<'_, Self>
            where
                F: Fn(Context) -> Fut + Send + Sync + 'static,
                Fut: Future<Output = Result<Response>> + Send + 'static,
            {
                let handler: BoxHandler = Arc::new(move |c| Box::pin(handler(c)) as BoxFuture<_>);
                let id = self.add(None, path, handler);
                Route::new(self, id).hide_doc()
            }

            /// Mounts a `tower` service, such as a tonic gRPC server or
            /// another framework's router, for every method on every path
            /// under `prefix`. Requests reach it through the app's
            /// middleware and keep their full path; values set by
            /// middleware (such as `Claims`) travel in the request's
            /// extensions. A path that has its own route is answered by that
            /// route alone (other methods there get `405`). Left out of the
            /// API reference.
            pub fn mount<S, B>(&mut self, prefix: &str, service: S) -> Route<'_, Self>
            where
                S: tower_service::Service<
                        hyper::Request<crate::Inbound>,
                        Response = hyper::Response<B>,
                    > + Clone
                    + Send
                    + Sync
                    + 'static,
                S::Future: Send + 'static,
                S::Error: Into<crate::BoxError>,
                B: http_body::Body<Data = bytes::Bytes> + Send + 'static,
                B::Error: Into<crate::BoxError>,
            {
                let path = format!("{}/*rest", prefix.trim_end_matches('/'));
                let id = self.add(None, &path, crate::mount::handler(service));
                Route::new(self, id).hide_doc()
            }

            /// Serves a GraphQL schema: `POST path` executes JSON requests and
            /// `GET path` serves the GraphiQL explorer. Execution runs behind
            /// the app's middleware; `Claims` and `RequestIdValue` set by it
            /// are added to the request data, so resolvers read them with
            /// `ctx.data_opt::<Claims>()`. The explorer page itself is
            /// exempt from auth; other middleware given to `wrap` on the
            /// returned route runs for it too. Requests must be `application/json`, which
            /// keeps plain HTML forms from posting queries cross-site.
            #[cfg(feature = "graphql")]
            pub fn graphql<E: async_graphql::Executor>(
                &mut self,
                path: &str,
                executor: E,
            ) -> Route<'_, Self> {
                let page = crate::graphql::page(&join("", path));
                let first = self.add(Some(Method::GET), path, page);
                Route::new(&mut *self, first).no_auth();
                let last = self.add(Some(Method::POST), path, crate::graphql::execute(executor));
                Route::span(self, first, last).hide_doc()
            }

            /// Serves a Model Context Protocol server over Streamable HTTP at
            /// `path`, behind the app's middleware, using rmcp's defaults:
            /// sessions kept in memory, and only loopback `Host` headers
            /// accepted (protection against DNS rebinding). For a public
            /// host, build the service yourself and use `mcp_service`.
            /// Tools read middleware values, such as `Claims`, from the
            /// `http::request::Parts` rmcp puts in their request context.
            #[cfg(feature = "mcp")]
            pub fn mcp<S, F>(&mut self, path: &str, factory: F) -> Route<'_, Self>
            where
                S: rmcp::ServerHandler + Send + 'static,
                F: Fn() -> S + Send + Sync + 'static,
            {
                use rmcp::transport::streamable_http_server::{
                    StreamableHttpServerConfig, StreamableHttpService,
                    session::local::LocalSessionManager,
                };
                let service = StreamableHttpService::new(
                    move || Ok(factory()),
                    std::sync::Arc::new(LocalSessionManager::default()),
                    StreamableHttpServerConfig::default(),
                );
                self.mcp_service(path, service)
            }

            /// Serves a ready-made rmcp `StreamableHttpService` at `path`,
            /// for a custom configuration such as allowed hosts or a
            /// session store.
            #[cfg(feature = "mcp")]
            pub fn mcp_service<S, M>(
                &mut self,
                path: &str,
                service: rmcp::transport::streamable_http_server::StreamableHttpService<S, M>,
            ) -> Route<'_, Self>
            where
                S: rmcp::ServerHandler + Send + 'static,
                M: rmcp::transport::streamable_http_server::SessionManager,
            {
                let id = self.add(None, path, crate::mount::handler(service));
                Route::new(self, id).hide_doc()
            }

            /// Forwards every request under `prefix` (the prefix itself
            /// included) to `proxy`'s upstreams, behind the app's middleware.
            /// Options set on the returned route, such as `wrap`, apply to the
            /// prefix and to everything under it. Left out of the API reference.
            #[cfg(feature = "proxy")]
            pub fn proxy(&mut self, prefix: &str, proxy: crate::proxy::Proxy) -> Route<'_, Self> {
                let prefix = prefix.trim_end_matches('/');
                let exact = if prefix.is_empty() { "/" } else { prefix };
                let first = self.add(None, exact, proxy.handler());
                let last = self.add(None, &format!("{prefix}/*rest"), proxy.handler());
                Route::span(self, first, last).hide_doc()
            }

            /// Serves a tonic gRPC service at `/<package.Service>/*`, behind the
            /// app's middleware. Errors raised before the service runs (a
            /// rejected token, a missing route) reach gRPC clients as gRPC
            /// statuses, such as `UNAUTHENTICATED` for `401`.
            #[cfg(feature = "grpc")]
            pub fn grpc<S, B>(&mut self, service: S) -> Route<'_, Self>
            where
                S: tonic::server::NamedService
                    + tower_service::Service<
                        hyper::Request<crate::Inbound>,
                        Response = hyper::Response<B>,
                    > + Clone
                    + Send
                    + Sync
                    + 'static,
                S::Future: Send + 'static,
                S::Error: Into<crate::BoxError>,
                B: http_body::Body<Data = bytes::Bytes> + Send + 'static,
                B::Error: Into<crate::BoxError>,
            {
                self.mount(&format!("/{}", S::NAME), service)
            }

            /// Serves a ConnectRPC router (the `connectrpc` crate) at its
            /// method paths, `/<package.Service>/<Method>`, behind the app's
            /// middleware. It answers the Connect, gRPC and gRPC-Web
            /// protocols. Handlers find values set by middleware, such as
            /// `Claims`, in `RequestContext::extensions`. To change its
            /// limits, compression or interceptors, build a
            /// `ConnectRpcService` yourself and pass it to `mount`.
            #[cfg(feature = "connect")]
            pub fn connect(&mut self, router: connectrpc::Router) -> &mut Self {
                let mut paths: Vec<String> = router.methods().map(|m| format!("/{m}")).collect();
                paths.sort();
                let service = connectrpc::ConnectRpcService::new(router);
                for path in paths {
                    let id = self.add(None, &path, crate::mount::handler(service.clone()));
                    Route::new(&mut *self, id).hide_doc();
                }
                self
            }

            /// Registers a `GET` handler. `HEAD` requests are served by it too.
            pub fn get<F, Fut>(&mut self, path: &str, handler: F) -> Route<'_, Self>
            where
                F: Fn(Context) -> Fut + Send + Sync + 'static,
                Fut: Future<Output = Result<Response>> + Send + 'static,
            {
                self.route(Method::GET, path, handler)
            }

            /// Registers a `POST` handler.
            pub fn post<F, Fut>(&mut self, path: &str, handler: F) -> Route<'_, Self>
            where
                F: Fn(Context) -> Fut + Send + Sync + 'static,
                Fut: Future<Output = Result<Response>> + Send + 'static,
            {
                self.route(Method::POST, path, handler)
            }

            /// Registers a `PUT` handler.
            pub fn put<F, Fut>(&mut self, path: &str, handler: F) -> Route<'_, Self>
            where
                F: Fn(Context) -> Fut + Send + Sync + 'static,
                Fut: Future<Output = Result<Response>> + Send + 'static,
            {
                self.route(Method::PUT, path, handler)
            }

            /// Registers a `PATCH` handler.
            pub fn patch<F, Fut>(&mut self, path: &str, handler: F) -> Route<'_, Self>
            where
                F: Fn(Context) -> Fut + Send + Sync + 'static,
                Fut: Future<Output = Result<Response>> + Send + 'static,
            {
                self.route(Method::PATCH, path, handler)
            }

            /// Registers a `DELETE` handler.
            pub fn delete<F, Fut>(&mut self, path: &str, handler: F) -> Route<'_, Self>
            where
                F: Fn(Context) -> Fut + Send + Sync + 'static,
                Fut: Future<Output = Result<Response>> + Send + 'static,
            {
                self.route(Method::DELETE, path, handler)
            }

            /// Registers a typed handler for `method` on `path`. It gets what it asks for as its second argument, read
            /// from the request and checked, and what it returns is the answer; the API reference shows both. See
            /// `Input` for what it can read and `Output` for what it can return.
            ///
            /// # Panics
            ///
            /// As `route` does, and when the input cannot be read from any request to this route: a path parameter the
            /// path does not have, a header name that is none, a field of the path, the query or a header that holds an object, or for `GET` and
            /// `HEAD` a field from the body.
            pub fn typed<F, Fut, In, Out>(
                &mut self,
                method: Method,
                path: &str,
                handler: F,
            ) -> Route<'_, Self>
            where
                F: Fn(Context, In) -> Fut + Send + Sync + 'static,
                Fut: Future<Output = Result<Out>> + Send + 'static,
                In: crate::Input,
                Out: crate::Output,
            {
                let docs = TypedDocs {
                    input: In::docs(),
                    status: crate::input::default_status(&method, Out::content()),
                    content: Out::content(),
                };
                let handler = crate::input::handler(&method, handler);
                let id = self.add(Some(method), path, handler);
                Route::new(self, id).typed_docs(docs)
            }

            /// Registers a typed `GET` handler; see `typed`. `HEAD` requests are served by it too.
            pub fn get_typed<F, Fut, In, Out>(&mut self, path: &str, handler: F) -> Route<'_, Self>
            where
                F: Fn(Context, In) -> Fut + Send + Sync + 'static,
                Fut: Future<Output = Result<Out>> + Send + 'static,
                In: crate::Input,
                Out: crate::Output,
            {
                self.typed(Method::GET, path, handler)
            }

            /// Registers a typed `POST` handler; see `typed`. Its answer has status `201`.
            pub fn post_typed<F, Fut, In, Out>(&mut self, path: &str, handler: F) -> Route<'_, Self>
            where
                F: Fn(Context, In) -> Fut + Send + Sync + 'static,
                Fut: Future<Output = Result<Out>> + Send + 'static,
                In: crate::Input,
                Out: crate::Output,
            {
                self.typed(Method::POST, path, handler)
            }

            /// Registers a typed `PUT` handler; see `typed`.
            pub fn put_typed<F, Fut, In, Out>(&mut self, path: &str, handler: F) -> Route<'_, Self>
            where
                F: Fn(Context, In) -> Fut + Send + Sync + 'static,
                Fut: Future<Output = Result<Out>> + Send + 'static,
                In: crate::Input,
                Out: crate::Output,
            {
                self.typed(Method::PUT, path, handler)
            }

            /// Registers a typed `PATCH` handler; see `typed`.
            pub fn patch_typed<F, Fut, In, Out>(
                &mut self,
                path: &str,
                handler: F,
            ) -> Route<'_, Self>
            where
                F: Fn(Context, In) -> Fut + Send + Sync + 'static,
                Fut: Future<Output = Result<Out>> + Send + 'static,
                In: crate::Input,
                Out: crate::Output,
            {
                self.typed(Method::PATCH, path, handler)
            }

            /// Registers a typed `DELETE` handler; see `typed`.
            pub fn delete_typed<F, Fut, In, Out>(
                &mut self,
                path: &str,
                handler: F,
            ) -> Route<'_, Self>
            where
                F: Fn(Context, In) -> Fut + Send + Sync + 'static,
                Fut: Future<Output = Result<Out>> + Send + 'static,
                In: crate::Input,
                Out: crate::Output,
            {
                self.typed(Method::DELETE, path, handler)
            }
        }
    };
}

registration!(App);
registration!(Group<'_>);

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
    ///
    /// # Panics
    ///
    /// When `read_timeout`, `write_timeout`, `idle_timeout` or
    /// `max_connections` is zero: none of them may be switched off. Also when
    /// `max_connections_per_ip` or `max_requests_per_connection` is zero.
    pub fn with_config(config: Config) -> Self {
        assert!(
            !config.read_timeout.is_zero(),
            "Config: read_timeout must be greater than zero"
        );
        assert!(
            !config.write_timeout.is_zero(),
            "Config: write_timeout must be greater than zero"
        );
        assert!(
            !config.idle_timeout.is_zero(),
            "Config: idle_timeout must be greater than zero"
        );
        assert!(
            config.max_connections > 0,
            "Config: max_connections must be greater than zero"
        );
        assert!(
            config.max_connections_per_ip != Some(0),
            "Config: max_connections_per_ip must be greater than zero"
        );
        assert!(
            config.max_requests_per_connection != Some(0),
            "Config: max_requests_per_connection must be greater than zero"
        );
        Self {
            limits: Limits {
                read: config.read_timeout,
                write: config.write_timeout,
                idle: config.idle_timeout,
                requests: config.max_requests_per_connection,
            },
            max_connections: config.max_connections,
            max_connections_per_ip: config.max_connections_per_ip,
            shutdown_timeout: config.shutdown_timeout,
            stop: Stop::new(config.shutdown_timeout),
            router: Router::new(config.routing.strict_slash, config.routing.case_sensitive),
            routes: Vec::new(),
            groups: Vec::new(),
            middleware: Vec::new(),
            answers: Answers::default(),
            docs: Vec::new(),
            #[cfg(feature = "mqtt")]
            mqtt: Vec::new(),
            body_limit: config.body_limit,
            require_content_type: config.require_content_type,
            unknown: Vec::new(),
            security_headers: config.security_headers,
            #[cfg(not(target_family = "wasm"))]
            tester: None,
        }
    }

    /// Adds middleware that runs for every request, in the order added.
    /// It also runs for requests that match no route, so CORS and logging
    /// see `404`, `405` and `OPTIONS` answers too.
    pub fn wrap(&mut self, middleware: impl Middleware) -> &mut Self {
        self.middleware.push(Arc::new(middleware));
        self
    }

    /// Answers a request that matches no route, instead of `404 {"error":"not found"}`. An answer with
    /// status `200` is sent as `404`; any other status stays. App middleware runs before it, so
    /// behind `Jwt` only a client with a token gets here.
    ///
    /// To serve the page of a single-page app under every path, use a route `/*path`.
    pub fn not_found<F, Fut>(&mut self, handler: F) -> &mut Self
    where
        F: Fn(Context) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Response>> + Send + 'static,
    {
        self.answers.not_found = Some(Arc::new(move |c| Box::pin(handler(c))));
        self
    }

    /// Answers a request whose path has a route, but none for its method, instead of
    /// `405 {"error":"method not allowed"}`. An answer with status `200` is sent as `405`; any other
    /// status stays. The header `Allow` is set for you.
    pub fn method_not_allowed<F, Fut>(&mut self, handler: F) -> &mut Self
    where
        F: Fn(Context) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Response>> + Send + 'static,
    {
        self.answers.method_not_allowed = Some(Arc::new(move |c| Box::pin(handler(c))));
        self
    }

    /// Writes the answer to every error in place of goichi's `{"error":"..."}`: errors that handlers and middleware
    /// return, panics, and what goichi refuses itself, such as `404`, `413` or the `401` of `Jwt`. Headers a middleware
    /// set, such as `WWW-Authenticate` or `Retry-After`, are kept.
    ///
    /// The message of an error with status `5xx` can hold internal details. It is in the log already: send
    /// `client_message` to the client.
    ///
    /// ```
    /// use goichi::{App, Reply};
    ///
    /// let mut app = App::new();
    /// app.on_error(|err, reply| {
    ///     reply.json(&serde_json::json!({ "code": err.status().as_u16(), "message": err.client_message() }))
    /// });
    /// ```
    ///
    /// A client of gRPC gets its `grpc-status` as before. When the handler fails, goichi's own answer is sent.
    pub fn on_error(
        &mut self,
        handler: impl Fn(&crate::Error, crate::Reply) -> Result<Response> + Send + Sync + 'static,
    ) -> &mut Self {
        self.answers.on_error = Some(Arc::new(move |err| {
            handler(err, crate::Reply::new(err.status()))
        }));
        self
    }

    /// Serves a generated API reference. The routes are read when the app
    /// starts serving, so routes registered after this call are included.
    pub fn docs(&mut self, docs: Docs) -> &mut Self {
        self.docs.push(docs);
        self
    }

    /// Answers `GET path` with `200 OK` in plain text, for a load balancer or an orchestrator that
    /// asks whether the app is up. It needs no token behind `Jwt` and is left out of the API
    /// reference. It says that the app answers, not that its database does.
    pub fn health_check(&mut self, path: &str) -> &mut Self {
        self.get(path, |c: Context| async move { c.text("OK") })
            .no_auth()
            .hide_doc();
        self
    }

    /// Runs an MQTT broker beside the HTTP server, started when the app
    /// starts serving.
    #[cfg(feature = "mqtt")]
    pub fn mqtt(&mut self, broker: crate::mqtt::Mqtt) -> &mut Self {
        self.mqtt.push(broker);
        self
    }

    /// Starts a group of routes under `prefix`, with middleware of its own.
    pub fn group(&mut self, prefix: &str) -> Group<'_> {
        let prefix = join("", prefix);
        let id = self.add_group(None);
        Group {
            app: self,
            prefix,
            id,
        }
    }

    fn add(&mut self, method: Option<Method>, path: &str, handler: BoxHandler) -> usize {
        self.add_route(method, join("", path), handler, None)
    }

    fn add_group(&mut self, parent: Option<usize>) -> usize {
        self.groups.push(GroupEntry {
            parent,
            middleware: Vec::new(),
        });
        self.groups.len() - 1
    }

    fn add_route(
        &mut self,
        method: Option<Method>,
        path: String,
        handler: BoxHandler,
        group: Option<usize>,
    ) -> usize {
        let id = self.routes.len();
        self.router.insert(method.clone(), &path, id);
        self.routes.push(RouteEntry {
            info: RouteInfo::new(method, path),
            handler,
            middleware: Vec::new(),
            group,
        });
        id
    }

    /// A handle that stops this app from code. Take it before `listen`,
    /// which takes the app.
    pub fn stopper(&self) -> Stopper {
        Stopper(self.stop.clone())
    }

    /// Binds `addr` and serves until the app is asked to stop: by Ctrl-C, by
    /// SIGTERM (what systemd and containers send) or by a `Stopper`. A
    /// Go-style `":3000"` listens on every interface.
    ///
    /// New connections are refused from then on, and the requests that are
    /// running have `Config::shutdown_timeout` to finish. This returns once
    /// they have, so what the app closes itself, such as a database pool,
    /// goes after it. It fails with `TimedOut` when some had to be cut.
    #[cfg(not(target_family = "wasm"))]
    pub async fn listen(self, addr: &str) -> io::Result<()> {
        self.serve(TcpListener::bind(listen_addr(addr)).await?)
            .await
    }

    /// Serves on an already bound listener until the app is asked to stop;
    /// see `listen`.
    ///
    /// The tokio runtime must have its timers enabled, as `#[tokio::main]`
    /// does (`enable_all` or `enable_time` on a hand-built runtime): the
    /// connection timeouts depend on them. Without timers this returns an
    /// error before accepting anything.
    #[cfg(not(target_family = "wasm"))]
    pub async fn serve(self, listener: TcpListener) -> io::Result<()> {
        self.run(listener, None).await
    }

    /// Like `listen`, over HTTPS, with HTTP/2 and HTTP/1.1 chosen through
    /// ALPN. Requests see `Context::is_https` as `true` and
    /// `Context::tls` as `Some`, and cookies get `Secure`.
    ///
    /// Each connection must finish its handshake within the config's
    /// handshake timeout; a failed or stalled handshake only drops that
    /// connection. Failures are reported on stderr at most once a minute,
    /// with a count, so a scanner cannot flood the log.
    #[cfg(not(target_family = "wasm"))]
    #[cfg(feature = "tls")]
    pub async fn listen_tls(self, addr: &str, tls: crate::tls::TlsConfig) -> io::Result<()> {
        self.serve_tls(TcpListener::bind(listen_addr(addr)).await?, tls)
            .await
    }

    /// Serves HTTPS on an already bound listener; see `listen_tls`.
    #[cfg(not(target_family = "wasm"))]
    #[cfg(feature = "tls")]
    pub async fn serve_tls(
        self,
        listener: TcpListener,
        tls: crate::tls::TlsConfig,
    ) -> io::Result<()> {
        self.run(listener, Some(tls.acceptor())).await
    }

    /// An app that answers every request with `308 Permanent Redirect` to
    /// the same path and query over HTTPS, for the plain-HTTP port next to
    /// `listen_tls`. The target host is the request's own host with its
    /// port replaced by `https_port` (left out when it is 443).
    ///
    /// The host is checked strictly (letters, digits, `-` and `.`, or a
    /// bracketed IPv6 address, at most 253 characters); a missing or
    /// malformed host gets `400`, so the redirect cannot be bent into a
    /// `Location` of the client's choosing beyond the host it asked for.
    ///
    #[cfg_attr(feature = "tls", doc = "```no_run")]
    #[cfg_attr(not(feature = "tls"), doc = "```ignore")]
    /// # async fn run(app: goichi::App, tls: goichi::tls::TlsConfig) -> std::io::Result<()> {
    /// tokio::try_join!(
    ///     goichi::App::https_redirect(443).listen(":80"),
    ///     app.listen_tls(":443", tls),
    /// )?;
    /// # Ok(()) }
    /// ```
    pub fn https_redirect(https_port: u16) -> App {
        let mut app = App::new();
        app.wrap(move |c: Context, _next: crate::Next| async move {
            Ok(crate::redirect::to_https(&c, https_port))
        });
        app
    }

    #[cfg(not(target_family = "wasm"))]
    #[cfg_attr(not(feature = "mqtt"), allow(unused_mut))]
    async fn run(mut self, listener: TcpListener, tls: Option<Acceptor>) -> io::Result<()> {
        require_timers().await?;
        let signals = stop::signals()?;
        if self.stop.begun() {
            return Ok(());
        }
        #[cfg(feature = "mqtt")]
        for broker in std::mem::take(&mut self.mqtt) {
            broker.start()?;
        }
        let slots = Arc::new(Semaphore::new(self.max_connections));
        let per_ip = self.max_connections_per_ip.map(PerIp::new);
        let limit = self.shutdown_timeout;
        let server = Arc::new(Server::build(self));
        let (open, mut closed) = mpsc::channel(1);
        let stop = server.stop.clone();
        let stopped = async {
            tokio::select! {
                _ = signals => stop.begin(),
                _ = stop.wait() => {}
            }
        };
        tokio::pin!(stopped);
        loop {
            let slot = tokio::select! {
                biased;
                _ = &mut stopped => break,
                slot = slots.clone().acquire_owned() => match slot {
                    Ok(slot) => slot,
                    Err(_) => break,
                },
            };
            let (stream, peer) = tokio::select! {
                biased;
                _ = &mut stopped => break,
                accepted = listener.accept() => match accepted {
                    Ok(accepted) => accepted,
                    Err(err) => {
                        eprintln!("goichi: accept failed: {err}");
                        tokio::time::sleep(ACCEPT_BACKOFF).await;
                        continue;
                    }
                },
            };
            let place = match &per_ip {
                None => None,
                Some(per_ip) => match per_ip.enter(peer.ip()) {
                    Some(place) => Some(place),
                    None => continue,
                },
            };
            let _ = stream.set_nodelay(true);
            let open = Some(Open::new(open.clone(), place));
            match &tls {
                None => {
                    let server = server.clone();
                    tokio::spawn(async move {
                        serve_connection(server, stream, peer, None, open).await;
                        drop(slot);
                    });
                }
                #[cfg(feature = "tls")]
                Some(acceptor) => {
                    let acceptor = acceptor.clone();
                    let server = server.clone();
                    tokio::spawn(async move {
                        let accepted = tokio::select! {
                            biased;
                            accepted = acceptor.accept(stream, peer) => accepted,
                            _ = server.stop.wait() => None,
                        };
                        if let Some((stream, info)) = accepted {
                            let tls = Some(Arc::new(info));
                            serve_connection(server, stream, peer, tls, open).await;
                        }
                        drop(slot);
                    });
                }
                #[cfg(not(feature = "tls"))]
                Some(never) => match *never {},
            }
        }
        drop(listener);
        drop(open);
        if tokio::time::timeout(limit, closed.recv()).await.is_err() {
            stop.end();
            let _ = tokio::time::timeout(CUT_WAIT, closed.recv()).await;
        }
        if stop.was_cut() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("goichi: cut requests that still ran {limit:?} after the stop"),
            ));
        }
        Ok(())
    }
}

#[cfg(feature = "tls")]
type Acceptor = crate::tls::config::Acceptor;

#[cfg(not(target_family = "wasm"))]
#[cfg(not(feature = "tls"))]
enum Acceptor {}

#[cfg(not(target_family = "wasm"))]
fn listen_addr(addr: &str) -> String {
    match addr.strip_prefix(':') {
        Some(port) => format!("0.0.0.0:{port}"),
        None => addr.to_owned(),
    }
}

#[cfg(not(target_family = "wasm"))]
async fn require_timers() -> io::Result<()> {
    match tokio::spawn(async { tokio::time::sleep(Duration::ZERO).await }).await {
        Ok(()) => Ok(()),
        Err(_) => Err(io::Error::other(
            "goichi: the tokio runtime has no timers; build it with enable_all() or enable_time(), as #[tokio::main] does",
        )),
    }
}

#[cfg(not(target_family = "wasm"))]
fn is_event_stream(res: &Response) -> bool {
    res.headers()
        .get(CONTENT_TYPE)
        .is_some_and(|v| v.as_bytes().starts_with(b"text/event-stream"))
}

#[cfg(not(target_family = "wasm"))]
pub(crate) async fn serve_connection<I>(
    server: Arc<Server>,
    io: I,
    peer: std::net::SocketAddr,
    tls: Option<Arc<TlsInfo>>,
    open: Option<Open>,
) where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let stop = server.stop.clone();
    let state = ConnState::new(server.limits, stop.clone(), open, peer);
    let conn_state = state.clone();
    let driven = state.clone();
    let io = Guarded::new(io, state.clone());
    let service = service_fn(move |mut req: Request<crate::Inbound>| {
        let active = state.begin();
        let close = state.is_last_request() && req.version() < Version::HTTP_2;
        let get = req.method() == Method::GET;
        if let Some(tls) = &tls {
            req.extensions_mut().insert(tls.clone());
        }
        let server = server.clone();
        let answer = server.handle(req, state.clone());
        async move {
            let mut res = answer.await;
            if res.status() == StatusCode::SWITCHING_PROTOCOLS {
                active.state().upgrade();
            } else if close {
                res.headers_mut()
                    .insert(hyper::header::CONNECTION, HeaderValue::from_static("close"));
            }
            let events = get && is_event_stream(&res);
            Ok::<_, Infallible>(res.map(|body| ActiveBody::new(body, active, events)))
        }
    });
    let conn = async move {
        let builder = auto::Builder::new(TokioExecutor::new());
        let conn = builder.serve_connection_with_upgrades(TokioIo::new(io), service);
        tokio::pin!(conn);
        let stopping = Stopping::new(stop.clone());
        tokio::pin!(stopping);
        let used_up = tokio::select! {
            biased;
            _ = conn.as_mut() => return,
            _ = stopping.as_mut() => false,
            _ = conn_state.used_up() => true,
        };
        conn.as_mut().graceful_shutdown();
        if used_up {
            tokio::select! {
                biased;
                _ = conn.as_mut() => return,
                _ = stopping => {}
            }
        }
        tokio::select! {
            biased;
            _ = conn => {}
            _ = stop.time_up(|| conn_state.is_busy()) => {}
        }
    };
    driven.drive(conn).await;
}

impl Group<'_> {
    /// Adds middleware that runs for every route in this group and its
    /// sub-groups, inside the app's middleware.
    pub fn wrap(&mut self, middleware: impl Middleware) -> &mut Self {
        self.app.groups[self.id]
            .middleware
            .push(Arc::new(middleware));
        self
    }

    /// Answers a request below the group's prefix that no route takes, behind the group's middleware.
    /// Without this or `guard_unknown` such a request skips that middleware, and a client without a
    /// token learns from a `404` which paths do not exist.
    ///
    /// An answer with status `200` is sent as `404`; any other status stays. A path that exists for other methods
    /// is answered by `App::method_not_allowed`, behind the group's middleware too, and `OPTIONS` with `204`
    /// as before. Of nested groups the innermost one that has this answers.
    ///
    /// # Panics
    ///
    /// When the app starts, if two groups of the same prefix have it.
    pub fn not_found<F, Fut>(&mut self, handler: F) -> &mut Self
    where
        F: Fn(Context) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Response>> + Send + 'static,
    {
        self.unknown(Some(Arc::new(move |c| Box::pin(handler(c)))))
    }

    /// Like `not_found`, with the answer of the app: its own `not_found` or goichi's.
    ///
    /// ```
    /// # use goichi::{App, Context, middleware::Jwt};
    /// # let mut app = App::new();
    /// # let secret = "0123456789abcdef0123456789abcdef";
    /// let mut admin = app.group("/admin");
    /// admin.wrap(Jwt::new(secret));
    /// admin.get("/users", |c: Context| async move { c.text("users") });
    /// admin.guard_unknown(); // /admin/none is a 401 without a token too
    /// ```
    pub fn guard_unknown(&mut self) -> &mut Self {
        self.unknown(None)
    }

    fn unknown(&mut self, not_found: Option<BoxHandler>) -> &mut Self {
        self.app.unknown.push(Unknown {
            prefix: self.prefix.clone(),
            group: self.id,
            not_found,
        });
        self
    }

    /// Starts a sub-group under this group's prefix.
    pub fn group(&mut self, prefix: &str) -> Group<'_> {
        let prefix = join(&self.prefix, prefix);
        let id = self.app.add_group(Some(self.id));
        Group {
            app: &mut *self.app,
            prefix,
            id,
        }
    }

    fn add(&mut self, method: Option<Method>, path: &str, handler: BoxHandler) -> usize {
        let path = join(&self.prefix, path);
        self.app.add_route(method, path, handler, Some(self.id))
    }
}

fn join(prefix: &str, path: &str) -> String {
    assert!(
        path.starts_with('/'),
        "route {path}: path must start with /"
    );
    let prefix = prefix.trim_end_matches('/');
    if path == "/" && !prefix.is_empty() {
        prefix.to_owned()
    } else {
        format!("{prefix}{path}")
    }
}

struct CompiledRoute {
    info: Arc<RouteInfo>,
    handler: BoxHandler,
}

pub(crate) struct Server {
    limits: Limits,
    router: Router,
    routes: Vec<CompiledRoute>,
    middleware: Arc<[BoxMiddleware]>,
    answers: Answers,
    body_limit: usize,
    require_content_type: bool,
    areas: Option<Areas>,
    security_headers: bool,
    stop: Stop,
}

impl Server {
    pub(crate) fn build(mut app: App) -> Self {
        for docs in std::mem::take(&mut app.docs) {
            let spec = Bytes::from(
                serde_json::to_vec(&docs.spec(&app.routes, app.answers.on_error.is_none()))
                    .expect("OpenAPI document serializes"),
            );
            let page = Bytes::from(docs.page());
            let policy = HeaderValue::from_str(&docs.policy()).expect("a policy is a header");
            let spec_path = docs.spec_path();
            for (path, content_type, body) in [
                (
                    spec_path,
                    HeaderValue::from_static("application/json"),
                    spec,
                ),
                (
                    docs.path.clone(),
                    HeaderValue::from_static("text/html; charset=utf-8"),
                    page,
                ),
            ] {
                let policy = policy.clone();
                let handler: BoxHandler = Arc::new(move |_| {
                    let mut res = with_body(StatusCode::OK, content_type.clone(), body.clone());
                    res.headers_mut()
                        .insert(CONTENT_SECURITY_POLICY, policy.clone());
                    Box::pin(async move { Ok(res) }) as BoxFuture<_>
                });
                let id = app.add_route(Some(Method::GET), path, handler, None);
                app.routes[id].info.no_auth = true;
                app.routes[id].info.hidden = true;
            }
        }

        let groups = app.groups;
        let around = |group: Option<usize>| {
            let mut lineage: Vec<usize> =
                std::iter::successors(group, |&id| groups[id].parent).collect();
            lineage.reverse();
            lineage
                .into_iter()
                .flat_map(|id| groups[id].middleware.iter().cloned())
                .collect::<Vec<BoxMiddleware>>()
        };
        let areas = (!app.unknown.is_empty()).then(|| {
            let mut router = app.router.like();
            let answers = std::mem::take(&mut app.unknown)
                .into_iter()
                .enumerate()
                .map(|(id, unknown)| {
                    let prefix = unknown.prefix.trim_end_matches('/');
                    if !prefix.is_empty() {
                        router.insert(None, prefix, id);
                    }
                    router.insert(None, &format!("{prefix}/*"), id);
                    let behind = |answer: Option<BoxHandler>, status, message| {
                        let last: BoxHandler = Arc::new(move |c| {
                            let answer = answer.clone();
                            Box::pin(async move {
                                Ok(match answer {
                                    Some(answer) => with_status(answer, c, status).await,
                                    None => json_error(status, message),
                                })
                            })
                        });
                        Some(compose(around(Some(unknown.group)), last))
                    };
                    Answers {
                        not_found: behind(
                            unknown.not_found.or_else(|| app.answers.not_found.clone()),
                            StatusCode::NOT_FOUND,
                            "not found",
                        ),
                        method_not_allowed: behind(
                            app.answers.method_not_allowed.clone(),
                            StatusCode::METHOD_NOT_ALLOWED,
                            "method not allowed",
                        ),
                        on_error: None,
                    }
                })
                .collect();
            Areas { router, answers }
        });
        let routes = app
            .routes
            .into_iter()
            .map(|route| {
                let mut chain = around(route.group);
                chain.extend(route.middleware);
                CompiledRoute {
                    info: Arc::new(route.info),
                    handler: compose(chain, route.handler),
                }
            })
            .collect();
        Self {
            limits: app.limits,
            router: app.router,
            routes,
            middleware: app.middleware.into(),
            answers: app.answers,
            body_limit: app.body_limit,
            require_content_type: app.require_content_type,
            areas,
            security_headers: app.security_headers,
            stop: app.stop,
        }
    }

    /// The request goes into the `Context` before the future is made, which so holds no copy of
    /// it. What the app wrote runs when the future is polled.
    pub(crate) fn handle(
        self: Arc<Self>,
        mut req: Request<crate::Inbound>,
        conn: Arc<ConnState>,
    ) -> impl Future<Output = Response> + Send + 'static {
        let normal = crate::path::normalize(req.uri());
        let refused = match normal {
            Err(_) => Some((StatusCode::URI_TOO_LONG, "request target too long")),
            Ok(uri) => {
                if let Some(uri) = uri {
                    *req.uri_mut() = uri;
                }
                (!one_host(&mut req)).then_some((StatusCode::BAD_REQUEST, "malformed request"))
            }
        };
        let grpc = req
            .headers()
            .get(CONTENT_TYPE)
            .is_some_and(|v| v.as_bytes().starts_with(b"application/grpc"));
        let hsts = req
            .extensions()
            .get::<Arc<TlsInfo>>()
            .and_then(|tls| tls.hsts.clone());
        let bodyless = req.method() == Method::HEAD && req.version() == Version::HTTP_2;
        let (endpoint, params, route) = self.resolve(&req);
        let on_error = self.answers.on_error.as_ref().filter(|_| !grpc);
        let mut ctx = Context::new(req, params, route, self.body_limit, self.limits.read, conn);
        ctx.set_on_error(on_error.cloned());
        ctx.set_require_content_type(self.require_content_type);
        let answer = match refused {
            None => Next::new(self.middleware.clone(), endpoint).run(ctx),
            Some((status, message)) => {
                let res = json_error(status, message);
                let res = match on_error {
                    Some(on_error) => answer_error(on_error, res),
                    None => res,
                };
                Box::pin(std::future::ready(res)) as BoxFuture<Response>
            }
        };
        async move {
            let res = answer.await;
            self.finish(res, grpc, bodyless, hsts)
        }
    }

    fn finish(
        &self,
        mut res: Response,
        grpc: bool,
        bodyless: bool,
        hsts: Option<HeaderValue>,
    ) -> Response {
        if grpc {
            res = grpc_status(res);
        }
        let own = res.extensions().get::<Proxied>().is_none();
        let headers = res.headers_mut();
        if self.security_headers {
            for (name, value) in &SECURITY_HEADERS {
                headers.entry(name).or_insert_with(|| value.clone());
            }
            if let Some(hsts) = hsts {
                headers.entry(STRICT_TRANSPORT_SECURITY).or_insert(hsts);
            }
            if own && is_html(headers) {
                headers
                    .entry(CONTENT_SECURITY_POLICY)
                    .or_insert(HeaderValue::from_static(CONTENT_POLICY));
            }
        }
        match res.status() {
            StatusCode::NO_CONTENT | StatusCode::RESET_CONTENT => {
                *res.body_mut() = crate::Body::empty();
                res.headers_mut().remove(CONTENT_LENGTH);
            }
            StatusCode::NOT_MODIFIED => *res.body_mut() = crate::Body::empty(),
            _ if bodyless => res = head_only(res),
            _ => {}
        }
        res
    }

    /// The answers for a path no route takes: of the innermost group around it that has some, or
    /// else of the app.
    fn unknown(&self, path: &str) -> (&Answers, Params) {
        if let Some(areas) = &self.areas
            && let Some(found) = areas.router.find(path)
            && let Some(&(_, id)) = found.handlers.first()
        {
            return (&areas.answers[id], found.params);
        }
        (&self.answers, Vec::new())
    }

    fn resolve(&self, req: &Request<crate::Inbound>) -> (Endpoint, Params, Option<Arc<RouteInfo>>) {
        let Some(found) = self.router.find(req.uri().path()) else {
            let (answers, params) = self.unknown(req.uri().path());
            let endpoint = Endpoint::NotFound(answers.not_found.clone());
            return (endpoint, params, None);
        };
        let method = req.method();
        let id = found
            .handlers
            .iter()
            .find(|(m, _)| m.as_ref() == Some(method))
            .or_else(|| {
                (method == Method::HEAD)
                    .then(|| {
                        found
                            .handlers
                            .iter()
                            .find(|(m, _)| m.as_ref() == Some(&Method::GET))
                    })
                    .flatten()
            })
            .or_else(|| found.handlers.iter().find(|(m, _)| m.is_none()))
            .map(|&(_, id)| id);

        match id {
            Some(id) => {
                let route = &self.routes[id];
                (
                    Endpoint::Handler(route.handler.clone()),
                    found.params,
                    Some(route.info.clone()),
                )
            }
            None => {
                let (answers, params) = self.unknown(req.uri().path());
                let allow = allow_header(found.handlers.iter().filter_map(|(m, _)| m.as_ref()));
                let endpoint = Endpoint::Allow {
                    allow: allow.into(),
                    options: method == Method::OPTIONS,
                    handler: answers.method_not_allowed.clone(),
                };
                (endpoint, params, None)
            }
        }
    }
}

fn is_html(headers: &hyper::HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.as_bytes().get(..9))
        .is_some_and(|kind| kind.eq_ignore_ascii_case(b"text/html"))
}

/// Makes `Host` name the host of the request target when that has one, as RFC
/// 9112 asks, so nothing reads one host while the cache key holds another. HTTP/2
/// names it there only. A
/// request with two `Host` headers and no such target is refused.
fn one_host(req: &mut Request<crate::Inbound>) -> bool {
    let target = req.uri().authority().map(|a| {
        let a = a.as_str();
        HeaderValue::from_str(a.rsplit_once('@').map_or(a, |(_, host)| host))
    });
    match target {
        Some(Ok(host)) => {
            req.headers_mut().insert(HOST, host);
            true
        }
        Some(Err(_)) => false,
        None => req.headers().get_all(HOST).iter().nth(1).is_none(),
    }
}

/// Drops the body of an answer to `HEAD` and keeps its length. hyper does so
/// on HTTP/1 only; on HTTP/2 a body there makes the client reset the stream.
fn head_only(mut res: Response) -> Response {
    let body = std::mem::take(res.body_mut());
    if let Some(len) = http_body::Body::size_hint(&body).exact().filter(|n| *n > 0) {
        res.headers_mut()
            .entry(CONTENT_LENGTH)
            .or_insert(HeaderValue::from(len));
    }
    res
}

fn grpc_status(res: Response) -> Response {
    if res.status() == StatusCode::OK || res.headers().contains_key("grpc-status") {
        return res;
    }
    let code = match res.status() {
        StatusCode::BAD_REQUEST => "13",
        StatusCode::UNAUTHORIZED => "16",
        StatusCode::FORBIDDEN => "7",
        StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED => "12",
        StatusCode::TOO_MANY_REQUESTS
        | StatusCode::BAD_GATEWAY
        | StatusCode::SERVICE_UNAVAILABLE
        | StatusCode::GATEWAY_TIMEOUT => "14",
        _ => "2",
    };
    let message = res
        .status()
        .canonical_reason()
        .unwrap_or("error")
        .to_ascii_lowercase();
    let mut out = Response::new(crate::Body::empty());
    *out.headers_mut() = res.into_parts().0.headers;
    let headers = out.headers_mut();
    for name in [
        CONTENT_LENGTH,
        CONTENT_ENCODING,
        CONTENT_LANGUAGE,
        CONTENT_LOCATION,
        CONTENT_RANGE,
        CONTENT_DISPOSITION,
        ACCEPT_RANGES,
        ETAG,
        LAST_MODIFIED,
        TRANSFER_ENCODING,
        TRAILER,
    ] {
        headers.remove(name);
    }
    if let Some(ms) = headers
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .and_then(|secs| secs.checked_mul(1000))
    {
        headers.insert("grpc-retry-pushback-ms", HeaderValue::from(ms));
    }
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
    headers.insert("grpc-status", HeaderValue::from_static(code));
    headers.insert(
        "grpc-message",
        HeaderValue::from_str(&message).unwrap_or(HeaderValue::from_static("error")),
    );
    out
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
