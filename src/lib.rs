//! Goichi for Rust: a batteries-included web framework built on `hyper`, `tokio`
//! and `tower`.
//!
//! This crate is experimental. It carries the idea of the Go framework
//! [goichi](https://github.com/goichi-dev/goichi) to Rust: one application,
//! many protocols, one middleware and authentication model, with safe and
//! correct HTTP defaults.
//!
//! ```no_run
//! use goichi::{App, Context, Result, Response};
//!
//! async fn hello(c: Context) -> Result<Response> {
//!     let name = c.param("name").unwrap_or_default();
//!     c.json(&serde_json::json!({ "message": format!("Hello, {name}") }))
//! }
//!
//! #[tokio::main]
//! async fn main() -> std::io::Result<()> {
//!     let mut app = App::new();
//!     app.get("/hello/:name", hello);
//!     app.listen(":3000").await
//! }
//! ```

#![cfg_attr(target_family = "wasm", allow(dead_code))]

#[cfg(all(target_family = "wasm", not(feature = "workers")))]
compile_error!(
    "goichi runs as WebAssembly in a Cloudflare Worker only: enable the feature `workers`"
);
#[cfg(all(
    target_family = "wasm",
    any(
        feature = "tls",
        feature = "autotls",
        feature = "proxy",
        feature = "mqtt",
        feature = "httpclient-tls",
        feature = "grpc",
        feature = "connect",
        feature = "mcp"
    )
))]
compile_error!(
    "a Cloudflare Worker cannot use the features tls, autotls, proxy, proxy-tls, mqtt, httpclient-tls, grpc, connect and mcp"
);

mod app;
#[cfg(not(target_family = "wasm"))]
mod apptest;
#[cfg(feature = "autotls")]
pub mod autotls;
mod body;
mod chain;
#[cfg_attr(target_family = "wasm", path = "conn_worker.rs")]
mod conn;
mod context;
mod cookie;
#[cfg(all(feature = "d1", any(target_family = "wasm", test)))]
#[cfg_attr(not(target_family = "wasm"), allow(dead_code))]
pub mod d1;
mod describe;
mod docs;
mod error;
mod file;
mod forwarded;
#[cfg(any(test, fuzzing))]
#[doc(hidden)]
pub mod fuzzing;
#[cfg(feature = "graphql")]
mod graphql;
#[cfg(feature = "httpclient")]
pub mod httpclient;
mod input;
pub mod middleware;
mod mount;
#[cfg(feature = "mqtt")]
pub mod mqtt;
#[cfg(any(not(target_family = "wasm"), feature = "hub"))]
mod origin;
mod path;
#[cfg(feature = "proxy")]
pub mod proxy;
#[cfg(not(target_family = "wasm"))]
pub mod pubsub;
mod redirect;
mod route;
mod router;
mod rt;
pub mod session;
#[cfg(not(target_family = "wasm"))]
pub mod sse;
mod stop;
pub mod tls;
pub mod upload;
pub mod validate;
mod values;
#[cfg(feature = "webpush")]
pub mod webpush;
#[cfg(target_family = "wasm")]
pub mod workers;
#[cfg(not(target_family = "wasm"))]
pub mod ws;

pub use app::{App, Config, Group, RoutingConfig};
pub use body::{Body, BoxError, Inbound};
pub use chain::{BoxFuture, Middleware, Next};
pub use context::{Context, Reply};
pub use cookie::{Cookie, SameSite};
pub use docs::Docs;
pub use error::{Error, Result};
pub use forwarded::TrustedProxies;
pub use goichi_macros::{Input, Validate};
pub use http;
pub use hyper::{Method, StatusCode};
pub use input::{Answer, Input, Output};
#[cfg(feature = "mcp")]
pub use rmcp;
pub use route::{Route, RouteInfo};
pub use schemars;
pub use stop::Stopper;
pub use validate::Validate;

/// What the derive macros call. Not part of the API.
#[doc(hidden)]
pub mod __private {
    pub use crate::describe::{
        Describe, Describer, Fact, Facts, InputDocs, NoFacts, NoSchema, OwnSchema, Part, Type,
    };
    pub use crate::input::{body, header, path, query};
    pub use serde;
}

/// An HTTP response.
pub type Response = hyper::Response<Body>;
