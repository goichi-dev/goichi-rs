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

mod app;
mod chain;
mod context;
mod docs;
mod error;
pub mod middleware;
mod route;
mod router;
pub mod ws;

pub use app::{App, Config, Group, RoutingConfig};
pub use chain::{BoxFuture, Middleware, Next};
pub use context::{Context, Reply};
pub use docs::Docs;
pub use error::{Error, Result};
pub use hyper::{Method, StatusCode};
pub use route::{Route, RouteInfo};
pub use schemars;

/// The body type of every response Goichi sends.
pub type Body = http_body_util::Full<bytes::Bytes>;

/// An HTTP response.
pub type Response = hyper::Response<Body>;
