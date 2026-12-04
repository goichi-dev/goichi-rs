//! Built-in middleware. Register any of them with `App::wrap`, `Group::wrap`
//! or `Route::wrap`; the same instance protects every protocol the app
//! serves.

mod cors;
mod jwt;
mod logger;
mod request_id;

pub use cors::Cors;
pub use jwt::{Algorithm, Claims, Jwt};
pub use logger::Logger;
pub use request_id::{RequestId, RequestIdValue};
