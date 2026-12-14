//! Built-in middleware. Register any of them with `App::wrap`, `Group::wrap`
//! or `Route::wrap`; the same instance protects every protocol the app
//! serves.

mod cache;
mod compress;
mod cors;
mod idempotency;
mod jwt;
mod logger;
mod ratelimit;
mod request_id;
mod timeout;
mod webhook;

pub use cache::{Cache, CacheStore, Private};
pub use compress::Compress;
pub use cors::Cors;
pub use idempotency::{Idempotency, IdempotencyStore, Reserved};
pub use jwt::{Algorithm, Claims, Jwt};
pub use logger::Logger;
pub use ratelimit::{RateLimit, RateLimitStore};
pub use request_id::{RequestId, RequestIdValue};
pub use timeout::Timeout;
pub use webhook::{Webhook, WebhookScheme};
