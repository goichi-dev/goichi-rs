//! Built-in middleware. Register any of them with `App::wrap`, `Group::wrap`
//! or `Route::wrap`; the same instance protects every protocol the app
//! serves.

mod allowed_hosts;
mod basic_auth;
pub(crate) mod cache;
#[cfg(not(target_family = "wasm"))]
pub(crate) mod compress;
mod cors;
mod csrf;
mod etag;
mod favicon;
pub(crate) mod idempotency;
mod jwt;
mod kept;
mod key_auth;
mod logger;
#[cfg(not(target_family = "wasm"))]
pub(crate) mod masked;
mod prometheus;
pub(crate) mod ratelimit;
mod request_id;
#[cfg(not(target_family = "wasm"))]
mod request_log;
mod secret;
mod timeout;
mod webhook;

pub use allowed_hosts::AllowedHosts;
pub use basic_auth::{BasicAuth, BasicUser};
pub(crate) use cache::PrivateSeen;
pub use cache::{Cache, CacheStore, Private};
#[cfg(not(target_family = "wasm"))]
pub use compress::Compress;
pub use cors::Cors;
pub use csrf::Csrf;
pub use etag::ETag;
#[cfg(all(feature = "workers", target_family = "wasm"))]
pub(crate) use etag::matches as etag_matches;
pub use favicon::Favicon;
pub use idempotency::{Idempotency, IdempotencyStore, Reserved};
#[cfg(feature = "jwt-keys")]
pub use jwt::PublicKey;
pub use jwt::{Algorithm, Claims, Jwt};
pub use key_auth::KeyAuth;
pub use logger::{LogRecord, Logger};
#[cfg(not(target_family = "wasm"))]
pub use masked::KeptBody;
pub use prometheus::Prometheus;
pub use ratelimit::{RateLimit, RateLimitStore};
#[cfg(target_family = "wasm")]
pub(crate) use ratelimit::{group, too_many};
pub use request_id::{RequestId, RequestIdValue};
#[cfg(not(target_family = "wasm"))]
pub(crate) use request_log::Traced;
#[cfg(not(target_family = "wasm"))]
pub use request_log::{
    RejectedRecords, RequestLog, RequestLogStats, RequestLogWriter, RequestRecord,
};
pub use timeout::Timeout;
pub use webhook::{Webhook, WebhookScheme};

use std::panic::AssertUnwindSafe;
use std::time::Duration;

use futures_util::FutureExt;

use crate::{BoxError, BoxFuture};

/// Calls a store with a time limit, turning a timeout or a panic into an
/// error, so a broken store never takes the request down with it.
pub(crate) async fn call_store<T>(
    timeout: Duration,
    call: impl FnOnce() -> BoxFuture<std::result::Result<T, BoxError>>,
) -> std::result::Result<T, BoxError> {
    let Ok(future) = std::panic::catch_unwind(AssertUnwindSafe(call)) else {
        return Err("store panicked".into());
    };
    match crate::rt::timeout(timeout, AssertUnwindSafe(future).catch_unwind()).await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => Err("store panicked".into()),
        Err(_) => Err("timed out".into()),
    }
}
