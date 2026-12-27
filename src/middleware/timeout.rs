use std::time::Duration;

use hyper::StatusCode;
#[cfg(not(target_family = "wasm"))]
use tokio::task::JoinHandle;

use crate::context::json_error;
use crate::{BoxFuture, Context, Middleware, Next, Response, Result};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Gives the rest of the chain a deadline to produce a response. When it
/// passes, the client gets `503 Service Unavailable` with
/// `{"error":"request timeout"}` and the handler is cancelled.
///
/// The handler runs on its own task. On timeout that task is aborted, so the
/// handler stops at its next `.await` and its response, if it ever makes
/// one, is thrown away: a late handler can never send a second response.
/// The task is also aborted when the client disconnects. Work the handler
/// handed to `tokio::spawn` or `spawn_blocking` is not cancelled, and a
/// handler that blocks its thread without awaiting cannot be stopped, only
/// answered for.
///
/// The deadline covers producing the response head, not sending the body.
/// Responses that stream, such as server-sent events from `Context::sse`, a
/// WebSocket upgrade, a gRPC stream or a streamed file, keep flowing after
/// the deadline once their head has been returned in time.
///
/// `Timeout::default()` allows 30 seconds.
#[derive(Clone, Copy, Debug)]
pub struct Timeout {
    limit: Duration,
}

impl Default for Timeout {
    fn default() -> Self {
        Self::new(DEFAULT_TIMEOUT)
    }
}

impl Timeout {
    /// Cancels requests whose response is not ready within `limit`.
    ///
    /// # Panics
    ///
    /// When `limit` is zero, which would fail every request.
    pub fn new(limit: Duration) -> Self {
        assert!(!limit.is_zero(), "Timeout: limit must be greater than zero");
        Self { limit }
    }
}

#[cfg(not(target_family = "wasm"))]
struct AbortOnDrop(JoinHandle<Response>);

#[cfg(not(target_family = "wasm"))]
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Middleware for Timeout {
    fn call(&self, c: Context, next: Next) -> BoxFuture<Result<Response>> {
        let limit = self.limit;
        #[cfg(target_family = "wasm")]
        return Box::pin(async move {
            Ok(match crate::rt::timeout(limit, next.run(c)).await {
                Ok(res) => res,
                Err(()) => json_error(StatusCode::SERVICE_UNAVAILABLE, "request timeout"),
            })
        });
        #[cfg(not(target_family = "wasm"))]
        Box::pin(async move {
            let mut task = AbortOnDrop(tokio::spawn(next.run(c)));
            Ok(match tokio::time::timeout(limit, &mut task.0).await {
                Ok(Ok(res)) => res,
                Ok(Err(_)) => {
                    eprintln!("goichi: handler task failed");
                    json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
                }
                Err(_) => json_error(StatusCode::SERVICE_UNAVAILABLE, "request timeout"),
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[should_panic(expected = "limit must be greater than zero")]
    fn zero_limit_panics() {
        Timeout::new(Duration::ZERO);
    }
}
