use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use sha2::{Digest, Sha256};
use worker::send::SendFuture;

use crate::middleware::{group, too_many};
use crate::{BoxFuture, Context, Middleware, Next, Response, Result};

const PERIOD: Duration = Duration::from_secs(60);

type KeyFn = Arc<dyn Fn(&Context) -> String + Send + Sync>;

/// Limits how many requests each client may make with a rate limiting binding of Cloudflare, which
/// counts for all copies of the Worker in one of its locations. `middleware::RateLimit` counts in
/// the memory of one copy only.
///
/// ```toml
/// [[ratelimits]]
/// name = "API_LIMIT"
/// namespace_id = "1001"
/// simple = { limit = 100, period = 60 }
/// ```
///
/// ```ignore
/// app.wrap(RateLimiter::new("API_LIMIT"));
/// ```
///
/// A request over the limit is answered `429` with `Retry-After`, as `middleware::RateLimit` does.
/// Clients are told apart by their address, IPv6 by its `/64`. A binding that is missing answers
/// every request `500`; one that fails lets the request through and writes that to the log.
#[derive(Clone)]
pub struct RateLimiter {
    binding: &'static str,
    key: Option<KeyFn>,
    retry_after: Duration,
}

impl RateLimiter {
    /// Limits with the binding of this name.
    pub fn new(binding: &'static str) -> Self {
        Self {
            binding,
            key: None,
            retry_after: PERIOD,
        }
    }

    /// Identifies clients by the string `key` returns instead of by address, for example a user ID
    /// set by authentication middleware. An empty string falls back to the address.
    pub fn key(mut self, key: impl Fn(&Context) -> String + Send + Sync + 'static) -> Self {
        self.key = Some(Arc::new(key));
        self
    }

    /// What `Retry-After` says, 60 seconds by default: the `period` of the binding, which does not
    /// tell it.
    pub fn retry_after(mut self, wait: Duration) -> Self {
        self.retry_after = wait;
        self
    }

    /// Never what a client sent, whose length could make the binding fail.
    fn identify(&self, c: &Context) -> String {
        match self.key.as_ref().map(|key| key(c)) {
            Some(key) if !key.is_empty() => {
                let hash = Sha256::digest(key.as_bytes());
                let hex: String = hash[..16].iter().map(|b| format!("{b:02x}")).collect();
                format!("k{hex}")
            }
            _ => c
                .remote_addr()
                .map_or(String::new(), |addr| group(addr.ip()).to_string()),
        }
    }
}

impl fmt::Debug for RateLimiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RateLimiter")
            .field("binding", &self.binding)
            .field("custom_key", &self.key.is_some())
            .field("retry_after", &self.retry_after)
            .finish()
    }
}

impl Middleware for RateLimiter {
    fn call(&self, c: Context, next: Next) -> BoxFuture<Result<Response>> {
        let this = self.clone();
        Box::pin(async move {
            let limiter = c.env()?.rate_limiter(this.binding)?;
            let answer = SendFuture::new(limiter.limit(this.identify(&c))).await;
            match answer {
                Ok(answer) if !answer.success => {
                    let wait = this.retry_after.as_millis().div_ceil(1000).max(1);
                    Ok(too_many(u64::try_from(wait).unwrap_or(u64::MAX)))
                }
                Ok(_) => Ok(next.run(c).await),
                Err(err) => {
                    worker::console_error!(
                        "goichi: rate limit {:?}: the binding failed, the request goes through: {err}",
                        this.binding
                    );
                    Ok(next.run(c).await)
                }
            }
        })
    }
}
