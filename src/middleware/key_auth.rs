use std::sync::Arc;

use hyper::StatusCode;
use hyper::header::{HeaderMap, HeaderName};

use super::Private;
use super::secret::Secret;
use crate::context::json_error;
use crate::{BoxFuture, Context, Middleware, Next, Response, Result};

type Check = dyn Fn(&str) -> bool + Send + Sync;

/// Asks for an API key in the header `X-API-Key` and answers `401` without a valid one.
///
/// Every key is compared in constant time, so timing reveals neither a key nor how many there
/// are. The key is read from a header only, never from the URL, where it would end up in logs.
///
/// It guards routes marked `no_auth` too, which is about [`Jwt`](super::Jwt): so one route of an app
/// behind `Jwt` can take a key instead. A CORS preflight carries no key; put
/// [`Cors`](super::Cors) first so that it answers.
///
/// ```
/// use goichi::App;
/// use goichi::middleware::KeyAuth;
///
/// let mut app = App::new();
/// let keys = std::env::var("PARTNER_KEYS").unwrap_or_default();
/// app.group("/partner").wrap(KeyAuth::new(keys.split(',')));
/// ```
#[derive(Clone)]
pub struct KeyAuth {
    header: HeaderName,
    keys: Arc<[Secret]>,
    check: Option<Arc<Check>>,
}

impl std::fmt::Debug for KeyAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyAuth")
            .field("header", &self.header)
            .field("keys", &self.keys.len())
            .finish_non_exhaustive()
    }
}

impl KeyAuth {
    /// Accepts any of `keys`. An empty one, as from an environment variable that is not set, is
    /// left out, and without any key every request is refused.
    pub fn new<S: AsRef<str>>(keys: impl IntoIterator<Item = S>) -> Self {
        let keys = keys.into_iter();
        Self {
            header: HeaderName::from_static("x-api-key"),
            keys: keys
                .filter(|key| !key.as_ref().is_empty())
                .map(|key| Secret::new(key.as_ref()))
                .collect(),
            check: None,
        }
    }

    /// Accepts the keys `check` returns `true` for. It has to compare secrets in constant time
    /// itself. To look a key up in a database write a middleware of your own, which can wait.
    pub fn check(check: impl Fn(&str) -> bool + Send + Sync + 'static) -> Self {
        Self {
            check: Some(Arc::new(check)),
            ..Self::new([""; 0])
        }
    }

    /// Reads the key from the header `name` instead of `X-API-Key`. `Idempotency` does not know
    /// this header: give it a `scope` then.
    ///
    /// # Panics
    ///
    /// When `name` is not a header name.
    pub fn header(mut self, name: &str) -> Self {
        self.header = name
            .parse()
            .unwrap_or_else(|_| panic!("KeyAuth: {name:?} is not a header name"));
        self
    }

    pub(crate) fn accepts(&self, headers: &HeaderMap) -> bool {
        let sent = headers.get(&self.header).map(|v| v.as_bytes());
        let Some(key) = sent.and_then(|v| std::str::from_utf8(v).ok()) else {
            return false;
        };
        if key.is_empty() {
            return false;
        }
        match &self.check {
            Some(check) => check(key),
            None => {
                let key = Secret::new(key);
                self.keys.iter().fold(false, |ok, k| ok | k.is(&key))
            }
        }
    }
}

impl Middleware for KeyAuth {
    fn call(&self, mut c: Context, next: Next) -> BoxFuture<Result<Response>> {
        let accepted = self.accepts(c.headers());
        Box::pin(async move {
            if !accepted {
                return Ok(json_error(
                    StatusCode::UNAUTHORIZED,
                    "invalid or missing API key",
                ));
            }
            c.set(Private);
            let mut res = next.run(c).await;
            res.extensions_mut().insert(Private);
            Ok(res)
        })
    }
}
