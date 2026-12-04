use std::sync::Arc;

use hyper::header::{
    ACCESS_CONTROL_ALLOW_CREDENTIALS, ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS,
    ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_MAX_AGE, ACCESS_CONTROL_REQUEST_METHOD, HeaderMap,
    HeaderValue, ORIGIN, VARY,
};
use hyper::{Method, StatusCode};

use crate::context::empty;
use crate::{BoxFuture, Context, Middleware, Next, Response, Result};

/// Cross-origin resource sharing.
///
/// No origin is allowed until you list one, so adding `Cors::new()` alone
/// changes nothing for browsers. Preflight requests (`OPTIONS` with
/// `Access-Control-Request-Method`) are answered with `204` here, before
/// routing or authentication, so register it with `App::wrap` ahead of auth
/// middleware.
#[derive(Clone, Debug)]
pub struct Cors {
    origins: Arc<[String]>,
    methods: HeaderValue,
    headers: HeaderValue,
    max_age: HeaderValue,
    credentials: bool,
}

impl Default for Cors {
    fn default() -> Self {
        Self::new()
    }
}

impl Cors {
    /// Creates the middleware with no allowed origins, the methods `GET`,
    /// `POST`, `PUT`, `PATCH`, `DELETE` and `OPTIONS`, the headers `Origin`,
    /// `Content-Type`, `Authorization` and `Accept`, and a one-day max age.
    pub fn new() -> Self {
        Self {
            origins: Arc::from([]),
            methods: HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE, OPTIONS"),
            headers: HeaderValue::from_static("Origin, Content-Type, Authorization, Accept"),
            max_age: HeaderValue::from_static("86400"),
            credentials: false,
        }
    }

    /// The origins allowed to call the app, such as
    /// `https://app.example.com`. `"*"` allows any origin.
    ///
    /// # Panics
    ///
    /// When `"*"` is combined with `allow_credentials(true)`: that would let
    /// any website make authenticated requests as the user.
    pub fn allow_origins<I, S>(mut self, origins: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.origins = origins.into_iter().map(Into::into).collect();
        self.check();
        self
    }

    /// The methods listed in preflight answers.
    pub fn allow_methods<I, S>(mut self, methods: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.methods = list(methods);
        self
    }

    /// The request headers listed in preflight answers.
    pub fn allow_headers<I, S>(mut self, headers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.headers = list(headers);
        self
    }

    /// How long browsers may cache a preflight answer, in seconds.
    pub fn max_age(mut self, seconds: u32) -> Self {
        self.max_age = HeaderValue::from(seconds);
        self
    }

    /// Lets browsers send cookies and credentials cross-origin.
    ///
    /// # Panics
    ///
    /// When the allowed origins include `"*"`.
    pub fn allow_credentials(mut self, on: bool) -> Self {
        self.credentials = on;
        self.check();
        self
    }

    fn check(&self) {
        assert!(
            !(self.credentials && self.origins.iter().any(|o| o == "*")),
            "Cors: allow_credentials cannot be combined with the \"*\" origin"
        );
    }

    fn allowed(&self, origin: &str) -> Option<HeaderValue> {
        let matched = self.origins.iter().find(|o| *o == "*" || *o == origin)?;
        HeaderValue::from_str(if matched == "*" { "*" } else { origin }).ok()
    }

    fn decorate(&self, headers: &mut HeaderMap, allowed: Option<HeaderValue>) {
        headers.append(VARY, HeaderValue::from_static("Origin"));
        if let Some(origin) = allowed {
            headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, origin);
            if self.credentials {
                headers.insert(
                    ACCESS_CONTROL_ALLOW_CREDENTIALS,
                    HeaderValue::from_static("true"),
                );
            }
        }
    }
}

fn list<I, S>(items: I) -> HeaderValue
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let joined = items
        .into_iter()
        .map(|s| s.as_ref().to_owned())
        .collect::<Vec<_>>()
        .join(", ");
    HeaderValue::from_str(&joined).expect("Cors: list contains a character not allowed in a header")
}

impl Middleware for Cors {
    fn call(&self, c: Context, next: Next) -> BoxFuture<Result<Response>> {
        let cors = self.clone();
        Box::pin(async move {
            let allowed = c.header(ORIGIN.as_str()).and_then(|o| cors.allowed(o));
            let preflight = c.method() == Method::OPTIONS
                && c.headers().contains_key(ACCESS_CONTROL_REQUEST_METHOD);

            if preflight {
                let mut res = empty(StatusCode::NO_CONTENT);
                let headers = res.headers_mut();
                if allowed.is_some() {
                    headers.insert(ACCESS_CONTROL_ALLOW_METHODS, cors.methods.clone());
                    headers.insert(ACCESS_CONTROL_ALLOW_HEADERS, cors.headers.clone());
                    headers.insert(ACCESS_CONTROL_MAX_AGE, cors.max_age.clone());
                }
                cors.decorate(headers, allowed);
                return Ok(res);
            }

            let mut res = next.run(c).await;
            cors.decorate(res.headers_mut(), allowed);
            Ok(res)
        })
    }
}
