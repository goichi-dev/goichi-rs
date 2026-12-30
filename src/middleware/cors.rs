use std::fmt;
use std::sync::Arc;

use hyper::header::{
    ACCESS_CONTROL_ALLOW_CREDENTIALS, ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS,
    ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_EXPOSE_HEADERS, ACCESS_CONTROL_MAX_AGE,
    ACCESS_CONTROL_REQUEST_METHOD, HeaderMap, HeaderValue, ORIGIN, VARY,
};
use hyper::{Method, StatusCode};

use crate::context::empty;
use crate::{BoxFuture, Context, Middleware, Next, Response, Result};

type OriginFn = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// Cross-origin resource sharing.
///
/// No origin is allowed until you list one, so adding `Cors::new()` alone
/// changes nothing for browsers. Preflight requests (`OPTIONS` with
/// `Access-Control-Request-Method`) are answered with `204` here, before
/// routing or authentication, so register it with `App::wrap` ahead of auth
/// middleware.
#[derive(Clone)]
pub struct Cors {
    origins: Arc<[String]>,
    origin_fn: Option<OriginFn>,
    expose: Option<HeaderValue>,
    methods: HeaderValue,
    headers: HeaderValue,
    max_age: HeaderValue,
    credentials: bool,
}

impl fmt::Debug for Cors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cors")
            .field("origins", &self.origins)
            .field("origin_fn", &self.origin_fn.is_some())
            .field("methods", &self.methods)
            .field("headers", &self.headers)
            .field("expose", &self.expose)
            .field("max_age", &self.max_age)
            .field("credentials", &self.credentials)
            .finish()
    }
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
            origin_fn: None,
            expose: None,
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
    /// When `"*"` or `"null"`, which any site can send, is combined with
    /// `allow_credentials(true)`: that would let any website make
    /// authenticated requests as the user.
    pub fn allow_origins<I, S>(mut self, origins: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.origins = origins.into_iter().map(Into::into).collect();
        self.check();
        self
    }

    /// Decides on an origin that `allow_origins` does not list. Compare the whole origin: a check
    /// for a suffix without its leading dot also allows `https://evilexample.com`. It is never
    /// asked about `null`, which any site can send from a sandboxed frame, nor about a text that is
    /// not written as an origin, such as `https://app.example.com'.evil.example`.
    pub fn allow_origin_fn(
        mut self,
        allowed: impl Fn(&str) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.origin_fn = Some(Arc::new(allowed));
        self
    }

    /// The headers of an answer that a page may read besides the few browsers always allow, such
    /// as `Content-Disposition`.
    pub fn expose_headers<I, S>(mut self, headers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.expose = Some(list(headers));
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
    /// When the allowed origins include `"*"` or `"null"`.
    pub fn allow_credentials(mut self, on: bool) -> Self {
        self.credentials = on;
        self.check();
        self
    }

    fn check(&self) {
        assert!(
            !(self.credentials && self.origins.iter().any(|o| o == "*" || o == "null")),
            "Cors: allow_credentials cannot be combined with the origins \"*\" and \"null\""
        );
    }

    fn allowed(&self, origin: &str) -> Option<HeaderValue> {
        let listed = self.origins.iter().find(|o| *o == "*" || *o == origin);
        let answer = match listed {
            Some(any) if any == "*" => "*",
            Some(_) => origin,
            None if !well_formed(origin) => return None,
            None if self.origin_fn.as_ref().is_some_and(|f| f(origin)) => origin,
            None => return None,
        };
        HeaderValue::from_str(answer).ok()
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

/// Whether a text is written as browsers write an origin: a scheme, a host and maybe a port. The
/// host has only the characters of names and addresses, since Safari keeps others in a host, and
/// those get past many patterns.
fn well_formed(origin: &str) -> bool {
    let Some((scheme, host)) = origin.split_once("://") else {
        return false;
    };
    let alnum = |c: char| c.is_ascii_alphanumeric();
    if origin.len() > 320
        || !scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        || !scheme.chars().all(|c| alnum(c) || "+-.".contains(c))
    {
        return false;
    }
    let (host, port, extra) = match host.strip_prefix('[') {
        Some(rest) => match rest.split_once(']') {
            Some((address, "")) => (address, None, ":."),
            Some((address, port)) => match port.strip_prefix(':') {
                Some(port) => (address, Some(port), ":."),
                None => return false,
            },
            None => return false,
        },
        None => match host.split_once(':') {
            Some((name, port)) => (name, Some(port), "-._"),
            None => (host, None, "-._"),
        },
    };
    !host.is_empty()
        && host.chars().all(|c| alnum(c) || extra.contains(c))
        && port.is_none_or(|p| (1..=5).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()))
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
            if allowed.is_some()
                && let Some(expose) = &cors.expose
            {
                res.headers_mut()
                    .insert(ACCESS_CONTROL_EXPOSE_HEADERS, expose.clone());
            }
            cors.decorate(res.headers_mut(), allowed);
            Ok(res)
        })
    }
}
