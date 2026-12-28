use std::collections::HashSet;
use std::sync::Arc;

use hyper::header::{HOST, HeaderMap, ORIGIN};
use hyper::{Method, StatusCode, Uri};

use crate::context::json_error;
use crate::{BoxFuture, Context, Middleware, Next, Response, Result};

/// Refuses requests that change something and that a browser sends from another site, with
/// `403`. It protects apps that know their visitors by a cookie, needs no tokens or state, and
/// leaves forms as they are.
///
/// `GET`, `HEAD` and `OPTIONS` always pass, so their routes must not change state. Any other
/// method passes when the browser's `Sec-Fetch-Site` says `same-origin` or `none` (typed in,
/// bookmarked); without that header, when the host of `Origin` is the one of the request; when neither header is
/// there, which is a client other than a browser; or when `Origin` is listed with
/// [`trust`](Self::trust). It is the check of goichi in Go and of Go's `net/http`.
///
/// A WebSocket checks the origin itself, see `Route::ws_origins`. A site that gives its own
/// name the address of the app (DNS rebinding) is the same origin to a browser and passes:
/// [`AllowedHosts`](super::AllowedHosts) stops it.
///
/// ```
/// use goichi::App;
/// use goichi::middleware::Csrf;
///
/// let mut app = App::new();
/// app.wrap(Csrf::new().trust(["https://admin.example.com"]));
/// ```
#[derive(Clone, Debug, Default)]
pub struct Csrf {
    trusted: Arc<HashSet<String>>,
}

impl Csrf {
    /// Lets in only requests from the app's own pages.
    pub fn new() -> Self {
        Self::default()
    }

    /// Other origins that may send requests that change something, each written as browsers
    /// send it: `scheme://host`, with a port when it is not the usual one, in lower case.
    ///
    /// # Panics
    ///
    /// On an entry that is not a bare origin.
    pub fn trust<S: Into<String>>(mut self, origins: impl IntoIterator<Item = S>) -> Self {
        let trusted = Arc::make_mut(&mut self.trusted);
        for origin in origins {
            let origin = origin.into();
            assert!(
                is_origin(&origin),
                "Csrf: {origin:?} is not an origin: write scheme://host or scheme://host:port in lower case"
            );
            trusted.insert(origin);
        }
        self
    }

    pub(crate) fn lets_in(&self, method: &Method, uri: &Uri, headers: &HeaderMap) -> bool {
        if [Method::GET, Method::HEAD, Method::OPTIONS].contains(method) {
            return true;
        }
        let origin = headers.get(ORIGIN).map(|v| v.as_bytes());
        let trusted = || {
            origin
                .and_then(|o| std::str::from_utf8(o).ok())
                .is_some_and(|o| self.trusted.contains(o))
        };
        match headers.get("sec-fetch-site").map(|v| v.as_bytes()) {
            Some(b"same-origin" | b"none") => return true,
            None | Some(b"") => {}
            Some(_) => return trusted(),
        }
        let Some(origin) = origin.filter(|o| !o.is_empty()) else {
            return true;
        };
        let host = match uri.authority() {
            Some(a) => Some(a.as_str().rsplit('@').next().unwrap_or("").as_bytes()),
            None => headers.get(HOST).map(|h| h.as_bytes()),
        };
        let from = std::str::from_utf8(origin)
            .ok()
            .and_then(|o| {
                o.strip_prefix("https://")
                    .or_else(|| o.strip_prefix("http://"))
            })
            .map(str::as_bytes);
        let same = matches!((from, host), (Some(from), Some(host))
            if !from.is_empty() && from.eq_ignore_ascii_case(host));
        same || trusted()
    }
}

fn is_origin(origin: &str) -> bool {
    let Some((scheme, host)) = origin.split_once("://") else {
        return false;
    };
    let plain = |s: &str| !s.is_empty() && !s.bytes().any(|b| b.is_ascii_uppercase());
    plain(scheme)
        && plain(host)
        && !host.contains(['/', '?', '#', '@'])
        && origin.parse::<Uri>().is_ok_and(|uri| {
            uri.host().is_some_and(|h| !h.is_empty() && h != "*") && uri.query().is_none()
        })
}

impl Middleware for Csrf {
    fn call(&self, c: Context, next: Next) -> BoxFuture<Result<Response>> {
        let lets_in = self.lets_in(c.method(), c.uri(), c.headers());
        Box::pin(async move {
            if lets_in {
                Ok(next.run(c).await)
            } else {
                Ok(json_error(
                    StatusCode::FORBIDDEN,
                    "cross-origin request rejected",
                ))
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn passes(guard: &Csrf, method: Method, headers: &[(&'static str, &[u8])]) -> bool {
        let mut map = HeaderMap::new();
        map.insert(HOST, "app.test:8443".parse().unwrap());
        for (name, value) in headers {
            map.append(*name, hyper::http::HeaderValue::from_bytes(value).unwrap());
        }
        guard.lets_in(&method, &Uri::from_static("/x"), &map)
    }

    #[test]
    fn only_the_own_origin_may_change_something() {
        let guard = Csrf::new().trust(["https://admin.test", "https://[::1]:8443"]);
        let post = |headers: &[(&'static str, &[u8])]| passes(&guard, Method::POST, headers);
        assert!(post(&[]));
        assert!(post(&[
            ("sec-fetch-site", b"same-origin"),
            ("origin", b"https://x.test")
        ]));
        assert!(post(&[("sec-fetch-site", b"none")]));
        assert!(post(&[("origin", b"https://app.test:8443")]));
        assert!(post(&[("origin", b"http://APP.test:8443")]));
        assert!(post(&[("origin", b"https://admin.test")]));
        assert!(post(&[("origin", b"https://[::1]:8443")]));
        assert!(post(&[
            ("sec-fetch-site", b"cross-site"),
            ("origin", b"https://admin.test")
        ]));
        for bad in [
            &b"null"[..],
            b"https://evil.test",
            b"https://app.test",
            b"https://app.test:8443.evil.test",
            b"https://app.test:8443/",
            b"https://app.test:8443@evil.test",
            b"https://admin.test.evil.test",
            b"https://admin.test:444",
            b"http://admin.test",
            b"app.test:8443",
            b"://",
            b"://app.test:8443",
            b"x://app.test:8443",
            b"https://",
            b"\xff",
            b" ",
        ] {
            assert!(!post(&[("origin", bad)]), "{bad:?}");
            assert!(!post(&[("origin", bad), ("sec-fetch-site", b"")]));
            assert!(!post(&[("origin", bad), ("sec-fetch-site", b"same-site")]));
        }
        for site in [&b"cross-site"[..], b"same-site", b"Same-Origin", b"\xff"] {
            assert!(!post(&[("sec-fetch-site", site)]));
            assert!(!post(&[
                ("sec-fetch-site", site),
                ("origin", b"https://app.test:8443")
            ]));
        }
        let evil: &[(&str, &[u8])] = &[("origin", b"https://evil.test")];
        for method in ["PUT", "PATCH", "DELETE", "PROPFIND", "get"] {
            assert!(!passes(&guard, method.parse().unwrap(), evil), "{method}");
        }
        for method in [Method::GET, Method::HEAD, Method::OPTIONS] {
            assert!(passes(&guard, method, evil));
        }
    }

    #[test]
    fn the_host_of_the_request_line_counts() {
        let mut headers = HeaderMap::new();
        headers.insert(ORIGIN, "https://app.test".parse().unwrap());
        let post = |uri: &'static str| {
            Csrf::new().lets_in(&Method::POST, &Uri::from_static(uri), &headers)
        };
        assert!(post("https://app.test/x"));
        assert!(!post("https://other.test/x"));
        assert!(!post("/x"));
    }

    #[test]
    fn what_no_browser_sends_as_an_origin_panics() {
        for bad in [
            "",
            "admin.test",
            "https://",
            "https://a.test/",
            "https://a.test?x",
            "https://a.test#x",
            "https://u@a.test",
            "https://A.test",
            "https://*",
            "*",
            "null",
            "https://a b",
        ] {
            assert!(
                std::panic::catch_unwind(|| Csrf::new().trust([bad])).is_err(),
                "{bad}"
            );
        }
    }
}
