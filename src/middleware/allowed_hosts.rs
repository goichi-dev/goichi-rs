use std::collections::HashSet;
use std::net::Ipv6Addr;
use std::sync::Arc;

use hyper::StatusCode;
use hyper::header::HOST;

use crate::context::json_error;
use crate::{BoxFuture, Context, Middleware, Next, Response, Result};

type Check = dyn Fn(&str) -> bool + Send + Sync;

/// Answers only requests sent to one of the app's own names, and the rest
/// with `403`. Wrap the app with it, ahead of other middleware.
///
/// It stops DNS rebinding, where a site gives its own name the address of an
/// app on the visitor's machine or network and then reads the answers as its
/// own, and it keeps a `Host` a client made up out of links, redirects and
/// cache keys that are built from it. The host of a request line that holds a
/// whole URL, and the `:authority` of HTTP/2, are checked like the `Host`
/// header. It is not authentication: a client that is not a browser can send
/// any host. MQTT has no hosts and is not covered.
///
/// Behind a proxy, list the name the proxy sends. `X-Forwarded-Host` is not
/// checked: do not build links from it.
///
/// ```
/// use goichi::App;
/// use goichi::middleware::AllowedHosts;
///
/// let mut app = App::new();
/// app.wrap(AllowedHosts::new(["example.com", "*.example.com"]).skip_paths(["/healthz"]));
/// ```
#[derive(Clone)]
pub struct AllowedHosts(Arc<Hosts>);

#[derive(Clone, Default)]
struct Hosts {
    exact: HashSet<String>,
    below: Vec<String>,
    check: Option<Arc<Check>>,
    skip: HashSet<String>,
}

impl std::fmt::Debug for AllowedHosts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AllowedHosts")
            .field("exact", &self.0.exact)
            .field("below", &self.0.below)
            .field("skip_paths", &self.0.skip)
            .finish_non_exhaustive()
    }
}

impl AllowedHosts {
    /// Lets in requests for `hosts`: a name such as `api.example.com`,
    /// `*.example.com` for every name below `example.com` but not
    /// `example.com` itself, or an IP address. Write them without a port: any
    /// port is accepted. A name outside ASCII is written as browsers send it,
    /// `xn--...`.
    ///
    /// # Panics
    ///
    /// When `hosts` is empty, and on an entry that no request could match.
    pub fn new<S: AsRef<str>>(hosts: impl IntoIterator<Item = S>) -> Self {
        let mut out = Hosts::default();
        for entry in hosts {
            let entry = entry.as_ref();
            let (name, wildcard) = match entry.strip_prefix("*.") {
                Some(name) => (name, true),
                None => (entry, false),
            };
            let bare = name
                .strip_prefix('[')
                .and_then(|n| n.strip_suffix(']'))
                .unwrap_or(name);
            if !wildcard && let Ok(ip) = bare.parse::<Ipv6Addr>() {
                out.exact.insert(ip.to_string());
                continue;
            }
            let host = host_name(name.as_bytes()).filter(|_| !name.contains([':', '[']));
            let Some(host) = host else {
                panic!(
                    "AllowedHosts: {entry:?} is not a host name, \"*.\" and a host name, or an IP address, without scheme and port"
                );
            };
            if wildcard {
                out.below.push(format!(".{host}"));
            } else {
                out.exact.insert(host);
            }
        }
        assert!(
            !out.exact.is_empty() || !out.below.is_empty(),
            "AllowedHosts: at least one host is required"
        );
        Self(Arc::new(out))
    }

    /// Lets in the hosts `check` returns `true` for, when none is known at
    /// startup. See [`or`](Self::or).
    pub fn check(check: impl Fn(&str) -> bool + Send + Sync + 'static) -> Self {
        Self(Arc::new(Hosts::default())).or(check)
    }

    /// Asks `check` about a host that is not listed, such as the domain of a
    /// tenant. It gets the name in lower case without port, trailing dot or
    /// brackets, and only names that can be one: letters, digits, `-`, `_` and
    /// dots, or an IP address. It runs on every such request, so keep it fast.
    pub fn or(mut self, check: impl Fn(&str) -> bool + Send + Sync + 'static) -> Self {
        Arc::make_mut(&mut self.0).check = Some(Arc::new(check));
        self
    }

    /// Request paths answered for any host, such as `/healthz` for a health
    /// check that calls the app by its address. They are compared exactly.
    pub fn skip_paths<S: Into<String>>(mut self, paths: impl IntoIterator<Item = S>) -> Self {
        Arc::make_mut(&mut self.0)
            .skip
            .extend(paths.into_iter().map(Into::into));
        self
    }

    pub(crate) fn allows(&self, authority: &[u8]) -> bool {
        let hosts = &self.0;
        let listed = |host: &str| hosts.exact.contains(host);
        if !authority.contains(&b':') && std::str::from_utf8(authority).is_ok_and(listed) {
            return true;
        }
        let Some(host) = host_name(authority) else {
            return false;
        };
        listed(&host)
            || hosts.below.iter().any(|suffix| host.ends_with(suffix))
            || hosts.check.as_ref().is_some_and(|check| check(&host))
    }

    fn lets_in(&self, c: &Context) -> bool {
        if self.0.skip.contains(c.path()) {
            return true;
        }
        let target = c.uri().authority().map(|a| a.as_str().as_bytes());
        let headers = c.headers().get_all(HOST).iter().map(|h| h.as_bytes());
        let mut named = false;
        target.into_iter().chain(headers).all(|host| {
            named = true;
            self.allows(host)
        }) && named
    }
}

impl Middleware for AllowedHosts {
    fn call(&self, c: Context, next: Next) -> BoxFuture<Result<Response>> {
        let allowed = self.lets_in(&c);
        Box::pin(async move {
            if allowed {
                Ok(next.run(c).await)
            } else {
                Ok(json_error(StatusCode::FORBIDDEN, "host not allowed"))
            }
        })
    }
}

/// The host of an authority: in lower case, without port, one trailing dot
/// and the brackets of an IPv6 address. Refuses what is neither an address nor
/// a dotted name, so that `evil.example#.example.com` does not end in
/// `.example.com`.
fn host_name(authority: &[u8]) -> Option<String> {
    let authority = std::str::from_utf8(authority).ok()?;
    if let Some(rest) = authority.strip_prefix('[') {
        let (ip, port) = rest.split_once(']')?;
        let ip = ip.parse::<Ipv6Addr>().ok()?;
        return port_or_nothing(port).then(|| ip.to_string());
    }
    let (name, port) = authority.split_at(authority.find(':').unwrap_or(authority.len()));
    let name = name.strip_suffix('.').unwrap_or(name);
    let label = |l: &str| {
        !l.is_empty()
            && l.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    };
    (port_or_nothing(port) && name.len() <= 253 && name.split('.').all(label))
        .then(|| name.to_ascii_lowercase())
}

fn port_or_nothing(port: &str) -> bool {
    port.is_empty()
        || port
            .strip_prefix(':')
            .is_some_and(|p| p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()))
}
