use std::time::SystemTime;

use hyper::header::{COOKIE, HeaderValue, SET_COOKIE};

use crate::{Context, Error, Response, Result};

const HOST_PREFIX: &str = "__Host-";
const SECURE_PREFIX: &str = "__Secure-";
const MAX_COOKIE_SIZE: usize = 4096;

/// The `SameSite` attribute of a cookie.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SameSite {
    /// Sent on top-level navigations from other sites, not on their
    /// subrequests or form posts. The default.
    #[default]
    Lax,
    /// Never sent on requests started by another site.
    Strict,
    /// Sent on every request, also cross-site. Such a cookie is always
    /// marked `Secure`, as browsers require.
    None,
}

/// A cookie for `Context::set_cookie`.
///
/// `Cookie::new(name, value)` or `..Default::default()` gives the safe
/// choice for every attribute: `HttpOnly`, `SameSite=Lax`, `Path=/`, no
/// `Domain`, a session cookie, and `Secure` whenever the request arrived over
/// HTTPS.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cookie {
    /// The cookie name, an RFC 7230 token.
    pub name: String,
    /// The value. It may hold only RFC 6265 cookie-octets: encode a value
    /// with spaces, quotes, commas, semicolons or backslashes first.
    pub value: String,
    /// The path the cookie is sent for. Empty means `/`.
    pub path: String,
    /// The domain the cookie is sent to. Empty sends it to this host only.
    pub domain: String,
    /// The lifetime in seconds. Zero leaves it unset (a session cookie unless
    /// `expires` is set); a negative value deletes the cookie.
    pub max_age: i64,
    /// When the cookie expires. Ignored when `max_age` is negative.
    pub expires: Option<SystemTime>,
    /// The `SameSite` attribute, `Lax` by default.
    pub same_site: SameSite,
    /// Lets the page's JavaScript read the cookie. By default it is
    /// `HttpOnly`, out of reach of an injected script.
    pub script_readable: bool,
    /// Sends the cookie only over HTTPS. It is set automatically when the
    /// request arrived over HTTPS, for names starting with `__Secure-` or
    /// `__Host-`, for `SameSite::None` and for partitioned cookies.
    pub secure: bool,
    /// Keeps a cross-site cookie separate per top-level site (CHIPS). It
    /// implies `secure`.
    pub partitioned: bool,
}

impl Cookie {
    /// A cookie with the given name and value and safe defaults for the rest.
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
            ..Self::default()
        }
    }

    fn check(&self) -> Result<()> {
        if self.name.is_empty() {
            return Err(Error::internal("cookie name is empty"));
        }
        if !self.name.bytes().all(is_token_char) {
            return Err(Error::internal("cookie name has an invalid character"));
        }
        if self.name.len() + self.value.len() > MAX_COOKIE_SIZE {
            return Err(Error::internal(
                "cookie is larger than the 4096 bytes browsers keep",
            ));
        }
        if has_prefix(&self.name, HOST_PREFIX)
            && (!self.domain.is_empty() || !(self.path.is_empty() || self.path == "/"))
        {
            return Err(Error::internal(
                "a __Host- cookie requires path / and no domain",
            ));
        }
        if !self.value.bytes().all(is_cookie_value_char) {
            return Err(Error::internal(
                "cookie value has a character a cookie cannot carry",
            ));
        }
        if self
            .path
            .bytes()
            .chain(self.domain.bytes())
            .any(|b| b < 0x20 || b == 0x7f || b == b';')
        {
            return Err(Error::internal(
                "cookie path or domain has an invalid character",
            ));
        }
        Ok(())
    }

    fn header(&self, https: bool) -> Result<HeaderValue> {
        self.check()?;
        let delete = self.max_age < 0;
        let mut out = String::with_capacity(self.name.len() + self.value.len() + 64);
        out.push_str(&self.name);
        out.push('=');
        if !delete {
            out.push_str(&self.value);
        }
        out.push_str("; Path=");
        out.push_str(if self.path.is_empty() {
            "/"
        } else {
            &self.path
        });
        if !self.domain.is_empty() {
            out.push_str("; Domain=");
            out.push_str(&self.domain);
        }
        if delete {
            out.push_str("; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT");
        } else {
            if self.max_age > 0 {
                out.push_str(&format!("; Max-Age={}", self.max_age));
            }
            if let Some(expires) = self.expires {
                out.push_str("; Expires=");
                out.push_str(&httpdate::fmt_http_date(expires));
            }
        }
        if !self.script_readable {
            out.push_str("; HttpOnly");
        }
        let secure = self.secure
            || self.partitioned
            || self.same_site == SameSite::None
            || has_prefix(&self.name, HOST_PREFIX)
            || has_prefix(&self.name, SECURE_PREFIX)
            || https;
        if secure {
            out.push_str("; Secure");
        }
        out.push_str(match self.same_site {
            SameSite::Lax => "; SameSite=Lax",
            SameSite::Strict => "; SameSite=Strict",
            SameSite::None => "; SameSite=None",
        });
        if self.partitioned {
            out.push_str("; Partitioned");
        }
        HeaderValue::from_str(&out).map_err(|_| Error::internal("invalid cookie"))
    }
}

impl Context {
    /// Whether the request reached the client side over HTTPS: it arrived
    /// on a TLS connection served by `App::listen_tls` (which cannot be
    /// faked), its URI carries the `https` scheme (as HTTP/2 requests over
    /// TLS do), or the first `X-Forwarded-Proto` value is `https`, as a
    /// proxy that terminated TLS sets it. In a Cloudflare Worker only the
    /// URI counts, which Cloudflare writes.
    ///
    /// On plain connections the last two are sent by the client unless a
    /// proxy in front of the app replaces them, so a client can claim HTTPS
    /// over plain HTTP. goichi uses this only to add protection (`Secure`
    /// cookies), which a false claim cannot weaken. Do not use it to allow
    /// anything, such as accepting a login only over HTTPS, unless every
    /// request reaches the app through a proxy that sets
    /// `X-Forwarded-Proto` itself, or check `Context::tls` instead.
    pub fn is_https(&self) -> bool {
        if self.tls().is_some() || self.uri().scheme_str() == Some("https") {
            return true;
        }
        if cfg!(target_family = "wasm") {
            return false;
        }
        self.header("x-forwarded-proto")
            .and_then(|v| v.split(',').next())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("https"))
    }

    /// The value of the request cookie `name`, if the request carries it.
    pub fn cookie(&self, name: &str) -> Option<&str> {
        self.headers()
            .get_all(COOKIE)
            .iter()
            .filter_map(|v| std::str::from_utf8(v.as_bytes()).ok())
            .flat_map(|v| v.split(';'))
            .find_map(|pair| {
                let (key, value) = pair.trim().split_once('=')?;
                (key.trim() == name).then(|| {
                    let value = value.trim();
                    value
                        .strip_prefix('"')
                        .and_then(|v| v.strip_suffix('"'))
                        .unwrap_or(value)
                })
            })
    }

    /// Adds a `Set-Cookie` header for `cookie` to `res`.
    ///
    /// It returns an error, and changes nothing, when the name is not a
    /// valid token, when the value holds a character a cookie cannot carry,
    /// when name and value together exceed 4096 bytes, when the path or
    /// domain holds a control character or `;`, or when a `__Host-` cookie
    /// has a domain or a path other than `/`. A response carries one cookie
    /// per name: setting a name again replaces the earlier one.
    pub fn set_cookie(&self, res: &mut Response, cookie: &Cookie) -> Result<()> {
        set_cookie(res, cookie, self.is_https())
    }
    /// Tells the client to delete the named cookies, which must have been
    /// set with path `/` and no domain. Delete a cookie set with another
    /// path or domain with `set_cookie`, giving the same path and domain and
    /// a negative `max_age`. Invalid names are skipped.
    pub fn clear_cookie(&self, res: &mut Response, names: &[&str]) {
        for name in names {
            let cookie = Cookie {
                name: (*name).to_owned(),
                max_age: -1,
                ..Cookie::default()
            };
            let _ = self.set_cookie(res, &cookie);
        }
    }
}

fn has_prefix(name: &str, prefix: &str) -> bool {
    name.len() >= prefix.len()
        && name.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn is_cookie_value_char(b: u8) -> bool {
    b == 0x21
        || (0x23..=0x2b).contains(&b)
        || (0x2d..=0x3a).contains(&b)
        || (0x3c..=0x5b).contains(&b)
        || (0x5d..=0x7e).contains(&b)
}

/// Adds a `Set-Cookie` header for `cookie` to `res`, replacing an earlier
/// one of the same name.
pub(crate) fn set_cookie(res: &mut Response, cookie: &Cookie, https: bool) -> Result<()> {
    let value = cookie.header(https)?;
    let headers = res.headers_mut();
    let prefix = format!("{}=", cookie.name);
    let kept: Vec<HeaderValue> = headers
        .get_all(SET_COOKIE)
        .iter()
        .filter(|v| !v.as_bytes().starts_with(prefix.as_bytes()))
        .cloned()
        .collect();
    headers.remove(SET_COOKIE);
    for v in kept {
        headers.append(SET_COOKIE, v);
    }
    headers.append(SET_COOKIE, value);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(c: &Cookie, https: bool) -> String {
        c.header(https).unwrap().to_str().unwrap().to_owned()
    }

    #[test]
    fn defaults_are_safe() {
        assert_eq!(
            header(&Cookie::new("sid", "abc"), false),
            "sid=abc; Path=/; HttpOnly; SameSite=Lax"
        );
        assert_eq!(
            header(&Cookie::new("sid", "abc"), true),
            "sid=abc; Path=/; HttpOnly; Secure; SameSite=Lax"
        );
    }

    #[test]
    fn prefixes_and_cross_site_force_secure() {
        for c in [
            Cookie::new("__Host-a", "1"),
            Cookie::new("__host-a", "1"),
            Cookie::new("__Secure-a", "1"),
            Cookie::new("__SECURE-a", "1"),
            Cookie {
                same_site: SameSite::None,
                ..Cookie::new("a", "1")
            },
            Cookie {
                partitioned: true,
                ..Cookie::new("a", "1")
            },
        ] {
            assert!(header(&c, false).contains("; Secure"), "{c:?}");
        }
    }

    #[test]
    fn host_prefix_needs_root_path_and_no_domain() {
        let domain = Cookie {
            domain: "example.com".into(),
            ..Cookie::new("__Host-a", "1")
        };
        let path = Cookie {
            path: "/admin".into(),
            ..Cookie::new("__Host-a", "1")
        };
        assert!(domain.header(false).is_err());
        assert!(path.header(false).is_err());
        let root = Cookie {
            path: "/".into(),
            ..Cookie::new("__Host-a", "1")
        };
        assert!(root.header(false).is_ok());
    }

    #[test]
    fn rejects_injection() {
        for name in [
            "",
            "a b",
            "a;b",
            "a=b",
            "a\r\nSet-Cookie: x",
            "a\0",
            "ก",
            "a,b",
            "a\"",
        ] {
            assert!(Cookie::new(name, "v").header(false).is_err(), "{name:?}");
        }
        for value in [
            "a b",
            "a;b",
            "a,b",
            "a\"b",
            "a\\b",
            "a\r\nSet-Cookie: x=1",
            "a\0",
            "ค่า",
            "a\tb",
        ] {
            assert!(Cookie::new("n", value).header(false).is_err(), "{value:?}");
        }
        for attr in ["/a;Domain=evil.com", "/a\r\nX: y", "/a\0", "/a\x7f"] {
            let path = Cookie {
                path: attr.into(),
                ..Cookie::new("n", "v")
            };
            let domain = Cookie {
                domain: attr.into(),
                ..Cookie::new("n", "v")
            };
            assert!(path.header(false).is_err(), "{attr:?}");
            assert!(domain.header(false).is_err(), "{attr:?}");
        }
    }

    #[test]
    fn rejects_oversized() {
        assert!(Cookie::new("n", "v".repeat(4095)).header(false).is_ok());
        assert!(Cookie::new("n", "v".repeat(4096)).header(false).is_err());
    }

    #[test]
    fn negative_max_age_deletes() {
        let c = Cookie {
            max_age: -1,
            expires: Some(SystemTime::now()),
            ..Cookie::new("sid", "secret")
        };
        assert_eq!(
            header(&c, false),
            "sid=; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; SameSite=Lax"
        );
    }

    #[test]
    fn writes_every_attribute() {
        let c = Cookie {
            path: "/app".into(),
            domain: "example.com".into(),
            max_age: 60,
            expires: Some(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(86400)),
            same_site: SameSite::Strict,
            script_readable: true,
            secure: true,
            ..Cookie::new("theme", "dark")
        };
        assert_eq!(
            header(&c, false),
            "theme=dark; Path=/app; Domain=example.com; Max-Age=60; Expires=Fri, 02 Jan 1970 00:00:00 GMT; Secure; SameSite=Strict"
        );
    }
}
