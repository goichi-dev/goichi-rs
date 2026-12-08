use hyper::StatusCode;
use hyper::header::{HeaderValue, LOCATION};

use crate::context::empty;
use crate::{Context, Error, Response, Result};

const MAX_DECODE_PASSES: usize = 4;

impl Context {
    /// A redirect to `location`, a path on this site such as `/login` or
    /// `/orders/7?tab=items`. `status` must be `301`, `302`, `303`, `307` or
    /// `308`. The response has no body.
    ///
    /// `location` must be a local path starting with a single `/`. Anything
    /// else is refused with a `400` error, so a location taken from the
    /// request (such as a `?next=` parameter) cannot send the user to another
    /// site: absolute URLs (`https://evil.com`, `javascript:...`), and the
    /// forms browsers read as another host, `//evil.com`, `/\evil.com`, also
    /// when their slashes are percent-encoded once or several times
    /// (`/%2f%2fevil.com`, `/%252f%252fevil.com`). Control characters,
    /// raw or encoded, are refused too, so `location` cannot add headers.
    /// Redirect to another site with `redirect_external`.
    pub fn redirect(&self, location: &str, status: StatusCode) -> Result<Response> {
        check_status(status)?;
        check_local_path(location)?;
        located(location, status)
    }

    /// A redirect to `url` on another site, as `redirect` does, only when its
    /// host is one of `allowed_hosts`.
    ///
    /// `url` must be an absolute `http` or `https` URL. An entry of
    /// `allowed_hosts` is a host name (`example.com`), an IP address
    /// (`203.0.113.5`, `::1` or `[::1]`), or either with a port
    /// (`example.com:8443`). The comparison ignores ASCII case; an entry
    /// without a port matches any port, an entry with one matches only that
    /// port (443 and 80 are assumed for `https` and `http` URLs that give
    /// none). Subdomains are not matched: list each host.
    ///
    /// It returns a `400` error, and builds nothing, when the host is not
    /// allowed, and for URLs a browser could read differently from the
    /// check: user information (`https://good.com@evil.com`), a backslash, a
    /// percent sign or a non-ASCII character in the authority, or a control
    /// character or a space anywhere. Give internationalised host names in
    /// their ASCII (`xn--`) form.
    pub fn redirect_external(
        &self,
        url: &str,
        allowed_hosts: &[&str],
        status: StatusCode,
    ) -> Result<Response> {
        check_status(status)?;
        check_external_url(url, allowed_hosts)?;
        located(url, status)
    }
}

fn located(location: &str, status: StatusCode) -> Result<Response> {
    let value = HeaderValue::from_bytes(location.as_bytes())
        .map_err(|_| Error::bad_request("invalid redirect location"))?;
    let mut res = empty(status);
    res.headers_mut().insert(LOCATION, value);
    Ok(res)
}

pub(crate) fn to_https(c: &Context, https_port: u16) -> Response {
    let authority = c
        .uri()
        .authority()
        .map(|a| a.as_str())
        .or_else(|| c.header("host"));
    let Some(host) = authority.and_then(https_host) else {
        return crate::context::json_error(StatusCode::BAD_REQUEST, "invalid host");
    };
    let path = c
        .uri()
        .path_and_query()
        .map(|p| p.as_str())
        .filter(|p| p.starts_with('/'))
        .unwrap_or("/");
    let location = if https_port == 443 {
        format!("https://{host}{path}")
    } else {
        format!("https://{host}:{https_port}{path}")
    };
    located(&location, StatusCode::PERMANENT_REDIRECT)
        .unwrap_or_else(|_| crate::context::json_error(StatusCode::BAD_REQUEST, "invalid host"))
}

fn https_host(authority: &str) -> Option<&str> {
    if authority.contains('@') {
        return None;
    }
    let host = if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']')?;
        let inner = &rest[..end];
        let after = &rest[end + 1..];
        if !(after.is_empty() || valid_port(after.strip_prefix(':')?)) {
            return None;
        }
        inner.parse::<std::net::Ipv6Addr>().ok()?;
        &authority[..end + 2]
    } else {
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        };
        if port.is_some_and(|p| !valid_port(p)) {
            return None;
        }
        host
    };
    let plain = host.trim_start_matches('[').trim_end_matches(']');
    let ok = !host.is_empty()
        && host.len() <= 253
        && (host.starts_with('[')
            || plain
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.'))
        && !plain.starts_with('.')
        && !plain.starts_with('-');
    ok.then_some(host)
}

fn valid_port(port: &str) -> bool {
    !port.is_empty() && port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit())
}

fn check_status(status: StatusCode) -> Result<()> {
    match status.as_u16() {
        301 | 302 | 303 | 307 | 308 => Ok(()),
        _ => Err(Error::internal(format!(
            "{} is not a redirect status code",
            status.as_u16()
        ))),
    }
}

fn refused() -> Error {
    Error::bad_request("invalid redirect location")
}

pub(crate) fn check_local_path(location: &str) -> Result<()> {
    if location.is_empty() || has_control(location.as_bytes()) {
        return Err(refused());
    }
    let mut s = location.as_bytes().to_vec();
    for _ in 0..MAX_DECODE_PASSES {
        if s.first() != Some(&b'/') {
            return Err(refused());
        }
        if matches!(s.get(1), Some(b'/' | b'\\')) {
            return Err(refused());
        }
        let decoded = unescape_loose(&s);
        if decoded == s {
            return Ok(());
        }
        if has_control(&decoded) {
            return Err(refused());
        }
        s = decoded;
    }
    Err(refused())
}

pub(crate) fn check_external_url(url: &str, allowed_hosts: &[&str]) -> Result<()> {
    if url.is_empty() || url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(refused());
    }
    let (rest, default_port) = if let Some(rest) = strip_prefix_ci(url, "https://") {
        (rest, "443")
    } else if let Some(rest) = strip_prefix_ci(url, "http://") {
        (rest, "80")
    } else {
        return Err(refused());
    };
    let authority = rest.find(['/', '?', '#']).map_or(rest, |i| &rest[..i]);
    if authority.is_empty()
        || authority
            .bytes()
            .any(|b| matches!(b, b'\\' | b'@' | b'%') || b >= 0x80)
    {
        return Err(refused());
    }
    let (host, port) = split_authority(authority).ok_or_else(refused)?;
    let port = if port.is_empty() { default_port } else { port };
    let host = host.to_ascii_lowercase();
    if allowed_hosts
        .iter()
        .any(|entry| host_allowed(entry, &host, port))
    {
        Ok(())
    } else {
        Err(Error::bad_request("redirect host is not allowed"))
    }
}

fn split_authority(authority: &str) -> Option<(&str, &str)> {
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        if host.is_empty()
            || !host
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return None;
        }
        let port = match after {
            "" => "",
            _ => after.strip_prefix(':')?,
        };
        (host, port)
    } else {
        let (host, port) = authority.split_once(':').unwrap_or((authority, ""));
        if host.is_empty()
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
        {
            return None;
        }
        (host, port)
    };
    if !port.bytes().all(|b| b.is_ascii_digit()) || port.len() > 5 {
        return None;
    }
    Some((host, port))
}

fn host_allowed(entry: &str, host: &str, port: &str) -> bool {
    let entry = entry.trim().to_ascii_lowercase();
    if entry.is_empty() {
        return false;
    }
    if let Some(rest) = entry.strip_prefix('[') {
        return match rest.split_once(']') {
            Some((h, "")) => h == host,
            Some((h, after)) => after.strip_prefix(':') == Some(port) && h == host,
            None => false,
        };
    }
    match entry.split_once(':') {
        Some((h, p)) if !p.contains(':') => h == host && p == port,
        _ => entry == host,
    }
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    (s.len() >= prefix.len()
        && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes()))
    .then(|| &s[prefix.len()..])
}

fn has_control(s: &[u8]) -> bool {
    s.iter().any(|&b| b < 0x20 || b == 0x7f)
}

fn unescape_loose(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'%'
            && i + 2 < s.len()
            && let (Some(h), Some(l)) = (hex(s[i + 1]), hex(s[i + 2]))
        {
            out.push(h << 4 | l);
            i += 3;
            continue;
        }
        out.push(s[i]);
        i += 1;
    }
    out
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_local_paths() {
        for ok in [
            "/",
            "/login",
            "/orders/7?tab=items",
            "/a#frag",
            "/%E0%B8%81",
            "/a%2Fb",
            "/100%",
            "/a%zz",
        ] {
            assert!(check_local_path(ok).is_ok(), "{ok:?}");
        }
    }

    #[test]
    fn refuses_open_redirects() {
        for bad in [
            "",
            "login",
            "//evil.com",
            "/\\evil.com",
            "\\\\evil.com",
            "\\/evil.com",
            "https://evil.com",
            "https:evil.com",
            "http:/evil.com",
            "javascript:alert(1)",
            "data:text/html,x",
            " /evil",
            "/\t/evil.com",
            "/\r\nSet-Cookie: x=1",
            "/a\0",
            "/\x7f",
            "/%2f%2fevil.com",
            "/%2F%2Fevil.com",
            "/%2fevil.com",
            "/%5cevil.com",
            "/%5Cevil.com",
            "%2f%2fevil.com",
            "/%252f%252fevil.com",
            "/%25252f%25252fevil.com",
            "/%2525252fevil.com",
            "/%0d%0aSet-Cookie:%20x=1",
            "/%250d%250aX:y",
            "/%09/evil.com",
            "/%00",
            "/%25%32%66evil.com",
            "/%2525252525252fevil.com",
        ] {
            assert!(check_local_path(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn external_allows_only_listed_hosts() {
        let allowed = ["example.com", "pay.example.com:8443", "203.0.113.5", "::1"];
        for ok in [
            "https://example.com",
            "https://example.com/",
            "https://EXAMPLE.com/path?q=1#x",
            "http://example.com:8080/",
            "HTTPS://example.com/",
            "https://pay.example.com:8443/checkout",
            "https://203.0.113.5/x",
            "http://[::1]:3000/",
            "https://example.com/ไทย",
        ] {
            assert!(check_external_url(ok, &allowed).is_ok(), "{ok:?}");
        }
        for bad in [
            "",
            "//example.com",
            "example.com",
            "ftp://example.com/",
            "javascript://example.com/%0aalert(1)",
            "https:example.com",
            "https:/example.com",
            "https:///example.com",
            "https://evil.com/",
            "https://example.com.evil.com/",
            "https://evilexample.com/",
            "https://sub.example.com/",
            "https://example.com@evil.com/",
            "https://evil.com@example.com/",
            "https://user:pass@example.com/",
            "https://example.com%40evil.com/",
            "https://example.com%2f@evil.com/",
            "https://example.com\\@evil.com/",
            "https://example.com\\.evil.com/",
            "https://exаmple.com/",
            "https://example.com /",
            "https://example.com\r\nX: y",
            "https://example.com\t/",
            "https://pay.example.com/",
            "https://pay.example.com:443/",
            "https://pay.example.com:8443@evil.com/",
            "https://example.com:abc/",
            "https://example.com:1:2/",
            "https://[::2]/",
            "https://[::1/",
            "https://[::1]evil.com/",
            "https://203.0.113.5.evil.com/",
            "https://example.com./",
            "https://exa%6dple.com/",
        ] {
            assert!(check_external_url(bad, &allowed).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn external_with_no_allowed_hosts_refuses_everything() {
        assert!(check_external_url("https://example.com/", &[]).is_err());
        assert!(check_external_url("https://example.com/", &[""]).is_err());
    }

    #[test]
    fn https_host_is_strict() {
        for (input, host) in [
            ("example.com", "example.com"),
            ("example.com:8080", "example.com"),
            ("EXAMPLE.com", "EXAMPLE.com"),
            ("127.0.0.1:80", "127.0.0.1"),
            ("[::1]:8080", "[::1]"),
            ("[2001:db8::1]", "[2001:db8::1]"),
        ] {
            assert_eq!(https_host(input), Some(host), "{input}");
        }
        for bad in [
            "",
            "evil.com@good.com",
            "good.com/evil",
            r"good.com\evil",
            "good.com:abc",
            "good.com:",
            "good.com:123456",
            "[::1",
            "[nothex]",
            "[::1]x",
            ".evil",
            "-evil",
            "a b",
            "good.com%2fevil",
            "good.com?x",
            "good.com#x",
        ] {
            assert_eq!(https_host(bad), None, "{bad}");
        }
        assert_eq!(https_host(&"a".repeat(254)), None);
    }

    #[test]
    fn only_redirect_statuses() {
        for ok in [301, 302, 303, 307, 308] {
            assert!(check_status(StatusCode::from_u16(ok).unwrap()).is_ok());
        }
        for bad in [200, 300, 304, 305, 306, 400, 500] {
            assert!(check_status(StatusCode::from_u16(bad).unwrap()).is_err());
        }
    }
}
