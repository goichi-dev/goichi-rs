use hyper::Uri;

use super::rules::canonical_host;

#[derive(Clone, Debug)]
pub(crate) struct Target {
    pub(crate) https: bool,
    pub(crate) authority: String,
    pub(crate) host: String,
    pub(crate) port: Option<u16>,
    pub(crate) path_and_query: String,
}

impl Target {
    pub(crate) fn uri(&self) -> Uri {
        self.checked().expect("httpclient: checked URL")
    }

    fn checked(&self) -> Option<Uri> {
        let scheme = if self.https { "https" } else { "http" };
        let url = format!("{scheme}://{}{}", self.authority, self.path_and_query);
        url.parse().ok()
    }

    pub(crate) fn origin(&self) -> (bool, String, u16) {
        let port = self.port.unwrap_or(if self.https { 443 } else { 80 });
        (self.https, canonical_host(&self.host), port)
    }

    fn path(&self) -> &str {
        self.path_and_query
            .split_once('?')
            .map_or(&self.path_and_query, |(p, _)| p)
    }

    fn query(&self) -> Option<&str> {
        self.path_and_query.split_once('?').map(|(_, q)| q)
    }
}

pub(crate) fn parse(base: Option<&Target>, raw: &str) -> Result<Target, &'static str> {
    let (raw, fragment) = match raw.split_once('#') {
        Some((r, f)) => (r, Some(f)),
        None => (raw, None),
    };
    let before_query = raw.split('?').next().unwrap_or("");
    if raw.bytes().any(|b| b < b' ' || b == 0x7f)
        || !valid_escapes(before_query)
        || fragment.is_some_and(|f| !valid_escapes(f))
    {
        return Err("malformed URL");
    }
    if scheme_len(raw).is_none()
        && !raw.starts_with('/')
        && before_query
            .split('/')
            .next()
            .is_some_and(|s| s.contains(':'))
    {
        return Err("malformed URL");
    }
    let absolute = match base {
        Some(base) => resolve(base, raw),
        None => raw.to_owned(),
    };
    parse_absolute(&absolute)
}

fn valid_escapes(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            if i + 2 >= b.len() || !b[i + 1].is_ascii_hexdigit() || !b[i + 2].is_ascii_hexdigit() {
                return false;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    true
}

fn scheme_len(raw: &str) -> Option<usize> {
    let colon = raw.find(':')?;
    let scheme = &raw[..colon];
    let mut bytes = scheme.bytes();
    let first = bytes.next()?;
    (first.is_ascii_alphabetic()
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')))
    .then_some(colon)
}

fn resolve(base: &Target, reference: &str) -> String {
    let scheme = if base.https { "https" } else { "http" };
    if let Some(colon) = scheme_len(reference) {
        let (head, rest) = reference.split_at(colon + 1);
        return match rest.strip_prefix("//") {
            Some(net) => format!("{head}//{}", dot_free_net(net)),
            None => format!("{head}{}", remove_dots(rest)),
        };
    }
    if let Some(net) = reference.strip_prefix("//") {
        return format!("{scheme}://{}", dot_free_net(net));
    }
    let (path, query) = match reference.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (reference, None),
    };
    let query = match (path.is_empty(), query) {
        (true, None) => base.query(),
        (_, q) => q,
    };
    let merged = if path.is_empty() {
        base.path().to_owned()
    } else if path.starts_with('/') {
        path.to_owned()
    } else {
        let dir = base.path().rfind('/').map_or("", |i| &base.path()[..=i]);
        format!("{dir}{path}")
    };
    let mut out = format!("{scheme}://{}{}", base.authority, remove_dots(&merged));
    if let Some(q) = query {
        out.push('?');
        out.push_str(q);
    }
    out
}

fn dot_free_net(net: &str) -> String {
    let end = net.find(['/', '?']).unwrap_or(net.len());
    let (authority, rest) = net.split_at(end);
    let (path, query) = match rest.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (rest, None),
    };
    let mut out = format!("{authority}{}", remove_dots(path));
    if let Some(q) = query {
        out.push('?');
        out.push_str(q);
    }
    out
}

fn remove_dots(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    let mut out: Vec<&str> = Vec::new();
    let segments: Vec<&str> = path.split('/').collect();
    let last = segments.len() - 1;
    for (i, seg) in segments.iter().enumerate() {
        match *seg {
            "." => {
                if i == last {
                    out.push("");
                }
            }
            ".." => {
                if out.len() > 1 {
                    out.pop();
                }
                if i == last {
                    out.push("");
                }
            }
            s => out.push(s),
        }
    }
    let mut joined = out.join("/");
    if !joined.starts_with('/') {
        joined.insert(0, '/');
    }
    joined
}

fn parse_absolute(raw: &str) -> Result<Target, &'static str> {
    let not_http = "the URL is not an absolute http or https URL";
    let colon = scheme_len(raw).ok_or(not_http)?;
    let https = match raw[..colon].to_ascii_lowercase().as_str() {
        "http" => false,
        "https" => true,
        _ => return Err(not_http),
    };
    let rest = raw[colon + 1..]
        .strip_prefix("//")
        .ok_or("the URL has no host")?;
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, path_and_query) = rest.split_at(end);
    if authority.contains('@') {
        return Err("the URL holds a user name or password");
    }
    let (host, port) = split_host_port(authority)?;
    if host.is_empty() {
        return Err("the URL has no host");
    }
    let inner = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if !inner
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b':'))
    {
        return Err(
            "the host of the URL holds a character that is not allowed; write an international name in its xn-- form",
        );
    }
    let bracketed = inner.len() != host.len();
    if bracketed && inner.parse::<std::net::Ipv6Addr>().is_err()
        || !bracketed && inner.contains(':')
    {
        return Err("malformed URL");
    }
    let mut path_and_query = escape(path_and_query);
    if !path_and_query.starts_with('/') {
        path_and_query.insert(0, '/');
    }
    let target = Target {
        https,
        authority: authority.to_owned(),
        host: inner.to_owned(),
        port,
        path_and_query,
    };
    target.checked().ok_or("malformed URL")?;
    Ok(target)
}

fn split_host_port(authority: &str) -> Result<(&str, Option<u16>), &'static str> {
    let port_start = if authority.starts_with('[') {
        let close = authority.find(']').ok_or("malformed URL")?;
        match &authority[close + 1..] {
            "" => return Ok((authority, None)),
            rest if rest.starts_with(':') => close + 1,
            _ => return Err("malformed URL"),
        }
    } else {
        match authority.rfind(':') {
            Some(i) if !authority[..i].contains(':') => i,
            Some(_) => return Err("malformed URL"),
            None => return Ok((authority, None)),
        }
    };
    let port = &authority[port_start + 1..];
    if port.is_empty() {
        return Ok((&authority[..port_start], None));
    }
    if !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err("malformed URL");
    }
    let port = port.parse::<u16>().map_err(|_| "malformed URL")?;
    Ok((&authority[..port_start], Some(port)))
}

fn escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if b <= b' '
            || b >= 0x7f
            || matches!(
                b,
                b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}'
            )
        {
            out.push_str(&format!("%{b:02X}"));
        } else {
            out.push(b as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(raw: &str) -> String {
        parse(None, raw)
            .map(|t| t.uri().to_string())
            .unwrap_or_else(|e| format!("ERR {e}"))
    }

    fn follow(base: &str, location: &str) -> String {
        let base = parse(None, base).unwrap();
        parse(Some(&base), location)
            .map(|t| t.uri().to_string())
            .unwrap_or_else(|e| format!("ERR {e}"))
    }

    #[test]
    fn parses() {
        assert_eq!(url("http://a.example"), "http://a.example/");
        assert_eq!(
            url("HTTPS://A.example:8443/x?q=1#frag"),
            "https://A.example:8443/x?q=1"
        );
        assert_eq!(url("http://a/b c?d e=ก"), "http://a/b%20c?d%20e=%E0%B8%81");
        assert_eq!(url("http://[::1]:8080/"), "http://[::1]:8080/");
        assert_eq!(url("http://a:/"), "http://a:/");
        assert!(url("ftp://a/").starts_with("ERR the URL is not"));
        assert!(url("/relative").starts_with("ERR the URL is not"));
        assert!(url("http://user:pw@a/").starts_with("ERR the URL holds"));
        assert!(url("http:///x").starts_with("ERR the URL has no host"));
        assert!(url("http:a").starts_with("ERR the URL has no host"));
        assert!(url("http://ก.example/").starts_with("ERR the host"));
        assert!(url("http://a\r\nb/").starts_with("ERR malformed"));
        assert!(url("http://a:99999/").starts_with("ERR malformed"));
        assert!(url("http://a:8x/").starts_with("ERR malformed"));
        assert!(url("http://::1/").starts_with("ERR malformed"));
        assert!(url("http://[zz]/").starts_with("ERR malformed"));
        assert!(url("http://a/%zz").starts_with("ERR malformed"));
        assert!(url("http://a/%4").starts_with("ERR malformed"));
        assert!(url("http://a/x#%zz").starts_with("ERR malformed"));
        assert_eq!(url("http://a/x?%zz#\t"), "http://a/x?%zz");
        assert!(follow("http://a/", "1b:c").starts_with("ERR malformed"));
        assert!(follow("http://a/", "b:c").starts_with("ERR the URL is not"));
        assert_eq!(follow("http://a/", "./b:c"), "http://a/b:c");
    }

    #[test]
    fn resolves_like_rfc_3986() {
        let base = "http://a/b/c/d;p?q";
        for (reference, want) in [
            ("g", "http://a/b/c/g"),
            ("./g", "http://a/b/c/g"),
            ("g/", "http://a/b/c/g/"),
            ("/g", "http://a/g"),
            ("//g", "http://g/"),
            ("?y", "http://a/b/c/d;p?y"),
            ("g?y", "http://a/b/c/g?y"),
            ("#s", "http://a/b/c/d;p?q"),
            ("g#s", "http://a/b/c/g"),
            (";x", "http://a/b/c/;x"),
            ("", "http://a/b/c/d;p?q"),
            (".", "http://a/b/c/"),
            ("./", "http://a/b/c/"),
            ("..", "http://a/b/"),
            ("../", "http://a/b/"),
            ("../g", "http://a/b/g"),
            ("../..", "http://a/"),
            ("../../g", "http://a/g"),
            ("../../../g", "http://a/g"),
            ("/./g", "http://a/g"),
            ("/../g", "http://a/g"),
            ("g.", "http://a/b/c/g."),
            ("..g", "http://a/b/c/..g"),
            ("./../g", "http://a/b/g"),
            ("g/./h", "http://a/b/c/g/h"),
            ("g/../h", "http://a/b/c/h"),
            ("https://x/y/../z", "https://x/z"),
            (
                "ftp://x/",
                "ERR the URL is not an absolute http or https URL",
            ),
        ] {
            assert_eq!(follow(base, reference), want, "{reference}");
        }
    }

    #[test]
    fn takes_a_url_of_any_length_or_refuses_it() {
        for scheme in ["http", "https"] {
            for len in 65_500..65_560 {
                let start = format!("{scheme}://a.example/");
                let url = format!("{start}{}", "x".repeat(len - start.len()));
                if let Ok(target) = parse(None, &url) {
                    assert_eq!(target.uri().to_string().len(), len);
                }
            }
        }
    }
}
