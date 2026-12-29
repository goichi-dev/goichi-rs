use hyper::Uri;
use hyper::http::uri::PathAndQuery;

/// Returns the request target with its path normalized, or `None` when it is
/// already normal: percent-encoded unreserved characters and `/` decoded, `.`
/// and `..` segments resolved, empty segments dropped. Routing, middleware and
/// a proxied upstream then all see one path, so `/api/%61dmin` or
/// `/api/x/../admin` cannot pass a check made for `/api/admin`. A `%` that
/// starts no escape becomes `%25`: kept as it is, it could form one with what
/// is decoded after it, as in `%%361dmin`.
///
/// A target that is too long with that is an error, never one that is normal: what comes after
/// would read the path as the client sent it.
pub(crate) fn normalize(uri: &Uri) -> Result<Option<Uri>, TooLong> {
    let path = uri.path();
    if !needs_work(path) {
        return Ok(None);
    }
    let decoded = decode_safe(path);
    let mut segments: Vec<&str> = Vec::new();
    for segment in decoded.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            s => segments.push(s),
        }
    }
    let mut out = String::with_capacity(decoded.len());
    for s in &segments {
        out.push('/');
        out.push_str(s);
    }
    let last = decoded.rsplit('/').next().unwrap_or_default();
    if out.is_empty() || decoded.ends_with('/') || last == "." || last == ".." {
        out.push('/');
    }
    if let Some(query) = uri.query() {
        out.push('?');
        out.push_str(query);
    }
    let mut parts = uri.clone().into_parts();
    parts.path_and_query = Some(PathAndQuery::from_maybe_shared(out).map_err(|_| TooLong)?);
    Uri::from_parts(parts).map(Some).map_err(|_| TooLong)
}

#[derive(Debug)]
pub(crate) struct TooLong;

fn needs_work(path: &str) -> bool {
    let b = path.as_bytes();
    if b.first() != Some(&b'/') {
        return false;
    }
    if b.contains(&b'%') {
        return true;
    }
    b.windows(2).any(|w| w == b"//") || path.split('/').skip(1).any(|s| s == "." || s == "..")
}

fn decode_safe(path: &str) -> String {
    let b = path.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2]))
        {
            let c = h * 16 + l;
            if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b'~' | b'/') {
                out.push(c);
            } else {
                out.extend_from_slice(&b[i..i + 3]);
            }
            i += 3;
            continue;
        }
        if b[i] == b'%' {
            out.extend_from_slice(b"%25");
        } else {
            out.push(b[i]);
        }
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

fn hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(target: &str) -> String {
        let uri: Uri = target.parse().unwrap();
        let normal = normalize(&uri).unwrap();
        normal.map_or_else(|| target.to_owned(), |u| u.to_string())
    }

    #[test]
    fn normalizes_like_the_upstream_reads_it() {
        for (input, want) in [
            ("/api/admin", "/api/admin"),
            ("/api/%61dmin/x", "/api/admin/x"),
            ("/api/x/../admin/x?q=1", "/api/admin/x?q=1"),
            ("/api/%2e%2e/api/admin/x", "/api/admin/x"),
            ("/api/x/%2E%2E/admin/x", "/api/admin/x"),
            ("/api%2fadmin/x", "/api/admin/x"),
            ("/api/admin%2Fx", "/api/admin/x"),
            ("/api//admin/x", "/api/admin/x"),
            ("/api/./admin/", "/api/admin/"),
            ("/../../etc/passwd", "/etc/passwd"),
            ("/a/..", "/"),
            ("/a/b/.", "/a/b/"),
            ("/%2e%2e", "/"),
            ("/files/a%20b%3Fc%23d%25", "/files/a%20b%3Fc%23d%25"),
            ("/x/%252e%252e/y", "/x/%252e%252e/y"),
            ("/x/%zz/%4", "/x/%25zz/%254"),
            ("/api/%%361dmin", "/api/%2561dmin"),
            ("/api/%6%31dmin", "/api/%2561dmin"),
            ("/api/%2%65%2%65/x", "/api/%252e%252e/x"),
            ("/caf%C3%A9", "/caf%C3%A9"),
            ("/café//x/%61", "/café/x/a"),
            ("/ก/./ข", "/ก/ข"),
            ("*", "*"),
        ] {
            assert_eq!(n(input), want, "{input}");
        }
    }
}
