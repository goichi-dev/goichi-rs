//! The headers `Cache` and `Idempotency` keep beside the body: they say how a
//! client has to read it. An answer given again without them is another one: a
//! download opens as a page of the site.

use hyper::header::{HeaderMap, HeaderName, HeaderValue};

const NAMES: [&str; 5] = [
    "Location",
    "Content-Disposition",
    "Content-Security-Policy",
    "Content-Language",
    "Content-Encoding",
];

/// The lines of the headers to keep, `Name:value\n` as goichi (Go) writes
/// them.
pub(crate) fn keep(headers: &HeaderMap, location: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for name in &NAMES[usize::from(!location)..] {
        if let Some(v) = headers.get(*name).filter(|v| !v.is_empty()) {
            out.extend_from_slice(name.as_bytes());
            out.push(b':');
            out.extend_from_slice(v.as_bytes());
            out.push(b'\n');
        }
    }
    out
}

/// Sets the headers kept, and nothing else a store may hold.
pub(crate) fn put(headers: &mut HeaderMap, kept: &[u8]) {
    for line in kept.split(|&b| b == b'\n') {
        let Some(i) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let Some(name) = NAMES.iter().find(|n| n.as_bytes() == &line[..i]) else {
            continue;
        };
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_bytes(&line[i + 1..]),
        ) {
            headers.insert(name, value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_known_headers_come_back() {
        let mut h = HeaderMap::new();
        put(
            &mut h,
            b"Set-Cookie:a=b\nContent-Language:th\ncontent-encoding:gzip\nContent-Disposition:a\rb\nLocation",
        );
        assert_eq!(h.len(), 1);
        assert_eq!(h["content-language"], "th");
        h.insert("location", HeaderValue::from_static("/x"));
        assert_eq!(keep(&h, false), b"Content-Language:th\n");
        assert_eq!(keep(&h, true), b"Location:/x\nContent-Language:th\n");
    }
}
