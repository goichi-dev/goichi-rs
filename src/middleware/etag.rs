use hyper::header::{CONTENT_LENGTH, ETAG, HeaderMap, HeaderValue, IF_NONE_MATCH};
use hyper::{Method, StatusCode};

use crate::{Body, BoxFuture, Context, Middleware, Next, Response, Result};

const CRC32C: [u32; 256] = {
    let mut table = [0; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0x82f6_3b78
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// Adds a weak `ETag`, the length and CRC-32C of the body, to `200` answers of `GET` and `HEAD`
/// that have none, and answers `304 Not Modified` without a body when `If-None-Match` of the
/// request holds it already.
///
/// The handler still runs: this saves the transfer, not the work. Streams and files are left
/// alone. Put `Compress` outside or inside, as a weak tag allows both. The tags are those of
/// goichi in Go.
#[derive(Clone, Copy, Debug, Default)]
pub struct ETag;

impl ETag {
    /// Creates the middleware.
    pub fn new() -> Self {
        Self
    }
}

impl Middleware for ETag {
    fn call(&self, c: Context, next: Next) -> BoxFuture<Result<Response>> {
        Box::pin(async move {
            if ![Method::GET, Method::HEAD].contains(c.method()) {
                return Ok(next.run(c).await);
            }
            let head = c.method() == Method::HEAD;
            let held: Vec<_> = c.headers().get_all(IF_NONE_MATCH).iter().cloned().collect();
            let mut res = next.run(c).await;
            if res.status() != StatusCode::OK {
                return Ok(res);
            }
            let Some(body) = res.body().buffered() else {
                return Ok(res);
            };
            if !res.headers().contains_key(ETAG) {
                if head && body.is_empty() {
                    return Ok(res);
                }
                let tag = format!(
                    "W/\"{}-{}\"",
                    base36(body.len() as u64),
                    base36(u64::from(crc32c(&body)))
                );
                if let Ok(tag) = HeaderValue::try_from(tag) {
                    res.headers_mut().insert(ETAG, tag);
                }
            }
            if matches(&held, res.headers()) {
                *res.status_mut() = StatusCode::NOT_MODIFIED;
                *res.body_mut() = Body::empty();
                res.headers_mut().remove(CONTENT_LENGTH);
            }
            Ok(res)
        })
    }
}

pub(crate) fn matches(held: &[HeaderValue], answer: &HeaderMap) -> bool {
    let Some(tag) = answer.get(ETAG) else {
        return false;
    };
    let tag = strong(tag.as_bytes());
    held.iter()
        .flat_map(|v| v.as_bytes().split(|b| *b == b','))
        .map(<[u8]>::trim_ascii)
        .any(|one| one == b"*" || strong(one) == tag)
}

fn strong(tag: &[u8]) -> &[u8] {
    tag.strip_prefix(b"W/").unwrap_or(tag)
}

fn crc32c(data: &[u8]) -> u32 {
    !data.iter().fold(!0, |crc, b| {
        CRC32C[usize::from((crc as u8) ^ b)] ^ (crc >> 8)
    })
}

fn base36(mut n: u64) -> String {
    let mut digits = Vec::new();
    loop {
        digits.push(b"0123456789abcdefghijklmnopqrstuvwxyz"[(n % 36) as usize]);
        n /= 36;
        if n == 0 {
            break;
        }
    }
    digits.iter().rev().map(|b| char::from(*b)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_checksums() {
        assert_eq!(crc32c(b"123456789"), 0xe306_9283);
        assert_eq!(crc32c(b""), 0);
        assert_eq!(base36(0), "0");
        assert_eq!(base36(35), "z");
        assert_eq!(base36(36 * 36 + 1), "101");
    }
}
