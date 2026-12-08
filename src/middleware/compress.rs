use std::io::Write;

use bytes::Bytes;
use flate2::Compression;
use flate2::write::{GzEncoder, ZlibEncoder};
use hyper::header::{
    ACCEPT_ENCODING, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE,
    ETAG, HeaderMap, HeaderValue, VARY,
};
use hyper::{Method, StatusCode};

use crate::{Body, BoxFuture, Context, Middleware, Next, Response, Result};

const DEFAULT_MIN_SIZE: usize = 1024;
const DEFAULT_LEVEL: u32 = 6;
const BLOCKING_SIZE: usize = 256 * 1024;

/// Compresses response bodies with `gzip` or `deflate`, whichever the
/// client's `Accept-Encoding` prefers (`gzip` on a tie); a coding with
/// `q=0` is never used.
///
/// Only complete, in-memory bodies (from `Context::json`, `Context::text`,
/// `Reply::body` with bytes or a string, or `Body::from`) of at least the
/// minimum size (1024 bytes by default) with a compressible type are
/// compressed: `text/*`, JSON, JavaScript, XML, `+json` / `+xml` types (SVG
/// included) and WebAssembly. Left alone: streaming bodies built with
/// `Body::new` (server-sent events, WebSocket upgrades, gRPC, proxied
/// responses, files from disk), `text/event-stream`, `HEAD` requests,
/// `1xx`, `204`, `206` and `304` responses, responses with a
/// `Content-Range` or `Content-Encoding` already, and responses marked
/// `Cache-Control: no-transform`. A body that would not get smaller is sent
/// as it is.
///
/// A compressed response loses its `Content-Length` (it is recomputed for
/// the new body) and a strong `ETag` becomes weak. Every response that could
/// have been compressed gets `Vary: Accept-Encoding`, so caches keep the
/// two versions apart.
///
/// Compression and secrets: when one response holds both a secret (a CSRF
/// token, a session value) and text an attacker can influence (a reflected
/// query parameter), the compressed size leaks how much the two have in
/// common, and an attacker who can watch sizes on the wire can recover the
/// secret byte by byte (BREACH). Do not wrap such routes with `Compress`, or
/// keep secrets out of responses that reflect user input.
#[derive(Clone, Copy, Debug)]
pub struct Compress {
    min_size: usize,
    level: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Coding {
    Gzip,
    Deflate,
}

impl Default for Compress {
    fn default() -> Self {
        Self::new()
    }
}

impl Compress {
    /// Creates the middleware with a 1024-byte minimum and compression
    /// level 6.
    pub fn new() -> Self {
        Self {
            min_size: DEFAULT_MIN_SIZE,
            level: DEFAULT_LEVEL,
        }
    }

    /// Bodies smaller than this many bytes are sent uncompressed.
    pub fn min_size(mut self, bytes: usize) -> Self {
        self.min_size = bytes;
        self
    }

    /// The compression level, from 1 (fastest) to 9 (smallest).
    ///
    /// # Panics
    ///
    /// When `level` is not between 1 and 9.
    pub fn level(mut self, level: u32) -> Self {
        assert!(
            (1..=9).contains(&level),
            "Compress: level must be between 1 and 9"
        );
        self.level = level;
        self
    }
}

impl Middleware for Compress {
    fn call(&self, c: Context, next: Next) -> BoxFuture<Result<Response>> {
        let this = *self;
        Box::pin(async move {
            let head = c.method() == Method::HEAD;
            let coding = negotiate(c.headers());
            let mut res = next.run(c).await;
            if head || !eligible(&res) {
                return Ok(res);
            }
            let Some(data) = res.body().buffered() else {
                return Ok(res);
            };
            if data.len() < this.min_size.max(1) {
                return Ok(res);
            }
            add_vary(res.headers_mut());
            let Some(coding) = coding else {
                return Ok(res);
            };
            let level = this.level;
            let compressed = if data.len() >= BLOCKING_SIZE {
                let input = data.clone();
                tokio::task::spawn_blocking(move || encode(coding, level, &input))
                    .await
                    .ok()
                    .flatten()
            } else {
                encode(coding, level, &data)
            };
            let Some(compressed) = compressed.filter(|out| out.len() < data.len()) else {
                return Ok(res);
            };
            let headers = res.headers_mut();
            headers.remove(CONTENT_LENGTH);
            headers.insert(
                CONTENT_ENCODING,
                HeaderValue::from_static(match coding {
                    Coding::Gzip => "gzip",
                    Coding::Deflate => "deflate",
                }),
            );
            weaken_etag(headers);
            *res.body_mut() = Body::from(compressed);
            Ok(res)
        })
    }
}

fn eligible(res: &Response) -> bool {
    let status = res.status();
    if status.is_informational()
        || matches!(
            status,
            StatusCode::NO_CONTENT | StatusCode::PARTIAL_CONTENT | StatusCode::NOT_MODIFIED
        )
    {
        return false;
    }
    let headers = res.headers();
    if headers.contains_key(CONTENT_ENCODING) || headers.contains_key(CONTENT_RANGE) {
        return false;
    }
    let no_transform = headers.get_all(CACHE_CONTROL).iter().any(|v| {
        v.to_str().is_ok_and(|v| {
            v.split(',')
                .any(|d| d.trim().eq_ignore_ascii_case("no-transform"))
        })
    });
    if no_transform {
        return false;
    }
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(compressible)
}

fn compressible(content_type: &str) -> bool {
    let essence = content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if essence == "text/event-stream" {
        return false;
    }
    if essence.starts_with("text/") {
        return true;
    }
    matches!(
        essence.as_str(),
        "application/json"
            | "application/javascript"
            | "application/ecmascript"
            | "application/x-javascript"
            | "application/xml"
            | "application/wasm"
    ) || essence.ends_with("+json")
        || essence.ends_with("+xml")
}

fn negotiate(headers: &HeaderMap) -> Option<Coding> {
    let mut gzip = None;
    let mut deflate = None;
    let mut star = None;
    for value in headers.get_all(ACCEPT_ENCODING) {
        let Ok(value) = value.to_str() else {
            continue;
        };
        for entry in value.split(',') {
            let mut parts = entry.split(';');
            let name = parts.next().unwrap_or_default().trim();
            let mut q = Some(1000);
            for param in parts {
                let Some((key, val)) = param.split_once('=') else {
                    q = None;
                    break;
                };
                if key.trim().eq_ignore_ascii_case("q") {
                    q = parse_q(val.trim());
                }
            }
            let Some(q) = q else {
                continue;
            };
            let slot = if name.eq_ignore_ascii_case("gzip") || name.eq_ignore_ascii_case("x-gzip") {
                &mut gzip
            } else if name.eq_ignore_ascii_case("deflate") {
                &mut deflate
            } else if name == "*" {
                &mut star
            } else {
                continue;
            };
            *slot = Some(slot.map_or(q, |old: u16| old.max(q)));
        }
    }
    let gzip = gzip.or(star).unwrap_or(0);
    let deflate = deflate.or(star).unwrap_or(0);
    if gzip == 0 && deflate == 0 {
        None
    } else if gzip >= deflate {
        Some(Coding::Gzip)
    } else {
        Some(Coding::Deflate)
    }
}

fn parse_q(text: &str) -> Option<u16> {
    let (int, frac) = text.split_once('.').unwrap_or((text, ""));
    if frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut thousandths = 0u16;
    for i in 0..3 {
        let digit = frac.as_bytes().get(i).map_or(0, |b| u16::from(b - b'0'));
        thousandths = thousandths * 10 + digit;
    }
    match int {
        "0" => Some(thousandths),
        "1" if thousandths == 0 => Some(1000),
        _ => None,
    }
}

fn encode(coding: Coding, level: u32, data: &[u8]) -> Option<Bytes> {
    let level = Compression::new(level);
    let out = Vec::with_capacity(data.len() / 2);
    let out = match coding {
        Coding::Gzip => {
            let mut enc = GzEncoder::new(out, level);
            enc.write_all(data).ok()?;
            enc.finish().ok()?
        }
        Coding::Deflate => {
            let mut enc = ZlibEncoder::new(out, level);
            enc.write_all(data).ok()?;
            enc.finish().ok()?
        }
    };
    Some(Bytes::from(out))
}

fn add_vary(headers: &mut HeaderMap) {
    let present = headers.get_all(VARY).iter().any(|v| {
        v.to_str().is_ok_and(|v| {
            v.split(',').any(|f| {
                let f = f.trim();
                f == "*" || f.eq_ignore_ascii_case("accept-encoding")
            })
        })
    });
    if !present {
        headers.append(VARY, HeaderValue::from_static("Accept-Encoding"));
    }
}

fn weaken_etag(headers: &mut HeaderMap) {
    let Some(tag) = headers.get(ETAG) else {
        return;
    };
    if tag.as_bytes().starts_with(b"W/") {
        return;
    }
    let mut weak = b"W/".to_vec();
    weak.extend_from_slice(tag.as_bytes());
    if let Ok(value) = HeaderValue::from_bytes(&weak) {
        headers.insert(ETAG, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pick(values: &[&str]) -> Option<Coding> {
        let mut h = HeaderMap::new();
        for v in values {
            h.append(
                ACCEPT_ENCODING,
                HeaderValue::from_bytes(v.as_bytes()).unwrap(),
            );
        }
        negotiate(&h)
    }

    #[test]
    fn negotiates_with_q_values() {
        assert_eq!(pick(&[]), None);
        assert_eq!(pick(&["gzip"]), Some(Coding::Gzip));
        assert_eq!(pick(&["GZip"]), Some(Coding::Gzip));
        assert_eq!(pick(&["x-gzip"]), Some(Coding::Gzip));
        assert_eq!(pick(&["deflate"]), Some(Coding::Deflate));
        assert_eq!(pick(&["gzip, deflate, br"]), Some(Coding::Gzip));
        assert_eq!(pick(&["gzip;q=0.5, deflate;q=0.8"]), Some(Coding::Deflate));
        assert_eq!(pick(&["gzip;q=0", "deflate"]), Some(Coding::Deflate));
        assert_eq!(pick(&["gzip;q=0, deflate;q=0"]), None);
        assert_eq!(pick(&["*"]), Some(Coding::Gzip));
        assert_eq!(pick(&["*;q=0"]), None);
        assert_eq!(pick(&["*;q=0, gzip"]), Some(Coding::Gzip));
        assert_eq!(pick(&["gzip;q=0, *"]), Some(Coding::Deflate));
        assert_eq!(pick(&["identity;q=0"]), None);
        assert_eq!(pick(&["identity"]), None);
        assert_eq!(pick(&["br"]), None);
        assert_eq!(pick(&["gzip ; q=0.001"]), Some(Coding::Gzip));
    }

    #[test]
    fn malformed_q_values_are_ignored() {
        for bad in [
            "gzip;q=abc",
            "gzip;q=-1",
            "gzip;q=1.5",
            "gzip;q=1.0001",
            "gzip;q=0.0001",
            "gzip;q=NaN",
            "gzip;q=inf",
            "gzip;q=",
            "gzip;q",
            "gzip;;;",
            "gzip;q=0.5.5",
            "gzip;q=2",
            "gzip;q=+1",
            "gzip;q=0x1",
            "gzip;q=１",
        ] {
            assert_eq!(pick(&[bad]), None, "{bad}");
        }
        assert_eq!(pick(&[",,,,;;;,,=,q=1"]), None);
        assert_eq!(pick(&[""]), None);
    }

    #[test]
    fn huge_header_is_handled_linearly() {
        let mut big = "x;q=0.5,".repeat(50_000);
        big.push_str("gzip;q=0.1");
        assert_eq!(pick(&[&big]), Some(Coding::Gzip));
        let junk = ";".repeat(200_000);
        assert_eq!(pick(&[&junk]), None);
    }

    #[test]
    fn parses_q_strictly() {
        assert_eq!(parse_q("1"), Some(1000));
        assert_eq!(parse_q("1."), Some(1000));
        assert_eq!(parse_q("1.000"), Some(1000));
        assert_eq!(parse_q("0"), Some(0));
        assert_eq!(parse_q("0.5"), Some(500));
        assert_eq!(parse_q("0.25"), Some(250));
        assert_eq!(parse_q("0.125"), Some(125));
        assert_eq!(parse_q("1.001"), None);
        assert_eq!(parse_q(""), None);
        assert_eq!(parse_q(".5"), None);
    }

    #[test]
    fn knows_compressible_types() {
        for yes in [
            "text/html; charset=utf-8",
            "TEXT/PLAIN",
            "application/json",
            "application/problem+json",
            "image/svg+xml",
            "application/javascript",
        ] {
            assert!(compressible(yes), "{yes}");
        }
        for no in [
            "text/event-stream",
            "text/event-stream; charset=utf-8",
            "Text/Event-Stream",
            "image/png",
            "application/octet-stream",
            "application/grpc",
            "application/zip",
            "",
        ] {
            assert!(!compressible(no), "{no}");
        }
    }

    #[test]
    fn vary_and_etag_helpers() {
        let mut h = HeaderMap::new();
        h.append(VARY, HeaderValue::from_static("Origin"));
        add_vary(&mut h);
        add_vary(&mut h);
        let vary: Vec<_> = h.get_all(VARY).iter().collect();
        assert_eq!(vary, ["Origin", "Accept-Encoding"]);
        h.insert(ETAG, HeaderValue::from_static("\"abc\""));
        weaken_etag(&mut h);
        weaken_etag(&mut h);
        assert_eq!(h.get(ETAG).unwrap(), "W/\"abc\"");
    }

    #[test]
    #[should_panic(expected = "level must be between 1 and 9")]
    fn bad_level_panics() {
        Compress::new().level(10);
    }
}
