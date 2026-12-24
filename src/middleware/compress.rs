use std::future::Future;
use std::io::Write;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};

use bytes::Bytes;
use flate2::Compression;
use flate2::write::{GzEncoder, ZlibEncoder};
use http_body::Frame;
use hyper::header::{
    ACCEPT_ENCODING, ACCEPT_RANGES, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE,
    CONTENT_TYPE, ETAG, HeaderMap, HeaderValue, IF_RANGE, RANGE, VARY,
};
use hyper::{Method, StatusCode};
use tokio::task::{JoinHandle, spawn_blocking};

use crate::{Body, BoxError, BoxFuture, Context, Middleware, Next, Response, Result};

const DEFAULT_MIN_SIZE: usize = 1024;
const DEFAULT_LEVEL: u32 = 6;
const BLOCKING_SIZE: usize = 256 * 1024;

/// Compresses response bodies with `gzip` or `deflate`, whichever the
/// client's `Accept-Encoding` prefers (`gzip` on a tie); a coding with
/// `q=0` is never used.
///
/// Two kinds of body are compressed, when they are at least the minimum
/// size (1024 bytes by default) and have a compressible type (`text/*`,
/// JSON, JavaScript, XML, `+json` / `+xml` types, SVG included, and
/// WebAssembly):
///
/// - complete, in-memory bodies (from `Context::json`, `Context::text`,
///   `Reply::body` with bytes or a string, `Body::from`, `send_embedded`);
///   a body that would not get smaller is sent as it is;
/// - files streamed from disk by `send_file` and `download`, which are
///   compressed chunk by chunk as they are sent, never read into memory
///   whole. Each chunk is compressed on tokio's blocking thread pool, one at
///   a time, so a large download does not hold up other requests; when the
///   client goes away, the work stops after the chunk in progress.
///   Downloads are compressed too: browsers and HTTP clients undo a
///   `Content-Encoding` before saving, so the saved file is unchanged.
///
/// In-memory bodies of 256 KiB or more are compressed on the blocking pool
/// as well; smaller ones are compressed in place.
///
/// Left alone: every other streaming body built with `Body::new`
/// (server-sent events, WebSocket upgrades, gRPC, proxied responses),
/// `text/event-stream`, `HEAD` requests, requests with `Range` or
/// `If-Range` (they get the identity bytes the ranges refer to), `1xx`,
/// `204`, `206` and `304` responses, responses with a `Content-Range` or
/// `Content-Encoding` already, and responses marked
/// `Cache-Control: no-transform`.
///
/// A compressed response loses its `Content-Length` (recomputed for an
/// in-memory body, chunked for a file) and its `Accept-Ranges`, since byte
/// ranges are only served on the uncompressed file, and a strong `ETag`
/// becomes weak; `Last-Modified` is kept. Every response that could have
/// been compressed gets `Vary: Accept-Encoding`, so caches keep the two
/// versions apart.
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
pub(crate) enum Coding {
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
            let skip = c.method() == Method::HEAD
                || c.headers().contains_key(RANGE)
                || c.headers().contains_key(IF_RANGE);
            let coding = negotiate(c.headers());
            let mut res = next.run(c).await;
            if skip || !eligible(&res) {
                return Ok(res);
            }
            if res.body().is_file() {
                let size = res
                    .headers()
                    .get(CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.parse::<u64>().ok());
                if size.is_none_or(|n| n < this.min_size.max(1) as u64) {
                    return Ok(res);
                }
                add_vary(res.headers_mut());
                let Some(coding) = coding else {
                    return Ok(res);
                };
                let body = std::mem::take(res.body_mut());
                *res.body_mut() =
                    Body::new(EncodeBody::new(body, Encoder::new(coding, this.level)));
                mark_encoded(res.headers_mut(), coding);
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
            mark_encoded(res.headers_mut(), coding);
            *res.body_mut() = Body::from(compressed);
            Ok(res)
        })
    }
}

fn mark_encoded(headers: &mut HeaderMap, coding: Coding) {
    headers.remove(CONTENT_LENGTH);
    headers.remove(ACCEPT_RANGES);
    headers.insert(
        CONTENT_ENCODING,
        HeaderValue::from_static(match coding {
            Coding::Gzip => "gzip",
            Coding::Deflate => "deflate",
        }),
    );
    weaken_etag(headers);
}

enum Encoder {
    Gzip(GzEncoder<Vec<u8>>),
    Deflate(ZlibEncoder<Vec<u8>>),
}

impl Encoder {
    fn new(coding: Coding, level: u32) -> Self {
        let level = Compression::new(level);
        match coding {
            Coding::Gzip => Self::Gzip(GzEncoder::new(Vec::new(), level)),
            Coding::Deflate => Self::Deflate(ZlibEncoder::new(Vec::new(), level)),
        }
    }

    fn write(&mut self, data: &[u8]) -> std::io::Result<Bytes> {
        match self {
            Self::Gzip(enc) => {
                enc.write_all(data)?;
                Ok(Bytes::from(std::mem::take(enc.get_mut())))
            }
            Self::Deflate(enc) => {
                enc.write_all(data)?;
                Ok(Bytes::from(std::mem::take(enc.get_mut())))
            }
        }
    }

    fn finish(self) -> std::io::Result<Bytes> {
        Ok(Bytes::from(match self {
            Self::Gzip(enc) => enc.finish()?,
            Self::Deflate(enc) => enc.finish()?,
        }))
    }
}

type Encoded = (Option<Box<Encoder>>, std::io::Result<Bytes>);

enum State {
    Ready(Box<Encoder>),
    Busy(JoinHandle<Encoded>),
    Done,
}

struct EncodeBody {
    inner: Body,
    state: State,
}

impl EncodeBody {
    fn new(inner: Body, encoder: Encoder) -> Self {
        Self {
            inner,
            state: State::Ready(Box::new(encoder)),
        }
    }
}

impl http_body::Body for EncodeBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Bytes>, BoxError>>> {
        let this = &mut *self;
        loop {
            match &mut this.state {
                State::Done => return Poll::Ready(None),
                State::Busy(task) => {
                    let outcome = match Pin::new(task).poll(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(outcome) => outcome,
                    };
                    let (encoder, result) = match outcome {
                        Ok(done) => done,
                        Err(err) => {
                            this.state = State::Done;
                            return Poll::Ready(Some(Err(err.into())));
                        }
                    };
                    this.state = encoder.map_or(State::Done, State::Ready);
                    match result {
                        Ok(out) if out.is_empty() => continue,
                        Ok(out) => return Poll::Ready(Some(Ok(Frame::data(out)))),
                        Err(err) => {
                            this.state = State::Done;
                            return Poll::Ready(Some(Err(err.into())));
                        }
                    }
                }
                State::Ready(_) => match Pin::new(&mut this.inner).poll_frame(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Some(Err(err))) => {
                        this.state = State::Done;
                        return Poll::Ready(Some(Err(err)));
                    }
                    Poll::Ready(Some(Ok(frame))) => {
                        let Ok(data) = frame.into_data() else {
                            continue;
                        };
                        let State::Ready(mut encoder) =
                            std::mem::replace(&mut this.state, State::Done)
                        else {
                            unreachable!()
                        };
                        this.state = State::Busy(spawn_blocking(move || {
                            let result = encoder.write(&data);
                            (Some(encoder), result)
                        }));
                    }
                    Poll::Ready(None) => {
                        let State::Ready(encoder) = std::mem::replace(&mut this.state, State::Done)
                        else {
                            unreachable!()
                        };
                        this.state =
                            State::Busy(spawn_blocking(move || (None, (*encoder).finish())));
                    }
                },
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        matches!(self.state, State::Done)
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

pub(crate) fn negotiate(headers: &HeaderMap) -> Option<Coding> {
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

    #[tokio::test]
    async fn file_stream_is_encoded_chunk_by_chunk() {
        use std::io::Read;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use futures_util::StreamExt;
        use http_body_util::{BodyExt, StreamBody};

        let pulled = Arc::new(AtomicUsize::new(0));
        let counter = pulled.clone();
        let source = futures_util::stream::iter(0..1_000_000u64).map(move |i| {
            counter.fetch_add(1, Ordering::SeqCst);
            let line: String = (0..2000).map(|j| format!("{} ", i * 7919 + j)).collect();
            Ok::<_, std::convert::Infallible>(Frame::data(Bytes::from(line)))
        });
        let mut body = EncodeBody::new(
            Body::file(StreamBody::new(source)),
            Encoder::new(Coding::Gzip, 6),
        );
        let mut out = Vec::new();
        for _ in 0..3 {
            let frame = body.frame().await.unwrap().unwrap();
            out.extend_from_slice(&frame.into_data().unwrap());
        }
        assert!(
            pulled.load(Ordering::SeqCst) < 200,
            "pulled {} input chunks for 3 output chunks",
            pulled.load(Ordering::SeqCst)
        );

        let source = futures_util::stream::iter((0..50u64).map(|i| {
            Ok::<_, std::convert::Infallible>(Frame::data(Bytes::from(format!("chunk {i};"))))
        }));
        let body = EncodeBody::new(
            Body::file(StreamBody::new(source)),
            Encoder::new(Coding::Deflate, 6),
        );
        let encoded = body.collect().await.unwrap().to_bytes();
        let mut decoded = String::new();
        flate2::read::ZlibDecoder::new(&encoded[..])
            .read_to_string(&mut decoded)
            .unwrap();
        let expected: String = (0..50).map(|i| format!("chunk {i};")).collect();
        assert_eq!(decoded, expected);
    }

    fn counted_source(pulled: std::sync::Arc<std::sync::atomic::AtomicUsize>, size: usize) -> Body {
        use futures_util::StreamExt;
        let source = futures_util::stream::iter(0..u64::MAX).map(move |i| {
            pulled.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut line = String::with_capacity(size + 32);
            let mut n = i;
            while line.len() < size {
                n = n
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                line.push_str(&format!("{} ", n >> 40));
            }
            Ok::<_, std::convert::Infallible>(Frame::data(Bytes::from(line)))
        });
        Body::file(http_body_util::StreamBody::new(source))
    }

    #[tokio::test]
    async fn compression_runs_off_the_async_thread() {
        use std::sync::Arc;
        use std::sync::atomic::AtomicUsize;

        let pulled = Arc::new(AtomicUsize::new(0));
        let mut body = EncodeBody::new(
            counted_source(pulled, 4 * 1024 * 1024),
            Encoder::new(Coding::Gzip, 9),
        );
        let waker = futures_util::task::noop_waker();
        let mut cx = TaskContext::from_waker(&waker);
        let first = http_body::Body::poll_frame(Pin::new(&mut body), &mut cx);
        assert!(
            first.is_pending(),
            "chunk was compressed on the async thread"
        );
        assert!(matches!(body.state, State::Busy(_)));
    }

    #[tokio::test]
    async fn dropping_the_body_stops_the_work() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use http_body_util::BodyExt;

        let pulled = Arc::new(AtomicUsize::new(0));
        let mut body = EncodeBody::new(
            counted_source(pulled.clone(), 64 * 1024),
            Encoder::new(Coding::Gzip, 6),
        );
        for _ in 0..3 {
            body.frame().await.unwrap().unwrap();
        }
        drop(body);
        let at_drop = pulled.load(Ordering::SeqCst);
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(pulled.load(Ordering::SeqCst), at_drop);
        assert!(at_drop < 200, "pulled {at_drop}");
    }

    #[test]
    #[should_panic(expected = "level must be between 1 and 9")]
    fn bad_level_panics() {
        Compress::new().level(10);
    }
}
