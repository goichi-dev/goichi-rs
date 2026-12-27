#[cfg(not(target_family = "wasm"))]
use std::io::SeekFrom;
#[cfg(not(target_family = "wasm"))]
use std::path::{Path, PathBuf};
use std::time::SystemTime;
#[cfg(not(target_family = "wasm"))]
use std::time::{Duration, UNIX_EPOCH};

use bytes::Bytes;
#[cfg(not(target_family = "wasm"))]
use http_body::Frame;
#[cfg(not(target_family = "wasm"))]
use http_body_util::StreamBody;
use hyper::StatusCode;
use hyper::header::{
    ACCEPT_RANGES, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, HeaderValue,
    IF_MODIFIED_SINCE, IF_RANGE, LAST_MODIFIED, RANGE,
};
#[cfg(not(target_family = "wasm"))]
use tokio::fs::File;
#[cfg(not(target_family = "wasm"))]
use tokio::io::{AsyncReadExt, AsyncSeekExt};

use crate::context::empty;
use crate::{Body, Context, Error, Response, Result};

const OCTET_STREAM: &str = "application/octet-stream";
const CHUNK: u64 = 64 * 1024;
const UPPER_HEX: &[u8; 16] = b"0123456789ABCDEF";

enum Source {
    #[cfg(not(target_family = "wasm"))]
    File(File),
    Memory(Bytes),
}

pub(crate) enum ByteRange {
    Ignore,
    Unsatisfiable,
    Range(u64, u64),
}

impl Context {
    /// Responds with the file `name` inside the directory `root`, streamed
    /// from disk. `name` is a slash-separated path relative to `root`, such
    /// as a `*path` route parameter; leading slashes are ignored.
    ///
    /// `name` cannot reach outside `root`. Refused are `..` and `.`
    /// elements, empty elements, backslashes, colons (drive letters and
    /// Windows alternate data streams), control characters including NUL,
    /// elements ending in a dot or a space, Windows device names such as
    /// `CON` or `nul.txt` (on every platform), and any symbolic link or
    /// Windows junction whose target lies outside `root`. A name that is
    /// refused, missing, a directory or not a regular file gets the same
    /// `404 {"error":"not found"}`, so a client cannot tell them apart. An
    /// error opening `root` itself is returned as a `500`.
    ///
    /// Symbolic links are resolved when the request arrives; do not let
    /// untrusted parties create links inside `root` while it is served.
    ///
    /// The `Content-Type` comes from the extension, `application/octet-stream`
    /// when it is unknown. Serve files that users uploaded with `download`
    /// instead: served inline, an uploaded HTML or SVG file runs as a page of
    /// your site. Conditional (`If-Modified-Since`) and single-range
    /// (`Range: bytes=`, with `If-Range` by date) requests are answered.
    #[cfg(not(target_family = "wasm"))]
    pub async fn send_file(&self, root: impl AsRef<Path>, name: &str) -> Result<Response> {
        self.send_root(root.as_ref(), name, None).await
    }

    /// Responds with the file `name` inside `root`, as `send_file` does, and
    /// tells the browser to save it rather than display it, under
    /// `filename`. `filename` may hold any characters, including Thai: it is
    /// sent in an ASCII form and an RFC 5987 UTF-8 form, and only its last
    /// path element is used. An empty `filename` uses the last element of
    /// `name`.
    #[cfg(not(target_family = "wasm"))]
    pub async fn download(
        &self,
        root: impl AsRef<Path>,
        name: &str,
        filename: &str,
    ) -> Result<Response> {
        let disposition = attachment(if filename.is_empty() { name } else { filename });
        self.send_root(root.as_ref(), name, Some(disposition)).await
    }

    /// Responds with the in-memory file `name` from `files`, such as a table
    /// of `include_bytes!` entries, as `send_file` does. Entries are matched
    /// by exact name, ignoring leading slashes; `name` is checked by the same
    /// rules as for `send_file`. There is no `Last-Modified`.
    pub async fn send_embedded(
        &self,
        files: &[(&str, &'static [u8])],
        name: &str,
    ) -> Result<Response> {
        self.send_memory(files, name, None).await
    }

    /// Responds with the in-memory file `name` from `files` as `download`
    /// does.
    pub async fn download_embedded(
        &self,
        files: &[(&str, &'static [u8])],
        name: &str,
        filename: &str,
    ) -> Result<Response> {
        let disposition = attachment(if filename.is_empty() { name } else { filename });
        self.send_memory(files, name, Some(disposition)).await
    }

    #[cfg(not(target_family = "wasm"))]
    async fn send_root(
        &self,
        root: &Path,
        name: &str,
        disposition: Option<String>,
    ) -> Result<Response> {
        let Some(segments) = clean_name(name) else {
            return Err(not_found());
        };
        let root = tokio::fs::canonicalize(root)
            .await
            .map_err(|e| Error::internal(format!("opening file root: {e}")))?;
        let Some((file, size, modified)) = open_inside(&root, &segments).await else {
            return Err(not_found());
        };
        let modified = modified.and_then(truncate);
        self.send_source(
            Source::File(file),
            size,
            modified,
            content_type(segments.last().copied().unwrap_or_default()),
            disposition,
        )
        .await
    }

    async fn send_memory(
        &self,
        files: &[(&str, &'static [u8])],
        name: &str,
        disposition: Option<String>,
    ) -> Result<Response> {
        let Some(segments) = clean_name(name) else {
            return Err(not_found());
        };
        let wanted = name.trim_start_matches('/');
        let Some((_, data)) = files
            .iter()
            .find(|(entry, _)| entry.trim_start_matches('/') == wanted)
        else {
            return Err(not_found());
        };
        self.send_source(
            Source::Memory(Bytes::from_static(data)),
            data.len() as u64,
            None,
            content_type(segments.last().copied().unwrap_or_default()),
            disposition,
        )
        .await
    }

    async fn send_source(
        &self,
        source: Source,
        size: u64,
        modified: Option<SystemTime>,
        content_type: &'static str,
        disposition: Option<String>,
    ) -> Result<Response> {
        let range = self.header(RANGE.as_str());
        if let Some(modified) = modified
            && range.is_none()
            && let Some(since) = self
                .header(IF_MODIFIED_SINCE.as_str())
                .and_then(|v| httpdate::parse_http_date(v).ok())
            && modified <= since
        {
            let mut res = empty(StatusCode::NOT_MODIFIED);
            res.headers_mut().insert(LAST_MODIFIED, http_date(modified));
            return Ok(res);
        }

        let byte_range = match range {
            Some(range) if if_range_matches(self.header(IF_RANGE.as_str()), modified) => {
                parse_range(range, size)
            }
            _ => ByteRange::Ignore,
        };
        let (status, start, len, content_range) = match byte_range {
            ByteRange::Ignore => (StatusCode::OK, 0, size, None),
            ByteRange::Unsatisfiable => (
                StatusCode::RANGE_NOT_SATISFIABLE,
                0,
                0,
                Some(format!("bytes */{size}")),
            ),
            ByteRange::Range(start, end) => (
                StatusCode::PARTIAL_CONTENT,
                start,
                end - start + 1,
                Some(format!("bytes {start}-{end}/{size}")),
            ),
        };

        let body = if status == StatusCode::RANGE_NOT_SATISFIABLE {
            Body::empty()
        } else {
            match source {
                Source::Memory(data) => {
                    Body::from(data.slice(start as usize..(start + len) as usize))
                }
                #[cfg(not(target_family = "wasm"))]
                Source::File(mut file) => {
                    if start > 0 {
                        file.seek(SeekFrom::Start(start)).await?;
                    }
                    file_body(file, len)
                }
            }
        };

        let mut res = Response::new(body);
        *res.status_mut() = status;
        let headers = res.headers_mut();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
        headers.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        headers.insert(CONTENT_LENGTH, HeaderValue::from(len));
        if let Some(modified) = modified {
            headers.insert(LAST_MODIFIED, http_date(modified));
        }
        if let Some(content_range) = content_range
            && let Ok(value) = HeaderValue::from_str(&content_range)
        {
            headers.insert(CONTENT_RANGE, value);
        }
        if let Some(disposition) = disposition
            && let Ok(value) = HeaderValue::from_str(&disposition)
        {
            headers.insert(CONTENT_DISPOSITION, value);
        }
        Ok(res)
    }
}

fn not_found() -> Error {
    Error::new(StatusCode::NOT_FOUND, "not found")
}

pub(crate) fn clean_name(name: &str) -> Option<Vec<&str>> {
    let name = name.trim_start_matches('/');
    if name.is_empty()
        || name
            .bytes()
            .any(|b| b < 0x20 || b == 0x7f || b == b'\\' || b == b':')
    {
        return None;
    }
    let segments: Vec<&str> = name.split('/').collect();
    for segment in &segments {
        if segment.is_empty()
            || segment.ends_with('.')
            || segment.ends_with(' ')
            || is_reserved(segment)
        {
            return None;
        }
    }
    Some(segments)
}

fn is_reserved(segment: &str) -> bool {
    let base = segment
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ');
    let upper = base.to_uppercase();
    match upper.as_str() {
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" => true,
        _ => {
            let Some(rest) = upper
                .strip_prefix("COM")
                .or_else(|| upper.strip_prefix("LPT"))
            else {
                return false;
            };
            let mut chars = rest.chars();
            matches!(
                (chars.next(), chars.next()),
                (Some('0'..='9' | '¹' | '²' | '³'), None)
            )
        }
    }
}

#[cfg(not(target_family = "wasm"))]
async fn open_inside(root: &Path, segments: &[&str]) -> Option<(File, u64, Option<SystemTime>)> {
    let mut path = PathBuf::from(root);
    for segment in segments {
        path.push(segment);
    }
    let real = tokio::fs::canonicalize(&path).await.ok()?;
    if real == root || !real.starts_with(root) {
        return None;
    }
    if !tokio::fs::metadata(&real).await.ok()?.is_file() {
        return None;
    }
    let file = File::open(&real).await.ok()?;
    let meta = file.metadata().await.ok()?;
    if !meta.is_file() {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        if let Ok(opened) = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
            && !opened.starts_with(root)
        {
            return None;
        }
    }
    Some((file, meta.len(), meta.modified().ok()))
}

#[cfg(not(target_family = "wasm"))]
fn file_body(file: File, len: u64) -> Body {
    let stream = futures_util::stream::try_unfold((file, len), |(mut file, left)| async move {
        if left == 0 {
            return Ok(None);
        }
        let mut buf = vec![0; left.min(CHUNK) as usize];
        let n = file.read(&mut buf).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "file shrank while it was sent",
            ));
        }
        buf.truncate(n);
        Ok(Some((
            Frame::data(Bytes::from(buf)),
            (file, left - n as u64),
        )))
    });
    Body::file(StreamBody::new(stream))
}

#[cfg(not(target_family = "wasm"))]
fn truncate(time: SystemTime) -> Option<SystemTime> {
    let secs = time.duration_since(UNIX_EPOCH).ok()?.as_secs();
    (secs > 0).then(|| UNIX_EPOCH + Duration::from_secs(secs))
}

fn http_date(time: SystemTime) -> HeaderValue {
    HeaderValue::from_str(&httpdate::fmt_http_date(time))
        .unwrap_or(HeaderValue::from_static("Thu, 01 Jan 1970 00:00:00 GMT"))
}

fn if_range_matches(if_range: Option<&str>, modified: Option<SystemTime>) -> bool {
    match if_range {
        None => true,
        Some(value) => match (httpdate::parse_http_date(value), modified) {
            (Ok(date), Some(modified)) => date == modified,
            _ => false,
        },
    }
}

pub(crate) fn parse_range(value: &str, size: u64) -> ByteRange {
    let Some(spec) = value.strip_prefix("bytes=") else {
        return ByteRange::Ignore;
    };
    if spec.contains(',') {
        return ByteRange::Ignore;
    }
    let Some((first, last)) = spec.trim().split_once('-') else {
        return ByteRange::Ignore;
    };
    if !first.bytes().all(|b| b.is_ascii_digit()) || !last.bytes().all(|b| b.is_ascii_digit()) {
        return ByteRange::Ignore;
    }
    if first.is_empty() {
        let Ok(n) = last.parse::<u64>() else {
            return ByteRange::Ignore;
        };
        if n == 0 || size == 0 {
            return ByteRange::Unsatisfiable;
        }
        let n = n.min(size);
        return ByteRange::Range(size - n, size - 1);
    }
    let Ok(start) = first.parse::<u64>() else {
        return ByteRange::Ignore;
    };
    let mut end = size.saturating_sub(1);
    if !last.is_empty() {
        let Ok(e) = last.parse::<u64>() else {
            return ByteRange::Ignore;
        };
        if e < start {
            return ByteRange::Ignore;
        }
        end = end.min(e);
    }
    if start >= size {
        return ByteRange::Unsatisfiable;
    }
    ByteRange::Range(start, end)
}

pub(crate) fn attachment(filename: &str) -> String {
    let filename = filename.rsplit(['/', '\\']).next().unwrap_or_default();
    let mut filename: String = filename
        .chars()
        .filter(|&c| c >= '\u{20}' && c != '\u{7f}')
        .collect();
    if filename.is_empty() || filename == "." || filename == ".." {
        filename = "download".to_owned();
    }
    let mut ascii = String::with_capacity(filename.len());
    let mut encoded = String::with_capacity(filename.len() * 3);
    for b in filename.bytes() {
        if (0x20..0x7f).contains(&b) && !matches!(b, b'"' | b'\\' | b'%') {
            ascii.push(b as char);
        } else if !(0x80..0xc0).contains(&b) {
            ascii.push('_');
        }
        if is_attr_char(b) {
            encoded.push(b as char);
        } else {
            encoded.push('%');
            encoded.push(UPPER_HEX[(b >> 4) as usize] as char);
            encoded.push(UPPER_HEX[(b & 0x0f) as usize] as char);
        }
    }
    format!("attachment; filename=\"{ascii}\"; filename*=UTF-8''{encoded}")
}

fn is_attr_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'&' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
        )
}

fn content_type(name: &str) -> &'static str {
    let Some((_, ext)) = name.rsplit_once('.') else {
        return OCTET_STREAM;
    };
    match ext.to_ascii_lowercase().as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" | "map" => "application/json",
        "txt" | "text" | "log" => "text/plain; charset=utf-8",
        "csv" => "text/csv; charset=utf-8",
        "md" => "text/markdown; charset=utf-8",
        "xml" => "text/xml; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "ico" => "image/vnd.microsoft.icon",
        "bmp" => "image/bmp",
        "wasm" => "application/wasm",
        "pdf" => "application/pdf",
        "zip" => "application/zip",
        "gz" => "application/gzip",
        "tar" => "application/x-tar",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        "ogg" => "audio/ogg",
        "wav" => "audio/wav",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        _ => OCTET_STREAM,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_name_refuses_escapes() {
        for bad in [
            "",
            "/",
            "//",
            "..",
            "../etc/passwd",
            "a/../../b",
            "a/..",
            "./a",
            "a/./b",
            "a//b",
            "a/",
            "..\\windows",
            "a\\b",
            "C:/Windows/win.ini",
            "C:",
            "file.txt:secret",
            "a\0b",
            "a\nb",
            "a\x7f",
            "CON",
            "con",
            "nul.txt",
            "a/NUL",
            "Com1",
            "lpt9.log",
            "COM¹",
            "CONIN$",
            "aux .txt",
            "a.",
            "a ",
            "...",
        ] {
            assert!(clean_name(bad).is_none(), "{bad:?}");
        }
        for ok in [
            "a.txt",
            "/a.txt",
            "///a.txt",
            "dir/a.txt",
            ".well-known/x",
            "console.txt",
            "com10",
            "nul-free",
            "ไทย.txt",
            "%2e%2e",
        ] {
            assert!(clean_name(ok).is_some(), "{ok:?}");
        }
    }

    #[test]
    fn ranges() {
        let r = |v, size| match parse_range(v, size) {
            ByteRange::Ignore => "ignore".to_owned(),
            ByteRange::Unsatisfiable => "416".to_owned(),
            ByteRange::Range(s, e) => format!("{s}-{e}"),
        };
        assert_eq!(r("bytes=0-4", 10), "0-4");
        assert_eq!(r("bytes=5-", 10), "5-9");
        assert_eq!(r("bytes=-3", 10), "7-9");
        assert_eq!(r("bytes=-30", 10), "0-9");
        assert_eq!(r("bytes=2-100", 10), "2-9");
        assert_eq!(r("bytes=10-", 10), "416");
        assert_eq!(r("bytes=-0", 10), "416");
        assert_eq!(r("bytes=0-", 0), "416");
        assert_eq!(r("bytes=0-1,3-4", 10), "ignore");
        assert_eq!(r("bytes=5-2", 10), "ignore");
        assert_eq!(r("items=0-1", 10), "ignore");
        assert_eq!(r("bytes=a-b", 10), "ignore");
        assert_eq!(r("bytes=+1-2", 10), "ignore");
        assert_eq!(r("bytes=--1", 10), "ignore");
        assert_eq!(r("bytes=0", 10), "ignore");
        assert_eq!(r("bytes=99999999999999999999-", 10), "ignore");
        assert_eq!(r("bytes=0-99999999999999999999", 10), "ignore");
    }

    #[test]
    fn attachment_is_safe() {
        assert_eq!(
            attachment("report.pdf"),
            "attachment; filename=\"report.pdf\"; filename*=UTF-8''report.pdf"
        );
        assert_eq!(
            attachment("../../etc/passwd"),
            "attachment; filename=\"passwd\"; filename*=UTF-8''passwd"
        );
        assert_eq!(
            attachment("C:\\x\\a b.txt"),
            "attachment; filename=\"a b.txt\"; filename*=UTF-8''a%20b.txt"
        );
        assert_eq!(
            attachment("a\"; filename=evil.exe\r\nX: y"),
            "attachment; filename=\"a_; filename=evil.exeX: y\"; filename*=UTF-8''a%22%3B%20filename%3Devil.exeX%3A%20y"
        );
        assert_eq!(
            attachment("100%\\"),
            "attachment; filename=\"download\"; filename*=UTF-8''download"
        );
        assert_eq!(
            attachment("ไทย.txt"),
            "attachment; filename=\"___.txt\"; filename*=UTF-8''%E0%B9%84%E0%B8%97%E0%B8%A2.txt"
        );
        for empty in ["", ".", "..", "a/", "\r\n", "a/.."] {
            assert_eq!(
                attachment(empty),
                "attachment; filename=\"download\"; filename*=UTF-8''download",
                "{empty:?}"
            );
        }
        assert_eq!(
            attachment("a%b"),
            "attachment; filename=\"a_b\"; filename*=UTF-8''a%25b"
        );
    }

    #[test]
    fn content_types() {
        assert_eq!(content_type("a.HTML"), "text/html; charset=utf-8");
        assert_eq!(content_type("a.png"), "image/png");
        assert_eq!(content_type("a.unknown"), OCTET_STREAM);
        assert_eq!(content_type("noext"), OCTET_STREAM);
    }
}
