//! Submitted forms and uploaded files.
//!
//! ```no_run
//! use goichi::upload::UploadRules;
//! use goichi::{App, Context, Error, Response, Result};
//!
//! async fn avatar(mut c: Context) -> Result<Response> {
//!     let file = c
//!         .form_file("avatar")
//!         .await?
//!         .ok_or_else(|| Error::bad_request("avatar is required"))?;
//!     let rules = UploadRules {
//!         types: vec!["image/png".into(), "image/jpeg".into()],
//!         ..UploadRules::default()
//!     };
//!     let name = c.save_upload(&file, "./uploads", &rules).await?;
//!     c.json(&serde_json::json!({ "file": name }))
//! }
//!
//! let mut app = App::new();
//! app.post("/avatar", avatar);
//! ```
//!
//! A form is read from the request body only, never from the URL, so a link
//! cannot fill in for a form field. The whole body is read first, so it is
//! capped by `Config::body_limit` (4 MiB by default): raise it for larger
//! uploads. A form of more than 10 000 urlencoded fields or 1000 multipart
//! parts fails with `400`.

use std::convert::Infallible;
#[cfg(not(target_family = "wasm"))]
use std::path::{Path, PathBuf};
#[cfg(not(target_family = "wasm"))]
use std::sync::Arc;
#[cfg(not(target_family = "wasm"))]
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use hyper::StatusCode;

use crate::{Error, Result};

const DEFAULT_MAX: u64 = 10 << 20;
const SNIFF_LEN: usize = 512;
pub(crate) const MAX_FIELDS: usize = 10_000;
const MAX_PARTS: usize = 1_000;

const UPLOAD_EXT: &[(&str, &str)] = &[
    ("image/png", ".png"),
    ("image/jpeg", ".jpg"),
    ("image/gif", ".gif"),
    ("image/webp", ".webp"),
    ("image/bmp", ".bmp"),
    ("application/pdf", ".pdf"),
    ("application/zip", ".zip"),
    ("text/plain", ".txt"),
    ("text/csv", ".csv"),
    ("audio/mpeg", ".mp3"),
    ("audio/wave", ".wav"),
    ("video/mp4", ".mp4"),
    ("video/webm", ".webm"),
];

/// The fields and files of a submitted form, in the order they were sent.
#[derive(Clone, Debug, Default)]
pub struct Form {
    values: Vec<(String, String)>,
    files: Vec<(String, FormFile)>,
}

impl Form {
    /// The first value of field `name`.
    pub fn value(&self, name: &str) -> Option<&str> {
        self.values
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    pub(crate) fn pairs(&self) -> impl Iterator<Item = (&str, &str)> {
        self.values.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    /// Every value of field `name`.
    pub fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.values
            .iter()
            .filter(move |(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// The first file sent as field `name`.
    pub fn file(&self, name: &str) -> Option<&FormFile> {
        self.files.iter().find(|(k, _)| k == name).map(|(_, f)| f)
    }

    /// Every file sent as field `name`.
    pub fn files<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a FormFile> + 'a {
        self.files
            .iter()
            .filter(move |(k, _)| k == name)
            .map(|(_, f)| f)
    }
}

/// A file from a multipart form, held in memory.
#[derive(Clone, Debug)]
pub struct FormFile {
    file_name: String,
    content_type: Option<String>,
    data: Bytes,
}

impl FormFile {
    /// The file name the client sent. It is chosen by the client: never use
    /// it as a path. `Context::save_upload` picks a name of its own.
    pub fn file_name(&self) -> &str {
        &self.file_name
    }

    /// The content type the client claimed for the file, unchecked.
    pub fn content_type(&self) -> Option<&str> {
        self.content_type.as_deref()
    }

    /// The size of the file in bytes.
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// Whether the file is empty.
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// The content of the file.
    pub fn bytes(&self) -> &Bytes {
        &self.data
    }
}

/// Limits what `Context::save_upload` accepts.
#[derive(Clone, Debug, Default)]
pub struct UploadRules {
    /// The largest file accepted, in bytes. `0` means the default, 10 MiB.
    pub max_size: u64,
    /// The accepted media types, such as `"image/png"`, judged from the
    /// file's content and never from its name or the content type the
    /// client sent. Nothing is accepted while it is empty.
    pub types: Vec<String>,
}

pub(crate) fn is_form(content_type: &str) -> bool {
    has_media_type(content_type, "application/x-www-form-urlencoded")
        || has_media_type(content_type, "multipart/form-data")
}

pub(crate) async fn parse(content_type: Option<&str>, body: Bytes) -> Result<Form> {
    let Some(content_type) = content_type else {
        return Ok(Form::default());
    };
    if has_media_type(content_type, "application/x-www-form-urlencoded") {
        return parse_urlencoded(&body);
    }
    if !has_media_type(content_type, "multipart/form-data") {
        return Ok(Form::default());
    }
    let boundary = multer::parse_boundary(content_type)
        .map_err(|_| Error::bad_request("invalid form body"))?;
    let stream = futures_util::stream::once(async move { Ok::<Bytes, Infallible>(body) });
    let mut multipart = multer::Multipart::new(stream, boundary);
    let mut form = Form::default();
    let mut parts = 0;
    loop {
        let field = match multipart.next_field().await {
            Ok(Some(field)) => field,
            Ok(None) => break,
            Err(_) => return Err(Error::bad_request("invalid form body")),
        };
        parts += 1;
        if parts > MAX_PARTS {
            return Err(too_many_fields());
        }
        let Some(name) = field.name().map(str::to_owned) else {
            continue;
        };
        let file_name = field.file_name().map(str::to_owned);
        let content_type = field.content_type().map(|m| m.to_string());
        let data = field
            .bytes()
            .await
            .map_err(|_| Error::bad_request("invalid form body"))?;
        match file_name {
            Some(file_name) => form.files.push((
                name,
                FormFile {
                    file_name,
                    content_type,
                    data,
                },
            )),
            None => form
                .values
                .push((name, String::from_utf8_lossy(&data).into_owned())),
        }
    }
    Ok(form)
}

fn too_many_fields() -> Error {
    Error::bad_request("too many form fields")
}

fn parse_urlencoded(body: &[u8]) -> Result<Form> {
    if body.iter().filter(|&&b| b == b'&').count() >= MAX_FIELDS {
        return Err(too_many_fields());
    }
    let text = String::from_utf8_lossy(body);
    let values = text
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            (
                crate::context::decode_form(key),
                crate::context::decode_form(value),
            )
        })
        .collect();
    Ok(Form {
        values,
        files: Vec::new(),
    })
}

fn has_media_type(content_type: &str, want: &str) -> bool {
    content_type
        .split(';')
        .next()
        .is_some_and(|t| t.trim().eq_ignore_ascii_case(want))
}

#[cfg(not(target_family = "wasm"))]
pub(crate) async fn save(file: &FormFile, dir: &Path, rules: &UploadRules) -> Result<String> {
    let limit = if rules.max_size == 0 {
        DEFAULT_MAX
    } else {
        rules.max_size
    };
    if file.data.len() as u64 > limit {
        return Err(too_large());
    }
    let media_type = media_type(&file.data);
    if !rules.types.iter().any(|t| t == media_type) {
        return Err(Error::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "upload type not allowed",
        ));
    }
    let ext = UPLOAD_EXT
        .iter()
        .find(|(t, _)| *t == media_type)
        .map_or(".bin", |(_, e)| e);
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(|_| Error::internal("upload: no system randomness"))?;
    let mut name = String::with_capacity(32 + ext.len());
    for b in random {
        name.push_str(&format!("{b:02x}"));
    }
    name.push_str(ext);

    let path = dir.join(&name);
    let abandoned = Arc::new(AtomicBool::new(false));
    let mut guard = Abandon {
        flag: abandoned.clone(),
        path: Some(path.clone()),
    };
    let data = file.data.clone();
    let written = tokio::task::spawn_blocking(move || {
        let result = write_new(&path, &data);
        if result.is_err() || abandoned.load(Ordering::SeqCst) {
            let _ = std::fs::remove_file(&path);
        }
        result
    })
    .await;
    guard.path = None;
    match written {
        Ok(Ok(())) => Ok(name),
        Ok(Err(err)) => Err(err.into()),
        Err(_) => Err(Error::internal("upload: write task failed")),
    }
}

#[cfg(not(target_family = "wasm"))]
fn write_new(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut dst = options.open(path)?;
    dst.write_all(data)?;
    dst.sync_all()
}

#[cfg(not(target_family = "wasm"))]
struct Abandon {
    flag: Arc<AtomicBool>,
    path: Option<PathBuf>,
}

#[cfg(not(target_family = "wasm"))]
impl Drop for Abandon {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            self.flag.store(true, Ordering::SeqCst);
            let _ = std::fs::remove_file(path);
        }
    }
}

fn too_large() -> Error {
    Error::new(StatusCode::PAYLOAD_TOO_LARGE, "upload too large")
}

fn media_type(data: &[u8]) -> &'static str {
    let ct = detect_content_type(data);
    ct.split(';').next().unwrap_or(ct).trim()
}

/// The content type of `data` from its first 512 bytes, by the algorithm of
/// <https://mimesniff.spec.whatwg.org/> as Go's `http.DetectContentType`
/// implements it: `application/octet-stream` when nothing more specific
/// matches.
pub fn detect_content_type(data: &[u8]) -> &'static str {
    let data = &data[..data.len().min(SNIFF_LEN)];
    let first_non_ws = data.iter().position(|&b| !is_ws(b)).unwrap_or(data.len());
    for sig in SIGNATURES {
        if let Some(ct) = sig.matches(data, first_non_ws) {
            return ct;
        }
    }
    "application/octet-stream"
}

fn is_ws(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | 0x0c | b'\r' | b' ')
}

enum Sig {
    Html(&'static [u8]),
    Masked {
        mask: &'static [u8],
        pat: &'static [u8],
        skip_ws: bool,
        ct: &'static str,
    },
    Exact(&'static [u8], &'static str),
    Mp4,
    Text,
}

const fn masked(mask: &'static [u8], pat: &'static [u8], ct: &'static str) -> Sig {
    Sig::Masked {
        mask,
        pat,
        skip_ws: false,
        ct,
    }
}

const SIGNATURES: &[Sig] = &[
    Sig::Html(b"<!DOCTYPE HTML"),
    Sig::Html(b"<HTML"),
    Sig::Html(b"<HEAD"),
    Sig::Html(b"<SCRIPT"),
    Sig::Html(b"<IFRAME"),
    Sig::Html(b"<H1"),
    Sig::Html(b"<DIV"),
    Sig::Html(b"<FONT"),
    Sig::Html(b"<TABLE"),
    Sig::Html(b"<A"),
    Sig::Html(b"<STYLE"),
    Sig::Html(b"<TITLE"),
    Sig::Html(b"<B"),
    Sig::Html(b"<BODY"),
    Sig::Html(b"<BR"),
    Sig::Html(b"<P"),
    Sig::Html(b"<!--"),
    Sig::Masked {
        mask: b"\xFF\xFF\xFF\xFF\xFF",
        pat: b"<?xml",
        skip_ws: true,
        ct: "text/xml; charset=utf-8",
    },
    Sig::Exact(b"%PDF-", "application/pdf"),
    Sig::Exact(b"%!PS-Adobe-", "application/postscript"),
    masked(
        b"\xFF\xFF\x00\x00",
        b"\xFE\xFF\x00\x00",
        "text/plain; charset=utf-16be",
    ),
    masked(
        b"\xFF\xFF\x00\x00",
        b"\xFF\xFE\x00\x00",
        "text/plain; charset=utf-16le",
    ),
    masked(
        b"\xFF\xFF\xFF\x00",
        b"\xEF\xBB\xBF\x00",
        "text/plain; charset=utf-8",
    ),
    Sig::Exact(b"\x00\x00\x01\x00", "image/x-icon"),
    Sig::Exact(b"\x00\x00\x02\x00", "image/x-icon"),
    Sig::Exact(b"BM", "image/bmp"),
    Sig::Exact(b"GIF87a", "image/gif"),
    Sig::Exact(b"GIF89a", "image/gif"),
    masked(
        b"\xFF\xFF\xFF\xFF\x00\x00\x00\x00\xFF\xFF\xFF\xFF\xFF\xFF",
        b"RIFF\x00\x00\x00\x00WEBPVP",
        "image/webp",
    ),
    Sig::Exact(b"\x89PNG\x0D\x0A\x1A\x0A", "image/png"),
    Sig::Exact(b"\xFF\xD8\xFF", "image/jpeg"),
    masked(
        b"\xFF\xFF\xFF\xFF\x00\x00\x00\x00\xFF\xFF\xFF\xFF",
        b"FORM\x00\x00\x00\x00AIFF",
        "audio/aiff",
    ),
    masked(b"\xFF\xFF\xFF", b"ID3", "audio/mpeg"),
    masked(b"\xFF\xFF\xFF\xFF\xFF", b"OggS\x00", "application/ogg"),
    masked(
        b"\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF",
        b"MThd\x00\x00\x00\x06",
        "audio/midi",
    ),
    masked(
        b"\xFF\xFF\xFF\xFF\x00\x00\x00\x00\xFF\xFF\xFF\xFF",
        b"RIFF\x00\x00\x00\x00AVI ",
        "video/avi",
    ),
    masked(
        b"\xFF\xFF\xFF\xFF\x00\x00\x00\x00\xFF\xFF\xFF\xFF",
        b"RIFF\x00\x00\x00\x00WAVE",
        "audio/wave",
    ),
    Sig::Mp4,
    Sig::Exact(b"\x1A\x45\xDF\xA3", "video/webm"),
    masked(
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xFF\xFF",
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00LP",
        "application/vnd.ms-fontobject",
    ),
    Sig::Exact(b"\x00\x01\x00\x00", "font/ttf"),
    Sig::Exact(b"OTTO", "font/otf"),
    Sig::Exact(b"ttcf", "font/collection"),
    Sig::Exact(b"wOFF", "font/woff"),
    Sig::Exact(b"wOF2", "font/woff2"),
    Sig::Exact(b"\x1F\x8B\x08", "application/x-gzip"),
    Sig::Exact(b"PK\x03\x04", "application/zip"),
    Sig::Exact(b"Rar!\x1A\x07\x00", "application/x-rar-compressed"),
    Sig::Exact(b"Rar!\x1A\x07\x01\x00", "application/x-rar-compressed"),
    Sig::Exact(b"\x00\x61\x73\x6D", "application/wasm"),
    Sig::Text,
];

impl Sig {
    fn matches(&self, data: &[u8], first_non_ws: usize) -> Option<&'static str> {
        match *self {
            Sig::Html(sig) => {
                let data = &data[first_non_ws..];
                if data.len() < sig.len() + 1 {
                    return None;
                }
                for (i, &b) in sig.iter().enumerate() {
                    let mut db = data[i];
                    if b.is_ascii_uppercase() {
                        db &= 0xDF;
                    }
                    if b != db {
                        return None;
                    }
                }
                matches!(data[sig.len()], b' ' | b'>').then_some("text/html; charset=utf-8")
            }
            Sig::Masked {
                mask,
                pat,
                skip_ws,
                ct,
            } => {
                let data = if skip_ws { &data[first_non_ws..] } else { data };
                if data.len() < pat.len() {
                    return None;
                }
                pat.iter()
                    .zip(mask)
                    .enumerate()
                    .all(|(i, (&p, &m))| data[i] & m == p)
                    .then_some(ct)
            }
            Sig::Exact(sig, ct) => data.starts_with(sig).then_some(ct),
            Sig::Mp4 => {
                if data.len() < 12 {
                    return None;
                }
                let box_size = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
                if data.len() < box_size || !box_size.is_multiple_of(4) || &data[4..8] != b"ftyp" {
                    return None;
                }
                (8..box_size)
                    .step_by(4)
                    .filter(|&st| st != 12)
                    .any(|st| &data[st..st + 3] == b"mp4")
                    .then_some("video/mp4")
            }
            Sig::Text => data[first_non_ws..]
                .iter()
                .all(|&b| {
                    !(b <= 0x08
                        || b == 0x0B
                        || (0x0E..=0x1A).contains(&b)
                        || (0x1C..=0x1F).contains(&b))
                })
                .then_some("text/plain; charset=utf-8"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniffs_like_go() {
        let cases: &[(&[u8], &str)] = &[
            (b"", "text/plain; charset=utf-8"),
            (b"\x00", "application/octet-stream"),
            (b"  <HtMl><b>x", "text/html; charset=utf-8"),
            (b"<html", "text/plain; charset=utf-8"),
            (b"<p>hi", "text/html; charset=utf-8"),
            (b"<pre>", "text/plain; charset=utf-8"),
            (b"\n<?xml!", "text/xml; charset=utf-8"),
            (b"%PDF-1.7", "application/pdf"),
            (b"\x89PNG\x0D\x0A\x1A\x0Arest", "image/png"),
            (b"\xFF\xD8\xFF\xE0", "image/jpeg"),
            (b"GIF89a", "image/gif"),
            (b"RIFF\x01\x02\x03\x04WEBPVP8 ", "image/webp"),
            (b"RIFF\x01\x02\x03\x04WAVEfmt ", "audio/wave"),
            (b"ID3\x04", "audio/mpeg"),
            (
                b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp41isom",
                "video/mp4",
            ),
            (
                b"\x00\x00\x00\x10ftypqt  \x00\x00\x00\x00",
                "application/octet-stream",
            ),
            (b"\x00\x00\x00\x14ftypisom\x00\x00\x00\x00mp41", "video/mp4"),
            (b"\x1A\x45\xDF\xA3", "video/webm"),
            (b"PK\x03\x04", "application/zip"),
            (b"\xEF\xBB\xBF\x00", "text/plain; charset=utf-8"),
            (b"hello, world\n", "text/plain; charset=utf-8"),
            (b"MZ\x90\x00", "application/octet-stream"),
            (
                b"<svg xmlns='http://www.w3.org/2000/svg'/>",
                "text/plain; charset=utf-8",
            ),
        ];
        for (data, want) in cases {
            assert_eq!(detect_content_type(data), *want, "{data:?}");
        }
        let mut long = vec![b'a'; SNIFF_LEN];
        long.push(0);
        assert_eq!(detect_content_type(&long), "text/plain; charset=utf-8");
    }

    #[test]
    fn media_type_has_no_parameters() {
        assert_eq!(media_type(b"<html>"), "text/html");
        assert_eq!(media_type(b"abc"), "text/plain");
    }

    #[test]
    fn urlencoded_form() {
        let form = parse_urlencoded(b"a=1&b=x+y%21&a=2&&c").unwrap();
        assert_eq!(form.value("a"), Some("1"));
        assert_eq!(form.values("a").collect::<Vec<_>>(), ["1", "2"]);
        assert_eq!(form.value("b"), Some("x y!"));
        assert_eq!(form.value("c"), Some(""));
        assert_eq!(form.value("d"), None);
    }

    #[test]
    fn media_type_match() {
        assert!(has_media_type(
            "Multipart/Form-Data; boundary=x",
            "multipart/form-data"
        ));
        assert!(!has_media_type(
            "multipart/form-datax; boundary=x",
            "multipart/form-data"
        ));
    }
}
