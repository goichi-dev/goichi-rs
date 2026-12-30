//! What must hold for any input a client can send. The fuzz targets in
//! `fuzz/` call these with libFuzzer; `cargo test` calls them with a few
//! random inputs. Not part of the API: built for tests and fuzzing only.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt::Debug;
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use hyper::header::{ACCEPT_ENCODING, AUTHORIZATION, COOKIE, HeaderMap, HeaderValue};
use hyper::{Method, Uri};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use serde::de::DeserializeOwned;

use crate::app::{Server, serve_connection};
use crate::context::decode_form;
use crate::file::{ByteRange, attachment, clean_name, parse_range};
use crate::forwarded::{Cidr, canonical, client_ip};
use crate::middleware::{
    AllowedHosts, BasicAuth, Csrf, Jwt, KeyAuth, cache, compress, idempotency, masked,
};
use crate::path::normalize;
use crate::redirect::{check_external_url, check_local_path};
use crate::router::{Router, decode};
use crate::{App, Config, Context, session, values};

const PEER: &str = "192.0.2.1:1234";
const HOST: &str = "good.example";

/// The host a browser would go to from a page of `base.example`, when it
/// follows this `Location`.
pub type Resolve = fn(&str) -> Option<String>;

/// Every reader of a path sees the same one: normalizing twice changes
/// nothing, and one more decoding finds no dot segment and no letter hidden.
pub fn path(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(uri) = format!("/{text}").parse::<Uri>() else {
        return;
    };
    let Ok(once) = normalize(&uri) else {
        assert!(text.len() > 20_000, "a short path is refused");
        return;
    };
    let once = once.unwrap_or(uri);
    assert!(
        normalize(&once).is_ok_and(|twice| twice.is_none_or(|twice| twice == once)),
        "path changes when read again"
    );
    let path = once.path();
    assert!(path.starts_with('/'), "path without a slash");
    assert!(!path.contains("//"), "empty segment");
    assert!(
        path.split('/').all(|s| s != "." && s != ".."),
        "dot segment"
    );
    let bytes = path.as_bytes();
    for (i, _) in bytes.iter().enumerate().filter(|(_, b)| **b == b'%') {
        let hex = bytes
            .get(i + 1..i + 3)
            .and_then(|h| std::str::from_utf8(h).ok());
        let value = hex.and_then(|h| u8::from_str_radix(h, 16).ok());
        let Some(value) = value else {
            panic!("a % that starts no escape");
        };
        let plain = value.is_ascii_alphanumeric() || b"-._~/".contains(&value);
        assert!(!plain, "an escape that hides a plain character");
    }
}

/// A form is read into a type as a plain search for each name says, and never with a value
/// the type does not have.
pub fn form(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let pairs: Vec<(String, String)> = text
        .split('&')
        .take(200)
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            (decode_form(name), decode_form(value))
        })
        .collect();
    let mut lists: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, value) in &pairs {
        lists.entry(name.clone()).or_default().push(value.clone());
    }
    reads_as(values::read, &pairs, &lists, |values| Some(values.to_vec()));
    reads_as(values::read, &pairs, &lists, |values| {
        Some(values[0].clone())
    });
    reads_as(values::read, &pairs, &lists, |values| {
        values[0].parse::<u8>().ok()
    });
    reads_as(values::read, &pairs, &lists, |values| {
        if values.iter().all(String::is_empty) {
            return Some(None);
        }
        values[0].parse::<i64>().ok().map(Some)
    });
    reads_as(values::read, &pairs, &lists, |values| {
        match values[0].as_str() {
            "1" | "t" | "T" | "true" | "TRUE" | "True" => Some(true),
            "0" | "f" | "F" | "false" | "FALSE" | "False" => Some(false),
            _ => None,
        }
    });
    let headers = |values: &[String]| {
        let line = values.join(",");
        let items = line.split(',').map(|v| v.trim().to_owned());
        Some(items.filter(|v| !v.is_empty()).collect::<Vec<_>>())
    };
    reads_as(values::read_headers, &pairs, &lists, headers);
    reads_as(values::read_headers, &pairs, &lists, |values| {
        headers(values)?
            .iter()
            .map(|v| v.parse::<u8>().ok())
            .collect::<Option<Vec<_>>>()
    });
    reads_as(values::read_headers, &pairs, &lists, |values| {
        Some(values[0].clone())
    });
}

type Pair<'a> = (Cow<'a, str>, Cow<'a, str>);

fn reads_as<'a, T: DeserializeOwned + PartialEq + Debug>(
    read: impl Fn(std::vec::IntoIter<Pair<'a>>) -> crate::Result<BTreeMap<String, T>>,
    pairs: &'a [(String, String)],
    lists: &BTreeMap<String, Vec<String>>,
    want: impl Fn(&[String]) -> Option<T>,
) {
    let want: Option<BTreeMap<String, T>> = lists
        .iter()
        .map(|(name, values)| Some((name.clone(), want(values)?)))
        .collect();
    let sent: Vec<Pair<'a>> = pairs.iter().map(|(k, v)| (k.into(), v.into())).collect();
    let got = read(sent.into_iter());
    if let Err(err) = &got {
        assert_eq!(err.status(), 400, "a form nobody can send right");
        assert!(err.message().len() < 100, "a long answer");
    }
    assert_eq!(got.ok(), want, "a form read in another way");
}

/// The router picks what a plain search over all routes picks: the first by
/// static before parameter before catch-all, from left to right.
pub fn router(data: &[u8]) {
    const STATIC: [&str; 6] = ["a", "A", "b", "ab", "c-d", "x"];
    let [flags, rest @ ..] = data else {
        return;
    };
    let (strict, case) = (flags & 1 == 1, flags & 2 == 2);
    let mut parts = rest.splitn(2, |b| *b == b'\n');
    let table = parts.next().unwrap_or_default();
    let Ok(path) = std::str::from_utf8(parts.next().unwrap_or_default()) else {
        return;
    };
    let path = format!("/{path}");

    let mut router = Router::new(strict, case);
    let mut routes: Vec<Vec<String>> = Vec::new();
    for route in table.split(|b| *b == b'/').take(12) {
        let mut segments = Vec::new();
        for (depth, byte) in route.iter().take(6).enumerate() {
            match byte % 8 {
                6 => segments.push(format!(":p{depth}")),
                7 => {
                    segments.push(format!("*r{depth}"));
                    break;
                }
                n => segments.push(STATIC[usize::from(n)].to_owned()),
            }
        }
        let same = |a: &Vec<String>| {
            let (a, b) = (a.join("/"), segments.join("/"));
            if case {
                a == b
            } else {
                a.eq_ignore_ascii_case(&b)
            }
        };
        if !routes.iter().any(same) {
            let pattern = format!("/{}", segments.join("/"));
            router.insert(Some(Method::GET), &pattern, routes.len());
            routes.push(segments);
        }
    }

    let trimmed = &path[1..];
    let segments: Vec<&str> = match trimmed {
        "" => Vec::new(),
        _ => trimmed
            .split('/')
            .filter(|s| strict || !s.is_empty())
            .collect(),
    };
    let want = routes
        .iter()
        .enumerate()
        .filter_map(|(id, route)| {
            let (rank, params) = matches(route, &segments, strict, case)?;
            Some((rank, id, params))
        })
        .min()
        .map(|(_, id, params)| (id, params));
    let got = router.find(&path).map(|found| {
        let params: Vec<_> = found
            .params
            .iter()
            .map(|(name, value)| (name.to_string(), value.clone()))
            .collect();
        (found.handlers[0].1, params)
    });
    assert_eq!(got, want, "the router picked another route");
}

type Matched = (Vec<u8>, Vec<(String, String)>);

fn matches(route: &[String], segments: &[&str], strict: bool, case: bool) -> Option<Matched> {
    let (mut rank, mut params) = (Vec::new(), Vec::new());
    for (i, part) in route.iter().enumerate() {
        if let Some(name) = part.strip_prefix('*') {
            if i == segments.len() && strict && i > 0 {
                return None;
            }
            params.push((name.to_owned(), decode(&segments[i..].join("/"))));
            rank.push(2);
            return Some((rank, params));
        }
        let segment = segments.get(i)?;
        if let Some(name) = part.strip_prefix(':') {
            if segment.is_empty() {
                return None;
            }
            params.push((name.to_owned(), decode(segment)));
            rank.push(1);
        } else if part == segment || !case && part.eq_ignore_ascii_case(segment) {
            rank.push(0);
        } else {
            return None;
        }
    }
    (route.len() == segments.len()).then_some((rank, params))
}

/// A file name stays inside its root, a range inside its file, and a
/// download's name inside its header.
pub fn file(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Some(segments) = clean_name(text) {
        for segment in segments {
            let mut parts = Path::new(segment).components();
            assert!(
                matches!(parts.next(), Some(Component::Normal(_))) && parts.next().is_none(),
                "a segment that is not a plain name"
            );
        }
    }
    for size in [0, 1, 10, u64::MAX] {
        if let ByteRange::Range(first, last) = parse_range(text, size) {
            assert!(first <= last && last < size, "a range outside the file");
        }
    }
    let header = attachment(text);
    assert!(HeaderValue::from_str(&header).is_ok(), "not a header value");
    let quoted = header.split('"').count() - 1;
    assert!(quoted == 0 || quoted == 2, "a quote left the file name");
}

/// A redirect that is allowed leads a browser to the host it was checked for.
pub fn redirect(data: &[u8], resolve: Resolve) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if check_local_path(text).is_ok() {
        for location in [text.to_owned(), decode(text), decode(&decode(text))] {
            if let Some(host) = resolve(&location) {
                assert_eq!(host, "base.example", "a local redirect left the site");
            }
        }
    }
    if check_external_url(text, &[HOST]).is_ok()
        && let Some(host) = resolve(text)
    {
        assert_eq!(host, HOST, "an external redirect left the list");
    }
}

/// A link built from a host that was let in leads a browser to a host of the
/// app.
pub fn hosts(data: &[u8], resolve: Resolve) {
    let mut headers = HeaderMap::new();
    headers.insert(hyper::header::HOST, HeaderValue::from_static(HOST));
    for prefix in [&b"https://"[..], b""] {
        let origin = [prefix, data].concat();
        let Ok(value) = HeaderValue::from_bytes(&origin) else {
            break;
        };
        headers.insert(hyper::header::ORIGIN, value);
        let lets_in = Csrf::new().lets_in(&Method::POST, &Uri::from_static("/"), &headers);
        if lets_in && !origin.is_empty() {
            let origin = std::str::from_utf8(&origin).expect("an origin that is let in is text");
            if let Some(read) = resolve(origin) {
                assert_eq!(read, HOST, "a change from another site was let in");
            }
        }
    }
    let guard = AllowedHosts::new([HOST, "*.good.example", "::1"]);
    if !guard.allows(data) {
        return;
    }
    let host = std::str::from_utf8(data).expect("a host that is let in is text");
    assert!(
        format!("https://{host}/reset").parse::<Uri>().is_ok(),
        "a host that breaks a link"
    );
    if let Some(read) = resolve(&format!("https://{host}/reset")) {
        let read = read.strip_suffix('.').unwrap_or(&read);
        assert!(
            read == HOST || read.ends_with(".good.example") || read == "[::1]",
            "a host that was let in is not one of the app's"
        );
    }
}

/// Only the one API key and the one pair of user name and password get in.
pub fn auth(data: &[u8]) {
    const KEY: &str = "k3y";
    const PAIR: &str = "user:pa:ss";
    let basic = BasicAuth::new([("user", "pa:ss"), ("open", "")]);
    let user = |value: &[u8]| {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_bytes(value).ok()?);
        basic.user(&headers)
    };
    let pair = STANDARD.encode(data);
    let expected = (data == PAIR.as_bytes()).then(|| "user".to_owned());
    assert_eq!(
        user(format!("Basic {pair}").as_bytes()),
        expected,
        "a wrong user name or password got in, or the right one did not"
    );
    let Ok(value) = HeaderValue::from_bytes(data) else {
        return;
    };
    let right = data.split_at_checked(6).is_some_and(|(scheme, sent)| {
        scheme.eq_ignore_ascii_case(b"basic ")
            && sent.trim_ascii() == STANDARD.encode(PAIR).as_bytes()
    });
    assert_eq!(user(data).is_some(), right, "a header that is not the one");
    let mut headers = HeaderMap::new();
    headers.insert("x-api-key", value);
    assert_eq!(
        KeyAuth::new(["", KEY]).accepts(&headers),
        data == KEY.as_bytes(),
        "a wrong key got in, or the right one did not"
    );
}

/// Nobody without the private key makes a token that a public key accepts, and a key that does not
/// parse is an error, whatever it holds.
#[cfg(feature = "jwt-keys")]
pub fn token(data: &[u8]) {
    use std::sync::OnceLock;

    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use futures_util::FutureExt;

    use crate::middleware::PublicKey;

    static KNOWN: OnceLock<(Jwt, Vec<String>)> = OnceLock::new();
    let (jwt, good) = KNOWN.get_or_init(|| {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../tests/jwt/vectors.json")).expect("the vectors");
        let keys = v["jwks"].as_object().expect("the keys").iter();
        let keys = keys.map(|(kid, jwk)| {
            let key = PublicKey::from_jwk(&jwk.to_string()).expect("a key");
            (kid.clone(), key)
        });
        let tokens = v["tokens"].as_object().expect("the tokens").values();
        let tokens = tokens.map(|t| t.as_str().expect("a token").to_owned());
        (Jwt::public_keys(keys), tokens.collect())
    });
    let accepts = |token: &str| {
        let check = jwt.check(token).now_or_never();
        check.expect("a check with keys at hand waits").is_ok()
    };
    if let Ok(text) = std::str::from_utf8(data) {
        assert!(
            !accepts(text) || good.iter().any(|t| t == text),
            "a forged token got in"
        );
        let _ = PublicKey::from_jwk(text);
        let _ = PublicKey::from_pem(text);
    }
    let sent = URL_SAFE_NO_PAD.encode(data);
    for token in good {
        let parts: Vec<&str> = token.split('.').collect();
        for at in 0..3 {
            let mut parts = parts.clone();
            let own = parts[at] == sent;
            parts[at] = &sent;
            assert!(
                own || !accepts(&parts.join(".")),
                "another part of a token got in"
            );
        }
    }
    let der = STANDARD.encode(data);
    for label in ["PUBLIC KEY", "RSA PUBLIC KEY", "CERTIFICATE"] {
        let pem = format!("-----BEGIN {label}-----\n{der}\n-----END {label}-----\n");
        let _ = PublicKey::from_pem(&pem);
    }
}

/// Request headers never break a reader, and a client that is not a trusted
/// proxy cannot choose its address.
pub fn headers(data: &[u8]) {
    let mut headers = HeaderMap::new();
    let Ok(value) = HeaderValue::from_bytes(data) else {
        return;
    };
    for name in [ACCEPT_ENCODING, COOKIE] {
        headers.insert(name, value.clone());
    }
    headers.insert("x-forwarded-for", value);
    let _ = compress::negotiate(&headers);
    if let Some(key) = idempotency::parse_key(data) {
        assert!(
            !key.is_empty() && key.iter().all(|b| (0x20..=0x7e).contains(b)),
            "a bad key"
        );
    }
    let peer: SocketAddr = PEER.parse().expect("an address");
    let proxies = [Cidr::parse("192.0.2.0/24").expect("a network")];
    assert_eq!(
        client_ip(Some(peer), &headers, &[]),
        peer.ip(),
        "an address was believed"
    );
    let client = client_ip(Some(peer), &headers, &proxies);
    let named = |ip: IpAddr| {
        headers["x-forwarded-for"].to_str().is_ok_and(|v| {
            v.split(',')
                .any(|h| h.trim().parse::<IpAddr>().is_ok_and(|h| canonical(h) == ip))
        })
    };
    assert!(
        client == peer.ip() || named(client),
        "an address from nowhere"
    );
}

/// What a store returns is read back as it was written, or refused.
pub fn stores(data: &[u8]) {
    if let Some((created, touched, values)) = session::decode(data) {
        let again = session::encode(created, touched, &values).expect("a session encodes");
        assert_eq!(
            session::decode(&again),
            Some((created, touched, values)),
            "a session changed"
        );
    }
    let raw = Bytes::copy_from_slice(data);
    if let Some(answer) = idempotency::Answer::decode(&raw) {
        let once = answer.encode();
        let twice = idempotency::Answer::decode(&once)
            .expect("an answer decodes")
            .encode();
        assert_eq!(once, twice, "an answer changed");
    }
    let now = Instant::now();
    if let Some(entry) = cache::Entry::decode(&raw, now) {
        let once = entry.encode();
        let twice = cache::Entry::decode(&once, now)
            .expect("an entry decodes")
            .encode();
        assert_eq!(once, twice, "a cached answer changed");
    }
}

struct Guarded {
    runtime: tokio::runtime::Runtime,
    server: Arc<Server>,
    ran: Arc<AtomicUsize>,
}

fn guarded() -> Guarded {
    let ran = Arc::new(AtomicUsize::new(0));
    let short = Duration::from_millis(200);
    let mut app = App::with_config(Config {
        read_timeout: short,
        write_timeout: short,
        idle_timeout: short,
        body_limit: 4096,
        ..Config::default()
    });
    app.wrap(Jwt::new("0123456789abcdef0123456789abcdef").query_param("token"));
    let count = ran.clone();
    app.any("/*path", move |c: Context| {
        count.fetch_add(1, Ordering::SeqCst);
        async move { c.text("guarded") }
    });
    app.post("/open", |mut c: Context| async move {
        let mut text = c.form_value("a").await?.unwrap_or_default();
        text.push_str(c.cookie("a").unwrap_or_default());
        text.push_str(&c.query("a").unwrap_or_default());
        c.text(text)
    })
    .no_auth();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let server = Arc::new(Server::build(app));
    Guarded {
        runtime,
        server,
        ran,
    }
}

/// Whatever bytes a connection carries, a guarded handler does not run for a
/// client without a token, no handler panics, and the connection ends.
pub fn connection(data: &[u8]) {
    static APP: Mutex<Option<Guarded>> = Mutex::new(None);
    let mut app = APP.lock().unwrap_or_else(PoisonError::into_inner);
    let app = app.get_or_insert_with(guarded);
    let peer = PEER.parse().expect("an address");
    let answer = app.runtime.block_on(async {
        let (mut client, io) = tokio::io::duplex(64 * 1024);
        let serve = serve_connection(app.server.clone(), io, peer, None, None);
        let talk = async {
            let _ = client.write_all(data).await;
            let _ = client.shutdown().await;
            let mut answer = Vec::new();
            let _ = client.read_to_end(&mut answer).await;
            answer
        };
        let both = async { tokio::join!(serve, talk).1 };
        tokio::time::timeout(Duration::from_secs(5), both)
            .await
            .expect("the connection ends")
    });
    assert_eq!(app.ran.load(Ordering::SeqCst), 0, "a guarded handler ran");
    let answer = String::from_utf8_lossy(&answer);
    assert!(
        !answer.contains("HTTP/1.1 500"),
        "a request broke the server"
    );
}

/// A body the request log keeps is the one that was sent, but for the values of secret names. The
/// same holds for a form, and neither is longer than its limit.
pub fn log(data: &[u8]) {
    const LIMIT: usize = 64;
    fn masked(names: &masked::SecretNames, v: &mut serde_json::Value) {
        match v {
            serde_json::Value::Object(o) => o.iter_mut().for_each(|(k, v)| {
                if names.has(k) {
                    *v = "***".into();
                } else {
                    masked(names, v);
                }
            }),
            serde_json::Value::Array(a) => a.iter_mut().for_each(|v| masked(names, v)),
            _ => {}
        }
    }
    let names = masked::SecretNames::new(["t"]);
    for limit in [LIMIT, usize::MAX >> 8] {
        let Some(kept) = names.body("application/json", data, limit) else {
            return;
        };
        assert!(kept.text.len() <= limit, "longer than the limit");
        let Ok(mut want) = serde_json::from_slice::<serde_json::Value>(data) else {
            assert!(
                kept.text.is_empty() || kept.cut || is_json(data),
                "kept a broken body"
            );
            continue;
        };
        masked(&names, &mut want);
        if limit > LIMIT {
            assert!(!kept.cut, "cut without need");
        }
        if !kept.cut {
            let got = serde_json::from_str::<serde_json::Value>(&kept.text);
            assert!(got.is_ok_and(|got| got == want), "kept another body");
        }
    }
    let text = String::from_utf8_lossy(data);
    let kept = names.form(&text, usize::MAX >> 8);
    let pairs = |raw: &str| -> Vec<(String, String)> {
        raw.split('&')
            .filter(|p| !p.is_empty())
            .map(|p| p.split_once('=').unwrap_or((p, "")))
            .map(|(k, v)| (decode_form(k), v.to_owned()))
            .collect()
    };
    let (sent, kept) = (pairs(&text), pairs(&kept.text));
    assert_eq!(sent.len(), kept.len(), "pairs came or went");
    for ((name, value), (kept_name, kept)) in sent.iter().zip(&kept) {
        assert_eq!(name, kept_name, "another name");
        let secret = name == "code" || names.has(name);
        assert!(value == kept || kept == "***", "another value");
        assert!(
            !secret || kept == "***" || value.is_empty(),
            "a secret is kept"
        );
    }
}

/// Whether the parser of the log takes it, which reads no numbers.
fn is_json(data: &[u8]) -> bool {
    serde_json::from_slice::<serde::de::IgnoredAny>(data).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEEDS: &[&[u8]] = &[
        b"",
        b"api/%%361dmin",
        b"a/%2e%2E/%2f./b//c%zz?q=%41",
        b"\x01\x06\x02/\x07/\x01\x06/\x06\x07\na//b/%41/",
        b"\x00\x00\x07/\x06/\x07/\x00\x01\nA/a%2Fb/",
        b"../a/con.txt",
        b"bytes=5-",
        b"bytes=-18446744073709551615",
        b"/%5c%5cevil.example",
        b"/\t/evil.example",
        b"https://good.example:443/a?b#c",
        b"https://good.example\\@evil.example",
        b"GOOD.example.:443",
        b"evil.example#.good.example",
        b"://good.example",
        b"http://GOOD.example",
        b"a.good.example@evil.example",
        b"[::01]:80",
        b"::1",
        b"gzip;q=0.5, *;q=0, 10.0.0.1, ::ffff:192.0.2.7",
        b"\"a \\\" key\"",
        br#"{"c":1,"t":2,"v":{"a":[1.5e300,null]}}"#,
        b"\x01\xc8\x01\x04text\0body",
        b"\x010123456789abcdef0123456789abcdef\xc8\x01\x04text\x02/abody",
        b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n",
        b"OPTIONS /a HTTP/1.1\r\nHost: x\r\nAccess-Control-Request-Method: GET\r\n\r\nGET /open HTTP/1.1\r\n\r\n",
        b"POST /open?a=1 HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n3\r\na=b\r\n0\r\n\r\n",
        b"POST /open HTTP/1.1\r\nHost: x\r\nContent-Length: 58\r\nContent-Type: multipart/form-data; boundary=B\r\nCookie: a=\"1\r\n\r\n--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nv\r\n--B--\r\n",
        b"n=1&n=2&b=true&%6e=-9&a+b=%E0%B8%81&=&c&n=",
        b"n=1,2&n=%203%20,,&b=%2c&c=,x,&n=4",
        b"k3y",
        b"user:pa:ss",
        b"open:",
        b"x:goichi-basicauth-no-such-user",
        b"Basic dXNlcjpwYTpzcw==",
        br#"{"alg":"ES256","kid":"RS256"}"#,
        br#"{"password":"hunter2","a":[1,{"\u0074":{"b":"}"}},null,"x\\"],"token":[[]]}"#,
        b"pass%77ord=x&user%5Bt%5D=y&code=z&a=b",
        br#"{"kty":"EC","crv":"P-256","x":"AA","y":"AA","alg":"ES256"}"#,
        b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11",
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0",
    ];

    fn resolve(location: &str) -> Option<String> {
        let base = url::Url::parse("https://base.example/dir/page").unwrap();
        base.join(location).ok()?.host_str().map(str::to_owned)
    }

    struct Random(u64);

    impl Random {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % n.max(1) as u64) as usize
        }

        fn input(&mut self) -> Vec<u8> {
            const BYTES: &[u8] = b"%%%//..\\:25eEfF0123456789aAbB \t\r\n?#@;,=\"*-\0\xff\xc3";
            let mut out = SEEDS[self.below(SEEDS.len())].to_vec();
            for _ in 0..self.below(12) {
                let at = self.below(out.len() + 1);
                match self.below(4) {
                    0 if at < out.len() => {
                        out.remove(at);
                    }
                    1 if at < out.len() => out[at] = BYTES[self.below(BYTES.len())],
                    2 => out.insert(at, self.below(256) as u8),
                    _ => out.insert(at, BYTES[self.below(BYTES.len())]),
                }
            }
            out
        }
    }

    /// Runs `target` on every seed and on random changes of them, for a
    /// moment or for `GOICHI_FUZZ_SECS`.
    fn run(target: impl Fn(&[u8])) {
        let secs = std::env::var("GOICHI_FUZZ_SECS").ok();
        let limit = secs.and_then(|s| s.parse().ok()).unwrap_or(0.3);
        let nanos = std::time::UNIX_EPOCH.elapsed().unwrap().subsec_nanos();
        let mut random = Random(u64::from(nanos) << 20 | 1);
        SEEDS.iter().for_each(|seed| target(seed));
        let start = Instant::now();
        while start.elapsed().as_secs_f64() < limit {
            for _ in 0..16 {
                let input = random.input();
                let outcome =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| target(&input)));
                assert!(outcome.is_ok(), "input: b\"{}\"", input.escape_ascii());
            }
        }
    }

    #[test]
    fn paths_hold() {
        run(path);
    }

    #[test]
    fn the_log_keeps_no_secret() {
        run(log);
    }

    #[test]
    fn forms_agree() {
        run(form);
    }

    #[test]
    fn routers_agree() {
        run(router);
    }

    #[test]
    fn files_hold() {
        run(file);
    }

    #[test]
    fn redirects_hold() {
        run(|data| redirect(data, resolve));
    }

    #[test]
    fn hosts_hold() {
        run(|data| hosts(data, resolve));
    }

    #[test]
    fn only_the_right_secret_gets_in() {
        run(auth);
    }

    #[cfg(feature = "jwt-keys")]
    #[test]
    fn no_token_is_forged() {
        run(token);
    }

    #[test]
    fn headers_hold() {
        run(headers);
    }

    #[test]
    fn stores_hold() {
        run(stores);
    }

    #[test]
    fn connections_hold() {
        run(connection);
    }
}
