use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, KeyInit, Mac};
use hyper::{HeaderMap, StatusCode};
use sha2::Sha256;

use crate::context::json_error;
use crate::rt::{SystemTime, UNIX_EPOCH};
use crate::{BoxFuture, Context, Middleware, Next, Response, Result};

const DEFAULT_TOLERANCE: Duration = Duration::from_secs(5 * 60);

type Check = dyn Fn(&HeaderMap, &[u8], &[u8], SystemTime, Duration) -> bool + Send + Sync;

/// How a sender signs its webhooks: which headers carry the signature and
/// what it covers. Every built-in scheme is HMAC-SHA256.
#[derive(Clone)]
pub struct WebhookScheme(Arc<Check>);

impl std::fmt::Debug for WebhookScheme {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WebhookScheme")
    }
}

impl WebhookScheme {
    /// Standard Webhooks (standardwebhooks.com, used by Svix and others):
    /// `webhook-id`, `webhook-timestamp` and `webhook-signature`, a
    /// space-separated list of `v1,<base64>` over `id.timestamp.body`. A
    /// secret written as `whsec_<base64>` is decoded first.
    pub fn standard() -> Self {
        Self(Arc::new(standard))
    }

    /// GitHub's `X-Hub-Signature-256`: `sha256=<hex>` over the body. It signs
    /// no timestamp; drop repeats by `X-GitHub-Delivery`.
    pub fn github() -> Self {
        Self(Arc::new(|headers, body, secret, _, _| {
            single(headers, "x-hub-signature-256")
                .and_then(|v| v.strip_prefix(b"sha256="))
                .is_some_and(|sig| hex_equal(sig, &mac(secret, &[body])))
        }))
    }

    /// Stripe's `Stripe-Signature`: `t=<timestamp>,v1=<hex>,...` over
    /// `timestamp.body`; any `v1` may match.
    pub fn stripe() -> Self {
        Self(Arc::new(stripe))
    }

    /// Slack's `X-Slack-Signature`: `v0=<hex>` over `v0:timestamp:body`, with
    /// the timestamp in `X-Slack-Request-Timestamp`.
    pub fn slack() -> Self {
        Self(Arc::new(|headers, body, secret, now, tolerance| {
            let Some(ts) = single(headers, "x-slack-request-timestamp") else {
                return false;
            };
            let Some(sig) =
                single(headers, "x-slack-signature").and_then(|v| v.strip_prefix(b"v0="))
            else {
                return false;
            };
            fresh(ts, now, tolerance) && hex_equal(sig, &mac(secret, &[b"v0:", ts, b":", body]))
        }))
    }

    /// The LINE Messaging API's `x-line-signature`: the base64 HMAC-SHA256 of
    /// the body with the channel secret. It signs no timestamp; drop repeats
    /// by the `webhookEventId` of each event.
    pub fn line() -> Self {
        Self(Arc::new(|headers, body, secret, _, _| {
            single(headers, "x-line-signature")
                .is_some_and(|sig| base64_equal(sig, &mac(secret, &[body])))
        }))
    }

    /// A scheme of your own: `check(headers, body, secret, now, tolerance)`
    /// says whether the request is signed with `secret`. Compare signatures
    /// in constant time.
    pub fn custom(
        check: impl Fn(&HeaderMap, &[u8], &[u8], SystemTime, Duration) -> bool + Send + Sync + 'static,
    ) -> Self {
        Self(Arc::new(check))
    }
}

/// Accepts a request only when its body carries a valid signature made with
/// one of its secrets, and answers the rest with `401`. Signatures are
/// compared in constant time; a request signed with any of the secrets
/// passes, so a secret can be rotated without downtime, and a signature or
/// timestamp header sent twice is refused. Signed timestamps must lie within
/// the tolerance, five minutes by default, either way.
///
/// GitHub and LINE sign no timestamp, so a captured request can be sent
/// again: drop repeats by their delivery or event ID. The handler reads the
/// same body with `Context::body`.
#[derive(Clone, Debug)]
pub struct Webhook {
    secrets: Arc<[Vec<u8>]>,
    scheme: WebhookScheme,
    tolerance: Duration,
}

impl Webhook {
    /// Checks signatures made with any of `secrets`, as Standard Webhooks
    /// signs them unless `scheme` says otherwise.
    ///
    /// # Panics
    ///
    /// When no secret is given or every one is empty.
    pub fn new<S: AsRef<[u8]>>(secrets: impl IntoIterator<Item = S>) -> Self {
        let secrets: Vec<Vec<u8>> = secrets
            .into_iter()
            .map(|s| s.as_ref().to_vec())
            .filter(|s| !s.is_empty())
            .collect();
        assert!(
            !secrets.is_empty(),
            "Webhook: at least one secret is required"
        );
        Self {
            secrets: secrets.into(),
            scheme: WebhookScheme::standard(),
            tolerance: DEFAULT_TOLERANCE,
        }
    }

    /// How the sender signs. Defaults to `WebhookScheme::standard`.
    pub fn scheme(mut self, scheme: WebhookScheme) -> Self {
        self.scheme = scheme;
        self
    }

    /// How far a signed timestamp may be from now, either way.
    ///
    /// # Panics
    ///
    /// When `tolerance` is zero.
    pub fn tolerance(mut self, tolerance: Duration) -> Self {
        assert!(
            !tolerance.is_zero(),
            "Webhook: tolerance must be greater than zero"
        );
        self.tolerance = tolerance;
        self
    }
}

impl Middleware for Webhook {
    fn call(&self, mut c: Context, next: Next) -> BoxFuture<Result<Response>> {
        let webhook = self.clone();
        Box::pin(async move {
            let body = c.body().await?;
            let now = SystemTime::now();
            let signed = webhook
                .secrets
                .iter()
                .any(|s| (webhook.scheme.0)(c.headers(), &body, s, now, webhook.tolerance));
            if !signed {
                return Ok(json_error(
                    StatusCode::UNAUTHORIZED,
                    "invalid webhook signature",
                ));
            }
            Ok(next.run(c).await)
        })
    }
}

fn mac(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut m = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes a key of any size");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().to_vec()
}

/// The one value of `name`, or `None` when it is missing or sent more than
/// once.
fn single<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a [u8]> {
    let mut all = headers.get_all(name).iter();
    let first = all.next()?;
    all.next().is_none().then(|| first.as_bytes())
}

fn fresh(raw: &[u8], now: SystemTime, tolerance: Duration) -> bool {
    if raw.is_empty() || raw.len() > 12 || !raw.iter().all(u8::is_ascii_digit) {
        return false;
    }
    let Some(ts) = std::str::from_utf8(raw)
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
    else {
        return false;
    };
    let Ok(now) = now.duration_since(UNIX_EPOCH) else {
        return false;
    };
    now.as_secs().abs_diff(ts) <= tolerance.as_secs()
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn hex_equal(sig: &[u8], want: &[u8]) -> bool {
    if sig.len() != want.len() * 2 {
        return false;
    }
    let mut got = Vec::with_capacity(want.len());
    for pair in sig.chunks(2) {
        match (hex(pair[0]), hex(pair[1])) {
            (Some(h), Some(l)) => got.push(h << 4 | l),
            _ => return false,
        }
    }
    constant_eq(&got, want)
}

fn hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn base64_equal(sig: &[u8], want: &[u8]) -> bool {
    STANDARD
        .decode(sig)
        .is_ok_and(|got| constant_eq(&got, want))
}

fn standard(
    headers: &HeaderMap,
    body: &[u8],
    secret: &[u8],
    now: SystemTime,
    tolerance: Duration,
) -> bool {
    let (Some(id), Some(ts), Some(sigs)) = (
        single(headers, "webhook-id"),
        single(headers, "webhook-timestamp"),
        single(headers, "webhook-signature"),
    ) else {
        return false;
    };
    if id.is_empty() || !fresh(ts, now, tolerance) {
        return false;
    }
    let key = match secret.strip_prefix(b"whsec_") {
        Some(rest) => match STANDARD.decode(rest) {
            Ok(key) if !key.is_empty() => key,
            _ => return false,
        },
        None => secret.to_vec(),
    };
    let want = mac(&key, &[id, b".", ts, b".", body]);
    let mut ok = false;
    for sig in sigs.split(|&b| b == b' ').filter(|s| !s.is_empty()) {
        if let Some(v) = sig.strip_prefix(b"v1,")
            && base64_equal(v, &want)
        {
            ok = true;
        }
    }
    ok
}

fn stripe(
    headers: &HeaderMap,
    body: &[u8],
    secret: &[u8],
    now: SystemTime,
    tolerance: Duration,
) -> bool {
    let Some(header) = single(headers, "stripe-signature") else {
        return false;
    };
    let mut ts: Option<&[u8]> = None;
    let mut sigs = Vec::new();
    for part in header.split(|&b| b == b',') {
        let part = part.trim_ascii();
        let Some(eq) = part.iter().position(|&b| b == b'=') else {
            continue;
        };
        let (k, v) = (&part[..eq], &part[eq + 1..]);
        match k {
            b"t" if ts.is_some() => return false,
            b"t" => ts = Some(v),
            b"v1" => sigs.push(v),
            _ => {}
        }
    }
    let Some(ts) = ts else {
        return false;
    };
    if sigs.is_empty() || !fresh(ts, now, tolerance) {
        return false;
    }
    let want = mac(secret, &[ts, b".", body]);
    let mut ok = false;
    for sig in sigs {
        if hex_equal(sig, &want) {
            ok = true;
        }
    }
    ok
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(*k, HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn the_published_examples_pass() {
        let std_headers = headers(&[
            ("webhook-id", "msg_p5jXN8AQM9LWM0D4loKWxJek"),
            ("webhook-timestamp", "1614265330"),
            (
                "webhook-signature",
                "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=",
            ),
        ]);
        let at = |s: u64| UNIX_EPOCH + Duration::from_secs(s);
        let five = Duration::from_secs(300);
        let check = standard;
        let secret = b"whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
        let body = br#"{"test": 2432232314}"#;
        assert!(check(&std_headers, body, secret, at(1614265330), five));
        assert!(check(
            &std_headers,
            body,
            secret,
            at(1614265330 + 300),
            five
        ));
        assert!(!check(
            &std_headers,
            body,
            secret,
            at(1614265330 + 301),
            five
        ));
        assert!(!check(
            &std_headers,
            body,
            secret,
            at(1614265330 - 301),
            five
        ));

        let gh = headers(&[(
            "x-hub-signature-256",
            "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17",
        )]);
        let github = WebhookScheme::github();
        assert!((github.0)(
            &gh,
            b"Hello, World!",
            b"It's a Secret to Everybody",
            at(0),
            five
        ));
        assert!(!(github.0)(
            &gh,
            b"Hello, World?",
            b"It's a Secret to Everybody",
            at(0),
            five
        ));
        let mut last =
            "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e16".to_owned();
        assert!(!(github.0)(
            &headers(&[("x-hub-signature-256", &last)]),
            b"Hello, World!",
            b"It's a Secret to Everybody",
            at(0),
            five
        ));
        last.truncate(last.len() - 2);
        assert!(!(github.0)(
            &headers(&[("x-hub-signature-256", &last)]),
            b"Hello, World!",
            b"It's a Secret to Everybody",
            at(0),
            five
        ));
    }

    #[test]
    fn every_byte_of_a_signature_counts() {
        let want = [1u8, 2, 3, 4];
        assert!(constant_eq(&want, &[1, 2, 3, 4]));
        assert!(!constant_eq(&want, &[1, 2, 3, 5]));
        assert!(!constant_eq(&want, &[1, 2, 3]));
        assert!(base64_equal(b"AQIDBA==", &want));
        assert!(!base64_equal(b"AQIDBQ==", &want));
        assert!(!base64_equal(b"AQIDBA", &want));
    }

    #[test]
    fn timestamps_and_hex_are_read_strictly() {
        let now = UNIX_EPOCH + Duration::from_secs(1_000_000);
        let five = Duration::from_secs(300);
        assert!(fresh(b"1000000", now, five));
        for bad in [
            &b""[..],
            b"+1000000",
            b"1000000.0",
            b" 1000000",
            b"9999999999999",
        ] {
            assert!(!fresh(bad, now, five), "{bad:?}");
        }
        assert!(hex_equal(b"0aFF", &[0x0a, 0xff]));
        assert!(!hex_equal(b"0aF", &[0x0a, 0xff]));
        assert!(!hex_equal(b"0aFG", &[0x0a, 0xff]));
    }
}
