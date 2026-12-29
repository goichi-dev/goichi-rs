//! Web Push notifications for browsers, which arrive also while no page of the site is open.
//! Enabled by the `webpush` feature. A server needs `httpclient-tls` with it, as push services
//! are `https://`; a Cloudflare Worker does not.
//!
//! ```no_run
//! # async fn run(subscription: goichi::webpush::Subscription) -> Result<(), Box<dyn std::error::Error>> {
//! use goichi::webpush::{Config, Error, Message, Sender, Urgency};
//!
//! let push = Sender::new(Config {
//!     private_key: std::env::var("VAPID_PRIVATE_KEY")?,
//!     subject: "mailto:admin@example.com".into(),
//!     ..Config::default()
//! })?;
//!
//! let message = Message::new(r#"{"title":"A new order"}"#).urgency(Urgency::High);
//! match push.send(&subscription, &message).await {
//!     Err(Error::Gone) => { /* delete the subscription */ }
//!     other => other?,
//! }
//! # Ok(())
//! # }
//! ```
//!
//! A message is encrypted for its browser (RFC 8291), so the push service in between cannot
//! read it, and signed with your key (RFC 8292).

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit as _};
use aes_gcm::{Aes128Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use hmac::{Hmac, Mac};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey, SecretKey};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::forwarded::Cidr;
use crate::httpclient::{self, Client, Request, rules, target};
use crate::rt::{SystemTime, UNIX_EPOCH};

const RECORD: usize = 4096;
const SALT: usize = 16;
const POINT: usize = 65;
const HEADER: usize = SALT + 4 + 1 + POINT;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_TTL: Duration = Duration::from_secs(60 * 60);
const MAX_TTL: Duration = Duration::from_secs(28 * 24 * 60 * 60);
const MAX_ENDPOINT: usize = 4096;
const MAX_ANSWER: usize = 64 << 10;
const MAX_TOKENS: usize = 64;
const TOKEN_LIFE: u64 = 12 * 60 * 60;
const TOKEN_RENEW: u64 = 6 * 60 * 60;

/// The most bytes a message can have, which is what every push service takes.
pub const MAX_BODY: usize = RECORD - HEADER - 1 - 16;

/// Settings for `Sender::new`.
#[derive(Clone, Default)]
pub struct Config {
    /// What identifies your site to the push services, made once with `new_key` and kept secret:
    /// the 32 bytes in base64url, or a JWK. A subscription works with the key it was made for only.
    pub private_key: String,
    /// Where a push service can reach you: a `mailto:` or `https:` URL.
    pub subject: String,
    /// The limit on one `send`. `0` means the default, 10 seconds.
    pub timeout: Duration,
    /// When not empty, the only push services that are called, such as `"*.push.apple.com"`.
    pub allow_hosts: Vec<String>,
    /// The networks besides the public Internet a push service may be in, such as
    /// `"127.0.0.1/32"` in a test. One whose URL names an address in them may use `http`.
    pub allow_networks: Vec<String>,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("subject", &self.subject)
            .field("timeout", &self.timeout)
            .field("allow_hosts", &self.allow_hosts)
            .field("allow_networks", &self.allow_networks)
            .finish_non_exhaustive()
    }
}

/// What `PushManager.subscribe` of a browser returns, as its JSON. `Debug` leaves out what lets
/// others send to that browser: the path of the endpoint and the keys.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subscription {
    /// The URL of the push service for this browser.
    pub endpoint: String,
    /// What a message is encrypted with.
    pub keys: Keys,
}

impl fmt::Debug for Subscription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let host = self.endpoint.parse::<hyper::Uri>().ok();
        let host = host.as_ref().and_then(|u| u.host()).unwrap_or_default();
        f.debug_struct("Subscription")
            .field("host", &host)
            .finish_non_exhaustive()
    }
}

/// The keys of a `Subscription`, in base64url.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Keys {
    /// The public key of the browser.
    pub p256dh: String,
    /// The secret it shares with your site.
    pub auth: String,
}

impl fmt::Debug for Keys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keys").finish_non_exhaustive()
    }
}

/// How long a device that saves its battery may wait with a message.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Urgency {
    /// Such as an advertisement.
    VeryLow,
    /// Such as an update of a topic.
    Low,
    /// Such as a chat message.
    #[default]
    Normal,
    /// Such as a call or a new order.
    High,
}

impl Urgency {
    fn as_str(self) -> &'static str {
        match self {
            Self::VeryLow => "very-low",
            Self::Low => "low",
            Self::Normal => "normal",
            Self::High => "high",
        }
    }
}

/// One notification.
#[derive(Clone, Debug)]
pub struct Message {
    body: Bytes,
    ttl: Duration,
    urgency: Urgency,
    topic: Option<String>,
}

impl Message {
    /// A message with the bytes the `push` event of the service worker gets, up to `MAX_BODY`.
    pub fn new(body: impl Into<Bytes>) -> Self {
        Self {
            body: body.into(),
            ttl: DEFAULT_TTL,
            urgency: Urgency::default(),
            topic: None,
        }
    }

    /// How long the push service keeps the message for a device that is off, one hour by default
    /// and four weeks at most. Zero is for devices that are on only.
    pub fn ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl.min(MAX_TTL);
        self
    }

    /// How urgent it is, `Urgency::Normal` by default.
    pub fn urgency(mut self, urgency: Urgency) -> Self {
        self.urgency = urgency;
        self
    }

    /// Names messages of which only the last is worth keeping for a device that is off: up to 32
    /// letters, digits, `-` and `_`.
    pub fn topic(mut self, topic: impl Into<String>) -> Self {
        self.topic = Some(topic.into());
        self
    }
}

/// Why a message was not sent.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The subscription has ended, because the user took the permission back or the browser made
    /// a new one. Delete it.
    Gone,
    /// The push service refused the message for another reason. `429` and `5xx` can be tried again
    /// later.
    Refused {
        /// The status of the answer.
        status: u16,
        /// What the push service says about it, cut short.
        reason: String,
    },
    /// The configuration, the message or the subscription is malformed. A client can send you
    /// such a subscription.
    Invalid(&'static str),
    /// The push service was not reached, or its address is not allowed.
    Client(httpclient::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Gone => write!(f, "webpush: the subscription is gone"),
            Self::Refused { status, reason } => {
                write!(f, "webpush: the push service answers {status}: {reason:?}")
            }
            Self::Invalid(why) => write!(f, "webpush: {why}"),
            Self::Client(err) => write!(f, "webpush: {err}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<Error> for crate::Error {
    fn from(err: Error) -> Self {
        Self::internal(err.to_string())
    }
}

/// Sends messages. Cloning is cheap: make one and share it.
#[derive(Clone)]
pub struct Sender(Arc<Inner>);

struct Inner {
    client: Client,
    key: SigningKey,
    public: String,
    subject: String,
    networks: Vec<Cidr>,
    tokens: Mutex<HashMap<String, (String, u64)>>,
}

impl fmt::Debug for Sender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sender")
            .field("public_key", &self.0.public)
            .finish_non_exhaustive()
    }
}

/// A new private key for `Config::private_key`.
pub fn new_key() -> String {
    URL_SAFE_NO_PAD.encode(random_key().to_bytes())
}

impl Sender {
    /// Checks the key and the subject. Panics on a malformed `allow_networks` or `allow_hosts`
    /// entry.
    pub fn new(config: Config) -> Result<Self, Error> {
        let key = parse_key(config.private_key.trim())?;
        if !is_contact(&config.subject) {
            return Err(Error::Invalid(
                "the subject has to be a mailto: or https: URL",
            ));
        }
        let timeout = if config.timeout.is_zero() {
            DEFAULT_TIMEOUT
        } else {
            config.timeout
        };
        Ok(Self(Arc::new(Inner {
            networks: rules::networks(&config.allow_networks),
            client: Client::new(httpclient::Config {
                allow_hosts: config.allow_hosts,
                allow_networks: config.allow_networks,
                timeout,
                max_response_size: MAX_ANSWER,
                ..httpclient::Config::default()
            }),
            public: URL_SAFE_NO_PAD.encode(point(&key.public_key())),
            key: SigningKey::from(&key),
            subject: config.subject,
            tokens: Mutex::default(),
        })))
    }

    /// The `applicationServerKey` a page gives to `PushManager.subscribe`.
    pub fn public_key(&self) -> &str {
        &self.0.public
    }

    /// Encrypts `message` for the browser of the subscription and gives it to its push service.
    /// Only `https` URLs are called, and no address outside the public Internet, as a client
    /// can send you any subscription.
    pub async fn send(&self, to: &Subscription, message: &Message) -> Result<(), Error> {
        let origin = self.origin(&to.endpoint)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let mut req = Request::post(&to.endpoint)
            .header("TTL", message.ttl.as_secs().to_string())
            .header("Urgency", message.urgency.as_str())
            .header("Content-Encoding", "aes128gcm")
            .header("Content-Type", "application/octet-stream");
        if let Some(topic) = &message.topic {
            let valid = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
            if !(1..=32).contains(&topic.len()) || !topic.bytes().all(valid) {
                return Err(Error::Invalid(
                    "a topic has up to 32 letters, digits, \"-\" and \"_\"",
                ));
            }
            req = req.header("Topic", topic);
        }
        let mut salt = [0; SALT];
        getrandom::fill(&mut salt).expect("webpush: no system randomness");
        let body = seal(&to.keys, &message.body, &random_key(), &salt)?;
        let req = req
            .header("Authorization", self.authorization(origin, now))
            .body(body);
        let res = self.0.client.send(req).await.map_err(Error::Client)?;
        match res.status.as_u16() {
            200..=299 => Ok(()),
            404 | 410 => Err(Error::Gone),
            status => Err(Error::Refused {
                status,
                reason: String::from_utf8_lossy(&res.body[..res.body.len().min(200)]).into_owned(),
            }),
        }
    }

    /// Whom the token for an endpoint is made out to.
    fn origin(&self, endpoint: &str) -> Result<String, Error> {
        if endpoint.len() > MAX_ENDPOINT {
            return Err(Error::Invalid("the endpoint is not a URL"));
        }
        let to = target::parse(None, endpoint)
            .map_err(|_| Error::Invalid("the endpoint is not a URL"))?;
        let own = |ip: IpAddr| self.0.networks.iter().any(|n| n.contains(ip));
        if !to.https && !to.host.parse().is_ok_and(own) {
            return Err(Error::Invalid("the endpoint is not an https URL"));
        }
        let mut origin = if to.https { "https://" } else { "http://" }.to_owned();
        if to.host.contains(':') {
            origin.push_str(&format!("[{}]", to.host.to_ascii_lowercase()));
        } else {
            origin.push_str(&to.host.to_ascii_lowercase());
        }
        if let Some(port) = to.port.filter(|p| !to.https || *p != 443) {
            origin.push_str(&format!(":{port}"));
        }
        Ok(origin)
    }

    /// Signs who sends the message. The token of a push service is used again for some hours,
    /// as RFC 8292 asks for.
    fn authorization(&self, origin: String, now: u64) -> String {
        let mut tokens = self.0.tokens.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((token, until)) = tokens.get(&origin)
            && now < *until
        {
            return token.clone();
        }
        let claims = serde_json::json!({
            "aud": origin, "exp": now + TOKEN_LIFE, "sub": self.0.subject,
        });
        let unsigned = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(r#"{"typ":"JWT","alg":"ES256"}"#),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signature: Signature = self.0.key.sign(unsigned.as_bytes());
        let signature = URL_SAFE_NO_PAD.encode(signature.to_bytes());
        let token = format!("vapid t={unsigned}.{signature}, k={}", self.0.public);
        if tokens.len() >= MAX_TOKENS {
            tokens.clear();
        }
        tokens.insert(origin, (token.clone(), now + TOKEN_RENEW));
        token
    }
}

fn is_contact(subject: &str) -> bool {
    if subject.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return false;
    }
    match subject.split_once(':') {
        Some(("mailto", to)) => to
            .split_once('@')
            .is_some_and(|(name, host)| !name.is_empty() && !host.is_empty()),
        Some(("https", _)) => target::parse(None, subject).is_ok(),
        _ => false,
    }
}

fn random_key() -> SecretKey {
    let mut bytes = [0; 32];
    loop {
        getrandom::fill(&mut bytes).expect("webpush: no system randomness");
        if let Ok(key) = SecretKey::from_slice(&bytes) {
            return key;
        }
    }
}

fn point(key: &PublicKey) -> [u8; POINT] {
    let point = key.to_sec1_point(false);
    point
        .as_bytes()
        .try_into()
        .expect("webpush: an uncompressed point of P-256 has 65 bytes")
}

/// Reads base64url with and without padding.
fn decode(text: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text.trim_end_matches('=')).ok()
}

fn parse_key(text: &str) -> Result<SecretKey, Error> {
    #[derive(Deserialize)]
    struct Jwk {
        kty: String,
        crv: String,
        d: String,
        #[serde(default)]
        x: String,
        #[serde(default)]
        y: String,
    }
    let jwk = if text.starts_with('{') {
        let jwk: Jwk = serde_json::from_str(text)
            .map_err(|_| Error::Invalid("the private key is not a private JWK"))?;
        if jwk.kty != "EC" || jwk.crv != "P-256" {
            return Err(Error::Invalid("the JWK is not a key of the curve P-256"));
        }
        Some(jwk)
    } else {
        None
    };
    let key = decode(jwk.as_ref().map_or(text, |j| &j.d))
        .filter(|d| d.len() == 32)
        .and_then(|d| SecretKey::from_slice(&d).ok())
        .ok_or(Error::Invalid(
            "the private key is not 32 bytes in base64url of a key of the curve P-256",
        ))?;
    if let Some(jwk) = jwk.filter(|j| !j.x.is_empty() || !j.y.is_empty()) {
        let public = [decode(&jwk.x), decode(&jwk.y)].map(Option::unwrap_or_default);
        if public.concat() != point(&key.public_key())[1..] {
            return Err(Error::Invalid(
                "the public part of the JWK belongs to another key",
            ));
        }
    }
    Ok(key)
}

fn mac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("webpush: HMAC takes any key");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// The encryption of RFC 8291 in the one record of RFC 8188.
fn seal(keys: &Keys, body: &[u8], own: &SecretKey, salt: &[u8; SALT]) -> Result<Vec<u8>, Error> {
    if body.len() > MAX_BODY {
        return Err(Error::Invalid("the message is longer than MAX_BODY"));
    }
    let browser = decode(&keys.p256dh)
        .filter(|p| p.len() == POINT)
        .ok_or(Error::Invalid(
            "the p256dh of the subscription is not 65 bytes in base64url",
        ))?;
    let theirs = PublicKey::from_sec1_bytes(&browser)
        .map_err(|_| Error::Invalid("the p256dh of the subscription is not a key"))?;
    let auth = decode(&keys.auth)
        .filter(|a| a.len() == 16)
        .ok_or(Error::Invalid(
            "the auth of the subscription is not 16 bytes in base64url",
        ))?;
    let shared = p256::ecdh::diffie_hellman(own.to_nonzero_scalar(), theirs.as_affine());
    let public = point(&own.public_key());
    let secret = mac(&auth, &[shared.raw_secret_bytes()]);
    let secret = mac(&secret, &[b"WebPush: info\0", &browser, &public, &[1]]);
    let prk = mac(salt, &[&secret]);
    let key = mac(&prk, &[b"Content-Encoding: aes128gcm\0", &[1]]);
    let nonce = mac(&prk, &[b"Content-Encoding: nonce\0", &[1]]);
    let nonce = Nonce::try_from(&nonce[..12]).expect("webpush: a nonce has 12 bytes");
    let mut plain = Vec::with_capacity(body.len() + 1);
    plain.extend_from_slice(body);
    plain.push(2);
    let sealed = Aes128Gcm::new_from_slice(&key[..16])
        .expect("webpush: AES-128 takes 16 bytes")
        .encrypt(&nonce, &plain[..])
        .map_err(|_| Error::Invalid("the message cannot be encrypted"))?;
    let mut out = Vec::with_capacity(HEADER + sealed.len());
    out.extend_from_slice(salt);
    out.extend_from_slice(&(RECORD as u32).to_be_bytes());
    out.push(POINT as u8);
    out.extend_from_slice(&public);
    out.extend_from_slice(&sealed);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_shows_no_secret() {
        let to = Subscription {
            endpoint: "https://user:pw@push.example/send/secret-id?t=secret".into(),
            keys: Keys {
                p256dh: "secret-key".into(),
                auth: "secret-auth".into(),
            },
        };
        assert_eq!(
            format!("{to:?}"),
            r#"Subscription { host: "push.example", .. }"#
        );
        assert_eq!(format!("{:?}", to.keys), "Keys { .. }");
    }

    fn sender(key: &str, subject: &str) -> Result<Sender, Error> {
        Sender::new(Config {
            private_key: key.to_owned(),
            subject: subject.to_owned(),
            allow_networks: vec!["127.0.0.1/32".into()],
            ..Config::default()
        })
    }

    const KEY: &str = "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw";
    const PUBLIC: &str =
        "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8";

    #[test]
    fn encrypts_the_example_of_the_rfc() {
        let keys = Keys {
            p256dh: "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4".into(),
            auth: "BTBZMqHH6r4Tts7J_aSIgg".into(),
        };
        let salt = decode("DGv6ra1nlYgDCS1FRnbzlw")
            .unwrap()
            .try_into()
            .unwrap();
        let own = parse_key(KEY).unwrap();
        let got = seal(
            &keys,
            b"When I grow up, I want to be a watermelon",
            &own,
            &salt,
        );
        assert_eq!(
            URL_SAFE_NO_PAD.encode(got.unwrap()),
            "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
        );
    }

    #[test]
    fn checks_keys_and_subjects() {
        let public = decode(PUBLIC).unwrap();
        let (x, y) = (
            URL_SAFE_NO_PAD.encode(&public[1..33]),
            URL_SAFE_NO_PAD.encode(&public[33..]),
        );
        let jwk = |kty: &str, crv: &str, d: &str, x: &str, y: &str| {
            serde_json::json!({ "kty": kty, "crv": crv, "d": d, "x": x, "y": y, "ext": true })
                .to_string()
        };
        let made = new_key();
        for key in [
            KEY.to_owned(),
            format!(" {KEY}=\n"),
            jwk("EC", "P-256", KEY, &x, &y),
            jwk("EC", "P-256", KEY, "", ""),
        ] {
            assert_eq!(
                sender(&key, "mailto:a@example.com").unwrap().public_key(),
                PUBLIC
            );
        }
        assert_ne!(
            sender(&made, "https://example.com/contact")
                .unwrap()
                .public_key(),
            PUBLIC
        );
        for key in [
            String::new(),
            "AAAA".into(),
            URL_SAFE_NO_PAD.encode([0; 32]),
            URL_SAFE_NO_PAD.encode([255; 32]),
            PUBLIC.into(),
            "{".into(),
            "{}".into(),
            jwk("EC", "P-384", KEY, &x, &y),
            jwk("OKP", "P-256", KEY, &x, &y),
            jwk("EC", "P-256", "", &x, &y),
            jwk("EC", "P-256", &made, &x, &y),
            jwk("EC", "P-256", KEY, &y, &x),
            jwk("EC", "P-256", KEY, &x, ""),
        ] {
            let err = sender(&key, "mailto:a@example.com").unwrap_err();
            assert!(key.len() < 20 || !err.to_string().contains(&key), "{err}");
        }
        for subject in [
            "",
            "admin@example.com",
            "mailto:",
            "mailto:nobody",
            "http://example.com",
            "https://",
            "mailto:a@b\r\nc",
        ] {
            assert!(sender(KEY, subject).is_err(), "{subject:?}");
        }
        let config = Config {
            private_key: KEY.into(),
            ..Config::default()
        };
        assert!(!format!("{config:?} {:?}", sender(KEY, "mailto:a@b.c")).contains(KEY));
    }

    #[test]
    fn names_the_origin() {
        let s = sender(KEY, "mailto:a@example.com").unwrap();
        for (endpoint, want) in [
            ("https://Push.Example.com/a", "https://push.example.com"),
            ("https://push.example.com:443/a", "https://push.example.com"),
            ("https://push.example.com:/a", "https://push.example.com"),
            ("https://a.example:8443/a?b", "https://a.example:8443"),
            ("https://[2606:4700::1]:443/", "https://[2606:4700::1]"),
            ("http://127.0.0.1:80/a", "http://127.0.0.1:80"),
        ] {
            assert_eq!(s.origin(endpoint).unwrap(), want, "{endpoint}");
        }
        for endpoint in [
            "",
            "/push",
            "//push.example.com",
            "http://push.example.com",
            "http://localhost",
            "http://10.0.0.1",
            "http://127.1",
            "http://2130706433",
            "https://a:b@push.example.com",
            "ftp://127.0.0.1",
            "javascript:alert(1)",
        ] {
            assert!(s.origin(endpoint).is_err(), "{endpoint}");
        }
    }

    #[test]
    fn uses_a_token_again() {
        let s = sender(KEY, "mailto:a@example.com").unwrap();
        let of = |origin: &str, now| s.authorization(origin.to_owned(), now);
        let first = of("https://a.example", 1000);
        assert_eq!(first, of("https://a.example", 1000 + TOKEN_RENEW - 1));
        assert_ne!(first, of("https://a.example", 1000 + TOKEN_RENEW));
        assert_ne!(first, of("https://b.example", 1000));
        for i in 0..10 * MAX_TOKENS {
            of(&format!("https://{i}.example"), 1000);
        }
        assert!(s.0.tokens.lock().unwrap().len() <= MAX_TOKENS);
    }
}
