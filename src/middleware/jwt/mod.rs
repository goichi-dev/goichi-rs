#[cfg(all(feature = "jwt-keys", feature = "httpclient"))]
mod jwks;
#[cfg(feature = "jwt-keys")]
mod keys;
#[cfg(feature = "jwt-keys")]
#[cfg_attr(target_family = "wasm", path = "signature_worker.rs")]
mod signature;

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use hyper::header::{AUTHORIZATION, HeaderValue, WWW_AUTHENTICATE};
use hyper::{Method, StatusCode};
use serde::Serialize;
use serde_json::{Map, Value};
use sha2::{Sha256, Sha384, Sha512};

use crate::context::json_error;
use crate::rt::{SystemTime, UNIX_EPOCH};
use crate::{BoxFuture, Context, Error, Middleware, Next, Response, Result};

#[cfg(feature = "jwt-keys")]
pub use keys::PublicKey;

const MIN_SECRET: usize = 32;

/// The HMAC algorithm a `Jwt` signs and accepts. Only one is accepted at a
/// time; tokens naming any other algorithm, `none` included, are rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    /// HMAC with SHA-256.
    HS256,
    /// HMAC with SHA-384.
    HS384,
    /// HMAC with SHA-512.
    HS512,
}

impl Algorithm {
    fn name(self) -> &'static str {
        match self {
            Self::HS256 => "HS256",
            Self::HS384 => "HS384",
            Self::HS512 => "HS512",
        }
    }
}

/// The verified claims of the current request's token, stored on the
/// context by `Jwt`.
#[derive(Clone, Debug, Default)]
pub struct Claims(pub Map<String, Value>);

impl Claims {
    /// A claim by name.
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.0.get(name)
    }

    /// The `sub` claim as text.
    pub fn subject(&self) -> Option<&str> {
        self.0.get("sub").and_then(Value::as_str)
    }
}

#[derive(Clone)]
enum Keys {
    Secret(Arc<[u8]>, Algorithm),
    #[cfg(feature = "jwt-keys")]
    Public(PublicKeys),
}

#[cfg(feature = "jwt-keys")]
#[derive(Clone, Default)]
struct PublicKeys {
    /// For a token that names no key.
    any: Option<Arc<PublicKey>>,
    named: std::collections::HashMap<String, Arc<PublicKey>>,
    #[cfg(feature = "httpclient")]
    set: Option<jwks::Jwks>,
}

/// Bearer-token authentication with JSON Web Tokens: signed by HMAC with a secret of the app
/// (`new`), or by an identity provider whose public keys check them (`public_key`, `jwks`).
///
/// Every request must carry `Authorization: Bearer <token>`, except routes
/// marked `no_auth`. A CORS preflight without a token is answered `204` by the
/// middleware that follows, and never reaches a handler, mounted service or
/// proxy; put `Cors` first so that it answers. The token must be signed
/// with the configured key, and must have an `exp` claim in
/// the future; `nbf`, when present, must have passed. The verified claims
/// are stored on the context as `Claims`.
///
/// Requests that match no route also need a token, so an anonymous caller
/// cannot probe which paths exist.
#[derive(Clone)]
pub struct Jwt {
    keys: Keys,
    header: Option<Arc<str>>,
    query: Option<Arc<str>>,
    cookie: Option<Arc<str>>,
    issuer: Option<Arc<str>>,
    audience: Option<Arc<str>>,
    leeway: Duration,
}

impl std::fmt::Debug for Jwt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut f = f.debug_struct("Jwt");
        match &self.keys {
            Keys::Secret(_, algorithm) => f.field("algorithm", algorithm),
            #[cfg(feature = "jwt-keys")]
            Keys::Public(_) => f.field("algorithm", &"by public key"),
        };
        f.finish_non_exhaustive()
    }
}

impl Jwt {
    /// Creates the middleware with an HS256 secret.
    ///
    /// # Panics
    ///
    /// When the secret is shorter than 32 bytes.
    pub fn new(secret: impl AsRef<[u8]>) -> Self {
        let key = secret.as_ref();
        assert!(
            key.len() >= MIN_SECRET,
            "Jwt: the secret must be at least {MIN_SECRET} bytes"
        );
        Self::with(Keys::Secret(key.into(), Algorithm::HS256))
    }

    fn with(keys: Keys) -> Self {
        Self {
            keys,
            header: None,
            query: None,
            cookie: None,
            issuer: None,
            audience: None,
            leeway: Duration::ZERO,
        }
    }

    /// Also accepts the token from the query parameter `name` when no
    /// `Authorization` header is sent. Browsers cannot set headers on a
    /// WebSocket, so this is how a browser client authenticates one, for
    /// example `wss://host/chat?token=...`.
    pub fn query_param(mut self, name: impl Into<String>) -> Self {
        self.query = Some(name.into().into());
        self
    }

    /// Reads the token from the header `name` in place of `Authorization`, with or without
    /// `Bearer` in front.
    pub fn header(mut self, name: impl Into<String>) -> Self {
        self.header = Some(name.into().into());
        self
    }

    /// Also accepts the token from the cookie `name` when no header has one. A browser sends
    /// cookies with requests that other sites start, so add `Csrf`.
    pub fn cookie(mut self, name: impl Into<String>) -> Self {
        self.cookie = Some(name.into().into());
        self
    }

    /// Accepts only tokens whose `iss` claim is `issuer`.
    ///
    /// # Panics
    ///
    /// When `issuer` is empty, as from an environment variable that is not set.
    pub fn issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = Some(named("issuer", issuer.into()));
        self
    }

    /// Accepts only tokens with `audience` among their `aud` claim. Set it when several
    /// applications share the secret: without it a token for one is good for all.
    ///
    /// # Panics
    ///
    /// When `audience` is empty, as from an environment variable that is not set.
    pub fn audience(mut self, audience: impl Into<String>) -> Self {
        self.audience = Some(named("audience", audience.into()));
        self
    }

    /// Allows `exp` and `nbf` to be off by this much, for a clock that differs from this server's.
    pub fn leeway(mut self, leeway: Duration) -> Self {
        self.leeway = leeway;
        self
    }

    /// Signs and accepts `algorithm` instead of HS256.
    ///
    /// # Panics
    ///
    /// On one that was made with public keys, where the key says which algorithms fit.
    pub fn algorithm(mut self, algorithm: Algorithm) -> Self {
        match &mut self.keys {
            Keys::Secret(_, current) => *current = algorithm,
            #[cfg(feature = "jwt-keys")]
            Keys::Public(_) => panic!("Jwt: algorithm is for a secret, not for public keys"),
        }
        self
    }

    /// Checks tokens with a public key: those of an identity provider, which signs them with the
    /// private one. Such a `Jwt` cannot `sign`. Several applications often share the key of a
    /// provider, so set `audience`.
    #[cfg(feature = "jwt-keys")]
    pub fn public_key(key: PublicKey) -> Self {
        Self::with(Keys::Public(PublicKeys {
            any: Some(Arc::new(key)),
            ..PublicKeys::default()
        }))
    }

    /// Checks tokens with the public keys of a provider that names them: the `kid` of a token picks
    /// its key, and a token that names none, or one that is not there, is refused.
    ///
    /// # Panics
    ///
    /// When there is no key, or one has an empty name.
    #[cfg(feature = "jwt-keys")]
    pub fn public_keys<I, S>(keys: I) -> Self
    where
        I: IntoIterator<Item = (S, PublicKey)>,
        S: Into<String>,
    {
        let named: std::collections::HashMap<String, Arc<PublicKey>> = keys
            .into_iter()
            .map(|(kid, key)| (kid.into(), Arc::new(key)))
            .collect();
        assert!(
            !named.is_empty() && !named.contains_key(""),
            "Jwt: every public key needs a name, and there must be one"
        );
        Self::with(Keys::Public(PublicKeys {
            named,
            ..PublicKeys::default()
        }))
    }

    /// Checks tokens with the JSON Web Key Set at `url`, such as
    /// `https://auth.example.com/.well-known/jwks.json`. Set `audience` and `issuer` too: a
    /// provider signs the tokens of all its applications with the same keys.
    ///
    /// The set is fetched when the first token needs it, again after an hour (`jwks_refresh`), and
    /// at once when a token names a key it does not hold, but at most once a minute, so that a new
    /// key of the provider works without a restart. A fetch that fails keeps the keys held and is
    /// logged. A key the set gives another use than `sig`, or that `PublicKey` does not take, is
    /// left out.
    ///
    /// It connects to public addresses only. For a provider inside your network give
    /// `jwks_client` a client that may reach it.
    ///
    /// # Panics
    ///
    /// When `url` is not `https`; `http` is taken from the same machine only. On a server
    /// `https` needs the feature `httpclient-tls`.
    #[cfg(all(feature = "jwt-keys", feature = "httpclient"))]
    pub fn jwks(url: impl Into<String>) -> Self {
        Self::with(Keys::Public(PublicKeys {
            set: Some(jwks::Jwks::new(url.into())),
            ..PublicKeys::default()
        }))
    }

    /// Fetches the key set with `client`, whose limits hold in place of 10 seconds, 1 MiB and
    /// five redirects.
    ///
    /// # Panics
    ///
    /// On one that was not made with `jwks`.
    #[cfg(all(feature = "jwt-keys", feature = "httpclient"))]
    pub fn jwks_client(mut self, client: crate::httpclient::Client) -> Self {
        self.set_of_keys().client(client);
        self
    }

    /// Fetches the key set again after this long, at least a minute, in place of an hour.
    ///
    /// # Panics
    ///
    /// On one that was not made with `jwks`.
    #[cfg(all(feature = "jwt-keys", feature = "httpclient"))]
    pub fn jwks_refresh(mut self, every: Duration) -> Self {
        self.set_of_keys().refresh(every);
        self
    }

    #[cfg(all(feature = "jwt-keys", feature = "httpclient"))]
    fn set_of_keys(&mut self) -> &mut jwks::Jwks {
        match &mut self.keys {
            Keys::Public(PublicKeys { set: Some(set), .. }) => set,
            _ => panic!("Jwt: this one does not use a key set, start with Jwt::jwks"),
        }
    }

    /// Signs `claims` into a token. The claims must serialize to a JSON
    /// object with a numeric `exp`, since `verify` rejects tokens without one. It fails without a
    /// secret, as a public key does not sign.
    pub fn sign<T: Serialize + ?Sized>(&self, claims: &T) -> Result<String> {
        let (key, algorithm) = self.secret()?;
        let claims = serde_json::to_value(claims)?;
        if !claims.get("exp").is_some_and(Value::is_number) {
            return Err(Error::internal("Jwt::sign: claims need a numeric exp"));
        }
        let header = serde_json::json!({ "alg": algorithm.name(), "typ": "JWT" });
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims)?)
        );
        let signature = URL_SAFE_NO_PAD.encode(mac(key, algorithm, signing_input.as_bytes()));
        Ok(format!("{signing_input}.{signature}"))
    }

    /// Verifies a token signed with the secret and returns its claims. With public keys use
    /// `check`, as the platform checks those signatures, or a key set has to be fetched.
    pub fn verify(&self, token: &str) -> Result<Claims> {
        let (key, algorithm) = self.secret()?;
        let parts = Parts::of(token).ok_or_else(invalid)?;
        if !verify_mac(key, algorithm, parts.signed, &parts.signature) {
            return Err(invalid());
        }
        let header: Map<String, Value> = decode_json(parts.header).ok_or_else(invalid)?;
        if header.get("alg").and_then(Value::as_str) != Some(algorithm.name())
            || header.contains_key("crit")
        {
            return Err(invalid());
        }
        self.claims(parts.payload, now())
    }

    /// Checks a token as the middleware does, whatever its keys are, and returns its claims.
    pub async fn check(&self, token: &str) -> Result<Claims> {
        match &self.keys {
            Keys::Secret(..) => self.verify(token),
            #[cfg(feature = "jwt-keys")]
            Keys::Public(keys) => {
                let parts = Parts::of(token).ok_or_else(invalid)?;
                let header: Map<String, Value> = decode_json(parts.header).ok_or_else(invalid)?;
                let alg = header.get("alg").and_then(Value::as_str);
                let alg = alg.and_then(keys::Alg::named).ok_or_else(invalid)?;
                if header.contains_key("crit") {
                    return Err(invalid());
                }
                let key = keys.pick(header.get("kid")).await.ok_or_else(invalid)?;
                if !key.takes(alg)
                    || !signature::valid(&key.material, alg, parts.signed, &parts.signature).await
                {
                    return Err(invalid());
                }
                self.claims(parts.payload, now())
            }
        }
    }

    fn secret(&self) -> Result<(&[u8], Algorithm)> {
        match &self.keys {
            Keys::Secret(key, algorithm) => Ok((key, *algorithm)),
            #[cfg(feature = "jwt-keys")]
            Keys::Public(_) => Err(Error::internal(
                "Jwt: sign and verify need a secret, use check with public keys",
            )),
        }
    }

    fn claims(&self, payload: &str, now: f64) -> Result<Claims> {
        let claims: Map<String, Value> = decode_json(payload).ok_or_else(invalid)?;
        let exp = claims
            .get("exp")
            .and_then(Value::as_f64)
            .ok_or_else(invalid)?;
        let leeway = self.leeway.as_secs_f64();
        if now >= exp + leeway {
            return Err(Error::new(StatusCode::UNAUTHORIZED, "token expired"));
        }
        if let Some(nbf) = claims.get("nbf") {
            match nbf.as_f64() {
                Some(nbf) if now + leeway >= nbf => {}
                _ => return Err(invalid()),
            }
        }
        if let Some(issuer) = self.issuer.as_deref()
            && claims.get("iss").and_then(Value::as_str) != Some(issuer)
        {
            return Err(invalid());
        }
        if let Some(audience) = self.audience.as_deref()
            && !meant_for(claims.get("aud"), audience)
        {
            return Err(invalid());
        }
        Ok(Claims(claims))
    }

    fn token(&self, c: &Context) -> Option<String> {
        let bearer = |v: &str| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
                .map(|t| t.trim().to_owned())
        };
        let sent = match self.header.as_deref() {
            Some(name) => c
                .header(name)
                .map(|v| bearer(v).unwrap_or_else(|| v.trim().to_owned())),
            None => c.header(AUTHORIZATION.as_str()).and_then(bearer),
        };
        sent.or_else(|| self.query.as_deref().and_then(|name| c.query(name)))
            .or_else(|| {
                let name = self.cookie.as_deref()?;
                c.cookie(name).map(|v| v.to_string())
            })
    }
}

#[cfg(feature = "jwt-keys")]
impl PublicKeys {
    async fn pick(&self, kid: Option<&Value>) -> Option<Arc<PublicKey>> {
        let named = !self.named.is_empty();
        #[cfg(feature = "httpclient")]
        let named = named || self.set.is_some();
        let Some(kid) = kid.filter(|_| named) else {
            return self.any.clone();
        };
        let kid = kid.as_str().filter(|k| !k.is_empty())?;
        if let Some(key) = self.named.get(kid) {
            return Some(key.clone());
        }
        #[cfg(feature = "httpclient")]
        if let Some(set) = &self.set {
            return set.key(kid).await;
        }
        None
    }
}

struct Parts<'a> {
    header: &'a str,
    payload: &'a str,
    signed: &'a [u8],
    signature: Vec<u8>,
}

impl<'a> Parts<'a> {
    fn of(token: &'a str) -> Option<Self> {
        let mut parts = token.split('.');
        let (header, payload, signature) = (parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            header,
            payload,
            signed: &token.as_bytes()[..header.len() + 1 + payload.len()],
            signature: URL_SAFE_NO_PAD.decode(signature).ok()?,
        })
    }
}

fn invalid() -> Error {
    Error::new(StatusCode::UNAUTHORIZED, "invalid token")
}

fn mac(key: &[u8], algorithm: Algorithm, input: &[u8]) -> Vec<u8> {
    macro_rules! sign {
        ($hash:ty) => {{
            let mut mac = Hmac::<$hash>::new_from_slice(key).expect("HMAC accepts any key length");
            mac.update(input);
            mac.finalize().into_bytes().to_vec()
        }};
    }
    match algorithm {
        Algorithm::HS256 => sign!(Sha256),
        Algorithm::HS384 => sign!(Sha384),
        Algorithm::HS512 => sign!(Sha512),
    }
}

fn verify_mac(key: &[u8], algorithm: Algorithm, input: &[u8], signature: &[u8]) -> bool {
    macro_rules! verify {
        ($hash:ty) => {{
            let mut mac = Hmac::<$hash>::new_from_slice(key).expect("HMAC accepts any key length");
            mac.update(input);
            mac.verify_slice(signature).is_ok()
        }};
    }
    match algorithm {
        Algorithm::HS256 => verify!(Sha256),
        Algorithm::HS384 => verify!(Sha384),
        Algorithm::HS512 => verify!(Sha512),
    }
}

fn named(what: &str, value: String) -> Arc<str> {
    assert!(!value.is_empty(), "Jwt: the {what} is empty");
    value.into()
}

fn meant_for(aud: Option<&Value>, audience: &str) -> bool {
    match aud {
        Some(Value::String(one)) => one == audience,
        Some(Value::Array(all)) => all.iter().any(|one| one.as_str() == Some(audience)),
        _ => false,
    }
}

fn decode_json(part: &str) -> Option<Map<String, Value>> {
    let bytes = URL_SAFE_NO_PAD.decode(part).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn unauthorized(message: &str) -> Response {
    let mut res = json_error(StatusCode::UNAUTHORIZED, message);
    res.headers_mut()
        .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    res
}

impl Middleware for Jwt {
    fn call(&self, mut c: Context, next: Next) -> BoxFuture<Result<Response>> {
        let jwt = self.clone();
        Box::pin(async move {
            if c.route().is_some_and(|r| r.no_auth()) {
                return Ok(next.run(c).await);
            }

            let token = jwt.token(&c);
            let Some(token) = token else {
                let preflight = c.method() == Method::OPTIONS
                    && c.headers().contains_key("access-control-request-method");
                if preflight {
                    let next = if c.route().is_some() {
                        next.preflight()
                    } else {
                        next
                    };
                    return Ok(next.run(c).await);
                }
                return Ok(unauthorized("missing bearer token"));
            };
            match jwt.check(&token).await {
                Ok(claims) => {
                    c.set(claims);
                    let mut res = next.run(c).await;
                    res.extensions_mut().insert(super::Private);
                    Ok(res)
                }
                Err(err) => Ok(unauthorized(err.message())),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SECRET: &str = "0123456789abcdef0123456789abcdef";

    fn jwt() -> Jwt {
        Jwt::new(SECRET)
    }

    fn forge(header: Value, claims: Value, key: &[u8]) -> String {
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
        mac.update(input.as_bytes());
        format!(
            "{input}.{}",
            URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
        )
    }

    #[test]
    fn round_trips_on_every_algorithm() {
        for alg in [Algorithm::HS256, Algorithm::HS384, Algorithm::HS512] {
            let jwt = jwt().algorithm(alg);
            let token = jwt
                .sign(&json!({ "sub": "42", "exp": now() + 60.0 }))
                .unwrap();
            assert_eq!(jwt.verify(&token).unwrap().subject(), Some("42"));
        }
    }

    #[test]
    fn rejects_expired_missing_exp_and_future_nbf() {
        let t = now();
        let expired = jwt().sign(&json!({ "exp": t - 1.0 })).unwrap();
        assert_eq!(
            jwt().verify(&expired).unwrap_err().message(),
            "token expired"
        );
        assert!(jwt().sign(&json!({ "sub": "x" })).is_err());
        let no_exp = forge(
            json!({"alg":"HS256"}),
            json!({"sub":"x"}),
            SECRET.as_bytes(),
        );
        assert!(jwt().verify(&no_exp).is_err());
        let early = jwt()
            .sign(&json!({ "exp": t + 60.0, "nbf": t + 30.0 }))
            .unwrap();
        assert!(jwt().verify(&early).is_err());
    }

    #[test]
    fn rejects_wrong_key_alg_none_and_alg_confusion() {
        let exp = now() + 60.0;
        let other = forge(
            json!({"alg":"HS256"}),
            json!({"exp":exp}),
            b"another-secret-another-secret-xx",
        );
        assert!(jwt().verify(&other).is_err());

        let none = format!(
            "{}.{}.",
            URL_SAFE_NO_PAD.encode(json!({"alg":"none"}).to_string()),
            URL_SAFE_NO_PAD.encode(json!({"exp":exp}).to_string())
        );
        assert!(jwt().verify(&none).is_err());

        let relabelled = forge(
            json!({"alg":"HS512"}),
            json!({"exp":exp}),
            SECRET.as_bytes(),
        );
        assert!(jwt().verify(&relabelled).is_err());

        let token = jwt().sign(&json!({ "exp": exp })).unwrap();
        assert!(jwt().algorithm(Algorithm::HS512).verify(&token).is_err());
    }

    #[test]
    fn rejects_malformed_tokens() {
        for token in ["", "a", "a.b", "a.b.c.d", "!!.!!.!!"] {
            assert!(jwt().verify(token).is_err(), "{token}");
        }
    }

    #[test]
    fn checks_issuer_audience_and_leeway() {
        let t = now();
        let sign = |claims: Value| jwt().sign(&claims).unwrap();
        let strict = jwt().issuer("https://id.test").audience("shop");
        for (iss, aud, good) in [
            (json!("https://id.test"), json!("shop"), true),
            (json!("https://id.test"), json!(["bank", "shop"]), true),
            (json!("https://id.test"), json!("bank"), false),
            (json!("https://id.test"), json!(["bank"]), false),
            (json!("https://id.test"), json!([]), false),
            (json!("https://id.test"), json!([["shop"]]), false),
            (json!("https://id.test"), json!({"shop": 1}), false),
            (json!("https://id.test"), Value::Null, false),
            (json!("https://id.test/"), json!("shop"), false),
            (json!(["https://id.test"]), json!("shop"), false),
            (Value::Null, json!("shop"), false),
        ] {
            let token = sign(json!({ "exp": t + 60.0, "iss": iss, "aud": aud }));
            assert_eq!(strict.verify(&token).is_ok(), good, "{iss} {aud}");
            assert!(jwt().verify(&token).is_ok());
        }
        assert!(strict.verify(&sign(json!({ "exp": t + 60.0 }))).is_err());
        let lenient = jwt().leeway(Duration::from_secs(30));
        for (claims, good) in [
            (json!({ "exp": t - 20.0 }), true),
            (json!({ "exp": t - 40.0 }), false),
            (json!({ "exp": t + 60.0, "nbf": t + 20.0 }), true),
            (json!({ "exp": t + 60.0, "nbf": t + 40.0 }), false),
        ] {
            let token = sign(claims.clone());
            assert_eq!(lenient.verify(&token).is_ok(), good, "{claims}");
            assert!(jwt().verify(&token).is_err());
        }
    }

    #[test]
    #[should_panic(expected = "the audience is empty")]
    fn empty_audience_panics() {
        jwt().audience("");
    }

    #[test]
    #[should_panic(expected = "at least 32 bytes")]
    fn short_secret_panics() {
        Jwt::new("short");
    }
}
