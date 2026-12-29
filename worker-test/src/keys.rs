//! Tokens checked with public keys, the same on a port and in a Worker.

use std::sync::OnceLock;

use goichi::httpclient::{Client, Config};
use goichi::middleware::{Jwt, PublicKey};
use goichi::{Context, Response, Result};
use serde_json::Value;

static VECTORS: &str = include_str!("../../tests/jwt/vectors.json");

pub fn known() -> Jwt {
    let v: Value = serde_json::from_str(VECTORS).unwrap();
    let keys = v["jwks"].as_object().unwrap().iter();
    Jwt::public_keys(keys.map(|(kid, jwk)| {
        let key = PublicKey::from_jwk(&jwk.to_string()).unwrap();
        (kid.clone(), key)
    }))
}

/// Checks the token with a key set that takes two seconds to come.
#[cfg(target_family = "wasm")]
pub async fn slow_keyset(c: Context) -> Result<Response> {
    static SET: OnceLock<Jwt> = OnceLock::new();
    check(&SET, c).await
}

/// Checks the token with the key set of the first request.
pub async fn keyset(c: Context) -> Result<Response> {
    static SET: OnceLock<Jwt> = OnceLock::new();
    check(&SET, c).await
}

async fn check(set: &'static OnceLock<Jwt>, c: Context) -> Result<Response> {
    let jwt = set.get_or_init(|| {
        let client = Client::new(Config {
            allow_networks: vec!["127.0.0.0/8".into()],
            ..Config::default()
        });
        Jwt::jwks(c.query("from").unwrap_or_default()).jwks_client(client)
    });
    let claims = jwt.check(&c.query("token").unwrap_or_default()).await?;
    c.text(claims.subject().unwrap_or_default().to_owned())
}
