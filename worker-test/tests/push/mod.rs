//! A browser that reads what Web Push sends it, written apart from the crate.

use aes_gcm::aead::{Aead, KeyInit as _};
use aes_gcm::{Aes128Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use hmac::{Hmac, Mac};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey, SecretKey};
use serde_json::{Value, json};
use sha2::Sha256;

const AUTH: &[u8; 16] = b"a secret of both";

pub struct Browser(SecretKey);

fn mac(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    parts.iter().for_each(|p| mac.update(p));
    mac.finalize().into_bytes().to_vec()
}

impl Browser {
    pub fn new() -> Self {
        Self(SecretKey::from_slice(&[7; 32]).unwrap())
    }

    fn point(&self) -> Vec<u8> {
        let point = self.0.public_key().to_sec1_point(false);
        point.as_bytes().to_vec()
    }

    pub fn subscription(&self, endpoint: &str) -> Value {
        json!({
            "endpoint": endpoint,
            "expirationTime": null,
            "keys": { "p256dh": B64.encode(self.point()), "auth": B64.encode(AUTH) },
        })
    }

    pub fn open(&self, data: &[u8]) -> Result<String, String> {
        if data.len() < 103 || data.len() > 4096 || data[16..21] != [0, 0, 16, 0, 65] {
            return Err(format!("the head of {} bytes is wrong", data.len()));
        }
        let server = PublicKey::from_sec1_bytes(&data[21..86]).map_err(|e| e.to_string())?;
        let shared = p256::ecdh::diffie_hellman(self.0.to_nonzero_scalar(), server.as_affine());
        let secret = mac(AUTH, &[shared.raw_secret_bytes()]);
        let secret = mac(
            &secret,
            &[b"WebPush: info\0", &self.point(), &data[21..86], &[1]],
        );
        let prk = mac(&data[..16], &[&secret]);
        let key = mac(&prk, &[b"Content-Encoding: aes128gcm\0\x01"]);
        let nonce = mac(&prk, &[b"Content-Encoding: nonce\0\x01"]);
        let mut plain = Aes128Gcm::new_from_slice(&key[..16])
            .unwrap()
            .decrypt(&Nonce::try_from(&nonce[..12]).unwrap(), &data[86..])
            .map_err(|e| e.to_string())?;
        if plain.pop() != Some(2) {
            return Err("the record has no end".into());
        }
        String::from_utf8(plain).map_err(|e| e.to_string())
    }
}

/// The claims of a token whose signature is right.
pub fn claims(authorization: &str) -> Option<Value> {
    let (token, key) = authorization.strip_prefix("vapid t=")?.split_once(", k=")?;
    let (unsigned, signature) = token.rsplit_once('.')?;
    let key = VerifyingKey::from_sec1_bytes(&B64.decode(key).ok()?).ok()?;
    let signature = Signature::from_slice(&B64.decode(signature).ok()?).ok()?;
    key.verify(unsigned.as_bytes(), &signature).ok()?;
    let (head, body) = unsigned.split_once('.')?;
    let head: Value = serde_json::from_slice(&B64.decode(head).ok()?).ok()?;
    (head == json!({ "typ": "JWT", "alg": "ES256" })).then_some(())?;
    serde_json::from_slice(&B64.decode(body).ok()?).ok()
}
