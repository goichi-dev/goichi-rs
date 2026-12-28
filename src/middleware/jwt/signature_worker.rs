//! Checks signatures with the WebCrypto of the runtime.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use worker::js_sys::{Array, Object, Reflect, Uint8Array};
use worker::send::SendFuture;
use worker::wasm_bindgen::JsValue;

use super::keys::{Alg, Material};
use crate::workers::subtle;

pub(super) async fn valid(key: &Material, alg: Alg, message: &[u8], signature: &[u8]) -> bool {
    SendFuture::new(check(key, alg, message, signature))
        .await
        .unwrap_or(false)
}

async fn check(
    key: &Material,
    alg: Alg,
    message: &[u8],
    signature: &[u8],
) -> Result<bool, JsValue> {
    let (name, hash, salt, curve) = match alg {
        Alg::RS256 => ("RSASSA-PKCS1-v1_5", "SHA-256", 0, ""),
        Alg::RS384 => ("RSASSA-PKCS1-v1_5", "SHA-384", 0, ""),
        Alg::RS512 => ("RSASSA-PKCS1-v1_5", "SHA-512", 0, ""),
        Alg::PS256 => ("RSA-PSS", "SHA-256", 32, ""),
        Alg::PS384 => ("RSA-PSS", "SHA-384", 48, ""),
        Alg::PS512 => ("RSA-PSS", "SHA-512", 64, ""),
        Alg::ES256 => ("ECDSA", "SHA-256", 0, "P-256"),
        Alg::ES384 => ("ECDSA", "SHA-384", 0, "P-384"),
        Alg::ES512 => ("ECDSA", "SHA-512", 0, "P-521"),
        Alg::EdDSA => ("Ed25519", "", 0, ""),
    };
    let how = object(&[
        ("name", name.into()),
        ("hash", hash.into()),
        ("saltLength", salt.into()),
        ("namedCurve", curve.into()),
    ])?;
    let (format, data): (&str, JsValue) = match key {
        Material::Rsa { n, e } => {
            let jwk = object(&[
                ("kty", "RSA".into()),
                ("n", URL_SAFE_NO_PAD.encode(n).into()),
                ("e", URL_SAFE_NO_PAD.encode(e).into()),
            ])?;
            ("jwk", jwk.into())
        }
        Material::Ec(_, bytes) | Material::Ed25519(bytes) => {
            ("raw", Uint8Array::from(&bytes[..]).into())
        }
    };
    let uses = Array::of1(&"verify".into());
    let args = Array::of5(&format.into(), &data, &how, &false.into(), &uses);
    let key = subtle("importKey", &args).await?;
    let args = Array::of4(
        &how,
        &key,
        &Uint8Array::from(signature),
        &Uint8Array::from(message),
    );
    Ok(subtle("verify", &args).await?.is_truthy())
}

fn object(members: &[(&str, JsValue)]) -> Result<Object, JsValue> {
    let object = Object::new();
    for (name, value) in members {
        Reflect::set(&object, &(*name).into(), value)?;
    }
    Ok(object)
}
