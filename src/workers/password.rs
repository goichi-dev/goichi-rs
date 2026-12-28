use worker::js_sys::futures::JsFuture;
use worker::js_sys::{self, Array, Function, Object, Promise, Reflect, Uint8Array};
use worker::send::SendFuture;
use worker::wasm_bindgen::{JsCast, JsValue};

use crate::{Error, Result};

/// The 32 bytes of PBKDF2 with SHA-256, computed by the runtime, which takes far less CPU time than
/// WebAssembly does. Cloudflare refuses more than 100 000 `iterations`. Give every password a
/// random `salt` of its own, of 16 bytes or more, and check one with `verify_pbkdf2`.
pub async fn pbkdf2(password: &[u8], salt: &[u8], iterations: u32) -> Result<[u8; 32]> {
    let bytes = SendFuture::new(derive(password, salt, iterations))
        .await
        .map_err(|err| Error::internal(format!("pbkdf2: {}", worker::Error::from(err))))?;
    bytes
        .try_into()
        .map_err(|_| Error::internal("pbkdf2: the runtime answers with another length"))
}

/// Whether `password` gives the bytes `expected`, which `pbkdf2` returned for it. The time it takes
/// tells nothing about where they differ.
pub async fn verify_pbkdf2(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    expected: &[u8],
) -> Result<bool> {
    let got = pbkdf2(password, salt, iterations).await?;
    let differ = got
        .iter()
        .zip(expected)
        .fold(0, |all, (a, b)| all | (a ^ b));
    Ok(expected.len() == got.len() && std::hint::black_box(differ) == 0)
}

/// Calls a method of `crypto.subtle`.
pub(crate) async fn subtle(name: &str, args: &Array) -> Result<JsValue, JsValue> {
    let crypto = Reflect::get(&js_sys::global(), &"crypto".into())?;
    let subtle = Reflect::get(&crypto, &"subtle".into())?;
    let method: Function = Reflect::get(&subtle, &name.into())?.dyn_into()?;
    let promise: Promise = method.apply(&subtle, args)?.dyn_into()?;
    JsFuture::from(promise).await
}

async fn derive(password: &[u8], salt: &[u8], iterations: u32) -> Result<Vec<u8>, JsValue> {
    let uses = Array::of1(&"deriveBits".into());
    let args = Array::of5(
        &"raw".into(),
        &Uint8Array::from(password),
        &"PBKDF2".into(),
        &false.into(),
        &uses,
    );
    let key = subtle("importKey", &args).await?;
    let how = Object::new();
    for (name, value) in [
        ("name", JsValue::from("PBKDF2")),
        ("hash", "SHA-256".into()),
        ("salt", Uint8Array::from(salt).into()),
        ("iterations", iterations.into()),
    ] {
        Reflect::set(&how, &name.into(), &value)?;
    }
    let bits = subtle("deriveBits", &Array::of3(&how, &key, &256.into())).await?;
    Ok(Uint8Array::new(&bits).to_vec())
}
