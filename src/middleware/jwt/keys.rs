use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Map, Value};

use crate::{Error, Result};

const RSA_ALGS: &[Alg] = &[
    Alg::RS256,
    Alg::RS384,
    Alg::RS512,
    Alg::PS256,
    Alg::PS384,
    Alg::PS512,
];

const OID_RSA: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01";
const OID_EC: &[u8] = b"\x2a\x86\x48\xce\x3d\x02\x01";
const OID_P256: &[u8] = b"\x2a\x86\x48\xce\x3d\x03\x01\x07";
const OID_P384: &[u8] = b"\x2b\x81\x04\x00\x22";
const OID_P521: &[u8] = b"\x2b\x81\x04\x00\x23";
const OID_ED25519: &[u8] = b"\x2b\x65\x70";

const BIT_STRING: u8 = 0x03;
const INTEGER: u8 = 0x02;
const OBJECT_ID: u8 = 0x06;
const SEQUENCE: u8 = 0x30;
const VERSION: u8 = 0xa0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Alg {
    RS256,
    RS384,
    RS512,
    PS256,
    PS384,
    PS512,
    ES256,
    ES384,
    ES512,
    EdDSA,
}

impl Alg {
    pub(super) fn named(name: &str) -> Option<Self> {
        Some(match name {
            "RS256" => Self::RS256,
            "RS384" => Self::RS384,
            "RS512" => Self::RS512,
            "PS256" => Self::PS256,
            "PS384" => Self::PS384,
            "PS512" => Self::PS512,
            "ES256" => Self::ES256,
            "ES384" => Self::ES384,
            "ES512" => Self::ES512,
            "EdDSA" => Self::EdDSA,
            _ => return None,
        })
    }
}

/// A public key that `Jwt` checks tokens with: RSA of 2048 to 8192 bits, ECDSA on P-256, P-384 or
/// P-521, or Ed25519. Only the algorithms of the kind of key are accepted, so a token signed
/// by HMAC with the public key as its secret is refused.
#[derive(Clone)]
pub struct PublicKey {
    pub(super) material: Material,
    only: Option<Alg>,
}

#[derive(Clone, PartialEq, Eq)]
pub(super) enum Material {
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
    },
    /// The algorithm of the curve, and the point as `04 x y`.
    Ec(Alg, Vec<u8>),
    Ed25519(Vec<u8>),
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match &self.material {
            Material::Rsa { .. } => "RSA",
            Material::Ec(Alg::ES256, _) => "P-256",
            Material::Ec(Alg::ES384, _) => "P-384",
            Material::Ec(..) => "P-521",
            Material::Ed25519(_) => "Ed25519",
        };
        f.debug_tuple("PublicKey").field(&kind).finish()
    }
}

impl PublicKey {
    /// Reads a key from PEM: `PUBLIC KEY`, `RSA PUBLIC KEY`, or `CERTIFICATE`, whose key is taken
    /// and nothing else of it checked.
    pub fn from_pem(pem: &str) -> Result<Self> {
        let (label, der) = unwrap_pem(pem).ok_or_else(|| bad("no PEM block"))?;
        match label {
            "PUBLIC KEY" => Self::from_spki(&der),
            "RSA PUBLIC KEY" => rsa_from_der(&der),
            "CERTIFICATE" => {
                Self::from_spki(certified(&der).ok_or_else(|| bad("a malformed certificate"))?)
            }
            _ => Err(bad("not a public key or certificate")),
        }
    }

    /// Reads a key from the JSON of a JSON Web Key. Its `alg`, when it has one, is the only
    /// algorithm accepted for it.
    pub fn from_jwk(json: &str) -> Result<Self> {
        let jwk = serde_json::from_str(json).map_err(|_| bad("a JWK that is not an object"))?;
        Self::from_members(&jwk)
    }

    pub(super) fn from_members(jwk: &Map<String, Value>) -> Result<Self> {
        let text = |name: &str| jwk.get(name).and_then(Value::as_str);
        let bytes = |name: &str| {
            text(name)
                .and_then(|v| URL_SAFE_NO_PAD.decode(v).ok())
                .ok_or_else(|| bad("a malformed JWK"))
        };
        let mut key = match (text("kty"), text("crv")) {
            (Some("RSA"), _) => rsa(&bytes("n")?, &bytes("e")?)?,
            (Some("EC"), Some(crv)) => {
                let alg = match crv {
                    "P-256" => Alg::ES256,
                    "P-384" => Alg::ES384,
                    "P-521" => Alg::ES512,
                    _ => return Err(bad("a curve other than P-256, P-384 and P-521")),
                };
                let (x, y) = (bytes("x")?, bytes("y")?);
                if x.len() != y.len() {
                    return Err(bad("a malformed JWK"));
                }
                ec(alg, [&[4], &x[..], &y[..]].concat())?
            }
            (Some("OKP"), Some("Ed25519")) => ed25519(&bytes("x")?)?,
            _ => return Err(bad("another kind of key")),
        };
        if let Some(alg) = jwk.get("alg") {
            let alg = alg.as_str().and_then(Alg::named);
            let alg = alg.filter(|a| key.takes(*a));
            key.only = Some(alg.ok_or_else(|| bad("an alg that is not one of its key"))?);
        }
        Ok(key)
    }

    fn from_spki(der: &[u8]) -> Result<Self> {
        let (alg, params, bits) = spki(der).ok_or_else(|| bad("a malformed key"))?;
        match (alg, params) {
            (OID_RSA, _) => rsa_from_der(bits),
            (OID_EC, OID_P256) => ec(Alg::ES256, bits.to_vec()),
            (OID_EC, OID_P384) => ec(Alg::ES384, bits.to_vec()),
            (OID_EC, OID_P521) => ec(Alg::ES512, bits.to_vec()),
            (OID_ED25519, _) => ed25519(bits),
            _ => Err(bad("another kind of key")),
        }
    }

    pub(super) fn takes(&self, alg: Alg) -> bool {
        if let Some(only) = self.only {
            return alg == only;
        }
        match &self.material {
            Material::Rsa { .. } => RSA_ALGS.contains(&alg),
            Material::Ec(of, _) => alg == *of,
            Material::Ed25519(_) => alg == Alg::EdDSA,
        }
    }
}

fn bad(what: &str) -> Error {
    Error::internal(format!("PublicKey: {what}"))
}

fn key(material: Material) -> PublicKey {
    PublicKey {
        material,
        only: None,
    }
}

fn rsa(n: &[u8], e: &[u8]) -> Result<PublicKey> {
    let trim = |v: &[u8]| {
        let zeros = v.iter().take_while(|b| **b == 0).count();
        v[zeros..].to_vec()
    };
    let (n, e) = (trim(n), trim(e));
    let bits = n
        .first()
        .map_or(0, |b| n.len() * 8 - b.leading_zeros() as usize);
    if !(2048..=8192).contains(&bits) {
        return Err(bad("an RSA key that is not of 2048 to 8192 bits"));
    }
    let exponent = e.iter().fold(0_u64, |all, b| all << 8 | u64::from(*b));
    let fine = e.len() <= 4 && (3..1 << 31).contains(&exponent) && exponent % 2 == 1;
    if !fine || n.last().is_none_or(|b| b % 2 == 0) {
        return Err(bad("a malformed RSA key"));
    }
    Ok(key(Material::Rsa { n, e }))
}

fn rsa_from_der(der: &[u8]) -> Result<PublicKey> {
    let read = || {
        let mut all = der;
        let mut body = expect(&mut all, SEQUENCE)?;
        let n = expect(&mut body, INTEGER)?;
        let e = expect(&mut body, INTEGER)?;
        (all.is_empty() && body.is_empty()).then_some((n, e))
    };
    let (n, e) = read().ok_or_else(|| bad("a malformed RSA key"))?;
    rsa(n, e)
}

fn ec(alg: Alg, point: Vec<u8>) -> Result<PublicKey> {
    let size = match alg {
        Alg::ES256 => 32,
        Alg::ES384 => 48,
        _ => 66,
    };
    if point.len() != 1 + 2 * size || point[0] != 4 {
        return Err(bad("a malformed point of a curve"));
    }
    Ok(key(Material::Ec(alg, point)))
}

fn ed25519(x: &[u8]) -> Result<PublicKey> {
    if x.len() != 32 {
        return Err(bad("a malformed Ed25519 key"));
    }
    Ok(key(Material::Ed25519(x.to_vec())))
}

fn unwrap_pem(pem: &str) -> Option<(&str, Vec<u8>)> {
    let (_, rest) = pem.split_once("-----BEGIN ")?;
    let (label, rest) = rest.split_once("-----")?;
    let (body, end) = rest.split_once("-----END ")?;
    end.strip_prefix(label)?.strip_prefix("-----")?;
    let text: String = body.split_ascii_whitespace().collect();
    Some((label, STANDARD.decode(text).ok()?))
}

fn spki(der: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let mut all = der;
    let mut body = expect(&mut all, SEQUENCE)?;
    let mut alg = expect(&mut body, SEQUENCE)?;
    let id = expect(&mut alg, OBJECT_ID)?;
    let params = element(&mut alg).map_or(&[][..], |(_, v)| v);
    let bits = expect(&mut body, BIT_STRING)?.strip_prefix(&[0])?;
    (all.is_empty() && body.is_empty()).then_some((id, params, bits))
}

/// The `SubjectPublicKeyInfo` of a certificate.
fn certified(der: &[u8]) -> Option<&[u8]> {
    let mut all = der;
    let mut certificate = expect(&mut all, SEQUENCE)?;
    let mut body = expect(&mut certificate, SEQUENCE)?;
    if body.first() == Some(&VERSION) {
        element(&mut body)?;
    }
    expect(&mut body, INTEGER)?;
    for _signature_issuer_validity_subject in 0..4 {
        expect(&mut body, SEQUENCE)?;
    }
    let start = body;
    expect(&mut body, SEQUENCE)?;
    Some(&start[..start.len() - body.len()])
}

fn expect<'a>(input: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    element(input).filter(|(t, _)| *t == tag).map(|(_, v)| v)
}

/// Takes one DER element off the front: its tag and its content.
fn element<'a>(input: &mut &'a [u8]) -> Option<(u8, &'a [u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, mut rest) = rest.split_first()?;
    let mut len = usize::from(first);
    if first >= 0x80 {
        let count = usize::from(first & 0x7f);
        if !(1..=3).contains(&count) {
            return None;
        }
        let (digits, after) = rest.split_at_checked(count)?;
        len = digits.iter().fold(0, |all, b| all << 8 | usize::from(*b));
        rest = after;
    }
    let (content, after) = rest.split_at_checked(len)?;
    *input = after;
    Some((tag, content))
}
