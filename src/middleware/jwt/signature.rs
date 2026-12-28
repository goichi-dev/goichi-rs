//! Checks signatures with aws-lc-rs.

use aws_lc_rs::signature::{
    self as s, EcdsaVerificationAlgorithm, RsaParameters, RsaPublicKeyComponents, UnparsedPublicKey,
};

use super::keys::{Alg, Material};

pub(super) async fn valid(key: &Material, alg: Alg, message: &[u8], signature: &[u8]) -> bool {
    match key {
        Material::Rsa { n, e } => {
            let how: &RsaParameters = match alg {
                Alg::RS256 => &s::RSA_PKCS1_2048_8192_SHA256,
                Alg::RS384 => &s::RSA_PKCS1_2048_8192_SHA384,
                Alg::RS512 => &s::RSA_PKCS1_2048_8192_SHA512,
                Alg::PS256 => &s::RSA_PSS_2048_8192_SHA256,
                Alg::PS384 => &s::RSA_PSS_2048_8192_SHA384,
                Alg::PS512 => &s::RSA_PSS_2048_8192_SHA512,
                _ => return false,
            };
            let key = RsaPublicKeyComponents { n, e };
            key.verify(how, message, signature).is_ok()
        }
        Material::Ec(of, point) if *of == alg => {
            let how: &'static EcdsaVerificationAlgorithm = match alg {
                Alg::ES256 => &s::ECDSA_P256_SHA256_FIXED,
                Alg::ES384 => &s::ECDSA_P384_SHA384_FIXED,
                Alg::ES512 => &s::ECDSA_P521_SHA512_FIXED,
                _ => return false,
            };
            let key = UnparsedPublicKey::new(how, point);
            key.verify(message, signature).is_ok()
        }
        Material::Ed25519(x) if alg == Alg::EdDSA => {
            let key = UnparsedPublicKey::new(&s::ED25519, x);
            key.verify(message, signature).is_ok()
        }
        _ => false,
    }
}
