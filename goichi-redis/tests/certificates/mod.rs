use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
use redis::TlsCertificates;

/// A certificate for 127.0.0.1 and the authority that signed it, as PEM.
pub struct Issued {
    pub ca: String,
    pub cert: String,
    pub key: String,
}

impl Issued {
    pub fn new() -> Self {
        let mut ca = CertificateParams::new(Vec::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.distinguished_name.push(DnType::CommonName, "test CA");
        let ca = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
        let mut leaf = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
        leaf.distinguished_name.push(DnType::CommonName, "node");
        let key = KeyPair::generate().unwrap();
        Self {
            cert: leaf.signed_by(&key, &ca).unwrap().pem(),
            key: key.serialize_pem(),
            ca: ca.pem(),
        }
    }
}

pub fn trust(ca: &str) -> TlsCertificates {
    TlsCertificates {
        client_tls: None,
        root_cert: Some(ca.as_bytes().to_vec()),
    }
}
