use std::net::SocketAddr;
use std::sync::Arc;

use goichi::httpclient::{Client, Config, ErrorKind};
use goichi::tls::TlsConfig;
use goichi::{App, Context, StatusCode};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use tokio::net::TcpListener;

const CA: &[u8] = include_bytes!("tls/test-only-ca.crt");
const CERT: &[u8] = include_bytes!("tls/test-only-server.crt");
const KEY: &[u8] = include_bytes!("tls/test-only-server.key");

async fn https_upstream() -> SocketAddr {
    let mut app = App::new();
    app.get("/hello", |c: Context| async move {
        c.text(format!("tls={}", c.tls().is_some()))
    });
    app.get("/down", |c: Context| async move {
        let mut res = c.status(StatusCode::FOUND).text("")?;
        res.headers_mut()
            .insert("location", "http://127.0.0.1:9/".parse().unwrap());
        Ok(res)
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(app.serve_tls(listener, TlsConfig::from_pem(CERT, KEY).unwrap()));
    addr
}

fn trusting_test_ca() -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(CA).unwrap())
        .unwrap();
    rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth()
}

fn client(tls: Option<rustls::ClientConfig>, http2: bool) -> Client {
    Client::new(Config {
        allow_networks: vec!["127.0.0.1/32".into()],
        max_redirects: 3,
        tls,
        http2,
        ..Config::default()
    })
}

#[tokio::test]
async fn speaks_https() {
    let addr = https_upstream().await;
    let url = format!("https://localhost:{}/hello", addr.port());
    for http2 in [false, true] {
        let res = client(Some(trusting_test_ca()), http2)
            .get(&url)
            .await
            .unwrap();
        assert_eq!(res.body, "tls=true");
    }
}

#[tokio::test]
async fn refuses_servers_it_cannot_verify() {
    let addr = https_upstream().await;
    let err = client(None, false)
        .get(&format!("https://localhost:{}/hello", addr.port()))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Connection, "{err}");
}

#[tokio::test]
async fn never_follows_https_to_http() {
    let addr = https_upstream().await;
    let err = client(Some(trusting_test_ca()), false)
        .get(&format!("https://localhost:{}/down", addr.port()))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Redirect, "{err}");
}
