mod common;

use std::net::SocketAddr;
use std::sync::Arc;

use common::{send, start};
use futures_util::{SinkExt, StreamExt};
use goichi::proxy::Proxy;
use goichi::tls::TlsConfig;
use goichi::ws::{Message, WebSocket};
use goichi::{App, Context};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use tokio::net::TcpListener;
use tokio_tungstenite::connect_async;

const CA: &[u8] = include_bytes!("tls/test-only-ca.crt");
const CERT: &[u8] = include_bytes!("tls/test-only-server.crt");
const KEY: &[u8] = include_bytes!("tls/test-only-server.key");

async fn https_upstream() -> SocketAddr {
    async fn ws_echo(_: Context, mut ws: WebSocket) {
        while let Some(Ok(Message::Text(text))) = ws.recv().await {
            if ws.send(format!("tls: {text}")).await.is_err() {
                return;
            }
        }
    }
    let mut app = App::new();
    app.ws("/socket", ws_echo);
    app.any("/*path", |c: Context| async move {
        let line = format!(
            "{} tls={} xfp={}",
            c.path(),
            c.tls().is_some(),
            c.header("x-forwarded-proto").unwrap_or_default(),
        );
        c.text(line)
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

async fn front(proxy: Proxy) -> SocketAddr {
    let mut app = App::new();
    app.proxy("/api", proxy);
    start(app).await
}

#[tokio::test]
async fn forwards_to_https_upstreams() {
    let up = https_upstream().await;
    let addr = front(
        Proxy::builder([format!("https://localhost:{}", up.port())])
            .strip_prefix("/api")
            .tls_config(trusting_test_ca())
            .build(),
    )
    .await;
    let res = send(addr, "GET", "/api/users", &[]).await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert_eq!(res.body, "/users tls=true xfp=http");

    let mixed = front(
        Proxy::builder([format!("https://127.0.0.1:{}", up.port())])
            .strip_prefix("/api")
            .tls_config(trusting_test_ca())
            .build(),
    )
    .await;
    assert_eq!(send(mixed, "GET", "/api/x", &[]).await.status, 200);
}

#[tokio::test]
async fn refuses_upstreams_it_cannot_verify() {
    let up = https_upstream().await;
    let addr = front(
        Proxy::builder([format!("https://localhost:{}", up.port())])
            .strip_prefix("/api")
            .build(),
    )
    .await;
    assert_eq!(send(addr, "GET", "/api/users", &[]).await.status, 502);
}

#[tokio::test]
async fn passes_websockets_to_https_upstreams() {
    let up = https_upstream().await;
    let addr = front(
        Proxy::builder([format!("https://localhost:{}", up.port())])
            .strip_prefix("/api")
            .tls_config(trusting_test_ca())
            .build(),
    )
    .await;
    let (mut ws, _) = connect_async(format!("ws://{addr}/api/socket"))
        .await
        .unwrap();
    ws.send(tokio_tungstenite::tungstenite::Message::Text("hi".into()))
        .await
        .unwrap();
    let reply = ws.next().await.unwrap().unwrap();
    assert_eq!(reply.into_text().unwrap(), "tls: hi");
}
