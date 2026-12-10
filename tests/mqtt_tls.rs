use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use goichi::middleware::Jwt;
use goichi::mqtt::Mqtt;
use goichi::tls::TlsConfig;
use rumqttc::{
    AsyncClient, ConnectReturnCode, Event, MqttOptions, Packet, TlsConfiguration, Transport,
};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;

const SECRET: &str = "0123456789abcdef0123456789abcdef";
const CA: &[u8] = include_bytes!("tls/test-only-ca.crt");
const CERT: &[u8] = include_bytes!("tls/test-only-server.crt");
const KEY: &[u8] = include_bytes!("tls/test-only-server.key");

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn token() -> String {
    let exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 60;
    Jwt::new(SECRET)
        .sign(&serde_json::json!({ "sub": "device-1", "exp": exp }))
        .unwrap()
}

fn client_tls(alpn: Option<&[u8]>) -> TlsConfiguration {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(CA).unwrap())
        .unwrap();
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    if let Some(alpn) = alpn {
        config.alpn_protocols = vec![alpn.to_vec()];
    }
    TlsConfiguration::Rustls(Arc::new(config))
}

fn start(port: u16) {
    Mqtt::new(&format!("127.0.0.1:{port}"))
        .jwt(Jwt::new(SECRET))
        .tls(TlsConfig::from_pem(CERT, KEY).unwrap())
        .start()
        .unwrap();
}

async fn v4_connack(port: u16, alpn: Option<&[u8]>) -> Result<ConnectReturnCode, String> {
    let mut options = MqttOptions::new("tls-4", "localhost", port);
    options.set_keep_alive(Duration::from_secs(5));
    options.set_credentials("ignored", token());
    options.set_transport(Transport::tls_with_config(client_tls(alpn)));
    let (_client, mut events) = AsyncClient::new(options, 16);
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match events.poll().await {
                Ok(Event::Incoming(Packet::ConnAck(ack))) => return Ok(ack.code),
                Ok(_) => {}
                Err(err) => return Err(err.to_string()),
            }
        }
    })
    .await
    .expect("broker answered")
}

#[tokio::test(flavor = "multi_thread")]
async fn mqtt_3_and_5_clients_connect_over_tls() {
    use rumqttc::v5::mqttbytes::v5::{ConnectReturnCode as Code5, Packet as Packet5};

    let port = free_port();
    start(port);
    assert_eq!(v4_connack(port, None).await, Ok(ConnectReturnCode::Success));
    assert_eq!(
        v4_connack(port, Some(b"mqtt")).await,
        Ok(ConnectReturnCode::Success)
    );

    let mut options = rumqttc::v5::MqttOptions::new("tls-5", "localhost", port);
    options.set_keep_alive(Duration::from_secs(5));
    options.set_credentials("ignored", token());
    options.set_transport(Transport::tls_with_config(client_tls(None)));
    let (_client, mut events) = rumqttc::v5::AsyncClient::new(options, 16);
    let code = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let rumqttc::v5::Event::Incoming(Packet5::ConnAck(ack)) =
                events.poll().await.unwrap()
            {
                return ack.code;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(code, Code5::Success);
}

#[tokio::test(flavor = "multi_thread")]
async fn plain_mqtt_and_silent_sockets_do_not_get_through_or_block() {
    let port = free_port();
    start(port);
    let mut silent = Vec::new();
    for _ in 0..20 {
        silent.push(
            tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap(),
        );
    }

    let mut plain = MqttOptions::new("plain", "127.0.0.1", port);
    plain.set_keep_alive(Duration::from_secs(5));
    plain.set_credentials("ignored", token());
    let (_client, mut events) = AsyncClient::new(plain, 16);
    let outcome = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match events.poll().await {
                Ok(Event::Incoming(Packet::ConnAck(ack))) => return Some(ack.code),
                Ok(_) => {}
                Err(_) => return None,
            }
        }
    })
    .await
    .expect("broker answered");
    assert_eq!(outcome, None, "plain MQTT must not reach a TLS broker");

    let served = tokio::time::timeout(Duration::from_secs(3), v4_connack(port, None))
        .await
        .expect("a TLS client is served next to silent sockets");
    assert_eq!(served, Ok(ConnectReturnCode::Success));
}
