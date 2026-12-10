use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::BytesMut;
use goichi::middleware::Jwt;
use goichi::mqtt::Mqtt;
use goichi::tls::TlsConfig;
use rumqttc::mqttbytes::v4;
use rumqttc::v5::mqttbytes::v5;
use rumqttc::{AsyncClient, ConnectReturnCode, Event, MqttOptions, Packet};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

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

fn client_tls(alpn: Option<&[u8]>) -> Arc<rustls::ClientConfig> {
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
    Arc::new(config)
}

fn start(port: u16) {
    Mqtt::new(&format!("127.0.0.1:{port}"))
        .jwt(Jwt::new(SECRET))
        .tls(TlsConfig::from_pem(CERT, KEY).unwrap())
        .start()
        .unwrap();
}

async fn tls(port: u16, alpn: Option<&[u8]>) -> Result<TlsStream<TcpStream>, String> {
    let tcp = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|err| err.to_string())?;
    TlsConnector::from(client_tls(alpn))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .map_err(|err| err.to_string())
}

async fn read_more(stream: &mut TlsStream<TcpStream>, buf: &mut BytesMut) -> Result<(), String> {
    match stream.read_buf(buf).await {
        Ok(0) => Err("connection closed".to_string()),
        Ok(_) => Ok(()),
        Err(err) => Err(err.to_string()),
    }
}

async fn v4_connack(port: u16, alpn: Option<&[u8]>) -> Result<ConnectReturnCode, String> {
    let mut connect = v4::Connect::new("tls-4");
    connect.keep_alive = 5;
    connect.set_login("ignored", token());
    let mut buf = BytesMut::new();
    connect.write(&mut buf).unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut stream = tls(port, alpn).await?;
        stream
            .write_all(&buf)
            .await
            .map_err(|err| err.to_string())?;
        buf.clear();
        loop {
            match v4::Packet::read(&mut buf, 1024) {
                Ok(v4::Packet::ConnAck(ack)) => return Ok(ack.code),
                Ok(packet) => return Err(format!("expected CONNACK, got {packet:?}")),
                Err(rumqttc::mqttbytes::Error::InsufficientBytes(_)) => {
                    read_more(&mut stream, &mut buf).await?
                }
                Err(err) => return Err(err.to_string()),
            }
        }
    })
    .await
    .expect("broker answered")
}

async fn v5_connack(port: u16) -> Result<v5::ConnectReturnCode, String> {
    let connect = v5::Connect {
        keep_alive: 5,
        client_id: "tls-5".to_string(),
        clean_start: true,
        properties: None,
    };
    let mut buf = BytesMut::new();
    v5::Packet::Connect(connect, None, Some(v5::Login::new("ignored", token())))
        .write(&mut buf, None)
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut stream = tls(port, None).await?;
        stream
            .write_all(&buf)
            .await
            .map_err(|err| err.to_string())?;
        buf.clear();
        loop {
            match v5::Packet::read(&mut buf, None) {
                Ok(v5::Packet::ConnAck(ack)) => return Ok(ack.code),
                Ok(packet) => return Err(format!("expected CONNACK, got {packet:?}")),
                Err(rumqttc::v5::mqttbytes::Error::InsufficientBytes(_)) => {
                    read_more(&mut stream, &mut buf).await?
                }
                Err(err) => return Err(err.to_string()),
            }
        }
    })
    .await
    .expect("broker answered")
}

#[tokio::test(flavor = "multi_thread")]
async fn mqtt_3_and_5_clients_connect_over_tls() {
    let port = free_port();
    start(port);
    assert_eq!(v4_connack(port, None).await, Ok(ConnectReturnCode::Success));
    assert_eq!(
        v4_connack(port, Some(b"mqtt")).await,
        Ok(ConnectReturnCode::Success)
    );
    assert_eq!(v5_connack(port).await, Ok(v5::ConnectReturnCode::Success));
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
