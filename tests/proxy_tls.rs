mod common;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{send, start};
use futures_util::{SinkExt, StreamExt};
use goichi::proxy::{Proxy, TcpProxy};
use goichi::tls::TlsConfig;
use goichi::ws::{Message, WebSocket};
use goichi::{App, Context};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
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

async fn tls_echo() -> (SocketAddr, Arc<AtomicUsize>) {
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        CertificateDer::pem_slice_iter(CERT)
            .map(Result::unwrap)
            .collect(),
        PrivateKeyDer::from_pem_slice(KEY).unwrap(),
    )
    .unwrap();
    config.alpn_protocols = vec![b"postgresql".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handshakes = Arc::new(AtomicUsize::new(0));
    let count = handshakes.clone();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let (acceptor, count) = (acceptor.clone(), count.clone());
            tokio::spawn(async move {
                let Ok(stream) = acceptor.accept(socket).await else {
                    return;
                };
                count.fetch_add(1, Ordering::SeqCst);
                let (mut read, mut write) = tokio::io::split(stream);
                if tokio::io::copy(&mut read, &mut write).await.is_ok() {
                    let _ = write.shutdown().await;
                }
            });
        }
    });
    (addr, handshakes)
}

async fn echoed<S: AsyncRead + AsyncWrite>(stream: S, sent: &[u8]) -> Vec<u8> {
    let (mut read, mut write) = tokio::io::split(stream);
    let mut got = Vec::new();
    let both = async {
        let writing = async {
            let _ = write.write_all(sent).await;
            let _ = write.shutdown().await;
        };
        tokio::join!(writing, read.read_to_end(&mut got))
    };
    let _ = tokio::time::timeout(Duration::from_secs(20), both).await;
    got
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_with_tls_on_both_sides() {
    let (up, _) = tls_echo().await;
    let sent: Vec<u8> = (0..4usize << 20).map(|i| (i * 31 % 251) as u8).collect();
    let mut config = trusting_test_ca();
    config.alpn_protocols = vec![b"postgresql".to_vec()];
    let proxy = || {
        TcpProxy::builder([format!("localhost:{}", up.port())])
            .tls_config(config.clone())
            .build()
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(proxy().serve(listener));
    let stream = TcpStream::connect(addr).await.unwrap();
    assert!(echoed(stream, &sent).await == sent);
    let stream = TcpStream::connect(addr).await.unwrap();
    assert_eq!(echoed(stream, b"tea").await, b"tea");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(proxy().serve_tls(listener, TlsConfig::from_pem(CERT, KEY).unwrap()));
    let client = tokio_rustls::TlsConnector::from(Arc::new(trusting_test_ca()));
    let stream = TcpStream::connect(addr).await.unwrap();
    let stream = client
        .connect("localhost".try_into().unwrap(), stream)
        .await
        .unwrap();
    assert!(echoed(stream, &sent).await == sent);
    let plain = TcpStream::connect(addr).await.unwrap();
    assert_ne!(
        echoed(plain, b"plain text, not TLS").await,
        b"plain text, not TLS"
    );
}

#[tokio::test]
async fn tcp_takes_a_tls_client_that_just_leaves_for_no_error() {
    let (up, _) = tls_echo().await;
    let errors = Arc::new(AtomicUsize::new(0));
    let count = errors.clone();
    let (closed, mut ends) = tokio::sync::mpsc::unbounded_channel();
    let proxy = TcpProxy::builder([format!("localhost:{}", up.port())])
        .tls_config(trusting_test_ca())
        .on_error(move |_, _| {
            count.fetch_add(1, Ordering::SeqCst);
        })
        .on_close(move |_| {
            let _ = closed.send(());
            std::future::ready(())
        })
        .build();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(proxy.serve_tls(listener, TlsConfig::from_pem(CERT, KEY).unwrap()));
    let client = tokio_rustls::TlsConnector::from(Arc::new(trusting_test_ca()));
    let stream = TcpStream::connect(addr).await.unwrap();
    let mut stream = client
        .connect("localhost".try_into().unwrap(), stream)
        .await
        .unwrap();
    stream.write_all(b"tea").await.unwrap();
    let mut back = [0; 3];
    stream.read_exact(&mut back).await.unwrap();
    let (mut tcp, _) = stream.into_inner();
    tcp.shutdown().await.unwrap();
    let end = tokio::time::timeout(Duration::from_secs(10), ends.recv()).await;
    assert!(end.is_ok(), "the connection never ended");
    assert_eq!(errors.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn tcp_does_not_trust_a_certificate_it_cannot_check() {
    let (up, handshakes) = tls_echo().await;
    let errors = Arc::new(Mutex::new(Vec::new()));
    for (host, trusted) in [("localhost", false), ("127.0.0.2", true)] {
        let config = match trusted {
            true => trusting_test_ca(),
            false => {
                let mut config = trusting_test_ca();
                config =
                    rustls::ClientConfig::builder_with_provider(config.crypto_provider().clone())
                        .with_safe_default_protocol_versions()
                        .unwrap()
                        .with_root_certificates(rustls::RootCertStore::empty())
                        .with_no_client_auth();
                config
            }
        };
        let log = errors.clone();
        let proxy = TcpProxy::builder([format!("{host}:{}", up.port())])
            .tls_config(config)
            .on_error(move |_, err| log.lock().unwrap().push(err.to_string()))
            .build();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(proxy.serve(listener));
        let stream = TcpStream::connect(addr).await.unwrap();
        assert_eq!(echoed(stream, b"secret").await, b"", "{host}");
    }
    let errors = errors.lock().unwrap().clone();
    assert!(
        errors.len() == 2 && errors.iter().all(|e| e.contains("certificate")),
        "{errors:?}"
    );
    assert_eq!(handshakes.load(Ordering::SeqCst), 0);
}
