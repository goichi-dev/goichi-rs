mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::{send, start};
use futures_util::{SinkExt, StreamExt};
use goichi::sse::SseEvent;
use goichi::tls::TlsConfig;
use goichi::ws::{Message, WebSocket};
use goichi::{App, Config, Context, Cookie};
use http::{Request, StatusCode, Version};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

const CA: &[u8] = include_bytes!("tls/test-only-ca.crt");
const CERT: &[u8] = include_bytes!("tls/test-only-server.crt");
const KEY: &[u8] = include_bytes!("tls/test-only-server.key");
const OTHER_KEY: &[u8] = include_bytes!("tls/test-only-other.key");
const CLIENT_CERT: &[u8] = include_bytes!("tls/test-only-client.crt");
const CLIENT_KEY: &[u8] = include_bytes!("tls/test-only-client.key");

fn tls() -> TlsConfig {
    TlsConfig::from_pem(CERT, KEY).unwrap()
}

async fn start_tls(app: App, tls: TlsConfig) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(app.serve_tls(listener, tls));
    addr
}

fn client_config(
    alpn: &[&[u8]],
    versions: &[&'static rustls::SupportedProtocolVersion],
    identity: bool,
) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(CA).unwrap())
        .unwrap();
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(versions)
    .unwrap()
    .with_root_certificates(roots);
    let mut config = if identity {
        builder
            .with_client_auth_cert(
                vec![CertificateDer::from_pem_slice(CLIENT_CERT).unwrap()],
                PrivateKeyDer::from_pem_slice(CLIENT_KEY).unwrap(),
            )
            .unwrap()
    } else {
        builder.with_no_client_auth()
    };
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    config
}

async fn connect_with(
    addr: SocketAddr,
    config: rustls::ClientConfig,
) -> std::io::Result<TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(addr).await?;
    TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
}

async fn connect(addr: SocketAddr, alpn: &[&[u8]]) -> TlsStream<TcpStream> {
    connect_with(addr, client_config(alpn, rustls::ALL_VERSIONS, false))
        .await
        .unwrap()
}

struct Reply {
    version: Version,
    status: StatusCode,
    headers: http::HeaderMap,
    body: String,
}

async fn get_h1(stream: TlsStream<TcpStream>, path: &str) -> Reply {
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(conn);
    let req = Request::get(path)
        .header("host", "localhost")
        .body(Empty::<Bytes>::new())
        .unwrap();
    collect(sender.send_request(req).await.unwrap()).await
}

async fn get_h2(stream: TlsStream<TcpStream>, path: &str) -> Reply {
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
    tokio::spawn(conn);
    let req = Request::get(format!("https://localhost{path}"))
        .body(Empty::<Bytes>::new())
        .unwrap();
    collect(sender.send_request(req).await.unwrap()).await
}

async fn collect(res: hyper::Response<hyper::body::Incoming>) -> Reply {
    let (parts, body) = res.into_parts();
    let body = body.collect().await.unwrap().to_bytes();
    Reply {
        version: parts.version,
        status: parts.status,
        headers: parts.headers,
        body: String::from_utf8(body.to_vec()).unwrap(),
    }
}

async fn info(c: Context) -> goichi::Result<goichi::Response> {
    let mut res = c.json(&serde_json::json!({
        "https": c.is_https(),
        "tls": c.tls().is_some(),
        "alpn": c.tls().and_then(|t| t.alpn()),
        "sni": c.tls().and_then(|t| t.server_name()),
    }))?;
    c.set_cookie(&mut res, &Cookie::new("session", "abc"))?;
    Ok(res)
}

async fn echo(_c: Context, mut ws: WebSocket) {
    while let Some(Ok(msg)) = ws.recv().await {
        match msg {
            Message::Text(text) => ws.send(format!("echo: {text}")).await.unwrap(),
            Message::Close(_) => break,
            _ => {}
        }
    }
}

fn app() -> App {
    let mut app = App::new();
    app.get("/info", info);
    app.get("/own-hsts", |c: Context| async move {
        let mut res = c.text("ok")?;
        res.headers_mut()
            .insert("strict-transport-security", "max-age=60".parse().unwrap());
        Ok(res)
    });
    app.get("/events", |c: Context| async move {
        c.sse(|s| async move {
            for name in ["one", "two"] {
                s.send(&SseEvent::data(name)).await?;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Ok(())
        })
    });
    app.ws("/ws", echo);
    app
}

fn json(body: &str) -> serde_json::Value {
    serde_json::from_str(body).unwrap()
}

#[tokio::test]
async fn serves_http1_and_http2_through_alpn() {
    let addr = start_tls(app(), tls()).await;

    let res = get_h1(connect(addr, &[b"http/1.1"]).await, "/info").await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.version, Version::HTTP_11);
    let body = json(&res.body);
    assert_eq!(body["https"], true);
    assert_eq!(body["tls"], true);
    assert_eq!(body["alpn"], "http/1.1");
    assert_eq!(body["sni"], "localhost");
    let cookie = res.headers["set-cookie"].to_str().unwrap();
    assert!(cookie.contains("; Secure"), "{cookie}");
    assert_eq!(
        res.headers["strict-transport-security"],
        "max-age=63072000; includeSubDomains"
    );
    assert_eq!(res.headers["x-content-type-options"], "nosniff");

    let res = get_h2(connect(addr, &[b"h2", b"http/1.1"]).await, "/info").await;
    assert_eq!(res.version, Version::HTTP_2);
    let body = json(&res.body);
    assert_eq!(body["alpn"], "h2");
    assert_eq!(body["https"], true);

    let res = get_h1(connect(addr, &[]).await, "/info").await;
    assert_eq!(json(&res.body)["alpn"], serde_json::Value::Null);
    assert_eq!(json(&res.body)["tls"], true);

    let res = get_h1(connect(addr, &[b"http/1.1"]).await, "/own-hsts").await;
    assert_eq!(res.headers["strict-transport-security"], "max-age=60");
    let res = get_h1(connect(addr, &[b"http/1.1"]).await, "/missing").await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    assert!(res.headers.contains_key("strict-transport-security"));
}

#[tokio::test]
async fn acme_tls_alpn_connections_get_no_http() {
    let mut server = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from_pem_slice(CERT).unwrap()],
        PrivateKeyDer::from_pem_slice(KEY).unwrap(),
    )
    .unwrap();
    server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec(), b"acme-tls/1".to_vec()];
    let addr = start_tls(app(), TlsConfig::from_rustls(server)).await;

    let mut stream = connect(addr, &[b"acme-tls/1"]).await;
    assert_eq!(stream.get_ref().1.alpn_protocol(), Some(&b"acme-tls/1"[..]));
    let _ = stream
        .write_all(b"GET /info HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await;
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut out))
        .await
        .expect("an acme-tls/1 connection must be closed");
    assert!(
        out.is_empty(),
        "an acme-tls/1 connection must not be served HTTP"
    );

    let res = get_h1(connect(addr, &[b"http/1.1"]).await, "/info").await;
    assert_eq!(res.status, StatusCode::OK);
}

#[tokio::test]
async fn hsts_can_be_turned_off() {
    let addr = start_tls(app(), tls().hsts(None)).await;
    let res = get_h1(connect(addr, &[b"http/1.1"]).await, "/info").await;
    assert!(!res.headers.contains_key("strict-transport-security"));
}

#[tokio::test]
async fn plain_listener_keeps_documented_forwarded_proto_behaviour() {
    let addr = start(app()).await;
    let res = send(addr, "GET", "/info", &[]).await;
    let body = json(&res.body);
    assert_eq!(
        (body["https"].clone(), body["tls"].clone()),
        (false.into(), false.into())
    );
    assert!(!res.header("set-cookie").unwrap().contains("Secure"));
    assert!(res.header("strict-transport-security").is_none());

    let res = send(addr, "GET", "/info", &[("X-Forwarded-Proto", "https")]).await;
    let body = json(&res.body);
    assert_eq!(body["https"], true);
    assert_eq!(body["tls"], false);
    assert!(res.header("set-cookie").unwrap().contains("; Secure"));
    assert!(res.header("strict-transport-security").is_none());
}

#[tokio::test]
async fn bad_certificate_or_key_fails_at_startup() {
    let err = TlsConfig::from_pem(CERT, OTHER_KEY).unwrap_err();
    assert!(err.to_string().contains("certificate and key"), "{err}");
    assert!(TlsConfig::from_pem(b"", KEY).is_err());
    assert!(TlsConfig::from_pem(CERT, b"").is_err());
    assert!(TlsConfig::from_pem(b"not pem at all", b"nor this").is_err());
    assert!(TlsConfig::from_pem(KEY, CERT).is_err());
    assert!(TlsConfig::from_pem_files("does/not/exist.crt", "nope.key").is_err());
    assert!(tls().client_ca_pem(b"").is_err());
}

#[tokio::test]
async fn reads_pem_files() {
    let dir = std::env::current_dir().unwrap().join("tests").join("tls");
    let config = TlsConfig::from_pem_files(
        dir.join("test-only-server.crt"),
        dir.join("test-only-server.key"),
    )
    .unwrap();
    let addr = start_tls(app(), config).await;
    let res = get_h1(connect(addr, &[b"http/1.1"]).await, "/info").await;
    assert_eq!(res.status, StatusCode::OK);
}

#[tokio::test]
async fn stalled_handshakes_time_out_without_blocking_others() {
    let addr = start_tls(app(), tls().handshake_timeout(Duration::from_secs(1))).await;

    let mut silent = TcpStream::connect(addr).await.unwrap();
    let mut partial = TcpStream::connect(addr).await.unwrap();
    partial
        .write_all(&[0x16, 0x03, 0x01, 0x02, 0x00, 0x01])
        .await
        .unwrap();

    let started = Instant::now();
    let res = get_h1(connect(addr, &[b"http/1.1"]).await, "/info").await;
    assert_eq!(res.status, StatusCode::OK);
    let answered = started.elapsed();

    for stream in [&mut silent, &mut partial] {
        let mut buf = [0u8; 64];
        let still_open = tokio::time::timeout(Duration::from_millis(1), stream.read(&mut buf))
            .await
            .is_err();
        assert!(
            still_open,
            "answered after {answered:?}, only once a stalled handshake was dropped"
        );
    }

    for stream in [&mut silent, &mut partial] {
        let mut buf = [0u8; 64];
        let closed = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
            .await
            .expect("stalled handshake was not dropped");
        assert!(matches!(closed, Ok(0) | Err(_)), "{closed:?}");
    }
    assert!(started.elapsed() >= Duration::from_secs(1));
}

#[tokio::test]
async fn stalled_handshakes_hold_a_connection_slot_until_they_time_out() {
    let mut app = App::with_config(Config {
        max_connections: 2,
        ..Config::default()
    });
    app.get("/ping", |c: Context| async move { c.text("pong") });
    let addr = start_tls(app, tls().handshake_timeout(Duration::from_millis(400))).await;

    let _silent = TcpStream::connect(addr).await.unwrap();
    let _other = TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let started = Instant::now();
    let res = get_h1(connect(addr, &[b"http/1.1"]).await, "/ping").await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.body, "pong");
    assert!(
        started.elapsed() >= Duration::from_millis(250),
        "a third connection was served past the cap"
    );
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[tokio::test]
async fn garbage_and_plain_http_on_the_tls_port_are_harmless() {
    let addr = start_tls(app(), tls()).await;
    let payloads: Vec<Vec<u8>> = vec![
        b"GET /info HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec(),
        vec![0u8; 4096],
        (0..=255u8).cycle().take(70_000).collect(),
        vec![0x16, 0x03, 0x03, 0xff, 0xff, 0x01, 0xff, 0xff, 0xff],
        vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28],
    ];
    for payload in payloads {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let _ = stream.write_all(&payload).await;
        let mut buf = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut buf))
            .await
            .expect("server kept a garbage connection open");
        assert!(!String::from_utf8_lossy(&buf).contains("HTTP/1.1 200"));
        let _ = read;
    }
    let res = get_h1(connect(addr, &[b"http/1.1"]).await, "/info").await;
    assert_eq!(res.status, StatusCode::OK);
}

fn client_hello(version: [u8; 2]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&version);
    body.extend_from_slice(&[0x42; 32]);
    body.push(0);
    body.extend_from_slice(&[0x00, 0x04, 0x00, 0x2f, 0x00, 0x35]);
    body.extend_from_slice(&[0x01, 0x00]);
    let mut handshake = vec![0x01];
    handshake.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    handshake.extend_from_slice(&body);
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

#[tokio::test]
async fn tls_1_0_and_1_1_are_refused() {
    let addr = start_tls(app(), tls()).await;
    for version in [[0x03, 0x01], [0x03, 0x02]] {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(&client_hello(version)).await.unwrap();
        let mut buf = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut buf))
            .await
            .expect("server did not close")
            .ok();
        assert!(
            buf.is_empty() || buf[0] == 0x15,
            "server answered TLS {version:?} with record type {:#x}",
            buf[0]
        );
    }

    let only_12 = client_config(&[b"http/1.1"], &[&rustls::version::TLS12], false);
    let res = get_h1(connect_with(addr, only_12).await.unwrap(), "/info").await;
    assert_eq!(res.status, StatusCode::OK);
    let only_13 = client_config(&[b"http/1.1"], &[&rustls::version::TLS13], false);
    let stream = connect_with(addr, only_13).await.unwrap();
    assert_eq!(
        stream.get_ref().1.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
}

#[tokio::test]
async fn mutual_tls_requires_a_client_certificate() {
    let addr = start_tls(app(), tls().client_ca_pem(CA).unwrap()).await;

    let anonymous = client_config(&[b"http/1.1"], rustls::ALL_VERSIONS, false);
    let refused = match connect_with(addr, anonymous).await {
        Err(_) => true,
        Ok(stream) => {
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .unwrap();
            tokio::spawn(conn);
            let req = Request::get("/info")
                .header("host", "localhost")
                .body(Empty::<Bytes>::new())
                .unwrap();
            sender.send_request(req).await.is_err()
        }
    };
    assert!(refused, "a client without a certificate was served");

    let identified = client_config(&[b"http/1.1"], rustls::ALL_VERSIONS, true);
    let res = get_h1(connect_with(addr, identified).await.unwrap(), "/info").await;
    assert_eq!(res.status, StatusCode::OK);
}

#[tokio::test]
async fn sse_streams_over_tls() {
    let addr = start_tls(app(), tls()).await;
    let mut stream = connect(addr, &[b"http/1.1"]).await;
    stream
        .write_all(b"GET /events HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut buf = [0u8; 1024];
        while !String::from_utf8_lossy(&raw).contains("data: two") {
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0);
            raw.extend_from_slice(&buf[..n]);
        }
    })
    .await
    .unwrap();
    let text = String::from_utf8_lossy(&raw);
    assert!(text.contains("text/event-stream"));
    assert!(text.contains("data: one"));
}

#[tokio::test]
async fn websocket_works_over_tls() {
    let addr = start_tls(app(), tls()).await;
    let stream = connect(addr, &[b"http/1.1"]).await;
    let (mut socket, res) = tokio_tungstenite::client_async("wss://localhost/ws", stream)
        .await
        .unwrap();
    assert_eq!(res.status(), 101);
    socket
        .send(tokio_tungstenite::tungstenite::Message::Text("hi".into()))
        .await
        .unwrap();
    let reply = socket.next().await.unwrap().unwrap();
    assert_eq!(reply.into_text().unwrap().as_str(), "echo: hi");
}

#[tokio::test]
async fn https_redirect_keeps_path_and_checks_the_host() {
    let mut app = App::https_redirect(8443);
    let req = |host: &str, path: &str| {
        Request::get(path)
            .header("host", host)
            .body(Empty::<Bytes>::new())
            .unwrap()
    };
    let res = app
        .test(req("example.com:8080", "/a/b?x=1&y=2"))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::PERMANENT_REDIRECT);
    assert_eq!(
        res.headers()["location"],
        "https://example.com:8443/a/b?x=1&y=2"
    );
    let res = app.test(req("[::1]", "//evil.com/x")).await.unwrap();
    assert_eq!(res.headers()["location"], "https://[::1]:8443/evil.com/x");
    for bad in ["evil.com@good.com", "good.com:x", "a b"] {
        let res = app.test(req(bad, "/")).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{bad}");
        assert!(!res.headers().contains_key("location"));
    }

    let mut app = App::https_redirect(443);
    let res = app.test(req("example.com", "/")).await.unwrap();
    assert_eq!(res.headers()["location"], "https://example.com/");
}
