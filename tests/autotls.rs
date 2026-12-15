use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use goichi::autotls::AutoTls;
use goichi::{App, Context};
use http_body_util::Full;
use hyper_util::rt::TokioIo;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair, SanType};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const PEBBLE: &str = "127.0.0.1:14100";
const PEBBLE_MANAGEMENT_PORT: u16 = 15100;
const DNS: &str = "127.0.0.1:18053";
const TLS_PORT: u16 = 15301;
const HTTP_PORT: u16 = 15302;

struct TestCa {
    ca_pem: String,
    cert_pem: String,
    key_pem: String,
}

fn test_ca() -> TestCa {
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.distinguished_name
        .push(DnType::CommonName, "goichi autotls test CA");
    let ca = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
    let mut leaf = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    leaf.subject_alt_names
        .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
    let key = KeyPair::generate().unwrap();
    let cert = leaf.signed_by(&key, &ca).unwrap();
    TestCa {
        ca_pem: ca.pem(),
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
    }
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("goichi-autotls-it-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn client_config(roots_pem: &[u8]) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(roots_pem) {
        roots.add(cert.unwrap()).unwrap();
    }
    rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth()
}

async fn https_get(port: u16, name: &str, roots_pem: &[u8], path: &str) -> std::io::Result<String> {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
    let server_name = ServerName::try_from(name.to_owned()).unwrap();
    let mut tls = TlsConnector::from(Arc::new(client_config(roots_pem)))
        .connect(server_name, tcp)
        .await?;
    tls.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await?;
    let mut out = Vec::new();
    let _ = tls.read_to_end(&mut out).await;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// An ACME directory that answers every request with `status`, counting them.
async fn fake_ca(ca: &TestCa, status: u16) -> (String, Arc<AtomicUsize>) {
    let chain = vec![CertificateDer::from_pem_slice(ca.cert_pem.as_bytes()).unwrap()];
    let key = PrivateKeyDer::from_pem_slice(ca.key_pem.as_bytes()).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(chain, key)
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let counter = counter.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let service = hyper::service::service_fn(move |_req| {
                    counter.fetch_add(1, Ordering::SeqCst);
                    let mut reply = http::Response::new(Full::new(Bytes::from_static(
                        br#"{"type":"urn:ietf:params:acme:error:malformed","detail":"down"}"#,
                    )));
                    *reply.status_mut() = http::StatusCode::from_u16(status).unwrap();
                    reply.headers_mut().insert(
                        http::header::CONTENT_TYPE,
                        "application/problem+json".parse().unwrap(),
                    );
                    async move { Ok::<_, Infallible>(reply) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    (format!("https://127.0.0.1:{port}/dir"), hits)
}

#[tokio::test]
async fn failing_ca_is_asked_once_then_left_alone() {
    let ca = test_ca();
    let (directory, hits) = fake_ca(&ca, 400).await;
    let dir = temp_dir("failing");
    let certs = AutoTls::builder(["app.goichi.test"])
        .cache_dir(&dir)
        .accept_tos(true)
        .directory_url(&directory)
        .ca_pem(ca.ca_pem.as_bytes())
        .build()
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(App::new().serve_tls(listener, certs.tls_config()));

    let started = Instant::now();
    let err = tokio::time::timeout(Duration::from_secs(30), certs.obtain())
        .await
        .expect("obtain must give up on a CA that refuses")
        .expect_err("obtain must report the failed request");
    assert!(err.to_string().contains("app.goichi.test"), "{err}");
    assert!(started.elapsed() < Duration::from_secs(10));
    let first = hits.load(Ordering::SeqCst);
    assert!(first >= 1, "the CA must have been asked");

    for _ in 0..10 {
        assert!(
            https_get(port, "app.goichi.test", ca.ca_pem.as_bytes(), "/")
                .await
                .is_err(),
            "no handshake may succeed without a certificate"
        );
        assert!(
            https_get(port, "other.goichi.test", ca.ca_pem.as_bytes(), "/")
                .await
                .is_err()
        );
    }
    assert!(certs.obtain().await.is_err());
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        first,
        "a name whose request just failed must not be sent to the CA again before its backoff ends"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn refuses_an_http_directory() {
    let dir = temp_dir("http-directory");
    let err = AutoTls::builder(["app.goichi.test"])
        .cache_dir(&dir)
        .accept_tos(true)
        .directory_url("http://127.0.0.1:1/dir")
        .build()
        .unwrap_err();
    assert!(err.to_string().contains("https"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

struct Pebble {
    children: Vec<Child>,
    ca: TestCa,
    log: PathBuf,
}

impl Drop for Pebble {
    fn drop(&mut self) {
        for child in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Pebble {
    fn start(dir: &Path) -> Option<Self> {
        let bin = PathBuf::from(std::env::var_os("GOICHI_PEBBLE_DIR")?);
        let exe = |name: &str| bin.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
        let ca = test_ca();
        let cert = dir.join("pebble-cert.pem");
        let key = dir.join("pebble-key.pem");
        std::fs::write(&cert, &ca.cert_pem).unwrap();
        std::fs::write(&key, &ca.key_pem).unwrap();
        let config = dir.join("pebble.json");
        let json = serde_json::json!({"pebble": {
            "listenAddress": PEBBLE,
            "managementListenAddress": format!("127.0.0.1:{PEBBLE_MANAGEMENT_PORT}"),
            "certificate": cert,
            "privateKey": key,
            "httpPort": HTTP_PORT,
            "tlsPort": TLS_PORT,
            "ocspResponderURL": "",
            "externalAccountBindingRequired": false,
        }});
        std::fs::write(&config, json.to_string()).unwrap();
        let log = dir.join("pebble.log");
        let dns = Command::new(exe("pebble-challtestsrv"))
            .args([
                "-dnsserver",
                DNS,
                "-defaultIPv4",
                "127.0.0.1",
                "-defaultIPv6",
                "",
                "-http01",
                "",
                "-https01",
                "",
                "-tlsalpn01",
                "",
                "-doh",
                "",
                "-management",
                "127.0.0.1:18055",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("pebble-challtestsrv in GOICHI_PEBBLE_DIR");
        let pebble = Command::new(exe("pebble"))
            .arg("-config")
            .arg(&config)
            .args(["-dnsserver", DNS])
            .env("PEBBLE_VA_NOSLEEP", "1")
            .env("PEBBLE_WFE_NONCEREJECT", "0")
            .env("PEBBLE_AUTHZREUSE", "0")
            .stdout(std::fs::File::create(&log).unwrap())
            .stderr(Stdio::null())
            .spawn()
            .expect("pebble in GOICHI_PEBBLE_DIR");
        let pebble = Pebble {
            children: vec![dns, pebble],
            ca,
            log,
        };
        let deadline = Instant::now() + Duration::from_secs(15);
        while std::net::TcpStream::connect(PEBBLE).is_err() {
            assert!(Instant::now() < deadline, "pebble did not start");
            std::thread::sleep(Duration::from_millis(100));
        }
        Some(pebble)
    }

    fn directory(&self) -> String {
        format!("https://{PEBBLE}/dir")
    }

    async fn root(&self) -> String {
        let reply = https_get(
            PEBBLE_MANAGEMENT_PORT,
            "127.0.0.1",
            self.ca.ca_pem.as_bytes(),
            "/roots/0",
        )
        .await
        .unwrap();
        reply.split_once("\r\n\r\n").unwrap().1.to_owned()
    }

    fn log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }
}

fn hello_app() -> App {
    let mut app = App::new();
    app.get("/", |c: Context| async move { c.text("hello over acme") });
    app
}

#[tokio::test]
async fn tls_alpn_01_and_http_01_against_pebble() {
    let dir = temp_dir("pebble");
    let Some(pebble) = Pebble::start(&dir) else {
        eprintln!("skipped: set GOICHI_PEBBLE_DIR to a folder with pebble and pebble-challtestsrv");
        return;
    };

    let cache = dir.join("cache");
    let certs = AutoTls::builder(["app.goichi.test"])
        .cache_dir(&cache)
        .accept_tos(true)
        .email("ops@goichi.test")
        .directory_url(&pebble.directory())
        .ca_pem(pebble.ca.ca_pem.as_bytes())
        .build()
        .unwrap();
    let listener = TcpListener::bind(("127.0.0.1", TLS_PORT)).await.unwrap();
    let server = tokio::spawn(hello_app().serve_tls(listener, certs.tls_config()));
    let result = tokio::time::timeout(Duration::from_secs(60), certs.obtain()).await;
    assert!(
        matches!(result, Ok(Ok(()))),
        "TLS-ALPN-01 must get a certificate: {result:?}\n{}",
        pebble.log()
    );
    let root = pebble.root().await;
    let reply = https_get(TLS_PORT, "app.goichi.test", root.as_bytes(), "/")
        .await
        .unwrap();
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert!(reply.ends_with("hello over acme"), "{reply}");
    assert!(
        https_get(TLS_PORT, "APP.goichi.test", root.as_bytes(), "/")
            .await
            .is_ok(),
        "letter case must not matter"
    );
    assert!(
        https_get(TLS_PORT, "other.goichi.test", root.as_bytes(), "/")
            .await
            .is_err(),
        "an unlisted name gets no certificate"
    );
    assert!(cache.join("app.goichi.test.pem").exists());
    server.abort();

    let restarted = AutoTls::builder(["app.goichi.test"])
        .cache_dir(&cache)
        .accept_tos(true)
        .directory_url("https://127.0.0.1:1/dir")
        .build()
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(hello_app().serve_tls(listener, restarted.tls_config()));
    tokio::time::timeout(Duration::from_secs(5), restarted.obtain())
        .await
        .expect("a cached certificate must be served without the CA")
        .unwrap();
    let reply = https_get(port, "app.goichi.test", root.as_bytes(), "/")
        .await
        .unwrap();
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    server.abort();

    let web = AutoTls::builder(["web.goichi.test"])
        .cache_dir(&cache)
        .accept_tos(true)
        .directory_url(&pebble.directory())
        .ca_pem(pebble.ca.ca_pem.as_bytes())
        .build()
        .unwrap();
    let http = TcpListener::bind(("127.0.0.1", HTTP_PORT)).await.unwrap();
    let port80 = web.clone();
    let http_server = tokio::spawn(async move { port80.serve_http(http).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let result = tokio::time::timeout(Duration::from_secs(60), web.obtain()).await;
    assert!(
        matches!(result, Ok(Ok(()))),
        "HTTP-01 must get a certificate: {result:?}\n{}",
        pebble.log()
    );
    assert!(cache.join("web.goichi.test.pem").exists());
    http_server.abort();

    drop(pebble);
    let _ = std::fs::remove_dir_all(&dir);
}
