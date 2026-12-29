//! What a `sentinel::Connection` does with servers that are no Sentinel.
#![cfg(feature = "sentinel")]

#[cfg(feature = "tls")]
mod certificates;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use goichi::pubsub::{Config, Hub};
use goichi::session::Store as _;
use goichi_redis::sentinel::Connection;
use goichi_redis::{pubsub, session};
use redis::ConnectionAddr;
use redis::sentinel::{SentinelClientBuilder, SentinelServerType};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};

const SECRET: &str = "a-secret-password";
const SENTINEL: &[u8] = b"*2\r\n$8\r\nsentinel\r\n*1\r\n$5\r\nprobe\r\n";
#[cfg(feature = "tls")]
const MASTER: &[u8] = b"*3\r\n$6\r\nmaster\r\n:0\r\n*0\r\n";

/// Reads one command.
async fn command(r: &mut (impl AsyncBufRead + Unpin)) -> Option<Vec<Vec<u8>>> {
    async fn number(r: &mut (impl AsyncBufRead + Unpin)) -> Option<usize> {
        let mut line = String::new();
        r.read_line(&mut line).await.ok()?;
        line.get(1..)?.trim().parse().ok()
    }
    let mut args = Vec::new();
    for _ in 0..number(r).await? {
        let mut arg = vec![0; number(r).await? + 2];
        r.read_exact(&mut arg).await.ok()?;
        arg.truncate(arg.len() - 2);
        args.push(arg);
    }
    Some(args)
}

/// Lets every client log in and answers what it asks a Sentinel with `reply`,
/// or nothing at all when `reply` is empty.
async fn server(reply: Vec<u8>) -> (u16, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    tokio::spawn(async move {
        while let Ok((c, _)) = listener.accept().await {
            let (reply, count) = (reply.clone(), count.clone());
            tokio::spawn(answer(c, SENTINEL, reply, count, Arc::default()));
        }
    });
    (port, asked)
}

/// Talks to one client, and is over when it is. Says in `told` whether the client gave
/// its password away.
async fn answer(
    c: impl AsyncRead + AsyncWrite,
    role: &[u8],
    reply: Vec<u8>,
    count: Arc<AtomicUsize>,
    told: Arc<AtomicBool>,
) {
    let (r, mut w) = tokio::io::split(c);
    let mut r = BufReader::new(r);
    while let Some(args) = command(&mut r).await {
        if args.iter().any(|arg| arg == SECRET.as_bytes()) {
            told.store(true, Ordering::Relaxed);
        }
        let name = args.first().map(|name| name.to_ascii_lowercase());
        let answer: &[u8] = match name.as_deref() {
            _ if reply.is_empty() => continue,
            Some(b"sentinel") => {
                count.fetch_add(1, Ordering::Relaxed);
                &reply
            }
            Some(b"ping") => b"+PONG\r\n",
            Some(b"role") => role,
            _ => b"+OK\r\n",
        };
        if w.write_all(answer).await.is_err() {
            return;
        }
    }
}

fn connection(port: u16) -> Connection {
    let sentinels = [ConnectionAddr::Tcp("127.0.0.1".to_owned(), port)];
    Connection::new(
        SentinelClientBuilder::new(sentinels, "probe", SentinelServerType::Master)
            .unwrap()
            .set_client_to_sentinel_password(SECRET)
            .set_client_to_redis_password(SECRET)
            .build()
            .unwrap(),
    )
}

/// The answer of a Sentinel that names `ip` and `port` as the master.
fn names(ip: &str, port: &str) -> Vec<u8> {
    let fields = ["name", "probe", "ip", ip, "port", port, "flags", "master"];
    let mut out = format!("*1\r\n*{}\r\n", fields.len());
    for f in fields {
        out += &format!("${}\r\n{f}\r\n", f.len());
    }
    out.into_bytes()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_is_no_sentinel_is_an_error_in_time() {
    let replies: Vec<(&str, Vec<u8>)> = vec![
        ("silent", Vec::new()),
        ("no protocol", b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec()),
        ("nil", b"$-1\r\n".to_vec()),
        ("ok", b"+OK\r\n".to_vec()),
        ("huge length", b"$2147483647\r\nabc".to_vec()),
        ("huge array", b"*2147483647\r\n".to_vec()),
        ("deep nesting", b"*1\r\n".repeat(5000)),
        ("no address", names("", "")),
        ("a line in the host", names("127.0.0.1\r\nA: B", "80")),
        ("a port too large", names("127.0.0.1", "99999")),
        ("a closed port", names("127.0.0.1", "1")),
    ];
    let mut all = Vec::new();
    for (name, reply) in replies {
        all.push(tokio::spawn(async move {
            let (port, _) = server(reply).await;
            let conn = connection(port);
            assert!(!format!("{conn:?}").contains(SECRET));
            let hub = Hub::new(Config {
                broker: Some(Arc::new(pubsub::Broker::sentinel(conn.clone()))),
                on_error: Some(Arc::new(move |err| {
                    assert!(!format!("{err} {err:?}").contains(SECRET), "{name}");
                })),
                ..Config::default()
            });
            let start = Instant::now();
            let err = session::Store::new(conn)
                .set("s".to_owned(), Bytes::from("x"), Duration::from_secs(60))
                .await
                .expect_err(name);
            assert!(
                !format!("{err} {err:?}").contains(SECRET),
                "{name}: the password is in the error"
            );
            assert!(
                start.elapsed() < Duration::from_secs(8),
                "{name}: took {:?}",
                start.elapsed()
            );
            eprintln!("{name:<20} {:?} {err}", start.elapsed());
            drop(hub);
        }));
    }
    for one in all {
        one.await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn requests_do_not_flood_the_sentinels_while_redis_is_away() {
    let (port, asked) = server(names("127.0.0.1", "1")).await;
    let conn = connection(port);
    let until = Instant::now() + Duration::from_secs(3);
    let mut all = Vec::new();
    for _ in 0..200 {
        let store = session::Store::new(conn.clone());
        all.push(tokio::spawn(async move {
            let mut calls = 0;
            while Instant::now() < until {
                let set = store.set("s".to_owned(), Bytes::from("x"), Duration::from_secs(60));
                assert!(set.await.is_err());
                calls += 1;
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            calls
        }));
    }
    let mut calls = 0;
    for one in all {
        calls += one.await.unwrap();
    }
    let asked = asked.load(Ordering::Relaxed);
    eprintln!("{calls} commands, {asked} questions to the Sentinel");
    assert!(
        (1..=100).contains(&asked),
        "{asked} questions for {calls} commands"
    );
}

/// Over TLS a server that cannot show the right certificate gets no password, whether it
/// stands where a Sentinel should be or where a Sentinel says that the master is.
#[cfg(feature = "tls")]
#[tokio::test(flavor = "multi_thread")]
async fn an_impostor_gets_no_password() {
    use certificates::{Issued, trust};
    use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    use tokio_rustls::{
        TlsAcceptor,
        rustls::{ServerConfig, crypto::aws_lc_rs},
    };

    struct Server {
        port: u16,
        came: Arc<AtomicUsize>,
        told: Arc<AtomicBool>,
    }
    /// Without a `node` the server does not speak TLS. With a `master` it is a Sentinel.
    async fn server(node: Option<&Issued>, master: Option<u16>) -> Server {
        let tls = node.map(|node| {
            let cert = CertificateDer::from_pem_slice(node.cert.as_bytes()).unwrap();
            let key = PrivateKeyDer::from_pem_slice(node.key.as_bytes()).unwrap();
            let config =
                ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_no_client_auth();
            TlsAcceptor::from(Arc::new(config.with_single_cert(vec![cert], key).unwrap()))
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let reply = names("127.0.0.1", &master.unwrap_or_default().to_string());
        let role = if master.is_some() { SENTINEL } else { MASTER };
        let (came, told) = (Arc::<AtomicUsize>::default(), Arc::<AtomicBool>::default());
        let (all, heard) = (came.clone(), told.clone());
        tokio::spawn(async move {
            while let Ok((c, _)) = listener.accept().await {
                all.fetch_add(1, Ordering::Relaxed);
                let (tls, reply, heard) = (tls.clone(), reply.clone(), heard.clone());
                tokio::spawn(async move {
                    match tls {
                        None => answer(c, role, reply, Arc::default(), heard).await,
                        Some(tls) => {
                            if let Ok(c) = tls.accept(c).await {
                                answer(c, role, reply, Arc::default(), heard).await;
                            }
                        }
                    }
                });
            }
        });
        Server { port, came, told }
    }

    let (right, other) = (Issued::new(), Issued::new());
    for (shows, node) in [
        ("right", Some(&right)),
        ("other", Some(&other)),
        ("none", None),
    ] {
        for is_master in [false, true] {
            let (at_master, at_sentinel) = if is_master {
                (node, Some(&right))
            } else {
                (Some(&right), node)
            };
            let master = server(at_master, None).await;
            let sentinel = server(at_sentinel, Some(master.port)).await;
            let impostor = if is_master { &master } else { &sentinel };
            let client = SentinelClientBuilder::new(
                [ConnectionAddr::TcpTls {
                    host: "127.0.0.1".to_owned(),
                    port: sentinel.port,
                    insecure: false,
                    tls_params: None,
                }],
                "probe",
                SentinelServerType::Master,
            )
            .unwrap()
            .set_client_to_sentinel_password(if is_master { "another" } else { SECRET })
            .set_client_to_sentinel_certificates(trust(&right.ca))
            .set_client_to_redis_password(SECRET)
            .set_client_to_redis_tls_mode(redis::TlsMode::Secure)
            .set_client_to_redis_certificates(trust(&right.ca))
            .build()
            .unwrap();
            let set = session::Store::new(Connection::new(client))
                .set("s".to_owned(), Bytes::from("x"), Duration::from_secs(60))
                .await;
            let case = format!("certificate {shows}, as the master {is_master}: {set:?}");
            assert!(impostor.came.load(Ordering::Relaxed) > 0, "{case}");
            let told = impostor.told.load(Ordering::Relaxed);
            assert_eq!(told, shows == "right", "{case}");
            assert_eq!(set.is_ok(), shows == "right", "{case}");
            assert!(!case.contains(SECRET));
        }
    }
}
