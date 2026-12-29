//! What a `sentinel::Connection` does with servers that are no Sentinel.
#![cfg(feature = "sentinel")]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use goichi::pubsub::{Config, Hub};
use goichi::session::Store as _;
use goichi_redis::sentinel::Connection;
use goichi_redis::{pubsub, session};
use redis::ConnectionAddr;
use redis::sentinel::{SentinelClientBuilder, SentinelServerType};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::OwnedReadHalf;

const SECRET: &str = "a-secret-password";

/// Reads one command and returns its name.
async fn command(r: &mut BufReader<OwnedReadHalf>) -> Option<String> {
    async fn number(r: &mut BufReader<OwnedReadHalf>) -> Option<usize> {
        let mut line = String::new();
        r.read_line(&mut line).await.ok()?;
        line.get(1..)?.trim().parse().ok()
    }
    let mut name = None;
    for _ in 0..number(r).await? {
        let mut arg = vec![0; number(r).await? + 2];
        r.read_exact(&mut arg).await.ok()?;
        name.get_or_insert_with(|| {
            String::from_utf8_lossy(&arg)
                .trim_end()
                .to_ascii_lowercase()
        });
    }
    name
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
            tokio::spawn(async move {
                let (r, mut w) = c.into_split();
                let mut r = BufReader::new(r);
                while let Some(name) = command(&mut r).await {
                    let answer: &[u8] = match name.as_str() {
                        _ if reply.is_empty() => continue,
                        "sentinel" => {
                            count.fetch_add(1, Ordering::Relaxed);
                            &reply
                        }
                        "ping" => b"+PONG\r\n",
                        "role" => b"*2\r\n$8\r\nsentinel\r\n*1\r\n$5\r\nprobe\r\n",
                        _ => b"+OK\r\n",
                    };
                    if w.write_all(answer).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (port, asked)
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
