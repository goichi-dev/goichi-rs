//! Real failovers: each test starts a master, two replicas and three Sentinels
//! from the `redis-server` program that `GOICHI_REDIS_SERVER` names.
#![cfg(feature = "sentinel")]

use std::collections::HashMap;
use std::fs::File;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use goichi::middleware::{CacheStore, IdempotencyStore, RateLimitStore, Reserved};
use goichi::pubsub::{Config, Hub, Subscription};
use goichi::session::Store as _;
use goichi_redis::sentinel::Connection;
use goichi_redis::{cache, idempotency, pubsub, ratelimit, session};
use redis::ConnectionAddr;
use redis::aio::MultiplexedConnection;
use redis::sentinel::{SentinelClientBuilder, SentinelServerType};
use tokio::time::sleep;

const REDIS_PASSWORD: &str = "redis-secret";
const SENTINEL_PASSWORD: &str = "sentinel-secret";
const RECOVERY: Duration = Duration::from_secs(20);
const HOUR: Duration = Duration::from_secs(3600);

struct Cluster {
    dir: PathBuf,
    program: String,
    nodes: HashMap<u16, Child>,
    redis: Vec<u16>,
    sentinels: Vec<u16>,
}

impl Drop for Cluster {
    fn drop(&mut self) {
        for child in self.nodes.values_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn connect(port: u16, password: &str) -> redis::RedisResult<MultiplexedConnection> {
    redis::Client::open(format!("redis://:{password}@127.0.0.1:{port}/"))?
        .get_multiplexed_async_connection()
        .await
}

async fn ask<T: redis::FromRedisValue>(
    port: u16,
    password: &str,
    cmd: &[&str],
) -> redis::RedisResult<T> {
    let mut conn = connect(port, password).await?;
    redis::cmd(cmd[0])
        .arg(&cmd[1..])
        .query_async(&mut conn)
        .await
}

async fn wait_for<F: Future<Output = bool>>(what: &str, mut done: impl FnMut() -> F) {
    let start = Instant::now();
    while !done().await {
        assert!(start.elapsed() < 2 * RECOVERY, "waited too long for {what}");
        sleep(Duration::from_millis(50)).await;
    }
}

impl Cluster {
    async fn start() -> Option<Self> {
        let Ok(program) = std::env::var("GOICHI_REDIS_SERVER") else {
            eprintln!("skipped: set GOICHI_REDIS_SERVER to run the Sentinel tests");
            return None;
        };
        let mut id = [0u8; 8];
        getrandom::fill(&mut id).unwrap();
        let name = id.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let mut c = Self {
            dir: std::env::temp_dir().join(format!("goichi-sentinel-{name}")),
            program,
            nodes: HashMap::new(),
            redis: Vec::new(),
            sentinels: Vec::new(),
        };
        for i in 0..3 {
            let port = free_port();
            let mut args = vec![
                "--port".to_owned(),
                port.to_string(),
                "--bind".to_owned(),
                "127.0.0.1".to_owned(),
                "--save".to_owned(),
                String::new(),
                "--requirepass".to_owned(),
                REDIS_PASSWORD.to_owned(),
                "--masterauth".to_owned(),
                REDIS_PASSWORD.to_owned(),
                "--repl-diskless-sync-delay".to_owned(),
                "0".to_owned(),
            ];
            if i > 0 {
                args.extend([
                    "--replicaof".to_owned(),
                    "127.0.0.1".to_owned(),
                    c.redis[0].to_string(),
                ]);
            }
            c.run(port, &args).await;
            c.redis.push(port);
        }
        let master = c.redis[0];
        for _ in 0..3 {
            let port = free_port();
            std::fs::create_dir_all(c.dir.join(port.to_string())).unwrap();
            std::fs::write(
                c.dir.join(port.to_string()).join("sentinel.conf"),
                format!(
                    "port {port}\nbind 127.0.0.1\nrequirepass {SENTINEL_PASSWORD}\n\
                     sentinel sentinel-pass {SENTINEL_PASSWORD}\n\
                     sentinel monitor probe 127.0.0.1 {master} 2\n\
                     sentinel auth-pass probe {REDIS_PASSWORD}\n\
                     sentinel down-after-milliseconds probe 1000\n\
                     sentinel failover-timeout probe 6000\n"
                ),
            )
            .unwrap();
            c.run(port, &["sentinel.conf".to_owned(), "--sentinel".to_owned()])
                .await;
            c.sentinels.push(port);
        }
        wait_for("the replicas and Sentinels to find each other", || async {
            for &port in &c.sentinels {
                let info: HashMap<String, String> =
                    match ask(port, SENTINEL_PASSWORD, &["SENTINEL", "MASTER", "probe"]).await {
                        Ok(info) => info,
                        Err(_) => return false,
                    };
                if info["num-other-sentinels"] != "2"
                    || info["num-slaves"] != "2"
                    || info["flags"] != "master"
                {
                    return false;
                }
            }
            true
        })
        .await;
        c.synced(master).await;
        Some(c)
    }

    async fn run(&mut self, port: u16, args: &[String]) {
        let dir = self.dir.join(port.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        let log = File::create(self.dir.join(format!("{port}.log"))).unwrap();
        let child = Command::new(&self.program)
            .args(args)
            .current_dir(dir)
            .stdin(Stdio::null())
            .stderr(log.try_clone().unwrap())
            .stdout(log)
            .spawn()
            .unwrap();
        self.nodes.insert(port, child);
        wait_for("a server to listen", || async {
            tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_ok()
        })
        .await;
    }

    fn kill(&mut self, port: u16) {
        let mut child = self.nodes.remove(&port).unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
    }

    async fn failover(&self) {
        wait_for("a Sentinel to take the failover", || async {
            ask::<()>(
                self.sentinels[0],
                SENTINEL_PASSWORD,
                &["SENTINEL", "FAILOVER", "probe"],
            )
            .await
            .is_ok()
        })
        .await;
    }

    /// What most Sentinels say.
    async fn master(&self) -> Option<u16> {
        let mut votes = HashMap::new();
        for &port in &self.sentinels {
            let cmd = ["SENTINEL", "GET-MASTER-ADDR-BY-NAME", "probe"];
            if let Ok((_, at)) = ask::<(String, u16)>(port, SENTINEL_PASSWORD, &cmd).await {
                let n = votes.entry(at).or_insert(0);
                *n += 1;
                if *n == 2 {
                    return Some(at);
                }
            }
        }
        None
    }

    async fn synced(&self, master: u16) {
        wait_for("the replicas to catch up", || async {
            let Ok(mut conn) = connect(master, REDIS_PASSWORD).await else {
                return false;
            };
            let copies: redis::RedisResult<(String, i64)> = redis::pipe()
                .cmd("SET")
                .arg("probe-sync")
                .arg(1)
                .cmd("WAIT")
                .arg(2)
                .arg(300)
                .query_async(&mut conn)
                .await;
            matches!(copies, Ok((_, 2)))
        })
        .await;
    }

    fn connection(&self) -> Connection {
        let sentinels = self
            .sentinels
            .iter()
            .map(|&port| ConnectionAddr::Tcp("127.0.0.1".to_owned(), port));
        Connection::new(
            SentinelClientBuilder::new(sentinels, "probe", SentinelServerType::Master)
                .unwrap()
                .set_client_to_sentinel_password(SENTINEL_PASSWORD)
                .set_client_to_redis_password(REDIS_PASSWORD)
                .build()
                .unwrap(),
        )
    }
}

fn hub(conn: Connection) -> Hub {
    Hub::new(Config {
        broker: Some(Arc::new(pubsub::Broker::sentinel(conn))),
        on_error: Some(Arc::new(|err| eprintln!("hub: {err}"))),
        ..Config::default()
    })
}

async fn arrives(from: &Hub, to: &mut Subscription, text: &str, wait: Duration) -> bool {
    if from.publish("room", text.to_owned()).await.is_err() {
        return false;
    }
    let until = tokio::time::Instant::now() + wait;
    while let Ok(Some(m)) = tokio::time::timeout_at(until, to.recv()).await {
        if m.data == text.as_bytes() {
            return true;
        }
    }
    false
}

async fn carries(from: &Hub, to: &mut Subscription) {
    let start = Instant::now();
    let mut n = 0;
    while !arrives(
        from,
        to,
        &format!("{:?} {n}", start),
        Duration::from_millis(300),
    )
    .await
    {
        n += 1;
        assert!(start.elapsed() < RECOVERY, "no message arrived");
        sleep(Duration::from_millis(50)).await;
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum How {
    Killed,
    Asked,
    #[cfg(unix)]
    Frozen,
}

async fn follows(how: How) {
    let Some(mut c) = Cluster::start().await else {
        return;
    };
    let conn = c.connection();
    let sessions = session::Store::new(conn.clone());
    let limits = ratelimit::Store::new(conn.clone());
    let pages = cache::Store::new(conn.clone());
    let idem = idempotency::Store::new(conn.clone());
    let (a, b) = (hub(conn.clone()), hub(c.connection()));
    let (mut on_a, mut on_b) = (
        a.subscribe(["room"]).unwrap(),
        b.subscribe(["room"]).unwrap(),
    );
    carries(&a, &mut on_b).await;
    carries(&b, &mut on_a).await;

    let key = |s: &str| s.to_owned();
    sessions
        .set(key("s"), Bytes::from("alice"), HOUR)
        .await
        .unwrap();
    pages
        .set(key("page"), Bytes::from("cached"), HOUR)
        .await
        .unwrap();
    let held = idem.reserve(key("paid"), key("t1"), HOUR).await.unwrap();
    assert!(matches!(held, Reserved::Held));
    idem.save(key("paid"), key("t1"), Bytes::from("answer"), HOUR)
        .await
        .unwrap();
    idem.reserve(key("running"), key("t2"), HOUR).await.unwrap();
    for _ in 0..3 {
        limits.add(key("api:1.2.3.4"), HOUR).await.unwrap();
    }

    let old = c.redis[0];
    c.synced(old).await;
    let start = Instant::now();
    match how {
        How::Killed => c.kill(old),
        How::Asked => c.failover().await,
        // A machine that is gone answers nothing, not even that a port is closed.
        #[cfg(unix)]
        How::Frozen => {
            for port in [old, c.sentinels.remove(0)] {
                let pid = c.nodes[&port].id().to_string();
                let stop = Command::new("kill").args(["-STOP", &pid]).status();
                assert!(stop.unwrap().success());
            }
        }
    }
    let mut failed = 0;
    loop {
        let begun = Instant::now();
        match sessions.update(key("s"), Bytes::from("bob"), HOUR).await {
            Ok(_) if c.master().await.is_some_and(|at| at != old) => break,
            Ok(_) => {}
            Err(err) => {
                failed += 1;
                assert!(
                    start.elapsed() < RECOVERY,
                    "the store did not come back: {err}"
                );
            }
        }
        assert!(
            begun.elapsed() < Duration::from_secs(4),
            "a command took {:?}",
            begun.elapsed()
        );
        sleep(Duration::from_millis(20)).await;
    }
    eprintln!(
        "{how:?}: writes work after {:?}, {failed} failed",
        start.elapsed()
    );

    let now = c.master().await.unwrap();
    let raw: String = ask(now, REDIS_PASSWORD, &["GET", "session:s"])
        .await
        .unwrap();
    assert_eq!(raw, "bob");
    assert_eq!(pages.get(key("page")).await.unwrap().unwrap(), "cached");
    let answer = idem.reserve(key("paid"), key("t3"), HOUR).await.unwrap();
    assert!(matches!(answer, Reserved::Answer(b) if b == "answer"));
    let busy = idem.reserve(key("running"), key("t4"), HOUR).await.unwrap();
    assert!(matches!(busy, Reserved::Busy));
    assert_eq!(limits.add(key("api:1.2.3.4"), HOUR).await.unwrap().0, 4);
    carries(&a, &mut on_b).await;
    carries(&b, &mut on_a).await;
    eprintln!(
        "{how:?}: messages pass both ways after {:?}",
        start.elapsed()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn stores_and_broker_follow_a_killed_master() {
    follows(How::Killed).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn stores_and_broker_follow_a_failover_that_was_asked_for() {
    follows(How::Asked).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn stores_and_broker_follow_when_a_machine_freezes() {
    follows(How::Frozen).await;
}

/// An old master that no Sentinel can reach goes on as a master. Neither the
/// stores nor a subscription may stay with it.
#[tokio::test(flavor = "multi_thread")]
async fn an_old_master_that_stays_master_is_left() {
    let Some(c) = Cluster::start().await else {
        return;
    };
    let old = c.redis[0];
    let deny = ["ACL", "SETUSER", "default", "-replicaof", "-slaveof"];
    ask::<()>(old, REDIS_PASSWORD, &deny).await.unwrap();
    let sessions = session::Store::new(c.connection());
    sessions
        .set("s".to_owned(), Bytes::from("x"), HOUR)
        .await
        .unwrap();
    let (a, b) = (hub(c.connection()), hub(c.connection()));
    let mut on_b = b.subscribe(["room"]).unwrap();
    carries(&a, &mut on_b).await;
    c.synced(old).await;
    c.failover().await;
    wait_for("the Sentinels to name another master", || async {
        c.master().await.is_some_and(|at| at != old)
    })
    .await;
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(8) {
        sessions
            .set("s".to_owned(), Bytes::from("x"), HOUR)
            .await
            .unwrap();
        sleep(Duration::from_millis(50)).await;
    }

    let role: Vec<redis::Value> = ask(old, REDIS_PASSWORD, &["ROLE"]).await.unwrap();
    assert_eq!(
        role[0],
        redis::Value::BulkString(b"master".to_vec()),
        "the test needs an old master that stays one"
    );
    sessions
        .set("new".to_owned(), Bytes::from("x"), HOUR)
        .await
        .unwrap();
    let left: i64 = ask(old, REDIS_PASSWORD, &["EXISTS", "session:new"])
        .await
        .unwrap();
    assert_eq!(left, 0, "a write went to the old master");
    assert!(
        arrives(&a, &mut on_b, "now", Duration::from_secs(2)).await,
        "a subscription is still at the old master"
    );
}

/// Callers who give up, and a runtime that ends, must not leave the connection
/// unusable for the next one.
#[test]
fn a_connection_outlives_the_runtime_that_was_connecting() {
    let runtime = || tokio::runtime::Runtime::new().unwrap();
    let main = runtime();
    let Some(c) = main.block_on(Cluster::start()) else {
        return;
    };
    let store = session::Store::new(c.connection());
    let set = |ttl| store.set("s".to_owned(), Bytes::from("x"), ttl);
    for micros in [0, 300, 3000] {
        let short = runtime();
        let _ = short.block_on(async {
            tokio::time::timeout(Duration::from_micros(micros), set(HOUR)).await
        });
        short.shutdown_background();
    }
    main.block_on(async {
        let start = Instant::now();
        while let Err(err) = set(HOUR).await {
            assert!(start.elapsed() < Duration::from_secs(3), "{err}");
            sleep(Duration::from_millis(50)).await;
        }
    });
}
