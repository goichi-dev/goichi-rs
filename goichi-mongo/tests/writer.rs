//! Real failovers: each test starts a replica set of three from the `mongod` program that
//! `GOICHI_MONGO_SERVER` names.

use std::collections::HashMap;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use goichi::http::Request;
use goichi::middleware::{RejectedRecords, RequestLog, RequestLogWriter, RequestRecord};
use goichi::{App, Body, BoxError, BoxFuture, Context};
use goichi_mongo::Writer;
use goichi_mongo::mongodb::bson::{Bson, Document, doc};
use goichi_mongo::mongodb::error::Error;
use goichi_mongo::mongodb::options::{ClientOptions, IndexOptions};
use goichi_mongo::mongodb::{Client, Collection, IndexModel};
use tokio::time::sleep;

const RECOVERY: Duration = Duration::from_secs(40);

/// A port below the range the system takes the ports of outgoing connections from. One from there
/// can be gone before the server of a test listens on it.
fn free_port() -> u16 {
    static PORTS: AtomicU32 = AtomicU32::new(0);
    let first = std::process::id().wrapping_mul(50);
    (0..5000)
        .map(|_| first.wrapping_add(PORTS.fetch_add(1, Relaxed)) % 10_000 + 20_000)
        .map(|port| u16::try_from(port).unwrap())
        .find(|port| TcpListener::bind(("127.0.0.1", *port)).is_ok())
        .expect("no free port")
}

struct ReplicaSet {
    dir: PathBuf,
    nodes: HashMap<u16, Child>,
}

impl Drop for ReplicaSet {
    fn drop(&mut self) {
        for child in self.nodes.values_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl ReplicaSet {
    async fn start(name: &str) -> Option<Self> {
        let Ok(program) = std::env::var("GOICHI_MONGO_SERVER") else {
            eprintln!("skipped: set GOICHI_MONGO_SERVER to run the MongoDB tests");
            return None;
        };
        let id = format!("goichi-mongo-{}-{name}", std::process::id());
        let mut set = Self {
            dir: std::env::temp_dir().join(id),
            nodes: HashMap::new(),
        };
        let ports = [(); 3].map(|()| free_port());
        for port in ports {
            let data = set.dir.join(port.to_string());
            std::fs::create_dir_all(&data).unwrap();
            // Without the two timeouts a secondary reads for up to a minute from a primary that hangs,
            // and no write reaches a majority until it asks the new one.
            let child = Command::new(&program)
                .args(["--setParameter", "oplogNetworkTimeoutBufferSeconds=1"])
                .args(["--setParameter", "oplogInitialFindMaxSeconds=2"])
                .args(["--replSet", "probe", "--bind_ip", "127.0.0.1"])
                .args(["--port", &port.to_string(), "--oplogSize", "64"])
                .args(["--wiredTigerCacheSizeGB", "0.25", "--dbpath"])
                .arg(&data)
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            set.nodes.insert(port, child);
        }
        let members: Vec<_> = (0..)
            .zip(ports)
            .map(|(i, port)| doc! { "_id": i, "host": format!("127.0.0.1:{port}") })
            .collect();
        set.command(
            ports[0],
            doc! { "replSetInitiate": {
                "_id": "probe",
                "members": members,
                "settings": { "electionTimeoutMillis": 2500, "heartbeatTimeoutSecs": 1 },
            } },
        )
        .await;
        // A member that still copies the data of the primary cannot take its place.
        for port in ports {
            let start = Instant::now();
            while !set.ready(port).await {
                assert!(start.elapsed() < RECOVERY, "{port} is not ready");
                sleep(Duration::from_millis(50)).await;
            }
        }
        set.primary().await;
        Some(set)
    }

    async fn command(&self, port: u16, command: Document) {
        let start = Instant::now();
        while let Err(e) = run(port, command.clone()).await {
            assert!(start.elapsed() < RECOVERY, "{command}: {e}");
            sleep(Duration::from_millis(50)).await;
        }
    }

    async fn ready(&self, port: u16) -> bool {
        let hello = run(port, doc! { "hello": 1 }).await.unwrap_or_default();
        ["isWritablePrimary", "secondary"]
            .iter()
            .any(|state| hello.get_bool(state).unwrap_or(false))
    }

    async fn primary(&self) -> u16 {
        let start = Instant::now();
        loop {
            for port in self.nodes.keys() {
                let hello = run(*port, doc! { "hello": 1 }).await;
                if hello.is_ok_and(|d| d.get_bool("isWritablePrimary").unwrap_or(false)) {
                    return *port;
                }
            }
            assert!(start.elapsed() < RECOVERY, "no primary");
            sleep(Duration::from_millis(50)).await;
        }
    }

    async fn client(&self) -> Client {
        let hosts: Vec<_> = self
            .nodes
            .keys()
            .map(|p| format!("127.0.0.1:{p}"))
            .collect();
        let hosts = hosts.join(",");
        let uri = format!("mongodb://{hosts}/?replicaSet=probe&w=majority");
        Client::with_uri_str(uri).await.unwrap()
    }
}

/// Runs a command on one server, whatever it is in the set.
async fn run(port: u16, command: Document) -> Result<Document, Error> {
    let uri = format!("mongodb://127.0.0.1:{port}/?directConnection=true");
    let mut options = ClientOptions::parse(uri).await?;
    options.server_selection_timeout = Some(Duration::from_secs(1));
    let client = Client::with_options(options)?;
    client.database("admin").run_command(command).await
}

#[cfg(unix)]
fn freeze(child: &Child) {
    let pid = child.id().to_string();
    let stopped = Command::new("kill").args(["-STOP", &pid]).status();
    assert!(stopped.unwrap().success());
}

fn app(log: &RequestLog) -> App {
    let mut app = App::new();
    app.wrap(log.clone());
    app.get("/n/:n", |c: Context| async move {
        RequestLog::note(&c, "$user", "a.b");
        c.text("ok")
    });
    app.post("/x/:n", |mut c: Context| async move {
        c.body().await?;
        c.json(&answer())
    });
    app
}

fn answer() -> HashMap<&'static str, &'static str> {
    HashMap::from([("token", "hunter2")])
}

/// Requests go on while the primary goes, none is lost and none is there twice.
async fn outlives_the_primary(how: &str) {
    let Some(mut set) = ReplicaSet::start(how).await else {
        return;
    };
    let coll: Collection<Document> = set.client().await.database("probe").collection("requests");
    let log = RequestLog::new(Writer::new(coll.clone()))
        .flush_every(Duration::from_millis(20))
        .write_timeout(Duration::from_secs(3))
        .close_timeout(RECOVERY);
    let mut app = app(&log);
    let mut sent = 0;
    let mut slowest = Duration::ZERO;
    let start = Instant::now();
    let mut gone = None;
    let mut before = 0;
    loop {
        let request = Request::get(format!("/n/{sent}"));
        let asked = Instant::now();
        let res = app.test(request.body(Body::empty()).unwrap()).await;
        assert_eq!(res.unwrap().status(), 200);
        slowest = slowest.max(asked.elapsed());
        sent += 1;
        sleep(Duration::from_millis(1)).await;
        match gone {
            // MongoDB 4.4 keeps the first insert into a collection waiting for 30 s when the primary
            // freezes while it makes the collection.
            None if start.elapsed() > Duration::from_secs(1) && log.stats().written > 0 => {
                let old = set.primary().await;
                match how {
                    "killed" => {
                        let mut child = set.nodes.remove(&old).unwrap();
                        child.kill().unwrap();
                        child.wait().unwrap();
                    }
                    "asked" => set.command(old, doc! { "replSetStepDown": 20 }).await,
                    #[cfg(unix)]
                    "frozen" => freeze(&set.nodes[&old]),
                    _ => unreachable!(),
                }
                gone = Some(Instant::now());
                before = log.stats().written;
            }
            Some(at) if log.stats().written >= before + 100 => {
                println!(
                    "{how}: written again after {:?}, slowest request {slowest:?}",
                    at.elapsed()
                );
                break;
            }
            Some(at) => assert!(at.elapsed() < RECOVERY, "{:?}", log.stats()),
            None => assert!(start.elapsed() < RECOVERY, "{:?}", log.stats()),
        }
    }
    log.close().await;
    let stats = log.stats();
    assert_eq!((stats.written, stats.dropped, stats.waiting), (sent, 0, 0));
    assert_eq!(coll.count_documents(doc! {}).await.unwrap(), sent);
    for n in [0, sent / 2, sent - 1] {
        let path = format!("/n/{n}");
        assert_eq!(
            coll.count_documents(doc! { "path": path }).await.unwrap(),
            1
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn records_outlive_a_primary_that_is_killed() {
    outlives_the_primary("killed").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn records_outlive_a_primary_that_steps_down() {
    outlives_the_primary("asked").await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn records_outlive_a_primary_that_freezes() {
    outlives_the_primary("frozen").await;
}

#[derive(Clone, Default)]
struct Memory(Arc<Mutex<Vec<RequestRecord>>>);

impl RequestLogWriter for Memory {
    fn write(&self, records: Arc<[RequestRecord]>) -> BoxFuture<Result<(), BoxError>> {
        self.0.lock().unwrap().extend_from_slice(&records);
        Box::pin(async { Ok(()) })
    }
}

async fn records(n: usize) -> Vec<RequestRecord> {
    let memory = Memory::default();
    let log = RequestLog::new(memory.clone()).bodies(true);
    let mut app = app(&log);
    for i in 0..n {
        let body = r#"{"$where":"1","a.b":{"$ne":null},"password":"hunter2"}"#;
        let req = Request::post(format!("/x/{i}?a=1")).header("content-type", "application/json");
        app.test(req.body(Body::from(body)).unwrap()).await.unwrap();
    }
    log.close().await;
    let records = std::mem::take(&mut *memory.0.lock().unwrap());
    assert_eq!(records.len(), n);
    records
}

fn rejected(result: Result<(), BoxError>) -> usize {
    let e = result.unwrap_err();
    e.downcast_ref::<RejectedRecords>().expect("rejected").count
}

#[tokio::test(flavor = "multi_thread")]
async fn a_writer_keeps_its_promises() {
    let Some(set) = ReplicaSet::start("writer").await else {
        return;
    };
    let db = set.client().await.database("probe");

    let coll: Collection<Document> = db.collection("again");
    let writer = Writer::new(coll.clone());
    let batch = records(20).await;
    for part in [&batch[..7], &batch, &batch] {
        writer.write(part.into()).await.unwrap();
    }
    assert_eq!(coll.count_documents(doc! {}).await.unwrap(), 20);
    let d = coll
        .find_one(doc! { "path": "/x/3" })
        .await
        .unwrap()
        .unwrap();
    let body = r#"{"$where":"1","a.b":{"$ne":null},"password":"***"}"#;
    assert_eq!(d.get_str("request_body").unwrap(), body);
    assert_eq!(d.get_str("response_body").unwrap(), r#"{"token":"***"}"#);
    assert_eq!(d.get_str("route").unwrap(), "/x/:n");
    assert_eq!(d.get_str("query").unwrap(), "a=1");
    assert_eq!(d.get_str("ip").unwrap(), "192.0.2.1");
    assert_eq!(d.get_i32("status").unwrap(), 200);
    assert!(matches!(d.get("_id"), Some(Bson::Binary(id)) if id.bytes.len() == 16));
    let age = d.get_datetime("time").unwrap().to_system_time().elapsed();
    assert!(age.unwrap() < Duration::from_secs(60));

    db.create_collection("refused")
        .validator(doc! { "path": { "$ne": "/x/2" } })
        .await
        .unwrap();
    let coll: Collection<Document> = db.collection("refused");
    let unique = IndexOptions::builder().unique(true).build();
    let index = IndexModel::builder()
        .keys(doc! { "path": 1 })
        .options(unique);
    coll.create_index(index.build()).await.unwrap();
    let writer = Writer::new(coll.clone());
    let mut batch = records(5).await;
    batch[4].path = batch[3].path.clone();
    batch[1].notes = vec![("a\0b".to_owned(), "x".to_owned())];
    batch[0].notes = vec![
        ("$set".to_owned(), "x".to_owned()),
        ("a.b".to_owned(), String::new()),
    ];
    assert_eq!(rejected(writer.write(batch.as_slice().into()).await), 3);
    assert_eq!(coll.count_documents(doc! {}).await.unwrap(), 2);
    assert_eq!(rejected(writer.write(batch[1..2].into()).await), 1);

    let coll: Collection<Document> = db.collection("expiring");
    let writer = Writer::new(coll.clone());
    for hours in [1, 1, 48] {
        let age = Duration::from_secs(hours * 3600);
        writer.keep_for(age).await.unwrap();
        let mut found = false;
        let mut indexes = coll.list_indexes().await.unwrap();
        while indexes.advance().await.unwrap() {
            let options = indexes.deserialize_current().unwrap().options.unwrap();
            found |= options.name.as_deref() == Some("expiring_time_idx")
                && options.expire_after == Some(age);
        }
        assert!(found, "no index for {age:?}");
    }
    for age in [
        Duration::ZERO,
        Duration::from_millis(1),
        Duration::from_secs(1 << 40),
    ] {
        assert!(writer.keep_for(age).await.is_err(), "{age:?} was taken");
    }
}

/// A MongoDB that is not there keeps no request waiting and gives no password away.
#[tokio::test(flavor = "multi_thread")]
async fn without_a_mongodb_requests_go_on() {
    let client = Client::with_uri_str(
        "mongodb://probe:hunter2@127.0.0.1:1/?replicaSet=probe&serverSelectionTimeoutMS=200",
    );
    let client = client.await.unwrap();
    let writer = Writer::new(client.database("probe").collection("requests"));
    let e = writer.write(records(1).await.into()).await.unwrap_err();
    assert!(!format!("{e} {e:?}").contains("hunter2"), "{e:?}");
    let log = RequestLog::new(writer)
        .flush_every(Duration::from_millis(10))
        .close_timeout(Duration::from_millis(500))
        .max_bytes(64 << 10);
    let mut app = app(&log);
    let start = Instant::now();
    for _ in 0..1000 {
        let req = Request::get("/n/1").body(Body::empty()).unwrap();
        assert_eq!(app.test(req).await.unwrap().status(), 200);
    }
    assert!(start.elapsed() < Duration::from_secs(5));
    assert!(log.stats().waiting_bytes <= 64 << 10);
    log.close().await;
    let stats = log.stats();
    assert_eq!((stats.written, stats.dropped, stats.waiting), (0, 1000, 0));
}
