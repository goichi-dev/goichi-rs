mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use common::redis;
use goichi::pubsub::{Config, Hub, Subscription};
use goichi_redis::pubsub::Broker;
use tokio::sync::Mutex;

static ONE_AT_A_TIME: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

fn hub(client: &redis::Client, prefix: &str, errors: Option<Arc<AtomicUsize>>) -> Hub {
    Hub::new(Config {
        broker: Some(Arc::new(Broker::new(client.clone()).prefix(prefix))),
        on_error: errors.map(|n| {
            Arc::new(move |_| {
                n.fetch_add(1, Ordering::SeqCst);
            }) as Arc<dyn Fn(goichi::BoxError) + Send + Sync>
        }),
        ..Config::default()
    })
}

async fn next(sub: &mut Subscription, wait: Duration) -> Option<String> {
    tokio::time::timeout(wait, sub.recv())
        .await
        .ok()
        .flatten()
        .map(|m| String::from_utf8_lossy(&m.data).into_owned())
}

async fn until_connected(from: &Hub, sub: &mut Subscription, topic: &str) {
    for _ in 0..50 {
        from.publish(topic, "ping").await.unwrap();
        if next(sub, Duration::from_millis(100)).await.as_deref() == Some("ping") {
            while next(sub, Duration::from_millis(200)).await.is_some() {}
            return;
        }
    }
    panic!("the broker never connected");
}

#[tokio::test]
async fn messages_reach_other_instances_once() {
    let _serial = ONE_AT_A_TIME.lock().await;
    let Some(r) = redis().await else { return };
    let (a, b) = (
        hub(&r.client, &r.prefix, None),
        hub(&r.client, &r.prefix, None),
    );
    let mut on_a = a.subscribe(["room"]).unwrap();
    let mut on_b = b.subscribe(["room"]).unwrap();
    until_connected(&a, &mut on_b, "room").await;
    while next(&mut on_a, Duration::from_millis(100)).await.is_some() {}

    a.publish("room", "ไฟไหม้").await.unwrap();
    assert_eq!(
        next(&mut on_b, Duration::from_secs(2)).await.as_deref(),
        Some("ไฟไหม้")
    );
    assert_eq!(
        next(&mut on_a, Duration::from_secs(2)).await.as_deref(),
        Some("ไฟไหม้")
    );
    assert_eq!(
        next(&mut on_a, Duration::from_millis(300)).await,
        None,
        "not twice"
    );
    assert_eq!(
        next(&mut on_b, Duration::from_millis(300)).await,
        None,
        "not twice"
    );

    let _: () = redis::cmd("PUBLISH")
        .arg(format!("{}room", r.prefix))
        .arg("from elsewhere")
        .query_async(&mut r.conn.clone())
        .await
        .unwrap();
    assert_eq!(
        next(&mut on_a, Duration::from_secs(2)).await.as_deref(),
        Some("from elsewhere")
    );
    assert_eq!(
        next(&mut on_b, Duration::from_secs(2)).await.as_deref(),
        Some("from elsewhere")
    );
    a.close().await;
    b.close().await;
}

#[tokio::test]
async fn a_prefix_is_matched_literally() {
    let _serial = ONE_AT_A_TIME.lock().await;
    let Some(r) = redis().await else { return };
    let tricky = format!("{}x*[ab]?:", r.prefix);
    let lookalike = format!("{}xYYaZ:", r.prefix);
    let (a, b) = (hub(&r.client, &tricky, None), hub(&r.client, &tricky, None));
    let mut on_b = b.subscribe(["t"]).unwrap();
    until_connected(&a, &mut on_b, "t").await;

    let _: () = redis::cmd("PUBLISH")
        .arg(format!("{lookalike}t"))
        .arg("wrong prefix")
        .query_async(&mut r.conn.clone())
        .await
        .unwrap();
    a.publish("t", "right prefix").await.unwrap();
    assert_eq!(
        next(&mut on_b, Duration::from_secs(2)).await.as_deref(),
        Some("right prefix")
    );
    assert_eq!(next(&mut on_b, Duration::from_millis(300)).await, None);
    a.close().await;
    b.close().await;
}

#[tokio::test]
async fn a_dropped_connection_is_reported_and_restored() {
    let _serial = ONE_AT_A_TIME.lock().await;
    let Some(r) = redis().await else { return };
    let errors = Arc::new(AtomicUsize::new(0));
    let a = hub(&r.client, &r.prefix, None);
    let b = hub(&r.client, &r.prefix, Some(errors.clone()));
    let mut on_b = b.subscribe(["t"]).unwrap();
    until_connected(&a, &mut on_b, "t").await;

    let killed: i64 = redis::cmd("CLIENT")
        .arg("KILL")
        .arg("TYPE")
        .arg("pubsub")
        .query_async(&mut r.conn.clone())
        .await
        .unwrap();
    assert!(killed >= 1);
    for _ in 0..50 {
        if errors.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        errors.load(Ordering::SeqCst) > 0,
        "the drop was not reported"
    );
    until_connected(&a, &mut on_b, "t").await;
    a.publish("t", "after").await.unwrap();
    assert_eq!(
        next(&mut on_b, Duration::from_secs(2)).await.as_deref(),
        Some("after")
    );
    a.close().await;
    b.close().await;
}

async fn silent_server() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            held.push(socket);
        }
    });
    format!("redis://{addr}/")
}

#[tokio::test]
async fn a_server_that_never_answers_is_reported_not_waited_on() {
    let client = redis::Client::open(silent_server().await).unwrap();
    let errors = Arc::new(AtomicUsize::new(0));
    let hub = hub(&client, "pubsub:", Some(errors.clone()));
    let started = std::time::Instant::now();
    let published = hub.publish("t", "x").await;
    assert!(published.is_err());
    assert!(
        started.elapsed() < Duration::from_secs(7),
        "{:?}",
        started.elapsed()
    );
    for _ in 0..40 {
        if errors.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        errors.load(Ordering::SeqCst) > 0,
        "a stuck subscription was not reported"
    );
    hub.close().await;
}
