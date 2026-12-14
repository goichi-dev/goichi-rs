use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use goichi::pubsub::{Broker, Config, Deliver, Error, Hub};
use goichi::{BoxError, BoxFuture};
use tokio::sync::broadcast;

struct Bus {
    tx: broadcast::Sender<(usize, String, Bytes)>,
}

struct Member {
    id: usize,
    bus: Arc<Bus>,
}

impl Broker for Member {
    fn publish(&self, topic: &str, data: Bytes) -> BoxFuture<Result<(), BoxError>> {
        let _ = self.bus.tx.send((self.id, topic.to_owned(), data));
        Box::pin(async { Ok(()) })
    }

    fn run(&self, deliver: Deliver) -> BoxFuture<Result<(), BoxError>> {
        let mut rx = self.bus.tx.subscribe();
        let id = self.id;
        Box::pin(async move {
            loop {
                let (from, topic, data) = rx.recv().await?;
                if from != id {
                    deliver.deliver(&topic, data);
                }
            }
        })
    }
}

async fn settle() {
    tokio::time::sleep(Duration::from_millis(50)).await;
}

#[tokio::test]
async fn carries_messages_between_instances() {
    let bus = Arc::new(Bus {
        tx: broadcast::channel(16).0,
    });
    let hub = |id| {
        Hub::new(Config {
            broker: Some(Arc::new(Member {
                id,
                bus: bus.clone(),
            })),
            max_message_size: 8,
            ..Config::default()
        })
    };
    let (one, two) = (hub(1), hub(2));
    settle().await;
    let mut on_one = one.subscribe(["news"]).unwrap();
    let mut on_two = two.subscribe(["news"]).unwrap();

    one.publish("news", "hello").await.unwrap();
    assert_eq!(on_one.recv().await.unwrap().data, "hello");
    assert_eq!(on_two.recv().await.unwrap().data, "hello");

    let _ = bus
        .tx
        .send((9, "news".into(), Bytes::from_static(b"far too large")));
    let _ = bus
        .tx
        .send((9, String::new(), Bytes::from_static(b"no topic")));
    let _ = bus.tx.send((9, "news".into(), Bytes::from_static(b"fits")));
    assert_eq!(on_one.recv().await.unwrap().data, "fits");

    one.close().await;
    two.close().await;
    assert_eq!(on_two.recv().await.unwrap().data, "fits");
    assert!(on_two.recv().await.is_none());
    assert!(matches!(on_two.err(), Some(Error::Closed)));
}

struct Failing {
    runs: Arc<AtomicUsize>,
    panic: bool,
}

impl Broker for Failing {
    fn publish(&self, _: &str, _: Bytes) -> BoxFuture<Result<(), BoxError>> {
        Box::pin(async { Err("broker down".into()) })
    }

    fn run(&self, _: Deliver) -> BoxFuture<Result<(), BoxError>> {
        self.runs.fetch_add(1, Ordering::SeqCst);
        let panic = self.panic;
        Box::pin(async move {
            if panic {
                panic!("broker bug");
            }
            Err("lost connection".into())
        })
    }
}

#[tokio::test(start_paused = true)]
async fn retries_the_broker_and_reports_errors() {
    for panic in [false, true] {
        let runs = Arc::new(AtomicUsize::new(0));
        let errors = Arc::new(Mutex::new(Vec::new()));
        let seen = errors.clone();
        let hub = Hub::new(Config {
            broker: Some(Arc::new(Failing {
                runs: runs.clone(),
                panic,
            })),
            on_error: Some(Arc::new(move |err: BoxError| {
                seen.lock().unwrap().push(err.to_string());
            })),
            ..Config::default()
        });
        tokio::time::sleep(Duration::from_millis(3500)).await;
        assert_eq!(runs.load(Ordering::SeqCst), 3, "1 s then 2 s apart");
        let errors = errors.lock().unwrap().clone();
        let want = if panic {
            "pubsub: broker panicked"
        } else {
            "lost connection"
        };
        assert!(
            errors.len() >= 2 && errors.iter().all(|e| e == want),
            "{errors:?}"
        );

        let mut sub = hub.subscribe(["t"]).unwrap();
        let err = hub.publish("t", "x").await.unwrap_err();
        assert!(matches!(err, Error::Broker(_)), "{err}");
        assert_eq!(sub.recv().await.unwrap().data, "x");

        hub.close().await;
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(runs.load(Ordering::SeqCst), 3);
    }
}

#[tokio::test]
async fn dropping_the_hub_stops_the_broker() {
    let runs = Arc::new(AtomicUsize::new(0));
    let hub = Hub::new(Config {
        broker: Some(Arc::new(Failing {
            runs: runs.clone(),
            panic: false,
        })),
        on_error: Some(Arc::new(|_| {})),
        ..Config::default()
    });
    settle().await;
    drop(hub);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(runs.load(Ordering::SeqCst), 1);
}
