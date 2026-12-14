//! Messages delivered to subscribers by topic: within one process, or, with a
//! `Broker`, across every instance of an app.
//!
//! ```no_run
//! use goichi::pubsub::{Config, Hub};
//! use goichi::ws::WebSocket;
//! use goichi::{App, Context};
//!
//! let hub = Hub::new(Config::default());
//! let mut app = App::new();
//!
//! let rooms = hub.clone();
//! app.ws("/rooms/:room", move |c: Context, mut ws: WebSocket| {
//!     let hub = rooms.clone();
//!     async move {
//!         let room = c.param("room").unwrap_or_default();
//!         let Ok(mut sub) = hub.subscribe([format!("room:{room}")]) else {
//!             return;
//!         };
//!         loop {
//!             tokio::select! {
//!                 m = sub.recv() => match m {
//!                     Some(m) => {
//!                         let text = String::from_utf8_lossy(&m.data).into_owned();
//!                         if ws.send(text).await.is_err() {
//!                             return;
//!                         }
//!                     }
//!                     None => return,
//!                 },
//!                 m = ws.recv() => if m.is_none() { return },
//!             }
//!         }
//!     }
//! });
//!
//! app.post("/rooms/:room", move |mut c: Context| {
//!     let hub = hub.clone();
//!     async move {
//!         let room = c.param("room").unwrap_or_default();
//!         let body = c.body().await?;
//!         hub.publish(&format!("room:{room}"), body).await?;
//!         c.no_content()
//!     }
//! });
//! ```
//!
//! Delivery is at most once. Publishing never waits for a subscriber: one that
//! falls `Config::buffer` messages behind is ended with `Error::Slow`, so it
//! cannot hold up the others and never misses a message without knowing.
//! Messages from other instances are lost while the broker is disconnected.

use std::collections::HashMap;
use std::fmt;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::FutureExt;
use tokio::sync::{mpsc, watch};

use crate::{BoxError, BoxFuture};

const DEFAULT_BUFFER: usize = 64;
const DEFAULT_MAX_MESSAGE_SIZE: usize = 1 << 20;
const DEFAULT_MAX_TOPIC_LENGTH: usize = 256;
const MIN_RETRY: Duration = Duration::from_secs(1);
const MAX_RETRY: Duration = Duration::from_secs(30);

/// Why publishing or subscribing failed, or why a subscription ended.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The hub is closed.
    Closed,
    /// The subscriber fell too far behind.
    Slow,
    /// The topic is empty or too long.
    Topic,
    /// The message is over `Config::max_message_size`.
    TooLarge,
    /// The broker failed to send the message to the other instances. The
    /// subscribers in this process have it already.
    Broker(BoxError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Closed => f.write_str("pubsub: hub is closed"),
            Error::Slow => f.write_str("pubsub: subscriber fell too far behind"),
            Error::Topic => f.write_str("pubsub: topic is empty or too long"),
            Error::TooLarge => f.write_str("pubsub: message is too large"),
            Error::Broker(err) => write!(f, "pubsub: broker: {err}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Broker(err) => Some(&**err),
            _ => None,
        }
    }
}

impl From<Error> for crate::Error {
    fn from(err: Error) -> Self {
        match err {
            Error::Topic | Error::TooLarge => crate::Error::bad_request(err.to_string()),
            _ => crate::Error::internal(err.to_string()),
        }
    }
}

/// One published message. Its data is shared by every subscriber of the
/// topic.
#[derive(Clone, Debug)]
pub struct Message {
    /// The topic it was published to.
    pub topic: Arc<str>,
    /// The message.
    pub data: Bytes,
}

/// Carries messages between the instances of an app.
pub trait Broker: Send + Sync + 'static {
    /// Sends a message to the other instances.
    fn publish(&self, topic: &str, data: Bytes) -> BoxFuture<Result<(), BoxError>>;
    /// Passes every message from another instance to `deliver`, and returns
    /// an error when it loses its connection. The hub calls it again after a
    /// pause, and drops the future to stop it.
    fn run(&self, deliver: Deliver) -> BoxFuture<Result<(), BoxError>>;
}

/// Hands messages from a `Broker` to the hub's subscribers.
#[derive(Clone)]
pub struct Deliver {
    hub: Weak<Inner>,
}

impl Deliver {
    /// Delivers a message from another instance to the subscribers in this
    /// process. A message with a topic or size the hub would refuse is
    /// dropped.
    pub fn deliver(&self, topic: &str, data: Bytes) {
        if let Some(hub) = self.hub.upgrade()
            && hub.check(topic, data.len()).is_ok()
        {
            hub.deliver(topic, data);
        }
    }
}

type OnError = Arc<dyn Fn(BoxError) + Send + Sync>;

/// Settings for `Hub::new`. The default keeps messages within this process.
#[derive(Clone, Default)]
pub struct Config {
    /// Carries messages to and from the other instances. `None` keeps them
    /// within this process.
    pub broker: Option<Arc<dyn Broker>>,
    /// How many messages a subscriber may fall behind before it is ended
    /// with `Error::Slow`. `0` means the default, 64.
    pub buffer: usize,
    /// The largest message in bytes; `0` means the default, 1 MiB. Publishing
    /// a larger one fails and a larger one from the broker is dropped.
    pub max_message_size: usize,
    /// The longest topic in bytes; `0` means the default, 256.
    pub max_topic_length: usize,
    /// Receives the broker's errors, on a task of its own. By default they
    /// are written to standard error.
    pub on_error: Option<OnError>,
}

/// Delivers published messages to the subscriptions of their topic. Cloning
/// is cheap and shares the hub.
#[derive(Clone)]
pub struct Hub {
    inner: Arc<Inner>,
}

struct Inner {
    broker: Option<Arc<dyn Broker>>,
    buffer: usize,
    max_message_size: usize,
    max_topic_length: usize,
    on_error: Option<OnError>,
    state: RwLock<State>,
    next_id: AtomicU64,
    stop: watch::Sender<bool>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

#[derive(Default)]
struct State {
    topics: HashMap<Arc<str>, HashMap<u64, Arc<Shared>>>,
    closed: bool,
}

struct Shared {
    id: u64,
    topics: Vec<Arc<str>>,
    tx: Mutex<Option<mpsc::Sender<Message>>>,
    err: Mutex<Option<End>>,
}

#[derive(Clone, Copy)]
enum End {
    Closed,
    Slow,
}

impl Hub {
    /// Builds a hub. With a broker it starts receiving from the other
    /// instances at once, which needs a Tokio runtime; call `close` to stop.
    pub fn new(config: Config) -> Self {
        let (stop, _) = watch::channel(false);
        let inner = Arc::new(Inner {
            broker: config.broker,
            buffer: nonzero(config.buffer, DEFAULT_BUFFER),
            max_message_size: nonzero(config.max_message_size, DEFAULT_MAX_MESSAGE_SIZE),
            max_topic_length: nonzero(config.max_topic_length, DEFAULT_MAX_TOPIC_LENGTH),
            on_error: config.on_error,
            state: RwLock::new(State::default()),
            next_id: AtomicU64::new(0),
            stop,
            task: Mutex::new(None),
        });
        if let Some(broker) = inner.broker.clone() {
            let task = tokio::spawn(run(Arc::downgrade(&inner), broker, inner.stop.subscribe()));
            *lock(&inner.task) = Some(task);
        }
        Self { inner }
    }

    /// Delivers `data` to the subscribers of `topic` in this process and,
    /// with a broker, sends it to the other instances. It does not wait for
    /// any subscriber. A broker error is returned after the local
    /// subscribers already have the message.
    pub async fn publish(&self, topic: &str, data: impl Into<Bytes>) -> Result<(), Error> {
        let data = data.into();
        self.inner.check(topic, data.len())?;
        if !self.inner.deliver(topic, data.clone()) {
            return Err(Error::Closed);
        }
        match &self.inner.broker {
            Some(broker) => broker.publish(topic, data).await.map_err(Error::Broker),
            None => Ok(()),
        }
    }

    /// A subscription to one or more topics. A topic given twice counts once.
    pub fn subscribe<I, T>(&self, topics: I) -> Result<Subscription, Error>
    where
        I: IntoIterator<Item = T>,
        T: AsRef<str>,
    {
        let mut list: Vec<Arc<str>> = Vec::new();
        for topic in topics {
            let topic = topic.as_ref();
            self.inner.check(topic, 0)?;
            if !list.iter().any(|t| &**t == topic) {
                list.push(Arc::from(topic));
            }
        }
        if list.is_empty() {
            return Err(Error::Topic);
        }
        let (tx, rx) = mpsc::channel(self.inner.buffer);
        let shared = Arc::new(Shared {
            id: self.inner.next_id.fetch_add(1, Ordering::Relaxed),
            topics: list,
            tx: Mutex::new(Some(tx)),
            err: Mutex::new(None),
        });
        let mut state = write(&self.inner.state);
        if state.closed {
            return Err(Error::Closed);
        }
        for topic in &shared.topics {
            state
                .topics
                .entry(topic.clone())
                .or_default()
                .insert(shared.id, shared.clone());
        }
        drop(state);
        Ok(Subscription {
            hub: Arc::downgrade(&self.inner),
            shared,
            rx,
        })
    }

    /// How many subscriptions in this process have `topic`.
    pub fn subscribers(&self, topic: &str) -> usize {
        read(&self.inner.state)
            .topics
            .get(topic)
            .map_or(0, HashMap::len)
    }

    /// Ends every subscription with `Error::Closed` and stops the broker.
    /// Publishing and subscribing fail with `Error::Closed` afterwards.
    pub async fn close(&self) {
        {
            let mut state = write(&self.inner.state);
            if state.closed {
                return;
            }
            state.closed = true;
            let subs: Vec<Arc<Shared>> = state
                .topics
                .values()
                .flat_map(|subs| subs.values().cloned())
                .collect();
            for shared in subs {
                end_locked(&mut state, &shared, Some(End::Closed));
            }
        }
        self.inner.stop.send_replace(true);
        let task = lock(&self.inner.task).take();
        if let Some(task) = task {
            let _ = task.await;
        }
    }
}

impl Inner {
    fn check(&self, topic: &str, size: usize) -> Result<(), Error> {
        if topic.is_empty() || topic.len() > self.max_topic_length {
            return Err(Error::Topic);
        }
        if size > self.max_message_size {
            return Err(Error::TooLarge);
        }
        Ok(())
    }

    fn deliver(&self, topic: &str, data: Bytes) -> bool {
        let mut slow = Vec::new();
        {
            let state = read(&self.state);
            if state.closed {
                return false;
            }
            if let Some((topic, subs)) = state.topics.get_key_value(topic) {
                let message = Message {
                    topic: topic.clone(),
                    data,
                };
                for shared in subs.values() {
                    let mut tx = lock(&shared.tx);
                    let sent = tx
                        .as_ref()
                        .is_some_and(|tx| tx.try_send(message.clone()).is_ok());
                    if !sent {
                        if tx.take().is_some() {
                            *lock(&shared.err) = Some(End::Slow);
                        }
                        slow.push(shared.clone());
                    }
                }
            }
        }
        if !slow.is_empty() {
            let mut state = write(&self.state);
            for shared in slow {
                end_locked(&mut state, &shared, Some(End::Slow));
            }
        }
        true
    }

    fn report(&self, err: BoxError) {
        match &self.on_error {
            Some(on_error) => {
                let on_error = on_error.clone();
                tokio::spawn(async move {
                    if std::panic::catch_unwind(AssertUnwindSafe(|| on_error(err))).is_err() {
                        eprintln!("goichi: pubsub: on_error panicked");
                    }
                });
            }
            None => eprintln!("goichi: pubsub: {:?}", err.to_string()),
        }
    }
}

fn end_locked(state: &mut State, shared: &Arc<Shared>, why: Option<End>) {
    {
        let mut tx = lock(&shared.tx);
        if tx.take().is_some() {
            *lock(&shared.err) = why;
        }
    }
    for topic in &shared.topics {
        if let Some(subs) = state.topics.get_mut(topic) {
            subs.remove(&shared.id);
            if subs.is_empty() {
                state.topics.remove(topic);
            }
        }
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        let state = self.state.get_mut().unwrap_or_else(|e| e.into_inner());
        for subs in state.topics.values() {
            for shared in subs.values() {
                let mut tx = lock(&shared.tx);
                if tx.take().is_some() {
                    *lock(&shared.err) = Some(End::Closed);
                }
            }
        }
    }
}

async fn run(hub: Weak<Inner>, broker: Arc<dyn Broker>, mut stop: watch::Receiver<bool>) {
    let mut wait = MIN_RETRY;
    loop {
        let start = Instant::now();
        let deliver = Deliver { hub: hub.clone() };
        let attempt = AssertUnwindSafe(async { broker.run(deliver).await }).catch_unwind();
        let result = tokio::select! {
            result = attempt => result,
            _ = stop.wait_for(|stopped| *stopped) => return,
        };
        let err: BoxError = match result {
            Ok(Ok(())) => "pubsub: broker stopped".into(),
            Ok(Err(err)) => err,
            Err(_) => "pubsub: broker panicked".into(),
        };
        let Some(inner) = hub.upgrade() else {
            return;
        };
        inner.report(err);
        drop(inner);
        if start.elapsed() > MAX_RETRY {
            wait = MIN_RETRY;
        }
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = stop.wait_for(|stopped| *stopped) => return,
        }
        wait = (wait * 2).min(MAX_RETRY);
    }
}

/// Receives the messages of its topics until it ends. Dropping it ends it.
pub struct Subscription {
    hub: Weak<Inner>,
    shared: Arc<Shared>,
    rx: mpsc::Receiver<Message>,
}

impl Subscription {
    /// The next message, or `None` once the subscription has ended and its
    /// waiting messages are read; `err` then says why.
    pub async fn recv(&mut self) -> Option<Message> {
        self.rx.recv().await
    }

    /// The topics of the subscription.
    pub fn topics(&self) -> impl Iterator<Item = &str> {
        self.shared.topics.iter().map(|t| &**t)
    }

    /// Ends the subscription. Messages already waiting stay readable.
    pub fn close(&self) {
        if let Some(hub) = self.hub.upgrade() {
            end_locked(&mut write(&hub.state), &self.shared, None);
        }
    }

    /// `Error::Slow` or `Error::Closed` once the subscription was ended for
    /// that reason; `None` while it is open or after `close`.
    pub fn err(&self) -> Option<Error> {
        lock(&self.shared.err).map(|end| match end {
            End::Closed => Error::Closed,
            End::Slow => Error::Slow,
        })
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        self.close();
    }
}

fn nonzero(value: usize, default: usize) -> usize {
    if value == 0 { default } else { value }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn read<T>(m: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    m.read().unwrap_or_else(|e| e.into_inner())
}

fn write<T>(m: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    m.write().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn delivers_by_topic() {
        let hub = Hub::new(Config::default());
        let mut a = hub.subscribe(["a", "b", "a"]).unwrap();
        let mut b = hub.subscribe(["b"]).unwrap();
        assert_eq!(a.topics().collect::<Vec<_>>(), ["a", "b"]);
        assert_eq!(hub.subscribers("b"), 2);
        hub.publish("a", "one").await.unwrap();
        hub.publish("b", "two").await.unwrap();
        hub.publish("c", "nobody").await.unwrap();
        let m = a.recv().await.unwrap();
        assert_eq!((&*m.topic, &m.data[..]), ("a", &b"one"[..]));
        assert_eq!(a.recv().await.unwrap().data, "two");
        assert_eq!(b.recv().await.unwrap().data, "two");

        drop(b);
        assert_eq!(hub.subscribers("b"), 1);
        a.close();
        assert_eq!(hub.subscribers("a"), 0);
        assert!(a.recv().await.is_none());
        assert!(a.err().is_none());
    }

    #[tokio::test]
    async fn slow_subscribers_end_without_holding_up_others() {
        let hub = Hub::new(Config {
            buffer: 2,
            ..Config::default()
        });
        let mut slow = hub.subscribe(["t"]).unwrap();
        let mut fast = hub.subscribe(["t"]).unwrap();
        for i in 0..2u8 {
            hub.publish("t", vec![i]).await.unwrap();
            assert_eq!(fast.recv().await.unwrap().data[..], [i]);
        }
        hub.publish("t", vec![2]).await.unwrap();
        assert_eq!(fast.recv().await.unwrap().data[..], [2]);
        assert_eq!(slow.recv().await.unwrap().data[..], [0]);
        assert_eq!(slow.recv().await.unwrap().data[..], [1]);
        assert!(slow.recv().await.is_none());
        assert!(matches!(slow.err(), Some(Error::Slow)));
        assert_eq!(hub.subscribers("t"), 1);
    }

    #[tokio::test]
    async fn checks_topics_and_sizes() {
        let hub = Hub::new(Config {
            max_message_size: 4,
            max_topic_length: 3,
            ..Config::default()
        });
        assert!(matches!(hub.subscribe([""]), Err(Error::Topic)));
        assert!(matches!(hub.subscribe(["abcd"]), Err(Error::Topic)));
        assert!(matches!(
            hub.subscribe(Vec::<String>::new()),
            Err(Error::Topic)
        ));
        assert!(matches!(
            hub.publish("abc", "12345").await,
            Err(Error::TooLarge)
        ));
        assert!(hub.publish("abc", "1234").await.is_ok());
    }

    #[tokio::test]
    async fn close_ends_everything() {
        let hub = Hub::new(Config::default());
        let mut sub = hub.subscribe(["t"]).unwrap();
        hub.publish("t", "kept").await.unwrap();
        hub.close().await;
        assert_eq!(sub.recv().await.unwrap().data, "kept");
        assert!(sub.recv().await.is_none());
        assert!(matches!(sub.err(), Some(Error::Closed)));
        assert!(matches!(hub.publish("t", "x").await, Err(Error::Closed)));
        assert!(matches!(hub.subscribe(["t"]), Err(Error::Closed)));
        hub.close().await;
    }

    #[tokio::test]
    async fn dropping_the_last_hub_ends_subscriptions() {
        let hub = Hub::new(Config::default());
        let other = hub.clone();
        let mut sub = hub.subscribe(["t"]).unwrap();
        hub.publish("t", "kept").await.unwrap();
        drop(hub);
        other.publish("t", "still open").await.unwrap();
        drop(other);
        assert_eq!(sub.recv().await.unwrap().data, "kept");
        assert_eq!(sub.recv().await.unwrap().data, "still open");
        assert!(sub.recv().await.is_none());
        assert!(matches!(sub.err(), Some(Error::Closed)));
    }

    #[tokio::test]
    async fn a_slow_subscriber_misses_nothing_unknowingly() {
        let hub = Hub::new(Config {
            buffer: 1,
            ..Config::default()
        });
        let mut sub = hub.subscribe(["t"]).unwrap();
        hub.publish("t", "0").await.unwrap();
        hub.publish("t", "1").await.unwrap();
        assert_eq!(sub.recv().await.unwrap().data, "0");
        hub.publish("t", "2").await.unwrap();
        assert!(sub.recv().await.is_none());
        assert!(matches!(sub.err(), Some(Error::Slow)));
    }
}
