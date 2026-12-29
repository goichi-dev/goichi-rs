//! A `goichi::pubsub::Broker` that carries messages between the instances of
//! an app through Redis pub/sub.
//!
//! ```no_run
//! # fn run() -> Result<(), Box<dyn std::error::Error>> {
//! use std::sync::Arc;
//!
//! use goichi::pubsub::{Config, Hub};
//!
//! let client = goichi_redis::redis::Client::open("redis://127.0.0.1/")?;
//! let hub = Hub::new(Config {
//!     broker: Some(Arc::new(goichi_redis::pubsub::Broker::new(client))),
//!     ..Config::default()
//! });
//! # Ok(())
//! # }
//! ```
//!
//! A topic is the Redis channel `pubsub:<topic>` by default. Each message goes
//! out as `HEADER`, a 16-byte id of the sending `Broker`, then the data, so an
//! instance can skip its own messages: its subscribers already have them. A
//! message without `HEADER`, sent by another program, is delivered as it is.
//!
//! `run` returns an error when connecting or subscribing takes longer than
//! five seconds, when the connection drops or when Redis stops answering its
//! pings, so the hub reports it to `Config::on_error` and subscribes again.
//! A publish waits at most five seconds for Redis.
//!
//! Give each hub a broker of its own: two hubs sharing one broker, or a clone
//! of it, skip each other's messages as their own. Keep the prefixes of apps
//! on one Redis apart, neither the start of another (`pubsub:` and
//! `pubsub:chat:` overlap), and messages on a channel whose name is not UTF-8
//! are dropped.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use futures_util::StreamExt;
use goichi::pubsub::Deliver;
use goichi::{BoxError, BoxFuture};
use redis::aio::{ConnectionManager, ConnectionManagerConfig};
use tokio::time::Instant;

/// Starts every message a `Broker` publishes.
pub const HEADER: &[u8] = b"\x00goichi\x01";

const ID_SIZE: usize = 16;
const PING_EVERY: Duration = Duration::from_secs(5);
const LOOK_EVERY: Duration = Duration::from_secs(1);
/// A `Hub` waits longer after every error that comes within 30 s, so a `run` that
/// lost its server looks for the new master for as long as that by itself.
#[cfg(feature = "sentinel")]
const FIND_FOR: Duration = Duration::from_secs(31);
#[cfg(feature = "sentinel")]
const FIND_EVERY: Duration = Duration::from_millis(250);

/// A `goichi::pubsub::Broker` on a Redis server. In a cluster, give it a
/// client of any one node: Redis passes a `PUBLISH` to the subscribers of
/// every node. Messages stop while that node is down.
#[derive(Clone)]
pub struct Broker {
    inner: Arc<Inner>,
}

struct Inner {
    source: Source,
    prefix: String,
    id: [u8; ID_SIZE],
    ran: AtomicBool,
}

enum Source {
    Client(Box<redis::Client>, OnceLock<ConnectionManager>),
    #[cfg(feature = "sentinel")]
    Sentinel(crate::sentinel::Connection),
}

impl Source {
    fn again(&self) -> Self {
        match self {
            Source::Client(client, _) => Source::Client(client.clone(), OnceLock::new()),
            #[cfg(feature = "sentinel")]
            Source::Sentinel(conn) => Source::Sentinel(conn.clone()),
        }
    }

    async fn publish(&self, cmd: &redis::Cmd) -> redis::RedisResult<()> {
        match self {
            Source::Client(client, publisher) => {
                let mut conn = match publisher.get() {
                    Some(conn) => conn.clone(),
                    None => {
                        let conn = ConnectionManager::new_lazy_with_config(
                            client.as_ref().clone(),
                            ConnectionManagerConfig::new(),
                        )?;
                        publisher.get_or_init(|| conn).clone()
                    }
                };
                cmd.query_async(&mut conn).await
            }
            #[cfg(feature = "sentinel")]
            Source::Sentinel(conn) => cmd.query_async(&mut conn.clone()).await,
        }
    }

    /// The client to subscribe with, and the server it leads to when that can change.
    async fn client(&self) -> redis::RedisResult<(redis::Client, Option<redis::ConnectionAddr>)> {
        match self {
            Source::Client(client, _) => Ok((client.as_ref().clone(), None)),
            #[cfg(feature = "sentinel")]
            Source::Sentinel(conn) => {
                let (client, addr) = conn.master().await?;
                Ok((client, Some(addr)))
            }
        }
    }

    /// Waits for a server that answers, if there can be another one.
    async fn ready(&self) {
        #[cfg(feature = "sentinel")]
        if let Source::Sentinel(conn) = self {
            let start = Instant::now();
            while start.elapsed() < FIND_FOR {
                let mut conn = conn.clone();
                let ping = redis::cmd("PING");
                match ping.query_async::<redis::Value>(&mut conn).await {
                    Err(err) if err.code().is_none() => tokio::time::sleep(FIND_EVERY).await,
                    _ => return,
                }
            }
        }
    }

    async fn moved(&self, from: &Option<redis::ConnectionAddr>) -> bool {
        if from.is_none() {
            return false;
        }
        match tokio::time::timeout(PING_EVERY, self.client()).await {
            Ok(Ok((_, now))) => now != *from,
            _ => false,
        }
    }
}

impl std::fmt::Debug for Broker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Broker")
            .field("prefix", &self.inner.prefix)
            .finish_non_exhaustive()
    }
}

impl Broker {
    /// A broker on `client` with the channel prefix `pubsub:`. It connects
    /// on first use: publishing through a connection that reconnects by
    /// itself, subscribing through one of its own.
    ///
    /// # Panics
    ///
    /// When the system has no source of random numbers for the broker's id.
    pub fn new(client: redis::Client) -> Self {
        Self::build(
            Source::Client(Box::new(client), OnceLock::new()),
            "pubsub:".to_owned(),
        )
    }

    /// A broker on the master that Redis Sentinel names, with the channel
    /// prefix `pubsub:`. After a failover it subscribes at the new master;
    /// messages sent in between are lost. Needs the `sentinel` feature.
    ///
    /// # Panics
    ///
    /// When the system has no source of random numbers for the broker's id.
    #[cfg(feature = "sentinel")]
    pub fn sentinel(conn: crate::sentinel::Connection) -> Self {
        Self::build(Source::Sentinel(conn), "pubsub:".to_owned())
    }

    /// Sets the channel prefix, `pubsub:` by default. Give each app sharing a
    /// Redis server its own prefix.
    pub fn prefix(self, prefix: impl Into<String>) -> Self {
        Self::build(self.inner.source.again(), prefix.into())
    }

    fn build(source: Source, prefix: String) -> Self {
        let mut id = [0u8; ID_SIZE];
        getrandom::fill(&mut id).expect("goichi-redis: no random source");
        Self {
            inner: Arc::new(Inner {
                source,
                prefix,
                id,
                ran: AtomicBool::new(false),
            }),
        }
    }
}

impl Inner {
    fn open<'a>(&self, payload: &'a [u8]) -> Option<&'a [u8]> {
        match payload.strip_prefix(HEADER) {
            Some(rest) if rest.len() >= ID_SIZE => {
                (rest[..ID_SIZE] != self.id).then(|| &rest[ID_SIZE..])
            }
            _ => Some(payload),
        }
    }

    fn handle(&self, msg: &redis::Msg, deliver: &Deliver) {
        let Ok(channel) = msg.get_channel::<Vec<u8>>() else {
            return;
        };
        let Ok(channel) = std::str::from_utf8(&channel) else {
            return;
        };
        let Some(topic) = channel.strip_prefix(self.prefix.as_str()) else {
            return;
        };
        if let Some(data) = self.open(msg.get_payload_bytes()) {
            deliver.deliver(topic, Bytes::copy_from_slice(data));
        }
    }
}

impl goichi::pubsub::Broker for Broker {
    fn publish(&self, topic: &str, data: Bytes) -> BoxFuture<Result<(), BoxError>> {
        let inner = self.inner.clone();
        let channel = format!("{}{topic}", inner.prefix);
        Box::pin(async move {
            let mut msg = Vec::with_capacity(HEADER.len() + ID_SIZE + data.len());
            msg.extend_from_slice(HEADER);
            msg.extend_from_slice(&inner.id);
            msg.extend_from_slice(&data);
            let mut cmd = redis::cmd("PUBLISH");
            cmd.arg(channel).arg(msg);
            match tokio::time::timeout(PING_EVERY, inner.source.publish(&cmd)).await {
                Ok(done) => Ok(done?),
                Err(_) => Err("goichi-redis: Redis did not take the message in time".into()),
            }
        })
    }

    fn run(&self, deliver: Deliver) -> BoxFuture<Result<(), BoxError>> {
        let inner = self.inner.clone();
        Box::pin(async move {
            let pattern = format!("{}*", glob(&inner.prefix));
            if inner.ran.load(Ordering::Relaxed) {
                inner.source.ready().await;
            }
            let subscribe = async {
                let (client, server) = inner.source.client().await?;
                let (mut sink, stream) = client.get_async_pubsub().await?.split();
                sink.psubscribe(pattern).await?;
                Ok::<_, redis::RedisError>((sink, stream, server))
            };
            let (mut sink, mut stream, server) = match tokio::time::timeout(PING_EVERY, subscribe)
                .await
            {
                Ok(subscribed) => subscribed?,
                Err(_) => {
                    return Err("goichi-redis: Redis did not take the subscription in time".into());
                }
            };
            inner.ran.store(true, Ordering::Relaxed);
            let (mut heard, mut looked) = (Instant::now(), Instant::now());
            loop {
                if looked.elapsed() >= LOOK_EVERY {
                    if inner.source.moved(&server).await {
                        return Err("goichi-redis: another server is the Redis master now".into());
                    }
                    looked = Instant::now();
                }
                match tokio::time::timeout(LOOK_EVERY, stream.next()).await {
                    Ok(Some(msg)) => {
                        inner.handle(&msg, &deliver);
                        heard = Instant::now();
                    }
                    Ok(None) => return Err("goichi-redis: the pub/sub connection dropped".into()),
                    Err(_) if heard.elapsed() < PING_EVERY => {}
                    Err(_) => match tokio::time::timeout(PING_EVERY, sink.ping::<redis::Value>())
                        .await
                    {
                        Ok(Ok(_)) => heard = Instant::now(),
                        Ok(Err(err)) => return Err(err.into()),
                        Err(_) => return Err("goichi-redis: Redis did not answer a ping".into()),
                    },
                }
            }
        })
    }
}

fn glob(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '*' | '?' | '[' | ']' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_escapes_pattern_characters() {
        assert_eq!(glob("pubsub:"), "pubsub:");
        assert_eq!(glob("a*b?c[d]e\\f"), "a\\*b\\?c\\[d\\]e\\\\f");
    }

    #[test]
    fn open_skips_own_messages_and_keeps_foreign_ones() {
        let broker = Broker::new(redis::Client::open("redis://127.0.0.1/").unwrap());
        let inner = &broker.inner;
        let mut own = HEADER.to_vec();
        own.extend_from_slice(&inner.id);
        own.extend_from_slice(b"x");
        assert_eq!(inner.open(&own), None);
        let mut other = HEADER.to_vec();
        other.extend_from_slice(&[7u8; ID_SIZE]);
        other.extend_from_slice(b"hello");
        assert_eq!(inner.open(&other), Some(&b"hello"[..]));
        assert_eq!(inner.open(b"plain"), Some(&b"plain"[..]));
        let short = [HEADER, b"abc"].concat();
        assert_eq!(inner.open(&short), Some(&short[..]));
    }
}
