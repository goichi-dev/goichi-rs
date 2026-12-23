//! An MQTT broker embedded in the app. rumqttd's router handles topics,
//! sessions and QoS; goichi accepts the connections itself. Enabled by the
//! `mqtt` feature.

mod conn;

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_util::FutureExt;
use rumqttd::local::{LinkBuilder, LinkRx, LinkTx};
use rumqttd::{Notification, Router, RouterConfig};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, mpsc};

use crate::middleware::Jwt;

type Handler = Arc<dyn Fn(String, Bytes) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_INFLIGHT: usize = 100;

/// An MQTT broker that runs beside the HTTP server, on its own port. Every
/// port speaks both MQTT 3.1.1 and MQTT 5, and clients of both versions
/// share the same topics.
///
/// Clients connect to it like any broker. The app takes part through
/// `subscribe` handlers and a `Publisher`. With `jwt`, a client must send a
/// valid token as its CONNECT password (the username is ignored), so the
/// same `Jwt` that guards the HTTP routes guards the broker. Without it any
/// client may connect, so such a broker listens only on a loopback address
/// unless `allow_anonymous` is called. With the `tls` feature, `tls` puts
/// every port behind TLS. Register it with `App::mqtt`, or call `start`
/// yourself.
pub struct Mqtt {
    listen: String,
    listen_v5: Option<String>,
    jwt: Option<Jwt>,
    allow_anonymous: bool,
    max_connections: usize,
    max_payload: usize,
    subscriptions: Vec<(String, Handler)>,
    publish_tx: mpsc::UnboundedSender<(String, Bytes)>,
    publish_rx: Option<mpsc::UnboundedReceiver<(String, Bytes)>>,
    #[cfg(feature = "tls")]
    tls: Option<crate::tls::TlsConfig>,
}

/// Publishes messages into an `Mqtt` broker from application code. Cheap
/// to clone. Messages sent before the broker starts are delivered once it
/// does.
#[derive(Clone)]
pub struct Publisher {
    tx: mpsc::UnboundedSender<(String, Bytes)>,
}

impl Publisher {
    /// Publishes `payload` on `topic` at QoS 0.
    pub fn publish(&self, topic: impl Into<String>, payload: impl Into<Bytes>) {
        let _ = self.tx.send((topic.into(), payload.into()));
    }
}

pub(crate) struct LinkOptions {
    pub(crate) client_id: String,
    pub(crate) clean_session: bool,
    pub(crate) dynamic_filters: bool,
    pub(crate) topic_alias_max: u16,
}

pub(crate) type NewLink =
    Arc<dyn Fn(LinkOptions) -> io::Result<(LinkTx, LinkRx, Notification)> + Send + Sync>;

impl Mqtt {
    /// A broker listening on `addr`, such as `":1883"` or
    /// `"127.0.0.1:1883"`, accepting up to 5000 connections and 256 KiB
    /// payloads.
    pub fn new(addr: &str) -> Self {
        let (publish_tx, publish_rx) = mpsc::unbounded_channel();
        Self {
            listen: listen_addr(addr),
            listen_v5: None,
            jwt: None,
            allow_anonymous: false,
            max_connections: 5000,
            max_payload: 256 * 1024,
            subscriptions: Vec::new(),
            publish_tx,
            publish_rx: Some(publish_rx),
            #[cfg(feature = "tls")]
            tls: None,
        }
    }

    /// Listens on a second address, such as `":1884"`. It speaks MQTT 3.1.1
    /// and MQTT 5 like the first one; the name is kept from when MQTT 5 needed
    /// a port of its own.
    pub fn v5(mut self, addr: &str) -> Self {
        self.listen_v5 = Some(listen_addr(addr));
        self
    }

    /// Requires every client to send a token `jwt` accepts as its CONNECT
    /// password.
    pub fn jwt(mut self, jwt: Jwt) -> Self {
        self.jwt = Some(jwt);
        self
    }

    /// Lets a broker without `jwt` listen on an address other than loopback,
    /// so clients on other machines connect without a token. Use it only on a
    /// network you trust. It has no effect with `jwt`.
    pub fn allow_anonymous(mut self) -> Self {
        self.allow_anonymous = true;
        self
    }

    /// Serves MQTT over TLS (MQTTS, usually port 8883) on every address of
    /// this broker, with the certificate, versions, client certificates and
    /// handshake timeout of `config`. ALPN is not negotiated.
    #[cfg(feature = "tls")]
    pub fn tls(mut self, config: crate::tls::TlsConfig) -> Self {
        self.tls = Some(config);
        self
    }

    /// The most clients connected at once, counting connections that have
    /// not sent CONNECT yet.
    ///
    /// # Panics
    ///
    /// When `n` is zero.
    pub fn max_connections(mut self, n: usize) -> Self {
        assert!(n > 0, "Mqtt: max_connections must be greater than zero");
        self.max_connections = n;
        self
    }

    /// The largest packet a client may send, in bytes.
    pub fn max_payload(mut self, bytes: usize) -> Self {
        self.max_payload = bytes;
        self
    }

    /// Calls `handler` with the topic and payload of every message published
    /// on topics matching `filter`, which may use `+` and `#` wildcards. A panic
    /// in `handler` is logged and the next message is handled as usual.
    pub fn subscribe<F, Fut>(mut self, filter: impl Into<String>, handler: F) -> Self
    where
        F: Fn(String, Bytes) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let handler: Handler = Arc::new(move |topic, payload| Box::pin(handler(topic, payload)));
        self.subscriptions.push((filter.into(), handler));
        self
    }

    /// A handle for publishing from application code.
    pub fn publisher(&self) -> Publisher {
        Publisher {
            tx: self.publish_tx.clone(),
        }
    }

    /// Binds the listen addresses and starts the broker: the router on a
    /// thread of its own, connections and handlers on the current tokio
    /// runtime. Returns once it is listening; it then runs for the life of
    /// the process. Fails when an address does not parse or cannot be
    /// bound, or is not loopback on a broker with neither `jwt` nor
    /// `allow_anonymous`.
    pub fn start(mut self) -> io::Result<()> {
        let parse = |addr: &str| {
            addr.parse::<SocketAddr>().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "mqtt: invalid listen address")
            })
        };
        let mut addrs = vec![parse(&self.listen)?];
        if let Some(addr) = &self.listen_v5 {
            addrs.push(parse(addr)?);
        }
        for addr in &addrs {
            check_anonymous(*addr, self.jwt.is_some(), self.allow_anonymous)?;
        }
        let listeners = addrs
            .iter()
            .map(|addr| {
                let listener = std::net::TcpListener::bind(addr).map_err(|e| {
                    io::Error::new(e.kind(), format!("mqtt: listen on {addr}: {e}"))
                })?;
                listener.set_nonblocking(true)?;
                TcpListener::from_std(listener)
            })
            .collect::<io::Result<Vec<_>>>()?;

        let internal_links = self.subscriptions.len() + 2;
        let router_tx = Router::new(
            0,
            RouterConfig {
                max_connections: self.max_connections + internal_links,
                max_outgoing_packet_count: 200,
                max_segment_size: 100 * 1024 * 1024,
                max_segment_count: 10,
                ..RouterConfig::default()
            },
        )
        .spawn();
        let new_link: NewLink = Arc::new(move |o: LinkOptions| {
            LinkBuilder::new(&o.client_id, router_tx.clone())
                .clean_session(o.clean_session)
                .dynamic_filters(o.dynamic_filters)
                .topic_alias_max(o.topic_alias_max)
                .build()
                .map_err(|e| io::Error::other(format!("mqtt: {e}")))
        });
        let link = |name: &str| {
            new_link(LinkOptions {
                client_id: format!("{name}-{}", conn::random_client_id()),
                clean_session: true,
                dynamic_filters: false,
                topic_alias_max: 0,
            })
            .map(|(tx, rx, _)| (tx, rx))
        };

        for (i, (filter, handler)) in self.subscriptions.drain(..).enumerate() {
            let (mut tx, mut rx) = link(&format!("goichi-sub-{i}"))?;
            tx.subscribe(filter)
                .map_err(|e| io::Error::other(format!("mqtt: {e}")))?;
            tokio::spawn(async move {
                let _keep_alive = tx;
                while let Ok(notification) = rx.next().await {
                    if let Some(Notification::Unschedule) = notification {
                        if rx.wake().await.is_err() {
                            return;
                        }
                    } else if let Some(Notification::Forward(forward)) = notification {
                        let topic = String::from_utf8_lossy(&forward.publish.topic).into_owned();
                        let call = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            handler(topic, forward.publish.payload)
                        }));
                        let outcome = match call {
                            Ok(future) => std::panic::AssertUnwindSafe(future).catch_unwind().await,
                            Err(panic) => Err(panic),
                        };
                        if outcome.is_err() {
                            eprintln!("goichi: mqtt handler panicked");
                        }
                    }
                }
            });
        }

        let (mut tx, mut rx) = link("goichi-publisher")?;
        let mut outbox = self
            .publish_rx
            .take()
            .expect("publisher receiver is taken once");
        tokio::spawn(async move {
            while let Some((topic, payload)) = outbox.recv().await {
                if tx.publish(topic, payload).is_err() {
                    return;
                }
            }
        });
        tokio::spawn(async move { while rx.next().await.is_ok() {} });

        let (will_tx, will_rx) = link("goichi-will")?;
        let wills = conn::Wills::start(will_tx, will_rx);

        let shared = Arc::new(conn::Shared {
            new_link,
            jwt: self.jwt.take(),
            max_payload: self.max_payload,
            max_inflight: MAX_INFLIGHT,
            connect_timeout: CONNECT_TIMEOUT,
            wills,
            #[cfg(feature = "tls")]
            tls: self.tls.take().map(|t| t.mqtt_acceptor()),
        });
        let slots = Arc::new(Semaphore::new(self.max_connections));
        for listener in listeners {
            tokio::spawn(accept_loop(listener, shared.clone(), slots.clone()));
        }
        Ok(())
    }
}

async fn accept_loop(listener: TcpListener, shared: Arc<conn::Shared>, slots: Arc<Semaphore>) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let _ = stream.set_nodelay(true);
        let shared = shared.clone();
        tokio::spawn(async move {
            let _slot = slot;
            conn::serve(stream, peer, shared).await;
        });
    }
}

fn listen_addr(addr: &str) -> String {
    match addr.strip_prefix(':') {
        Some(port) => format!("0.0.0.0:{port}"),
        None => addr.to_owned(),
    }
}

fn check_anonymous(listen: SocketAddr, jwt: bool, allow_anonymous: bool) -> io::Result<()> {
    if jwt || allow_anonymous || listen.ip().to_canonical().is_loopback() {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!(
            "mqtt: a broker without jwt lets anyone connect, so it listens only on loopback: \
             listen on 127.0.0.1:{}, set jwt, or call allow_anonymous()",
            listen.port()
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::check_anonymous;

    #[test]
    fn without_jwt_only_loopback_may_listen() {
        let cases = [
            ("127.0.0.1:1883", false, false, true),
            ("127.8.9.10:1883", false, false, true),
            ("[::1]:1883", false, false, true),
            ("[::ffff:127.0.0.1]:1883", false, false, true),
            ("0.0.0.0:1883", false, false, false),
            ("[::]:1883", false, false, false),
            ("192.0.2.1:1883", false, false, false),
            ("[::ffff:192.0.2.1]:1883", false, false, false),
            ("0.0.0.0:1883", false, true, true),
            ("0.0.0.0:1883", true, false, true),
        ];
        for (addr, jwt, anonymous, ok) in cases {
            let result = check_anonymous(addr.parse().unwrap(), jwt, anonymous);
            assert_eq!(
                result.is_ok(),
                ok,
                "{addr} jwt={jwt} allow_anonymous={anonymous}"
            );
        }
    }
}
