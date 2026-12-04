//! An MQTT broker embedded in the app, built on rumqttd. Enabled by the
//! `mqtt` feature.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use rumqttd::{Broker, Config, ConnectionSettings, Notification, RouterConfig, ServerSettings};
use tokio::sync::mpsc;

use crate::middleware::Jwt;

type Handler = Arc<dyn Fn(String, Bytes) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// An MQTT 3.1.1 broker that runs beside the HTTP server, on its own port.
///
/// Clients connect to it like any broker. The app takes part through
/// `subscribe` handlers and a `Publisher`. With `jwt`, a client must send a
/// valid token as its CONNECT password (the username is ignored), so the
/// same `Jwt` that guards the HTTP routes guards the broker; without it,
/// anonymous clients are accepted. Register it with `App::mqtt`, or call
/// `start` yourself.
pub struct Mqtt {
    listen: String,
    jwt: Option<Jwt>,
    max_connections: usize,
    max_payload: usize,
    subscriptions: Vec<(String, Handler)>,
    publish_tx: mpsc::UnboundedSender<(String, Bytes)>,
    publish_rx: Option<mpsc::UnboundedReceiver<(String, Bytes)>>,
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

impl Mqtt {
    /// A broker listening on `addr`, such as `":1883"` or
    /// `"127.0.0.1:1883"`, accepting up to 5000 connections and 256 KiB
    /// payloads.
    pub fn new(addr: &str) -> Self {
        let (publish_tx, publish_rx) = mpsc::unbounded_channel();
        Self {
            listen: match addr.strip_prefix(':') {
                Some(port) => format!("0.0.0.0:{port}"),
                None => addr.to_owned(),
            },
            jwt: None,
            max_connections: 5000,
            max_payload: 256 * 1024,
            subscriptions: Vec::new(),
            publish_tx,
            publish_rx: Some(publish_rx),
        }
    }

    /// Requires every client to send a token `jwt` accepts as its CONNECT
    /// password.
    pub fn jwt(mut self, jwt: Jwt) -> Self {
        self.jwt = Some(jwt);
        self
    }

    /// The most clients connected at once.
    pub fn max_connections(mut self, n: usize) -> Self {
        self.max_connections = n;
        self
    }

    /// The largest message payload, in bytes.
    pub fn max_payload(mut self, bytes: usize) -> Self {
        self.max_payload = bytes;
        self
    }

    /// Calls `handler` with the topic and payload of every message published
    /// on topics matching `filter`, which may use `+` and `#` wildcards.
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

    /// Starts the broker on its own threads and the handlers on the current
    /// tokio runtime. Returns once the broker is set up; it then runs for
    /// the life of the process.
    pub fn start(mut self) -> io::Result<()> {
        let listen: SocketAddr = self.listen.parse().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "mqtt: invalid listen address")
        })?;

        let mut connections = ConnectionSettings {
            connection_timeout_ms: 60_000,
            max_payload_size: self.max_payload,
            max_inflight_count: 100,
            auth: None,
            external_auth: None,
            dynamic_filters: true,
        };
        if let Some(jwt) = self.jwt.take() {
            connections.set_auth_handler(move |_client, _user, password: String| {
                let ok = jwt.verify(&password).is_ok();
                async move { ok }
            });
        }
        let config = Config {
            router: RouterConfig {
                max_connections: self.max_connections,
                max_outgoing_packet_count: 200,
                max_segment_size: 100 * 1024 * 1024,
                max_segment_count: 10,
                ..RouterConfig::default()
            },
            v4: Some(HashMap::from([(
                "v4".to_owned(),
                ServerSettings {
                    name: "goichi-v4".to_owned(),
                    listen,
                    tls: None,
                    next_connection_delay_ms: 1,
                    connections,
                },
            )])),
            ..Config::default()
        };

        let mut broker = Broker::new(config);
        let link_error = |e: rumqttd::local::LinkError| io::Error::other(format!("mqtt: {e}"));

        for (i, (filter, handler)) in self.subscriptions.into_iter().enumerate() {
            let (mut tx, mut rx) = broker
                .link(&format!("goichi-sub-{i}"))
                .map_err(link_error)?;
            tx.subscribe(filter).map_err(link_error)?;
            tokio::spawn(async move {
                let _keep_alive = tx;
                while let Ok(notification) = rx.next().await {
                    if let Some(Notification::Forward(forward)) = notification {
                        let topic = String::from_utf8_lossy(&forward.publish.topic).into_owned();
                        handler(topic, forward.publish.payload).await;
                    }
                }
            });
        }

        let (mut tx, mut rx) = broker.link("goichi-publisher").map_err(link_error)?;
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

        std::thread::Builder::new()
            .name("goichi-mqtt".to_owned())
            .spawn(move || {
                if let Err(err) = broker.start() {
                    eprintln!("goichi: mqtt broker stopped: {err}");
                }
            })?;
        Ok(())
    }
}
