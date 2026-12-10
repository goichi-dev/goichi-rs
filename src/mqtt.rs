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

/// An MQTT broker that runs beside the HTTP server, on its own port. It
/// speaks MQTT 3.1.1, and MQTT 5 on a second port given to `v5`; clients of
/// both versions share the same topics.
///
/// Clients connect to it like any broker. The app takes part through
/// `subscribe` handlers and a `Publisher`. With `jwt`, a client must send a
/// valid token as its CONNECT password (the username is ignored), so the
/// same `Jwt` that guards the HTTP routes guards the broker. Without it any
/// client may connect, so such a broker listens only on a loopback address
/// unless `allow_anonymous` is called. Register it with `App::mqtt`, or call
/// `start` yourself.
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
            listen: listen_addr(addr),
            listen_v5: None,
            jwt: None,
            allow_anonymous: false,
            max_connections: 5000,
            max_payload: 256 * 1024,
            subscriptions: Vec::new(),
            publish_tx,
            publish_rx: Some(publish_rx),
        }
    }

    /// Also accepts MQTT 5 clients on `addr`, such as `":1884"`. The same
    /// `jwt`, limits and handlers apply to them, and messages flow between
    /// MQTT 3.1.1 and MQTT 5 clients.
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
    /// the life of the process. Fails when a listen address does not parse,
    /// or is not loopback on a broker with neither `jwt` nor
    /// `allow_anonymous`.
    pub fn start(mut self) -> io::Result<()> {
        let parse = |addr: &str| {
            addr.parse::<SocketAddr>().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "mqtt: invalid listen address")
            })
        };
        let listen = parse(&self.listen)?;
        let listen_v5 = self.listen_v5.as_deref().map(parse).transpose()?;
        for addr in std::iter::once(listen).chain(listen_v5) {
            check_anonymous(addr, self.jwt.is_some(), self.allow_anonymous)?;
        }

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
            v5: listen_v5.map(|listen| {
                HashMap::from([(
                    "v5".to_owned(),
                    ServerSettings {
                        name: "goichi-v5".to_owned(),
                        listen,
                        tls: None,
                        next_connection_delay_ms: 1,
                        connections: connections.clone(),
                    },
                )])
            }),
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
