use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};

use super::balance::{Active, Balance, HealthCheck, Pool, Target};

const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

/// A layer-4 proxy: accepts TCP connections and pipes each one, byte for
/// byte, to an upstream such as a Postgres, MySQL or Redis server. It uses
/// the same balancing and health checks as the HTTP `Proxy`, probing a
/// target by opening a connection to it.
#[derive(Clone)]
pub struct TcpProxy {
    inner: Arc<TcpInner>,
}

struct TcpInner {
    pool: Pool,
    connect_timeout: Duration,
    retries: usize,
    health: Option<HealthCheck>,
}

/// Builds a `TcpProxy`.
pub struct TcpProxyBuilder {
    targets: Vec<Target>,
    balance: Balance,
    connect_timeout: Duration,
    retries: usize,
    health: Option<HealthCheck>,
}

impl TcpProxy {
    /// Starts a proxy to the given `host:port` upstreams, or `Target`s with
    /// weights.
    pub fn builder<I, T>(targets: I) -> TcpProxyBuilder
    where
        I: IntoIterator<Item = T>,
        T: Into<Target>,
    {
        TcpProxyBuilder {
            targets: targets.into_iter().map(Into::into).collect(),
            balance: Balance::RoundRobin,
            connect_timeout: Duration::from_secs(5),
            retries: 0,
            health: None,
        }
    }

    /// Binds `addr` and proxies connections until Ctrl-C or SIGTERM. A Go-style
    /// `":5432"` listens on every interface.
    pub async fn listen(self, addr: &str) -> io::Result<()> {
        let addr = match addr.strip_prefix(':') {
            Some(port) => format!("0.0.0.0:{port}"),
            None => addr.to_owned(),
        };
        self.serve(TcpListener::bind(addr).await?).await
    }

    /// Proxies connections from an already bound listener until Ctrl-C or
    /// SIGTERM. Open connections are not waited for.
    pub async fn serve(self, listener: TcpListener) -> io::Result<()> {
        let stopped = crate::stop::signals()?;
        tokio::pin!(stopped);
        self.start_health_checks();
        loop {
            let (client, peer) = tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok(accepted) => accepted,
                    Err(err) => {
                        eprintln!("goichi: tcp proxy accept failed: {err}");
                        tokio::time::sleep(ACCEPT_BACKOFF).await;
                        continue;
                    }
                },
                _ = &mut stopped => return Ok(()),
            };
            let proxy = self.clone();
            tokio::spawn(async move {
                proxy.pipe(client, &peer.ip().to_string()).await;
            });
        }
    }

    async fn pipe(&self, mut client: TcpStream, key: &str) {
        let inner = &self.inner;
        let mut tried = Vec::new();
        for _ in 0..=inner.retries {
            let Some(index) = inner.pool.pick(key, &tried) else {
                return;
            };
            tried.push(index);
            let upstream = inner.pool.upstreams[index].clone();
            let connected =
                tokio::time::timeout(inner.connect_timeout, TcpStream::connect(&upstream.address))
                    .await;
            let Ok(Ok(mut server)) = connected else {
                continue;
            };
            let _ = client.set_nodelay(true);
            let _ = server.set_nodelay(true);
            let _active = Active::on(&upstream);
            let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
            return;
        }
    }

    fn start_health_checks(&self) {
        let Some(check) = self.inner.health.clone() else {
            return;
        };
        let inner = self.inner.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(check.interval);
            loop {
                tick.tick().await;
                for upstream in &inner.pool.upstreams {
                    let ok = matches!(
                        tokio::time::timeout(check.timeout, TcpStream::connect(&upstream.address))
                            .await,
                        Ok(Ok(_))
                    );
                    upstream.record(ok, &check);
                }
            }
        });
    }
}

impl TcpProxyBuilder {
    /// The balancing strategy. Defaults to round robin.
    pub fn balance(mut self, balance: Balance) -> Self {
        self.balance = balance;
        self
    }

    /// Deadline for connecting to an upstream. Defaults to 5 seconds.
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// How many other targets to try when a connection to one fails.
    /// Defaults to 0.
    pub fn retries(mut self, retries: usize) -> Self {
        self.retries = retries;
        self
    }

    /// Probes the targets in the background by connecting to them, and
    /// skips unhealthy ones.
    pub fn health_check(mut self, check: HealthCheck) -> Self {
        self.health = Some(check);
        self
    }

    /// Finishes the proxy.
    ///
    /// # Panics
    ///
    /// When no target was given.
    pub fn build(self) -> TcpProxy {
        TcpProxy {
            inner: Arc::new(TcpInner {
                pool: Pool::new(self.targets, self.balance),
                connect_timeout: self.connect_timeout,
                retries: self.retries,
                health: self.health,
            }),
        }
    }
}
