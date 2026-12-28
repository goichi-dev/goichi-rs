use std::io;
use std::net::SocketAddr;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes, BytesMut};
use futures_util::FutureExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;

use super::balance::{Active, Balance, HealthCheck, Pool, Target};
use crate::stop::{Stop, Stopper, Stopping};
use crate::{BoxError, BoxFuture};

const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);
const CHUNK: usize = 16 * 1024;
const LOG_EVERY: Duration = Duration::from_secs(1);
const STOP_WAIT: Duration = Duration::from_secs(5);

#[cfg(feature = "tls")]
type Acceptor = crate::tls::config::Acceptor;
#[cfg(not(feature = "tls"))]
#[derive(Clone)]
enum Acceptor {}

type Hook = Box<dyn Fn(TcpConn) -> BoxFuture<Result<(), BoxError>> + Send + Sync>;
type DataHook = Box<dyn Fn(TcpConn, Bytes) -> BoxFuture<Result<Bytes, BoxError>> + Send + Sync>;
type ErrorHook = Box<dyn Fn(&TcpConn, &BoxError) + Send + Sync>;

trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}

/// A layer-4 proxy: accepts TCP connections and pipes each one, byte for
/// byte, to an upstream such as a Postgres, MySQL or Redis server. It uses
/// the same balancing and health checks as the HTTP `Proxy`, probing a
/// target by opening a connection to it.
///
/// Hooks see each connection and its bytes, to refuse a client, to check what
/// it sends or to count. The proxy itself asks nobody for a password: that is
/// the upstream's part.
///
/// ```no_run
/// use std::time::Duration;
/// use goichi::proxy::TcpProxy;
///
/// # async fn run() -> std::io::Result<()> {
/// TcpProxy::builder(["10.0.0.7:5432"])
///     .max_connections(500)
///     .idle_timeout(Duration::from_secs(300))
///     .on_connect(|c| async move {
///         if !c.peer_addr().ip().is_loopback() {
///             return Err("not from here".into());
///         }
///         Ok(())
///     })
///     .on_close(|c| async move {
///         println!("{}: {} up, {} down", c.peer_addr(), c.sent(), c.received());
///     })
///     .build()
///     .listen(":5432")
///     .await
/// # }
/// ```
#[derive(Clone)]
pub struct TcpProxy {
    inner: Arc<TcpInner>,
}

struct TcpInner {
    pool: Pool,
    connect_timeout: Duration,
    idle_timeout: Option<Duration>,
    slots: Option<(Arc<Semaphore>, usize)>,
    retries: usize,
    health: Option<HealthCheck>,
    on_connect: Option<Hook>,
    on_client_data: Option<DataHook>,
    on_upstream_data: Option<DataHook>,
    on_close: Option<Hook>,
    on_error: Option<ErrorHook>,
    #[cfg(feature = "proxy-tls")]
    tls: Option<tokio_rustls::TlsConnector>,
    stop: Stop,
    logged: Mutex<(Option<Instant>, u64)>,
}

/// Builds a `TcpProxy`.
pub struct TcpProxyBuilder {
    targets: Vec<Target>,
    balance: Balance,
    connect_timeout: Duration,
    idle_timeout: Option<Duration>,
    max_connections: Option<usize>,
    retries: usize,
    health: Option<HealthCheck>,
    on_connect: Option<Hook>,
    on_client_data: Option<DataHook>,
    on_upstream_data: Option<DataHook>,
    on_close: Option<Hook>,
    on_error: Option<ErrorHook>,
    #[cfg(feature = "proxy-tls")]
    tls: Option<rustls::ClientConfig>,
}

/// One connection through a `TcpProxy`, as its hooks see it. Clones are the
/// same connection.
#[derive(Clone)]
pub struct TcpConn(Arc<Shared>);

struct Shared {
    peer: SocketAddr,
    target: OnceLock<String>,
    values: Mutex<http::Extensions>,
    sent: AtomicU64,
    received: AtomicU64,
}

impl TcpConn {
    fn new(peer: SocketAddr) -> Self {
        Self(Arc::new(Shared {
            peer: SocketAddr::new(peer.ip().to_canonical(), peer.port()),
            target: OnceLock::new(),
            values: Mutex::default(),
            sent: AtomicU64::new(0),
            received: AtomicU64::new(0),
        }))
    }

    /// The address of the client. An IPv4 client is an IPv4 address here,
    /// also on a listener for IPv6.
    pub fn peer_addr(&self) -> SocketAddr {
        self.0.peer
    }

    /// The upstream this connection goes to, `None` until it is connected.
    pub fn target(&self) -> Option<&str> {
        self.0.target.get().map(String::as_str)
    }

    /// Bytes written to the upstream so far.
    pub fn sent(&self) -> u64 {
        self.0.sent.load(Ordering::Relaxed)
    }

    /// Bytes written to the client so far.
    pub fn received(&self) -> u64 {
        self.0.received.load(Ordering::Relaxed)
    }

    /// Stores a value for the other hooks of this connection, replacing any
    /// earlier value of the same type.
    pub fn set<T: Clone + Send + Sync + 'static>(&self, value: T) {
        self.values().insert(value);
    }

    /// A copy of the value of this type that `set` stored.
    pub fn get<T: Clone + Send + Sync + 'static>(&self) -> Option<T> {
        self.values().get::<T>().cloned()
    }

    fn values(&self) -> std::sync::MutexGuard<'_, http::Extensions> {
        self.0.values.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl std::fmt::Debug for TcpConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpConn")
            .field("peer_addr", &self.peer_addr())
            .field("target", &self.target())
            .field("sent", &self.sent())
            .field("received", &self.received())
            .finish()
    }
}

/// Ends the health checks when the proxy stops serving.
struct Checks(Option<JoinHandle<()>>);

impl Drop for Checks {
    fn drop(&mut self) {
        if let Some(checks) = &self.0 {
            checks.abort();
        }
    }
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
            idle_timeout: None,
            max_connections: None,
            retries: 0,
            health: None,
            on_connect: None,
            on_client_data: None,
            on_upstream_data: None,
            on_close: None,
            on_error: None,
            #[cfg(feature = "proxy-tls")]
            tls: None,
        }
    }

    /// A handle that stops this proxy from code, as Ctrl-C does.
    pub fn stopper(&self) -> Stopper {
        Stopper(self.inner.stop.clone())
    }

    /// Binds `addr` and proxies connections until Ctrl-C or SIGTERM. A Go-style
    /// `":5432"` listens on every interface.
    pub async fn listen(self, addr: &str) -> io::Result<()> {
        self.serve(bind(addr).await?).await
    }

    /// Proxies connections from an already bound listener until Ctrl-C or
    /// SIGTERM. Open connections are closed then, and `on_close` has 5 seconds
    /// to finish.
    pub async fn serve(self, listener: TcpListener) -> io::Result<()> {
        self.run(listener, None).await
    }

    /// As `listen`, with TLS from the first byte between the client and this
    /// proxy.
    #[cfg(feature = "tls")]
    pub async fn listen_tls(self, addr: &str, tls: crate::tls::TlsConfig) -> io::Result<()> {
        self.serve_tls(bind(addr).await?, tls).await
    }

    /// As `serve`, with TLS from the first byte between the client and this
    /// proxy.
    #[cfg(feature = "tls")]
    pub async fn serve_tls(
        self,
        listener: TcpListener,
        tls: crate::tls::TlsConfig,
    ) -> io::Result<()> {
        self.run(listener, Some(tls.raw_acceptor())).await
    }

    async fn run(self, listener: TcpListener, tls: Option<Acceptor>) -> io::Result<()> {
        let inner = &self.inner;
        let signals = crate::stop::signals()?;
        if inner.stop.begun() {
            return Ok(());
        }
        let _checks = Checks(self.start_health_checks());
        let (open, mut closed) = mpsc::channel::<()>(1);
        let stopped = async {
            tokio::select! {
                _ = signals => inner.stop.begin(),
                _ = inner.stop.wait() => {}
            }
        };
        tokio::pin!(stopped);
        loop {
            let (client, peer) = tokio::select! {
                biased;
                _ = &mut stopped => break,
                accepted = listener.accept() => match accepted {
                    Ok(accepted) => accepted,
                    Err(err) => {
                        eprintln!("goichi: tcp proxy accept failed: {err}");
                        tokio::time::sleep(ACCEPT_BACKOFF).await;
                        continue;
                    }
                },
            };
            let conn = TcpConn::new(peer);
            let slot = match &inner.slots {
                None => None,
                Some((slots, limit)) => match slots.clone().try_acquire_owned() {
                    Ok(slot) => Some(slot),
                    Err(_) => {
                        drop(client);
                        let limit = format!("connection limit of {limit} reached");
                        inner.report(&conn, limit.into());
                        continue;
                    }
                },
            };
            let (inner, tls, open) = (inner.clone(), tls.clone(), open.clone());
            tokio::spawn(async move {
                inner.handle(conn, client, tls).await;
                drop(slot);
                drop(open);
            });
        }
        drop(listener);
        drop(open);
        let _ = tokio::time::timeout(STOP_WAIT, closed.recv()).await;
        Ok(())
    }

    fn start_health_checks(&self) -> Option<JoinHandle<()>> {
        let check = self.inner.health.clone()?;
        let inner = self.inner.clone();
        Some(tokio::spawn(async move {
            let mut tick = tokio::time::interval(check.interval);
            loop {
                tick.tick().await;
                let probes = inner.pool.upstreams.iter().map(|upstream| async {
                    let probe = inner.connect(&upstream.address, check.timeout).await;
                    upstream.record(probe.is_ok(), &check);
                });
                futures_util::future::join_all(probes).await;
            }
        }))
    }
}

impl TcpInner {
    async fn handle(&self, conn: TcpConn, client: TcpStream, tls: Option<Acceptor>) {
        let ended = tokio::select! {
            biased;
            _ = Stopping::new(self.stop.clone()) => None,
            ended = AssertUnwindSafe(self.pipe(&conn, client, tls)).catch_unwind() => Some(ended),
        };
        match ended {
            Some(Ok(Err(err))) => self.report(&conn, err),
            Some(Err(_)) => self.log("a hook panicked"),
            _ => {}
        }
        if let Some(on_close) = &self.on_close
            && conn.target().is_some()
        {
            let _ = AssertUnwindSafe(async { on_close(conn).await })
                .catch_unwind()
                .await;
        }
    }

    async fn pipe(
        &self,
        conn: &TcpConn,
        client: TcpStream,
        tls: Option<Acceptor>,
    ) -> Result<(), BoxError> {
        if let Some(on_connect) = &self.on_connect {
            on_connect(conn.clone()).await?;
        }
        let _ = client.set_nodelay(true);
        let client: Box<dyn Io> = match tls {
            None => Box::new(client),
            #[cfg(feature = "tls")]
            Some(acceptor) => match acceptor.accept(client, conn.peer_addr()).await {
                Some((stream, _)) => Box::new(stream),
                None => return Ok(()),
            },
            #[cfg(not(feature = "tls"))]
            Some(never) => match never {},
        };
        let key = conn.peer_addr().ip().to_string();
        let mut failed = None;
        let mut tried = Vec::new();
        for _ in 0..=self.retries {
            let Some(index) = self.pool.pick(&key, &tried) else {
                break;
            };
            tried.push(index);
            let upstream = self.pool.upstreams[index].clone();
            match self.connect(&upstream.address, self.connect_timeout).await {
                Ok(server) => {
                    let _active = Active::on(&upstream);
                    let _ = conn.0.target.set(upstream.address.clone());
                    return self.relay(conn, client, server).await;
                }
                Err(err) => failed = Some(format!("connect to {}: {err}", upstream.address)),
            }
        }
        Err(failed
            .unwrap_or_else(|| "no healthy target".to_owned())
            .into())
    }

    async fn connect(&self, address: &str, limit: Duration) -> Result<Box<dyn Io>, BoxError> {
        let connecting = async {
            let stream = TcpStream::connect(address).await?;
            let _ = stream.set_nodelay(true);
            #[cfg(feature = "proxy-tls")]
            if let Some(tls) = &self.tls {
                let (host, _) = host_port(address).ok_or("not host:port")?;
                let name = rustls::pki_types::ServerName::try_from(host.to_owned())?;
                return Ok(Box::new(tls.connect(name, stream).await?) as Box<dyn Io>);
            }
            Ok(Box::new(stream) as Box<dyn Io>)
        };
        match tokio::time::timeout(limit, connecting).await {
            Ok(connected) => connected,
            Err(_) => Err(format!("no answer within {limit:?}").into()),
        }
    }

    async fn relay(
        &self,
        conn: &TcpConn,
        client: Box<dyn Io>,
        server: Box<dyn Io>,
    ) -> Result<(), BoxError> {
        let (from_client, to_client) = tokio::io::split(client);
        let (from_server, to_server) = tokio::io::split(server);
        let last = Mutex::new(Instant::now());
        let up = Way {
            conn,
            hook: self.on_client_data.as_ref(),
            moved: &conn.0.sent,
            last: &last,
        };
        let down = Way {
            conn,
            hook: self.on_upstream_data.as_ref(),
            moved: &conn.0.received,
            last: &last,
        };
        let both = async {
            tokio::try_join!(
                up.copy(from_client, to_server),
                down.copy(from_server, to_client)
            )
        };
        tokio::select! {
            ended = both => ended.map(|_| ()),
            limit = self.idle(&last) => Err(format!("no bytes for {limit:?}").into()),
        }
    }

    async fn idle(&self, last: &Mutex<Instant>) -> Duration {
        let Some(limit) = self.idle_timeout else {
            return std::future::pending().await;
        };
        loop {
            let silent = last
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .elapsed();
            if silent >= limit {
                return limit;
            }
            tokio::time::sleep(limit - silent).await;
        }
    }

    fn report(&self, conn: &TcpConn, err: BoxError) {
        if hung_up(&err) {
            return;
        }
        match &self.on_error {
            Some(hook) => {
                let _ = std::panic::catch_unwind(AssertUnwindSafe(|| hook(conn, &err)));
            }
            None => self.log(&format!("{}: {err}", conn.peer_addr())),
        }
    }

    /// At most one line a second: clients decide how often this is called.
    fn log(&self, line: &str) {
        let mut logged = self.logged.lock().unwrap_or_else(PoisonError::into_inner);
        if logged.0.is_some_and(|at| at.elapsed() < LOG_EVERY) {
            logged.1 += 1;
            return;
        }
        let more = std::mem::take(&mut logged.1);
        logged.0 = Some(Instant::now());
        drop(logged);
        let line = line.escape_debug();
        match more {
            0 => eprintln!("goichi: tcp proxy: {line}"),
            _ => eprintln!("goichi: tcp proxy: {line} ({more} more since the last line)"),
        }
    }
}

/// One direction of a connection.
struct Way<'a> {
    conn: &'a TcpConn,
    hook: Option<&'a DataHook>,
    moved: &'a AtomicU64,
    last: &'a Mutex<Instant>,
}

impl Way<'_> {
    async fn copy(
        &self,
        mut from: ReadHalf<Box<dyn Io>>,
        mut to: WriteHalf<Box<dyn Io>>,
    ) -> Result<(), BoxError> {
        let mut buf = BytesMut::new();
        loop {
            buf.reserve(CHUNK);
            if from.read_buf(&mut buf).await? == 0 {
                let _ = to.shutdown().await;
                return Ok(());
            }
            self.touch();
            let mut chunk = buf.split().freeze();
            if let Some(hook) = self.hook {
                chunk = hook(self.conn.clone(), chunk).await?;
            }
            while chunk.has_remaining() {
                let n = to.write(&chunk).await?;
                if n == 0 {
                    return Err(io::Error::from(io::ErrorKind::WriteZero).into());
                }
                chunk.advance(n);
                self.moved.fetch_add(n as u64, Ordering::Relaxed);
                self.touch();
            }
            to.flush().await?;
        }
    }

    fn touch(&self) {
        *self.last.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now();
    }
}

async fn bind(addr: &str) -> io::Result<TcpListener> {
    match addr.strip_prefix(':') {
        Some(port) => TcpListener::bind(format!("0.0.0.0:{port}")).await,
        None => TcpListener::bind(addr).await,
    }
}

/// Whether this is how a connection ends every day, and no fault.
fn hung_up(err: &BoxError) -> bool {
    err.downcast_ref::<io::Error>().is_some_and(|err| {
        matches!(
            err.kind(),
            io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::NotConnected
                | io::ErrorKind::UnexpectedEof
        )
    })
}

fn host_port(address: &str) -> Option<(&str, u16)> {
    let (host, port) = address.rsplit_once(':')?;
    let host = match host.strip_prefix('[') {
        Some(host) => host.strip_suffix(']').filter(|h| h.contains(':'))?,
        None => Some(host).filter(|h| !h.contains(':'))?,
    };
    let odd = |c: char| "@/?#[]".contains(c) || c.is_whitespace() || c.is_control();
    if host.is_empty() || host.contains(odd) || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((host, port.parse().ok().filter(|&p| p != 0)?))
}

impl TcpProxyBuilder {
    /// The balancing strategy. Defaults to round robin.
    pub fn balance(mut self, balance: Balance) -> Self {
        self.balance = balance;
        self
    }

    /// Deadline for connecting to an upstream, its TLS handshake included.
    /// Defaults to 5 seconds.
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Closes a connection after this long without a byte in either
    /// direction. Without it a silent connection stays open, as the pools of
    /// database clients expect.
    ///
    /// # Panics
    ///
    /// When `timeout` is zero.
    pub fn idle_timeout(mut self, timeout: Duration) -> Self {
        assert!(
            !timeout.is_zero(),
            "TcpProxy: idle_timeout must be greater than zero"
        );
        self.idle_timeout = Some(timeout);
        self
    }

    /// How many connections may be open at the same time; one more is closed
    /// at once. Without it there is no limit.
    ///
    /// # Panics
    ///
    /// When `n` is zero.
    pub fn max_connections(mut self, n: usize) -> Self {
        assert!(n > 0, "TcpProxy: max_connections must be greater than zero");
        self.max_connections = Some(n.min(Semaphore::MAX_PERMITS));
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

    /// Runs when a client has connected and before an upstream is chosen. An
    /// error closes the connection, so this is the place for a list of
    /// permitted addresses.
    pub fn on_connect<F, Fut>(mut self, hook: F) -> Self
    where
        F: Fn(TcpConn) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), BoxError>> + Send + 'static,
    {
        self.on_connect = Some(Box::new(move |conn| Box::pin(hook(conn))));
        self
    }

    /// Gets the bytes of the client before the upstream does and returns
    /// those to send on. Empty bytes send nothing, an error closes the
    /// connection.
    ///
    /// The bytes come as they arrive on the network: a message of the
    /// protocol may be split over several calls, and one call may hold
    /// several messages. A hook that looks for a command has to put them
    /// together first, or a client gets past it by sending the command in two
    /// parts. `TcpConn::set` keeps what is not complete yet.
    pub fn on_client_data<F, Fut, B>(mut self, hook: F) -> Self
    where
        F: Fn(TcpConn, Bytes) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<B, BoxError>> + Send + 'static,
        B: Into<Bytes>,
    {
        self.on_client_data = Some(data_hook(hook));
        self
    }

    /// As `on_client_data`, for the bytes that go back to the client.
    pub fn on_upstream_data<F, Fut, B>(mut self, hook: F) -> Self
    where
        F: Fn(TcpConn, Bytes) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<B, BoxError>> + Send + 'static,
        B: Into<Bytes>,
    {
        self.on_upstream_data = Some(data_hook(hook));
        self
    }

    /// Runs once for each connection that reached an upstream, when it has
    /// ended: `TcpConn::sent` and `TcpConn::received` say how much went
    /// through.
    pub fn on_close<F, Fut>(mut self, hook: F) -> Self
    where
        F: Fn(TcpConn) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.on_close = Some(Box::new(move |conn| {
            let done = hook(conn);
            Box::pin(async move {
                done.await;
                Ok(())
            })
        }));
        self
    }

    /// Gets what ended a connection: the error of a hook, an upstream that
    /// does not answer, a limit. A client or upstream that hangs up is not an
    /// error. Without it the errors go to standard error, at most one line a
    /// second. It must not block.
    pub fn on_error(mut self, hook: impl Fn(&TcpConn, &BoxError) + Send + Sync + 'static) -> Self {
        self.on_error = Some(Box::new(hook));
        self
    }

    /// Speaks TLS to the upstreams, from the first byte, and checks their
    /// certificates against the root certificates of the system. The name in
    /// the certificate has to be the host of the target.
    ///
    /// Postgres (before 17) and MySQL start in plain text and change to TLS
    /// later, which passes through this proxy as it is without this option.
    #[cfg(feature = "proxy-tls")]
    pub fn tls(self) -> Self {
        self.tls_config(super::system_tls())
    }

    /// As `tls`, with a configuration of your own, such as for a private
    /// certificate authority, a client certificate or ALPN.
    #[cfg(feature = "proxy-tls")]
    pub fn tls_config(mut self, config: rustls::ClientConfig) -> Self {
        self.tls = Some(config);
        self
    }

    /// Finishes the proxy.
    ///
    /// # Panics
    ///
    /// When no target was given or one is not `host:port`.
    pub fn build(self) -> TcpProxy {
        for (i, target) in self.targets.iter().enumerate() {
            assert!(
                host_port(&target.address).is_some(),
                "TcpProxy: target {} is not host:port",
                i + 1
            );
        }
        TcpProxy {
            inner: Arc::new(TcpInner {
                pool: Pool::new(self.targets, self.balance),
                connect_timeout: self.connect_timeout,
                idle_timeout: self.idle_timeout,
                slots: self
                    .max_connections
                    .map(|n| (Arc::new(Semaphore::new(n)), n)),
                retries: self.retries,
                health: self.health,
                on_connect: self.on_connect,
                on_client_data: self.on_client_data,
                on_upstream_data: self.on_upstream_data,
                on_close: self.on_close,
                on_error: self.on_error,
                #[cfg(feature = "proxy-tls")]
                tls: self.tls.map(|config| Arc::new(config).into()),
                stop: Stop::new(STOP_WAIT),
                logged: Mutex::default(),
            }),
        }
    }
}

fn data_hook<F, Fut, B>(hook: F) -> DataHook
where
    F: Fn(TcpConn, Bytes) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<B, BoxError>> + Send + 'static,
    B: Into<Bytes>,
{
    Box::new(move |conn, data| {
        let out = hook(conn, data);
        Box::pin(async move { Ok(out.await?.into()) })
    })
}

#[cfg(test)]
mod tests {
    use super::host_port;

    #[test]
    fn a_target_is_host_and_port() {
        assert_eq!(host_port("db:5432"), Some(("db", 5432)));
        assert_eq!(host_port("10.0.0.7:1"), Some(("10.0.0.7", 1)));
        assert_eq!(host_port("[::1]:5432"), Some(("::1", 5432)));
        for bad in [
            "",
            "db",
            ":5432",
            "db:",
            "db:0",
            "db:65536",
            "db:+1",
            "::1:5432",
            "[db]:1",
            "[]:1",
            "tcp://db:5432",
            "user:pass@db:5432",
            "d b:1",
        ] {
            assert_eq!(host_port(bad), None, "{bad}");
        }
    }
}
