//! A connection to the master that Redis Sentinel names, for the stores and
//! the pub/sub [`Broker`](crate::pubsub::Broker). Needs the `sentinel` feature.
//!
//! ```no_run
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! use goichi_redis::redis::ConnectionAddr;
//! use goichi_redis::redis::sentinel::{SentinelClientBuilder, SentinelServerType};
//! use goichi_redis::{pubsub, sentinel, session};
//!
//! let sentinels = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
//!     .map(|host| ConnectionAddr::Tcp(host.to_owned(), 26379));
//! let client = SentinelClientBuilder::new(sentinels, "mymaster", SentinelServerType::Master)?
//!     .set_client_to_sentinel_password("password of the Sentinels")
//!     .set_client_to_redis_password("password of Redis")
//!     .build()?;
//!
//! let conn = sentinel::Connection::new(client);
//! let store = session::Store::new(conn.clone());
//! let broker = pubsub::Broker::sentinel(conn);
//! # Ok(())
//! # }
//! ```
//!
//! After a failover the next command goes to the new master. Until the
//! Sentinels have chosen one, commands fail at once instead of waiting.
//!
//! Redis copies writes to its replicas after it has answered, so a failover
//! can lose the last ones: a session just made, a counted request, the key of
//! a request that runs. An old master that is cut off from the Sentinels goes
//! on taking writes that are lost later; `min-replicas-to-write 1` in
//! `redis.conf` makes it refuse them.
//!
//! The app sends its Redis password to whatever address a Sentinel names. Give
//! the Sentinels a password of their own and keep them out of reach of
//! clients, or use TLS.

use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use futures_util::FutureExt;
use futures_util::future::{BoxFuture, Shared};
use redis::aio::{ConnectionLike, MultiplexedConnection};
use redis::sentinel::SentinelClient;
use redis::{
    AsyncConnectionConfig, Cmd, ConnectionAddr, ErrorKind, Pipeline, RedisError, RedisFuture,
    RedisResult, Value,
};
use tokio::time::Instant;

const CHECK_EVERY: Duration = Duration::from_secs(5);
const CHECK_PAUSE: Duration = Duration::from_secs(1);
const RETRY_PAUSE: Duration = Duration::from_millis(100);

type Connecting = Shared<BoxFuture<'static, RedisResult<Link>>>;

/// A connection to the master of a Sentinel group that moves to the new master
/// after a failover. Clones share it.
#[derive(Clone)]
pub struct Connection {
    inner: Arc<Inner>,
}

struct Inner {
    client: tokio::sync::Mutex<SentinelClient>,
    config: AsyncConnectionConfig,
    state: Mutex<State>,
    checking: AtomicBool,
    db: AtomicI64,
}

#[derive(Default)]
struct State {
    link: Option<Link>,
    connecting: Option<Connecting>,
    failed: Option<(Instant, RedisError)>,
    checked: Option<Instant>,
    generation: u64,
}

#[derive(Clone)]
struct Link {
    conn: MultiplexedConnection,
    client: redis::Client,
    generation: u64,
}

impl Link {
    fn addr(&self) -> &ConnectionAddr {
        self.client.get_connection_info().addr()
    }
}

/// What an error says about the connection it came from.
enum Verdict {
    /// The server is not the master, and did nothing: ask again elsewhere.
    Refused,
    /// The connection is gone, and the command may have been carried out.
    Gone,
    /// The server may be the wrong one.
    Suspect,
    Fine,
}

fn verdict(err: &RedisError) -> Verdict {
    match err.code() {
        Some("READONLY" | "MASTERDOWN") => return Verdict::Refused,
        Some("NOREPLICAS" | "LOADING") => return Verdict::Suspect,
        _ => {}
    }
    // Redis before 7.0 wraps what a script ran into.
    if err.detail().is_some_and(|d| d.contains("-READONLY ")) {
        return Verdict::Refused;
    }
    if err.is_unrecoverable_error() {
        Verdict::Gone
    } else if err.is_io_error() {
        Verdict::Suspect
    } else {
        Verdict::Fine
    }
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection").finish_non_exhaustive()
    }
}

impl Connection {
    /// A connection to the master that `client` finds, made on first use. The
    /// client must be for `SentinelServerType::Master`.
    pub fn new(client: SentinelClient) -> Self {
        Self::with_config(client, AsyncConnectionConfig::new())
    }

    /// Like [`new`](Self::new), with the time limits of `config`.
    pub fn with_config(client: SentinelClient, config: AsyncConnectionConfig) -> Self {
        Self {
            inner: Arc::new(Inner {
                client: tokio::sync::Mutex::new(client),
                config,
                state: Mutex::new(State::default()),
                checking: AtomicBool::new(false),
                db: AtomicI64::new(0),
            }),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    async fn link(&self) -> RedisResult<Link> {
        let connecting = {
            let mut state = self.state();
            if let Some(link) = &state.link {
                let link = link.clone();
                if state.checked.is_none_or(|at| at.elapsed() >= CHECK_EVERY) {
                    state.checked = Some(Instant::now());
                    drop(state);
                    self.check(link.clone(), false);
                }
                return Ok(link);
            }
            if let Some((at, err)) = &state.failed
                && at.elapsed() < RETRY_PAUSE
            {
                return Err(err.clone());
            }
            match &state.connecting {
                Some(connecting) => connecting.clone(),
                None => {
                    let (this, owner) = (self.clone(), self.clone());
                    // A task of its own, so that a caller who gives up does not end it for
                    // the others.
                    let task = tokio::spawn(async move { this.connect().await });
                    let connecting = async move {
                        match task.await {
                            Ok(found) => found,
                            Err(_) => {
                                owner.state().connecting = None;
                                Err(RedisError::from((
                                    ErrorKind::Io,
                                    "connecting through Sentinel was stopped",
                                )))
                            }
                        }
                    }
                    .boxed()
                    .shared();
                    state.connecting = Some(connecting.clone());
                    connecting
                }
            }
        };
        connecting.await
    }

    async fn connect(&self) -> RedisResult<Link> {
        let found = self.open().await;
        let mut state = self.state();
        state.connecting = None;
        match found {
            Ok((client, conn)) => Ok(self.replace(&mut state, client, conn)),
            Err(err) => {
                state.failed = Some((Instant::now(), err.clone()));
                Err(err)
            }
        }
    }

    async fn open(&self) -> RedisResult<(redis::Client, MultiplexedConnection)> {
        let client = self.inner.client.lock().await.async_get_client().await?;
        let conn = self.dial(&client).await?;
        Ok((client, conn))
    }

    async fn dial(&self, client: &redis::Client) -> RedisResult<MultiplexedConnection> {
        let mut conn = client
            .get_multiplexed_async_connection_with_config(&self.inner.config)
            .await?;
        let role = redis::cmd("ROLE")
            .query_async::<Vec<Value>>(&mut conn)
            .await;
        if let Ok(role) = role
            && matches!(role.first(), Some(Value::BulkString(role)) if role == b"slave")
        {
            return Err(RedisError::from((
                ErrorKind::MasterNameNotFoundBySentinel,
                "the server Sentinel named is a replica",
            )));
        }
        Ok(conn)
    }

    fn replace(
        &self,
        state: &mut State,
        client: redis::Client,
        conn: MultiplexedConnection,
    ) -> Link {
        self.inner.db.store(conn.get_db(), Ordering::Relaxed);
        state.generation += 1;
        let link = Link {
            conn,
            client,
            generation: state.generation,
        };
        state.link = Some(link.clone());
        state.failed = None;
        state.checked = Some(Instant::now());
        link
    }

    fn forget(&self, link: &Link) {
        let mut state = self.state();
        if state
            .link
            .as_ref()
            .is_some_and(|now| now.generation == link.generation)
        {
            state.link = None;
        }
    }

    /// Asks the Sentinels in the background whether `link` is still the
    /// master, and moves away from it if not.
    fn check(&self, link: Link, suspect: bool) {
        if self.inner.checking.swap(true, Ordering::AcqRel) {
            return;
        }
        let this = self.clone();
        tokio::spawn(async move {
            let _done = Checking(&this.inner.checking);
            let found = this.inner.client.lock().await.async_get_client().await;
            // Without an answer the old connection may still be the right one.
            let Ok(client) = found else { return };
            if client.get_connection_info().addr() == link.addr() {
                if !suspect {
                    return;
                }
                let ping = redis::cmd("PING");
                let mut conn = link.conn.clone();
                if ping.query_async::<Value>(&mut conn).await.is_ok() {
                    return;
                }
            }
            if let Ok(conn) = this.dial(&client).await {
                let mut state = this.state();
                if state
                    .link
                    .as_ref()
                    .is_some_and(|now| now.generation == link.generation)
                {
                    this.replace(&mut state, client, conn);
                }
            }
        });
    }

    /// Acts on the error of a command, and says whether to send it again.
    fn after(&self, link: &Link, err: &RedisError) -> bool {
        match verdict(err) {
            Verdict::Refused => {
                self.forget(link);
                true
            }
            Verdict::Gone => {
                self.forget(link);
                false
            }
            Verdict::Suspect => {
                let mut state = self.state();
                if state.checked.is_none_or(|at| at.elapsed() >= CHECK_PAUSE) {
                    state.checked = Some(Instant::now());
                    drop(state);
                    self.check(link.clone(), true);
                }
                false
            }
            Verdict::Fine => false,
        }
    }

    /// The client of the master, for a connection of the caller's own.
    pub(crate) async fn master(&self) -> RedisResult<(redis::Client, ConnectionAddr)> {
        let link = self.link().await?;
        let addr = link.addr().clone();
        Ok((link.client, addr))
    }
}

struct Checking<'a>(&'a AtomicBool);

impl Drop for Checking<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl ConnectionLike for Connection {
    fn req_packed_command<'a>(&'a mut self, cmd: &'a Cmd) -> RedisFuture<'a, Value> {
        async move {
            let mut link = self.link().await?;
            let result = link.conn.req_packed_command(cmd).await;
            match &result {
                Err(err) if self.after(&link, err) => {}
                _ => return result,
            }
            let mut link = self.link().await?;
            let result = link.conn.req_packed_command(cmd).await;
            if let Err(err) = &result {
                self.after(&link, err);
            }
            result
        }
        .boxed()
    }

    fn req_packed_commands<'a>(
        &'a mut self,
        pipeline: &'a Pipeline,
        offset: usize,
        count: usize,
    ) -> RedisFuture<'a, Vec<Value>> {
        async move {
            let mut link = self.link().await?;
            let result = link.conn.req_packed_commands(pipeline, offset, count).await;
            match &result {
                Err(err) => {
                    self.after(&link, err);
                }
                Ok(values) => {
                    for value in values {
                        if let Value::ServerError(err) = value {
                            self.after(&link, &RedisError::from(err.clone()));
                        }
                    }
                }
            }
            result
        }
        .boxed()
    }

    fn get_db(&self) -> i64 {
        self.inner.db.load(Ordering::Relaxed)
    }
}
