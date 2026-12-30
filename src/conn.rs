use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_util::task::AtomicWaker;
use http_body::{Frame, SizeHint};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc};
use tokio::time::{Instant, Sleep};

use crate::stop::{Stop, Stopping};
use crate::{Body, BoxError, BoxFuture};

const UNSET: u64 = u64::MAX;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub(crate) read: Duration,
    pub(crate) write: Duration,
    pub(crate) idle: Duration,
    pub(crate) requests: Option<usize>,
}

/// Counts the open connections of each address.
pub(crate) struct PerIp {
    limit: usize,
    open: Mutex<HashMap<IpAddr, usize>>,
}

impl PerIp {
    pub(crate) fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            limit,
            open: Mutex::default(),
        })
    }

    /// `None` when `ip` has its share already.
    pub(crate) fn enter(self: &Arc<Self>, ip: IpAddr) -> Option<Place> {
        let ip = crate::middleware::ratelimit::group(ip);
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        let count = open.entry(ip).or_insert(0);
        if *count >= self.limit {
            return None;
        }
        *count += 1;
        Some(Place {
            of: self.clone(),
            ip,
        })
    }
}

/// The place of one connection in `PerIp`, free again when dropped.
pub(crate) struct Place {
    of: Arc<PerIp>,
    ip: IpAddr,
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut open = self.of.open.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = open.get_mut(&self.ip) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.ip);
            }
        }
    }
}

/// What a connection holds until it and everything that came from it ended.
pub(crate) struct Open {
    _app: mpsc::Sender<Infallible>,
    _place: Option<Place>,
}

impl Open {
    pub(crate) fn new(app: mpsc::Sender<Infallible>, place: Option<Place>) -> Self {
        Self {
            _app: app,
            _place: place,
        }
    }
}

/// What a connection, its requests and its sockets share. The app does not
/// stop, within its limit, while one of them holds it.
pub(crate) struct ConnState {
    pub(crate) stop: Stop,
    pub(crate) peer: Option<SocketAddr>,
    _open: Option<Open>,
    requests: AtomicUsize,
    used_up: Notify,
    base: Instant,
    limits: Limits,
    active: AtomicUsize,
    upgraded: AtomicBool,
    heard: AtomicBool,
    write_stalled: AtomicBool,
    idle_since: AtomicU64,
    first_byte: AtomicU64,
    reader: AtomicWaker,
    polled: AtomicBool,
    quiet: AtomicBool,
}

impl ConnState {
    pub(crate) fn new(
        limits: Limits,
        stop: Stop,
        open: Option<Open>,
        peer: SocketAddr,
    ) -> Arc<Self> {
        Arc::new(Self {
            stop,
            peer: Some(peer),
            _open: open,
            requests: AtomicUsize::new(0),
            used_up: Notify::new(),
            base: Instant::now(),
            limits,
            active: AtomicUsize::new(0),
            upgraded: AtomicBool::new(false),
            heard: AtomicBool::new(false),
            write_stalled: AtomicBool::new(false),
            idle_since: AtomicU64::new(0),
            first_byte: AtomicU64::new(0),
            reader: AtomicWaker::new(),
            polled: AtomicBool::new(false),
            quiet: AtomicBool::new(false),
        })
    }

    /// Runs the task of the connection. When its last request ends, the reader has to look at
    /// its deadline again. On HTTP/1 that happens inside a poll that reads on by itself, and
    /// waking the task there would poll it once more for every request.
    pub(crate) async fn drive(&self, conn: impl Future<Output = ()>) {
        tokio::pin!(conn);
        std::future::poll_fn(|cx| {
            self.polled.store(true, Ordering::SeqCst);
            let done = conn.as_mut().poll(cx);
            self.polled.store(false, Ordering::SeqCst);
            if done.is_pending() && self.quiet.swap(false, Ordering::SeqCst) {
                cx.waker().wake_by_ref();
            }
            done
        })
        .await;
    }

    fn now(&self) -> u64 {
        u64::try_from(self.base.elapsed().as_nanos()).unwrap_or(u64::MAX - 1)
    }

    fn at(&self, nanos: u64) -> Instant {
        self.base + Duration::from_nanos(nanos)
    }

    pub(crate) fn begin(self: &Arc<Self>) -> Active {
        self.active.fetch_add(1, Ordering::SeqCst);
        self.first_byte.store(UNSET, Ordering::SeqCst);
        Active(self.clone())
    }

    /// Counts a request, and says whether the connection takes no more.
    pub(crate) fn is_last_request(&self) -> bool {
        let Some(limit) = self.limits.requests else {
            return false;
        };
        let last = self.requests.fetch_add(1, Ordering::Relaxed) + 1 >= limit;
        if last {
            self.used_up.notify_one();
        }
        last
    }

    /// Resolves when the connection has had all the requests it may have.
    pub(crate) async fn used_up(&self) {
        if self.limits.requests.is_none() {
            return std::future::pending().await;
        }
        self.used_up.notified().await;
    }

    pub(crate) fn upgrade(&self) {
        self.upgraded.store(true, Ordering::SeqCst);
        self.reader.wake();
    }

    /// Whether an upgraded socket got anything since this was last asked.
    pub(crate) fn heard(&self) -> bool {
        self.heard.swap(false, Ordering::SeqCst)
    }

    fn read_deadline(&self) -> Option<Instant> {
        if self.upgraded.load(Ordering::SeqCst) || self.active.load(Ordering::SeqCst) > 0 {
            return None;
        }
        let first = self.first_byte.load(Ordering::SeqCst);
        Some(if first == UNSET {
            self.at(self.idle_since.load(Ordering::SeqCst)) + self.limits.idle
        } else {
            self.at(first) + self.limits.read
        })
    }

    /// Whether a request is running or its answer still has to go out.
    pub(crate) fn is_busy(&self) -> bool {
        self.quiet_since().is_none() || self.write_stalled.load(Ordering::SeqCst)
    }

    /// Since when no request has been running, or `None` while one is.
    fn quiet_since(&self) -> Option<Instant> {
        (self.active.load(Ordering::SeqCst) == 0)
            .then(|| self.at(self.idle_since.load(Ordering::SeqCst)))
    }

    fn bytes_arrived(&self) {
        if self.upgraded.load(Ordering::SeqCst) {
            self.heard.store(true, Ordering::SeqCst);
        } else if self.active.load(Ordering::SeqCst) == 0 {
            let _ = self.first_byte.compare_exchange(
                UNSET,
                self.now(),
                Ordering::SeqCst,
                Ordering::SeqCst,
            );
        }
    }
}

pub(crate) struct Active(Arc<ConnState>);

impl Active {
    pub(crate) fn state(&self) -> &ConnState {
        &self.0
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        let state = &self.0;
        state.idle_since.store(state.now(), Ordering::SeqCst);
        if state.active.fetch_sub(1, Ordering::SeqCst) == 1 {
            state.first_byte.store(UNSET, Ordering::SeqCst);
            state.quiet.store(true, Ordering::SeqCst);
            if !state.polled.load(Ordering::SeqCst) {
                state.reader.wake();
            }
        }
    }
}

pub(crate) struct ActiveBody {
    inner: Body,
    _active: Active,
    dismissed: Option<BoxFuture<()>>,
}

impl ActiveBody {
    /// `endless` is a stream that has no end of its own, and gets one soon
    /// after the app stops.
    pub(crate) fn new(inner: Body, active: Active, endless: bool) -> Self {
        let stop = &active.0.stop;
        Self {
            dismissed: endless.then(|| Box::pin(stop.clone().said_goodbye()) as _),
            inner,
            _active: active,
        }
    }
}

impl http_body::Body for ActiveBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if let Some(dismissed) = &mut self.dismissed
            && dismissed.as_mut().poll(cx).is_ready()
        {
            return Poll::Ready(None);
        }
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

pub(crate) struct Guarded<I> {
    io: I,
    state: Arc<ConnState>,
    read_sleep: Pin<Box<Sleep>>,
    write_sleep: Pin<Box<Sleep>>,
    write_stalled: bool,
    stopping: Option<Stopping>,
    stopped: Option<Instant>,
}

impl<I> Guarded<I> {
    pub(crate) fn new(io: I, state: Arc<ConnState>) -> Self {
        let far = Instant::now() + Duration::from_secs(86_400 * 365);
        Self {
            io,
            state,
            read_sleep: Box::pin(tokio::time::sleep_until(far)),
            write_sleep: Box::pin(tokio::time::sleep_until(far)),
            write_stalled: false,
            stopping: None,
            stopped: None,
        }
    }

    /// Whether the app stops. `serve_connection` wakes the reader then; a
    /// socket that was upgraded is read elsewhere and listens for itself.
    fn stopping(&mut self, cx: &mut Context<'_>) -> bool {
        let state = &self.state;
        if !state.upgraded.load(Ordering::SeqCst) {
            return state.stop.begun();
        }
        let stopping = self
            .stopping
            .get_or_insert_with(|| Stopping::new(state.stop.clone()));
        Pin::new(stopping).poll(cx).is_ready()
    }

    /// When a read that gets nothing gives up: soon after the app stops, if no
    /// request is running.
    fn read_deadline(&mut self, cx: &mut Context<'_>) -> Option<Instant> {
        let deadline = self.state.read_deadline();
        if !self.stopping(cx) || self.write_stalled {
            return deadline;
        }
        let stopped = *self.stopped.get_or_insert_with(Instant::now);
        let Some(quiet) = self.state.quiet_since() else {
            return deadline;
        };
        let goodbye = quiet.max(stopped) + self.state.stop.goodbye();
        Some(deadline.map_or(goodbye, |d| d.min(goodbye)))
    }

    fn write_done(&mut self) {
        if self.write_stalled {
            self.write_stalled = false;
            self.state.write_stalled.store(false, Ordering::SeqCst);
        }
    }

    fn write_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Error> {
        if !self.write_stalled {
            self.write_stalled = true;
            self.state.write_stalled.store(true, Ordering::SeqCst);
            let deadline = Instant::now() + self.state.limits.write;
            self.write_sleep.as_mut().reset(deadline);
        }
        match self.write_sleep.as_mut().poll(cx) {
            Poll::Ready(()) => Poll::Ready(io::Error::new(
                io::ErrorKind::TimedOut,
                "client stopped reading",
            )),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<I: AsyncRead + Unpin> AsyncRead for Guarded<I> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let before = buf.filled().len();
        match Pin::new(&mut this.io).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if buf.filled().len() > before {
                    this.state.bytes_arrived();
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => {
                this.state.reader.register(cx.waker());
                this.state.quiet.store(false, Ordering::SeqCst);
                let Some(deadline) = this.read_deadline(cx) else {
                    return Poll::Pending;
                };
                if this.read_sleep.deadline() != deadline {
                    this.read_sleep.as_mut().reset(deadline);
                }
                match this.read_sleep.as_mut().poll(cx) {
                    Poll::Ready(()) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "connection idle or request too slow",
                    ))),
                    Poll::Pending => Poll::Pending,
                }
            }
        }
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for Guarded<I> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.io).poll_write(cx, data) {
            Poll::Pending => self.write_pending(cx).map(Err),
            ready => {
                self.write_done();
                ready
            }
        }
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.io).poll_write_vectored(cx, bufs) {
            Poll::Pending => self.write_pending(cx).map(Err),
            ready => {
                self.write_done();
                ready
            }
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.io).poll_flush(cx) {
            Poll::Pending => self.write_pending(cx).map(Err),
            ready => {
                self.write_done();
                ready
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.io).poll_shutdown(cx) {
            Poll::Pending => self.write_pending(cx).map(Err),
            ready => {
                self.write_done();
                ready
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::task::{Wake, Waker};

    use tokio::io::duplex;

    use super::*;

    #[derive(Default)]
    struct Count(AtomicUsize);

    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn state() -> Arc<ConnState> {
        let limits = Limits {
            read: Duration::from_secs(60),
            write: Duration::from_secs(60),
            idle: Duration::from_secs(120),
            requests: None,
        };
        let peer = SocketAddr::from(([127, 0, 0, 1], 1));
        ConnState::new(limits, Stop::new(Duration::from_secs(5)), None, peer)
    }

    /// Polls a connection once in which a request ends, and says how often its task was woken.
    fn wakes(reads_on: bool) -> (usize, bool) {
        let state = state();
        let (_client, io) = duplex(64);
        let mut io = Guarded::new(io, state.clone());
        let count = Arc::new(Count::default());
        let waker = Waker::from(count.clone());
        let mut active = Some(state.begin());
        let conn = std::future::poll_fn(|cx| {
            let mut buf = [0; 8];
            let mut buf = ReadBuf::new(&mut buf);
            assert!(Pin::new(&mut io).poll_read(cx, &mut buf).is_pending());
            active = None;
            if reads_on {
                assert!(Pin::new(&mut io).poll_read(cx, &mut buf).is_pending());
            }
            Poll::Pending
        });
        {
            let driven = std::pin::pin!(state.drive(conn));
            assert!(driven.poll(&mut Context::from_waker(&waker)).is_pending());
        }
        let far = Instant::now() + Duration::from_secs(1000);
        let armed = io.read_sleep.deadline() < far;
        (count.0.load(Ordering::SeqCst), armed)
    }

    #[tokio::test]
    async fn a_connection_that_reads_on_is_not_polled_again() {
        assert_eq!(wakes(true), (0, true));
    }

    #[tokio::test]
    async fn a_connection_that_does_not_read_on_is_woken_to_arm_its_deadline() {
        assert_eq!(wakes(false), (1, false));
    }

    #[tokio::test]
    async fn a_request_that_ends_elsewhere_wakes_the_reader() {
        let state = state();
        let (_client, io) = duplex(64);
        let mut io = Guarded::new(io, state.clone());
        let count = Arc::new(Count::default());
        let waker = Waker::from(count.clone());
        let active = state.begin();
        let conn = std::future::poll_fn(|cx| {
            let mut buf = [0; 8];
            Pin::new(&mut io)
                .poll_read(cx, &mut ReadBuf::new(&mut buf))
                .map(drop)
        });
        let mut driven = std::pin::pin!(state.drive(conn));
        let cx = &mut Context::from_waker(&waker);
        assert!(driven.as_mut().poll(cx).is_pending());
        drop(active);
        assert_eq!(count.0.load(Ordering::SeqCst), 1);
        assert!(driven.as_mut().poll(cx).is_pending());
        assert_eq!(count.0.load(Ordering::SeqCst), 1);
    }
}
