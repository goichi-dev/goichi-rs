use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_util::task::AtomicWaker;
use http_body::{Frame, SizeHint};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};

use crate::{Body, BoxError};

const UNSET: u64 = u64::MAX;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub(crate) read: Duration,
    pub(crate) write: Duration,
    pub(crate) idle: Duration,
}

pub(crate) struct ConnState {
    base: Instant,
    limits: Limits,
    active: AtomicUsize,
    upgraded: AtomicBool,
    idle_since: AtomicU64,
    first_byte: AtomicU64,
    reader: AtomicWaker,
}

impl ConnState {
    pub(crate) fn new(limits: Limits) -> Arc<Self> {
        Arc::new(Self {
            base: Instant::now(),
            limits,
            active: AtomicUsize::new(0),
            upgraded: AtomicBool::new(false),
            idle_since: AtomicU64::new(0),
            first_byte: AtomicU64::new(0),
            reader: AtomicWaker::new(),
        })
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

    pub(crate) fn upgrade(&self) {
        self.upgraded.store(true, Ordering::SeqCst);
        self.reader.wake();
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

    fn bytes_arrived(&self) {
        if self.active.load(Ordering::SeqCst) == 0 && !self.upgraded.load(Ordering::SeqCst) {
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

impl Drop for Active {
    fn drop(&mut self) {
        let state = &self.0;
        if state.active.fetch_sub(1, Ordering::SeqCst) == 1 {
            state.idle_since.store(state.now(), Ordering::SeqCst);
            state.first_byte.store(UNSET, Ordering::SeqCst);
            state.reader.wake();
        }
    }
}

pub(crate) struct ActiveBody {
    inner: Body,
    _active: Active,
}

impl ActiveBody {
    pub(crate) fn new(inner: Body, active: Active) -> Self {
        Self {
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
        }
    }

    fn write_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Error> {
        if !self.write_stalled {
            self.write_stalled = true;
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
                let Some(deadline) = this.state.read_deadline() else {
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
                self.write_stalled = false;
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
                self.write_stalled = false;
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
                self.write_stalled = false;
                ready
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.io).poll_shutdown(cx) {
            Poll::Pending => self.write_pending(cx).map(Err),
            ready => {
                self.write_stalled = false;
                ready
            }
        }
    }
}
