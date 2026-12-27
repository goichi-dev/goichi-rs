//! How a running app stops: on a signal, or from code through a `Stopper`.

use std::future::Future;
#[cfg(not(target_family = "wasm"))]
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::sync::futures::OwnedNotified;

const GOODBYE: Duration = Duration::from_secs(1);
const STOPPING: u8 = 1;
const TIME_UP: u8 = 2;

/// Stops an app from code, as Ctrl-C and SIGTERM do: for a test, a Windows
/// service or an app that handles signals itself. Get one from
/// `App::stopper`; clones stop the same app.
#[derive(Clone, Debug)]
pub struct Stopper(pub(crate) Stop);

impl Stopper {
    /// Asks the app to stop and returns at once. `App::listen` returns when
    /// the requests that are running have finished, or after
    /// `Config::shutdown_timeout`. An app stopped before `listen` does not
    /// serve.
    pub fn stop(&self) {
        self.0.begin();
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Stop(Arc<Shared>);

#[derive(Debug)]
struct Shared {
    phase: AtomicU8,
    told: Arc<Notify>,
    goodbye: Duration,
    cut: AtomicBool,
}

impl Stop {
    /// For an app whose running requests have `limit` to finish.
    pub(crate) fn new(limit: Duration) -> Self {
        Self(Arc::new(Shared {
            phase: AtomicU8::new(0),
            told: Arc::default(),
            goodbye: GOODBYE.min(limit / 2),
            cut: AtomicBool::new(false),
        }))
    }

    /// How long what does not end by itself may go on after the stop: a
    /// connection without a running request, and a stream or WebSocket whose
    /// handler does not listen.
    pub(crate) fn goodbye(&self) -> Duration {
        self.0.goodbye
    }

    pub(crate) fn begin(&self) {
        self.enter(STOPPING);
    }

    /// Ends what still runs. `was_cut` says whether that was anything.
    pub(crate) fn end(&self) {
        self.enter(TIME_UP);
    }

    fn enter(&self, phase: u8) {
        self.0.phase.fetch_max(phase, Ordering::SeqCst);
        self.0.told.notify_waiters();
    }

    pub(crate) fn begun(&self) -> bool {
        self.0.phase.load(Ordering::SeqCst) >= STOPPING
    }

    pub(crate) fn was_cut(&self) -> bool {
        self.0.cut.load(Ordering::SeqCst)
    }

    pub(crate) async fn wait(&self) {
        self.reached(STOPPING).await;
    }

    async fn reached(&self, phase: u8) {
        loop {
            let told = self.0.told.notified();
            if self.0.phase.load(Ordering::SeqCst) >= phase {
                return;
            }
            told.await;
        }
    }

    /// Resolves when time is up for what is `running` still.
    pub(crate) async fn time_up(&self, running: impl FnOnce() -> bool) {
        self.reached(TIME_UP).await;
        if running() {
            self.0.cut.store(true, Ordering::SeqCst);
        }
    }

    /// Resolves `goodbye` after the stop.
    pub(crate) async fn said_goodbye(self) {
        let goodbye = self.goodbye();
        Stopping::new(self).await;
        tokio::time::sleep(goodbye).await;
    }

    /// Resolves when the handler of a stream has to go: soon after the stop,
    /// or when time is up if it `heard` of the stop and may be finishing.
    pub(crate) async fn dismissed(&self, heard: &AtomicBool) {
        self.clone().said_goodbye().await;
        if heard.load(Ordering::SeqCst) {
            self.time_up(|| true).await;
        }
    }
}

/// `Stop::wait` for what is polled with every request. All waiters share one
/// lock, so it is taken once for each task and a flag is read after that.
pub(crate) struct Stopping {
    stop: Stop,
    told: Pin<Box<OwnedNotified>>,
    waker: Option<Waker>,
}

impl Stopping {
    pub(crate) fn new(stop: Stop) -> Self {
        let told = Box::pin(stop.0.told.clone().notified_owned());
        Self {
            stop,
            told,
            waker: None,
        }
    }

    pub(crate) fn goodbye(&self) -> Duration {
        self.stop.goodbye()
    }
}

impl Future for Stopping {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = &mut *self;
        if this.stop.begun() {
            return Poll::Ready(());
        }
        if this.waker.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
            return Poll::Pending;
        }
        this.waker = Some(cx.waker().clone());
        this.told.as_mut().poll(cx)
    }
}

/// Resolves with the first signal that asks the process to stop. The process
/// listens for them from the moment this returns.
#[cfg(unix)]
pub(crate) fn signals() -> io::Result<impl Future<Output = ()> + Send> {
    use tokio::signal::unix::{SignalKind, signal};

    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    Ok(async move {
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
        }
    })
}

/// Resolves with the first event that asks the process to stop: Ctrl-C,
/// Ctrl-Break, a closed console window or the end of Windows.
#[cfg(windows)]
pub(crate) fn signals() -> io::Result<impl Future<Output = ()> + Send> {
    use tokio::signal::windows;

    let mut ctrl_c = windows::ctrl_c()?;
    let mut ctrl_break = windows::ctrl_break()?;
    let mut close = windows::ctrl_close()?;
    let mut shutdown = windows::ctrl_shutdown()?;
    Ok(async move {
        tokio::select! {
            _ = ctrl_c.recv() => {}
            _ = ctrl_break.recv() => {}
            _ = close.recv() => {}
            _ = shutdown.recv() => {}
        }
    })
}
