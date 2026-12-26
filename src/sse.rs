//! Server-sent events. Start a stream with `Context::sse`.

use std::convert::Infallible;
use std::fmt;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use futures_util::{FutureExt, StreamExt};
use http_body::Frame;
use http_body_util::StreamBody;
use hyper::StatusCode;
use hyper::header::{CACHE_CONTROL, CONTENT_TYPE, HeaderValue};
use serde::Serialize;
use tokio::sync::mpsc;

use crate::conn::ConnState;
use crate::stop::Stop;
use crate::{Body, Context, Error, Response, Result};

const HEARTBEAT: Duration = Duration::from_secs(15);
const PING: &[u8] = b": ping\n\n";
const BUFFER: usize = 16;

/// One server-sent event.
///
/// `data` may span several lines; each line is sent as its own `data:`
/// field (CRLF and CR count as line breaks), so a newline in it cannot start
/// a new field or event. `id` and `event` must not contain CR, LF or NUL.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SseEvent {
    /// The event ID, which the browser sends back as `Last-Event-ID` when it
    /// reconnects. Empty sends none.
    pub id: String,
    /// The event name. Empty sends the browser's default `message` event.
    pub event: String,
    /// The event data.
    pub data: String,
    /// How long the browser waits before reconnecting.
    pub retry: Option<Duration>,
}

impl SseEvent {
    /// An unnamed event carrying `data`.
    pub fn data(data: impl Into<String>) -> Self {
        Self {
            data: data.into(),
            ..Self::default()
        }
    }
}

/// Why an event could not be sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SseError {
    /// The client has gone or the stream has ended.
    Closed,
    /// The `id` or `event` field contains CR, LF or NUL; nothing was sent.
    InvalidField,
    /// The value given to `send_json` could not be encoded.
    Json,
}

impl fmt::Display for SseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Closed => "event stream closed",
            Self::InvalidField => "event id or name contains a line break or NUL",
            Self::Json => "event data could not be encoded as JSON",
        })
    }
}

impl std::error::Error for SseError {}

impl From<SseError> for Error {
    fn from(err: SseError) -> Self {
        Error::internal(err.to_string())
    }
}

/// Sends events to one client. Clones send to the same client, so several
/// tasks may share a stream.
#[derive(Clone)]
pub struct SseStream {
    tx: mpsc::Sender<Bytes>,
    stop: Stop,
    heard: Arc<AtomicBool>,
}

impl SseStream {
    /// Sends `event` and returns once it is queued for the client. Fails
    /// with `SseError::InvalidField` when `id` or `event` holds a line break
    /// or NUL, and with `SseError::Closed` once the client has gone.
    pub async fn send(&self, event: &SseEvent) -> Result<(), SseError> {
        let frame = encode(event)?;
        self.tx
            .send(Bytes::from(frame))
            .await
            .map_err(|_| SseError::Closed)
    }

    /// Sends `value` encoded as JSON in the data of an event named `event`
    /// (the browser's default `message` event when `event` is empty).
    pub async fn send_json<T: Serialize + ?Sized>(
        &self,
        event: &str,
        value: &T,
    ) -> Result<(), SseError> {
        let data = serde_json::to_string(value).map_err(|_| SseError::Json)?;
        self.send(&SseEvent {
            event: event.to_owned(),
            data,
            ..SseEvent::default()
        })
        .await
    }

    /// Resolves when the client has gone or the app stops. A stream that
    /// waits on other work should `select!` on it: it may then finish what it
    /// does within `Config::shutdown_timeout`, while one that asks neither
    /// this nor `is_closed` is dropped a second after the stop, or after half
    /// of a shorter `shutdown_timeout`.
    pub async fn closed(&self) {
        tokio::select! {
            _ = self.tx.closed() => {}
            _ = self.stop.wait() => self.heard.store(true, Ordering::SeqCst),
        }
    }

    /// Whether the client has gone or the app stops.
    pub fn is_closed(&self) -> bool {
        let stopping = self.stop.begun();
        if stopping {
            self.heard.store(true, Ordering::SeqCst);
        }
        stopping || self.tx.is_closed()
    }
}

impl Context {
    /// Answers the request with a stream of server-sent events
    /// (`text/event-stream; charset=utf-8`, `Cache-Control: no-cache`,
    /// `X-Accel-Buffering: no`) and runs `stream` on its own task to write
    /// them. The stream ends when `stream` returns.
    ///
    /// `stream` gets no `Context`: read what it needs, such as a parameter or
    /// the `Last-Event-ID` header, before calling `sse`.
    ///
    /// A `: ping` comment is sent every 15 seconds, which keeps proxies from
    /// closing an idle connection and lets a silent stream notice that the
    /// client has gone. Once it has, `send` fails with `SseError::Closed`
    /// and `closed` resolves; `closed` also resolves when the app stops, which
    /// ends the stream. An error returned by `stream` is logged, unless it is
    /// `SseError::Closed`. A panic in `stream` ends the stream and is logged;
    /// it never stops the server.
    ///
    /// Each open stream holds a connection and a task for as long as it
    /// runs, so limit how many a client may open on routes reachable without
    /// authentication.
    pub fn sse<F, Fut>(&self, stream: F) -> Result<Response>
    where
        F: FnOnce(SseStream) -> Fut + Send + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        let (tx, mut rx) = mpsc::channel::<Bytes>(BUFFER);
        let sender = SseStream {
            tx,
            stop: self.conn().stop.clone(),
            heard: Arc::default(),
        };
        let label = format!("{} {}", self.method(), self.path());
        tokio::spawn(run(sender, stream, label, self.conn().clone()));

        let frames = futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx))
            .map(|chunk| Ok::<_, Infallible>(Frame::data(chunk)));
        let mut res = Response::new(Body::new(StreamBody::new(frames)));
        *res.status_mut() = StatusCode::OK;
        let headers = res.headers_mut();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream; charset=utf-8"),
        );
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        headers.insert("x-accel-buffering", HeaderValue::from_static("no"));
        Ok(res)
    }
}

async fn run<F, Fut>(sender: SseStream, stream: F, label: String, _open: Arc<ConnState>)
where
    F: FnOnce(SseStream) -> Fut + Send + 'static,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    let heartbeat = tokio::spawn(heartbeat(sender.tx.clone()));
    let (stop, heard) = (sender.stop.clone(), sender.heard.clone());
    let outcome = match std::panic::catch_unwind(AssertUnwindSafe(|| stream(sender))) {
        Ok(future) => tokio::select! {
            outcome = AssertUnwindSafe(future).catch_unwind() => outcome,
            _ = stop.dismissed(&heard) => Ok(Ok(())),
        },
        Err(panic) => Err(panic),
    };
    heartbeat.abort();
    match outcome {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            if err.message() != SseError::Closed.to_string() {
                eprintln!(
                    "goichi: event stream error: {}: {}",
                    label.escape_debug(),
                    err.to_string().escape_debug()
                );
            }
        }
        Err(_) => eprintln!("goichi: event stream panicked: {}", label.escape_debug()),
    }
}

async fn heartbeat(tx: mpsc::Sender<Bytes>) {
    let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + HEARTBEAT, HEARTBEAT);
    loop {
        tokio::select! {
            _ = ticks.tick() => {
                if tx.send(Bytes::from_static(PING)).await.is_err() {
                    return;
                }
            }
            _ = tx.closed() => return,
        }
    }
}

fn check_field(value: &str) -> Result<(), SseError> {
    if value.contains(['\r', '\n', '\0']) {
        Err(SseError::InvalidField)
    } else {
        Ok(())
    }
}

pub(crate) fn encode(event: &SseEvent) -> Result<String, SseError> {
    check_field(&event.id)?;
    check_field(&event.event)?;
    let mut out = String::with_capacity(event.data.len() + event.id.len() + event.event.len() + 32);
    if !event.id.is_empty() {
        out.push_str("id: ");
        out.push_str(&event.id);
        out.push('\n');
    }
    if !event.event.is_empty() {
        out.push_str("event: ");
        out.push_str(&event.event);
        out.push('\n');
    }
    if let Some(retry) = event.retry.filter(|r| !r.is_zero()) {
        out.push_str(&format!("retry: {}\n", retry.as_millis()));
    }
    let data = event.data.replace("\r\n", "\n").replace('\r', "\n");
    for line in data.split('\n') {
        out.push_str("data: ");
        out.push_str(line);
        out.push('\n');
    }
    out.push('\n');
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_every_field() {
        let ev = SseEvent {
            id: "7".into(),
            event: "update".into(),
            data: "a\r\nb\rc\nd".into(),
            retry: Some(Duration::from_secs(3)),
        };
        assert_eq!(
            encode(&ev).unwrap(),
            "id: 7\nevent: update\nretry: 3000\ndata: a\ndata: b\ndata: c\ndata: d\n\n"
        );
        assert_eq!(encode(&SseEvent::default()).unwrap(), "data: \n\n");
    }

    #[test]
    fn data_cannot_inject_fields() {
        let ev = SseEvent::data("x\n\nevent: admin\ndata: pwned\r\nid: 1\rretry: 1");
        let out = encode(&ev).unwrap();
        assert_eq!(
            out,
            "data: x\ndata: \ndata: event: admin\ndata: data: pwned\ndata: id: 1\ndata: retry: 1\n\n"
        );
        assert!(out.lines().all(|l| l.is_empty() || l.starts_with("data: ")));
    }

    #[tokio::test]
    async fn closed_resolves_on_shutdown() {
        let (tx, _rx) = mpsc::channel(1);
        let stop = Stop::new(Duration::from_secs(1));
        let s = SseStream {
            tx,
            stop: stop.clone(),
            heard: Arc::default(),
        };
        assert!(!s.is_closed());
        stop.begin();
        tokio::time::timeout(Duration::from_secs(1), s.closed())
            .await
            .unwrap();
        assert!(s.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn sends_a_ping_every_15_seconds() {
        let (tx, mut rx) = mpsc::channel(4);
        let beat = tokio::spawn(heartbeat(tx));
        tokio::time::sleep(Duration::from_secs(14)).await;
        assert!(rx.try_recv().is_err());
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(
            rx.recv().await.unwrap().as_ref(),
            b": ping

"
        );
        tokio::time::sleep(Duration::from_secs(15)).await;
        assert_eq!(
            rx.recv().await.unwrap().as_ref(),
            b": ping

"
        );
        drop(rx);
        tokio::time::timeout(Duration::from_secs(60), beat)
            .await
            .unwrap()
            .unwrap();
    }

    #[test]
    fn rejects_line_breaks_in_id_and_event() {
        for bad in ["a\nb", "a\rb", "a\r\nevent: x", "a\0b", "\n"] {
            let id = SseEvent {
                id: bad.into(),
                ..SseEvent::data("x")
            };
            let event = SseEvent {
                event: bad.into(),
                ..SseEvent::data("x")
            };
            assert_eq!(encode(&id), Err(SseError::InvalidField), "{bad:?}");
            assert_eq!(encode(&event), Err(SseError::InvalidField), "{bad:?}");
        }
    }
}
