//! WebSocket routes. Register one with `App::ws` or `Group::ws`; the
//! upgrade request passes through the same middleware as any other route,
//! so `Jwt`, `RequestId` and `Logger` cover it too. `Cors` does not decide who
//! may open a WebSocket, as browsers do not ask it: a page of another site is
//! refused with `403` unless `Route::ws_origins` lists its origin.

use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{self, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use hyper::StatusCode;
use hyper::header::{
    CONNECTION, HOST, HeaderValue, ORIGIN, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY,
    SEC_WEBSOCKET_VERSION, UPGRADE,
};
use hyper::upgrade::Upgraded;
use hyper_util::rt::TokioIo;
use tokio::time::Sleep;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};

use tokio_tungstenite::tungstenite::Error as WsError;
pub use tokio_tungstenite::tungstenite::Message;
pub use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

use crate::chain::BoxHandler;
use crate::conn::ConnState;
use crate::context::{empty, json_error};
use crate::stop::Stopping;
use crate::{BoxFuture, Context, Error, Response, Result};

const MAX_MESSAGE: usize = 16 << 20;
const MAX_CONNECTIONS: usize = 10_000;
const PONG_WAIT: Duration = Duration::from_secs(60);
const PING: &[u8] = b"goichi";

/// The origins `Route::ws_origins` lists.
#[derive(Clone)]
pub(crate) struct Origins(pub(crate) Arc<[String]>);

/// The number `Route::ws_max_connections` sets.
#[derive(Clone, Copy)]
pub(crate) struct MaxConnections(pub(crate) usize);

/// The time `Route::ws_pong_wait` sets.
#[derive(Clone, Copy)]
pub(crate) struct PongWait(pub(crate) Duration);

/// A place among the open sockets of a route.
struct Place(Arc<AtomicUsize>);

impl Place {
    fn take(open: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        let before = open.fetch_add(1, Ordering::SeqCst);
        let place = Self(open.clone());
        (before < max).then_some(place)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Finds out whether a silent client is still there. A ping goes out every
/// half of the wait, and a client that sent nothing between two is gone.
struct Heartbeat {
    conn: Arc<ConnState>,
    every: Duration,
    next: Pin<Box<Sleep>>,
    pinged: bool,
    unsent: bool,
    gone: bool,
}

impl Heartbeat {
    fn new(conn: Arc<ConnState>, wait: Duration) -> Self {
        let every = wait / 2;
        Self {
            conn,
            every,
            next: Box::pin(tokio::time::sleep(every)),
            pinged: false,
            unsent: false,
            gone: false,
        }
    }

    /// The next message of the client, or `None` when it is closed or gone.
    fn poll_message(
        &mut self,
        socket: &mut WebSocketStream<TokioIo<Upgraded>>,
        cx: &mut task::Context<'_>,
    ) -> Poll<Option<std::result::Result<Message, WsError>>> {
        if self.gone {
            return Poll::Ready(None);
        }
        let mut socket = Pin::new(socket);
        while let Poll::Ready(message) = socket.as_mut().poll_next(cx) {
            if !matches!(&message, Some(Ok(Message::Pong(data))) if data == PING) {
                return Poll::Ready(message);
            }
        }
        while self.next.as_mut().poll(cx).is_ready() {
            if !self.conn.heard() && self.pinged {
                self.gone = true;
                return Poll::Ready(None);
            }
            self.pinged = true;
            self.unsent = true;
            self.next.set(tokio::time::sleep(self.every));
            if socket.as_mut().poll_ready(cx).is_ready() {
                let ping = Message::Ping(Bytes::from_static(PING));
                let _ = socket.as_mut().start_send(ping);
            }
        }
        if self.unsent && socket.as_mut().poll_flush(cx).is_ready() {
            self.unsent = false;
        }
        Poll::Pending
    }
}

/// An open WebSocket connection.
pub struct WebSocket {
    inner: WebSocketStream<TokioIo<Upgraded>>,
    stopping: Stopping,
    heard: Arc<AtomicBool>,
    heartbeat: Heartbeat,
}

impl WebSocket {
    /// Waits for the next message. Returns `None` once the connection is
    /// closed. Pings are answered automatically.
    ///
    /// While this waits, a silent client is pinged, and `None` is returned for
    /// one that does not answer: see `Route::ws_pong_wait`. A handler that only
    /// sends has to call it too, to notice a client that went away. It can be
    /// one branch of a `tokio::select!`; no message is lost when another wins.
    ///
    /// When the app stops, the client gets a close frame with code 1001 and
    /// this returns `None`. The handler may then finish what it does within
    /// `Config::shutdown_timeout`; one that does not call `recv` is dropped a
    /// second after the stop, or after half of a shorter `shutdown_timeout`.
    pub async fn recv(&mut self) -> Option<Result<Message>> {
        tokio::select! {
            biased;
            _ = &mut self.stopping => {}
            message = poll_fn(|cx| self.heartbeat.poll_message(&mut self.inner, cx)) => {
                return message.map(|m| m.map_err(|e| Error::bad_request(e.to_string())));
            }
        }
        if !self.heard.swap(true, Ordering::SeqCst) {
            let goodbye = self.stopping.goodbye();
            let _ = tokio::time::timeout(goodbye, self.leave()).await;
        }
        None
    }

    /// Tells the client that the app stops, and reads until it has closed its
    /// side: a socket closed with unread data in it takes the frame along.
    async fn leave(&mut self) {
        let frame = CloseFrame {
            code: CloseCode::Away,
            reason: "".into(),
        };
        if self.inner.close(Some(frame)).await.is_ok() {
            while let Some(Ok(_)) = self.inner.next().await {}
        }
    }

    /// Sends a message; text and bytes convert into `Message`.
    pub async fn send(&mut self, message: impl Into<Message>) -> Result<()> {
        self.inner
            .send(message.into())
            .await
            .map_err(|e| Error::internal(e.to_string()))
    }

    /// Closes the connection with an optional close frame.
    pub async fn close(mut self, frame: Option<CloseFrame>) -> Result<()> {
        self.inner
            .close(frame)
            .await
            .map_err(|e| Error::internal(e.to_string()))
    }
}

pub(crate) fn handler<F, Fut>(handler: F) -> BoxHandler
where
    F: Fn(Context, WebSocket) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let handler = Arc::new(handler);
    let places = Arc::new(AtomicUsize::new(0));
    Arc::new(move |mut c: Context| {
        let handler = handler.clone();
        let places = places.clone();
        Box::pin(async move {
            let accept = match handshake(&c) {
                Ok(accept) => accept,
                Err(res) => return Ok(res),
            };
            let Some(on_upgrade) = c.take_upgrade() else {
                return Ok(upgrade_required());
            };
            let max = c.get::<MaxConnections>().map_or(MAX_CONNECTIONS, |m| m.0);
            let Some(place) = Place::take(&places, max) else {
                return Ok(json_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "too many connections",
                ));
            };
            let pong_wait = c.get::<PongWait>().map_or(PONG_WAIT, |w| w.0);
            tokio::spawn(async move {
                let _place = place;
                let Ok(upgraded) = on_upgrade.await else {
                    return;
                };
                let config = WebSocketConfig::default()
                    .max_message_size(Some(MAX_MESSAGE))
                    .max_frame_size(Some(MAX_MESSAGE));
                let inner = WebSocketStream::from_raw_socket(
                    TokioIo::new(upgraded),
                    Role::Server,
                    Some(config),
                )
                .await;
                let open = c.conn().clone();
                let heard = Arc::<AtomicBool>::default();
                let socket = WebSocket {
                    inner,
                    stopping: Stopping::new(open.stop.clone()),
                    heard: heard.clone(),
                    heartbeat: Heartbeat::new(open.clone(), pong_wait),
                };
                tokio::select! {
                    _ = handler(c, socket) => {}
                    _ = open.stop.dismissed(&heard) => {}
                }
            });

            let mut res = empty(StatusCode::SWITCHING_PROTOCOLS);
            let headers = res.headers_mut();
            headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
            headers.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
            headers.insert(
                SEC_WEBSOCKET_ACCEPT,
                HeaderValue::from_str(&accept).expect("accept key is base64"),
            );
            Ok(res)
        }) as BoxFuture<Result<Response>>
    })
}

fn has_token(c: &Context, name: &str, token: &str) -> bool {
    c.headers()
        .get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|t| t.trim().eq_ignore_ascii_case(token))
}

fn handshake(c: &Context) -> std::result::Result<String, Response> {
    if !has_token(c, UPGRADE.as_str(), "websocket") || !has_token(c, CONNECTION.as_str(), "upgrade")
    {
        return Err(upgrade_required());
    }
    if c.header(SEC_WEBSOCKET_VERSION.as_str()) != Some("13") {
        let mut res = upgrade_required();
        res.headers_mut()
            .insert(SEC_WEBSOCKET_VERSION, HeaderValue::from_static("13"));
        return Err(res);
    }
    if !origin_allowed(c) {
        return Err(json_error(StatusCode::FORBIDDEN, "origin not allowed"));
    }
    match c.header(SEC_WEBSOCKET_KEY.as_str()) {
        Some(key) if !key.is_empty() => Ok(derive_accept_key(key.as_bytes())),
        _ => Err(json_error(
            StatusCode::BAD_REQUEST,
            "missing sec-websocket-key",
        )),
    }
}

/// Browsers send the cookies of this site, and reach servers only the user can
/// reach, for a WebSocket any page opens. Clients that are not browsers send no
/// `Origin`.
fn origin_allowed(c: &Context) -> bool {
    let listed = c.get::<Origins>().map_or(&[][..], |o| &o.0);
    c.headers().get_all(ORIGIN).iter().all(|origin| {
        let Ok(origin) = origin.to_str() else {
            return false;
        };
        if !listed.is_empty() {
            return listed
                .iter()
                .any(|o| o == "*" || o.eq_ignore_ascii_case(origin));
        }
        match (origin.split_once("://"), c.header(HOST.as_str())) {
            (Some((_, from)), Some(host)) => from.eq_ignore_ascii_case(host),
            _ => false,
        }
    })
}

fn upgrade_required() -> Response {
    let mut res = json_error(StatusCode::UPGRADE_REQUIRED, "websocket upgrade required");
    res.headers_mut()
        .insert(UPGRADE, HeaderValue::from_static("websocket"));
    res
}
