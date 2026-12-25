//! WebSocket routes. Register one with `App::ws` or `Group::ws`; the
//! upgrade request passes through the same middleware as any other route,
//! so `Jwt`, `RequestId` and `Logger` cover it too. `Cors` does not decide who
//! may open a WebSocket, as browsers do not ask it: a page of another site is
//! refused with `403` unless `Route::ws_origins` lists its origin.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use futures_util::{SinkExt, StreamExt};
use hyper::StatusCode;
use hyper::header::{
    CONNECTION, HOST, HeaderValue, ORIGIN, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY,
    SEC_WEBSOCKET_VERSION, UPGRADE,
};
use hyper::upgrade::Upgraded;
use hyper_util::rt::TokioIo;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};

pub use tokio_tungstenite::tungstenite::Message;
pub use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

use crate::chain::BoxHandler;
use crate::context::{empty, json_error};
use crate::stop::Stopping;
use crate::{BoxFuture, Context, Error, Response, Result};

const MAX_MESSAGE: usize = 16 << 20;

/// The origins `Route::ws_origins` lists.
#[derive(Clone)]
pub(crate) struct Origins(pub(crate) Arc<[String]>);

/// An open WebSocket connection.
pub struct WebSocket {
    inner: WebSocketStream<TokioIo<Upgraded>>,
    stopping: Stopping,
    heard: Arc<AtomicBool>,
}

impl WebSocket {
    /// Waits for the next message. Returns `None` once the connection is
    /// closed. Pings are answered automatically.
    ///
    /// When the app stops, the client gets a close frame with code 1001 and
    /// this returns `None`. The handler may then finish what it does within
    /// `Config::shutdown_timeout`; one that does not call `recv` is dropped a
    /// second after the stop, or after half of a shorter `shutdown_timeout`.
    pub async fn recv(&mut self) -> Option<Result<Message>> {
        tokio::select! {
            biased;
            _ = &mut self.stopping => {}
            message = self.inner.next() => {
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
    Arc::new(move |mut c: Context| {
        let handler = handler.clone();
        Box::pin(async move {
            let accept = match handshake(&c) {
                Ok(accept) => accept,
                Err(res) => return Ok(res),
            };
            let Some(on_upgrade) = c.take_upgrade() else {
                return Ok(upgrade_required());
            };
            tokio::spawn(async move {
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
