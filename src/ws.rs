//! WebSocket routes. Register one with `App::ws` or `Group::ws`; the
//! upgrade request passes through the same middleware as any other route,
//! so `Jwt`, `Cors`, `RequestId` and `Logger` cover it too.

use std::future::Future;
use std::sync::Arc;

use futures_util::{SinkExt, StreamExt};
use hyper::StatusCode;
use hyper::header::{
    CONNECTION, HeaderValue, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_VERSION,
    UPGRADE,
};
use hyper::upgrade::Upgraded;
use hyper_util::rt::TokioIo;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};

pub use tokio_tungstenite::tungstenite::Message;
pub use tokio_tungstenite::tungstenite::protocol::CloseFrame;

use crate::chain::BoxHandler;
use crate::context::{empty, json_error};
use crate::{BoxFuture, Context, Error, Response, Result};

const MAX_MESSAGE: usize = 16 << 20;

/// An open WebSocket connection.
pub struct WebSocket {
    inner: WebSocketStream<TokioIo<Upgraded>>,
}

impl WebSocket {
    /// Waits for the next message. Returns `None` once the connection is
    /// closed. Pings are answered automatically.
    pub async fn recv(&mut self) -> Option<Result<Message>> {
        self.inner
            .next()
            .await
            .map(|m| m.map_err(|e| Error::bad_request(e.to_string())))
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
                handler(c, WebSocket { inner }).await;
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
    match c.header(SEC_WEBSOCKET_KEY.as_str()) {
        Some(key) if !key.is_empty() => Ok(derive_accept_key(key.as_bytes())),
        _ => Err(json_error(
            StatusCode::BAD_REQUEST,
            "missing sec-websocket-key",
        )),
    }
}

fn upgrade_required() -> Response {
    let mut res = json_error(StatusCode::UPGRADE_REQUIRED, "websocket upgrade required");
    res.headers_mut()
        .insert(UPGRADE, HeaderValue::from_static("websocket"));
    res
}
