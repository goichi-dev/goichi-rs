use hyper::header::{HeaderValue, SEC_WEBSOCKET_PROTOCOL, UPGRADE};
use hyper::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use worker::js_sys::{decode_uri_component, encode_uri_component};
use worker::send::SendFuture;
use worker::wasm_bindgen;
use worker::worker_sys::WebSocketRequestResponsePair;
use worker::{DurableObject, Env, RequestInit, State, Stub, WebSocket, WebSocketPair};

use crate::{Body, Context, Error, Response, Result};

const JOIN: &str = "goichi-connection";
const MAX_TAGS: usize = 10;
const MAX_TAG: usize = 256;
const NORMAL: u16 = 1000;
const BROKEN: u16 = 1011;
const ENDED: u16 = 4001;

/// A room of WebSockets: browsers connect to it, and every copy of the Worker sends to all of
/// them. It is a Durable Object that sleeps while nothing is sent, connections included.
///
/// ```toml
/// [[durable_objects.bindings]]
/// name = "HUB"
/// class_name = "GoichiHub"
///
/// [[migrations]]
/// tag = "v1"
/// new_sqlite_classes = ["GoichiHub"]
/// ```
///
/// ```ignore
/// async fn live(c: Context) -> Result<Response> {
///     let hub = Hub::of(&c, "HUB", "shop")?;
///     hub.connect(&c, Connection::new().tags(["staff"])).await
/// }
///
/// Hub::of(&c, "HUB", "shop")?.send(["staff"], &json!({ "event": "order" })).await?;
/// ```
///
/// What a browser sends is dropped, but for the text `ping`, which is answered `pong` without
/// waking the room: use requests for the other way.
#[derive(Debug)]
pub struct Hub(Stub);

/// How `Hub::connect` takes a connection.
#[derive(Clone, Debug, Default)]
pub struct Connection {
    tags: Vec<String>,
    until: Option<u64>,
    protocol: Option<String>,
    origins: Vec<String>,
}

impl Connection {
    /// A connection without tags, which only `Hub::send_all` reaches.
    pub fn new() -> Self {
        Self::default()
    }

    /// What `Hub::send` and `Hub::disconnect` find the connection by, such as a role and the ID of a
    /// user: up to 10 tags of 256 characters. Take them from what you know about the user and
    /// not from the request.
    pub fn tags<I, S>(mut self, tags: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.tags = tags.into_iter().map(Into::into).collect();
        self
    }

    /// When it ends, in seconds since 1970 as `exp` of a token. Nothing is sent on it from then on, and it
    /// is closed with the code `4001` when something would be.
    pub fn until(mut self, exp: u64) -> Self {
        self.until = Some(exp);
        self
    }

    /// The subprotocol the answer names when the browser offers it.
    pub fn protocol(mut self, name: impl Into<String>) -> Self {
        self.protocol = Some(name.into());
        self
    }

    /// The origins whose pages may connect, such as `https://app.example.com`; `"*"` allows every
    /// site. Without it only pages of the host in the request's `Host` header may. Clients that
    /// send no `Origin`, as those outside a browser, are not affected.
    pub fn origins<I, S>(mut self, origins: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.origins = origins.into_iter().map(Into::into).collect();
        self
    }
}

#[derive(Serialize, Deserialize)]
struct Joining {
    tags: Vec<String>,
    until: Option<u64>,
}

#[derive(Serialize, Deserialize)]
struct Order {
    tags: Option<Vec<String>>,
    /// The text to send. Without one the connections are closed.
    text: Option<String>,
}

impl Hub {
    /// The room of this name, for the request of `c`. `binding` is the name of the Durable Object in
    /// `wrangler.toml`. Rooms do not know each other, and each is one place that all of its messages go
    /// through.
    pub fn of(c: &Context, binding: &str, room: &str) -> Result<Self> {
        Self::new(c.env()?, binding, room)
    }

    /// A room outside of a request, such as in a scheduled event.
    pub fn new(env: &Env, binding: &str, room: &str) -> Result<Self> {
        Ok(Self(env.durable_object(binding)?.get_by_name(room)?))
    }

    /// Answers a WebSocket handshake and puts the connection in the room. Check who asks
    /// before. A request that is none gets the error `426`, one from a page of another site `403`.
    pub async fn connect(&self, c: &Context, connection: Connection) -> Result<Response> {
        let upgrade = c.header(UPGRADE.as_str()).unwrap_or_default();
        if c.method() != Method::GET || !upgrade.eq_ignore_ascii_case("websocket") {
            return Err(Error::new(
                StatusCode::UPGRADE_REQUIRED,
                "websocket upgrade required",
            ));
        }
        if !crate::origin::allowed(c, &connection.origins) {
            return Err(Error::new(StatusCode::FORBIDDEN, "origin not allowed"));
        }
        let Connection {
            tags,
            until,
            protocol,
            ..
        } = connection;
        if tags.len() > MAX_TAGS || tags.iter().any(|t| !(1..=MAX_TAG).contains(&units(t))) {
            return Err(Error::internal(
                "hub: a connection has up to 10 tags of 1 to 256 characters",
            ));
        }
        let mut res = Response::new(Body::empty());
        *res.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
        if let Some(name) = protocol.filter(|name| offers(c, name)) {
            let name = HeaderValue::try_from(name).map_err(|e| Error::internal(e.to_string()))?;
            res.headers_mut().insert(SEC_WEBSOCKET_PROTOCOL, name);
        }
        let joining = json(&Joining { tags, until })?;
        let socket = SendFuture::new(async {
            let init = RequestInit::new();
            init.headers.set(UPGRADE.as_str(), "websocket")?;
            init.headers
                .set(JOIN, &String::from(encode_uri_component(&joining)))?;
            let req = worker::Request::new_with_init("https://hub/", &init)?;
            Ok::<_, worker::Error>(self.0.fetch_with_request(req).await?.websocket())
        })
        .await?
        .ok_or_else(|| Error::internal("hub: the room took no connection"))?;
        res.extensions_mut().insert(socket);
        Ok(res)
    }

    /// Sends `message` as JSON to the connections that have one of `tags`, once to each, and
    /// returns how many there were.
    pub async fn send<T: Serialize + ?Sized>(
        &self,
        tags: impl IntoIterator<Item = impl Into<String>>,
        message: &T,
    ) -> Result<usize> {
        self.order(
            Some(tags.into_iter().map(Into::into).collect()),
            Some(json(message)?),
        )
        .await
    }

    /// Sends `message` as JSON to every connection of the room and returns how many there were.
    pub async fn send_all<T: Serialize + ?Sized>(&self, message: &T) -> Result<usize> {
        self.order(None, Some(json(message)?)).await
    }

    /// Closes the connections that have one of `tags` with the code `4001`, such as those of a user who
    /// was locked out, and returns how many there were.
    pub async fn disconnect(
        &self,
        tags: impl IntoIterator<Item = impl Into<String>>,
    ) -> Result<usize> {
        self.order(Some(tags.into_iter().map(Into::into).collect()), None)
            .await
    }

    async fn order(&self, tags: Option<Vec<String>>, text: Option<String>) -> Result<usize> {
        let order = json(&Order { tags, text })?;
        SendFuture::new(async {
            let mut init = RequestInit::new();
            init.with_method(worker::Method::Post)
                .with_body(Some(order.into()));
            let req = worker::Request::new_with_init("https://hub/", &init)?;
            let mut res = self.0.fetch_with_request(req).await?;
            let count = res.text().await?;
            count
                .parse()
                .map_err(|_| Error::internal(format!("hub: {} from the room", res.status_code())))
        })
        .await
    }
}

fn json<T: Serialize + ?Sized>(value: &T) -> Result<String> {
    serde_json::to_string(value).map_err(|err| Error::internal(format!("hub: {err}")))
}

fn units(text: &str) -> usize {
    text.encode_utf16().count()
}

fn offers(c: &Context, name: &str) -> bool {
    c.headers()
        .get_all(SEC_WEBSOCKET_PROTOCOL)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|v| v.trim() == name)
}

/// The Durable Object of `Hub`, for `class_name` in `wrangler.toml`.
#[worker::durable_object(websocket)]
#[derive(Debug)]
pub struct GoichiHub {
    state: State,
}

impl GoichiHub {
    fn find(&self, tags: Option<Vec<String>>) -> Vec<WebSocket> {
        let Some(tags) = tags else {
            return self.state.get_websockets();
        };
        let once = worker::js_sys::Set::new(&wasm_bindgen::JsValue::UNDEFINED);
        tags.iter()
            .flat_map(|tag| self.state.get_websockets_with_tag(tag))
            .filter(|socket| {
                let socket: &worker::web_sys::WebSocket = socket.as_ref();
                let new = !once.has(socket);
                once.add(socket);
                new
            })
            .collect()
    }

    fn join(&self, joining: &str) -> worker::Result<worker::Response> {
        let joining: Joining = serde_json::from_str(joining)?;
        let pair = WebSocketPair::new()?;
        let mut tags: Vec<&str> = joining.tags.iter().map(String::as_str).collect();
        tags.sort_unstable();
        tags.dedup();
        self.state.accept_websocket_with_tags(&pair.server, &tags);
        pair.server
            .serialize_attachment(joining.until.map(|exp| exp as f64))?;
        worker::Response::from_websocket(pair.client)
    }

    fn carry_out(&self, order: Order) -> usize {
        let now = worker::Date::now().as_millis() as f64 / 1000.0;
        let mut count = 0;
        for socket in self.find(order.tags) {
            let until = socket.deserialize_attachment::<Option<f64>>();
            let over = !matches!(until, Ok(Some(None) | None))
                && !matches!(until, Ok(Some(Some(until))) if until > now);
            let Some(text) = order.text.as_ref().filter(|_| !over) else {
                let why = if over { "expired" } else { "disconnected" };
                count += usize::from(!over);
                let _ = socket.close(Some(ENDED), Some(why));
                continue;
            };
            match socket.send_with_str(text) {
                Ok(()) => count += 1,
                Err(_) => {
                    let _ = socket.close(Some(BROKEN), Some("send failed"));
                }
            }
        }
        count
    }
}

impl DurableObject for GoichiHub {
    fn new(state: State, _: Env) -> Self {
        if let Ok(pair) = WebSocketRequestResponsePair::new("ping", "pong") {
            state.set_websocket_auto_response(&pair);
        }
        Self { state }
    }

    async fn fetch(&self, mut req: worker::Request) -> worker::Result<worker::Response> {
        if req.method() == worker::Method::Get {
            let joining = req.headers().get(JOIN)?.unwrap_or_default();
            let joining = decode_uri_component(&joining)?;
            return self.join(&String::from(joining));
        }
        let order = req.json().await?;
        worker::Response::ok(self.carry_out(order).to_string())
    }

    async fn websocket_message(
        &self,
        _: WebSocket,
        _: worker::WebSocketIncomingMessage,
    ) -> worker::Result<()> {
        Ok(())
    }

    async fn websocket_close(
        &self,
        socket: WebSocket,
        code: usize,
        _: String,
        _: bool,
    ) -> worker::Result<()> {
        let code = u16::try_from(code)
            .ok()
            .filter(|c| (3000..5000).contains(c));
        let _ = socket.close(Some(code.unwrap_or(NORMAL)), Some("closed"));
        Ok(())
    }

    async fn websocket_error(&self, socket: WebSocket, _: worker::Error) -> worker::Result<()> {
        let _ = socket.close(Some(BROKEN), Some("error"));
        Ok(())
    }
}
