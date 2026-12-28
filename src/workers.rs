//! Serves an app as a Cloudflare Worker, compiled to WebAssembly.

use std::future::Future;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use hyper::{Request, Response};

use crate::app::{RemoteAddr, Server};
use crate::conn::ConnState;
use crate::{App, Body, Inbound};

pub use worker;

/// An app that is ready to answer the requests of a Worker.
pub struct Worker(Arc<Server>);

impl App {
    /// Finalises the routes, as `serve` does on a server.
    pub fn into_worker(self) -> Worker {
        Worker(Arc::new(Server::build(self)))
    }
}

impl Worker {
    /// Sends a request for no route through the app while the Worker starts,
    /// so that its first request finds the code compiled. Call it from
    /// `#[event(start)]`. Middleware sees no `worker::Env` then.
    pub fn warm(&self) {
        let mut req = Request::new(Inbound::new(Body::empty()));
        *req.uri_mut() = hyper::Uri::from_static("/goichi-warm-up");
        let mut answer = std::pin::pin!(self.0.handle(req, ConnState::new()));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let _ = answer.as_mut().poll(&mut cx);
    }

    /// Answers one request. Handlers get the bindings of the Worker with
    /// `c.get::<worker::Env>()`.
    pub async fn fetch(
        &self,
        req: worker::HttpRequest,
        env: worker::Env,
    ) -> worker::Result<worker::HttpResponse> {
        let mut req = req.map(|body| Inbound::new(Body::new(body)));
        let peer = req
            .headers()
            .get("cf-connecting-ip")
            .and_then(|v| v.to_str().ok()?.parse().ok())
            .unwrap_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        req.extensions_mut()
            .insert(RemoteAddr(SocketAddr::new(peer, 0)));
        req.extensions_mut().insert(env);
        let res = self.0.handle(req, ConnState::new()).await;
        let (parts, body) = res.into_parts();
        let body = match body.buffered() {
            Some(bytes) if bytes.is_empty() => worker::Body::empty(),
            Some(bytes) => worker::Body::from_stream(futures_util::stream::once(async move {
                Ok::<_, std::convert::Infallible>(bytes)
            }))?,
            None => worker::Body::from_stream(http_body_util::BodyDataStream::new(body))?,
        };
        Ok(Response::from_parts(parts, body))
    }
}
