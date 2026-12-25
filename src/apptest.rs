use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::header::{HOST, HeaderValue};
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;

use crate::app::{Server, serve_connection};
use crate::{App, Body, BoxError};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
const TEST_PEER: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 1234);

impl App {
    /// Sends `req` through the whole app (HTTP/1.1 parsing, middleware,
    /// router, error handling, security headers) and returns the response
    /// with its body read in full, without opening a port. The exchange must
    /// finish within 5 seconds; see `test_timeout`.
    ///
    /// A request without a `Host` header is sent with `Host: example.com`,
    /// and the handler sees the client address `192.0.2.1:1234`. The first
    /// call finalises the routes as `serve` does, so routes added after it
    /// are not served. Protocol servers such as the MQTT broker are not
    /// started.
    pub async fn test<B>(&mut self, req: Request<B>) -> io::Result<Response<Bytes>>
    where
        B: http_body::Body<Data = Bytes> + Send + 'static,
        B::Error: Into<BoxError>,
    {
        self.test_timeout(req, Some(DEFAULT_TIMEOUT)).await
    }

    /// `test` with a limit of `timeout` on the whole exchange, or none when
    /// it is `None`. An exchange that runs out of time fails with
    /// `io::ErrorKind::TimedOut`.
    pub async fn test_timeout<B>(
        &mut self,
        req: Request<B>,
        timeout: Option<Duration>,
    ) -> io::Result<Response<Bytes>>
    where
        B: http_body::Body<Data = Bytes> + Send + 'static,
        B::Error: Into<BoxError>,
    {
        let server = self.test_server();
        let exchange = exchange(server, req.map(Body::new));
        match timeout {
            Some(limit) => tokio::time::timeout(limit, exchange).await.map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("goichi: test: no response within {limit:?}"),
                )
            })?,
            None => exchange.await,
        }
    }

    fn test_server(&mut self) -> Arc<Server> {
        if let Some(server) = &self.tester {
            return server.clone();
        }
        let app = std::mem::take(self);
        let server = Arc::new(Server::build(app));
        self.tester = Some(server.clone());
        server
    }
}

async fn exchange(server: Arc<Server>, mut req: Request<Body>) -> io::Result<Response<Bytes>> {
    if !req.headers().contains_key(HOST) {
        let host = req
            .uri()
            .authority()
            .and_then(|a| HeaderValue::from_str(a.as_str()).ok())
            .unwrap_or(HeaderValue::from_static("example.com"));
        req.headers_mut().insert(HOST, host);
    }
    let (client, server_io) = tokio::io::duplex(64 * 1024);
    tokio::spawn(serve_connection(server, server_io, TEST_PEER, None, None));
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client))
        .await
        .map_err(io::Error::other)?;
    tokio::spawn(conn);
    let res = sender.send_request(req).await.map_err(io::Error::other)?;
    let (parts, body) = res.into_parts();
    let body = body.collect().await.map_err(io::Error::other)?.to_bytes();
    Ok(Response::from_parts(parts, body))
}
