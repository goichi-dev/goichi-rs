use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// The limits of a connection, which Cloudflare holds, not the app.
#[derive(Clone, Copy, Debug)]
#[allow(dead_code)]
pub(crate) struct Limits {
    pub(crate) read: Duration,
    pub(crate) write: Duration,
    pub(crate) idle: Duration,
    pub(crate) requests: Option<usize>,
}

pub(crate) struct ConnState {
    pub(crate) peer: Option<SocketAddr>,
}

impl ConnState {
    pub(crate) fn new(peer: Option<SocketAddr>) -> Arc<Self> {
        Arc::new(Self { peer })
    }
}
