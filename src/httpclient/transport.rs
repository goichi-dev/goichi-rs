//! Requests over TCP connections of our own, on a server.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::{Body, Incoming};
use hyper::header::{CONTENT_LENGTH, HeaderValue};
use hyper::{Request, Response};
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::rt::TokioExecutor;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::dial::Dialer;
use super::rules::{Forbidden, Rules};
use super::target::Target;
use super::{Config, Error, ErrorKind, or, takes_body};

const HEADER_LIMIT: usize = 16 << 10;

type Origin = (bool, String, u16);
type Hosts = Arc<Mutex<HashMap<Origin, Arc<Semaphore>>>>;
#[cfg(feature = "httpclient-tls")]
type Connector = hyper_rustls::HttpsConnector<Dialer>;
#[cfg(not(feature = "httpclient-tls"))]
type Connector = Dialer;

pub(super) struct Transport {
    hyper: HyperClient<Connector, Full<Bytes>>,
    max_conns_per_host: usize,
    hosts: Hosts,
}

impl Transport {
    pub(super) fn new(config: Config, rules: Rules) -> Self {
        let idle = or(config.idle_timeout, Duration::ZERO, Duration::from_secs(10));
        let max_conns_per_host = or(config.max_conns_per_host, 0, 512);
        let dialer = Dialer::new(rules);
        #[cfg(feature = "httpclient-tls")]
        let connector = {
            let mut tls = config.tls.clone().unwrap_or_else(default_tls);
            tls.alpn_protocols.clear();
            let builder = hyper_rustls::HttpsConnectorBuilder::new()
                .with_tls_config(tls)
                .https_or_http();
            if config.http2 {
                builder.enable_all_versions().wrap_connector(dialer.clone())
            } else {
                builder.enable_http1().wrap_connector(dialer.clone())
            }
        };
        #[cfg(not(feature = "httpclient-tls"))]
        let connector = dialer.clone();
        let mut builder = HyperClient::builder(TokioExecutor::new());
        builder
            .pool_idle_timeout(idle)
            .pool_timer(hyper_util::rt::TokioTimer::new())
            .pool_max_idle_per_host(max_conns_per_host)
            .http1_max_buf_size(HEADER_LIMIT.max(8192))
            .http2_max_header_list_size(HEADER_LIMIT as u32)
            .set_host(true);
        Self {
            hyper: builder.build(connector),
            max_conns_per_host,
            hosts: Hosts::default(),
        }
    }

    /// Sends one request. The permit is held until the answer has been read.
    pub(super) async fn send(
        &self,
        target: &Target,
        mut req: Request<Full<Bytes>>,
    ) -> Result<(Response<Incoming>, HostPermit), Error> {
        #[cfg(not(feature = "httpclient-tls"))]
        if target.https {
            return Err(Error::new(
                ErrorKind::Invalid,
                "https URLs need the httpclient-tls feature",
            ));
        }
        if req.body().is_end_stream() && takes_body(req.method()) {
            req.headers_mut()
                .insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
        }
        let permit = self.permit(target.origin()).await;
        let res = self.hyper.request(req).await.map_err(connect_error)?;
        Ok((res, permit))
    }

    async fn permit(&self, origin: Origin) -> HostPermit {
        let semaphore = {
            let mut hosts = self.hosts.lock().unwrap_or_else(|e| e.into_inner());
            hosts
                .entry(origin.clone())
                .or_insert_with(|| Arc::new(Semaphore::new(self.max_conns_per_host)))
                .clone()
        };
        let permit = semaphore
            .acquire_owned()
            .await
            .expect("httpclient: semaphore closed");
        HostPermit {
            hosts: self.hosts.clone(),
            max: self.max_conns_per_host,
            origin,
            permit: Some(permit),
        }
    }
}

pub(super) struct HostPermit {
    hosts: Hosts,
    max: usize,
    origin: Origin,
    permit: Option<OwnedSemaphorePermit>,
}

impl Drop for HostPermit {
    fn drop(&mut self) {
        drop(self.permit.take());
        let mut hosts = self.hosts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(s) = hosts.get(&self.origin)
            && Arc::strong_count(s) == 1
            && s.available_permits() == self.max
        {
            hosts.remove(&self.origin);
        }
    }
}

#[cfg(feature = "httpclient-tls")]
fn default_tls() -> rustls::ClientConfig {
    let builder = rustls::ClientConfig::builder_with_provider(crate::tls::config::provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .expect("httpclient: tls versions");
    use hyper_rustls::ConfigBuilderExt;
    match builder.clone().with_native_roots() {
        Ok(b) => b.with_no_client_auth(),
        Err(e) => {
            eprintln!(
                "goichi: httpclient found no system root certificates ({e}); https requests will fail"
            );
            builder
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth()
        }
    }
}

fn connect_error(err: hyper_util::client::legacy::Error) -> Error {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(&err);
    while let Some(e) = source {
        if let Some(f) = e.downcast_ref::<Forbidden>() {
            return Error::new(ErrorKind::Forbidden, f.to_string());
        }
        if let Some(inner) = e
            .downcast_ref::<std::io::Error>()
            .and_then(|io| io.get_ref())
            && let Some(f) = inner.downcast_ref::<Forbidden>()
        {
            return Error::new(ErrorKind::Forbidden, f.to_string());
        }
        source = e.source();
    }
    let message = match std::error::Error::source(&err) {
        Some(cause) if err.is_connect() => format!("could not connect: {cause}"),
        _ => "the connection broke".to_owned(),
    };
    Error::new(ErrorKind::Connection, message)
}
