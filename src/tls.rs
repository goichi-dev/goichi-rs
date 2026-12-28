//! HTTPS served by the app itself. `TlsConfig` and `App::listen_tls` need the
//! `tls` feature; `TlsInfo` is always available, so code that reads it
//! compiles either way.

#[cfg(feature = "tls")]
pub use config::TlsConfig;

/// What is known about the TLS connection a request arrived on. Read it with
/// `Context::tls`; it is `None` on plain connections.
#[derive(Clone, Debug, Default)]
pub struct TlsInfo {
    pub(crate) alpn: Option<String>,
    pub(crate) server_name: Option<String>,
    #[cfg_attr(not(feature = "tls"), allow(dead_code))]
    pub(crate) hsts: Option<hyper::header::HeaderValue>,
}

impl TlsInfo {
    /// The protocol agreed through ALPN, such as `h2` or `http/1.1`.
    pub fn alpn(&self) -> Option<&str> {
        self.alpn.as_deref()
    }

    /// The host name the client asked for through SNI. It is chosen by the
    /// client and not checked against anything.
    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }
}

#[cfg(feature = "tls")]
pub(crate) mod config {
    use std::io;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use hyper::header::HeaderValue;
    use rustls::ServerConfig;
    use rustls::crypto::CryptoProvider;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use rustls::server::WebPkiClientVerifier;
    use tokio::net::TcpStream;
    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::server::TlsStream;

    use super::TlsInfo;

    const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
    const DEFAULT_HSTS: &str = "max-age=63072000; includeSubDomains";
    const LOG_EVERY_SECS: u64 = 60;

    static LAST_LOG: AtomicU64 = AtomicU64::new(0);
    static SUPPRESSED: AtomicU64 = AtomicU64::new(0);

    /// Certificate, key and settings for `App::listen_tls` / `App::serve_tls`.
    ///
    /// Built with safe defaults: TLS 1.3 and 1.2 only (1.0 and 1.1 are
    /// refused), rustls' default cipher suites with the `aws-lc-rs` provider,
    /// ALPN offering `h2` and `http/1.1`, no client certificates unless
    /// `client_ca_pem` is used, and a 10-second handshake timeout. A key that
    /// is unreadable or does not belong to the certificate is an error here,
    /// at startup, never at the first request.
    ///
    /// Responses on TLS connections get
    /// `Strict-Transport-Security: max-age=63072000; includeSubDomains`
    /// unless the handler set one; change it with `hsts`.
    #[derive(Clone)]
    pub struct TlsConfig {
        server: Arc<ServerConfig>,
        cert_chain: Option<Vec<CertificateDer<'static>>>,
        key: Option<Arc<PrivateKeyDer<'static>>>,
        handshake_timeout: Duration,
        hsts: Option<HeaderValue>,
    }

    impl std::fmt::Debug for TlsConfig {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("TlsConfig")
                .field("alpn", &self.server.alpn_protocols)
                .field("handshake_timeout", &self.handshake_timeout)
                .field("hsts", &self.hsts)
                .finish_non_exhaustive()
        }
    }

    impl TlsConfig {
        /// Reads a PEM certificate chain (leaf first) and a PEM private key
        /// (PKCS#8, PKCS#1 or SEC1) from files, as goichi's `TLSCertFile`
        /// and `TLSKeyFile`.
        pub fn from_pem_files(
            cert_file: impl AsRef<Path>,
            key_file: impl AsRef<Path>,
        ) -> io::Result<Self> {
            let cert = std::fs::read(cert_file.as_ref()).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("reading {}: {e}", cert_file.as_ref().display()),
                )
            })?;
            let key = std::fs::read(key_file.as_ref()).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("reading {}: {e}", key_file.as_ref().display()),
                )
            })?;
            Self::from_pem(&cert, &key)
        }

        /// Takes a PEM certificate chain (leaf first) and a PEM private key
        /// from memory, such as `include_bytes!` or a secret store.
        pub fn from_pem(cert_pem: &[u8], key_pem: &[u8]) -> io::Result<Self> {
            let chain = CertificateDer::pem_slice_iter(cert_pem)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| invalid(format!("certificate PEM: {e}")))?;
            if chain.is_empty() {
                return Err(invalid("certificate PEM holds no certificate"));
            }
            let key = PrivateKeyDer::from_pem_slice(key_pem)
                .map_err(|e| invalid(format!("private key PEM: {e}")))?;
            let server = build(chain.clone(), key.clone_key(), None)?;
            Ok(Self {
                server: Arc::new(server),
                cert_chain: Some(chain),
                key: Some(Arc::new(key)),
                handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
                hsts: Some(HeaderValue::from_static(DEFAULT_HSTS)),
            })
        }

        /// Uses a `rustls::ServerConfig` you built yourself, for certificate
        /// resolvers, session settings or another crypto provider. When its
        /// ALPN list is empty, `h2` and `http/1.1` are offered. Its protocol
        /// versions and client authentication are used as they are.
        pub fn from_rustls(mut config: ServerConfig) -> Self {
            if config.alpn_protocols.is_empty() {
                config.alpn_protocols = alpn();
            }
            Self {
                server: Arc::new(config),
                cert_chain: None,
                key: None,
                handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
                hsts: Some(HeaderValue::from_static(DEFAULT_HSTS)),
            }
        }

        /// Requires every client to present a certificate signed by one of
        /// the CAs in `ca_pem` (mutual TLS). Connections without one fail
        /// the handshake.
        ///
        /// Fails when `ca_pem` holds no usable certificate, or when the
        /// config came from `from_rustls` (set client authentication on
        /// your own `ServerConfig` then).
        pub fn client_ca_pem(mut self, ca_pem: &[u8]) -> io::Result<Self> {
            let (Some(chain), Some(key)) = (self.cert_chain.clone(), self.key.clone()) else {
                return Err(invalid(
                    "client_ca_pem needs a config built from PEM; configure client auth on the rustls ServerConfig",
                ));
            };
            let mut roots = rustls::RootCertStore::empty();
            for cert in CertificateDer::pem_slice_iter(ca_pem) {
                let cert = cert.map_err(|e| invalid(format!("client CA PEM: {e}")))?;
                roots
                    .add(cert)
                    .map_err(|e| invalid(format!("client CA: {e}")))?;
            }
            if roots.is_empty() {
                return Err(invalid("client CA PEM holds no certificate"));
            }
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider())
                .build()
                .map_err(|e| invalid(format!("client CA: {e}")))?;
            self.server = Arc::new(build(chain, key.clone_key(), Some(verifier))?);
            Ok(self)
        }

        /// How long a client may take to finish the TLS handshake before its
        /// connection is dropped. The default is 10 seconds.
        ///
        /// # Panics
        ///
        /// When `timeout` is zero.
        pub fn handshake_timeout(mut self, timeout: Duration) -> Self {
            assert!(
                !timeout.is_zero(),
                "TlsConfig: handshake_timeout must be greater than zero"
            );
            self.handshake_timeout = timeout;
            self
        }

        /// The `Strict-Transport-Security` value added to responses on TLS
        /// connections, or `None` to send none. It is never sent on plain
        /// connections. Avoid adding `preload` unless you mean to submit the
        /// domain to browsers' preload lists.
        ///
        /// # Panics
        ///
        /// When `value` is not a valid header value.
        pub fn hsts(mut self, value: Option<&str>) -> Self {
            self.hsts = value.map(|v| {
                HeaderValue::from_str(v)
                    .expect("TlsConfig: invalid Strict-Transport-Security value")
            });
            self
        }

        /// For a protocol that is not HTTP.
        #[cfg(any(feature = "mqtt", feature = "proxy"))]
        pub(crate) fn raw_acceptor(&self) -> Acceptor {
            let mut server = (*self.server).clone();
            server.alpn_protocols.retain(|p| !alpn().contains(p));
            Acceptor {
                inner: TlsAcceptor::from(Arc::new(server)),
                timeout: self.handshake_timeout,
                hsts: None,
            }
        }

        pub(crate) fn acceptor(&self) -> Acceptor {
            Acceptor {
                inner: TlsAcceptor::from(self.server.clone()),
                timeout: self.handshake_timeout,
                hsts: self.hsts.clone(),
            }
        }
    }

    #[derive(Clone)]
    pub(crate) struct Acceptor {
        inner: TlsAcceptor,
        timeout: Duration,
        hsts: Option<HeaderValue>,
    }

    impl Acceptor {
        pub(crate) async fn accept(
            &self,
            stream: TcpStream,
            peer: std::net::SocketAddr,
        ) -> Option<(TlsStream<TcpStream>, TlsInfo)> {
            let result = tokio::time::timeout(self.timeout, self.inner.accept(stream)).await;
            let stream = match result {
                Ok(Ok(stream)) => stream,
                Ok(Err(err)) => {
                    log_failure(peer, &err.to_string());
                    return None;
                }
                Err(_) => {
                    log_failure(peer, "handshake timed out");
                    return None;
                }
            };
            let conn = stream.get_ref().1;
            if conn.alpn_protocol() == Some(b"acme-tls/1") {
                return None;
            }
            let info = TlsInfo {
                alpn: conn
                    .alpn_protocol()
                    .map(|p| String::from_utf8_lossy(p).into_owned()),
                server_name: conn.server_name().map(str::to_owned),
                hsts: self.hsts.clone(),
            };
            Some((stream, info))
        }
    }

    fn log_failure(peer: std::net::SocketAddr, reason: &str) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let last = LAST_LOG.load(Ordering::Relaxed);
        if now.saturating_sub(last) < LOG_EVERY_SECS
            || LAST_LOG
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            SUPPRESSED.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let suppressed = SUPPRESSED.swap(0, Ordering::Relaxed);
        let reason: String = reason
            .chars()
            .take(200)
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        eprintln!(
            "goichi: tls handshake failed from {peer}: {reason} ({suppressed} more since the last report)"
        );
    }

    pub(crate) fn provider() -> Arc<CryptoProvider> {
        Arc::new(rustls::crypto::aws_lc_rs::default_provider())
    }

    fn alpn() -> Vec<Vec<u8>> {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    }

    fn build(
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        client_verifier: Option<Arc<dyn rustls::server::danger::ClientCertVerifier>>,
    ) -> io::Result<ServerConfig> {
        let builder = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|e| invalid(format!("tls versions: {e}")))?;
        let builder = match client_verifier {
            Some(verifier) => builder.with_client_cert_verifier(verifier),
            None => builder.with_no_client_auth(),
        };
        let mut config = builder
            .with_single_cert(chain, key)
            .map_err(|e| invalid(format!("certificate and key: {e}")))?;
        config.alpn_protocols = alpn();
        Ok(config)
    }

    fn invalid(message: impl Into<String>) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidInput, message.into())
    }
}
