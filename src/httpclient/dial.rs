use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use hyper::Uri;
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;

use crate::BoxError;
use crate::forwarded::Cidr;

const RESERVED: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/3",
    "168.63.129.16/32",
    "2001::/23",
    "2001:db8::/32",
    "2002::/16",
    "3fff::/20",
];

/// A destination refused by the client's configuration.
#[derive(Debug)]
pub(crate) struct Forbidden(pub(crate) String);

impl std::fmt::Display for Forbidden {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "destination not allowed: {}", self.0)
    }
}

impl std::error::Error for Forbidden {}

pub(crate) fn networks(list: &[String]) -> Vec<Cidr> {
    list.iter()
        .map(|text| {
            let addr = text.split_once('/').map_or(text.as_str(), |(a, _)| a);
            if let Ok(IpAddr::V6(v6)) = addr.trim().parse::<IpAddr>()
                && v6.to_ipv4_mapped().is_some()
            {
                panic!("httpclient: allow_networks: write {text:?} as an IPv4 network");
            }
            Cidr::parse(text)
                .unwrap_or_else(|| panic!("httpclient: allow_networks: {text:?} is no network"))
        })
        .collect()
}

fn reserved() -> &'static [Cidr] {
    static RESERVED_CIDRS: std::sync::OnceLock<Vec<Cidr>> = std::sync::OnceLock::new();
    RESERVED_CIDRS.get_or_init(|| {
        RESERVED
            .iter()
            .map(|t| Cidr::parse(t).expect("httpclient: reserved network"))
            .collect()
    })
}

/// Whether `ip` is a public address: IPv4 or global unicast IPv6
/// (`2000::/3`) outside the reserved ranges. An address in the NAT64 prefix
/// `64:ff9b::/96` is judged by the IPv4 address it carries.
pub(crate) fn public(ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => {
            let o = v6.octets();
            if o[..12] == [0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0] {
                IpAddr::V4(Ipv4Addr::new(o[12], o[13], o[14], o[15]))
            } else {
                IpAddr::V6(v6)
            }
        }
        v4 => v4,
    };
    let global = match ip {
        IpAddr::V4(_) => true,
        IpAddr::V6(v6) => v6.segments()[0] & 0xe000 == 0x2000,
    };
    global && !reserved().iter().any(|c| c.contains(ip))
}

pub(crate) fn canonical_host(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

pub(crate) fn hosts(list: &[String]) -> Vec<String> {
    list.iter()
        .map(|h| {
            let h = canonical_host(h);
            let name = h.strip_prefix("*.").unwrap_or(&h);
            if h.is_empty()
                || name.contains(['*', '/', ':', '@', ' ']) && h.parse::<IpAddr>().is_err()
            {
                panic!("httpclient: allow_hosts: {h:?} is no host name");
            }
            h
        })
        .collect()
}

#[derive(Clone)]
pub(crate) struct Dialer {
    inner: Arc<Rules>,
}

struct Rules {
    hosts: Vec<String>,
    networks: Vec<Cidr>,
}

impl Dialer {
    pub(crate) fn new(hosts: Vec<String>, networks: Vec<Cidr>) -> Self {
        Self {
            inner: Arc::new(Rules { hosts, networks }),
        }
    }

    pub(crate) fn host_allowed(&self, host: &str) -> bool {
        if self.inner.hosts.is_empty() {
            return true;
        }
        let host = canonical_host(host);
        self.inner.hosts.iter().any(|h| match h.strip_prefix('*') {
            Some(suffix) => host.len() > suffix.len() && host.ends_with(suffix),
            None => host == *h,
        })
    }

    fn addr_allowed(&self, addr: SocketAddr) -> bool {
        if let SocketAddr::V6(v6) = addr
            && v6.scope_id() != 0
        {
            return false;
        }
        let ip = crate::forwarded::canonical(addr.ip());
        public(ip) || self.inner.networks.iter().any(|c| c.contains(ip))
    }

    async fn dial(self, uri: Uri) -> Result<TokioIo<TcpStream>, BoxError> {
        let host = uri.host().ok_or("the URL has no host")?;
        let host = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        let port = uri
            .port_u16()
            .unwrap_or(if uri.scheme_str() == Some("https") {
                443
            } else {
                80
            });
        if !self.host_allowed(host) {
            return Err(Box::new(Forbidden(format!("{host} is not in allow_hosts"))));
        }
        let addrs: Vec<SocketAddr> = match host.parse::<IpAddr>() {
            Ok(ip) => vec![SocketAddr::new(ip, port)],
            Err(_) => tokio::net::lookup_host((host, port)).await?.collect(),
        };
        let mut refused = None;
        let mut last = None;
        for addr in addrs {
            if !self.addr_allowed(addr) {
                refused.get_or_insert(addr.ip());
                continue;
            }
            match TcpStream::connect(addr).await {
                Ok(stream) => {
                    let _ = stream.set_nodelay(true);
                    return Ok(TokioIo::new(stream));
                }
                Err(err) => last = Some(err),
            }
        }
        if let Some(err) = last {
            return Err(Box::new(err));
        }
        match refused {
            Some(ip) => Err(Box::new(Forbidden(format!(
                "{} is not a public address and not in allow_networks",
                crate::forwarded::canonical(ip)
            )))),
            None => Err(format!("{host} has no address").into()),
        }
    }
}

impl tower_service::Service<Uri> for Dialer {
    type Response = TokioIo<TcpStream>;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, BoxError>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        Box::pin(self.clone().dial(uri))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn public_addresses() {
        for s in ["8.8.8.8", "1.1.1.1", "2606:4700::1111", "64:ff9b::808:808"] {
            assert!(public(ip(s)), "{s}");
        }
        for s in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.1.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "168.63.129.16",
            "::",
            "::1",
            "fe80::1",
            "fc00::1",
            "fd00:ec2::254",
            "ff02::1",
            "2001:db8::1",
            "2002:7f00:1::",
            "2001::1",
            "3fff::1",
            "64:ff9b::7f00:1",
            "64:ff9b::a9fe:a9fe",
        ] {
            assert!(!public(ip(s)), "{s}");
        }
    }

    #[test]
    fn mapped_and_networks() {
        let d = Dialer::new(
            Vec::new(),
            networks(&["10.1.0.0/16".into(), "fe80::/10".into()]),
        );
        let at = |s: &str| SocketAddr::new(ip(s), 80);
        assert!(d.addr_allowed(at("fe80::1")));
        let scoped = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1".parse().unwrap(),
            80,
            0,
            3,
        ));
        assert!(!d.addr_allowed(scoped));
        let d = |s: &str| {
            Dialer::new(Vec::new(), networks(&["10.1.0.0/16".into()])).addr_allowed(at(s))
        };
        assert!(d("10.1.2.3"));
        assert!(d("::ffff:10.1.2.3"));
        assert!(!d("::ffff:127.0.0.1"));
        assert!(!d("10.2.0.1"));
        assert!(d("8.8.8.8"));
        assert!(d("::ffff:8.8.8.8"));
    }

    #[test]
    #[should_panic(expected = "as an IPv4 network")]
    fn mapped_network_panics() {
        networks(&["::ffff:10.0.0.0/104".into()]);
    }

    #[test]
    #[should_panic(expected = "is no network")]
    fn bad_network_panics() {
        networks(&["10.0.0.0/33".into()]);
    }

    #[test]
    fn allowed_hosts() {
        let d = Dialer::new(
            hosts(&["API.example.com.".into(), "*.svc.example".into()]),
            Vec::new(),
        );
        assert!(d.host_allowed("api.example.com"));
        assert!(d.host_allowed("Api.Example.Com."));
        assert!(!d.host_allowed("example.com"));
        assert!(d.host_allowed("a.svc.example"));
        assert!(d.host_allowed("a.b.svc.example"));
        assert!(!d.host_allowed("svc.example"));
        assert!(!d.host_allowed(".svc.example"));
        assert!(!d.host_allowed("evilsvc.example"));
        assert!(Dialer::new(Vec::new(), Vec::new()).host_allowed("anything"));
    }

    #[test]
    #[should_panic(expected = "is no host name")]
    fn bad_host_panics() {
        hosts(&["https://example.com".into()]);
    }
}
