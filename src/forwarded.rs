use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use hyper::header::HeaderMap;

use crate::Context;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let (addr, prefix) = match text.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (text, None),
        };
        let addr = canonical(addr.trim().parse::<IpAddr>().ok()?);
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
                p.parse::<u8>().ok().filter(|&p| p <= max)?
            }
            Some(_) => return None,
            None => max,
        };
        Some(Self { addr, prefix })
    }

    pub(crate) fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, canonical(ip)) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => masked(
                u128::from(u32::from(net)),
                u128::from(u32::from(ip)),
                32,
                self.prefix,
            ),
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                masked(u128::from(net), u128::from(ip), 128, self.prefix)
            }
            _ => false,
        }
    }
}

/// The reverse proxies whose `X-Forwarded-For` header is believed, for code that wants the address
/// of the client and not that of the proxy.
///
/// ```
/// use goichi::{Context, Response, Result, TrustedProxies};
///
/// async fn whoami(c: Context, proxies: TrustedProxies) -> Result<Response> {
///     match proxies.client_ip(&c) {
///         Some(ip) => c.text(ip.to_string()),
///         None => c.text("unknown"),
///     }
/// }
///
/// let proxies = TrustedProxies::new(["127.0.0.1", "10.0.0.0/8"]);
/// ```
#[derive(Clone, Debug, Default)]
pub struct TrustedProxies(Vec<Cidr>);

impl TrustedProxies {
    /// Takes addresses and networks, such as `127.0.0.1` and `10.0.0.0/8`.
    ///
    /// # Panics
    ///
    /// When one of them is neither.
    pub fn new<I, S>(proxies: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let parse = |p: S| {
            let p = p.as_ref();
            Cidr::parse(p).unwrap_or_else(|| panic!("TrustedProxies: invalid address {p:?}"))
        };
        Self(proxies.into_iter().map(parse).collect())
    }

    /// The address of the client: the last entry of `X-Forwarded-For` that is not one of these
    /// proxies when the connection comes from one of them, and the address of the connection
    /// otherwise. `None` for a request without a connection, as `App::test` makes them.
    pub fn client_ip(&self, c: &Context) -> Option<IpAddr> {
        let peer = c.remote_addr()?;
        Some(client_ip(Some(peer), c.headers(), &self.0))
    }
}

pub(crate) fn client_ip(peer: Option<SocketAddr>, headers: &HeaderMap, trusted: &[Cidr]) -> IpAddr {
    let Some(peer) = peer.map(|p| canonical(p.ip())) else {
        return IpAddr::V6(Ipv6Addr::UNSPECIFIED);
    };
    if !is_trusted(peer, trusted) {
        return peer;
    }
    let mut client = peer;
    let mut hops: Vec<&str> = Vec::new();
    for value in headers.get_all("x-forwarded-for") {
        let Ok(value) = value.to_str() else {
            return client;
        };
        hops.extend(value.split(','));
    }
    for hop in hops.iter().rev() {
        let Ok(ip) = hop.trim().parse::<IpAddr>() else {
            return client;
        };
        client = canonical(ip);
        if !is_trusted(client, trusted) {
            return client;
        }
    }
    client
}

pub(crate) fn is_trusted(ip: IpAddr, trusted: &[Cidr]) -> bool {
    trusted.iter().any(|c| c.contains(ip))
}

pub(crate) fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

fn masked(net: u128, ip: u128, bits: u8, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    let shift = u32::from(bits - prefix);
    (net >> shift) == (ip >> shift)
}
