//! Requests with the `fetch` of a Cloudflare Worker.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use bytes::Bytes;
use http_body_util::Full;
use hyper::{HeaderMap, Request, Response};
use worker::js_sys::futures::JsFuture;
use worker::js_sys::{self, Uint8Array};
use worker::send::{SendFuture, SendWrapper};
use worker::wasm_bindgen::{JsCast, JsValue};
use worker::web_sys;

use super::rules::{Rules, canonical_host};
use super::target::{self, Target};
use super::{Config, Error, ErrorKind, takes_body};
use crate::Body;

pub(super) struct Transport {
    rules: Rules,
}

/// Ends the request when the caller stops waiting for it.
pub(super) struct Abort(SendWrapper<web_sys::AbortController>);

impl Drop for Abort {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Transport {
    pub(super) fn new(_: Config, rules: Rules) -> Self {
        Self { rules }
    }

    /// Sends one request without following a redirect.
    pub(super) fn send<'a>(
        &'a self,
        target: &'a Target,
        req: Request<Full<Bytes>>,
    ) -> impl Future<Output = Result<(Response<Body>, Abort), Error>> + Send + 'a {
        SendFuture::new(async move {
            let broken = |_: JsValue| Error::new(ErrorKind::Connection, "the connection broke");
            let (parts, body) = req.into_parts();
            let init = web_sys::RequestInit::new();
            init.set_method(parts.method.as_str());
            init.set_redirect(web_sys::RequestRedirect::Manual);
            init.set_headers(headers(&parts.headers).map_err(malformed)?.as_ref());
            let body = whole(body).await;
            if !body.is_empty() || takes_body(&parts.method) {
                init.set_body(&Uint8Array::from(&body[..]));
            }
            let abort = web_sys::AbortController::new().map_err(broken)?;
            init.set_signal(Some(&abort.signal()));
            let abort = Abort(SendWrapper::new(abort));
            let url = parts.uri.to_string();
            let request =
                web_sys::Request::new_with_str_and_init(&url, &init).map_err(malformed)?;
            self.check(target, &request.url())?;
            let global: web_sys::WorkerGlobalScope = js_sys::global().unchecked_into();
            let answer = JsFuture::from(global.fetch_with_request(&request))
                .await
                .map_err(broken)?;
            let answer: web_sys::Response = answer.dyn_into().map_err(broken)?;
            let answer = crate::workers::answer(&answer)
                .map_err(|_| Error::new(ErrorKind::Connection, "the answer is malformed"))?;
            Ok((answer, abort))
        })
    }

    /// The runtime reads the URL once more and knows spellings of an address that our parser
    /// takes for a name, such as `0x7f.1`: what it is going to connect to is checked.
    fn check(&self, asked: &Target, url: &str) -> Result<(), Error> {
        let refused = |host: &str, why: &str| {
            let message = format!("destination not allowed: {host} {why}");
            Err(Error::new(ErrorKind::Forbidden, message))
        };
        let target = target::parse(None, url)
            .map_err(|m| Error::new(ErrorKind::Invalid, format!("the URL: {m}")))?;
        for host in [&asked.host, &target.host] {
            if !self.rules.host_allowed(host) {
                return refused(host, "is not in allow_hosts");
            }
        }
        let host = canonical_host(&target.host);
        let ip = match host.parse::<IpAddr>() {
            Ok(ip) => ip,
            Err(_) if host == "localhost" || host.ends_with(".localhost") => {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            }
            Err(_) => return Ok(()),
        };
        if self.rules.addr_allowed(SocketAddr::new(ip, 0)) {
            return Ok(());
        }
        refused(&host, "is not a public address and not in allow_networks")
    }
}

fn malformed(_: JsValue) -> Error {
    Error::new(ErrorKind::Invalid, "malformed request")
}

async fn whole(body: Full<Bytes>) -> Bytes {
    use http_body_util::BodyExt;
    match body.collect().await {
        Ok(all) => all.to_bytes(),
        Err(never) => match never {},
    }
}

/// Each byte of a value becomes one character, as `fetch` sends them.
fn headers(from: &HeaderMap) -> Result<web_sys::Headers, JsValue> {
    let headers = web_sys::Headers::new()?;
    for (name, value) in from {
        let value: String = value.as_bytes().iter().map(|b| char::from(*b)).collect();
        headers.append(name.as_str(), &value)?;
    }
    Ok(headers)
}
