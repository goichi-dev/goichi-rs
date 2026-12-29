use hyper::header::{HOST, ORIGIN};

use crate::Context;

/// Browsers send the cookies of this site, and reach servers only the user can
/// reach, for a WebSocket any page opens. Clients that are not browsers send no
/// `Origin`. Without a list only pages of the host of the request may.
pub(crate) fn allowed(c: &Context, listed: &[String]) -> bool {
    c.headers().get_all(ORIGIN).iter().all(|origin| {
        let Ok(origin) = origin.to_str() else {
            return false;
        };
        if !listed.is_empty() {
            return listed
                .iter()
                .any(|o| o == "*" || o.eq_ignore_ascii_case(origin));
        }
        match (origin.split_once("://"), c.header(HOST.as_str())) {
            (Some((_, from)), Some(host)) => from.eq_ignore_ascii_case(host),
            _ => false,
        }
    })
}
