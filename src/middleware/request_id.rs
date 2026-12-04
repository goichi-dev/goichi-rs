use hyper::header::{HeaderName, HeaderValue};

use crate::{BoxFuture, Context, Middleware, Next, Response, Result};

const HEADER: HeaderName = HeaderName::from_static("x-request-id");
const MAX_LEN: usize = 128;

/// Gives every request an ID, in the `X-Request-ID` request and response
/// headers and as a `RequestIdValue` on the context.
///
/// An ID sent by the client is kept when it is at most 128 characters of
/// letters, digits, `-`, `_`, `.` or `:`; otherwise a random one replaces it,
/// so a client cannot inject arbitrary text into logs.
#[derive(Clone, Debug, Default)]
pub struct RequestId;

/// The ID `RequestId` assigned to the current request.
#[derive(Clone, Debug)]
pub struct RequestIdValue(pub String);

impl RequestId {
    /// Creates the middleware.
    pub fn new() -> Self {
        Self
    }
}

impl Middleware for RequestId {
    fn call(&self, mut c: Context, next: Next) -> BoxFuture<Result<Response>> {
        Box::pin(async move {
            let id = match c.header(HEADER.as_str()) {
                Some(id) if valid(id) => id.to_owned(),
                _ => generate(),
            };
            let value = HeaderValue::from_str(&id).expect("request id is ASCII");
            c.headers_mut().insert(HEADER, value.clone());
            c.set(RequestIdValue(id));
            let mut res = next.run(c).await;
            res.headers_mut().insert(HEADER, value);
            Ok(res)
        })
    }
}

fn valid(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

fn generate() -> String {
    let mut bytes = [0u8; 16];
    if getrandom::fill(&mut bytes).is_err() {
        return "0".repeat(32);
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_client_ids() {
        assert!(valid("abc-123_x.y:z"));
        assert!(!valid(""));
        assert!(!valid("has space"));
        assert!(!valid("line\nbreak"));
        assert!(!valid(&"a".repeat(129)));
    }

    #[test]
    fn generates_distinct_hex_ids() {
        let a = generate();
        assert_eq!(a.len(), 32);
        assert!(a.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(a, generate());
    }
}
