use bytes::Bytes;
use hyper::header::{CACHE_CONTROL, HeaderValue};
use hyper::{Method, StatusCode};

use crate::{BoxFuture, Context, Middleware, Next, Response, Result};

const ICON: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">
  <rect width="32" height="32" rx="8" fill="#E24B4A"/>
  <text x="16" y="23" font-family="system-ui,sans-serif" font-size="20" font-weight="700"
        text-anchor="middle" fill="#ffffff">G</text>
</svg>"##;

/// Answers `/favicon.ico`, which browsers ask for by themselves, before `Jwt` or `Logger` further
/// in see it.
#[derive(Clone, Debug)]
pub struct Favicon {
    content_type: &'static str,
    icon: Bytes,
}

impl Default for Favicon {
    fn default() -> Self {
        Self::new()
    }
}

impl Favicon {
    /// Answers with the icon of goichi.
    pub fn new() -> Self {
        Self::of("image/svg+xml", ICON)
    }

    /// Answers with an icon of your own, such as
    /// `Favicon::of("image/png", include_bytes!("icon.png").as_slice())`.
    pub fn of(content_type: &'static str, icon: impl Into<Bytes>) -> Self {
        Self {
            content_type,
            icon: icon.into(),
        }
    }
}

impl Middleware for Favicon {
    fn call(&self, c: Context, next: Next) -> BoxFuture<Result<Response>> {
        let this = self.clone();
        Box::pin(async move {
            let asked = [Method::GET, Method::HEAD].contains(c.method());
            if !asked || c.path() != "/favicon.ico" {
                return Ok(next.run(c).await);
            }
            let mut res = c
                .status(StatusCode::OK)
                .body(this.content_type, this.icon)?;
            res.headers_mut().insert(
                CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=86400"),
            );
            Ok(res)
        })
    }
}
