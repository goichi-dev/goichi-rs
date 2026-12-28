use std::fmt;
use std::io::IsTerminal;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use hyper::{Method, StatusCode};

use crate::middleware::RequestIdValue;
use crate::rt::Instant;
use crate::{BoxFuture, Context, Middleware, Next, Response, Result};

type Sink = Arc<dyn Fn(&LogRecord) + Send + Sync>;
type SkipFn = Arc<dyn Fn(&Context) -> bool + Send + Sync>;

/// One request as `Logger` saw it, for `Logger::to`.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct LogRecord {
    /// The method of the request.
    pub method: Method,
    /// The path as it was sent, still percent-encoded and without the query.
    pub path: String,
    /// The path of the route that took it, such as `/users/:id`.
    pub route: Option<String>,
    /// The status of the answer.
    pub status: StatusCode,
    /// The time until the answer was ready to be sent.
    pub duration: Duration,
    /// The address of the connection, which behind a reverse proxy is the proxy's.
    pub ip: Option<IpAddr>,
    /// The ID of the request, when `RequestId` runs before `Logger`.
    pub request_id: Option<String>,
}

/// Logs one line per request to standard error: method, path, status and
/// duration, plus the request ID when `RequestId` runs before it.
///
/// ```
/// use goichi::middleware::Logger;
///
/// let log = Logger::new().skip_paths(["/healthz"]).to(|r| {
///     let line = serde_json::json!({
///         "path": r.path,
///         "status": r.status.as_u16(),
///         "ms": r.duration.as_millis() as u64,
///     });
///     println!("{line}");
/// });
/// ```
#[derive(Clone)]
pub struct Logger {
    color: bool,
    sink: Option<Sink>,
    skip_paths: Arc<[String]>,
    skip: Option<SkipFn>,
}

impl fmt::Debug for Logger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Logger")
            .field("color", &self.color)
            .field("to", &self.sink.is_some())
            .field("skip_paths", &self.skip_paths)
            .field("skip", &self.skip.is_some())
            .finish()
    }
}

impl Default for Logger {
    fn default() -> Self {
        Self::new()
    }
}

impl Logger {
    /// Creates the middleware. Colours are used when standard error is a
    /// terminal.
    pub fn new() -> Self {
        Self {
            color: std::io::stderr().is_terminal(),
            sink: None,
            skip_paths: Arc::from([]),
            skip: None,
        }
    }

    /// Turns colours on or off.
    pub fn color(mut self, on: bool) -> Self {
        self.color = on;
        self
    }

    /// Hands every request to `sink` in place of the line on standard error, such as for a log in
    /// JSON. It runs before the answer is sent, so it should not wait for anything.
    pub fn to(mut self, sink: impl Fn(&LogRecord) + Send + Sync + 'static) -> Self {
        self.sink = Some(Arc::new(sink));
        self
    }

    /// Leaves requests for these paths out of the log, such as `/healthz`.
    pub fn skip_paths<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.skip_paths = paths.into_iter().map(Into::into).collect();
        self
    }

    /// Leaves a request out of the log when `skip` returns `true`. It is asked before the handler
    /// runs.
    pub fn skip(mut self, skip: impl Fn(&Context) -> bool + Send + Sync + 'static) -> Self {
        self.skip = Some(Arc::new(skip));
        self
    }

    fn skips(&self, c: &Context) -> bool {
        self.skip_paths.iter().any(|p| p == c.path()) || self.skip.as_ref().is_some_and(|f| f(c))
    }

    fn write(&self, r: &LogRecord) {
        if let Some(sink) = &self.sink {
            return sink(r);
        }
        let status = r.status.as_u16();
        let status = if self.color {
            format!("{}{status}\x1b[0m", status_color(status))
        } else {
            status.to_string()
        };
        let took = format_duration(r.duration);
        let (method, path) = (r.method.as_str(), &r.path);
        match &r.request_id {
            Some(id) => {
                crate::rt::log_line!(info: "[goichi] {method:<6} {path:<30} {status}  {took}  {id}")
            }
            None => {
                crate::rt::log_line!(info: "[goichi] {method:<6} {path:<30} {status}  {took}")
            }
        }
    }
}

/// A client may send bytes above ASCII unencoded, and some of them steer a terminal.
fn printable(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for c in path.chars() {
        if c.is_ascii() && !c.is_ascii_control() {
            out.push(c);
        } else {
            for byte in c.encode_utf8(&mut [0; 4]).bytes() {
                out.push_str(&format!("%{byte:02X}"));
            }
        }
    }
    out
}

impl Middleware for Logger {
    fn call(&self, c: Context, next: Next) -> BoxFuture<Result<Response>> {
        let this = self.clone();
        Box::pin(async move {
            if this.skips(&c) {
                return Ok(next.run(c).await);
            }
            let start = Instant::now();
            let mut record = LogRecord {
                method: c.method().clone(),
                path: printable(c.path()),
                route: c.route().map(|r| r.path().to_owned()),
                status: StatusCode::OK,
                duration: Duration::ZERO,
                ip: c.remote_addr().map(|a| a.ip()),
                request_id: c.get::<RequestIdValue>().map(|v| v.0.clone()),
            };
            let res = next.run(c).await;
            record.status = res.status();
            record.duration = start.elapsed();
            this.write(&record);
            Ok(res)
        })
    }
}

fn status_color(status: u16) -> &'static str {
    match status {
        500.. => "\x1b[31m",
        400.. => "\x1b[33m",
        300.. => "\x1b[36m",
        _ => "\x1b[32m",
    }
}

fn format_duration(d: Duration) -> String {
    if d < Duration::from_millis(1) {
        format!("{}µs", d.as_micros())
    } else {
        format!("{:.2}ms", d.as_secs_f64() * 1000.0)
    }
}
