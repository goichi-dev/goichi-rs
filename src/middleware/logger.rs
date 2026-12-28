use std::io::IsTerminal;
use std::time::Duration;

use crate::middleware::RequestIdValue;
use crate::rt::Instant;
use crate::{BoxFuture, Context, Middleware, Next, Response, Result};

/// Logs one line per request to standard error: method, path, status and
/// duration, plus the request ID when `RequestId` runs before it.
#[derive(Clone, Debug)]
pub struct Logger {
    color: bool,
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
        }
    }

    /// Turns colours on or off.
    pub fn color(mut self, on: bool) -> Self {
        self.color = on;
        self
    }
}

impl Middleware for Logger {
    fn call(&self, c: Context, next: Next) -> BoxFuture<Result<Response>> {
        let color = self.color;
        Box::pin(async move {
            let start = Instant::now();
            let method = c.method().as_str().to_owned();
            let path = c.path().to_owned();
            let id = c.get::<RequestIdValue>().map(|v| v.0.clone());
            let res = next.run(c).await;
            let status = res.status().as_u16();
            let took = format_duration(start.elapsed());
            let status = if color {
                format!("{}{status}\x1b[0m", status_color(status))
            } else {
                status.to_string()
            };
            match id {
                Some(id) => {
                    crate::rt::log_line!(info: "[goichi] {method:<6} {path:<30} {status}  {took}  {id}")
                }
                None => {
                    crate::rt::log_line!(info: "[goichi] {method:<6} {path:<30} {status}  {took}")
                }
            }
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
