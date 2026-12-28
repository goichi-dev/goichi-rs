//! The clock and timers of the platform: tokio's on a server, the ones of
//! JavaScript in a Cloudflare Worker, where the clock of `std` panics.

#[cfg(not(target_family = "wasm"))]
pub(crate) use std::time::{Instant, SystemTime, UNIX_EPOCH};
#[cfg(all(
    not(target_family = "wasm"),
    feature = "jwt-keys",
    feature = "httpclient"
))]
pub(crate) use tokio::time::sleep;
#[cfg(not(target_family = "wasm"))]
pub(crate) use tokio::time::timeout;

#[cfg(target_family = "wasm")]
pub(crate) use web_time::{Instant, SystemTime, UNIX_EPOCH};

/// Writes a line to standard error, which a Worker does not have: there it
/// goes to the log of Cloudflare, as an error or, with `info:`, as a message.
macro_rules! log_line {
    (info: $($arg:tt)*) => {{
        #[cfg(not(target_family = "wasm"))]
        eprintln!($($arg)*);
        #[cfg(target_family = "wasm")]
        worker::console_log!($($arg)*);
    }};
    ($($arg:tt)*) => {{
        #[cfg(not(target_family = "wasm"))]
        eprintln!($($arg)*);
        #[cfg(target_family = "wasm")]
        worker::console_error!($($arg)*);
    }};
}
pub(crate) use log_line;

#[cfg(target_family = "wasm")]
pub(crate) async fn timeout<F: Future>(
    limit: std::time::Duration,
    future: F,
) -> Result<F::Output, ()> {
    use futures_util::future::{Either, select};

    let delay = worker::send::SendFuture::new(worker::Delay::from(limit));
    match select(std::pin::pin!(future), std::pin::pin!(delay)).await {
        Either::Left((output, _)) => Ok(output),
        Either::Right(_) => Err(()),
    }
}

#[cfg(all(target_family = "wasm", feature = "jwt-keys", feature = "httpclient"))]
pub(crate) async fn sleep(time: std::time::Duration) {
    worker::send::SendFuture::new(worker::Delay::from(time)).await;
}
