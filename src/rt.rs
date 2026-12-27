//! The clock and timers of the platform: tokio's on a server, the ones of
//! JavaScript in a Cloudflare Worker, where the clock of `std` panics.

#[cfg(not(target_family = "wasm"))]
pub(crate) use std::time::{Instant, SystemTime, UNIX_EPOCH};
#[cfg(not(target_family = "wasm"))]
pub(crate) use tokio::time::timeout;

#[cfg(target_family = "wasm")]
pub(crate) use web_time::{Instant, SystemTime, UNIX_EPOCH};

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
