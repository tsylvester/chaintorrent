//! Deterministic synchronous `Waker::noop()` future poller shared by unit tests in [`super`].

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

pub(super) fn poll_ready<F: Future>(future: F) -> Result<F::Output, String> {
    let mut pinned = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(output) => Ok(output),
        Poll::Pending => {
            Err("in-memory lifecycle port substitute future remained pending".to_owned())
        }
    }
}
