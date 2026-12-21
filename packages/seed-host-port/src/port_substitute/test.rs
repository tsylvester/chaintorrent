//! Unit test root and shared synchronous future polling helper for [`super`].

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

pub(super) fn block_on_ready<F: Future>(future: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned = Box::pin(future);
    match Pin::as_mut(&mut pinned).poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("substitute future unexpectedly returned Poll::Pending"),
    }
}
