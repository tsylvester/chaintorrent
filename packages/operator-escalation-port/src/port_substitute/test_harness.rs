//! Shared ready-future poller and member-error assertion helper for [`super`] unit tests.

use std::error::Error;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use crate::error::OperatorEscalationError;

pub(super) fn assert_member_error<E: Error + PartialEq + std::fmt::Debug + 'static>(
    actual: &OperatorEscalationError,
    expected_outer: &OperatorEscalationError,
    expected_member: &E,
) {
    assert_eq!(actual, expected_outer);
    assert_eq!(
        actual.downcast_member_source_ref::<E>(),
        Some(expected_member)
    );
    assert_eq!(
        actual.source().and_then(|s| s.downcast_ref::<E>()),
        Some(expected_member)
    );
}

pub(super) fn poll_ready_future<F: Future>(future: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned = pin!(future);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("in-memory substitute future unexpectedly returned Poll::Pending"),
    }
}
