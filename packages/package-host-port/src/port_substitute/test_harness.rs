//! Ready-future polling and deterministic `proptest` sampling helpers for [`super`] unit tests.

use std::fmt::Debug;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

pub(super) fn poll_ready<T>(
    mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>,
) -> Result<T, &'static str> {
    let mut cx = Context::from_waker(Waker::noop());
    match Pin::as_mut(&mut future).poll(&mut cx) {
        Poll::Ready(value) => Ok(value),
        Poll::Pending => Err("ready future unexpectedly returned Poll::Pending"),
    }
}

pub(super) fn sample_one<T: Debug>(strategy: proptest::prelude::BoxedStrategy<T>, seed: u8) -> T {
    use proptest::strategy::{Strategy, ValueTree};
    use proptest::test_runner::{
        Config, FileFailurePersistence, RngAlgorithm, TestRng, TestRunner,
    };

    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: Some(Box::new(FileFailurePersistence::Off)),
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[seed; 32]),
    );
    strategy
        .new_tree(&mut runner)
        .expect("deterministic strategy produces one sample")
        .current()
}
