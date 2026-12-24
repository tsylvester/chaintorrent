//! Shared polling and whole-error assertion helpers for [`super`] unit tests.

use std::error::Error;
use std::fmt::Debug;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use crate::error::{
    FilesystemError, FilesystemErrorNewParams, FilesystemPostCustodyDisposition,
    FilesystemPreCustodyDisposition, FilesystemRecoveredInputs, FilesystemStageErrorContext,
    FilesystemTypedFailure,
};

pub(super) fn poll_ready<T>(mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("in-memory substitute future must resolve immediately"),
    }
}

pub(super) fn assert_pre_custody_member_error<M>(
    actual_err: FilesystemError,
    expected_stage_context: FilesystemStageErrorContext,
    expected_disposition: FilesystemPreCustodyDisposition,
    expected_member: M,
    expected_recovered_outer: Option<FilesystemRecoveredInputs>,
    expected_recovered_extract: Option<FilesystemRecoveredInputs>,
) where
    M: Error + Clone + Debug + PartialEq + Send + Sync + 'static,
{
    let expected_outer = FilesystemError::new(FilesystemErrorNewParams {
        stage_context: expected_stage_context,
        failure: FilesystemTypedFailure::PreCustodyMember {
            disposition: expected_disposition,
            source: Box::new(expected_member.clone()),
            optional_recovered_inputs: expected_recovered_outer,
        },
    });
    assert_eq!(&actual_err, &expected_outer);
    assert_eq!(
        actual_err.downcast_member_source_ref::<M>(),
        Some(&expected_member)
    );
    assert_eq!(
        actual_err.into_recovered_inputs(),
        expected_recovered_extract
    );
}

pub(super) fn assert_post_custody_member_error<M>(
    actual_err: FilesystemError,
    expected_stage_context: FilesystemStageErrorContext,
    expected_disposition: FilesystemPostCustodyDisposition,
    expected_member: M,
) where
    M: Error + Clone + Debug + PartialEq + Send + Sync + 'static,
{
    let expected_outer = FilesystemError::new(FilesystemErrorNewParams {
        stage_context: expected_stage_context,
        failure: FilesystemTypedFailure::PostCustodyMember {
            disposition: expected_disposition,
            source: Box::new(expected_member.clone()),
        },
    });
    assert_eq!(&actual_err, &expected_outer);
    assert_eq!(
        actual_err.downcast_member_source_ref::<M>(),
        Some(&expected_member)
    );
    assert_eq!(actual_err.into_recovered_inputs(), None);
}
