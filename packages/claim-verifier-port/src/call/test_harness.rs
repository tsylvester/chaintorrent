//! Test-only future polling, opaque member errors, and scripted [`IClaimVerifierPort`] helpers for [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};
use std::future::{Future, pending, ready};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};

use crate::declaration::{ClaimVerifierPayload, ClaimVerifierPayloadBody};
use crate::error::ClaimVerifierUnconsumedInput;
use crate::port::{
    ClaimVerifierCallFuture, ClaimVerifierPortParams, ClaimVerifierPortReturn, IClaimVerifierPort,
};

pub(super) fn poll_ready<T>(
    mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>,
) -> Result<T, &'static str> {
    let mut cx = Context::from_waker(Waker::noop());
    match Pin::as_mut(&mut future).poll(&mut cx) {
        Poll::Ready(value) => Ok(value),
        Poll::Pending => Err("ready test future unexpectedly returned Poll::Pending"),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct OpaqueTestMemberError {
    pub(super) code: u16,
    pub(super) private_detail: String,
}

impl Display for OpaqueTestMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "opaque-member-error-{}: {}",
            self.code, self.private_detail
        )
    }
}

impl Error for OpaqueTestMemberError {}

pub(super) fn extract_unconsumed(body: ClaimVerifierPayloadBody) -> ClaimVerifierUnconsumedInput {
    match body {
        ClaimVerifierPayloadBody::VoucherRequest(req) => {
            ClaimVerifierUnconsumedInput::VoucherRequest(Some(req.into_parts().raw_proof_material))
        }
        ClaimVerifierPayloadBody::KeyQuery(_) => ClaimVerifierUnconsumedInput::KeyQuery,
        ClaimVerifierPayloadBody::VoucherVerification(verify) => {
            ClaimVerifierUnconsumedInput::VoucherVerification(Some(Box::new(
                verify.into_parts().voucher,
            )))
        }
    }
}

pub(super) struct DropTrackingPendingPort {
    pub(super) dropped: Arc<AtomicBool>,
}

struct DropGuardFuture {
    dropped: Arc<AtomicBool>,
}

impl Drop for DropGuardFuture {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

impl Future for DropGuardFuture {
    type Output = ClaimVerifierPortReturn;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut inner = Box::pin(pending::<ClaimVerifierPortReturn>());
        inner.as_mut().poll(cx)
    }
}

impl IClaimVerifierPort for DropTrackingPendingPort {
    fn invoke<'a>(
        &'a self,
        _params: ClaimVerifierPortParams,
        _payload: ClaimVerifierPayload,
    ) -> ClaimVerifierCallFuture<'a> {
        Box::pin(DropGuardFuture {
            dropped: Arc::clone(&self.dropped),
        })
    }
}

pub(super) struct ScriptedPort<F>
where
    F: Fn(ClaimVerifierPortParams, ClaimVerifierPayload) -> ClaimVerifierPortReturn
        + Send
        + Sync
        + 'static,
{
    handler: F,
}

impl<F> ScriptedPort<F>
where
    F: Fn(ClaimVerifierPortParams, ClaimVerifierPayload) -> ClaimVerifierPortReturn
        + Send
        + Sync
        + 'static,
{
    pub(super) fn shared(handler: F) -> Arc<dyn IClaimVerifierPort> {
        Arc::new(Self { handler })
    }
}

impl<F> IClaimVerifierPort for ScriptedPort<F>
where
    F: Fn(ClaimVerifierPortParams, ClaimVerifierPayload) -> ClaimVerifierPortReturn
        + Send
        + Sync
        + 'static,
{
    fn invoke<'a>(
        &'a self,
        params: ClaimVerifierPortParams,
        payload: ClaimVerifierPayload,
    ) -> ClaimVerifierCallFuture<'a> {
        Box::pin(ready((self.handler)(params, payload)))
    }
}
