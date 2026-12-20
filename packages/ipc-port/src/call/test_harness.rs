//! Deterministic in-memory `IIpcPort` test harness supporting conforming multi-tier execution and targeted fault injection for [`super`] unit tests.

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretWrapper};

use crate::declaration::{
    IpcControlPrincipalProduct, IpcMemberDeclaration, SingleUsePresenceNonce,
};
use crate::error::{
    IpcError, IpcLiveRefusalDetail, IpcPreEffectDisposition, IpcUnconsumedInputs,
    PreEffectRefusalErrorParams,
};
use crate::port::{
    IIpcPort, IpcCallFuture, IpcControlPrincipalBinding, IpcPortAuthorityBinding, IpcPortParams,
    IpcPortPayload,
};

use super::interface::{
    IpcCallReturn, IpcContractFixturePayload, IpcControlAuthTokenMap, SharedIpcPort,
};
use super::test_harness_validation::PreParseStepOutcome;

pub(super) fn poll_ready<T>(
    mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>,
) -> Result<T, String> {
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(value) => Ok(value),
        Poll::Pending => {
            Err("expected deterministic test future to resolve immediately".to_owned())
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum HarnessFault {
    None,
    RejectAcceptedInput,
    WrongOutboundForm,
    CorruptOutboundFrame,
    WrongOutboundOperation,
    MissingPresenceConfirmation,
    UnexpectedPresenceConfirmation,
    CorruptPresenceReceipt,
    WrongPresenceReceiptTimestamp,
    WrongCommitMode,
    AdmitUnacceptedInboundForm,
    AdmitExpiredNonce,
    RejectAtBoundFrame,
    AdmitMalformedFrame,
    WrongRefusalDisposition,
    DropRecoveredPrincipal,
    DropRecoveredNonce,
}

pub(super) struct ConformingTestPort {
    pub(super) declaration: IpcMemberDeclaration,
    pub(super) control_auth_tokens: IpcControlAuthTokenMap,
    pub(super) fingerprint_digest_key: SecretWrapper,
    pub(super) fault: HarnessFault,
    pub(super) consumed_nonces: Mutex<BTreeSet<KeyedDigest>>,
    invoke_count: AtomicUsize,
}

impl ConformingTestPort {
    pub(super) fn new(
        declaration: IpcMemberDeclaration,
        fixture: &IpcContractFixturePayload,
        fault: HarnessFault,
    ) -> Self {
        Self {
            declaration,
            control_auth_tokens: fixture.control_auth_tokens.clone(),
            fingerprint_digest_key: fixture.fingerprint_digest_key.clone(),
            fault,
            consumed_nonces: Mutex::new(BTreeSet::new()),
            invoke_count: AtomicUsize::new(0),
        }
    }

    pub(super) fn new_shared(
        declaration: IpcMemberDeclaration,
        fixture: &IpcContractFixturePayload,
        fault: HarnessFault,
    ) -> SharedIpcPort {
        Arc::new(Self::new(declaration, fixture, fault))
    }

    pub(super) fn invoke_count(&self) -> usize {
        self.invoke_count.load(Ordering::SeqCst)
    }

    pub(super) fn make_refusal(
        &self,
        detail: IpcLiveRefusalDetail,
        caller: Option<IpcControlPrincipalProduct>,
        nonce: Option<SingleUsePresenceNonce>,
    ) -> IpcError {
        let disposition = match self.fault {
            HarnessFault::WrongRefusalDisposition => IpcPreEffectDisposition::PreEffectFailure,
            HarnessFault::None
            | HarnessFault::RejectAcceptedInput
            | HarnessFault::WrongOutboundForm
            | HarnessFault::CorruptOutboundFrame
            | HarnessFault::WrongOutboundOperation
            | HarnessFault::MissingPresenceConfirmation
            | HarnessFault::UnexpectedPresenceConfirmation
            | HarnessFault::CorruptPresenceReceipt
            | HarnessFault::WrongPresenceReceiptTimestamp
            | HarnessFault::WrongCommitMode
            | HarnessFault::AdmitUnacceptedInboundForm
            | HarnessFault::AdmitExpiredNonce
            | HarnessFault::RejectAtBoundFrame
            | HarnessFault::AdmitMalformedFrame
            | HarnessFault::DropRecoveredPrincipal
            | HarnessFault::DropRecoveredNonce => IpcPreEffectDisposition::ValueRefusal,
        };
        let control_principal = if self.fault == HarnessFault::DropRecoveredPrincipal {
            None
        } else {
            caller
        };
        let presence_nonce = if self.fault == HarnessFault::DropRecoveredNonce {
            None
        } else {
            nonce
        };
        IpcError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
            disposition,
            member_id: Some(self.declaration.member_id()),
            refusal_detail: detail,
            unconsumed_inputs: IpcUnconsumedInputs {
                control_principal,
                presence_nonce,
            },
        })
    }

    pub(super) fn control_binding(
        authority_binding: &IpcPortAuthorityBinding,
    ) -> Option<&IpcControlPrincipalBinding> {
        match authority_binding {
            IpcPortAuthorityBinding::PackageCallerOnly => None,
            IpcPortAuthorityBinding::ControlPrincipalOnly(binding) => Some(binding),
            IpcPortAuthorityBinding::ControlPrincipalWithPresence(binding) => {
                Some(&binding.control_binding)
            }
        }
    }

    fn handle_invoke(&self, params: IpcPortParams, payload: IpcPortPayload) -> IpcCallReturn {
        self.invoke_count.fetch_add(1, Ordering::SeqCst);
        let decoded = match self.validate_pre_parse_and_decode(&params, payload)? {
            PreParseStepOutcome::EarlyFaultOutput(output) => return Ok(output),
            PreParseStepOutcome::Decoded(decoded) => *decoded,
        };
        let validated = self.validate_principal_and_fingerprint(&params, decoded)?;
        self.confirm_presence_and_synthesize_output(&params, validated)
    }
}

impl IIpcPort for ConformingTestPort {
    fn invoke<'a>(&'a self, params: IpcPortParams, payload: IpcPortPayload) -> IpcCallFuture<'a> {
        let result = self.handle_invoke(params, payload);
        Box::pin(async move { result })
    }
}
