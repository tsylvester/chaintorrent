//! Infallible constructors, non-consuming inspection, opaque member-source downcasting, and move-only single-use recovery on [`PairingStageError`].

use std::error::Error;

use crate::declaration::PairingRecoverableSingleUseInputs;

use super::interface::{
    PairingFailedCapability, PairingPostCustodyMemberErrorParams,
    PairingPreEffectMemberErrorParams, PairingPreEffectRefusalParams, PairingRecoverableInputsKind,
    PairingRecoveryAction, PairingReplayOrClaimRefusalParams, PairingStageCause,
    PairingStageCauseRef, PairingStageDisposition, PairingStageError, PairingStageErrorParts,
    PairingStageRefusalDetail,
};

impl PairingStageError {
    /// Infallibly constructs a pre-effect family-level refusal error deriving `failed_capability` and `recovery_action` from `params.detail.kind()`.
    #[must_use]
    pub fn from_pre_effect_refusal(params: PairingPreEffectRefusalParams) -> Self {
        let kind = params.detail.kind();
        Self {
            disposition: params.disposition.into_disposition(),
            failed_capability: kind.failed_capability(),
            recovery_action: kind.recovery_action(),
            cause: PairingStageCause::RefusalDetail(Box::new(params.detail.into_refusal_detail())),
            recoverable_inputs: params.recoverable_inputs,
        }
    }

    /// Infallibly constructs a pre-effect error wrapping an opaque concrete member error alongside unconsumed move-only single-use inputs.
    #[must_use]
    pub fn from_pre_effect_member_error(params: PairingPreEffectMemberErrorParams) -> Self {
        Self {
            disposition: params.disposition.into_disposition(),
            failed_capability: params.failed_capability,
            recovery_action: params.recovery_action,
            cause: PairingStageCause::MemberSource(params.member_source),
            recoverable_inputs: params.recoverable_inputs,
        }
    }

    /// Infallibly constructs a post-custody error wrapping an opaque concrete member error and fixing `recoverable_inputs` to `NoneSupplied`.
    #[must_use]
    pub fn from_post_custody_member_error(params: PairingPostCustodyMemberErrorParams) -> Self {
        Self {
            disposition: params.disposition.into_disposition(),
            failed_capability: params.failed_capability,
            recovery_action: params.recovery_action,
            cause: PairingStageCause::MemberSource(params.member_source),
            recoverable_inputs: PairingRecoverableSingleUseInputs::NoneSupplied,
        }
    }

    /// Infallibly constructs a settled replay or already-claimed-output refusal error deriving `XA-04` metadata from `params.detail.kind()` and fixing `recoverable_inputs` to `NoneSupplied`.
    #[must_use]
    pub fn from_settled_replay_or_claim_refusal(params: PairingReplayOrClaimRefusalParams) -> Self {
        let kind = params.detail.kind();
        Self {
            disposition: params.disposition.into_disposition(),
            failed_capability: kind.failed_capability(),
            recovery_action: kind.recovery_action(),
            cause: PairingStageCause::RefusalDetail(Box::new(params.detail.into_refusal_detail())),
            recoverable_inputs: PairingRecoverableSingleUseInputs::NoneSupplied,
        }
    }

    /// Returns the concrete-independent [`PairingStageDisposition`] without consuming `self`.
    #[must_use]
    pub const fn disposition(&self) -> PairingStageDisposition {
        self.disposition
    }

    /// Returns the closed `XA-04` [`PairingFailedCapability`] without consuming `self`.
    #[must_use]
    pub const fn failed_capability(&self) -> PairingFailedCapability {
        self.failed_capability
    }

    /// Returns the closed safe `XA-04` [`PairingRecoveryAction`] without consuming `self`.
    #[must_use]
    pub const fn recovery_action(&self) -> PairingRecoveryAction {
        self.recovery_action
    }

    /// Borrows the two-arm family error cause via [`PairingStageCauseRef`] without consuming `self`.
    #[must_use]
    pub fn cause(&self) -> PairingStageCauseRef<'_> {
        match &self.cause {
            PairingStageCause::MemberSource(source) => {
                PairingStageCauseRef::MemberSource(&**source)
            }
            PairingStageCause::RefusalDetail(detail) => PairingStageCauseRef::RefusalDetail(detail),
        }
    }

    /// Borrows the closed [`PairingStageRefusalDetail`] when `self` carries a family-level refusal, or `None` for an opaque member source.
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&PairingStageRefusalDetail> {
        match &self.cause {
            PairingStageCause::MemberSource(_) => None,
            PairingStageCause::RefusalDetail(detail) => Some(&**detail),
        }
    }

    /// Borrows the opaque concrete member error source when `self` carries `MemberSource`, or `None` for a family-level refusal detail.
    #[must_use]
    pub fn member_source(&self) -> Option<&(dyn Error + Send + Sync + 'static)> {
        match &self.cause {
            PairingStageCause::MemberSource(source) => Some(&**source),
            PairingStageCause::RefusalDetail(_) => None,
        }
    }

    /// Attempts a non-consuming typed reference downcast onto the carried opaque concrete member error `E`.
    #[must_use]
    pub fn downcast_member_ref<E: Error + 'static>(&self) -> Option<&E> {
        match &self.cause {
            PairingStageCause::MemberSource(source) => {
                let err: &(dyn Error + 'static) = &**source;
                err.downcast_ref::<E>()
            }
            PairingStageCause::RefusalDetail(_) => None,
        }
    }

    /// Returns `true` when `self` carries populated unconsumed single-use pairing inputs.
    #[must_use]
    pub const fn has_recoverable_single_use_inputs(&self) -> bool {
        self.recoverable_inputs_kind().is_some()
    }

    /// Returns the secret-free [`PairingRecoverableInputsKind`] classifying the carried single-use recovery arm.
    #[must_use]
    pub const fn recoverable_inputs_kind(&self) -> PairingRecoverableInputsKind {
        PairingRecoverableInputsKind::from_recoverable_inputs(&self.recoverable_inputs)
    }

    /// Consumes `self` and returns any carried unconsumed [`PairingRecoverableSingleUseInputs`] by move.
    #[must_use]
    pub fn into_recoverable_single_use_inputs(self) -> PairingRecoverableSingleUseInputs {
        self.recoverable_inputs
    }

    /// Consumes `self` into its owned [`PairingStageErrorParts`] decomposition preserving all five fields by move.
    #[must_use]
    pub fn into_parts(self) -> PairingStageErrorParts {
        PairingStageErrorParts {
            disposition: self.disposition,
            failed_capability: self.failed_capability,
            recovery_action: self.recovery_action,
            cause: self.cause,
            recoverable_inputs: self.recoverable_inputs,
        }
    }
}
