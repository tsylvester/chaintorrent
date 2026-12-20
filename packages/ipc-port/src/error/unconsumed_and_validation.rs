//! Unconsumed boundary-input container and construction-validation error methods for [`super`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;

use crate::declaration::SingleUsePresenceNonce;

use super::interface::{
    IpcError, IpcErrorCause, IpcErrorCauseParams, IpcErrorConstructionError,
    IpcErrorConstructionErrorParams, IpcErrorConstructorParams, IpcErrorReturn,
    IpcErrorValidationReason, IpcRefusalDetail, IpcReplayedDispositionNarrowing,
    IpcUnconsumedInputs, PostCustodyMemberSourceErrorParams, PostCustodyRefusalErrorParams,
    PreEffectMemberSourceErrorParams, PreEffectRefusalErrorParams, ReplayedFailureErrorParams,
};
use super::interface_error::IpcErrorInner;

pub(super) const fn is_replayed_failure_cause(cause: &IpcErrorCauseParams) -> bool {
    match cause {
        IpcErrorCauseParams::MemberSource { .. } => false,
        IpcErrorCauseParams::RefusalDetail { detail, .. } => match detail {
            IpcRefusalDetail::ReplayedFailure { .. } => true,
            IpcRefusalDetail::ReceiptFormRefusal { .. }
            | IpcRefusalDetail::UnselectedIdentifier { .. }
            | IpcRefusalDetail::LiveLeaseConflict
            | IpcRefusalDetail::KeyPayloadMismatch
            | IpcRefusalDetail::AlreadyClaimedSingleUseOutput
            | IpcRefusalDetail::PreParseFrameBoundExceeded { .. }
            | IpcRefusalDetail::InboundQueueSaturated { .. }
            | IpcRefusalDetail::DeadlineExceeded { .. }
            | IpcRefusalDetail::OperationNotPermitted { .. }
            | IpcRefusalDetail::InsufficientCallerAuthority { .. }
            | IpcRefusalDetail::ControlPrincipalAuthenticationFailed { .. }
            | IpcRefusalDetail::ControlTokenFormMismatch { .. }
            | IpcRefusalDetail::PrincipalIdentityMismatch { .. }
            | IpcRefusalDetail::PrincipalFormMismatch { .. }
            | IpcRefusalDetail::PresenceNonceFormMismatch { .. }
            | IpcRefusalDetail::PresenceConfirmationRequired { .. }
            | IpcRefusalDetail::PresenceConfirmationRejected { .. }
            | IpcRefusalDetail::PresenceConfirmationExpired { .. }
            | IpcRefusalDetail::PresenceBindingMismatch { .. }
            | IpcRefusalDetail::BoundaryDeclaration(_) => false,
        },
    }
}

impl IpcUnconsumedInputs {
    /// Constructs an empty move-only unconsumed-input container holding neither control principal nor presence nonce.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            control_principal: None,
            presence_nonce: None,
        }
    }

    /// Returns `true` when neither `control_principal` nor `presence_nonce` is present.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.control_principal.is_none() && self.presence_nonce.is_none()
    }

    /// Projects the memory-only `VerificationSecret` [`SecretFormDescriptor`] when `control_principal` holds a `ControlPrincipalTokenFile`, or `None` otherwise.
    #[must_use]
    pub fn control_principal_token_secret_form(&self) -> Option<SecretFormDescriptor> {
        self.control_principal
            .as_ref()
            .and_then(|principal| principal.form_descriptor().token_secret_form())
    }

    /// Projects the [`SingleUseFormDescriptor`] of the unconsumed presence nonce without consuming it or reading nonce bytes.
    #[must_use]
    pub fn presence_nonce_single_use_form(&self) -> Option<SingleUseFormDescriptor> {
        self.presence_nonce
            .as_ref()
            .map(SingleUsePresenceNonce::single_use_form_descriptor)
    }
}

impl IpcErrorConstructionError {
    /// Constructs an [`IpcErrorConstructionError`] preserving `params.unconsumed_inputs` intact by move.
    #[must_use]
    pub fn new(params: IpcErrorConstructionErrorParams) -> Self {
        Self {
            reason: params.reason,
            unconsumed_inputs: Box::new(params.unconsumed_inputs),
        }
    }

    /// Returns the secret-free [`IpcErrorValidationReason`] explaining why [`super::IpcError::try_new`] refused construction.
    #[must_use]
    pub const fn reason(&self) -> IpcErrorValidationReason {
        self.reason
    }

    /// Borrows the preserved move-only [`IpcUnconsumedInputs`] without consuming `self`.
    #[must_use]
    pub const fn unconsumed_inputs(&self) -> &IpcUnconsumedInputs {
        &self.unconsumed_inputs
    }

    /// Consumes `self` by value and returns the preserved [`IpcUnconsumedInputs`] intact by move.
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> IpcUnconsumedInputs {
        *self.unconsumed_inputs
    }
}

impl IpcError {
    /// Fallible boundary constructor enforcing post-custody and `ReplayedFailure` disposition/input invariants while returning unconsumed move-only inputs intact on refusal.
    pub fn try_new(params: IpcErrorConstructorParams) -> IpcErrorReturn {
        let IpcErrorConstructorParams {
            disposition,
            cause,
            unconsumed_inputs,
        } = params;

        if !disposition.admits_input_recovery() && !unconsumed_inputs.is_empty() {
            return Err(IpcErrorConstructionError::new(
                IpcErrorConstructionErrorParams {
                    reason:
                        IpcErrorValidationReason::UnconsumedInputsForbiddenForPostCustodyDisposition {
                            disposition,
                        },
                    unconsumed_inputs,
                },
            ));
        }

        if is_replayed_failure_cause(&cause) {
            if !unconsumed_inputs.is_empty() {
                return Err(IpcErrorConstructionError::new(
                    IpcErrorConstructionErrorParams {
                        reason:
                            IpcErrorValidationReason::UnconsumedInputsForbiddenForReplayedFailure,
                        unconsumed_inputs,
                    },
                ));
            }
            match disposition.into_replayed_narrowing() {
                IpcReplayedDispositionNarrowing::SettledFailure(_) => {}
                IpcReplayedDispositionNarrowing::NonReplayable(rejected_disposition) => {
                    return Err(IpcErrorConstructionError::new(
                        IpcErrorConstructionErrorParams {
                            reason:
                                IpcErrorValidationReason::InvalidDispositionForReplayedFailure {
                                    disposition: rejected_disposition,
                                },
                            unconsumed_inputs,
                        },
                    ));
                }
            }
        }

        let (member_id, owned_cause) = match cause {
            IpcErrorCauseParams::MemberSource { member_id, source } => (
                Some(member_id),
                IpcErrorCause::MemberSource { member_id, source },
            ),
            IpcErrorCauseParams::RefusalDetail { member_id, detail } => {
                (member_id, IpcErrorCause::RefusalDetail(detail))
            }
        };

        Ok(Self {
            inner: Box::new(IpcErrorInner {
                disposition,
                member_id,
                cause: owned_cause,
                unconsumed_inputs,
            }),
        })
    }

    /// Infallibly constructs a pre-effect [`IpcError`] carrying an opaque member error source and unconsumed boundary inputs.
    #[must_use]
    pub fn from_pre_effect_member_source(params: PreEffectMemberSourceErrorParams) -> Self {
        Self {
            inner: Box::new(IpcErrorInner {
                disposition: params.disposition.into_disposition(),
                member_id: Some(params.member_id),
                cause: IpcErrorCause::MemberSource {
                    member_id: params.member_id,
                    source: params.source,
                },
                unconsumed_inputs: params.unconsumed_inputs,
            }),
        }
    }

    /// Infallibly constructs a post-custody [`IpcError`] carrying an opaque member error source and empty unconsumed inputs.
    #[must_use]
    pub fn from_post_custody_member_source(params: PostCustodyMemberSourceErrorParams) -> Self {
        Self {
            inner: Box::new(IpcErrorInner {
                disposition: params.disposition.into_disposition(),
                member_id: Some(params.member_id),
                cause: IpcErrorCause::MemberSource {
                    member_id: params.member_id,
                    source: params.source,
                },
                unconsumed_inputs: IpcUnconsumedInputs::empty(),
            }),
        }
    }

    /// Infallibly constructs a pre-effect [`IpcError`] carrying a live family-level refusal detail and unconsumed boundary inputs.
    #[must_use]
    pub fn from_pre_effect_refusal(params: PreEffectRefusalErrorParams) -> Self {
        Self {
            inner: Box::new(IpcErrorInner {
                disposition: params.disposition.into_disposition(),
                member_id: params.member_id,
                cause: IpcErrorCause::RefusalDetail(params.refusal_detail.into_refusal_detail()),
                unconsumed_inputs: params.unconsumed_inputs,
            }),
        }
    }

    /// Infallibly constructs a post-custody [`IpcError`] carrying a live family-level refusal detail and empty unconsumed inputs.
    #[must_use]
    pub fn from_post_custody_refusal(params: PostCustodyRefusalErrorParams) -> Self {
        Self {
            inner: Box::new(IpcErrorInner {
                disposition: params.disposition.into_disposition(),
                member_id: params.member_id,
                cause: IpcErrorCause::RefusalDetail(params.refusal_detail.into_refusal_detail()),
                unconsumed_inputs: IpcUnconsumedInputs::empty(),
            }),
        }
    }

    /// Infallibly constructs a settled `ReplayedFailure` [`IpcError`] carrying a data-only `ObservedSettlementOutcome` and empty unconsumed inputs.
    #[must_use]
    pub fn from_replayed_failure(params: ReplayedFailureErrorParams) -> Self {
        Self {
            inner: Box::new(IpcErrorInner {
                disposition: params.disposition.into_disposition(),
                member_id: params.member_id,
                cause: IpcErrorCause::RefusalDetail(IpcRefusalDetail::ReplayedFailure {
                    outcome: params.outcome,
                }),
                unconsumed_inputs: IpcUnconsumedInputs::empty(),
            }),
        }
    }
}
