//! Move-only `PublishStageErrorCause`, `PublishStageError`, and `PublishStageErrorBuildError` constructors, accessors, single-use move recovery, opaque member-source downcasting, outer equality, and `std::error::Error` implementations for [`super`].

use std::error::Error;

use crate::declaration::PublishStageOperationKind;

use super::interface::{
    AmbiguousLiveLeaseConflictErrorParams, DynErrorSourceRef, DynSendSyncErrorRef,
    PostEffectMemberErrorParams, PreEffectMemberErrorParams, PreEffectRefusalErrorParams,
    PublishStageDisposition, PublishStageError, PublishStageErrorBuildError,
    PublishStageErrorBuildErrorParts, PublishStageErrorBuildReturn, PublishStageErrorCause,
    PublishStageErrorConstructorParams, PublishStageErrorValidationError,
    PublishStageFailedCapability, PublishStageRecoveryAction, PublishStageRefusalDetail,
    PublishStageSingleUseInput, PublishStageSingleUseInputForm, SettledRefusalErrorParams,
};

fn single_use_forms_equal(
    left: &[PublishStageSingleUseInput],
    right: &[PublishStageSingleUseInput],
) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right.iter())
            .all(|(lhs, rhs)| lhs.input_form() == rhs.input_form())
}

impl PartialEq for PublishStageErrorCause {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Refusal(lhs), Self::Refusal(rhs)) => lhs == rhs,
            (Self::MemberSource(_), Self::MemberSource(_)) => true,
            (Self::Refusal(_), Self::MemberSource(_))
            | (Self::MemberSource(_), Self::Refusal(_)) => false,
        }
    }
}

impl Eq for PublishStageErrorCause {}

impl PublishStageError {
    /// Infallibly constructs a pre-effect refusal-backed [`PublishStageError`] preserving all moved single-use inputs in caller encounter order (`PC-01`..`PC-03`, `CR-05`, `LC-03`, `LI-01`, `XA-04`).
    #[must_use]
    pub fn from_pre_effect_refusal(params: PreEffectRefusalErrorParams) -> Self {
        Self {
            disposition: params.disposition.to_disposition(),
            operation: params.operation,
            failed_capability: params.failed_capability,
            recovery_action: params.recovery_action,
            cause: PublishStageErrorCause::Refusal(params.detail.into_refusal_detail()),
            unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
        }
    }

    /// Infallibly constructs a settled or replayed refusal-backed [`PublishStageError`] carrying zero single-use inputs (`XA-04`).
    #[must_use]
    pub fn from_settled_refusal(params: SettledRefusalErrorParams) -> Self {
        Self {
            disposition: params.disposition.to_disposition(),
            operation: params.operation,
            failed_capability: params.failed_capability,
            recovery_action: params.recovery_action,
            cause: PublishStageErrorCause::Refusal(params.detail.into_refusal_detail()),
            unconsumed_single_use_inputs: Vec::new(),
        }
    }

    /// Infallibly constructs an `AmbiguousInFlightFailure` live-lease conflict [`PublishStageError`] carrying zero single-use inputs (`XA-04`).
    #[must_use]
    pub fn from_ambiguous_live_lease_conflict(
        params: AmbiguousLiveLeaseConflictErrorParams,
    ) -> Self {
        Self {
            disposition: PublishStageDisposition::AmbiguousInFlightFailure,
            operation: params.operation,
            failed_capability: params.failed_capability,
            recovery_action: params.recovery_action,
            cause: PublishStageErrorCause::Refusal(PublishStageRefusalDetail::LiveLeaseConflict),
            unconsumed_single_use_inputs: Vec::new(),
        }
    }

    /// Infallibly constructs a pre-effect member-source-backed [`PublishStageError`] wrapping `params.source` unchanged and preserving all moved single-use inputs in caller encounter order (`XA-04`, `CR-05`, `PC-01`..`PC-03`).
    #[must_use]
    pub fn from_pre_effect_member_source(params: PreEffectMemberErrorParams) -> Self {
        Self {
            disposition: params.disposition.to_disposition(),
            operation: params.operation,
            failed_capability: params.failed_capability,
            recovery_action: params.recovery_action,
            cause: PublishStageErrorCause::MemberSource(params.source),
            unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
        }
    }

    /// Infallibly constructs a post-effect member-source-backed [`PublishStageError`] wrapping `params.source` unchanged and carrying zero single-use inputs (`XA-04`).
    #[must_use]
    pub fn from_post_effect_member_source(params: PostEffectMemberErrorParams) -> Self {
        Self {
            disposition: params.disposition.to_disposition(),
            operation: params.operation,
            failed_capability: params.failed_capability,
            recovery_action: params.recovery_action,
            cause: PublishStageErrorCause::MemberSource(params.source),
            unconsumed_single_use_inputs: Vec::new(),
        }
    }

    /// Validates unvalidated boundary parameters and constructs a uniquely owned, thread-safe, move-only [`PublishStageError`], preserving moved single-use inputs and any opaque source inside [`PublishStageErrorBuildError`] on refusal (`PC-01`..`PC-03`, `CR-05`, `LC-03`, `LI-01`, `XA-04`).
    pub fn try_new(params: PublishStageErrorConstructorParams) -> PublishStageErrorBuildReturn {
        match params.cause {
            PublishStageErrorCause::Refusal(detail) => {
                if !detail.admits_disposition(params.disposition) {
                    return Err(PublishStageErrorBuildError::from_parts(
                        PublishStageErrorBuildErrorParts {
                            reason:
                                PublishStageErrorValidationError::IncompatibleDispositionForRefusalDetail {
                                    disposition: params.disposition,
                                    detail_kind: detail.kind(),
                                },
                            unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
                            returned_source: None,
                        },
                    ));
                }
                if !params.unconsumed_single_use_inputs.is_empty()
                    && (detail.forbids_single_use_inputs()
                        || !params.disposition.permits_single_use_recovery())
                {
                    return Err(PublishStageErrorBuildError::from_parts(
                        PublishStageErrorBuildErrorParts {
                            reason:
                                PublishStageErrorValidationError::SingleUseInputsForbiddenForDispositionOrDetail {
                                    disposition: params.disposition,
                                    detail_kind: Some(detail.kind()),
                                },
                            unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
                            returned_source: None,
                        },
                    ));
                }
                Ok(Self {
                    disposition: params.disposition,
                    operation: params.operation,
                    failed_capability: params.failed_capability,
                    recovery_action: params.recovery_action,
                    cause: PublishStageErrorCause::Refusal(detail),
                    unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
                })
            }
            PublishStageErrorCause::MemberSource(source) => {
                if !params.unconsumed_single_use_inputs.is_empty()
                    && !params.disposition.permits_single_use_recovery()
                {
                    return Err(PublishStageErrorBuildError::from_parts(
                        PublishStageErrorBuildErrorParts {
                            reason:
                                PublishStageErrorValidationError::SingleUseInputsForbiddenForDispositionOrDetail {
                                    disposition: params.disposition,
                                    detail_kind: None,
                                },
                            unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
                            returned_source: Some(source),
                        },
                    ));
                }
                Ok(Self {
                    disposition: params.disposition,
                    operation: params.operation,
                    failed_capability: params.failed_capability,
                    recovery_action: params.recovery_action,
                    cause: PublishStageErrorCause::MemberSource(source),
                    unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
                })
            }
        }
    }

    /// Returns the concrete-independent failure disposition.
    #[must_use]
    pub const fn disposition(&self) -> PublishStageDisposition {
        self.disposition
    }

    /// Returns the publish-stage operation kind during which the failure occurred.
    #[must_use]
    pub const fn operation(&self) -> PublishStageOperationKind {
        self.operation
    }

    /// Returns the concrete-independent failed capability identifier.
    #[must_use]
    pub const fn failed_capability(&self) -> PublishStageFailedCapability {
        self.failed_capability
    }

    /// Returns the concrete-independent safe recovery action.
    #[must_use]
    pub const fn recovery_action(&self) -> PublishStageRecoveryAction {
        self.recovery_action
    }

    /// Borrows the family-level refusal detail when refusal-backed, or returns `None` when backed by an opaque member source.
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&PublishStageRefusalDetail> {
        match &self.cause {
            PublishStageErrorCause::Refusal(detail) => Some(detail),
            PublishStageErrorCause::MemberSource(_) => None,
        }
    }

    /// Returns `true` when this error carries an opaque member source.
    #[must_use]
    pub const fn has_member_source(&self) -> bool {
        match &self.cause {
            PublishStageErrorCause::Refusal(_) => false,
            PublishStageErrorCause::MemberSource(_) => true,
        }
    }

    /// Borrows the opaque member source unchanged, or returns `None` on family-level refusals.
    #[must_use]
    pub fn member_source(&self) -> Option<DynSendSyncErrorRef<'_>> {
        match &self.cause {
            PublishStageErrorCause::Refusal(_) => None,
            PublishStageErrorCause::MemberSource(source) => Some(source.as_ref()),
        }
    }

    /// Attempts to downcast the opaque member source by reference to concrete error type `E`.
    #[must_use]
    pub fn downcast_member_source<E: Error + Send + Sync + 'static>(&self) -> Option<&E> {
        match &self.cause {
            PublishStageErrorCause::Refusal(_) => None,
            PublishStageErrorCause::MemberSource(source) => source.downcast_ref::<E>(),
        }
    }

    /// Returns the ordered [`PublishStageSingleUseInputForm`] descriptors for all carried single-use inputs in caller encounter order without reading secret bytes (`PC-01`..`PC-03`, `CR-05`).
    #[must_use]
    pub fn unconsumed_single_use_input_forms(&self) -> Vec<PublishStageSingleUseInputForm> {
        self.unconsumed_single_use_inputs
            .iter()
            .map(PublishStageSingleUseInput::input_form)
            .collect()
    }

    /// Returns the number of carried unconsumed single-use publisher inputs.
    #[must_use]
    pub const fn unconsumed_single_use_input_count(&self) -> usize {
        self.unconsumed_single_use_inputs.len()
    }

    /// Consumes `self` by value and moves out the exact ordered unconsumed single-use publisher inputs (`PC-01`..`PC-03`, `CR-05`).
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> Vec<PublishStageSingleUseInput> {
        self.unconsumed_single_use_inputs
    }
}

impl PartialEq for PublishStageError {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.operation == other.operation
            && self.failed_capability == other.failed_capability
            && self.recovery_action == other.recovery_action
            && self.cause == other.cause
            && single_use_forms_equal(
                &self.unconsumed_single_use_inputs,
                &other.unconsumed_single_use_inputs,
            )
    }
}

impl Eq for PublishStageError {}

impl Error for PublishStageError {
    fn source(&self) -> Option<DynErrorSourceRef<'_>> {
        match &self.cause {
            PublishStageErrorCause::Refusal(_) => None,
            PublishStageErrorCause::MemberSource(source) => Some(source.as_ref()),
        }
    }
}

impl PublishStageErrorBuildError {
    /// Infallibly constructs a move-only [`PublishStageErrorBuildError`] from owned [`PublishStageErrorBuildErrorParts`] (`CR-05`, `PC-01`..`PC-03`).
    #[must_use]
    pub fn from_parts(params: PublishStageErrorBuildErrorParts) -> Self {
        Self {
            reason: params.reason,
            unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
            returned_source: params.returned_source,
        }
    }

    /// Borrows the secret-free validation refusal reason.
    #[must_use]
    pub const fn reason(&self) -> &PublishStageErrorValidationError {
        &self.reason
    }

    /// Returns the ordered [`PublishStageSingleUseInputForm`] descriptors for carried unconsumed single-use inputs.
    #[must_use]
    pub fn unconsumed_single_use_input_forms(&self) -> Vec<PublishStageSingleUseInputForm> {
        self.unconsumed_single_use_inputs
            .iter()
            .map(PublishStageSingleUseInput::input_form)
            .collect()
    }

    /// Returns `true` when an opaque member source was preserved and returned inside this build error.
    #[must_use]
    pub const fn has_returned_source(&self) -> bool {
        self.returned_source.is_some()
    }

    /// Attempts to downcast any returned opaque member source by reference to concrete error type `E`.
    #[must_use]
    pub fn downcast_returned_source<E: Error + Send + Sync + 'static>(&self) -> Option<&E> {
        self.returned_source
            .as_ref()
            .and_then(|source| source.downcast_ref::<E>())
    }

    /// Consumes `self` by value and moves out the exact ordered unconsumed single-use publisher inputs.
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> Vec<PublishStageSingleUseInput> {
        self.unconsumed_single_use_inputs
    }

    /// Consumes `self` by value and moves out its owned [`PublishStageErrorBuildErrorParts`].
    #[must_use]
    pub fn into_parts(self) -> PublishStageErrorBuildErrorParts {
        PublishStageErrorBuildErrorParts {
            reason: self.reason,
            unconsumed_single_use_inputs: self.unconsumed_single_use_inputs,
            returned_source: self.returned_source,
        }
    }
}

impl PartialEq for PublishStageErrorBuildError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
            && self.returned_source.is_some() == other.returned_source.is_some()
            && single_use_forms_equal(
                &self.unconsumed_single_use_inputs,
                &other.unconsumed_single_use_inputs,
            )
    }
}

impl Eq for PublishStageErrorBuildError {}

impl Error for PublishStageErrorBuildError {
    fn source(&self) -> Option<DynErrorSourceRef<'_>> {
        Some(&self.reason)
    }
}
