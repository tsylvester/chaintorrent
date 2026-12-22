//! Move-only `ResolutionStageError` and `ResolutionStageErrorBuildError` constructors, accessors, single-use recovery, opaque source downcasting, outer equality, and `std::error::Error` implementations for [`super`].

use std::error::Error;

use crate::declaration::{
    MAX_GRANT_REQUEST_BATCH_SIZE, ResolutionOperatingMode, ResolutionStageOperationKind,
    ResolutionStageUnconsumedSingleUseInputs,
};

use super::interface::{
    ResolutionFailedCapability, ResolutionRecoveryAction, ResolutionStageDisposition,
    ResolutionStageError, ResolutionStageErrorBuildError, ResolutionStageErrorBuildErrorParts,
    ResolutionStageErrorBuildReturn, ResolutionStageErrorCause,
    ResolutionStageErrorValidationError, ResolutionStageMemberErrorParams,
    ResolutionStageRefusalDetail, ResolutionStageRefusalErrorParams,
};

impl ResolutionStageError {
    /// Constructs a uniquely owned, thread-safe, move-only refusal-backed [`ResolutionStageError`], preserving moved single-use inputs inside [`ResolutionStageErrorBuildError`] on any validation refusal (`PR-03`, `PR-06`..`PR-12`, `SI-20`, `XA-04`).
    pub fn try_from_refusal(
        params: ResolutionStageRefusalErrorParams,
    ) -> ResolutionStageErrorBuildReturn {
        if !params.detail.admits_disposition(params.disposition) {
            return Err(ResolutionStageErrorBuildError {
                reason:
                    ResolutionStageErrorValidationError::IncompatibleDispositionForRefusalDetail {
                        disposition: params.disposition,
                        detail_kind: params.detail.kind(),
                    },
                unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
                returned_source: None,
            });
        }
        if !params.unconsumed_single_use_inputs.is_empty()
            && (params.detail.forbids_single_use_inputs()
                || !params.disposition.permits_single_use_recovery())
        {
            return Err(ResolutionStageErrorBuildError {
                reason:
                    ResolutionStageErrorValidationError::SingleUseInputsForbiddenForDispositionOrDetail {
                        disposition: params.disposition,
                        detail_kind: Some(params.detail.kind()),
                    },
                unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
                returned_source: None,
            });
        }
        let max_count = usize::from(MAX_GRANT_REQUEST_BATCH_SIZE);
        let actual_signed_intent_count = params.unconsumed_single_use_inputs.signed_intent_count();
        let actual_extra_single_use_count =
            params.unconsumed_single_use_inputs.extra_single_use_count();
        if actual_signed_intent_count > max_count || actual_extra_single_use_count > max_count {
            return Err(ResolutionStageErrorBuildError {
                reason: ResolutionStageErrorValidationError::SingleUseInputCountExceedsMaximum {
                    actual_signed_intent_count,
                    actual_extra_single_use_count,
                    max_count,
                },
                unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
                returned_source: None,
            });
        }
        Ok(Self {
            disposition: params.disposition,
            operating_mode: params.operating_mode,
            operation_kind: params.operation_kind,
            failed_capability: params.failed_capability,
            recovery_action: params.recovery_action,
            cause: ResolutionStageErrorCause::Refusal(params.detail),
            unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
        })
    }

    /// Constructs a uniquely owned, thread-safe, move-only member-source-backed [`ResolutionStageError`], preserving moved single-use inputs and opaque `source` inside [`ResolutionStageErrorBuildError`] on any validation refusal (`PR-10`, `XA-04`).
    pub fn try_from_member_source(
        params: ResolutionStageMemberErrorParams,
    ) -> ResolutionStageErrorBuildReturn {
        if !params.unconsumed_single_use_inputs.is_empty()
            && !params.disposition.permits_single_use_recovery()
        {
            return Err(ResolutionStageErrorBuildError {
                reason:
                    ResolutionStageErrorValidationError::SingleUseInputsForbiddenForDispositionOrDetail {
                        disposition: params.disposition,
                        detail_kind: None,
                    },
                unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
                returned_source: Some(params.source),
            });
        }
        let max_count = usize::from(MAX_GRANT_REQUEST_BATCH_SIZE);
        let actual_signed_intent_count = params.unconsumed_single_use_inputs.signed_intent_count();
        let actual_extra_single_use_count =
            params.unconsumed_single_use_inputs.extra_single_use_count();
        if actual_signed_intent_count > max_count || actual_extra_single_use_count > max_count {
            return Err(ResolutionStageErrorBuildError {
                reason: ResolutionStageErrorValidationError::SingleUseInputCountExceedsMaximum {
                    actual_signed_intent_count,
                    actual_extra_single_use_count,
                    max_count,
                },
                unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
                returned_source: Some(params.source),
            });
        }
        Ok(Self {
            disposition: params.disposition,
            operating_mode: params.operating_mode,
            operation_kind: params.operation_kind,
            failed_capability: params.failed_capability,
            recovery_action: params.recovery_action,
            cause: ResolutionStageErrorCause::MemberSource(params.source),
            unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
        })
    }

    /// Returns the concrete-independent failure disposition.
    #[must_use]
    pub const fn disposition(&self) -> ResolutionStageDisposition {
        self.disposition
    }

    /// Returns the resolution operating mode active when the failure occurred.
    #[must_use]
    pub const fn operating_mode(&self) -> ResolutionOperatingMode {
        self.operating_mode
    }

    /// Returns the resolution-stage operation kind during which the failure occurred.
    #[must_use]
    pub const fn operation_kind(&self) -> ResolutionStageOperationKind {
        self.operation_kind
    }

    /// Returns the concrete-independent failed capability identifier.
    #[must_use]
    pub const fn failed_capability(&self) -> ResolutionFailedCapability {
        self.failed_capability
    }

    /// Returns the concrete-independent safe recovery action.
    #[must_use]
    pub const fn recovery_action(&self) -> ResolutionRecoveryAction {
        self.recovery_action
    }

    /// Borrows the family-level refusal detail when this error was constructed from a refusal, or returns `None` when backed by an opaque member source.
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&ResolutionStageRefusalDetail> {
        match &self.cause {
            ResolutionStageErrorCause::Refusal(detail) => Some(detail),
            ResolutionStageErrorCause::MemberSource(_) => None,
        }
    }

    /// Returns `true` when this error carries an opaque member source.
    #[must_use]
    pub const fn has_member_source(&self) -> bool {
        match &self.cause {
            ResolutionStageErrorCause::Refusal(_) => false,
            ResolutionStageErrorCause::MemberSource(_) => true,
        }
    }

    /// Borrows the opaque member source without altering or cloning it, or returns `None` on family-level refusals.
    #[must_use]
    pub fn member_source(&self) -> Option<&(dyn Error + Send + Sync + 'static)> {
        match &self.cause {
            ResolutionStageErrorCause::Refusal(_) => None,
            ResolutionStageErrorCause::MemberSource(source) => Some(source.as_ref()),
        }
    }

    /// Attempts to downcast the opaque member source by reference to concrete error type `E`.
    #[must_use]
    pub fn downcast_member_source<E: Error + Send + Sync + 'static>(&self) -> Option<&E> {
        match &self.cause {
            ResolutionStageErrorCause::Refusal(_) => None,
            ResolutionStageErrorCause::MemberSource(source) => source.downcast_ref::<E>(),
        }
    }

    /// Returns `true` when at least one unconsumed single-use input is carried (`PR-10`, `XA-04`).
    #[must_use]
    pub const fn has_unconsumed_single_use_inputs(&self) -> bool {
        !self.unconsumed_single_use_inputs.is_empty()
    }

    /// Returns the count of carried unconsumed move-only signed intent products.
    #[must_use]
    pub const fn unconsumed_signed_intent_count(&self) -> usize {
        self.unconsumed_single_use_inputs.signed_intent_count()
    }

    /// Returns the count of carried unconsumed move-only extra single-use wrappers.
    #[must_use]
    pub const fn unconsumed_extra_single_use_count(&self) -> usize {
        self.unconsumed_single_use_inputs.extra_single_use_count()
    }

    /// Borrows the carried move-only [`ResolutionStageUnconsumedSingleUseInputs`] carrier in place.
    #[must_use]
    pub const fn unconsumed_single_use_inputs(&self) -> &ResolutionStageUnconsumedSingleUseInputs {
        &self.unconsumed_single_use_inputs
    }

    /// Consumes `self` by value and moves out the exact unconsumed single-use resolution inputs (`PR-10`, `XA-04`).
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> ResolutionStageUnconsumedSingleUseInputs {
        self.unconsumed_single_use_inputs
    }
}

impl PartialEq for ResolutionStageError {
    fn eq(&self, other: &Self) -> bool {
        let causes_equal = match (&self.cause, &other.cause) {
            (
                ResolutionStageErrorCause::Refusal(left),
                ResolutionStageErrorCause::Refusal(right),
            ) => left == right,
            (
                ResolutionStageErrorCause::MemberSource(_),
                ResolutionStageErrorCause::MemberSource(_),
            ) => true,
            (ResolutionStageErrorCause::Refusal(_), ResolutionStageErrorCause::MemberSource(_))
            | (ResolutionStageErrorCause::MemberSource(_), ResolutionStageErrorCause::Refusal(_)) => {
                false
            }
        };
        self.disposition == other.disposition
            && self.operating_mode == other.operating_mode
            && self.operation_kind == other.operation_kind
            && self.failed_capability == other.failed_capability
            && self.recovery_action == other.recovery_action
            && causes_equal
            && self.unconsumed_signed_intent_count() == other.unconsumed_signed_intent_count()
            && self.unconsumed_extra_single_use_count() == other.unconsumed_extra_single_use_count()
    }
}

impl Eq for ResolutionStageError {}

impl Error for ResolutionStageError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.cause {
            ResolutionStageErrorCause::Refusal(_) => None,
            ResolutionStageErrorCause::MemberSource(source) => Some(source.as_ref()),
        }
    }
}

impl ResolutionStageErrorBuildError {
    /// Borrows the secret-free validation error explaining why construction was refused.
    #[must_use]
    pub const fn reason(&self) -> &ResolutionStageErrorValidationError {
        &self.reason
    }

    /// Borrows the returned move-only [`ResolutionStageUnconsumedSingleUseInputs`] carrier in place.
    #[must_use]
    pub const fn unconsumed_single_use_inputs(&self) -> &ResolutionStageUnconsumedSingleUseInputs {
        &self.unconsumed_single_use_inputs
    }

    /// Returns the count of returned unconsumed signed intent products.
    #[must_use]
    pub const fn unconsumed_signed_intent_count(&self) -> usize {
        self.unconsumed_single_use_inputs.signed_intent_count()
    }

    /// Returns the count of returned unconsumed extra single-use wrappers.
    #[must_use]
    pub const fn unconsumed_extra_single_use_count(&self) -> usize {
        self.unconsumed_single_use_inputs.extra_single_use_count()
    }

    /// Returns `true` when an opaque member source was returned by move on a refused `try_from_member_source` call.
    #[must_use]
    pub const fn has_returned_source(&self) -> bool {
        self.returned_source.is_some()
    }

    /// Attempts to downcast any returned opaque member source by reference to concrete error type `E`.
    #[must_use]
    pub fn downcast_returned_source<E: Error + Send + Sync + 'static>(&self) -> Option<&E> {
        match &self.returned_source {
            Some(source) => source.downcast_ref::<E>(),
            None => None,
        }
    }

    /// Consumes `self` by value and moves out the exact unconsumed single-use resolution inputs (`XA-04`).
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> ResolutionStageUnconsumedSingleUseInputs {
        self.unconsumed_single_use_inputs
    }

    /// Consumes `self` by value and moves out all fields into [`ResolutionStageErrorBuildErrorParts`] without dropping single-use inputs or opaque sources (`XA-04`).
    #[must_use]
    pub fn into_parts(self) -> ResolutionStageErrorBuildErrorParts {
        ResolutionStageErrorBuildErrorParts {
            reason: self.reason,
            unconsumed_single_use_inputs: self.unconsumed_single_use_inputs,
            returned_source: self.returned_source,
        }
    }
}

impl PartialEq for ResolutionStageErrorBuildError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
            && self.has_returned_source() == other.has_returned_source()
            && self.unconsumed_signed_intent_count() == other.unconsumed_signed_intent_count()
            && self.unconsumed_extra_single_use_count() == other.unconsumed_extra_single_use_count()
    }
}

impl Eq for ResolutionStageErrorBuildError {}

impl Error for ResolutionStageErrorBuildError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}
