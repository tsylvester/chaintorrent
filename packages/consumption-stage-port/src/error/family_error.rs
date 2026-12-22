//! Move-only `ConsumptionStageError` and `ConsumptionStageErrorBuildError` constructors, accessors, single-use recovery, opaque source downcasting, outer equality, and `std::error::Error` implementations for [`super`].

use std::error::Error;

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;

use crate::declaration::{
    ConsumptionDecryptSingleUseInputs, ConsumptionOperationKind, MAX_DECRYPT_PIECE_RANGE_COUNT,
};

use super::interface::{
    ConsumptionFailedCapability, ConsumptionRecoveryAction, ConsumptionStageDisposition,
    ConsumptionStageError, ConsumptionStageErrorBuildError, ConsumptionStageErrorBuildErrorParts,
    ConsumptionStageErrorBuildReturn, ConsumptionStageErrorCause,
    ConsumptionStageErrorValidationError, ConsumptionStageMemberErrorParams,
    ConsumptionStageRefusalDetail, ConsumptionStageRefusalErrorParams,
};

fn max_single_use_input_count() -> usize {
    usize::try_from(MAX_DECRYPT_PIECE_RANGE_COUNT).unwrap_or(usize::MAX)
}

fn single_use_forms_equal(
    left: &[ConsumptionDecryptSingleUseInputs],
    right: &[ConsumptionDecryptSingleUseInputs],
) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right.iter())
            .all(|(lhs, rhs)| lhs.form_descriptor() == rhs.form_descriptor())
}

impl ConsumptionStageError {
    /// Constructs a uniquely owned, thread-safe, move-only refusal-backed [`ConsumptionStageError`], preserving moved single-use inputs inside [`ConsumptionStageErrorBuildError`] on any validation refusal (`EC-03`..`EC-08`, `CR-07`, `XA-04`, `XA-06`, `XA-10`).
    pub fn try_from_refusal(
        params: ConsumptionStageRefusalErrorParams,
    ) -> ConsumptionStageErrorBuildReturn {
        if !params.detail.admits_disposition(params.disposition) {
            return Err(ConsumptionStageErrorBuildError {
                reason:
                    ConsumptionStageErrorValidationError::IncompatibleDispositionForRefusalDetail {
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
            return Err(ConsumptionStageErrorBuildError {
                reason:
                    ConsumptionStageErrorValidationError::SingleUseInputsForbiddenForDispositionOrDetail {
                        disposition: params.disposition,
                        detail_kind: Some(params.detail.kind()),
                    },
                unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
                returned_source: None,
            });
        }
        let max_count = max_single_use_input_count();
        let actual_count = params.unconsumed_single_use_inputs.len();
        if actual_count > max_count {
            return Err(ConsumptionStageErrorBuildError {
                reason: ConsumptionStageErrorValidationError::SingleUseInputCountExceedsMaximum {
                    actual_count,
                    max_count,
                },
                unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
                returned_source: None,
            });
        }
        Ok(Self {
            disposition: params.disposition,
            operation: params.operation,
            failed_capability: params.failed_capability,
            recovery_action: params.recovery_action,
            cause: ConsumptionStageErrorCause::Refusal(params.detail),
            unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
        })
    }

    /// Constructs a uniquely owned, thread-safe, move-only member-source-backed [`ConsumptionStageError`], preserving moved single-use inputs and opaque `source` inside [`ConsumptionStageErrorBuildError`] on any validation refusal (`XA-04`, `CR-07`).
    pub fn try_from_member_source(
        params: ConsumptionStageMemberErrorParams,
    ) -> ConsumptionStageErrorBuildReturn {
        if !params.unconsumed_single_use_inputs.is_empty()
            && !params.disposition.permits_single_use_recovery()
        {
            return Err(ConsumptionStageErrorBuildError {
                reason:
                    ConsumptionStageErrorValidationError::SingleUseInputsForbiddenForDispositionOrDetail {
                        disposition: params.disposition,
                        detail_kind: None,
                    },
                unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
                returned_source: Some(params.source),
            });
        }
        let max_count = max_single_use_input_count();
        let actual_count = params.unconsumed_single_use_inputs.len();
        if actual_count > max_count {
            return Err(ConsumptionStageErrorBuildError {
                reason: ConsumptionStageErrorValidationError::SingleUseInputCountExceedsMaximum {
                    actual_count,
                    max_count,
                },
                unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
                returned_source: Some(params.source),
            });
        }
        Ok(Self {
            disposition: params.disposition,
            operation: params.operation,
            failed_capability: params.failed_capability,
            recovery_action: params.recovery_action,
            cause: ConsumptionStageErrorCause::MemberSource(params.source),
            unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
        })
    }

    /// Returns the concrete-independent failure disposition.
    #[must_use]
    pub const fn disposition(&self) -> ConsumptionStageDisposition {
        self.disposition
    }

    /// Returns the consumption-stage operation kind during which the failure occurred.
    #[must_use]
    pub const fn operation(&self) -> ConsumptionOperationKind {
        self.operation
    }

    /// Returns the concrete-independent failed capability identifier.
    #[must_use]
    pub const fn failed_capability(&self) -> ConsumptionFailedCapability {
        self.failed_capability
    }

    /// Returns the concrete-independent safe recovery action.
    #[must_use]
    pub const fn recovery_action(&self) -> ConsumptionRecoveryAction {
        self.recovery_action
    }

    /// Borrows the family-level refusal detail when this error was constructed from a refusal, or returns `None` when backed by an opaque member source.
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&ConsumptionStageRefusalDetail> {
        match &self.cause {
            ConsumptionStageErrorCause::Refusal(detail) => Some(detail),
            ConsumptionStageErrorCause::MemberSource(_) => None,
        }
    }

    /// Returns `true` when this error carries an opaque member source.
    #[must_use]
    pub const fn has_member_source(&self) -> bool {
        match &self.cause {
            ConsumptionStageErrorCause::Refusal(_) => false,
            ConsumptionStageErrorCause::MemberSource(_) => true,
        }
    }

    /// Borrows the opaque member source without altering or cloning it, or returns `None` on family-level refusals.
    #[must_use]
    pub fn member_source(&self) -> Option<&(dyn Error + Send + Sync + 'static)> {
        match &self.cause {
            ConsumptionStageErrorCause::Refusal(_) => None,
            ConsumptionStageErrorCause::MemberSource(source) => Some(source.as_ref()),
        }
    }

    /// Attempts to downcast the opaque member source by reference to concrete error type `E`.
    #[must_use]
    pub fn downcast_member_source<E: Error + Send + Sync + 'static>(&self) -> Option<&E> {
        match &self.cause {
            ConsumptionStageErrorCause::Refusal(_) => None,
            ConsumptionStageErrorCause::MemberSource(source) => source.downcast_ref::<E>(),
        }
    }

    /// Returns the ordered [`SingleUseFormDescriptor`] list for all carried single-use decrypt inputs in caller input slot order without touching secret bytes (`CR-07`, `EC-08`).
    #[must_use]
    pub fn unconsumed_single_use_input_forms(&self) -> Vec<SingleUseFormDescriptor> {
        self.unconsumed_single_use_inputs
            .iter()
            .map(ConsumptionDecryptSingleUseInputs::form_descriptor)
            .collect()
    }

    /// Returns the count of carried unconsumed single-use decrypt inputs.
    #[must_use]
    pub const fn unconsumed_single_use_input_count(&self) -> usize {
        self.unconsumed_single_use_inputs.len()
    }

    /// Consumes `self` by value and moves out the exact ordered unconsumed single-use decrypt inputs (`CR-07`, `EC-08`).
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> Vec<ConsumptionDecryptSingleUseInputs> {
        self.unconsumed_single_use_inputs
    }
}

impl PartialEq for ConsumptionStageError {
    fn eq(&self, other: &Self) -> bool {
        let causes_equal = match (&self.cause, &other.cause) {
            (
                ConsumptionStageErrorCause::Refusal(left),
                ConsumptionStageErrorCause::Refusal(right),
            ) => left == right,
            (
                ConsumptionStageErrorCause::MemberSource(_),
                ConsumptionStageErrorCause::MemberSource(_),
            ) => true,
            (
                ConsumptionStageErrorCause::Refusal(_),
                ConsumptionStageErrorCause::MemberSource(_),
            )
            | (
                ConsumptionStageErrorCause::MemberSource(_),
                ConsumptionStageErrorCause::Refusal(_),
            ) => false,
        };
        self.disposition == other.disposition
            && self.operation == other.operation
            && self.failed_capability == other.failed_capability
            && self.recovery_action == other.recovery_action
            && causes_equal
            && single_use_forms_equal(
                &self.unconsumed_single_use_inputs,
                &other.unconsumed_single_use_inputs,
            )
    }
}

impl Eq for ConsumptionStageError {}

impl Error for ConsumptionStageError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.cause {
            ConsumptionStageErrorCause::Refusal(_) => None,
            ConsumptionStageErrorCause::MemberSource(source) => Some(source.as_ref()),
        }
    }
}

impl ConsumptionStageErrorBuildError {
    /// Borrows the secret-free validation error explaining why construction was refused.
    #[must_use]
    pub const fn reason(&self) -> &ConsumptionStageErrorValidationError {
        &self.reason
    }

    /// Returns the ordered [`SingleUseFormDescriptor`] list for all returned single-use decrypt inputs in caller input slot order without touching secret bytes (`CR-07`).
    #[must_use]
    pub fn unconsumed_single_use_input_forms(&self) -> Vec<SingleUseFormDescriptor> {
        self.unconsumed_single_use_inputs
            .iter()
            .map(ConsumptionDecryptSingleUseInputs::form_descriptor)
            .collect()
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

    /// Consumes `self` by value and moves out the exact ordered unconsumed single-use decrypt inputs (`CR-07`).
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> Vec<ConsumptionDecryptSingleUseInputs> {
        self.unconsumed_single_use_inputs
    }

    /// Consumes `self` by value and moves out all fields into [`ConsumptionStageErrorBuildErrorParts`] without dropping single-use inputs or opaque sources (`CR-07`).
    #[must_use]
    pub fn into_parts(self) -> ConsumptionStageErrorBuildErrorParts {
        ConsumptionStageErrorBuildErrorParts {
            reason: self.reason,
            unconsumed_single_use_inputs: self.unconsumed_single_use_inputs,
            returned_source: self.returned_source,
        }
    }
}

impl PartialEq for ConsumptionStageErrorBuildError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
            && self.has_returned_source() == other.has_returned_source()
            && single_use_forms_equal(
                &self.unconsumed_single_use_inputs,
                &other.unconsumed_single_use_inputs,
            )
    }
}

impl Eq for ConsumptionStageErrorBuildError {}

impl Error for ConsumptionStageErrorBuildError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}
