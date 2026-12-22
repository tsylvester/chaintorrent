//! [`FirstFinderStageError`] constructors, opaque member-source accessors and downcasting, single-use move extraction, outer equality, and `std::error::Error` implementation for [`super`].

use std::error::Error;

use crate::declaration::FirstFinderBootstrapPhase;

use super::interface_error::{
    FirstFinderStageError, FirstFinderStageErrorConstructorParams, FirstFinderStageErrorInner,
    FirstFinderStageErrorReturn, FirstFinderValidatedErrorParams, FirstFinderValidatedErrorPayload,
};
use super::interface_identifiers::{
    FirstFinderFailedCapability, FirstFinderRecoveryAction, FirstFinderRefusalDetailKind,
    FirstFinderSettledRefusalDisposition, FirstFinderStageCauseKind, FirstFinderStageDisposition,
    FirstFinderStageDispositionNarrowing,
};
use super::interface_refusal::{
    FirstFinderSettledRefusalDetail, FirstFinderStageErrorCause,
    FirstFinderStageErrorValidationError, FirstFinderStageRefusalDetail,
    FirstFinderValueRefusalDetail,
};
use super::interface_unconsumed::{
    FirstFinderStageUnconsumedInputs, FirstFinderStageUnconsumedInputsSummary,
};

impl FirstFinderStageError {
    /// Constructs a valid [`FirstFinderStageError`] infallibly from type-validated disposition, cause, and recovery parameters.
    #[must_use]
    pub fn from_validated(params: FirstFinderValidatedErrorParams) -> Self {
        let (disposition, cause, unconsumed_inputs) = match params.payload {
            FirstFinderValidatedErrorPayload::PreEffectMemberSource {
                disposition,
                source,
                unconsumed_inputs,
            } => (
                disposition.into_disposition(),
                FirstFinderStageErrorCause::MemberSource(source),
                unconsumed_inputs,
            ),
            FirstFinderValidatedErrorPayload::PostEffectMemberSource {
                disposition,
                source,
            } => (
                disposition.into_disposition(),
                FirstFinderStageErrorCause::MemberSource(source),
                None,
            ),
            FirstFinderValidatedErrorPayload::ValueRefusalDetail {
                detail,
                unconsumed_inputs,
            } => (
                FirstFinderStageDisposition::ValueRefusal,
                FirstFinderStageErrorCause::RefusalDetail(detail.into_refusal_detail()),
                unconsumed_inputs,
            ),
            FirstFinderValidatedErrorPayload::LiveLeaseConflict {
                idempotency_key,
                active_fencing_token,
                unconsumed_inputs,
            } => (
                FirstFinderStageDisposition::PreEffectFailure,
                FirstFinderStageErrorCause::RefusalDetail(
                    FirstFinderStageRefusalDetail::LiveLeaseConflict {
                        idempotency_key,
                        active_fencing_token,
                    },
                ),
                unconsumed_inputs,
            ),
            FirstFinderValidatedErrorPayload::SettledRefusalDetail {
                disposition,
                detail,
            } => (
                disposition.into_disposition(),
                FirstFinderStageErrorCause::RefusalDetail(detail.into_refusal_detail()),
                None,
            ),
        };
        Self {
            inner: Box::new(FirstFinderStageErrorInner {
                disposition,
                phase: params.phase,
                failed_capability: params.failed_capability,
                recovery_action: params.recovery_action,
                cause,
                unconsumed_inputs,
            }),
        }
    }

    /// Validates raw disposition, cause, and single-use recovery combinations in deterministic precedence order, then delegates to [`Self::from_validated`].
    pub fn try_new(params: FirstFinderStageErrorConstructorParams) -> FirstFinderStageErrorReturn {
        let payload = match params.cause {
            FirstFinderStageErrorCause::MemberSource(source) => {
                match params.disposition.into_narrowing() {
                    FirstFinderStageDispositionNarrowing::PreEffectRecoverable(disposition) => {
                        FirstFinderValidatedErrorPayload::PreEffectMemberSource {
                            disposition,
                            source,
                            unconsumed_inputs: params.unconsumed_inputs,
                        }
                    }
                    FirstFinderStageDispositionNarrowing::InFlightOrSettled(disposition) => {
                        if params.unconsumed_inputs.is_some() {
                            return Err(
                                FirstFinderStageErrorValidationError::UnconsumedInputsDisallowedForDisposition {
                                    disposition: params.disposition,
                                },
                            );
                        }
                        FirstFinderValidatedErrorPayload::PostEffectMemberSource {
                            disposition,
                            source,
                        }
                    }
                }
            }
            FirstFinderStageErrorCause::RefusalDetail(detail) => validate_refusal_detail_payload(
                detail,
                params.disposition,
                params.unconsumed_inputs,
            )?,
        };

        Ok(Self::from_validated(FirstFinderValidatedErrorParams {
            phase: params.phase,
            failed_capability: params.failed_capability,
            recovery_action: params.recovery_action,
            payload,
        }))
    }

    /// Returns the concrete-independent failure disposition of `self`.
    #[must_use]
    pub fn disposition(&self) -> FirstFinderStageDisposition {
        self.inner.disposition
    }

    /// Returns the active First Finder bootstrap phase where `self` arose.
    #[must_use]
    pub fn phase(&self) -> FirstFinderBootstrapPhase {
        self.inner.phase
    }

    /// Returns the `XA-04` failed capability identifier of `self`.
    #[must_use]
    pub fn failed_capability(&self) -> FirstFinderFailedCapability {
        self.inner.failed_capability
    }

    /// Returns the `XA-04` safe recovery action identifier of `self`.
    #[must_use]
    pub fn recovery_action(&self) -> FirstFinderRecoveryAction {
        self.inner.recovery_action
    }

    /// Returns whether `self` carries an opaque member source or a closed family refusal detail.
    #[must_use]
    pub fn cause_kind(&self) -> FirstFinderStageCauseKind {
        match &self.inner.cause {
            FirstFinderStageErrorCause::MemberSource(_) => FirstFinderStageCauseKind::MemberSource,
            FirstFinderStageErrorCause::RefusalDetail(_) => {
                FirstFinderStageCauseKind::RefusalDetail
            }
        }
    }

    /// Borrows the closed family-level refusal detail when `cause_kind() == RefusalDetail`.
    #[must_use]
    pub fn refusal_detail(&self) -> Option<&FirstFinderStageRefusalDetail> {
        match &self.inner.cause {
            FirstFinderStageErrorCause::MemberSource(_) => None,
            FirstFinderStageErrorCause::RefusalDetail(detail) => Some(detail),
        }
    }

    /// Borrows the opaque member error source when `cause_kind() == MemberSource`.
    #[must_use]
    pub fn member_source(&self) -> Option<&(dyn Error + Send + Sync + 'static)> {
        match &self.inner.cause {
            FirstFinderStageErrorCause::MemberSource(source) => Some(source.as_ref()),
            FirstFinderStageErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Attempts typed reference downcasting of the opaque member source solely when `cause_kind() == MemberSource`.
    #[must_use]
    pub fn downcast_member_source_ref<E: Error + Send + Sync + 'static>(&self) -> Option<&E> {
        match &self.inner.cause {
            FirstFinderStageErrorCause::MemberSource(source) => source.downcast_ref::<E>(),
            FirstFinderStageErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Returns `true` iff `self` carries unconsumed pre-effect single-use inputs.
    #[must_use]
    pub fn has_unconsumed_inputs(&self) -> bool {
        self.inner.unconsumed_inputs.is_some()
    }

    /// Projects any carried unconsumed single-use inputs onto their secret-free form-descriptor summary.
    #[must_use]
    pub fn unconsumed_inputs_summary(&self) -> Option<FirstFinderStageUnconsumedInputsSummary> {
        self.inner
            .unconsumed_inputs
            .as_ref()
            .map(FirstFinderStageUnconsumedInputs::summary)
    }

    /// Consumes `self` and transfers full move-only ownership of any carried unconsumed single-use inputs.
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> Option<FirstFinderStageUnconsumedInputs> {
        self.inner.unconsumed_inputs
    }
}

fn validate_refusal_detail_payload(
    detail: FirstFinderStageRefusalDetail,
    disposition: FirstFinderStageDisposition,
    unconsumed_inputs: Option<FirstFinderStageUnconsumedInputs>,
) -> Result<FirstFinderValidatedErrorPayload, FirstFinderStageErrorValidationError> {
    let detail_kind = detail.kind();
    match detail {
        FirstFinderStageRefusalDetail::ReceiptFormRefusal(mismatch) => admit_value_refusal_payload(
            disposition,
            detail_kind,
            FirstFinderValueRefusalDetail::ReceiptFormRefusal(mismatch),
            unconsumed_inputs,
        ),
        FirstFinderStageRefusalDetail::UnselectedIdentifier { identifier } => {
            admit_value_refusal_payload(
                disposition,
                detail_kind,
                FirstFinderValueRefusalDetail::UnselectedIdentifier { identifier },
                unconsumed_inputs,
            )
        }
        FirstFinderStageRefusalDetail::KeyPayloadMismatch(mismatch) => admit_value_refusal_payload(
            disposition,
            detail_kind,
            FirstFinderValueRefusalDetail::KeyPayloadMismatch(mismatch),
            unconsumed_inputs,
        ),
        FirstFinderStageRefusalDetail::LiveLeaseConflict {
            idempotency_key,
            active_fencing_token,
        } => match disposition {
            FirstFinderStageDisposition::PreEffectFailure => {
                Ok(FirstFinderValidatedErrorPayload::LiveLeaseConflict {
                    idempotency_key,
                    active_fencing_token,
                    unconsumed_inputs,
                })
            }
            FirstFinderStageDisposition::ValueRefusal
            | FirstFinderStageDisposition::SettledPostEffectFailure
            | FirstFinderStageDisposition::AmbiguousInFlightFailure => Err(
                FirstFinderStageErrorValidationError::IncompatibleRefusalDetailDisposition {
                    disposition,
                    detail_kind,
                },
            ),
        },
        FirstFinderStageRefusalDetail::ReplayedFailure { outcome } => {
            admit_settled_refusal_payload(
                disposition,
                detail_kind,
                FirstFinderSettledRefusalDetail::ReplayedFailure { outcome },
                unconsumed_inputs,
            )
        }
        FirstFinderStageRefusalDetail::AlreadyClaimedSingleUseOutput {
            idempotency_key,
            output_slot_index,
        } => admit_settled_refusal_payload(
            disposition,
            detail_kind,
            FirstFinderSettledRefusalDetail::AlreadyClaimedSingleUseOutput {
                idempotency_key,
                output_slot_index,
            },
            unconsumed_inputs,
        ),
    }
}

fn admit_value_refusal_payload(
    disposition: FirstFinderStageDisposition,
    detail_kind: FirstFinderRefusalDetailKind,
    detail: FirstFinderValueRefusalDetail,
    unconsumed_inputs: Option<FirstFinderStageUnconsumedInputs>,
) -> Result<FirstFinderValidatedErrorPayload, FirstFinderStageErrorValidationError> {
    match disposition {
        FirstFinderStageDisposition::ValueRefusal => {
            Ok(FirstFinderValidatedErrorPayload::ValueRefusalDetail {
                detail,
                unconsumed_inputs,
            })
        }
        FirstFinderStageDisposition::PreEffectFailure
        | FirstFinderStageDisposition::SettledPostEffectFailure
        | FirstFinderStageDisposition::AmbiguousInFlightFailure => Err(
            FirstFinderStageErrorValidationError::IncompatibleRefusalDetailDisposition {
                disposition,
                detail_kind,
            },
        ),
    }
}

fn admit_settled_refusal_payload(
    disposition: FirstFinderStageDisposition,
    detail_kind: FirstFinderRefusalDetailKind,
    detail: FirstFinderSettledRefusalDetail,
    unconsumed_inputs: Option<FirstFinderStageUnconsumedInputs>,
) -> Result<FirstFinderValidatedErrorPayload, FirstFinderStageErrorValidationError> {
    let narrowed_disposition = match disposition {
        FirstFinderStageDisposition::ValueRefusal => {
            FirstFinderSettledRefusalDisposition::ValueRefusal
        }
        FirstFinderStageDisposition::SettledPostEffectFailure => {
            FirstFinderSettledRefusalDisposition::SettledPostEffectFailure
        }
        FirstFinderStageDisposition::PreEffectFailure
        | FirstFinderStageDisposition::AmbiguousInFlightFailure => {
            return Err(
                FirstFinderStageErrorValidationError::IncompatibleRefusalDetailDisposition {
                    disposition,
                    detail_kind,
                },
            );
        }
    };

    if unconsumed_inputs.is_some() {
        if !disposition.permits_unconsumed_input_recovery() {
            return Err(
                FirstFinderStageErrorValidationError::UnconsumedInputsDisallowedForDisposition {
                    disposition,
                },
            );
        }
        return Err(
            FirstFinderStageErrorValidationError::UnconsumedInputsDisallowedForRefusalDetail {
                detail_kind,
            },
        );
    }

    Ok(FirstFinderValidatedErrorPayload::SettledRefusalDetail {
        disposition: narrowed_disposition,
        detail,
    })
}

impl PartialEq for FirstFinderStageError {
    fn eq(&self, other: &Self) -> bool {
        self.inner.disposition == other.inner.disposition
            && self.inner.phase == other.inner.phase
            && self.inner.failed_capability == other.inner.failed_capability
            && self.inner.recovery_action == other.inner.recovery_action
            && self.inner.cause == other.inner.cause
            && self.unconsumed_inputs_summary() == other.unconsumed_inputs_summary()
    }
}

impl Eq for FirstFinderStageError {}

impl Error for FirstFinderStageError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.inner.cause {
            FirstFinderStageErrorCause::MemberSource(source) => Some(source.as_ref()),
            FirstFinderStageErrorCause::RefusalDetail(_) => None,
        }
    }
}
