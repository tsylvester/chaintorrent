//! Secret-free `Debug` and `Display` implementations for [`FirstFinderStageError`] and constructor parameter structs, plus `Display`/`Error` for [`FirstFinderStageErrorValidationError`].

use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};

use super::interface_error::{
    FirstFinderStageError, FirstFinderStageErrorConstructorParams, FirstFinderValidatedErrorParams,
    FirstFinderValidatedErrorPayload,
};
use super::interface_refusal::{
    FirstFinderStageErrorCause, FirstFinderStageErrorValidationError, FirstFinderStageRefusalDetail,
};

fn fmt_refusal_detail(
    detail: &FirstFinderStageRefusalDetail,
    f: &mut Formatter<'_>,
) -> fmt::Result {
    match detail {
        FirstFinderStageRefusalDetail::ReceiptFormRefusal(mismatch) => write!(
            f,
            "receipt_form_refusal(slot_kind={}, expected={:?}, actual={:?})",
            mismatch.slot_kind().name(),
            mismatch.expected_form(),
            mismatch.actual_form(),
        ),
        FirstFinderStageRefusalDetail::UnselectedIdentifier { identifier } => {
            write!(f, "unselected_identifier(identifier={})", identifier.name())
        }
        FirstFinderStageRefusalDetail::ReplayedFailure { outcome } => write!(
            f,
            "replayed_failure(record_version={}, fact_kind={}, fencing_token={}, settled_at_unix_millis={})",
            outcome.record_version().name(),
            outcome.observation().fact_kind().name(),
            outcome.fencing_token().sequence(),
            outcome.settled_at_unix_millis(),
        ),
        FirstFinderStageRefusalDetail::LiveLeaseConflict {
            idempotency_key,
            active_fencing_token,
        } => write!(
            f,
            "live_lease_conflict(scope={}, issued_at_unix_millis={}, active_fencing_token={})",
            idempotency_key.execution_scope_kind().name(),
            idempotency_key.issued_at_unix_millis(),
            active_fencing_token.sequence(),
        ),
        FirstFinderStageRefusalDetail::KeyPayloadMismatch(mismatch) => write!(
            f,
            "key_payload_mismatch(scope={}, expected_fingerprint_bytes={}, actual_fingerprint_bytes={})",
            mismatch.idempotency_key().execution_scope_kind().name(),
            mismatch.expected_fingerprint().as_bytes().len(),
            mismatch.actual_fingerprint().as_bytes().len(),
        ),
        FirstFinderStageRefusalDetail::AlreadyClaimedSingleUseOutput {
            idempotency_key,
            output_slot_index,
        } => write!(
            f,
            "already_claimed_single_use_output(scope={}, output_slot_index={output_slot_index})",
            idempotency_key.execution_scope_kind().name(),
        ),
    }
}

impl Debug for FirstFinderValidatedErrorPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::PreEffectMemberSource {
                disposition,
                source,
                unconsumed_inputs,
            } => f
                .debug_struct("PreEffectMemberSource")
                .field("disposition", disposition)
                .field("source", &source.to_string())
                .field(
                    "unconsumed_inputs_summary",
                    &unconsumed_inputs.as_ref().map(|inputs| inputs.summary()),
                )
                .finish(),
            Self::PostEffectMemberSource {
                disposition,
                source,
            } => f
                .debug_struct("PostEffectMemberSource")
                .field("disposition", disposition)
                .field("source", &source.to_string())
                .finish(),
            Self::ValueRefusalDetail {
                detail,
                unconsumed_inputs,
            } => f
                .debug_struct("ValueRefusalDetail")
                .field("detail", detail)
                .field(
                    "unconsumed_inputs_summary",
                    &unconsumed_inputs.as_ref().map(|inputs| inputs.summary()),
                )
                .finish(),
            Self::LiveLeaseConflict {
                idempotency_key,
                active_fencing_token,
                unconsumed_inputs,
            } => f
                .debug_struct("LiveLeaseConflict")
                .field("idempotency_key", idempotency_key)
                .field("active_fencing_token", active_fencing_token)
                .field(
                    "unconsumed_inputs_summary",
                    &unconsumed_inputs.as_ref().map(|inputs| inputs.summary()),
                )
                .finish(),
            Self::SettledRefusalDetail {
                disposition,
                detail,
            } => f
                .debug_struct("SettledRefusalDetail")
                .field("disposition", disposition)
                .field("detail", detail)
                .finish(),
        }
    }
}

impl Debug for FirstFinderValidatedErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("FirstFinderValidatedErrorParams")
            .field("phase", &self.phase)
            .field("failed_capability", &self.failed_capability)
            .field("recovery_action", &self.recovery_action)
            .field("payload", &self.payload)
            .finish()
    }
}

impl Debug for FirstFinderStageErrorConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("FirstFinderStageErrorConstructorParams")
            .field("disposition", &self.disposition)
            .field("phase", &self.phase)
            .field("failed_capability", &self.failed_capability)
            .field("recovery_action", &self.recovery_action)
            .field("cause", &self.cause)
            .field(
                "unconsumed_inputs_summary",
                &self
                    .unconsumed_inputs
                    .as_ref()
                    .map(|inputs| inputs.summary()),
            )
            .finish()
    }
}

impl Debug for FirstFinderStageError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("FirstFinderStageError")
            .field("disposition", &self.inner.disposition)
            .field("phase", &self.inner.phase)
            .field("failed_capability", &self.inner.failed_capability)
            .field("recovery_action", &self.inner.recovery_action)
            .field("guidance", &self.inner.recovery_action.guidance_message())
            .field("cause", &self.inner.cause)
            .field(
                "unconsumed_inputs_summary",
                &self.unconsumed_inputs_summary(),
            )
            .finish()
    }
}

impl Display for FirstFinderStageError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "first_finder_stage_error(disposition={}, phase={}, failed_capability={}, recovery_action={}, guidance=\"{}\", cause=",
            self.inner.disposition.name(),
            self.inner.phase.name(),
            self.inner.failed_capability.name(),
            self.inner.recovery_action.name(),
            self.inner.recovery_action.guidance_message(),
        )?;
        match &self.inner.cause {
            FirstFinderStageErrorCause::MemberSource(source) => {
                write!(f, "member_source({source})")?;
            }
            FirstFinderStageErrorCause::RefusalDetail(detail) => {
                fmt_refusal_detail(detail, f)?;
            }
        }
        match self.unconsumed_inputs_summary() {
            Some(summary) => write!(
                f,
                ", unconsumed_inputs_count={}, unconsumed_inputs_summary={summary:?})",
                summary.total_count()
            ),
            None => f.write_str(", unconsumed_inputs_count=0)"),
        }
    }
}

impl Display for FirstFinderStageErrorValidationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unknown first_finder_stage_error identifier name \"{unrecognized_name}\" for domain {}",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unknown first_finder_stage_error wire code {wire_code} for domain {}",
                domain.name()
            ),
            Self::EmptyUnconsumedInputsBundle => {
                f.write_str("unconsumed single-use inputs bundle must contain at least one input")
            }
            Self::EmptyRecoveredPieceGroupKeys => {
                f.write_str("non-empty recovered piece_group_keys collection cannot be empty")
            }
            Self::EmptyRecoveredEncapsulatedKeys => {
                f.write_str("non-empty recovered encapsulated_keys collection cannot be empty")
            }
            Self::EmptyRecoveredSignedIntents => {
                f.write_str("non-empty recovered signed_intents collection cannot be empty")
            }
            Self::RecoveredPieceGroupKeyCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "recovered piece_group_keys count {actual_count} exceeds maximum {max_count}"
            ),
            Self::RecoveredEncapsulatedKeyCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "recovered encapsulated_keys count {actual_count} exceeds maximum {max_count}"
            ),
            Self::RecoveredSignedIntentCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "recovered signed_intents count {actual_count} exceeds maximum {max_count}"
            ),
            Self::IncompatibleRefusalDetailDisposition {
                disposition,
                detail_kind,
            } => write!(
                f,
                "refusal detail {} is incompatible with disposition {}",
                detail_kind.name(),
                disposition.name()
            ),
            Self::IdenticalReceiptFormExpectedAndActual { slot_kind, form } => write!(
                f,
                "receipt form mismatch on slot {} cannot have identical expected and actual form {:?}",
                slot_kind.name(),
                form
            ),
            Self::IdenticalKeyPayloadMismatchFingerprints { idempotency_key } => write!(
                f,
                "key payload mismatch on scope {} cannot have identical expected and actual fingerprints",
                idempotency_key.execution_scope_kind().name()
            ),
            Self::UnconsumedInputsDisallowedForDisposition { disposition } => write!(
                f,
                "unconsumed single-use inputs are disallowed for disposition {}",
                disposition.name()
            ),
            Self::UnconsumedInputsDisallowedForRefusalDetail { detail_kind } => write!(
                f,
                "unconsumed single-use inputs are disallowed for refusal detail {}",
                detail_kind.name()
            ),
        }
    }
}

impl Error for FirstFinderStageErrorValidationError {}
