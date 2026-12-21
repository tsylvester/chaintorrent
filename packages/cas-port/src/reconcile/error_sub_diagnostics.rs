//! Secret-free `Display` and `std::error::Error` implementations for `CasReconcileOutcomeCodecError`, `CasReconcileRetryInputRefusal`, and `CasReconcileRecordViolation` in [`super`].

use std::fmt::{Display, Formatter};

use super::interface::{
    CasReconcileOutcomeCodecError, CasReconcileRecordViolation, CasReconcileRetryInputRefusal,
};

impl Display for CasReconcileOutcomeCodecError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReadOnlyOperationNotPersistable { operation } => write!(
                formatter,
                "cas_reconcile outcome codec refused read-only operation {}",
                operation.name()
            ),
            Self::EmptyOutcomeSlotPayload => {
                write!(formatter, "cas_reconcile outcome slot payload is empty")
            }
            Self::OutcomeSlotPayloadExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                formatter,
                "cas_reconcile outcome slot payload length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::UnsupportedOutcomeEncodingVersion {
                unsupported_wire_code,
            } => write!(
                formatter,
                "cas_reconcile outcome frame version wire code {unsupported_wire_code} is unsupported"
            ),
            Self::TruncatedOutcomeFrame => {
                write!(formatter, "cas_reconcile outcome frame is truncated")
            }
            Self::TrailingOutcomeBytes { remaining_bytes } => write!(
                formatter,
                "cas_reconcile outcome frame has {remaining_bytes} trailing bytes"
            ),
            Self::InvalidBooleanFlag { raw_byte } => write!(
                formatter,
                "cas_reconcile outcome frame has invalid boolean byte {raw_byte}"
            ),
            Self::OperationMismatch {
                expected_operation,
                decoded_operation,
            } => write!(
                formatter,
                "cas_reconcile outcome frame expected operation {}, decoded {}",
                expected_operation.name(),
                decoded_operation.name()
            ),
            Self::UnexpectedTargetRootOnRootlessOperation => write!(
                formatter,
                "cas_reconcile observed-fact frame carried a target root on rootless enforce_quota_eviction"
            ),
            Self::PinnedProjectCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                formatter,
                "cas_reconcile pinned project count {actual_count} exceeds maximum {max_count}"
            ),
            Self::NonCanonicalPinnedProjectOrder => write!(
                formatter,
                "cas_reconcile pinned project set violated strictly ascending canonical order"
            ),
            Self::EvictionWarningCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                formatter,
                "cas_reconcile eviction warning count {actual_count} exceeds maximum {max_count}"
            ),
            Self::Declaration(err) => {
                write!(formatter, "cas_reconcile outcome declaration error: {err}")
            }
            Self::PortValidation(err) => {
                write!(
                    formatter,
                    "cas_reconcile outcome receipt validation error: {err}"
                )
            }
            Self::IdempotencyPrimitive(err) => {
                write!(formatter, "cas_reconcile outcome primitive error: {err}")
            }
            Self::MerkleCommitment(err) => {
                write!(
                    formatter,
                    "cas_reconcile outcome merkle commitment error: {err}"
                )
            }
        }
    }
}

impl std::error::Error for CasReconcileOutcomeCodecError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Declaration(err) => Some(err.as_ref()),
            Self::PortValidation(err) => Some(err.as_ref()),
            Self::IdempotencyPrimitive(err) => Some(err.as_ref()),
            Self::MerkleCommitment(err) => Some(err.as_ref()),
            Self::ReadOnlyOperationNotPersistable { .. }
            | Self::EmptyOutcomeSlotPayload
            | Self::OutcomeSlotPayloadExceedsMaximum { .. }
            | Self::UnsupportedOutcomeEncodingVersion { .. }
            | Self::TruncatedOutcomeFrame
            | Self::TrailingOutcomeBytes { .. }
            | Self::InvalidBooleanFlag { .. }
            | Self::OperationMismatch { .. }
            | Self::UnexpectedTargetRootOnRootlessOperation
            | Self::PinnedProjectCountExceedsMaximum { .. }
            | Self::NonCanonicalPinnedProjectOrder
            | Self::EvictionWarningCountExceedsMaximum { .. } => None,
        }
    }
}

impl Display for CasReconcileRetryInputRefusal {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OperationMismatch {
                expected_operation,
                actual_operation,
            } => write!(
                formatter,
                "cas_reconcile retry input expected operation {}, got {}",
                expected_operation.name(),
                actual_operation.name()
            ),
            Self::PreDecodeRefusal(detail) => {
                write!(
                    formatter,
                    "cas_reconcile retry input pre-decode refusal: {}",
                    detail.into_refusal_detail()
                )
            }
            Self::SlotFormsMismatch { .. } => write!(
                formatter,
                "cas_reconcile retry input slot forms disagreed with declared payload input_forms"
            ),
            Self::TargetRootDecode(err) => {
                write!(
                    formatter,
                    "cas_reconcile retry input target root decode failed: {err}"
                )
            }
            Self::TargetRootMismatch { .. } => write!(
                formatter,
                "cas_reconcile retry input target root disagreed with expected_target_root"
            ),
        }
    }
}

impl std::error::Error for CasReconcileRetryInputRefusal {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::TargetRootDecode(err) => Some(err.as_ref()),
            Self::OperationMismatch { .. }
            | Self::PreDecodeRefusal(_)
            | Self::SlotFormsMismatch { .. }
            | Self::TargetRootMismatch { .. } => None,
        }
    }
}

impl Display for CasReconcileRecordViolation {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StageKeyMismatch { .. } => {
                write!(
                    formatter,
                    "cas_reconcile store record stage_key disagreed with request"
                )
            }
            Self::NonMonotonicFencingGrant {
                previous_lapsed_token,
                active_fencing_token,
            } => write!(
                formatter,
                "cas_reconcile non-monotonic fencing grant (previous={}, active={})",
                previous_lapsed_token.sequence(),
                active_fencing_token.sequence()
            ),
            Self::DeduplicationSchemeOrRootMismatch { .. } => write!(
                formatter,
                "cas_reconcile store record deduplication scheme or root disagreed with CT-MERKLE-512-4K-V1 target"
            ),
            Self::UnexpectedDeduplicationOnRootlessOperation => write!(
                formatter,
                "cas_reconcile rootless enforce_quota_eviction carried an unexpected deduplication identity"
            ),
            Self::CustodySlotCountMismatch {
                expected_count,
                actual_count,
            } => write!(
                formatter,
                "cas_reconcile reclaimed custody slot count mismatch (expected={expected_count}, actual={actual_count})"
            ),
            Self::NonRawWrapperCustodyProduct { .. } => write!(
                formatter,
                "cas_reconcile reclaimed custody slot carried a non-raw-wrapper product"
            ),
            Self::SecretCustodyForbiddenInPlaintextCas { secret_form } => write!(
                formatter,
                "cas_reconcile refused secret custody wrapper ({secret_form}) in plaintext CAS"
            ),
            Self::CustodyTicketFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                formatter,
                "cas_reconcile reclaimed custody ticket form {actual_form} disagreed with expected {expected_form}"
            ),
            Self::CustodyTicketInspection(err) => {
                write!(
                    formatter,
                    "cas_reconcile reclaimed custody ticket inspection failed: {err}"
                )
            }
            Self::OutcomeRecordVersionMismatch {
                expected_version,
                actual_version,
            } => write!(
                formatter,
                "cas_reconcile settled replay record version {} disagreed with expected {}",
                actual_version.name(),
                expected_version.name()
            ),
            Self::OutcomeSlotLayoutInvalid { slot_count } => write!(
                formatter,
                "cas_reconcile settled replay outcome slot layout invalid (slot_count={slot_count})"
            ),
            Self::SettledReplayDecode(err) => {
                write!(
                    formatter,
                    "cas_reconcile settled replay decode failed: {err}"
                )
            }
        }
    }
}

impl std::error::Error for CasReconcileRecordViolation {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::CustodyTicketInspection(err) => Some(err),
            Self::SettledReplayDecode(err) => Some(err.as_ref()),
            Self::StageKeyMismatch { .. }
            | Self::NonMonotonicFencingGrant { .. }
            | Self::DeduplicationSchemeOrRootMismatch { .. }
            | Self::UnexpectedDeduplicationOnRootlessOperation
            | Self::CustodySlotCountMismatch { .. }
            | Self::NonRawWrapperCustodyProduct { .. }
            | Self::SecretCustodyForbiddenInPlaintextCas { .. }
            | Self::CustodyTicketFormMismatch { .. }
            | Self::OutcomeRecordVersionMismatch { .. }
            | Self::OutcomeSlotLayoutInvalid { .. } => None,
        }
    }
}
