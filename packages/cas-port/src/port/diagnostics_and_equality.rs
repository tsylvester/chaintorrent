//! Secret-free `Display` and `std::error::Error` for `CasPortValidationError`, form-descriptor-only `Debug` for move-only payload types, and `#[cfg(any(test, feature = "test-support"))]` constant-time equality for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use super::interface::{CasCallPayload, CasInput, CasInvocationEnvelope, CasPortValidationError};

impl Display for CasPortValidationError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Declaration(inner) => write!(formatter, "CAS declaration failure: {inner}"),
            Self::SecretWrapper(inner) => write!(formatter, "secret wrapper failure: {inner}"),
            Self::SingleUseWrapper(inner) => {
                write!(formatter, "single-use wrapper failure: {inner}")
            }
            Self::IdempotencyPrimitive(inner) => {
                write!(formatter, "idempotency primitive failure: {inner}")
            }
            Self::DeploymentIdentity(inner) => {
                write!(formatter, "deployment identity failure: {inner}")
            }
            Self::MerkleCommitment(inner) => {
                write!(formatter, "Merkle commitment failure: {inner}")
            }
            Self::UnknownBoundarySpelling { domain } => write!(
                formatter,
                "unrecognized CAS port boundary spelling in domain {}",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                formatter,
                "unrecognized CAS port wire code {wire_code} in domain {}",
                domain.name()
            ),
            Self::OperationKindMismatch {
                expected_operation,
                actual_operation,
            } => write!(
                formatter,
                "CAS operation kind mismatch: expected {}, got {}",
                expected_operation.name(),
                actual_operation.name()
            ),
            Self::FingerprintContextExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                formatter,
                "CAS fingerprint caller context length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::TranscriptLengthOverflow => {
                write!(
                    formatter,
                    "checked arithmetic overflow while framing CAS transcript or slice stream"
                )
            }
            Self::SliceCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                formatter,
                "CAS slice count {actual_count} exceeds maximum {max_count}"
            ),
            Self::TarballByteLengthExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                formatter,
                "CAS tarball byte length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::CommittedRootFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                formatter,
                "CAS committed root form mismatch: expected role {} codec {}, got role {} codec {}",
                expected_form.role().name(),
                expected_form.codec_kind().name(),
                actual_form.role().name(),
                actual_form.codec_kind().name()
            ),
            Self::OutboardFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                formatter,
                "CAS outboard form mismatch: expected role {} codec {}, got role {} codec {}",
                expected_form.role().name(),
                expected_form.codec_kind().name(),
                actual_form.role().name(),
                actual_form.codec_kind().name()
            ),
            Self::VerifiedSliceFormMismatch {
                slice_index,
                expected_form,
                actual_form,
            } => write!(
                formatter,
                "CAS verified slice {slice_index} form mismatch: expected role {} codec {}, got role {} codec {}",
                expected_form.role().name(),
                expected_form.codec_kind().name(),
                actual_form.role().name(),
                actual_form.codec_kind().name()
            ),
            Self::DecodedRootDoesNotMatchVerifiedRoot {
                expected_root,
                actual_root,
            } => write!(
                formatter,
                "CAS decoded root ({}) does not match verified CT-MERKLE-512-4K-V1 root ({})",
                actual_root.scheme_id().name(),
                expected_root.scheme_id().name()
            ),
            Self::EmptyServedSliceStream => {
                write!(
                    formatter,
                    "CAS served tarball must contain at least one verified slice"
                )
            }
            Self::OutboardTotalLengthMismatch {
                expected_total_bytes,
                actual_total_bytes,
            } => write!(
                formatter,
                "CAS outboard total length mismatch: expected {expected_total_bytes}, got {actual_total_bytes}"
            ),
            Self::SliceTotalLengthMismatch {
                slice_index,
                expected_total_bytes,
                actual_total_bytes,
            } => write!(
                formatter,
                "CAS slice {slice_index} total length mismatch: expected {expected_total_bytes}, got {actual_total_bytes}"
            ),
            Self::NonContiguousSliceOffset {
                slice_index,
                expected_offset,
                actual_offset,
            } => write!(
                formatter,
                "CAS slice {slice_index} offset non-contiguous: expected {expected_offset}, got {actual_offset}"
            ),
            Self::IncompleteServedSliceStream {
                declared_total_bytes,
                covered_bytes,
            } => write!(
                formatter,
                "CAS served slice stream incomplete: declared {declared_total_bytes} bytes, covered {covered_bytes} bytes"
            ),
            Self::FinalizedCommitRemainsProvisional => {
                write!(
                    formatter,
                    "CAS finalized commit output must carry serveable_finalized visibility"
                )
            }
            Self::PinnedProjectMissingFromResolvingSet { project_pin_id } => write!(
                formatter,
                "CAS pin output omitted pinned project ({}-byte id) from resolving_projects",
                project_pin_id.as_bytes().len()
            ),
            Self::UnpinnedProjectStillPresentInResolvingSet { project_pin_id } => write!(
                formatter,
                "CAS unpin output still retained unpinned project ({}-byte id) in resolving_projects",
                project_pin_id.as_bytes().len()
            ),
            Self::EvictionWarningCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                formatter,
                "CAS eviction warning count {actual_count} exceeds maximum {max_count}"
            ),
            Self::EvictionWarningsDisabledWithActiveWarnings => write!(
                formatter,
                "CAS cache policy report disabled eviction warnings while carrying warnings or warning-mode eviction policy"
            ),
            Self::EvictionWarningCountExceedsEvictedCount {
                warning_count,
                evicted_artifact_count,
            } => write!(
                formatter,
                "CAS eviction warning count {warning_count} exceeds evicted artifact count {evicted_artifact_count}"
            ),
            Self::InvalidCachePolicyPinAccounting => {
                write!(
                    formatter,
                    "CAS cache policy report violated live-project pin or shared-artifact count accounting"
                )
            }
            Self::CachePolicyBytePartitionMismatch {
                retained_bytes,
                pinned_bytes,
                unpinned_bytes,
            } => write!(
                formatter,
                "CAS cache policy byte partition mismatch: pinned {pinned_bytes} + unpinned {unpinned_bytes} != retained {retained_bytes}"
            ),
            Self::QuotaHeadroomMismatch => {
                write!(
                    formatter,
                    "CAS cache policy report available_quota_headroom_bytes disagrees with quota_form"
                )
            }
        }
    }
}

impl Error for CasPortValidationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(inner) => Some(inner),
            Self::SecretWrapper(inner) => Some(inner),
            Self::SingleUseWrapper(inner) => Some(inner),
            Self::IdempotencyPrimitive(inner) => Some(inner),
            Self::DeploymentIdentity(inner) => Some(inner),
            Self::MerkleCommitment(inner) => Some(inner),
            Self::UnknownBoundarySpelling { .. }
            | Self::UnknownWireCode { .. }
            | Self::OperationKindMismatch { .. }
            | Self::FingerprintContextExceedsMaximum { .. }
            | Self::TranscriptLengthOverflow
            | Self::SliceCountExceedsMaximum { .. }
            | Self::TarballByteLengthExceedsMaximum { .. }
            | Self::CommittedRootFormMismatch { .. }
            | Self::OutboardFormMismatch { .. }
            | Self::VerifiedSliceFormMismatch { .. }
            | Self::DecodedRootDoesNotMatchVerifiedRoot { .. }
            | Self::EmptyServedSliceStream
            | Self::OutboardTotalLengthMismatch { .. }
            | Self::SliceTotalLengthMismatch { .. }
            | Self::NonContiguousSliceOffset { .. }
            | Self::IncompleteServedSliceStream { .. }
            | Self::FinalizedCommitRemainsProvisional
            | Self::PinnedProjectMissingFromResolvingSet { .. }
            | Self::UnpinnedProjectStillPresentInResolvingSet { .. }
            | Self::EvictionWarningCountExceedsMaximum { .. }
            | Self::EvictionWarningsDisabledWithActiveWarnings
            | Self::EvictionWarningCountExceedsEvictedCount { .. }
            | Self::InvalidCachePolicyPinAccounting
            | Self::CachePolicyBytePartitionMismatch { .. }
            | Self::QuotaHeadroomMismatch => None,
        }
    }
}

impl Debug for CasInput {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CasInput")
            .field("operation_input", &self.operation_input)
            .field("single_use_ticket", &self.single_use_ticket)
            .finish()
    }
}

impl Debug for CasInvocationEnvelope {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Fresh(input) => formatter.debug_tuple("Fresh").field(input).finish(),
            Self::ResumeByKey => formatter.write_str("ResumeByKey"),
        }
    }
}

impl Debug for CasCallPayload {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CasCallPayload")
            .field("idempotency_key", &self.idempotency_key)
            .field("recovery_fencing_token", &self.recovery_fencing_token)
            .field("envelope", &self.envelope)
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for CasInput {
    fn eq(&self, other: &Self) -> bool {
        self.operation_input == other.operation_input
            && self.single_use_ticket == other.single_use_ticket
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for CasInput {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for CasInvocationEnvelope {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Fresh(lhs), Self::Fresh(rhs)) => lhs == rhs,
            (Self::ResumeByKey, Self::ResumeByKey) => true,
            (Self::Fresh(_), Self::ResumeByKey) | (Self::ResumeByKey, Self::Fresh(_)) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for CasInvocationEnvelope {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for CasCallPayload {
    fn eq(&self, other: &Self) -> bool {
        self.idempotency_key == other.idempotency_key
            && self.recovery_fencing_token == other.recovery_fencing_token
            && self.envelope == other.envelope
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for CasCallPayload {}
