//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`ConsumptionDeclarationError`] in [`super`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use super::interface::ConsumptionDeclarationError;

impl Display for ConsumptionDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} identifier spelling {:?}",
                domain.name(),
                unrecognized_name
            ),
            Self::ZeroSettlementReferenceOrdinal => {
                f.write_str("settlement reference ordinal must be >= 1")
            }
            Self::AllZeroSettlementReferenceDigest => {
                f.write_str("settlement reference opaque digest must be non-zero")
            }
            Self::PrincipalFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "principal form mismatch: expected {:?}, got {:?}",
                expected_form, actual_form
            ),
            Self::EntitlementFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "entitlement form mismatch: expected {:?}, got {:?}",
                expected_form, actual_form
            ),
            Self::HolderIdentityEqualsEntitlementContract => {
                f.write_str("holder identity must differ from entitlement contract")
            }
            Self::QuorumNodeCountOutOfBounds {
                actual_nodes,
                min_nodes,
                max_nodes,
            } => write!(
                f,
                "configured quorum node count {} out of bounds [{}..={}]",
                actual_nodes, min_nodes, max_nodes
            ),
            Self::QuorumAgreementCountOutOfBounds {
                actual_agreements,
                min_agreements,
                configured_nodes,
            } => write!(
                f,
                "required quorum agreement count {} out of bounds [{}..={}]",
                actual_agreements, min_agreements, configured_nodes
            ),
            Self::QuorumTallyExceedsConfiguredNodes {
                total_reported_nodes,
                configured_nodes,
            } => write!(
                f,
                "reported quorum tally {} exceeds configured node count {}",
                total_reported_nodes, configured_nodes
            ),
            Self::FreshnessWindowOutOfBounds {
                window_seconds,
                min_seconds,
                max_seconds,
            } => write!(
                f,
                "attempt freshness window {}s out of bounds [{}..={}]",
                window_seconds, min_seconds, max_seconds
            ),
            Self::RetryAttemptBoundOutOfBounds {
                actual_attempts,
                min_attempts,
                max_attempts,
            } => write!(
                f,
                "pending-settlement retry attempts {} out of bounds [{}..={}]",
                actual_attempts, min_attempts, max_attempts
            ),
            Self::BackoffDelayBoundsInvalid {
                initial_delay_millis,
                max_delay_millis,
                total_deadline_millis,
            } => write!(
                f,
                "invalid backoff delay bounds (initial={}ms, max={}ms, deadline={}ms)",
                initial_delay_millis, max_delay_millis, total_deadline_millis
            ),
            Self::JitterBasisPointsOutOfBounds {
                actual_basis_points,
            } => write!(
                f,
                "backoff jitter {} bps out of bounds [1..=10000]",
                actual_basis_points
            ),
            Self::RetryBudgetExhausted {
                attempt_index,
                max_attempts,
            } => write!(
                f,
                "pending-settlement retry budget exhausted at attempt {} (max {})",
                attempt_index, max_attempts
            ),
            Self::BatchSizeOutOfBounds {
                actual_size,
                max_size,
            } => write!(
                f,
                "attempt batch size {} out of bounds [1..={}]",
                actual_size, max_size
            ),
            Self::ZeroizationTierMustBeHard { actual_tier } => write!(
                f,
                "decrypt-material zeroization tier must be Hard, got {:?}",
                actual_tier
            ),
            Self::StopAttemptsTierExceedsHard { actual_tier } => write!(
                f,
                "attempt-stop tier {:?} exceeds Hard zeroization tier",
                actual_tier
            ),
            Self::PersistentCustodyMustBeRetainedOnIntervalEnd => {
                f.write_str("persistent custody must be retained on normal interval end")
            }
            Self::RevokedDevicePurgeMustBeEnabled => {
                f.write_str("local envelope purge on device revocation must be enabled")
            }
            Self::MemoryOnlyMaterialSetInvalid => {
                f.write_str("memory-only decrypt material set is incomplete or contains custody-protected material")
            }
            Self::NonMemoryOnlySingleUseFormRefused { actual_form } => write!(
                f,
                "non-memory-only or non-decrypt single-use form refused: {}",
                actual_form
            ),
            Self::PairwiseEnvelopeAlgebraRefused { algebra } => write!(
                f,
                "pairwise device-pairing envelope algebra {:?} refused on read-path recipient delivery",
                algebra
            ),
            Self::PreDecapsulationFormInconsistent => {
                f.write_str("pre-decapsulation receipt form descriptors are mutually inconsistent")
            }
            Self::AcquisitionFormInconsistent => {
                f.write_str("piece acquisition or Option C1 Merkle receipt form descriptors are mutually inconsistent")
            }
            Self::AuthorizationFormInconsistent => {
                f.write_str("attempt authorization form descriptors are inconsistent with chain forms")
            }
            Self::DecryptFormInconsistent => {
                f.write_str("decrypt and zeroization form descriptors are mutually inconsistent")
            }
            Self::PlanParamsFormInconsistent => {
                f.write_str("consumption-stage plan parameter sub-forms and policies are mutually inconsistent")
            }
            Self::EmptyDeclarationSet { slot } => write!(
                f,
                "member declaration accepted set for input slot {} must be non-empty",
                slot.name()
            ),
            Self::EmptyDeclarationMetadata => {
                f.write_str("member declaration operations, cross-slot relations, and inner families must be non-empty")
            }
            Self::MissingRequiredInnerFamily { inner_family } => write!(
                f,
                "member declaration admitting AuthorizeAttempt is missing required inner family {}",
                inner_family.name()
            ),
            Self::UnverifiedPlaintextSliceOutOfBounds {
                total_byte_length,
                slice_start,
                slice_byte_length,
            } => write!(
                f,
                "unverified Absent-mode plaintext slice out of bounds (total={}, start={}, len={})",
                total_byte_length, slice_start, slice_byte_length
            ),
            Self::ArithmeticOverflow => f.write_str("checked integer arithmetic overflow"),
            Self::DeploymentIdentity(inner) => Display::fmt(inner, f),
        }
    }
}

impl Error for ConsumptionDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::DeploymentIdentity(inner) => Some(inner),
            Self::UnknownIdentifierName { .. }
            | Self::ZeroSettlementReferenceOrdinal
            | Self::AllZeroSettlementReferenceDigest
            | Self::PrincipalFormMismatch { .. }
            | Self::EntitlementFormMismatch { .. }
            | Self::HolderIdentityEqualsEntitlementContract
            | Self::QuorumNodeCountOutOfBounds { .. }
            | Self::QuorumAgreementCountOutOfBounds { .. }
            | Self::QuorumTallyExceedsConfiguredNodes { .. }
            | Self::FreshnessWindowOutOfBounds { .. }
            | Self::RetryAttemptBoundOutOfBounds { .. }
            | Self::BackoffDelayBoundsInvalid { .. }
            | Self::JitterBasisPointsOutOfBounds { .. }
            | Self::RetryBudgetExhausted { .. }
            | Self::BatchSizeOutOfBounds { .. }
            | Self::ZeroizationTierMustBeHard { .. }
            | Self::StopAttemptsTierExceedsHard { .. }
            | Self::PersistentCustodyMustBeRetainedOnIntervalEnd
            | Self::RevokedDevicePurgeMustBeEnabled
            | Self::MemoryOnlyMaterialSetInvalid
            | Self::NonMemoryOnlySingleUseFormRefused { .. }
            | Self::PairwiseEnvelopeAlgebraRefused { .. }
            | Self::PreDecapsulationFormInconsistent
            | Self::AcquisitionFormInconsistent
            | Self::AuthorizationFormInconsistent
            | Self::DecryptFormInconsistent
            | Self::PlanParamsFormInconsistent
            | Self::EmptyDeclarationSet { .. }
            | Self::EmptyDeclarationMetadata
            | Self::MissingRequiredInnerFamily { .. }
            | Self::UnverifiedPlaintextSliceOutOfBounds { .. }
            | Self::ArithmeticOverflow => None,
        }
    }
}
