//! Narrowing, widening, and secret-free `Display` implementations for [`IdentityRefusalDetail`] and [`IdentityRecoverableRefusalDetail`].

use std::fmt::{Display, Formatter};

use super::interface::{
    IdentityRecoverableRefusalDetail, IdentityRefusalDetail, IdentityRefusalDetailNarrowing,
};

impl IdentityRefusalDetail {
    /// Exhaustively partitions this refusal detail into recoverable refusal details vs settled [`IdentityRefusalDetail::ReplayedFailure`].
    #[must_use]
    pub fn into_narrowing(self) -> IdentityRefusalDetailNarrowing {
        match self {
            Self::ReceiptFormRefusal { expected_slot } => {
                IdentityRefusalDetailNarrowing::Recoverable(
                    IdentityRecoverableRefusalDetail::ReceiptFormRefusal { expected_slot },
                )
            }
            Self::UnselectedIdentifier { identifier } => {
                IdentityRefusalDetailNarrowing::Recoverable(
                    IdentityRecoverableRefusalDetail::UnselectedIdentifier { identifier },
                )
            }
            Self::ReplayedFailure { outcome } => {
                IdentityRefusalDetailNarrowing::ReplayedFailure(outcome)
            }
            Self::LiveLeaseConflict => IdentityRefusalDetailNarrowing::Recoverable(
                IdentityRecoverableRefusalDetail::LiveLeaseConflict,
            ),
            Self::KeyPayloadMismatch => IdentityRefusalDetailNarrowing::Recoverable(
                IdentityRecoverableRefusalDetail::KeyPayloadMismatch,
            ),
            Self::AlreadyClaimedSingleUseOutput => IdentityRefusalDetailNarrowing::Recoverable(
                IdentityRecoverableRefusalDetail::AlreadyClaimedSingleUseOutput,
            ),
            Self::SlotRelationRefusal { violated_relation } => {
                IdentityRefusalDetailNarrowing::Recoverable(
                    IdentityRecoverableRefusalDetail::SlotRelationRefusal { violated_relation },
                )
            }
            Self::Declaration(declaration_error) => IdentityRefusalDetailNarrowing::Recoverable(
                IdentityRecoverableRefusalDetail::Declaration(declaration_error),
            ),
        }
    }
}

impl IdentityRecoverableRefusalDetail {
    /// Widens this non-replayed refusal detail totally onto [`IdentityRefusalDetail`] preserving every carried field intact.
    #[must_use]
    pub fn into_refusal_detail(self) -> IdentityRefusalDetail {
        match self {
            Self::ReceiptFormRefusal { expected_slot } => {
                IdentityRefusalDetail::ReceiptFormRefusal { expected_slot }
            }
            Self::UnselectedIdentifier { identifier } => {
                IdentityRefusalDetail::UnselectedIdentifier { identifier }
            }
            Self::LiveLeaseConflict => IdentityRefusalDetail::LiveLeaseConflict,
            Self::KeyPayloadMismatch => IdentityRefusalDetail::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => {
                IdentityRefusalDetail::AlreadyClaimedSingleUseOutput
            }
            Self::SlotRelationRefusal { violated_relation } => {
                IdentityRefusalDetail::SlotRelationRefusal { violated_relation }
            }
            Self::Declaration(declaration_error) => {
                IdentityRefusalDetail::Declaration(declaration_error)
            }
        }
    }
}

impl Display for IdentityRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReceiptFormRefusal { expected_slot } => {
                write!(
                    f,
                    "receipt_form_refusal(expected_slot={})",
                    expected_slot.name()
                )
            }
            Self::UnselectedIdentifier { identifier } => {
                write!(f, "unselected_identifier(identifier={})", identifier.name())
            }
            Self::ReplayedFailure { outcome } => write!(
                f,
                "replayed_failure(record_version={}, fencing_token={}, fact_kind={})",
                outcome.record_version().name(),
                outcome.fencing_token(),
                outcome.observation().fact_kind().name()
            ),
            Self::LiveLeaseConflict => f.write_str("live_lease_conflict"),
            Self::KeyPayloadMismatch => f.write_str("key_payload_mismatch"),
            Self::AlreadyClaimedSingleUseOutput => f.write_str("already_claimed_single_use_output"),
            Self::SlotRelationRefusal { violated_relation } => write!(
                f,
                "slot_relation_refusal(violated_relation={})",
                violated_relation.name()
            ),
            Self::Declaration(declaration_error) => write!(f, "declaration({declaration_error})"),
        }
    }
}

impl Display for IdentityRecoverableRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReceiptFormRefusal { expected_slot } => {
                write!(
                    f,
                    "receipt_form_refusal(expected_slot={})",
                    expected_slot.name()
                )
            }
            Self::UnselectedIdentifier { identifier } => {
                write!(f, "unselected_identifier(identifier={})", identifier.name())
            }
            Self::LiveLeaseConflict => f.write_str("live_lease_conflict"),
            Self::KeyPayloadMismatch => f.write_str("key_payload_mismatch"),
            Self::AlreadyClaimedSingleUseOutput => f.write_str("already_claimed_single_use_output"),
            Self::SlotRelationRefusal { violated_relation } => write!(
                f,
                "slot_relation_refusal(violated_relation={})",
                violated_relation.name()
            ),
            Self::Declaration(declaration_error) => write!(f, "declaration({declaration_error})"),
        }
    }
}
