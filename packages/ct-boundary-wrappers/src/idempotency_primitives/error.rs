//! Secret-free `std::fmt::Display` and `std::error::Error` trait implementations for [`super::IdempotencyPrimitiveError`].

use super::interface::{
    INITIAL_FENCING_TOKEN_VALUE, IdempotencyPrimitiveError, MIN_ISSUED_AT_UNIX_MILLIS,
};

impl std::fmt::Display for IdempotencyPrimitiveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownScopeKindTag { tag } => {
                write!(f, "unknown idempotency scope kind framing tag {tag}")
            }
            Self::ZeroCorrelationId => {
                write!(
                    f,
                    "stage idempotency key correlation identifier must not be all zeros"
                )
            }
            Self::ZeroStageIdentityDigest => {
                write!(
                    f,
                    "stage idempotency key stage identity digest must not be all zeros"
                )
            }
            Self::ZeroIssueTimestamp => write!(
                f,
                "stage idempotency key issue timestamp must be at least {MIN_ISSUED_AT_UNIX_MILLIS}"
            ),
            Self::InvalidChildScopeKind { scope_kind } => write!(
                f,
                "cannot derive child idempotency key with root scope kind {}",
                scope_kind.name()
            ),
            Self::EmptyChildIdentityLabel => {
                write!(f, "child idempotency key identity label must not be empty")
            }
            Self::ChildIdentityLabelExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "child idempotency key identity label byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::ChildTimestampPrecedesParent {
                parent_issued_at_unix_millis,
                child_issued_at_unix_millis,
            } => write!(
                f,
                "child idempotency key timestamp {child_issued_at_unix_millis} precedes parent timestamp {parent_issued_at_unix_millis}"
            ),
            Self::ZeroFencingToken => write!(
                f,
                "fencing token sequence must be at least {INITIAL_FENCING_TOKEN_VALUE}"
            ),
            Self::FencingTokenOverflow => {
                write!(f, "fencing token sequence overflowed u64::MAX")
            }
            Self::SupersededFencingToken {
                presented,
                current_grant,
            } => write!(
                f,
                "presented {presented} is superseded by current grant {current_grant}"
            ),
            Self::UnissuedFencingToken {
                presented,
                current_grant,
            } => write!(
                f,
                "presented {presented} exceeds highest issued current grant {current_grant}"
            ),
            Self::ZeroInputFingerprintDigest => {
                write!(f, "input fingerprint digest must not be all zeros")
            }
            Self::EmptyFingerprintDigestKey => {
                write!(
                    f,
                    "composite input fingerprint digest key must not be empty"
                )
            }
            Self::FingerprintDigestKeyExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "composite input fingerprint digest key byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::EmptyFingerprintCustomization => write!(
                f,
                "composite input fingerprint customization domain tag must not be empty"
            ),
            Self::FingerprintCustomizationExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "composite input fingerprint customization byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::EmptyFingerprintInput => write!(
                f,
                "composite input fingerprint requires public input bytes or secret digests"
            ),
            Self::FingerprintPublicInputExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "composite input fingerprint public input byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::FingerprintSecretDigestCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "composite input fingerprint secret digest count {actual_count} exceeds maximum {max_count}"
            ),
            Self::InputFingerprintMismatch => {
                write!(
                    f,
                    "candidate input fingerprint mismatch against recorded stage fingerprint"
                )
            }
            Self::SecretWrapper(error) => write!(f, "{error}"),
            Self::UnknownSettlementOutcomeRecordVersionTag { tag } => {
                write!(
                    f,
                    "unknown settlement outcome record version framing tag {tag}"
                )
            }
            Self::UnknownSettlementOutcomeKindTag { tag } => {
                write!(f, "unknown settlement outcome kind framing tag {tag}")
            }
            Self::UnknownOutputSlotCustodyModeTag { tag } => {
                write!(f, "unknown output slot custody mode framing tag {tag}")
            }
            Self::UnknownObservedSettlementFactKindTag { tag } => {
                write!(f, "unknown observed settlement fact kind framing tag {tag}")
            }
            Self::EmptyOutcomePayload => {
                write!(f, "settled output slot payload must not be empty")
            }
            Self::OutcomePayloadExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "settled output slot payload byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::ZeroObservationTimestamp => write!(
                f,
                "observed service settlement observation timestamp must be at least {MIN_ISSUED_AT_UNIX_MILLIS}"
            ),
            Self::ObservedFactExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "observed service settlement fact byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::ZeroSettlementTimestamp => write!(
                f,
                "settlement outcome envelope settlement timestamp must be at least {MIN_ISSUED_AT_UNIX_MILLIS}"
            ),
            Self::EmptyOutputSlotList => {
                write!(
                    f,
                    "settlement outcome envelope output slot list must not be empty"
                )
            }
            Self::OutputSlotCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "settlement outcome envelope output slot count {actual_count} exceeds maximum {max_count}"
            ),
            Self::NonAscendingOutputSlotOrder {
                previous_slot_index,
                offending_slot_index,
            } => write!(
                f,
                "settled output slots must be strictly ascending: slot {previous_slot_index} followed by {offending_slot_index}"
            ),
            Self::SettlementTimestampPrecedesObservation {
                observed_at_unix_millis,
                settled_at_unix_millis,
            } => write!(
                f,
                "settlement timestamp {settled_at_unix_millis} precedes service observation timestamp {observed_at_unix_millis}"
            ),
        }
    }
}

impl std::error::Error for IdempotencyPrimitiveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::SecretWrapper(error) => Some(error),
            Self::UnknownScopeKindTag { .. }
            | Self::ZeroCorrelationId
            | Self::ZeroStageIdentityDigest
            | Self::ZeroIssueTimestamp
            | Self::InvalidChildScopeKind { .. }
            | Self::EmptyChildIdentityLabel
            | Self::ChildIdentityLabelExceedsMaximum { .. }
            | Self::ChildTimestampPrecedesParent { .. }
            | Self::ZeroFencingToken
            | Self::FencingTokenOverflow
            | Self::SupersededFencingToken { .. }
            | Self::UnissuedFencingToken { .. }
            | Self::ZeroInputFingerprintDigest
            | Self::EmptyFingerprintDigestKey
            | Self::FingerprintDigestKeyExceedsMaximum { .. }
            | Self::EmptyFingerprintCustomization
            | Self::FingerprintCustomizationExceedsMaximum { .. }
            | Self::EmptyFingerprintInput
            | Self::FingerprintPublicInputExceedsMaximum { .. }
            | Self::FingerprintSecretDigestCountExceedsMaximum { .. }
            | Self::InputFingerprintMismatch
            | Self::UnknownSettlementOutcomeRecordVersionTag { .. }
            | Self::UnknownSettlementOutcomeKindTag { .. }
            | Self::UnknownOutputSlotCustodyModeTag { .. }
            | Self::UnknownObservedSettlementFactKindTag { .. }
            | Self::EmptyOutcomePayload
            | Self::OutcomePayloadExceedsMaximum { .. }
            | Self::ZeroObservationTimestamp
            | Self::ObservedFactExceedsMaximum { .. }
            | Self::ZeroSettlementTimestamp
            | Self::EmptyOutputSlotList
            | Self::OutputSlotCountExceedsMaximum { .. }
            | Self::NonAscendingOutputSlotOrder { .. }
            | Self::SettlementTimestampPrecedesObservation { .. } => None,
        }
    }
}
