//! `CipherRefusalDetail` kind projection, lifecycle disposition and single-use recovery admissions, `CipherDeclarationError` classification, upstream `source()` access, and secret-free `Display` formatting for [`super`].

use std::fmt::{Display, Formatter};

use crate::declaration::CipherDeclarationError;

use super::interface::{
    CipherAlignmentRefusalReason, CipherCounterOverflowReason, CipherDisposition,
    CipherReceiptRefusalReason, CipherRefusalDetail, CipherRefusalKind, CipherStdErrorSourceRef,
    ClassifyDeclarationErrorParams,
};

impl CipherRefusalDetail {
    /// Projects this refusal detail onto its closed [`CipherRefusalKind`].
    #[must_use]
    pub const fn kind(&self) -> CipherRefusalKind {
        match self {
            Self::ReceiptFormRefusal { .. } => CipherRefusalKind::ReceiptFormRefusal,
            Self::CounterOverflow { .. } => CipherRefusalKind::CounterOverflow,
            Self::AlignmentRefusal { .. } => CipherRefusalKind::AlignmentRefusal,
            Self::UnselectedIdentifier { .. } => CipherRefusalKind::UnselectedIdentifier,
            Self::ReplayedFailure { .. } => CipherRefusalKind::ReplayedFailure,
            Self::LiveLeaseConflict => CipherRefusalKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch => CipherRefusalKind::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => CipherRefusalKind::AlreadyClaimedSingleUseOutput,
        }
    }

    /// Returns the canonical default [`CipherDisposition`] for this refusal detail.
    #[must_use]
    pub const fn default_disposition(&self) -> CipherDisposition {
        match self {
            Self::ReceiptFormRefusal { .. }
            | Self::CounterOverflow { .. }
            | Self::AlignmentRefusal { .. }
            | Self::UnselectedIdentifier { .. }
            | Self::ReplayedFailure { .. }
            | Self::KeyPayloadMismatch => CipherDisposition::ValueRefusal,
            Self::LiveLeaseConflict => CipherDisposition::PreEffectFailure,
            Self::AlreadyClaimedSingleUseOutput => CipherDisposition::SettledPostEffectFailure,
        }
    }

    /// Returns `true` when `disposition` agrees with this refusal detail's custody and settlement lifecycle stage.
    #[must_use]
    pub const fn admits_disposition(&self, disposition: CipherDisposition) -> bool {
        match self {
            Self::ReceiptFormRefusal { .. }
            | Self::CounterOverflow { .. }
            | Self::AlignmentRefusal { .. }
            | Self::UnselectedIdentifier { .. }
            | Self::KeyPayloadMismatch => match disposition {
                CipherDisposition::ValueRefusal | CipherDisposition::PreEffectFailure => true,
                CipherDisposition::SettledPostEffectFailure
                | CipherDisposition::AmbiguousInFlightFailure => false,
            },
            Self::LiveLeaseConflict => match disposition {
                CipherDisposition::PreEffectFailure
                | CipherDisposition::AmbiguousInFlightFailure => true,
                CipherDisposition::ValueRefusal | CipherDisposition::SettledPostEffectFailure => {
                    false
                }
            },
            Self::ReplayedFailure { .. } => match disposition {
                CipherDisposition::ValueRefusal
                | CipherDisposition::PreEffectFailure
                | CipherDisposition::SettledPostEffectFailure => true,
                CipherDisposition::AmbiguousInFlightFailure => false,
            },
            Self::AlreadyClaimedSingleUseOutput => match disposition {
                CipherDisposition::ValueRefusal | CipherDisposition::SettledPostEffectFailure => {
                    true
                }
                CipherDisposition::PreEffectFailure
                | CipherDisposition::AmbiguousInFlightFailure => false,
            },
        }
    }

    /// Returns `true` when `disposition` is pre-effect (`ValueRefusal` or `PreEffectFailure`) and `self` is not `ReplayedFailure`.
    #[must_use]
    pub const fn admits_single_use_recovery(&self, disposition: CipherDisposition) -> bool {
        if !disposition.admits_single_use_recovery() {
            return false;
        }
        match self {
            Self::ReplayedFailure { .. } => false,
            Self::ReceiptFormRefusal { .. }
            | Self::CounterOverflow { .. }
            | Self::AlignmentRefusal { .. }
            | Self::UnselectedIdentifier { .. }
            | Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch
            | Self::AlreadyClaimedSingleUseOutput => true,
        }
    }

    /// Classifies an upstream [`CipherDeclarationError`] onto its closed [`CipherRefusalDetail`] arm.
    #[must_use]
    pub fn from_declaration_error(params: ClassifyDeclarationErrorParams) -> Self {
        let slot = params.slot;
        match params.error {
            CipherDeclarationError::CounterBlockOverflow {
                counter_layout,
                starting_block_index,
                block_count,
            } => Self::CounterOverflow {
                reason: CipherCounterOverflowReason::BlockCounterWraparound {
                    counter_layout,
                    starting_block_index,
                    block_count,
                },
            },
            CipherDeclarationError::ExtentExceedsMaxAddressableBytes {
                counter_layout,
                max_addressable_bytes,
                actual_end_byte,
            } => Self::CounterOverflow {
                reason: CipherCounterOverflowReason::AddressableExtentExceeded {
                    counter_layout,
                    max_addressable_bytes,
                    actual_end_byte,
                },
            },
            CipherDeclarationError::BlockOffsetOutOfRange {
                block_offset,
                block_count,
            } => Self::CounterOverflow {
                reason: CipherCounterOverflowReason::BlockOffsetOutOfWindow {
                    block_offset,
                    block_count,
                },
            },
            CipherDeclarationError::ArithmeticOverflow => Self::CounterOverflow {
                reason: CipherCounterOverflowReason::CheckedArithmeticOverflow,
            },
            CipherDeclarationError::CounterLayoutMismatch {
                expected_layout,
                actual_layout,
            } => Self::AlignmentRefusal {
                reason: CipherAlignmentRefusalReason::CounterLayoutDisagreement {
                    expected_layout,
                    actual_layout,
                },
            },
            CipherDeclarationError::EmptySlicePayload => Self::AlignmentRefusal {
                reason: CipherAlignmentRefusalReason::EmptySlicePayload,
            },
            CipherDeclarationError::SliceLengthExceedsMaximum {
                max_bytes,
                actual_bytes,
            } => Self::AlignmentRefusal {
                reason: CipherAlignmentRefusalReason::SliceExceedsMaxBytes {
                    max_bytes,
                    actual_bytes,
                },
            },
            CipherDeclarationError::GroupIndexOutOfRange {
                group_index,
                group_count,
            } => Self::AlignmentRefusal {
                reason: CipherAlignmentRefusalReason::GroupIndexOutOfBounds {
                    group_index,
                    group_count,
                },
            },
            CipherDeclarationError::GroupOffsetNotBlockAligned {
                block_bytes,
                group_byte_offset,
            } => Self::AlignmentRefusal {
                reason: CipherAlignmentRefusalReason::UnalignedGroupByteOffset {
                    block_bytes,
                    group_byte_offset,
                },
            },
            CipherDeclarationError::NonTerminalSliceNotBlockAligned {
                block_bytes,
                slice_byte_length,
            } => Self::AlignmentRefusal {
                reason: CipherAlignmentRefusalReason::UnalignedNonTerminalSlice {
                    block_bytes,
                    slice_byte_length,
                },
            },
            CipherDeclarationError::GroupCounterOffsetMismatch {
                group_index,
                group_byte_offset,
                starting_block_index,
            } => Self::AlignmentRefusal {
                reason: CipherAlignmentRefusalReason::StartingBlockOffsetMismatch {
                    group_index,
                    group_byte_offset,
                    starting_block_index,
                },
            },
            CipherDeclarationError::SliceExceedsGroupBounds {
                group_index,
                group_byte_length,
                group_byte_offset,
                slice_byte_length,
            } => Self::AlignmentRefusal {
                reason: CipherAlignmentRefusalReason::SliceStraddlesGroupBoundary {
                    group_index,
                    group_byte_length,
                    group_byte_offset,
                    slice_byte_length,
                },
            },
            CipherDeclarationError::SliceWindowMismatch {
                expected_starting_block_index,
                actual_starting_block_index,
                expected_byte_length,
                actual_byte_length,
                expected_is_final,
                actual_is_final,
            } => Self::AlignmentRefusal {
                reason: CipherAlignmentRefusalReason::WindowDescriptorDisagreement {
                    expected_starting_block_index,
                    actual_starting_block_index,
                    expected_byte_length,
                    actual_byte_length,
                    expected_is_final,
                    actual_is_final,
                },
            },
            CipherDeclarationError::IvFormMismatch {
                expected_form,
                actual_form,
            } => Self::ReceiptFormRefusal {
                slot,
                reason: CipherReceiptRefusalReason::IvFormUnaccepted {
                    expected_form,
                    received_form: actual_form,
                },
            },
            CipherDeclarationError::IvSlotFormMismatch {
                expected_form,
                actual_form,
            } => Self::ReceiptFormRefusal {
                slot,
                reason: CipherReceiptRefusalReason::IvSlotFormUnaccepted {
                    expected_form,
                    received_form: actual_form,
                },
            },
            CipherDeclarationError::KeySlotFormMismatch {
                expected_form,
                actual_form,
            } => Self::ReceiptFormRefusal {
                slot,
                reason: CipherReceiptRefusalReason::KeySlotFormUnaccepted {
                    expected_form,
                    received_form: actual_form,
                },
            },
            CipherDeclarationError::SliceFormMismatch {
                expected_form,
                actual_form,
            } => Self::ReceiptFormRefusal {
                slot,
                reason: CipherReceiptRefusalReason::SliceFormUnaccepted {
                    expected_form,
                    received_form: actual_form,
                },
            },
            CipherDeclarationError::IvCustodyModeMismatch {
                expected_mode,
                actual_mode,
            } => Self::ReceiptFormRefusal {
                slot,
                reason: CipherReceiptRefusalReason::IvCustodyModeMismatch {
                    expected_mode,
                    received_mode: actual_mode,
                },
            },
            CipherDeclarationError::OperationDisallowsIvCustodyMode {
                operation,
                custody_mode,
            } => Self::ReceiptFormRefusal {
                slot,
                reason: CipherReceiptRefusalReason::OperationIvCustodyDisallowed {
                    operation,
                    received_mode: custody_mode,
                },
            },
            CipherDeclarationError::KeyCustodyModeMismatch {
                expected_mode,
                actual_mode,
            } => Self::ReceiptFormRefusal {
                slot,
                reason: CipherReceiptRefusalReason::KeyCustodyModeMismatch {
                    expected_mode,
                    received_mode: actual_mode,
                },
            },
            CipherDeclarationError::SecretWrapper(err) => Self::ReceiptFormRefusal {
                slot,
                reason: CipherReceiptRefusalReason::SecretWrapper(err),
            },
            CipherDeclarationError::SingleUseWrapper(err) => Self::ReceiptFormRefusal {
                slot,
                reason: CipherReceiptRefusalReason::SingleUseWrapper(err),
            },
            CipherDeclarationError::DeploymentIdentity(err) => Self::ReceiptFormRefusal {
                slot,
                reason: CipherReceiptRefusalReason::DeploymentIdentity(err),
            },
            CipherDeclarationError::PieceGeometry(err) => Self::ReceiptFormRefusal {
                slot,
                reason: CipherReceiptRefusalReason::PieceGeometry(err),
            },
            CipherDeclarationError::CapsuleAndKeyForms(err) => Self::ReceiptFormRefusal {
                slot,
                reason: CipherReceiptRefusalReason::CapsuleAndKeyForms(err),
            },
            CipherDeclarationError::CompatibilitySuite(err) => Self::ReceiptFormRefusal {
                slot,
                reason: CipherReceiptRefusalReason::CompatibilitySuite(err),
            },
            err @ (CipherDeclarationError::SlicePayloadKindMismatch { .. }
            | CipherDeclarationError::UnknownIdentifierName { .. }
            | CipherDeclarationError::UnknownWireCode { .. }
            | CipherDeclarationError::EmptyProductEncoding
            | CipherDeclarationError::UnsupportedEncodingVersion { .. }
            | CipherDeclarationError::TruncatedProductEncoding { .. }
            | CipherDeclarationError::ProductEncodingExceedsMaximum { .. }
            | CipherDeclarationError::InvalidProductEncodingLength { .. }
            | CipherDeclarationError::NonCanonicalBooleanFlag { .. }
            | CipherDeclarationError::InvalidMemberDeclaration { .. }
            | CipherDeclarationError::DigestContextExceedsMaximum { .. }
            | CipherDeclarationError::DigestTranscriptLengthOverflow { .. }) => {
                Self::ReceiptFormRefusal {
                    slot,
                    reason: CipherReceiptRefusalReason::Declaration(err),
                }
            }
        }
    }

    /// Borrows any carried upstream `std::error::Error` on [`Self::ReceiptFormRefusal`] and returns `None` on all direct refusal arms.
    #[must_use]
    pub fn source(&self) -> Option<CipherStdErrorSourceRef<'_>> {
        match self {
            Self::ReceiptFormRefusal { reason, .. } => reason.source(),
            Self::CounterOverflow { .. }
            | Self::AlignmentRefusal { .. }
            | Self::UnselectedIdentifier { .. }
            | Self::ReplayedFailure { .. }
            | Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch
            | Self::AlreadyClaimedSingleUseOutput => None,
        }
    }
}

impl Display for CipherRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReceiptFormRefusal { slot, reason } => {
                write!(
                    f,
                    "{} on slot {}: {reason}",
                    self.kind().name(),
                    slot.name()
                )
            }
            Self::CounterOverflow { reason } => write!(f, "{}: {reason}", self.kind().name()),
            Self::AlignmentRefusal { reason } => write!(f, "{}: {reason}", self.kind().name()),
            Self::UnselectedIdentifier { identifier } => {
                write!(f, "{}: {}", self.kind().name(), identifier.name())
            }
            Self::ReplayedFailure { outcome } => write!(
                f,
                "{} (version={}, kind={}, fencing_token={}, settled_at_unix_millis={})",
                self.kind().name(),
                outcome.record_version().name(),
                outcome.outcome_kind().name(),
                outcome.fencing_token().sequence(),
                outcome.settled_at_unix_millis()
            ),
            Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch
            | Self::AlreadyClaimedSingleUseOutput => f.write_str(self.kind().name()),
        }
    }
}
