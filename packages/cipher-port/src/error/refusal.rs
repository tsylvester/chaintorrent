//! Closed-set spellings, `Display` implementations, and receipt refusal-source accessors for `CipherDisposition`, `CipherRefusalKind`, `CipherCauseKind`, `CipherReceiptRefusalReason`, `CipherCounterOverflowReason`, and `CipherAlignmentRefusalReason` in [`super`].

use std::fmt::{Display, Formatter};

use super::interface::{
    CipherAlignmentRefusalReason, CipherCauseKind, CipherCounterOverflowReason, CipherDisposition,
    CipherReceiptRefusalReason, CipherRefusalKind, CipherStdErrorSourceRef,
};

impl CipherDisposition {
    /// Complete ordered array of all four closed [`CipherDisposition`] variants.
    pub const ALL: [Self; 4] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Total canonical lowercase snake-case spelling for this failure disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Returns `true` when zero irreversible effect entered in-flight durable store custody or settled.
    #[must_use]
    pub const fn admits_single_use_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }
}

impl Display for CipherDisposition {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl CipherRefusalKind {
    /// Complete ordered array of all eight closed [`CipherRefusalKind`] variants.
    pub const ALL: [Self; 8] = [
        Self::ReceiptFormRefusal,
        Self::CounterOverflow,
        Self::AlignmentRefusal,
        Self::UnselectedIdentifier,
        Self::ReplayedFailure,
        Self::LiveLeaseConflict,
        Self::KeyPayloadMismatch,
        Self::AlreadyClaimedSingleUseOutput,
    ];

    /// Total canonical lowercase snake-case spelling for this refusal kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReceiptFormRefusal => "receipt_form_refusal",
            Self::CounterOverflow => "counter_overflow",
            Self::AlignmentRefusal => "alignment_refusal",
            Self::UnselectedIdentifier => "unselected_identifier",
            Self::ReplayedFailure => "replayed_failure",
            Self::LiveLeaseConflict => "live_lease_conflict",
            Self::KeyPayloadMismatch => "key_payload_mismatch",
            Self::AlreadyClaimedSingleUseOutput => "already_claimed_single_use_output",
        }
    }
}

impl Display for CipherRefusalKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl CipherCauseKind {
    /// Complete ordered array of both closed [`CipherCauseKind`] variants.
    pub const ALL: [Self; 2] = [Self::MemberSource, Self::FamilyRefusal];

    /// Total canonical lowercase snake-case spelling for this cause kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MemberSource => "member_source",
            Self::FamilyRefusal => "family_refusal",
        }
    }
}

impl Display for CipherCauseKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl CipherReceiptRefusalReason {
    /// Borrows the carried upstream `std::error::Error` on the seven upstream-error variants and returns `None` on the fourteen direct variants.
    #[must_use]
    pub fn source(&self) -> Option<CipherStdErrorSourceRef<'_>> {
        match self {
            Self::Declaration(inner) => Some(inner),
            Self::SecretWrapper(inner) => Some(inner),
            Self::SingleUseWrapper(inner) => Some(inner),
            Self::DeploymentIdentity(inner) => Some(inner),
            Self::PieceGeometry(inner) => Some(inner),
            Self::CapsuleAndKeyForms(inner) => Some(inner),
            Self::CompatibilitySuite(inner) => Some(inner),
            Self::GeometryFormUnaccepted { .. }
            | Self::IvFormUnaccepted { .. }
            | Self::IvSlotFormUnaccepted { .. }
            | Self::KeySlotFormUnaccepted { .. }
            | Self::SliceFormUnaccepted { .. }
            | Self::OperationSliceKindMismatch { .. }
            | Self::OperationIvCustodyDisallowed { .. }
            | Self::IvCustodyModeMismatch { .. }
            | Self::KeyCustodyModeMismatch { .. }
            | Self::SuiteCipherMismatch { .. }
            | Self::CrossSlotDeploymentIdMismatch { .. }
            | Self::CrossSlotGroupIndexMismatch { .. }
            | Self::SingleUsePayloadIvFormMismatch { .. }
            | Self::PieceGroupKeySecretMetadataMismatch { .. } => None,
        }
    }
}

impl Display for CipherReceiptRefusalReason {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::GeometryFormUnaccepted { received_form } => {
                write!(
                    f,
                    "piece geometry form {} is not accepted",
                    received_form.name()
                )
            }
            Self::IvFormUnaccepted {
                expected_form,
                received_form,
            } => write!(
                f,
                "cipher iv form {} is not accepted (expected {})",
                received_form.name(),
                expected_form.name()
            ),
            Self::IvSlotFormUnaccepted {
                expected_form,
                received_form,
            } => write!(
                f,
                "cipher iv slot form {} is not accepted (expected {})",
                received_form.name(),
                expected_form.name()
            ),
            Self::KeySlotFormUnaccepted {
                expected_form,
                received_form,
            } => write!(
                f,
                "cipher key slot form {} is not accepted (expected {})",
                received_form.name(),
                expected_form.name()
            ),
            Self::SliceFormUnaccepted {
                expected_form,
                received_form,
            } => write!(
                f,
                "cipher slice form {} is not accepted (expected {})",
                received_form.name(),
                expected_form.name()
            ),
            Self::OperationSliceKindMismatch {
                operation,
                expected_kind,
                received_kind,
            } => write!(
                f,
                "cipher operation {} requires {} slice payload, received {}",
                operation.name(),
                expected_kind.name(),
                received_kind.name()
            ),
            Self::OperationIvCustodyDisallowed {
                operation,
                received_mode,
            } => write!(
                f,
                "cipher operation {} disallows iv custody mode {}",
                operation.name(),
                received_mode.name()
            ),
            Self::IvCustodyModeMismatch {
                expected_mode,
                received_mode,
            } => write!(
                f,
                "cipher iv custody mode mismatch (expected {}, received {})",
                expected_mode.name(),
                received_mode.name()
            ),
            Self::KeyCustodyModeMismatch {
                expected_mode,
                received_mode,
            } => write!(
                f,
                "cipher key custody mode mismatch (expected {}, received {})",
                expected_mode.name(),
                received_mode.name()
            ),
            Self::SuiteCipherMismatch {
                expected_cipher,
                received_cipher,
            } => write!(
                f,
                "compatibility suite payload cipher mismatch (expected {}, received {})",
                expected_cipher.name(),
                received_cipher.name()
            ),
            Self::CrossSlotDeploymentIdMismatch {
                reference_slot,
                mismatched_slot,
                expected_deployment_id,
                received_deployment_id,
            } => write!(
                f,
                "cross-slot deployment identity mismatch between {} (form {}) and {} (form {})",
                reference_slot.name(),
                expected_deployment_id.form_descriptor().name(),
                mismatched_slot.name(),
                received_deployment_id.form_descriptor().name()
            ),
            Self::CrossSlotGroupIndexMismatch {
                key_group_index,
                slice_group_index,
            } => write!(
                f,
                "cross-slot piece-group index mismatch (key group {}, slice group {})",
                key_group_index.index(),
                slice_group_index.index()
            ),
            Self::SingleUsePayloadIvFormMismatch {
                expected_form,
                received_form,
            } => write!(
                f,
                "single-use payload iv form mismatch (expected {expected_form}, received {received_form})"
            ),
            Self::PieceGroupKeySecretMetadataMismatch {
                expected_material_kind,
                received_material_kind,
                expected_custody_class,
                received_custody_class,
            } => write!(
                f,
                "piece-group key secret metadata mismatch (expected {}:{}, received {}:{})",
                expected_material_kind.name(),
                expected_custody_class.name(),
                received_material_kind.name(),
                received_custody_class.name()
            ),
            Self::Declaration(err) => write!(f, "cipher declaration error: {err}"),
            Self::SecretWrapper(err) => write!(f, "secret wrapper error: {err}"),
            Self::SingleUseWrapper(err) => write!(f, "single-use wrapper error: {err}"),
            Self::DeploymentIdentity(err) => write!(f, "deployment identity error: {err}"),
            Self::PieceGeometry(err) => write!(f, "piece geometry error: {err}"),
            Self::CapsuleAndKeyForms(err) => write!(f, "capsule and key forms error: {err}"),
            Self::CompatibilitySuite(err) => write!(f, "compatibility suite error: {err}"),
        }
    }
}

impl Display for CipherCounterOverflowReason {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BlockCounterWraparound {
                counter_layout,
                starting_block_index,
                block_count,
            } => write!(
                f,
                "block counter wraparound under {} from block {starting_block_index} across {block_count} blocks",
                counter_layout.name()
            ),
            Self::AddressableExtentExceeded {
                counter_layout,
                max_addressable_bytes,
                actual_end_byte,
            } => write!(
                f,
                "addressable byte extent exceeded under {} ({actual_end_byte} > {max_addressable_bytes})",
                counter_layout.name()
            ),
            Self::BlockOffsetOutOfWindow {
                block_offset,
                block_count,
            } => write!(
                f,
                "block offset {block_offset} out of counter window of {block_count} blocks"
            ),
            Self::CheckedArithmeticOverflow => f.write_str("checked counter arithmetic overflow"),
        }
    }
}

impl Display for CipherAlignmentRefusalReason {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CounterLayoutDisagreement {
                expected_layout,
                actual_layout,
            } => write!(
                f,
                "counter layout disagreement (expected {}, actual {})",
                expected_layout.name(),
                actual_layout.name()
            ),
            Self::EmptySlicePayload => f.write_str("empty cipher slice payload (0 bytes)"),
            Self::SliceExceedsMaxBytes {
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "cipher slice length {actual_bytes}B exceeds maximum {max_bytes}B"
            ),
            Self::GroupIndexOutOfBounds {
                group_index,
                group_count,
            } => write!(
                f,
                "piece-group index {group_index} out of bounds for group count {group_count}"
            ),
            Self::UnalignedGroupByteOffset {
                block_bytes,
                group_byte_offset,
            } => write!(
                f,
                "intra-group byte offset {group_byte_offset} is not aligned to {block_bytes}B cipher block"
            ),
            Self::UnalignedNonTerminalSlice {
                block_bytes,
                slice_byte_length,
            } => write!(
                f,
                "non-terminal slice length {slice_byte_length}B is not aligned to {block_bytes}B cipher block"
            ),
            Self::SliceStraddlesGroupBoundary {
                group_index,
                group_byte_length,
                group_byte_offset,
                slice_byte_length,
            } => write!(
                f,
                "slice ({group_byte_offset} + {slice_byte_length}) straddles piece-group {group_index} boundary ({group_byte_length}B)"
            ),
            Self::StartingBlockOffsetMismatch {
                group_index,
                group_byte_offset,
                starting_block_index,
            } => write!(
                f,
                "piece-group {group_index} byte offset {group_byte_offset} disagrees with starting block index {starting_block_index}"
            ),
            Self::WindowDescriptorDisagreement {
                expected_starting_block_index,
                actual_starting_block_index,
                expected_byte_length,
                actual_byte_length,
                expected_is_final,
                actual_is_final,
            } => write!(
                f,
                "counter window disagreement (starting_block {actual_starting_block_index} vs {expected_starting_block_index}, byte_length {actual_byte_length} vs {expected_byte_length}, is_final {actual_is_final} vs {expected_is_final})"
            ),
        }
    }
}
