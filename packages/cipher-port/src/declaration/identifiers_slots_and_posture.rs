//! Closed slot, cross-slot relation, inherited-property, posture, and invariant-violation identifier implementations (`CR-01`).

use super::identifiers::{admit_by_name, admit_by_wire_code};
use super::interface::{
    CipherCrashRepetitionBehavior, CipherCrashRepetitionBehaviorAdmissionReturn,
    CipherCrossSlotRelation, CipherCrossSlotRelationAdmissionReturn, CipherDeclarationDomain,
    CipherDeclarationError, CipherDeclarationInvariantViolation,
    CipherDeclarationInvariantViolationAdmissionReturn, CipherEffectPosture,
    CipherEffectPostureAdmissionReturn, CipherInheritedProperty,
    CipherInheritedPropertyAdmissionReturn, CipherInnerSelectionPolicy,
    CipherInnerSelectionPolicyAdmissionReturn, CipherInputSlot, CipherInputSlotAdmissionReturn,
    CipherOutputSlot, CipherOutputSlotAdmissionReturn,
};

impl CipherInputSlot {
    /// Complete ordered array of all four closed [`CipherInputSlot`] variants.
    pub const ALL: [Self; 4] = [
        Self::PieceGeometry,
        Self::InitializationVector,
        Self::PieceGroupKey,
        Self::InputSlice,
    ];

    /// Total canonical lowercase snake-case spelling for this input slot.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PieceGeometry => "piece_geometry",
            Self::InitializationVector => "initialization_vector",
            Self::PieceGroupKey => "piece_group_key",
            Self::InputSlice => "input_slice",
        }
    }

    /// Admits boundary text into its owning [`CipherInputSlot`] variant.
    pub fn try_from_name(name: &str) -> CipherInputSlotAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CipherDeclarationDomain::InputSlot,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PieceGeometry => 1,
            Self::InitializationVector => 2,
            Self::PieceGroupKey => 3,
            Self::InputSlice => 4,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`CipherInputSlot`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> CipherInputSlotAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CipherDeclarationDomain::InputSlot,
            wire_code,
        )
    }
}

impl TryFrom<&str> for CipherInputSlot {
    type Error = CipherDeclarationError;

    fn try_from(value: &str) -> CipherInputSlotAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CipherInputSlot {
    type Error = CipherDeclarationError;

    fn try_from(value: u8) -> CipherInputSlotAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl CipherOutputSlot {
    /// Complete ordered array of both closed [`CipherOutputSlot`] variants.
    pub const ALL: [Self; 2] = [Self::OutputSlice, Self::CommittedInitializationVector];

    /// Total canonical lowercase snake-case spelling for this output slot.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::OutputSlice => "output_slice",
            Self::CommittedInitializationVector => "committed_initialization_vector",
        }
    }

    /// Admits boundary text into its owning [`CipherOutputSlot`] variant.
    pub fn try_from_name(name: &str) -> CipherOutputSlotAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CipherDeclarationDomain::OutputSlot,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::OutputSlice => 1,
            Self::CommittedInitializationVector => 2,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`CipherOutputSlot`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> CipherOutputSlotAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CipherDeclarationDomain::OutputSlot,
            wire_code,
        )
    }
}

impl TryFrom<&str> for CipherOutputSlot {
    type Error = CipherDeclarationError;

    fn try_from(value: &str) -> CipherOutputSlotAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CipherOutputSlot {
    type Error = CipherDeclarationError;

    fn try_from(value: u8) -> CipherOutputSlotAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl CipherCrossSlotRelation {
    /// Complete ordered array of all seven closed [`CipherCrossSlotRelation`] variants.
    pub const ALL: [Self; 7] = [
        Self::UniformCounterLayout,
        Self::IvCustodyMatchesPlanAndOperation,
        Self::KeyCustodyMatchesPlan,
        Self::InputSliceKindMatchesOperation,
        Self::MatchingDeploymentIdentity,
        Self::MatchingPieceGroupIndex,
        Self::SliceWithinGroupAndExtentBounds,
    ];

    /// Total canonical lowercase snake-case spelling for this cross-slot relation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UniformCounterLayout => "uniform_counter_layout",
            Self::IvCustodyMatchesPlanAndOperation => "iv_custody_matches_plan_and_operation",
            Self::KeyCustodyMatchesPlan => "key_custody_matches_plan",
            Self::InputSliceKindMatchesOperation => "input_slice_kind_matches_operation",
            Self::MatchingDeploymentIdentity => "matching_deployment_identity",
            Self::MatchingPieceGroupIndex => "matching_piece_group_index",
            Self::SliceWithinGroupAndExtentBounds => "slice_within_group_and_extent_bounds",
        }
    }

    /// Admits boundary text into its owning [`CipherCrossSlotRelation`] variant.
    pub fn try_from_name(name: &str) -> CipherCrossSlotRelationAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CipherDeclarationDomain::CrossSlotRelation,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=7_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::UniformCounterLayout => 1,
            Self::IvCustodyMatchesPlanAndOperation => 2,
            Self::KeyCustodyMatchesPlan => 3,
            Self::InputSliceKindMatchesOperation => 4,
            Self::MatchingDeploymentIdentity => 5,
            Self::MatchingPieceGroupIndex => 6,
            Self::SliceWithinGroupAndExtentBounds => 7,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`CipherCrossSlotRelation`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> CipherCrossSlotRelationAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CipherDeclarationDomain::CrossSlotRelation,
            wire_code,
        )
    }
}

impl TryFrom<&str> for CipherCrossSlotRelation {
    type Error = CipherDeclarationError;

    fn try_from(value: &str) -> CipherCrossSlotRelationAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CipherCrossSlotRelation {
    type Error = CipherDeclarationError;

    fn try_from(value: u8) -> CipherCrossSlotRelationAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl CipherInheritedProperty {
    /// Complete ordered array of all three closed [`CipherInheritedProperty`] variants.
    pub const ALL: [Self; 3] = [
        Self::CounterLayout,
        Self::DeploymentIdentity,
        Self::GroupSliceSpan,
    ];

    /// Total canonical lowercase snake-case spelling for this inherited property.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CounterLayout => "counter_layout",
            Self::DeploymentIdentity => "deployment_identity",
            Self::GroupSliceSpan => "group_slice_span",
        }
    }

    /// Admits boundary text into its owning [`CipherInheritedProperty`] variant.
    pub fn try_from_name(name: &str) -> CipherInheritedPropertyAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CipherDeclarationDomain::InheritedProperty,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::CounterLayout => 1,
            Self::DeploymentIdentity => 2,
            Self::GroupSliceSpan => 3,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`CipherInheritedProperty`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> CipherInheritedPropertyAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CipherDeclarationDomain::InheritedProperty,
            wire_code,
        )
    }
}

impl TryFrom<&str> for CipherInheritedProperty {
    type Error = CipherDeclarationError;

    fn try_from(value: &str) -> CipherInheritedPropertyAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CipherInheritedProperty {
    type Error = CipherDeclarationError;

    fn try_from(value: u8) -> CipherInheritedPropertyAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl CipherInnerSelectionPolicy {
    /// Complete ordered array of all closed [`CipherInnerSelectionPolicy`] variants.
    pub const ALL: [Self; 1] = [Self::None];

    /// Total canonical lowercase snake-case spelling (`"none"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
        }
    }

    /// Admits boundary text into its owning [`CipherInnerSelectionPolicy`] variant.
    pub fn try_from_name(name: &str) -> CipherInnerSelectionPolicyAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CipherDeclarationDomain::InnerSelectionPolicy,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::None => 1,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`CipherInnerSelectionPolicy`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> CipherInnerSelectionPolicyAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CipherDeclarationDomain::InnerSelectionPolicy,
            wire_code,
        )
    }
}

impl TryFrom<&str> for CipherInnerSelectionPolicy {
    type Error = CipherDeclarationError;

    fn try_from(value: &str) -> CipherInnerSelectionPolicyAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CipherInnerSelectionPolicy {
    type Error = CipherDeclarationError;

    fn try_from(value: u8) -> CipherInnerSelectionPolicyAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl CipherEffectPosture {
    /// Complete ordered array of all closed [`CipherEffectPosture`] variants.
    pub const ALL: [Self; 1] = [Self::PureInProcessTransform];

    /// Total canonical lowercase snake-case spelling (`"pure_in_process_transform"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PureInProcessTransform => "pure_in_process_transform",
        }
    }

    /// Admits boundary text into its owning [`CipherEffectPosture`] variant.
    pub fn try_from_name(name: &str) -> CipherEffectPostureAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CipherDeclarationDomain::EffectPosture,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PureInProcessTransform => 1,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`CipherEffectPosture`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> CipherEffectPostureAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CipherDeclarationDomain::EffectPosture,
            wire_code,
        )
    }

    /// Returns whether this posture performs an irreversible side effect (`false`).
    #[must_use]
    pub const fn performs_irreversible_effect(self) -> bool {
        match self {
            Self::PureInProcessTransform => false,
        }
    }
}

impl TryFrom<&str> for CipherEffectPosture {
    type Error = CipherDeclarationError;

    fn try_from(value: &str) -> CipherEffectPostureAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CipherEffectPosture {
    type Error = CipherDeclarationError;

    fn try_from(value: u8) -> CipherEffectPostureAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl CipherCrashRepetitionBehavior {
    /// Complete ordered array of all closed [`CipherCrashRepetitionBehavior`] variants.
    pub const ALL: [Self; 1] = [Self::DeterministicIdempotentRecomputation];

    /// Total canonical lowercase snake-case spelling (`"deterministic_idempotent_recomputation"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeterministicIdempotentRecomputation => "deterministic_idempotent_recomputation",
        }
    }

    /// Admits boundary text into its owning [`CipherCrashRepetitionBehavior`] variant.
    pub fn try_from_name(name: &str) -> CipherCrashRepetitionBehaviorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CipherDeclarationDomain::CrashRepetition,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DeterministicIdempotentRecomputation => 1,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`CipherCrashRepetitionBehavior`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> CipherCrashRepetitionBehaviorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CipherDeclarationDomain::CrashRepetition,
            wire_code,
        )
    }
}

impl TryFrom<&str> for CipherCrashRepetitionBehavior {
    type Error = CipherDeclarationError;

    fn try_from(value: &str) -> CipherCrashRepetitionBehaviorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CipherCrashRepetitionBehavior {
    type Error = CipherDeclarationError;

    fn try_from(value: u8) -> CipherCrashRepetitionBehaviorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl CipherDeclarationInvariantViolation {
    /// Complete ordered array of all thirteen closed [`CipherDeclarationInvariantViolation`] variants.
    pub const ALL: [Self; 13] = [
        Self::SuiteCipherMismatch,
        Self::KeyLengthMismatch,
        Self::BlockLengthMismatch,
        Self::MaxBlocksMismatch,
        Self::MaxCounterMismatch,
        Self::MaxAddressableBytesMismatch,
        Self::SliceCeilingOutOfBounds,
        Self::EmptyAcceptedForms,
        Self::AcceptedFormLayoutMismatch,
        Self::InvalidOperationIvCustodyAdmission,
        Self::MissingRequiredCrossSlotRelation,
        Self::MissingRequiredOutputInheritance,
        Self::InconsistentEffectPosture,
    ];

    /// Total canonical lowercase snake-case spelling for this invariant violation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SuiteCipherMismatch => "suite_cipher_mismatch",
            Self::KeyLengthMismatch => "key_length_mismatch",
            Self::BlockLengthMismatch => "block_length_mismatch",
            Self::MaxBlocksMismatch => "max_blocks_mismatch",
            Self::MaxCounterMismatch => "max_counter_mismatch",
            Self::MaxAddressableBytesMismatch => "max_addressable_bytes_mismatch",
            Self::SliceCeilingOutOfBounds => "slice_ceiling_out_of_bounds",
            Self::EmptyAcceptedForms => "empty_accepted_forms",
            Self::AcceptedFormLayoutMismatch => "accepted_form_layout_mismatch",
            Self::InvalidOperationIvCustodyAdmission => "invalid_operation_iv_custody_admission",
            Self::MissingRequiredCrossSlotRelation => "missing_required_cross_slot_relation",
            Self::MissingRequiredOutputInheritance => "missing_required_output_inheritance",
            Self::InconsistentEffectPosture => "inconsistent_effect_posture",
        }
    }

    /// Admits boundary text into its owning [`CipherDeclarationInvariantViolation`] variant.
    pub fn try_from_name(name: &str) -> CipherDeclarationInvariantViolationAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CipherDeclarationDomain::InvariantViolation,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=13_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SuiteCipherMismatch => 1,
            Self::KeyLengthMismatch => 2,
            Self::BlockLengthMismatch => 3,
            Self::MaxBlocksMismatch => 4,
            Self::MaxCounterMismatch => 5,
            Self::MaxAddressableBytesMismatch => 6,
            Self::SliceCeilingOutOfBounds => 7,
            Self::EmptyAcceptedForms => 8,
            Self::AcceptedFormLayoutMismatch => 9,
            Self::InvalidOperationIvCustodyAdmission => 10,
            Self::MissingRequiredCrossSlotRelation => 11,
            Self::MissingRequiredOutputInheritance => 12,
            Self::InconsistentEffectPosture => 13,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`CipherDeclarationInvariantViolation`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> CipherDeclarationInvariantViolationAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CipherDeclarationDomain::InvariantViolation,
            wire_code,
        )
    }
}

impl TryFrom<&str> for CipherDeclarationInvariantViolation {
    type Error = CipherDeclarationError;

    fn try_from(value: &str) -> CipherDeclarationInvariantViolationAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CipherDeclarationInvariantViolation {
    type Error = CipherDeclarationError;

    fn try_from(value: u8) -> CipherDeclarationInvariantViolationAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
