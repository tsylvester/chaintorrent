//! Closed identifier `ALL` arrays, canonical snake-case spellings, nonzero wire codes, boundary admissions, and closed projections (`CR-01`).

use protocol_products::compatibility_suite::SuitePayloadCipherIdentifier;

use super::interface::{
    CipherDeclarationDomain, CipherDeclarationDomainAdmissionReturn, CipherDeclarationError,
    CipherEncodingVersion, CipherEncodingVersionAdmissionReturn, CipherIdentifier,
    CipherIdentifierAdmissionReturn, CipherIvCustodyMode, CipherIvCustodyModeAdmissionReturn,
    CipherKeyCustodyMode, CipherKeyCustodyModeAdmissionReturn, CipherMemberDeclaration,
    CipherOperation, CipherOperationAdmissionReturn, CipherSlicePayloadKind,
    CipherSlicePayloadKindAdmissionReturn,
};
use super::interface_products::InternalAdmissionReturn;
use super::member_declaration::canonical_aes_256_ctr_declaration;

/// Admits boundary text `name` against `all` using `name_fn`, failing closed with `UnknownIdentifierName`.
pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: CipherDeclarationDomain,
    name: &str,
) -> InternalAdmissionReturn<T> {
    for &candidate in all {
        if name_fn(candidate) == name {
            return Ok(candidate);
        }
    }
    Err(CipherDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

/// Admits boundary `wire_code` against `all` using `wire_code_fn`, failing closed with `UnknownWireCode`.
pub(super) fn admit_by_wire_code<T: Copy>(
    all: &[T],
    wire_code_fn: fn(T) -> u8,
    domain: CipherDeclarationDomain,
    wire_code: u8,
) -> InternalAdmissionReturn<T> {
    for &candidate in all {
        if wire_code_fn(candidate) == wire_code {
            return Ok(candidate);
        }
    }
    Err(CipherDeclarationError::UnknownWireCode { domain, wire_code })
}

impl CipherDeclarationDomain {
    /// Complete ordered array of all nineteen closed [`CipherDeclarationDomain`] variants.
    pub const ALL: [Self; 19] = [
        Self::Domain,
        Self::EncodingVersion,
        Self::Member,
        Self::Operation,
        Self::IvCustodyMode,
        Self::KeyCustodyMode,
        Self::SlicePayloadKind,
        Self::InputSlot,
        Self::OutputSlot,
        Self::CrossSlotRelation,
        Self::InheritedProperty,
        Self::InnerSelectionPolicy,
        Self::EffectPosture,
        Self::CrashRepetition,
        Self::InvariantViolation,
        Self::IvForm,
        Self::IvSlotForm,
        Self::KeySlotForm,
        Self::SliceForm,
    ];

    /// Total canonical lowercase snake-case spelling for this domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::EncodingVersion => "encoding_version",
            Self::Member => "member",
            Self::Operation => "operation",
            Self::IvCustodyMode => "iv_custody_mode",
            Self::KeyCustodyMode => "key_custody_mode",
            Self::SlicePayloadKind => "slice_payload_kind",
            Self::InputSlot => "input_slot",
            Self::OutputSlot => "output_slot",
            Self::CrossSlotRelation => "cross_slot_relation",
            Self::InheritedProperty => "inherited_property",
            Self::InnerSelectionPolicy => "inner_selection_policy",
            Self::EffectPosture => "effect_posture",
            Self::CrashRepetition => "crash_repetition",
            Self::InvariantViolation => "invariant_violation",
            Self::IvForm => "iv_form",
            Self::IvSlotForm => "iv_slot_form",
            Self::KeySlotForm => "key_slot_form",
            Self::SliceForm => "slice_form",
        }
    }

    /// Admits boundary text into its owning [`CipherDeclarationDomain`] variant.
    pub fn try_from_name(name: &str) -> CipherDeclarationDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=19_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1,
            Self::EncodingVersion => 2,
            Self::Member => 3,
            Self::Operation => 4,
            Self::IvCustodyMode => 5,
            Self::KeyCustodyMode => 6,
            Self::SlicePayloadKind => 7,
            Self::InputSlot => 8,
            Self::OutputSlot => 9,
            Self::CrossSlotRelation => 10,
            Self::InheritedProperty => 11,
            Self::InnerSelectionPolicy => 12,
            Self::EffectPosture => 13,
            Self::CrashRepetition => 14,
            Self::InvariantViolation => 15,
            Self::IvForm => 16,
            Self::IvSlotForm => 17,
            Self::KeySlotForm => 18,
            Self::SliceForm => 19,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`CipherDeclarationDomain`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> CipherDeclarationDomainAdmissionReturn {
        admit_by_wire_code(&Self::ALL, Self::wire_code, Self::Domain, wire_code)
    }
}

impl TryFrom<&str> for CipherDeclarationDomain {
    type Error = CipherDeclarationError;

    fn try_from(value: &str) -> CipherDeclarationDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CipherDeclarationDomain {
    type Error = CipherDeclarationError;

    fn try_from(value: u8) -> CipherDeclarationDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl CipherEncodingVersion {
    /// Complete ordered array of all closed [`CipherEncodingVersion`] variants.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Total canonical lowercase snake-case spelling (`"v1"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Admits boundary text into its owning [`CipherEncodingVersion`] variant.
    pub fn try_from_name(name: &str) -> CipherEncodingVersionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CipherDeclarationDomain::EncodingVersion,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::V1 => 1,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`CipherEncodingVersion`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> CipherEncodingVersionAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CipherDeclarationDomain::EncodingVersion,
            wire_code,
        )
    }
}

impl TryFrom<&str> for CipherEncodingVersion {
    type Error = CipherDeclarationError;

    fn try_from(value: &str) -> CipherEncodingVersionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CipherEncodingVersion {
    type Error = CipherDeclarationError;

    fn try_from(value: u8) -> CipherEncodingVersionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl CipherIdentifier {
    /// Complete ordered array of all closed [`CipherIdentifier`] variants.
    pub const ALL: [Self; 1] = [Self::Aes256Ctr];

    /// Total canonical lowercase snake-case spelling (`"aes_256_ctr"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Aes256Ctr => "aes_256_ctr",
        }
    }

    /// Admits boundary text into its owning [`CipherIdentifier`] variant.
    pub fn try_from_name(name: &str) -> CipherIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CipherDeclarationDomain::Member,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Aes256Ctr => 1,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`CipherIdentifier`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> CipherIdentifierAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CipherDeclarationDomain::Member,
            wire_code,
        )
    }

    /// Projects this member identifier onto its compatibility-suite [`SuitePayloadCipherIdentifier`].
    #[must_use]
    pub const fn suite_payload_cipher(self) -> SuitePayloadCipherIdentifier {
        match self {
            Self::Aes256Ctr => SuitePayloadCipherIdentifier::Aes256Ctr,
        }
    }

    /// Total mapping from [`SuitePayloadCipherIdentifier`] onto [`CipherIdentifier`].
    #[must_use]
    pub const fn from_suite_payload_cipher(suite_cipher: SuitePayloadCipherIdentifier) -> Self {
        match suite_cipher {
            SuitePayloadCipherIdentifier::Aes256Ctr => Self::Aes256Ctr,
        }
    }

    /// Returns the canonical validated static [`CipherMemberDeclaration`] for this member.
    #[must_use]
    pub fn declaration(self) -> CipherMemberDeclaration {
        match self {
            Self::Aes256Ctr => canonical_aes_256_ctr_declaration(),
        }
    }
}

impl TryFrom<&str> for CipherIdentifier {
    type Error = CipherDeclarationError;

    fn try_from(value: &str) -> CipherIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CipherIdentifier {
    type Error = CipherDeclarationError;

    fn try_from(value: u8) -> CipherIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl CipherOperation {
    /// Complete ordered array of both closed [`CipherOperation`] variants.
    pub const ALL: [Self; 2] = [Self::Encrypt, Self::Decrypt];

    /// Total canonical lowercase snake-case spelling (`"encrypt"` or `"decrypt"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Encrypt => "encrypt",
            Self::Decrypt => "decrypt",
        }
    }

    /// Admits boundary text into its owning [`CipherOperation`] variant.
    pub fn try_from_name(name: &str) -> CipherOperationAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CipherDeclarationDomain::Operation,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Encrypt => 1,
            Self::Decrypt => 2,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`CipherOperation`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> CipherOperationAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CipherDeclarationDomain::Operation,
            wire_code,
        )
    }

    /// Projects the required input slice payload kind (`Plaintext` on `Encrypt`; `Ciphertext` on `Decrypt`).
    #[must_use]
    pub const fn input_slice_kind(self) -> CipherSlicePayloadKind {
        match self {
            Self::Encrypt => CipherSlicePayloadKind::Plaintext,
            Self::Decrypt => CipherSlicePayloadKind::Ciphertext,
        }
    }

    /// Projects the emitted output slice payload kind (`Ciphertext` on `Encrypt`; `Plaintext` on `Decrypt`).
    #[must_use]
    pub const fn output_slice_kind(self) -> CipherSlicePayloadKind {
        match self {
            Self::Encrypt => CipherSlicePayloadKind::Ciphertext,
            Self::Decrypt => CipherSlicePayloadKind::Plaintext,
        }
    }

    /// Returns whether `custody_mode` is admitted for this operation (`SingleUseAllocation` refused on `Decrypt`).
    #[must_use]
    pub const fn admits_iv_custody_mode(self, custody_mode: CipherIvCustodyMode) -> bool {
        match (self, custody_mode) {
            (
                Self::Encrypt,
                CipherIvCustodyMode::MultiUseDeployment | CipherIvCustodyMode::SingleUseAllocation,
            )
            | (Self::Decrypt, CipherIvCustodyMode::MultiUseDeployment) => true,
            (Self::Decrypt, CipherIvCustodyMode::SingleUseAllocation) => false,
        }
    }
}

impl TryFrom<&str> for CipherOperation {
    type Error = CipherDeclarationError;

    fn try_from(value: &str) -> CipherOperationAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CipherOperation {
    type Error = CipherDeclarationError;

    fn try_from(value: u8) -> CipherOperationAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl CipherIvCustodyMode {
    /// Complete ordered array of both closed [`CipherIvCustodyMode`] variants.
    pub const ALL: [Self; 2] = [Self::MultiUseDeployment, Self::SingleUseAllocation];

    /// Total canonical lowercase snake-case spelling (`"multi_use_deployment"` or `"single_use_allocation"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MultiUseDeployment => "multi_use_deployment",
            Self::SingleUseAllocation => "single_use_allocation",
        }
    }

    /// Admits boundary text into its owning [`CipherIvCustodyMode`] variant.
    pub fn try_from_name(name: &str) -> CipherIvCustodyModeAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CipherDeclarationDomain::IvCustodyMode,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::MultiUseDeployment => 1,
            Self::SingleUseAllocation => 2,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`CipherIvCustodyMode`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> CipherIvCustodyModeAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CipherDeclarationDomain::IvCustodyMode,
            wire_code,
        )
    }

    /// Returns `true` when this custody mode requires move-only [`super::SingleUseCipherIvProduct`] custody.
    #[must_use]
    pub const fn is_single_use(self) -> bool {
        match self {
            Self::MultiUseDeployment => false,
            Self::SingleUseAllocation => true,
        }
    }

    /// Returns whether this IV custody mode is admitted under `operation`.
    #[must_use]
    pub const fn is_admitted_for_operation(self, operation: CipherOperation) -> bool {
        operation.admits_iv_custody_mode(self)
    }
}

impl TryFrom<&str> for CipherIvCustodyMode {
    type Error = CipherDeclarationError;

    fn try_from(value: &str) -> CipherIvCustodyModeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CipherIvCustodyMode {
    type Error = CipherDeclarationError;

    fn try_from(value: u8) -> CipherIvCustodyModeAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl CipherKeyCustodyMode {
    /// Complete ordered array of both closed [`CipherKeyCustodyMode`] variants.
    pub const ALL: [Self; 2] = [Self::MultiUseInMemory, Self::SingleUseMoveOnly];

    /// Total canonical lowercase snake-case spelling (`"multi_use_in_memory"` or `"single_use_move_only"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MultiUseInMemory => "multi_use_in_memory",
            Self::SingleUseMoveOnly => "single_use_move_only",
        }
    }

    /// Admits boundary text into its owning [`CipherKeyCustodyMode`] variant.
    pub fn try_from_name(name: &str) -> CipherKeyCustodyModeAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CipherDeclarationDomain::KeyCustodyMode,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::MultiUseInMemory => 1,
            Self::SingleUseMoveOnly => 2,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`CipherKeyCustodyMode`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> CipherKeyCustodyModeAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CipherDeclarationDomain::KeyCustodyMode,
            wire_code,
        )
    }

    /// Returns `true` when this custody mode requires move-only `SingleUsePieceGroupKeyProduct` custody.
    #[must_use]
    pub const fn is_single_use(self) -> bool {
        match self {
            Self::MultiUseInMemory => false,
            Self::SingleUseMoveOnly => true,
        }
    }
}

impl TryFrom<&str> for CipherKeyCustodyMode {
    type Error = CipherDeclarationError;

    fn try_from(value: &str) -> CipherKeyCustodyModeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CipherKeyCustodyMode {
    type Error = CipherDeclarationError;

    fn try_from(value: u8) -> CipherKeyCustodyModeAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl CipherSlicePayloadKind {
    /// Complete ordered array of both closed [`CipherSlicePayloadKind`] variants.
    pub const ALL: [Self; 2] = [Self::Plaintext, Self::Ciphertext];

    /// Total canonical lowercase snake-case spelling (`"plaintext"` or `"ciphertext"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Plaintext => "plaintext",
            Self::Ciphertext => "ciphertext",
        }
    }

    /// Admits boundary text into its owning [`CipherSlicePayloadKind`] variant.
    pub fn try_from_name(name: &str) -> CipherSlicePayloadKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CipherDeclarationDomain::SlicePayloadKind,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Plaintext => 1,
            Self::Ciphertext => 2,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`CipherSlicePayloadKind`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> CipherSlicePayloadKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CipherDeclarationDomain::SlicePayloadKind,
            wire_code,
        )
    }
}

impl TryFrom<&str> for CipherSlicePayloadKind {
    type Error = CipherDeclarationError;

    fn try_from(value: &str) -> CipherSlicePayloadKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CipherSlicePayloadKind {
    type Error = CipherDeclarationError;

    fn try_from(value: u8) -> CipherSlicePayloadKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
