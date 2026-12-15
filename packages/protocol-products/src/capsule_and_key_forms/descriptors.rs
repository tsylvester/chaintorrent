//! Closed bounded form-descriptor implementations for `CapsuleFormDescriptor`, `EncapsulatedKeyFormDescriptor`, and `PieceGroupKeyFormDescriptor`.

use canonical_codec::field_frame::{
    ByteLengthBounds, FieldDescriptor, FieldFrameSchema, FieldFrameSchemaConstructorParams,
};

use crate::credential_forms::{
    AlgebraicCapabilityChoice, BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES,
    BN254_EIP196_G1_BYTES, BN254_EIP197_G2_BYTES, CredentialForm, IdentityScope,
};
use crate::piece_geometry::CounterLayout;

use super::identifiers::{admit_by_name, admit_by_wire_code};
use super::interface::{
    AES_256_PIECE_GROUP_KEY_BYTES, ALTERNATIVE_D_ENCAPSULATED_KEY_BYTES,
    BLS12_381_CAPSULE_ABI_BYTES, BLS12_381_ENCAPSULATED_KEY_ABI_BYTES,
    BLS12_381_GT_ENCAPSULATED_KEY_BYTES, BN254_CAPSULE_ABI_BYTES, BN254_ENCAPSULATED_KEY_ABI_BYTES,
    BN254_GT_ENCAPSULATED_KEY_BYTES, BYTES64_ENCAPSULATED_KEY_ABI_BYTES,
    C12_MP_ENCAPSULATED_KEY_BYTES, CapsuleAndKeyFormsDomain, CapsuleFormDescriptor,
    CapsuleFormDescriptorAdmissionReturn, EncapsulatedKeyFormDescriptor,
    EncapsulatedKeyFormDescriptorAdmissionReturn, FormDescriptorSchemaReturn,
    MAX_ALTERNATIVE_D_CAPSULE_ABI_BYTES, MAX_C12_MP_CAPSULE_ABI_BYTES,
    MAX_C12_MP_CAPSULE_C_A_BYTES, MAX_C12_MP_CAPSULE_C_U_BYTES, MIN_C12_MP_CAPSULE_C_A_BYTES,
    MIN_C12_MP_CAPSULE_C_U_BYTES, PIECE_GROUP_KEY_ABI_BYTES, PieceGroupKeyFormDescriptor,
    PieceGroupKeyFormDescriptorAdmissionReturn,
};
use super::interface_error::CapsuleAndKeyFormsError;

pub(super) fn build_schema(
    descriptors: Vec<FieldDescriptor>,
    max_encoded_bytes: usize,
) -> FormDescriptorSchemaReturn {
    FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors,
        max_encoded_bytes,
    })
    .map_err(CapsuleAndKeyFormsError::CanonicalCodec)
}

pub(super) const fn fixed_bytes_descriptor(width: usize) -> FieldDescriptor {
    FieldDescriptor::Bytes(ByteLengthBounds {
        min_bytes: width,
        max_bytes: width,
    })
}

pub(super) const fn bounded_bytes_descriptor(
    min_bytes: usize,
    max_bytes: usize,
) -> FieldDescriptor {
    FieldDescriptor::Bytes(ByteLengthBounds {
        min_bytes,
        max_bytes,
    })
}

pub(super) fn capsule_material_descriptors(form: CapsuleFormDescriptor) -> Vec<FieldDescriptor> {
    match form {
        CapsuleFormDescriptor::C12MpCat5Asset | CapsuleFormDescriptor::C12MpCat3Asset => vec![
            bounded_bytes_descriptor(MIN_C12_MP_CAPSULE_C_A_BYTES, MAX_C12_MP_CAPSULE_C_A_BYTES),
            bounded_bytes_descriptor(MIN_C12_MP_CAPSULE_C_U_BYTES, MAX_C12_MP_CAPSULE_C_U_BYTES),
        ],
        CapsuleFormDescriptor::BonehBoyenBls12_381Asset
        | CapsuleFormDescriptor::BonehBoyenBls12_381Entitlement => vec![
            fixed_bytes_descriptor(BLS12_381_EIP2537_G2_BYTES),
            fixed_bytes_descriptor(BLS12_381_EIP2537_G1_BYTES),
            fixed_bytes_descriptor(BLS12_381_EIP2537_G1_BYTES),
        ],
        CapsuleFormDescriptor::BonehBoyenBn254Asset
        | CapsuleFormDescriptor::BonehBoyenBn254Entitlement => vec![
            fixed_bytes_descriptor(BN254_EIP197_G2_BYTES),
            fixed_bytes_descriptor(BN254_EIP196_G1_BYTES),
            fixed_bytes_descriptor(BN254_EIP196_G1_BYTES),
        ],
        CapsuleFormDescriptor::AlternativeDDualEntitlement => vec![
            bounded_bytes_descriptor(MIN_C12_MP_CAPSULE_C_A_BYTES, MAX_C12_MP_CAPSULE_C_A_BYTES),
            bounded_bytes_descriptor(MIN_C12_MP_CAPSULE_C_U_BYTES, MAX_C12_MP_CAPSULE_C_U_BYTES),
            fixed_bytes_descriptor(BLS12_381_EIP2537_G2_BYTES),
            fixed_bytes_descriptor(BLS12_381_EIP2537_G1_BYTES),
            fixed_bytes_descriptor(BLS12_381_EIP2537_G1_BYTES),
        ],
    }
}

impl CapsuleFormDescriptor {
    /// Complete ordered array of all seven closed [`CapsuleFormDescriptor`] variants.
    pub const ALL: [Self; 7] = [
        Self::C12MpCat5Asset,
        Self::BonehBoyenBls12_381Asset,
        Self::BonehBoyenBls12_381Entitlement,
        Self::BonehBoyenBn254Asset,
        Self::BonehBoyenBn254Entitlement,
        Self::AlternativeDDualEntitlement,
        Self::C12MpCat3Asset,
    ];

    /// Total canonical lowercase snake-case spelling (`"capsule_*"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::C12MpCat5Asset => "capsule_c12_mp_cat5_asset",
            Self::BonehBoyenBls12_381Asset => "capsule_boneh_boyen_bls12_381_asset",
            Self::BonehBoyenBls12_381Entitlement => "capsule_boneh_boyen_bls12_381_entitlement",
            Self::BonehBoyenBn254Asset => "capsule_boneh_boyen_bn254_asset",
            Self::BonehBoyenBn254Entitlement => "capsule_boneh_boyen_bn254_entitlement",
            Self::AlternativeDDualEntitlement => "capsule_alternative_d_dual_entitlement",
            Self::C12MpCat3Asset => "capsule_c12_mp_cat3_asset",
        }
    }

    /// Admits boundary text into its owning [`CapsuleFormDescriptor`] variant.
    pub fn try_from_name(name: &str) -> CapsuleFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CapsuleAndKeyFormsDomain::CapsuleForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=7_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::C12MpCat5Asset => 1,
            Self::BonehBoyenBls12_381Asset => 2,
            Self::BonehBoyenBls12_381Entitlement => 3,
            Self::BonehBoyenBn254Asset => 4,
            Self::BonehBoyenBn254Entitlement => 5,
            Self::AlternativeDDualEntitlement => 6,
            Self::C12MpCat3Asset => 7,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`CapsuleFormDescriptor`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> CapsuleFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CapsuleAndKeyFormsDomain::CapsuleForm,
            wire_code,
        )
    }

    /// Total mapping from [`CredentialForm`] onto [`CapsuleFormDescriptor`].
    #[must_use]
    pub const fn from_credential_form(credential_form: CredentialForm) -> Self {
        match credential_form {
            CredentialForm::C12MpCat5Asset => Self::C12MpCat5Asset,
            CredentialForm::BonehBoyenBls12_381Asset => Self::BonehBoyenBls12_381Asset,
            CredentialForm::BonehBoyenBls12_381Entitlement => Self::BonehBoyenBls12_381Entitlement,
            CredentialForm::BonehBoyenBn254Asset => Self::BonehBoyenBn254Asset,
            CredentialForm::BonehBoyenBn254Entitlement => Self::BonehBoyenBn254Entitlement,
            CredentialForm::AlternativeDDualEntitlement => Self::AlternativeDDualEntitlement,
            CredentialForm::C12MpCat3Asset => Self::C12MpCat3Asset,
        }
    }

    /// Projects this descriptor's [`CredentialForm`].
    #[must_use]
    pub const fn credential_form(self) -> CredentialForm {
        match self {
            Self::C12MpCat5Asset => CredentialForm::C12MpCat5Asset,
            Self::BonehBoyenBls12_381Asset => CredentialForm::BonehBoyenBls12_381Asset,
            Self::BonehBoyenBls12_381Entitlement => CredentialForm::BonehBoyenBls12_381Entitlement,
            Self::BonehBoyenBn254Asset => CredentialForm::BonehBoyenBn254Asset,
            Self::BonehBoyenBn254Entitlement => CredentialForm::BonehBoyenBn254Entitlement,
            Self::AlternativeDDualEntitlement => CredentialForm::AlternativeDDualEntitlement,
            Self::C12MpCat3Asset => CredentialForm::C12MpCat3Asset,
        }
    }

    /// Projects this descriptor's [`AlgebraicCapabilityChoice`].
    #[must_use]
    pub const fn capability_choice(self) -> AlgebraicCapabilityChoice {
        self.credential_form().capability_choice()
    }

    /// Projects this descriptor's [`IdentityScope`].
    #[must_use]
    pub const fn identity_scope(self) -> IdentityScope {
        self.credential_form().identity_scope()
    }

    /// Constructs the validated `32`-byte-word `EvmAbiCodec` [`FieldFrameSchema`] for this capsule form.
    pub fn schema(self) -> FormDescriptorSchemaReturn {
        let mut descriptors = vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes64,
        ];
        descriptors.extend(capsule_material_descriptors(self));
        let max_encoded_bytes = match self {
            Self::C12MpCat5Asset | Self::C12MpCat3Asset => MAX_C12_MP_CAPSULE_ABI_BYTES,
            Self::BonehBoyenBls12_381Asset | Self::BonehBoyenBls12_381Entitlement => {
                BLS12_381_CAPSULE_ABI_BYTES
            }
            Self::BonehBoyenBn254Asset | Self::BonehBoyenBn254Entitlement => {
                BN254_CAPSULE_ABI_BYTES
            }
            Self::AlternativeDDualEntitlement => MAX_ALTERNATIVE_D_CAPSULE_ABI_BYTES,
        };
        build_schema(descriptors, max_encoded_bytes)
    }
}

impl TryFrom<&str> for CapsuleFormDescriptor {
    type Error = CapsuleAndKeyFormsError;

    fn try_from(value: &str) -> CapsuleFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CapsuleFormDescriptor {
    type Error = CapsuleAndKeyFormsError;

    fn try_from(value: u8) -> CapsuleFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl EncapsulatedKeyFormDescriptor {
    /// Complete ordered array of all seven closed [`EncapsulatedKeyFormDescriptor`] variants.
    pub const ALL: [Self; 7] = [
        Self::C12MpCat5Asset,
        Self::BonehBoyenBls12_381Asset,
        Self::BonehBoyenBls12_381Entitlement,
        Self::BonehBoyenBn254Asset,
        Self::BonehBoyenBn254Entitlement,
        Self::AlternativeDDualEntitlement,
        Self::C12MpCat3Asset,
    ];

    /// Total canonical lowercase snake-case spelling (`"encapsulated_key_*"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::C12MpCat5Asset => "encapsulated_key_c12_mp_cat5_asset",
            Self::BonehBoyenBls12_381Asset => "encapsulated_key_boneh_boyen_bls12_381_asset",
            Self::BonehBoyenBls12_381Entitlement => {
                "encapsulated_key_boneh_boyen_bls12_381_entitlement"
            }
            Self::BonehBoyenBn254Asset => "encapsulated_key_boneh_boyen_bn254_asset",
            Self::BonehBoyenBn254Entitlement => "encapsulated_key_boneh_boyen_bn254_entitlement",
            Self::AlternativeDDualEntitlement => "encapsulated_key_alternative_d_dual_entitlement",
            Self::C12MpCat3Asset => "encapsulated_key_c12_mp_cat3_asset",
        }
    }

    /// Admits boundary text into its owning [`EncapsulatedKeyFormDescriptor`] variant.
    pub fn try_from_name(name: &str) -> EncapsulatedKeyFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CapsuleAndKeyFormsDomain::EncapsulatedKeyForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=7_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::C12MpCat5Asset => 1,
            Self::BonehBoyenBls12_381Asset => 2,
            Self::BonehBoyenBls12_381Entitlement => 3,
            Self::BonehBoyenBn254Asset => 4,
            Self::BonehBoyenBn254Entitlement => 5,
            Self::AlternativeDDualEntitlement => 6,
            Self::C12MpCat3Asset => 7,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`EncapsulatedKeyFormDescriptor`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> EncapsulatedKeyFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CapsuleAndKeyFormsDomain::EncapsulatedKeyForm,
            wire_code,
        )
    }

    /// Total mapping from [`CredentialForm`] onto [`EncapsulatedKeyFormDescriptor`].
    #[must_use]
    pub const fn from_credential_form(credential_form: CredentialForm) -> Self {
        match credential_form {
            CredentialForm::C12MpCat5Asset => Self::C12MpCat5Asset,
            CredentialForm::BonehBoyenBls12_381Asset => Self::BonehBoyenBls12_381Asset,
            CredentialForm::BonehBoyenBls12_381Entitlement => Self::BonehBoyenBls12_381Entitlement,
            CredentialForm::BonehBoyenBn254Asset => Self::BonehBoyenBn254Asset,
            CredentialForm::BonehBoyenBn254Entitlement => Self::BonehBoyenBn254Entitlement,
            CredentialForm::AlternativeDDualEntitlement => Self::AlternativeDDualEntitlement,
            CredentialForm::C12MpCat3Asset => Self::C12MpCat3Asset,
        }
    }

    /// Projects this descriptor's [`CredentialForm`].
    #[must_use]
    pub const fn credential_form(self) -> CredentialForm {
        match self {
            Self::C12MpCat5Asset => CredentialForm::C12MpCat5Asset,
            Self::BonehBoyenBls12_381Asset => CredentialForm::BonehBoyenBls12_381Asset,
            Self::BonehBoyenBls12_381Entitlement => CredentialForm::BonehBoyenBls12_381Entitlement,
            Self::BonehBoyenBn254Asset => CredentialForm::BonehBoyenBn254Asset,
            Self::BonehBoyenBn254Entitlement => CredentialForm::BonehBoyenBn254Entitlement,
            Self::AlternativeDDualEntitlement => CredentialForm::AlternativeDDualEntitlement,
            Self::C12MpCat3Asset => CredentialForm::C12MpCat3Asset,
        }
    }

    /// Projects this descriptor's [`AlgebraicCapabilityChoice`].
    #[must_use]
    pub const fn capability_choice(self) -> AlgebraicCapabilityChoice {
        self.credential_form().capability_choice()
    }

    /// Projects this descriptor's [`IdentityScope`].
    #[must_use]
    pub const fn identity_scope(self) -> IdentityScope {
        self.credential_form().identity_scope()
    }

    /// Exact encapsulated-key byte width (`64`, `576`, or `384`) required by this form.
    #[must_use]
    pub const fn key_byte_length(self) -> usize {
        match self {
            Self::C12MpCat5Asset | Self::C12MpCat3Asset => C12_MP_ENCAPSULATED_KEY_BYTES,
            Self::BonehBoyenBls12_381Asset | Self::BonehBoyenBls12_381Entitlement => {
                BLS12_381_GT_ENCAPSULATED_KEY_BYTES
            }
            Self::BonehBoyenBn254Asset | Self::BonehBoyenBn254Entitlement => {
                BN254_GT_ENCAPSULATED_KEY_BYTES
            }
            Self::AlternativeDDualEntitlement => ALTERNATIVE_D_ENCAPSULATED_KEY_BYTES,
        }
    }

    /// Constructs the validated `32`-byte-word `EvmAbiCodec` [`FieldFrameSchema`] for this encapsulated-key form.
    pub fn schema(self) -> FormDescriptorSchemaReturn {
        match self {
            Self::C12MpCat5Asset | Self::C12MpCat3Asset | Self::AlternativeDDualEntitlement => {
                build_schema(
                    vec![
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                    ],
                    BYTES64_ENCAPSULATED_KEY_ABI_BYTES,
                )
            }
            Self::BonehBoyenBls12_381Asset | Self::BonehBoyenBls12_381Entitlement => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    fixed_bytes_descriptor(BLS12_381_GT_ENCAPSULATED_KEY_BYTES),
                ],
                BLS12_381_ENCAPSULATED_KEY_ABI_BYTES,
            ),
            Self::BonehBoyenBn254Asset | Self::BonehBoyenBn254Entitlement => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    fixed_bytes_descriptor(BN254_GT_ENCAPSULATED_KEY_BYTES),
                ],
                BN254_ENCAPSULATED_KEY_ABI_BYTES,
            ),
        }
    }
}

impl TryFrom<&str> for EncapsulatedKeyFormDescriptor {
    type Error = CapsuleAndKeyFormsError;

    fn try_from(value: &str) -> EncapsulatedKeyFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for EncapsulatedKeyFormDescriptor {
    type Error = CapsuleAndKeyFormsError;

    fn try_from(value: u8) -> EncapsulatedKeyFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PieceGroupKeyFormDescriptor {
    /// Complete ordered array of both closed [`PieceGroupKeyFormDescriptor`] variants.
    pub const ALL: [Self; 2] = [Self::SixtyFourIvSixtyFour, Self::NinetySixIvThirtyTwo];

    /// Total canonical lowercase snake-case spelling (`"piece_group_key_*"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SixtyFourIvSixtyFour => "piece_group_key_aes256_ctr_64_iv_64_block",
            Self::NinetySixIvThirtyTwo => "piece_group_key_aes256_ctr_96_iv_32_block",
        }
    }

    /// Admits boundary text into its owning [`PieceGroupKeyFormDescriptor`] variant.
    pub fn try_from_name(name: &str) -> PieceGroupKeyFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CapsuleAndKeyFormsDomain::PieceGroupKeyForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SixtyFourIvSixtyFour => 1,
            Self::NinetySixIvThirtyTwo => 2,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`PieceGroupKeyFormDescriptor`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> PieceGroupKeyFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CapsuleAndKeyFormsDomain::PieceGroupKeyForm,
            wire_code,
        )
    }

    /// Total mapping from [`CounterLayout`] onto [`PieceGroupKeyFormDescriptor`].
    #[must_use]
    pub const fn from_counter_layout(counter_layout: CounterLayout) -> Self {
        match counter_layout {
            CounterLayout::SixtyFourIvSixtyFour => Self::SixtyFourIvSixtyFour,
            CounterLayout::NinetySixIvThirtyTwo => Self::NinetySixIvThirtyTwo,
        }
    }

    /// Projects this descriptor's [`CounterLayout`].
    #[must_use]
    pub const fn counter_layout(self) -> CounterLayout {
        match self {
            Self::SixtyFourIvSixtyFour => CounterLayout::SixtyFourIvSixtyFour,
            Self::NinetySixIvThirtyTwo => CounterLayout::NinetySixIvThirtyTwo,
        }
    }

    /// Exact symmetric piece-group key byte width ([`AES_256_PIECE_GROUP_KEY_BYTES`] = `32`).
    #[must_use]
    pub const fn key_byte_length(self) -> usize {
        match self {
            Self::SixtyFourIvSixtyFour | Self::NinetySixIvThirtyTwo => {
                AES_256_PIECE_GROUP_KEY_BYTES
            }
        }
    }

    /// Constructs the validated `32`-byte-word `EvmAbiCodec` [`FieldFrameSchema`] for this piece-group key form.
    pub fn schema(self) -> FormDescriptorSchemaReturn {
        build_schema(
            vec![
                FieldDescriptor::Uint8,
                FieldDescriptor::Bytes64,
                FieldDescriptor::Uint64,
                FieldDescriptor::Bytes32,
            ],
            PIECE_GROUP_KEY_ABI_BYTES,
        )
    }
}

impl TryFrom<&str> for PieceGroupKeyFormDescriptor {
    type Error = CapsuleAndKeyFormsError;

    fn try_from(value: &str) -> PieceGroupKeyFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PieceGroupKeyFormDescriptor {
    type Error = CapsuleAndKeyFormsError;

    fn try_from(value: u8) -> PieceGroupKeyFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
