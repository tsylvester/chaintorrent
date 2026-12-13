//! Closed bounded form-descriptor implementations (`*FormDescriptor`) and typed `*View` projection methods for [`super`].

use canonical_codec::field_frame::{
    ByteLengthBounds, FieldDescriptor, FieldFrameSchema, FieldFrameSchemaConstructorParams,
};

use super::admit_by_name;
use super::admit_by_wire_code;
use super::interface::{
    AlgebraicCapabilityChoice, BLS12_381_CREDENTIAL_ENCODED_BYTES, BLS12_381_EIP2537_G1_BYTES,
    BLS12_381_EIP2537_G2_BYTES, BLS12_381_PARAMETER_SET_ENCODED_BYTES,
    BN254_CREDENTIAL_ENCODED_BYTES, BN254_EIP196_G1_BYTES, BN254_EIP197_G2_BYTES,
    BN254_PARAMETER_SET_ENCODED_BYTES, BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES, CredentialForm,
    CredentialFormsDomain, CredentialProductFormDescriptor,
    CredentialProductFormDescriptorAdmissionReturn, FormDescriptorSchemaReturn, IdentityScope,
    IssuanceSecretFormDescriptor, IssuanceSecretFormDescriptorAdmissionReturn,
    MAX_ALTERNATIVE_D_CREDENTIAL_ENCODED_BYTES, MAX_ALTERNATIVE_D_ISSUANCE_SECRET_ENCODED_BYTES,
    MAX_ALTERNATIVE_D_PARAMETER_SET_ENCODED_BYTES, MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
    MAX_C12_MP_CREDENTIAL_ENCODED_BYTES, MAX_C12_MP_HINT_Z_PUB_BYTES,
    MAX_C12_MP_ISSUANCE_SECRET_ENCODED_BYTES, MAX_C12_MP_MATRIX_A_BYTES,
    MAX_C12_MP_PARAMETER_SET_ENCODED_BYTES, MAX_C12_MP_SYNDROME_U_BYTES,
    MAX_C12_MP_TRAPDOOR_T0_BYTES, MIN_C12_MP_CREDENTIAL_E_REST_BYTES, MIN_C12_MP_HINT_Z_PUB_BYTES,
    MIN_C12_MP_MATRIX_A_BYTES, MIN_C12_MP_SYNDROME_U_BYTES, MIN_C12_MP_TRAPDOOR_T0_BYTES,
    ParameterSetFormDescriptor, ParameterSetFormDescriptorAdmissionReturn,
};
use super::interface_witness_and_error::CredentialFormsError;

pub(super) fn build_schema(
    descriptors: Vec<FieldDescriptor>,
    max_encoded_bytes: usize,
) -> FormDescriptorSchemaReturn {
    FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors,
        max_encoded_bytes,
    })
    .map_err(CredentialFormsError::CanonicalCodec)
}

const fn fixed_bytes_descriptor(width: usize) -> FieldDescriptor {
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

impl ParameterSetFormDescriptor {
    /// Complete ordered array of all six closed [`ParameterSetFormDescriptor`] variants.
    pub const ALL: [Self; 6] = [
        Self::C12MpAsset,
        Self::BonehBoyenBls12_381Asset,
        Self::BonehBoyenBls12_381Entitlement,
        Self::BonehBoyenBn254Asset,
        Self::BonehBoyenBn254Entitlement,
        Self::AlternativeDDualEntitlement,
    ];

    /// Total canonical lowercase snake-case spelling (`"parameter_set_*"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::C12MpAsset => "parameter_set_c12_mp_asset",
            Self::BonehBoyenBls12_381Asset => "parameter_set_boneh_boyen_bls12_381_asset",
            Self::BonehBoyenBls12_381Entitlement => {
                "parameter_set_boneh_boyen_bls12_381_entitlement"
            }
            Self::BonehBoyenBn254Asset => "parameter_set_boneh_boyen_bn254_asset",
            Self::BonehBoyenBn254Entitlement => "parameter_set_boneh_boyen_bn254_entitlement",
            Self::AlternativeDDualEntitlement => "parameter_set_alternative_d_dual_entitlement",
        }
    }

    /// Admits boundary text into its owning [`ParameterSetFormDescriptor`] variant.
    pub fn try_from_name(name: &str) -> ParameterSetFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CredentialFormsDomain::ParameterSetForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=6_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::C12MpAsset => 1,
            Self::BonehBoyenBls12_381Asset => 2,
            Self::BonehBoyenBls12_381Entitlement => 3,
            Self::BonehBoyenBn254Asset => 4,
            Self::BonehBoyenBn254Entitlement => 5,
            Self::AlternativeDDualEntitlement => 6,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`ParameterSetFormDescriptor`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> ParameterSetFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CredentialFormsDomain::ParameterSetForm,
            wire_code,
        )
    }

    /// Total mapping from [`CredentialForm`] onto [`ParameterSetFormDescriptor`].
    #[must_use]
    pub const fn from_credential_form(credential_form: CredentialForm) -> Self {
        match credential_form {
            CredentialForm::C12MpAsset => Self::C12MpAsset,
            CredentialForm::BonehBoyenBls12_381Asset => Self::BonehBoyenBls12_381Asset,
            CredentialForm::BonehBoyenBls12_381Entitlement => Self::BonehBoyenBls12_381Entitlement,
            CredentialForm::BonehBoyenBn254Asset => Self::BonehBoyenBn254Asset,
            CredentialForm::BonehBoyenBn254Entitlement => Self::BonehBoyenBn254Entitlement,
            CredentialForm::AlternativeDDualEntitlement => Self::AlternativeDDualEntitlement,
        }
    }

    /// Projects this descriptor's [`CredentialForm`].
    #[must_use]
    pub const fn credential_form(self) -> CredentialForm {
        match self {
            Self::C12MpAsset => CredentialForm::C12MpAsset,
            Self::BonehBoyenBls12_381Asset => CredentialForm::BonehBoyenBls12_381Asset,
            Self::BonehBoyenBls12_381Entitlement => CredentialForm::BonehBoyenBls12_381Entitlement,
            Self::BonehBoyenBn254Asset => CredentialForm::BonehBoyenBn254Asset,
            Self::BonehBoyenBn254Entitlement => CredentialForm::BonehBoyenBn254Entitlement,
            Self::AlternativeDDualEntitlement => CredentialForm::AlternativeDDualEntitlement,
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

    /// Constructs the validated `32`-byte-word `EvmAbiCodec` [`FieldFrameSchema`] for this parameter-set form.
    pub fn schema(self) -> FormDescriptorSchemaReturn {
        match self {
            Self::C12MpAsset => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    bounded_bytes_descriptor(MIN_C12_MP_MATRIX_A_BYTES, MAX_C12_MP_MATRIX_A_BYTES),
                    bounded_bytes_descriptor(
                        MIN_C12_MP_SYNDROME_U_BYTES,
                        MAX_C12_MP_SYNDROME_U_BYTES,
                    ),
                    bounded_bytes_descriptor(
                        MIN_C12_MP_HINT_Z_PUB_BYTES,
                        MAX_C12_MP_HINT_Z_PUB_BYTES,
                    ),
                ],
                MAX_C12_MP_PARAMETER_SET_ENCODED_BYTES,
            ),
            Self::BonehBoyenBls12_381Asset | Self::BonehBoyenBls12_381Entitlement => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    fixed_bytes_descriptor(BLS12_381_EIP2537_G1_BYTES),
                    fixed_bytes_descriptor(BLS12_381_EIP2537_G1_BYTES),
                    fixed_bytes_descriptor(BLS12_381_EIP2537_G1_BYTES),
                    fixed_bytes_descriptor(BLS12_381_EIP2537_G2_BYTES),
                    fixed_bytes_descriptor(BLS12_381_EIP2537_G2_BYTES),
                ],
                BLS12_381_PARAMETER_SET_ENCODED_BYTES,
            ),
            Self::BonehBoyenBn254Asset | Self::BonehBoyenBn254Entitlement => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    fixed_bytes_descriptor(BN254_EIP196_G1_BYTES),
                    fixed_bytes_descriptor(BN254_EIP196_G1_BYTES),
                    fixed_bytes_descriptor(BN254_EIP196_G1_BYTES),
                    fixed_bytes_descriptor(BN254_EIP197_G2_BYTES),
                    fixed_bytes_descriptor(BN254_EIP197_G2_BYTES),
                ],
                BN254_PARAMETER_SET_ENCODED_BYTES,
            ),
            Self::AlternativeDDualEntitlement => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    bounded_bytes_descriptor(MIN_C12_MP_MATRIX_A_BYTES, MAX_C12_MP_MATRIX_A_BYTES),
                    bounded_bytes_descriptor(
                        MIN_C12_MP_SYNDROME_U_BYTES,
                        MAX_C12_MP_SYNDROME_U_BYTES,
                    ),
                    bounded_bytes_descriptor(
                        MIN_C12_MP_HINT_Z_PUB_BYTES,
                        MAX_C12_MP_HINT_Z_PUB_BYTES,
                    ),
                    fixed_bytes_descriptor(BLS12_381_EIP2537_G1_BYTES),
                    fixed_bytes_descriptor(BLS12_381_EIP2537_G1_BYTES),
                    fixed_bytes_descriptor(BLS12_381_EIP2537_G1_BYTES),
                    fixed_bytes_descriptor(BLS12_381_EIP2537_G2_BYTES),
                    fixed_bytes_descriptor(BLS12_381_EIP2537_G2_BYTES),
                ],
                MAX_ALTERNATIVE_D_PARAMETER_SET_ENCODED_BYTES,
            ),
        }
    }
}

impl TryFrom<&str> for ParameterSetFormDescriptor {
    type Error = CredentialFormsError;

    fn try_from(value: &str) -> ParameterSetFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ParameterSetFormDescriptor {
    type Error = CredentialFormsError;

    fn try_from(value: u8) -> ParameterSetFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl IssuanceSecretFormDescriptor {
    /// Complete ordered array of all six closed [`IssuanceSecretFormDescriptor`] variants.
    pub const ALL: [Self; 6] = [
        Self::C12MpAsset,
        Self::BonehBoyenBls12_381Asset,
        Self::BonehBoyenBls12_381Entitlement,
        Self::BonehBoyenBn254Asset,
        Self::BonehBoyenBn254Entitlement,
        Self::AlternativeDDualEntitlement,
    ];

    /// Total canonical lowercase snake-case spelling (`"issuance_secret_*"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::C12MpAsset => "issuance_secret_c12_mp_asset",
            Self::BonehBoyenBls12_381Asset => "issuance_secret_boneh_boyen_bls12_381_asset",
            Self::BonehBoyenBls12_381Entitlement => {
                "issuance_secret_boneh_boyen_bls12_381_entitlement"
            }
            Self::BonehBoyenBn254Asset => "issuance_secret_boneh_boyen_bn254_asset",
            Self::BonehBoyenBn254Entitlement => "issuance_secret_boneh_boyen_bn254_entitlement",
            Self::AlternativeDDualEntitlement => "issuance_secret_alternative_d_dual_entitlement",
        }
    }

    /// Admits boundary text into its owning [`IssuanceSecretFormDescriptor`] variant.
    pub fn try_from_name(name: &str) -> IssuanceSecretFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CredentialFormsDomain::IssuanceSecretForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=6_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::C12MpAsset => 1,
            Self::BonehBoyenBls12_381Asset => 2,
            Self::BonehBoyenBls12_381Entitlement => 3,
            Self::BonehBoyenBn254Asset => 4,
            Self::BonehBoyenBn254Entitlement => 5,
            Self::AlternativeDDualEntitlement => 6,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`IssuanceSecretFormDescriptor`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> IssuanceSecretFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CredentialFormsDomain::IssuanceSecretForm,
            wire_code,
        )
    }

    /// Total mapping from [`CredentialForm`] onto [`IssuanceSecretFormDescriptor`].
    #[must_use]
    pub const fn from_credential_form(credential_form: CredentialForm) -> Self {
        match credential_form {
            CredentialForm::C12MpAsset => Self::C12MpAsset,
            CredentialForm::BonehBoyenBls12_381Asset => Self::BonehBoyenBls12_381Asset,
            CredentialForm::BonehBoyenBls12_381Entitlement => Self::BonehBoyenBls12_381Entitlement,
            CredentialForm::BonehBoyenBn254Asset => Self::BonehBoyenBn254Asset,
            CredentialForm::BonehBoyenBn254Entitlement => Self::BonehBoyenBn254Entitlement,
            CredentialForm::AlternativeDDualEntitlement => Self::AlternativeDDualEntitlement,
        }
    }

    /// Projects this descriptor's [`CredentialForm`].
    #[must_use]
    pub const fn credential_form(self) -> CredentialForm {
        match self {
            Self::C12MpAsset => CredentialForm::C12MpAsset,
            Self::BonehBoyenBls12_381Asset => CredentialForm::BonehBoyenBls12_381Asset,
            Self::BonehBoyenBls12_381Entitlement => CredentialForm::BonehBoyenBls12_381Entitlement,
            Self::BonehBoyenBn254Asset => CredentialForm::BonehBoyenBn254Asset,
            Self::BonehBoyenBn254Entitlement => CredentialForm::BonehBoyenBn254Entitlement,
            Self::AlternativeDDualEntitlement => CredentialForm::AlternativeDDualEntitlement,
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

    /// Constructs the validated `32`-byte-word `EvmAbiCodec` [`FieldFrameSchema`] for this issuance-secret form.
    pub fn schema(self) -> FormDescriptorSchemaReturn {
        match self {
            Self::C12MpAsset => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    bounded_bytes_descriptor(
                        MIN_C12_MP_TRAPDOOR_T0_BYTES,
                        MAX_C12_MP_TRAPDOOR_T0_BYTES,
                    ),
                ],
                MAX_C12_MP_ISSUANCE_SECRET_ENCODED_BYTES,
            ),
            Self::BonehBoyenBls12_381Asset
            | Self::BonehBoyenBls12_381Entitlement
            | Self::BonehBoyenBn254Asset
            | Self::BonehBoyenBn254Entitlement => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes32,
                ],
                BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES,
            ),
            Self::AlternativeDDualEntitlement => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    bounded_bytes_descriptor(
                        MIN_C12_MP_TRAPDOOR_T0_BYTES,
                        MAX_C12_MP_TRAPDOOR_T0_BYTES,
                    ),
                    FieldDescriptor::Bytes32,
                ],
                MAX_ALTERNATIVE_D_ISSUANCE_SECRET_ENCODED_BYTES,
            ),
        }
    }
}

impl TryFrom<&str> for IssuanceSecretFormDescriptor {
    type Error = CredentialFormsError;

    fn try_from(value: &str) -> IssuanceSecretFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for IssuanceSecretFormDescriptor {
    type Error = CredentialFormsError;

    fn try_from(value: u8) -> IssuanceSecretFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl CredentialProductFormDescriptor {
    /// Complete ordered array of all six closed [`CredentialProductFormDescriptor`] variants.
    pub const ALL: [Self; 6] = [
        Self::C12MpAsset,
        Self::BonehBoyenBls12_381Asset,
        Self::BonehBoyenBls12_381Entitlement,
        Self::BonehBoyenBn254Asset,
        Self::BonehBoyenBn254Entitlement,
        Self::AlternativeDDualEntitlement,
    ];

    /// Total canonical lowercase snake-case spelling (`"credential_*"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::C12MpAsset => "credential_c12_mp_asset",
            Self::BonehBoyenBls12_381Asset => "credential_boneh_boyen_bls12_381_asset",
            Self::BonehBoyenBls12_381Entitlement => "credential_boneh_boyen_bls12_381_entitlement",
            Self::BonehBoyenBn254Asset => "credential_boneh_boyen_bn254_asset",
            Self::BonehBoyenBn254Entitlement => "credential_boneh_boyen_bn254_entitlement",
            Self::AlternativeDDualEntitlement => "credential_alternative_d_dual_entitlement",
        }
    }

    /// Admits boundary text into its owning [`CredentialProductFormDescriptor`] variant.
    pub fn try_from_name(name: &str) -> CredentialProductFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CredentialFormsDomain::CredentialProductForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=6_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::C12MpAsset => 1,
            Self::BonehBoyenBls12_381Asset => 2,
            Self::BonehBoyenBls12_381Entitlement => 3,
            Self::BonehBoyenBn254Asset => 4,
            Self::BonehBoyenBn254Entitlement => 5,
            Self::AlternativeDDualEntitlement => 6,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`CredentialProductFormDescriptor`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> CredentialProductFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            CredentialFormsDomain::CredentialProductForm,
            wire_code,
        )
    }

    /// Total mapping from [`CredentialForm`] onto [`CredentialProductFormDescriptor`].
    #[must_use]
    pub const fn from_credential_form(credential_form: CredentialForm) -> Self {
        match credential_form {
            CredentialForm::C12MpAsset => Self::C12MpAsset,
            CredentialForm::BonehBoyenBls12_381Asset => Self::BonehBoyenBls12_381Asset,
            CredentialForm::BonehBoyenBls12_381Entitlement => Self::BonehBoyenBls12_381Entitlement,
            CredentialForm::BonehBoyenBn254Asset => Self::BonehBoyenBn254Asset,
            CredentialForm::BonehBoyenBn254Entitlement => Self::BonehBoyenBn254Entitlement,
            CredentialForm::AlternativeDDualEntitlement => Self::AlternativeDDualEntitlement,
        }
    }

    /// Projects this descriptor's [`CredentialForm`].
    #[must_use]
    pub const fn credential_form(self) -> CredentialForm {
        match self {
            Self::C12MpAsset => CredentialForm::C12MpAsset,
            Self::BonehBoyenBls12_381Asset => CredentialForm::BonehBoyenBls12_381Asset,
            Self::BonehBoyenBls12_381Entitlement => CredentialForm::BonehBoyenBls12_381Entitlement,
            Self::BonehBoyenBn254Asset => CredentialForm::BonehBoyenBn254Asset,
            Self::BonehBoyenBn254Entitlement => CredentialForm::BonehBoyenBn254Entitlement,
            Self::AlternativeDDualEntitlement => CredentialForm::AlternativeDDualEntitlement,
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

    /// Constructs the validated `32`-byte-word `EvmAbiCodec` [`FieldFrameSchema`] for this credential form.
    pub fn schema(self) -> FormDescriptorSchemaReturn {
        match self {
            Self::C12MpAsset => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    bounded_bytes_descriptor(
                        MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
                        MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
                    ),
                ],
                MAX_C12_MP_CREDENTIAL_ENCODED_BYTES,
            ),
            Self::BonehBoyenBls12_381Asset | Self::BonehBoyenBls12_381Entitlement => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    fixed_bytes_descriptor(BLS12_381_EIP2537_G1_BYTES),
                    fixed_bytes_descriptor(BLS12_381_EIP2537_G2_BYTES),
                ],
                BLS12_381_CREDENTIAL_ENCODED_BYTES,
            ),
            Self::BonehBoyenBn254Asset | Self::BonehBoyenBn254Entitlement => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    fixed_bytes_descriptor(BN254_EIP196_G1_BYTES),
                    fixed_bytes_descriptor(BN254_EIP197_G2_BYTES),
                ],
                BN254_CREDENTIAL_ENCODED_BYTES,
            ),
            Self::AlternativeDDualEntitlement => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    bounded_bytes_descriptor(
                        MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
                        MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
                    ),
                    fixed_bytes_descriptor(BLS12_381_EIP2537_G1_BYTES),
                    fixed_bytes_descriptor(BLS12_381_EIP2537_G2_BYTES),
                ],
                MAX_ALTERNATIVE_D_CREDENTIAL_ENCODED_BYTES,
            ),
        }
    }
}

impl TryFrom<&str> for CredentialProductFormDescriptor {
    type Error = CredentialFormsError;

    fn try_from(value: &str) -> CredentialProductFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CredentialProductFormDescriptor {
    type Error = CredentialFormsError;

    fn try_from(value: u8) -> CredentialProductFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
