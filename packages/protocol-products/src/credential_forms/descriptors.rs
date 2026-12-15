//! Closed bounded form-descriptor implementations (`*FormDescriptor`) and typed `*View` projection methods for [`super`].

use canonical_codec::field_frame::{
    ByteLengthBounds, FieldDescriptor, FieldFrameSchema, FieldFrameSchemaConstructorParams,
};

use super::admit_by_name;
use super::admit_by_wire_code;
use super::interface::{
    AlgebraicCapabilityChoice, BLS12_381_CREDENTIAL_ABI_BYTES, BLS12_381_EIP2537_G1_BYTES,
    BLS12_381_EIP2537_G2_BYTES, BLS12_381_PARAMETER_SET_ABI_BYTES, BN254_CREDENTIAL_ABI_BYTES,
    BN254_EIP196_G1_BYTES, BN254_EIP197_G2_BYTES, BN254_PARAMETER_SET_ABI_BYTES,
    BONEH_BOYEN_ISSUANCE_SECRET_ABI_BYTES, CredentialForm, CredentialFormsDomain,
    CredentialProductFormDescriptor, CredentialProductFormDescriptorAdmissionReturn,
    FormDescriptorSchemaReturn, IdentityScope, IssuanceSecretFormDescriptor,
    IssuanceSecretFormDescriptorAdmissionReturn, MAX_ALTERNATIVE_D_CREDENTIAL_ABI_BYTES,
    MAX_ALTERNATIVE_D_ISSUANCE_SECRET_ABI_BYTES, MAX_ALTERNATIVE_D_PARAMETER_SET_ABI_BYTES,
    MAX_C12_MP_CREDENTIAL_ABI_BYTES, MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
    MAX_C12_MP_HINT_Z_PUB_BYTES, MAX_C12_MP_ISSUANCE_SECRET_ABI_BYTES, MAX_C12_MP_MATRIX_A_BYTES,
    MAX_C12_MP_PARAMETER_SET_ABI_BYTES, MAX_C12_MP_SYNDROME_U_BYTES, MAX_C12_MP_TRAPDOOR_T0_BYTES,
    MIN_C12_MP_CREDENTIAL_E_REST_BYTES, MIN_C12_MP_HINT_Z_PUB_BYTES, MIN_C12_MP_MATRIX_A_BYTES,
    MIN_C12_MP_SYNDROME_U_BYTES, MIN_C12_MP_TRAPDOOR_T0_BYTES, ParameterSetFormDescriptor,
    ParameterSetFormDescriptorAdmissionReturn,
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

macro_rules! impl_seven_variant_form_descriptor_base {
    ($ty:ident, $domain:expr, $ret:ty, [
        $cat5:literal,
        $bls_a:literal,
        $bls_e:literal,
        $bn_a:literal,
        $bn_e:literal,
        $alt_d:literal,
        $cat3:literal $(,)?
    ]) => {
        impl $ty {
            /// Complete ordered array of all seven closed variants.
            pub const ALL: [Self; 7] = [
                Self::C12MpCat5Asset,
                Self::BonehBoyenBls12_381Asset,
                Self::BonehBoyenBls12_381Entitlement,
                Self::BonehBoyenBn254Asset,
                Self::BonehBoyenBn254Entitlement,
                Self::AlternativeDDualEntitlement,
                Self::C12MpCat3Asset,
            ];

            /// Total canonical lowercase snake-case spelling.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    Self::C12MpCat5Asset => $cat5,
                    Self::BonehBoyenBls12_381Asset => $bls_a,
                    Self::BonehBoyenBls12_381Entitlement => $bls_e,
                    Self::BonehBoyenBn254Asset => $bn_a,
                    Self::BonehBoyenBn254Entitlement => $bn_e,
                    Self::AlternativeDDualEntitlement => $alt_d,
                    Self::C12MpCat3Asset => $cat3,
                }
            }

            /// Admits boundary text into its owning variant.
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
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

            /// Admits a boundary `u8` wire code into its owning variant.
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }

            /// Total mapping from [`CredentialForm`].
            #[must_use]
            pub const fn from_credential_form(credential_form: CredentialForm) -> Self {
                match credential_form {
                    CredentialForm::C12MpCat5Asset => Self::C12MpCat5Asset,
                    CredentialForm::BonehBoyenBls12_381Asset => Self::BonehBoyenBls12_381Asset,
                    CredentialForm::BonehBoyenBls12_381Entitlement => {
                        Self::BonehBoyenBls12_381Entitlement
                    }
                    CredentialForm::BonehBoyenBn254Asset => Self::BonehBoyenBn254Asset,
                    CredentialForm::BonehBoyenBn254Entitlement => Self::BonehBoyenBn254Entitlement,
                    CredentialForm::AlternativeDDualEntitlement => {
                        Self::AlternativeDDualEntitlement
                    }
                    CredentialForm::C12MpCat3Asset => Self::C12MpCat3Asset,
                }
            }

            /// Projects this descriptor's [`CredentialForm`].
            #[must_use]
            pub const fn credential_form(self) -> CredentialForm {
                match self {
                    Self::C12MpCat5Asset => CredentialForm::C12MpCat5Asset,
                    Self::BonehBoyenBls12_381Asset => CredentialForm::BonehBoyenBls12_381Asset,
                    Self::BonehBoyenBls12_381Entitlement => {
                        CredentialForm::BonehBoyenBls12_381Entitlement
                    }
                    Self::BonehBoyenBn254Asset => CredentialForm::BonehBoyenBn254Asset,
                    Self::BonehBoyenBn254Entitlement => CredentialForm::BonehBoyenBn254Entitlement,
                    Self::AlternativeDDualEntitlement => {
                        CredentialForm::AlternativeDDualEntitlement
                    }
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
        }

        impl TryFrom<&str> for $ty {
            type Error = CredentialFormsError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = CredentialFormsError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl_seven_variant_form_descriptor_base!(
    ParameterSetFormDescriptor,
    CredentialFormsDomain::ParameterSetForm,
    ParameterSetFormDescriptorAdmissionReturn,
    [
        "parameter_set_c12_mp_cat5_asset",
        "parameter_set_boneh_boyen_bls12_381_asset",
        "parameter_set_boneh_boyen_bls12_381_entitlement",
        "parameter_set_boneh_boyen_bn254_asset",
        "parameter_set_boneh_boyen_bn254_entitlement",
        "parameter_set_alternative_d_dual_entitlement",
        "parameter_set_c12_mp_cat3_asset",
    ]
);

impl_seven_variant_form_descriptor_base!(
    IssuanceSecretFormDescriptor,
    CredentialFormsDomain::IssuanceSecretForm,
    IssuanceSecretFormDescriptorAdmissionReturn,
    [
        "issuance_secret_c12_mp_cat5_asset",
        "issuance_secret_boneh_boyen_bls12_381_asset",
        "issuance_secret_boneh_boyen_bls12_381_entitlement",
        "issuance_secret_boneh_boyen_bn254_asset",
        "issuance_secret_boneh_boyen_bn254_entitlement",
        "issuance_secret_alternative_d_dual_entitlement",
        "issuance_secret_c12_mp_cat3_asset",
    ]
);

impl_seven_variant_form_descriptor_base!(
    CredentialProductFormDescriptor,
    CredentialFormsDomain::CredentialProductForm,
    CredentialProductFormDescriptorAdmissionReturn,
    [
        "credential_c12_mp_cat5_asset",
        "credential_boneh_boyen_bls12_381_asset",
        "credential_boneh_boyen_bls12_381_entitlement",
        "credential_boneh_boyen_bn254_asset",
        "credential_boneh_boyen_bn254_entitlement",
        "credential_alternative_d_dual_entitlement",
        "credential_c12_mp_cat3_asset",
    ]
);

impl ParameterSetFormDescriptor {
    /// Constructs the validated `32`-byte-word `EvmAbiCodec` [`FieldFrameSchema`] for this parameter-set form.
    pub fn schema(self) -> FormDescriptorSchemaReturn {
        match self {
            Self::C12MpCat5Asset | Self::C12MpCat3Asset => build_schema(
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
                MAX_C12_MP_PARAMETER_SET_ABI_BYTES,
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
                BLS12_381_PARAMETER_SET_ABI_BYTES,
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
                BN254_PARAMETER_SET_ABI_BYTES,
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
                MAX_ALTERNATIVE_D_PARAMETER_SET_ABI_BYTES,
            ),
        }
    }
}

impl IssuanceSecretFormDescriptor {
    /// Constructs the validated `32`-byte-word `EvmAbiCodec` [`FieldFrameSchema`] for this issuance-secret form.
    pub fn schema(self) -> FormDescriptorSchemaReturn {
        match self {
            Self::C12MpCat5Asset | Self::C12MpCat3Asset => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    bounded_bytes_descriptor(
                        MIN_C12_MP_TRAPDOOR_T0_BYTES,
                        MAX_C12_MP_TRAPDOOR_T0_BYTES,
                    ),
                ],
                MAX_C12_MP_ISSUANCE_SECRET_ABI_BYTES,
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
                BONEH_BOYEN_ISSUANCE_SECRET_ABI_BYTES,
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
                MAX_ALTERNATIVE_D_ISSUANCE_SECRET_ABI_BYTES,
            ),
        }
    }
}

impl CredentialProductFormDescriptor {
    /// Constructs the validated `32`-byte-word `EvmAbiCodec` [`FieldFrameSchema`] for this credential form.
    pub fn schema(self) -> FormDescriptorSchemaReturn {
        match self {
            Self::C12MpCat5Asset | Self::C12MpCat3Asset => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    bounded_bytes_descriptor(
                        MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
                        MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
                    ),
                ],
                MAX_C12_MP_CREDENTIAL_ABI_BYTES,
            ),
            Self::BonehBoyenBls12_381Asset | Self::BonehBoyenBls12_381Entitlement => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    fixed_bytes_descriptor(BLS12_381_EIP2537_G1_BYTES),
                    fixed_bytes_descriptor(BLS12_381_EIP2537_G2_BYTES),
                ],
                BLS12_381_CREDENTIAL_ABI_BYTES,
            ),
            Self::BonehBoyenBn254Asset | Self::BonehBoyenBn254Entitlement => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    fixed_bytes_descriptor(BN254_EIP196_G1_BYTES),
                    fixed_bytes_descriptor(BN254_EIP197_G2_BYTES),
                ],
                BN254_CREDENTIAL_ABI_BYTES,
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
                MAX_ALTERNATIVE_D_CREDENTIAL_ABI_BYTES,
            ),
        }
    }
}
