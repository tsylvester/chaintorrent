//! Closed bounded form-descriptor implementations and `FieldFrameSchema` definitions for [`EnvelopePublicKeyFormDescriptor`] and [`EnvelopeSecretKeyFormDescriptor`].

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use canonical_codec::field_frame::{
    ByteLengthBounds, FieldDescriptor, FieldFrameSchema, FieldFrameSchemaConstructorParams,
};

use crate::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES,
};
use crate::key_commitment::ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES;

use super::identifiers::{admit_by_name, admit_by_wire_code};
use super::interface::{
    BLS12_381_PUBLIC_KEY_ABI_BYTES, BN254_PUBLIC_KEY_ABI_BYTES, ELGAMAL_SECRET_KEY_ABI_BYTES,
    EnvelopeAlgebraIdentifier, EnvelopeFormSchemaReturn, EnvelopeFormsDomain,
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyFormDescriptorAdmissionReturn,
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyFormDescriptorAdmissionReturn,
    FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES, FIPS203_ML_KEM_1024_ENCAPSULATION_KEY_BYTES,
    MAX_ALTERNATIVE_D_PUBLIC_KEY_ABI_BYTES, MAX_ALTERNATIVE_D_SECRET_KEY_ABI_BYTES,
    MAX_MLWE_PUBLIC_KEY_ABI_BYTES, MAX_MLWE_PUBLIC_VECTOR_TB_BYTES, MAX_MLWE_SECRET_KEY_ABI_BYTES,
    MAX_MLWE_SECRET_KEY_BYTES, MIN_MLWE_PUBLIC_VECTOR_TB_BYTES, MIN_MLWE_SECRET_KEY_BYTES,
    ML_KEM_1024_P384_PAIRWISE_PUBLIC_KEY_ABI_BYTES, ML_KEM_1024_P384_PAIRWISE_SECRET_KEY_ABI_BYTES,
    ML_KEM_1024_PAIRWISE_PUBLIC_KEY_ABI_BYTES, ML_KEM_1024_PAIRWISE_SECRET_KEY_ABI_BYTES,
    P384_SECRET_SCALAR_BYTES,
};
use super::interface_error::EnvelopeFormsError;

pub(super) fn build_schema(
    descriptors: Vec<FieldDescriptor>,
    max_encoded_bytes: usize,
) -> EnvelopeFormSchemaReturn {
    FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors,
        max_encoded_bytes,
    })
    .map_err(EnvelopeFormsError::CanonicalCodec)
}

pub(super) const fn fixed_bytes_descriptor(exact_bytes: usize) -> FieldDescriptor {
    FieldDescriptor::Bytes(ByteLengthBounds {
        min_bytes: exact_bytes,
        max_bytes: exact_bytes,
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

impl EnvelopePublicKeyFormDescriptor {
    /// Complete ordered array of all seven closed [`EnvelopePublicKeyFormDescriptor`] variants.
    pub const ALL: [Self; 7] = [
        Self::ModuleLweCat5Recipient,
        Self::ElGamalBls12_381Recipient,
        Self::ElGamalBn254Recipient,
        Self::AlternativeDDualRecipient,
        Self::MlKem1024PairwiseEphemeral,
        Self::MlKem1024P384PairwiseEphemeral,
        Self::ModuleLweCat3Recipient,
    ];

    /// Total canonical lowercase snake-case spelling (`"envelope_public_key_*"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ModuleLweCat5Recipient => "envelope_public_key_module_lwe_cat5_recipient",
            Self::ElGamalBls12_381Recipient => "envelope_public_key_elgamal_bls12_381_recipient",
            Self::ElGamalBn254Recipient => "envelope_public_key_elgamal_bn254_recipient",
            Self::AlternativeDDualRecipient => "envelope_public_key_alternative_d_dual_recipient",
            Self::MlKem1024PairwiseEphemeral => {
                "envelope_public_key_ml_kem_1024_pairwise_ephemeral"
            }
            Self::MlKem1024P384PairwiseEphemeral => {
                "envelope_public_key_ml_kem_1024_p384_pairwise_ephemeral"
            }
            Self::ModuleLweCat3Recipient => "envelope_public_key_module_lwe_cat3_recipient",
        }
    }

    /// Admits boundary text into [`EnvelopePublicKeyFormDescriptor`].
    pub fn try_from_name(name: &str) -> EnvelopePublicKeyFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            EnvelopeFormsDomain::EnvelopePublicKeyForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=7_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ModuleLweCat5Recipient => 1,
            Self::ElGamalBls12_381Recipient => 2,
            Self::ElGamalBn254Recipient => 3,
            Self::AlternativeDDualRecipient => 4,
            Self::MlKem1024PairwiseEphemeral => 5,
            Self::MlKem1024P384PairwiseEphemeral => 6,
            Self::ModuleLweCat3Recipient => 7,
        }
    }

    /// Admits a boundary `u8` wire code into [`EnvelopePublicKeyFormDescriptor`].
    pub fn try_from_wire_code(wire_code: u8) -> EnvelopePublicKeyFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            EnvelopeFormsDomain::EnvelopePublicKeyForm,
            wire_code,
        )
    }

    /// Projects the owning [`EnvelopeAlgebraIdentifier`].
    #[must_use]
    pub const fn envelope_algebra(self) -> EnvelopeAlgebraIdentifier {
        match self {
            Self::ModuleLweCat5Recipient => EnvelopeAlgebraIdentifier::ModuleLweCat5,
            Self::ModuleLweCat3Recipient => EnvelopeAlgebraIdentifier::ModuleLweCat3,
            Self::ElGamalBls12_381Recipient => EnvelopeAlgebraIdentifier::ElGamalBls12_381,
            Self::ElGamalBn254Recipient => EnvelopeAlgebraIdentifier::ElGamalBn254,
            Self::AlternativeDDualRecipient => EnvelopeAlgebraIdentifier::DualModuleLweBls12_381,
            Self::MlKem1024PairwiseEphemeral => EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
            Self::MlKem1024P384PairwiseEphemeral => {
                EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise
            }
        }
    }

    /// Maps an [`EnvelopeAlgebraIdentifier`] to its unique [`EnvelopePublicKeyFormDescriptor`].
    #[must_use]
    pub const fn from_algebra(algebra: EnvelopeAlgebraIdentifier) -> Self {
        match algebra {
            EnvelopeAlgebraIdentifier::ModuleLweCat5 => Self::ModuleLweCat5Recipient,
            EnvelopeAlgebraIdentifier::ModuleLweCat3 => Self::ModuleLweCat3Recipient,
            EnvelopeAlgebraIdentifier::ElGamalBls12_381 => Self::ElGamalBls12_381Recipient,
            EnvelopeAlgebraIdentifier::ElGamalBn254 => Self::ElGamalBn254Recipient,
            EnvelopeAlgebraIdentifier::DualModuleLweBls12_381 => Self::AlternativeDDualRecipient,
            EnvelopeAlgebraIdentifier::MlKem1024Pairwise => Self::MlKem1024PairwiseEphemeral,
            EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise => {
                Self::MlKem1024P384PairwiseEphemeral
            }
        }
    }

    /// Returns the validated `FieldFrameSchema` defining this public-key form's `EvmAbiCodec` layout.
    pub fn schema(self) -> EnvelopeFormSchemaReturn {
        match self {
            Self::ModuleLweCat5Recipient | Self::ModuleLweCat3Recipient => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes32,
                    bounded_bytes_descriptor(
                        MIN_MLWE_PUBLIC_VECTOR_TB_BYTES,
                        MAX_MLWE_PUBLIC_VECTOR_TB_BYTES,
                    ),
                ],
                MAX_MLWE_PUBLIC_KEY_ABI_BYTES,
            ),
            Self::ElGamalBls12_381Recipient => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    fixed_bytes_descriptor(BLS12_381_EIP2537_G1_BYTES),
                    fixed_bytes_descriptor(BLS12_381_EIP2537_G2_BYTES),
                ],
                BLS12_381_PUBLIC_KEY_ABI_BYTES,
            ),
            Self::ElGamalBn254Recipient => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    fixed_bytes_descriptor(BN254_EIP196_G1_BYTES),
                    fixed_bytes_descriptor(BN254_EIP197_G2_BYTES),
                ],
                BN254_PUBLIC_KEY_ABI_BYTES,
            ),
            Self::AlternativeDDualRecipient => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes32,
                    bounded_bytes_descriptor(
                        MIN_MLWE_PUBLIC_VECTOR_TB_BYTES,
                        MAX_MLWE_PUBLIC_VECTOR_TB_BYTES,
                    ),
                    fixed_bytes_descriptor(BLS12_381_EIP2537_G1_BYTES),
                    fixed_bytes_descriptor(BLS12_381_EIP2537_G2_BYTES),
                ],
                MAX_ALTERNATIVE_D_PUBLIC_KEY_ABI_BYTES,
            ),
            Self::MlKem1024PairwiseEphemeral => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Bytes64,
                    fixed_bytes_descriptor(FIPS203_ML_KEM_1024_ENCAPSULATION_KEY_BYTES),
                ],
                ML_KEM_1024_PAIRWISE_PUBLIC_KEY_ABI_BYTES,
            ),
            Self::MlKem1024P384PairwiseEphemeral => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Bytes64,
                    fixed_bytes_descriptor(FIPS203_ML_KEM_1024_ENCAPSULATION_KEY_BYTES),
                    fixed_bytes_descriptor(ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES),
                ],
                ML_KEM_1024_P384_PAIRWISE_PUBLIC_KEY_ABI_BYTES,
            ),
        }
    }
}

impl TryFrom<&str> for EnvelopePublicKeyFormDescriptor {
    type Error = EnvelopeFormsError;

    fn try_from(value: &str) -> EnvelopePublicKeyFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for EnvelopePublicKeyFormDescriptor {
    type Error = EnvelopeFormsError;

    fn try_from(value: u8) -> EnvelopePublicKeyFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl EnvelopeSecretKeyFormDescriptor {
    /// Complete ordered array of all seven closed [`EnvelopeSecretKeyFormDescriptor`] variants.
    pub const ALL: [Self; 7] = [
        Self::ModuleLweCat5Recipient,
        Self::ElGamalBls12_381Recipient,
        Self::ElGamalBn254Recipient,
        Self::AlternativeDDualRecipient,
        Self::MlKem1024PairwiseEphemeral,
        Self::MlKem1024P384PairwiseEphemeral,
        Self::ModuleLweCat3Recipient,
    ];

    /// Total canonical lowercase snake-case spelling (`"envelope_secret_key_*"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ModuleLweCat5Recipient => "envelope_secret_key_module_lwe_cat5_recipient",
            Self::ElGamalBls12_381Recipient => "envelope_secret_key_elgamal_bls12_381_recipient",
            Self::ElGamalBn254Recipient => "envelope_secret_key_elgamal_bn254_recipient",
            Self::AlternativeDDualRecipient => "envelope_secret_key_alternative_d_dual_recipient",
            Self::MlKem1024PairwiseEphemeral => {
                "envelope_secret_key_ml_kem_1024_pairwise_ephemeral"
            }
            Self::MlKem1024P384PairwiseEphemeral => {
                "envelope_secret_key_ml_kem_1024_p384_pairwise_ephemeral"
            }
            Self::ModuleLweCat3Recipient => "envelope_secret_key_module_lwe_cat3_recipient",
        }
    }

    /// Admits boundary text into [`EnvelopeSecretKeyFormDescriptor`].
    pub fn try_from_name(name: &str) -> EnvelopeSecretKeyFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            EnvelopeFormsDomain::EnvelopeSecretKeyForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=7_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ModuleLweCat5Recipient => 1,
            Self::ElGamalBls12_381Recipient => 2,
            Self::ElGamalBn254Recipient => 3,
            Self::AlternativeDDualRecipient => 4,
            Self::MlKem1024PairwiseEphemeral => 5,
            Self::MlKem1024P384PairwiseEphemeral => 6,
            Self::ModuleLweCat3Recipient => 7,
        }
    }

    /// Admits a boundary `u8` wire code into [`EnvelopeSecretKeyFormDescriptor`].
    pub fn try_from_wire_code(wire_code: u8) -> EnvelopeSecretKeyFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            EnvelopeFormsDomain::EnvelopeSecretKeyForm,
            wire_code,
        )
    }

    /// Projects the owning [`EnvelopeAlgebraIdentifier`].
    #[must_use]
    pub const fn envelope_algebra(self) -> EnvelopeAlgebraIdentifier {
        match self {
            Self::ModuleLweCat5Recipient => EnvelopeAlgebraIdentifier::ModuleLweCat5,
            Self::ModuleLweCat3Recipient => EnvelopeAlgebraIdentifier::ModuleLweCat3,
            Self::ElGamalBls12_381Recipient => EnvelopeAlgebraIdentifier::ElGamalBls12_381,
            Self::ElGamalBn254Recipient => EnvelopeAlgebraIdentifier::ElGamalBn254,
            Self::AlternativeDDualRecipient => EnvelopeAlgebraIdentifier::DualModuleLweBls12_381,
            Self::MlKem1024PairwiseEphemeral => EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
            Self::MlKem1024P384PairwiseEphemeral => {
                EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise
            }
        }
    }

    /// Maps an [`EnvelopeAlgebraIdentifier`] to its unique [`EnvelopeSecretKeyFormDescriptor`].
    #[must_use]
    pub const fn from_algebra(algebra: EnvelopeAlgebraIdentifier) -> Self {
        match algebra {
            EnvelopeAlgebraIdentifier::ModuleLweCat5 => Self::ModuleLweCat5Recipient,
            EnvelopeAlgebraIdentifier::ModuleLweCat3 => Self::ModuleLweCat3Recipient,
            EnvelopeAlgebraIdentifier::ElGamalBls12_381 => Self::ElGamalBls12_381Recipient,
            EnvelopeAlgebraIdentifier::ElGamalBn254 => Self::ElGamalBn254Recipient,
            EnvelopeAlgebraIdentifier::DualModuleLweBls12_381 => Self::AlternativeDDualRecipient,
            EnvelopeAlgebraIdentifier::MlKem1024Pairwise => Self::MlKem1024PairwiseEphemeral,
            EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise => {
                Self::MlKem1024P384PairwiseEphemeral
            }
        }
    }

    /// Projects the required [`SecretMaterialKind`] (`RecipientEnvelopeSecret` vs `IW-05@v2` `EphemeralPairingSecret`).
    #[must_use]
    pub const fn secret_material_kind(self) -> SecretMaterialKind {
        self.envelope_algebra().secret_key_material_kind()
    }

    /// Projects the [`SecretCustodyClass`] (`CustodyProtected` for recipient forms vs `MemoryOnly` for `Q17g` pairwise forms).
    #[must_use]
    pub const fn custody_class(self) -> SecretCustodyClass {
        self.secret_material_kind().custody_class()
    }

    /// Returns the validated `FieldFrameSchema` defining this secret-key form's `EvmAbiCodec` layout.
    pub fn schema(self) -> EnvelopeFormSchemaReturn {
        match self {
            Self::ModuleLweCat5Recipient | Self::ModuleLweCat3Recipient => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    bounded_bytes_descriptor(MIN_MLWE_SECRET_KEY_BYTES, MAX_MLWE_SECRET_KEY_BYTES),
                ],
                MAX_MLWE_SECRET_KEY_ABI_BYTES,
            ),
            Self::ElGamalBls12_381Recipient | Self::ElGamalBn254Recipient => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                ],
                ELGAMAL_SECRET_KEY_ABI_BYTES,
            ),
            Self::AlternativeDDualRecipient => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    bounded_bytes_descriptor(MIN_MLWE_SECRET_KEY_BYTES, MAX_MLWE_SECRET_KEY_BYTES),
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                ],
                MAX_ALTERNATIVE_D_SECRET_KEY_ABI_BYTES,
            ),
            Self::MlKem1024PairwiseEphemeral => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Bytes64,
                    fixed_bytes_descriptor(FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES),
                ],
                ML_KEM_1024_PAIRWISE_SECRET_KEY_ABI_BYTES,
            ),
            Self::MlKem1024P384PairwiseEphemeral => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Bytes64,
                    fixed_bytes_descriptor(FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES),
                    fixed_bytes_descriptor(P384_SECRET_SCALAR_BYTES),
                ],
                ML_KEM_1024_P384_PAIRWISE_SECRET_KEY_ABI_BYTES,
            ),
        }
    }
}

impl TryFrom<&str> for EnvelopeSecretKeyFormDescriptor {
    type Error = EnvelopeFormsError;

    fn try_from(value: &str) -> EnvelopeSecretKeyFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for EnvelopeSecretKeyFormDescriptor {
    type Error = EnvelopeFormsError;

    fn try_from(value: u8) -> EnvelopeSecretKeyFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
