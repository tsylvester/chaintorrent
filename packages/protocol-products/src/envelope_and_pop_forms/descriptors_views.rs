//! Closed bounded [`PopStatementFormDescriptor`] implementation, `FieldFrameSchema` definitions, and typed `*View` descriptor, algebra, and scope projections for [`super`].

use canonical_codec::field_frame::FieldDescriptor;

use crate::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES, CredentialForm, IdentityScope,
};
use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES};
use crate::key_commitment::ML_DSA_87_SIGNATURE_BYTES;

use super::descriptors::{bounded_bytes_descriptor, build_schema, fixed_bytes_descriptor};
use super::identifiers::{admit_by_name, admit_by_wire_code};
use super::interface::{
    BLS12_381_SCHNORR_POP_STATEMENT_ABI_BYTES, BN254_SCHNORR_POP_STATEMENT_ABI_BYTES,
    EnvelopeAlgebraIdentifier, EnvelopeFormSchemaReturn, EnvelopeFormsDomain,
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, MAX_ALTERNATIVE_D_DUAL_POP_STATEMENT_ABI_BYTES,
    MAX_MLWE_T1_POP_PROOF_BYTES, MAX_MLWE_T1_POP_STATEMENT_ABI_BYTES, MIN_MLWE_T1_POP_PROOF_BYTES,
    PAIRWISE_DEVICE_BINDING_POP_ABI_BYTES, PopStatementFormDescriptor,
    PopStatementFormDescriptorAdmissionReturn, WrapCoinsFormDescriptor,
};
use super::interface_envelope_and_error::{EnvelopeView, WrapCoinsView};
use super::interface_error::EnvelopeFormsError;
use super::interface_keys_and_pop::{
    EnvelopePublicKeyView, EnvelopeSecretKeyView, PopStatementView,
};

fn registration_pop_header_descriptors() -> Vec<FieldDescriptor> {
    vec![
        FieldDescriptor::Uint8,
        FieldDescriptor::Bytes64,
        FieldDescriptor::Uint8,
        bounded_bytes_descriptor(EVM_PRINCIPAL_ID_BYTES, BYTES64_IDENTIFIER_BYTES),
        FieldDescriptor::Uint8,
        FieldDescriptor::Uint16,
        FieldDescriptor::Bytes64,
        FieldDescriptor::Bytes64,
    ]
}

impl PopStatementFormDescriptor {
    /// Complete ordered array of all seven closed [`PopStatementFormDescriptor`] variants.
    pub const ALL: [Self; 7] = [
        Self::MlweCat5T1ShortKeyPop,
        Self::SchnorrBls12_381Pop,
        Self::SchnorrBn254Pop,
        Self::AlternativeDDualPop,
        Self::MlKem1024PairwiseDeviceBinding,
        Self::MlKem1024P384PairwiseDeviceBinding,
        Self::MlweCat3T1ShortKeyPop,
    ];

    /// Total canonical lowercase snake-case spelling (`"pop_statement_*"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlweCat5T1ShortKeyPop => "pop_statement_mlwe_cat5_t1_short_key_pop",
            Self::SchnorrBls12_381Pop => "pop_statement_schnorr_bls12_381_pop",
            Self::SchnorrBn254Pop => "pop_statement_schnorr_bn254_pop",
            Self::AlternativeDDualPop => "pop_statement_alternative_d_dual_pop",
            Self::MlKem1024PairwiseDeviceBinding => {
                "pop_statement_ml_kem_1024_pairwise_device_binding"
            }
            Self::MlKem1024P384PairwiseDeviceBinding => {
                "pop_statement_ml_kem_1024_p384_pairwise_device_binding"
            }
            Self::MlweCat3T1ShortKeyPop => "pop_statement_mlwe_cat3_t1_short_key_pop",
        }
    }

    /// Admits boundary text into [`PopStatementFormDescriptor`].
    pub fn try_from_name(name: &str) -> PopStatementFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            EnvelopeFormsDomain::PopStatementForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=7_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::MlweCat5T1ShortKeyPop => 1,
            Self::SchnorrBls12_381Pop => 2,
            Self::SchnorrBn254Pop => 3,
            Self::AlternativeDDualPop => 4,
            Self::MlKem1024PairwiseDeviceBinding => 5,
            Self::MlKem1024P384PairwiseDeviceBinding => 6,
            Self::MlweCat3T1ShortKeyPop => 7,
        }
    }

    /// Admits a boundary `u8` wire code into [`PopStatementFormDescriptor`].
    pub fn try_from_wire_code(wire_code: u8) -> PopStatementFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            EnvelopeFormsDomain::PopStatementForm,
            wire_code,
        )
    }

    /// Projects the owning [`EnvelopeAlgebraIdentifier`].
    #[must_use]
    pub const fn envelope_algebra(self) -> EnvelopeAlgebraIdentifier {
        match self {
            Self::MlweCat5T1ShortKeyPop => EnvelopeAlgebraIdentifier::ModuleLweCat5,
            Self::MlweCat3T1ShortKeyPop => EnvelopeAlgebraIdentifier::ModuleLweCat3,
            Self::SchnorrBls12_381Pop => EnvelopeAlgebraIdentifier::ElGamalBls12_381,
            Self::SchnorrBn254Pop => EnvelopeAlgebraIdentifier::ElGamalBn254,
            Self::AlternativeDDualPop => EnvelopeAlgebraIdentifier::DualModuleLweBls12_381,
            Self::MlKem1024PairwiseDeviceBinding => EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
            Self::MlKem1024P384PairwiseDeviceBinding => {
                EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise
            }
        }
    }

    /// Maps an [`EnvelopeAlgebraIdentifier`] to its unique [`PopStatementFormDescriptor`].
    #[must_use]
    pub const fn from_algebra(algebra: EnvelopeAlgebraIdentifier) -> Self {
        match algebra {
            EnvelopeAlgebraIdentifier::ModuleLweCat5 => Self::MlweCat5T1ShortKeyPop,
            EnvelopeAlgebraIdentifier::ModuleLweCat3 => Self::MlweCat3T1ShortKeyPop,
            EnvelopeAlgebraIdentifier::ElGamalBls12_381 => Self::SchnorrBls12_381Pop,
            EnvelopeAlgebraIdentifier::ElGamalBn254 => Self::SchnorrBn254Pop,
            EnvelopeAlgebraIdentifier::DualModuleLweBls12_381 => Self::AlternativeDDualPop,
            EnvelopeAlgebraIdentifier::MlKem1024Pairwise => Self::MlKem1024PairwiseDeviceBinding,
            EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise => {
                Self::MlKem1024P384PairwiseDeviceBinding
            }
        }
    }

    /// Returns the validated `FieldFrameSchema` defining this PoP form's `EvmAbiCodec` layout.
    pub fn schema(self) -> EnvelopeFormSchemaReturn {
        match self {
            Self::MlweCat5T1ShortKeyPop | Self::MlweCat3T1ShortKeyPop => {
                let mut d = registration_pop_header_descriptors();
                d.push(bounded_bytes_descriptor(
                    MIN_MLWE_T1_POP_PROOF_BYTES,
                    MAX_MLWE_T1_POP_PROOF_BYTES,
                ));
                build_schema(d, MAX_MLWE_T1_POP_STATEMENT_ABI_BYTES)
            }
            Self::SchnorrBls12_381Pop => {
                let mut d = registration_pop_header_descriptors();
                d.extend_from_slice(&[
                    fixed_bytes_descriptor(BLS12_381_EIP2537_G1_BYTES),
                    FieldDescriptor::Bytes32,
                    fixed_bytes_descriptor(BLS12_381_EIP2537_G2_BYTES),
                    FieldDescriptor::Bytes32,
                ]);
                build_schema(d, BLS12_381_SCHNORR_POP_STATEMENT_ABI_BYTES)
            }
            Self::SchnorrBn254Pop => {
                let mut d = registration_pop_header_descriptors();
                d.extend_from_slice(&[
                    fixed_bytes_descriptor(BN254_EIP196_G1_BYTES),
                    FieldDescriptor::Bytes32,
                    fixed_bytes_descriptor(BN254_EIP197_G2_BYTES),
                    FieldDescriptor::Bytes32,
                ]);
                build_schema(d, BN254_SCHNORR_POP_STATEMENT_ABI_BYTES)
            }
            Self::AlternativeDDualPop => {
                let mut d = registration_pop_header_descriptors();
                d.extend_from_slice(&[
                    bounded_bytes_descriptor(
                        MIN_MLWE_T1_POP_PROOF_BYTES,
                        MAX_MLWE_T1_POP_PROOF_BYTES,
                    ),
                    fixed_bytes_descriptor(BLS12_381_EIP2537_G1_BYTES),
                    FieldDescriptor::Bytes32,
                    fixed_bytes_descriptor(BLS12_381_EIP2537_G2_BYTES),
                    FieldDescriptor::Bytes32,
                ]);
                build_schema(d, MAX_ALTERNATIVE_D_DUAL_POP_STATEMENT_ABI_BYTES)
            }
            Self::MlKem1024PairwiseDeviceBinding | Self::MlKem1024P384PairwiseDeviceBinding => {
                build_schema(
                    vec![
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        fixed_bytes_descriptor(ML_DSA_87_SIGNATURE_BYTES),
                    ],
                    PAIRWISE_DEVICE_BINDING_POP_ABI_BYTES,
                )
            }
        }
    }
}

impl TryFrom<&str> for PopStatementFormDescriptor {
    type Error = EnvelopeFormsError;

    fn try_from(value: &str) -> PopStatementFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PopStatementFormDescriptor {
    type Error = EnvelopeFormsError;

    fn try_from(value: u8) -> PopStatementFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl EnvelopePublicKeyView {
    /// Projects the closed [`EnvelopePublicKeyFormDescriptor`] matching this view variant.
    #[must_use]
    pub const fn form_descriptor(&self) -> EnvelopePublicKeyFormDescriptor {
        match self {
            Self::ModuleLweCat5Recipient(_) => {
                EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient
            }
            Self::ModuleLweCat3Recipient(_) => {
                EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient
            }
            Self::ElGamalBls12_381Recipient(_) => {
                EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient
            }
            Self::ElGamalBn254Recipient(_) => {
                EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient
            }
            Self::AlternativeDDualRecipient(_) => {
                EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient
            }
            Self::MlKem1024PairwiseEphemeral(_) => {
                EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral
            }
            Self::MlKem1024P384PairwiseEphemeral(_) => {
                EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral
            }
        }
    }

    /// Projects the owning [`EnvelopeAlgebraIdentifier`].
    #[must_use]
    pub const fn envelope_algebra(&self) -> EnvelopeAlgebraIdentifier {
        self.form_descriptor().envelope_algebra()
    }
}

impl EnvelopeSecretKeyView {
    /// Projects the closed [`EnvelopeSecretKeyFormDescriptor`] matching this view variant.
    #[must_use]
    pub const fn form_descriptor(&self) -> EnvelopeSecretKeyFormDescriptor {
        match self {
            Self::ModuleLweCat5Recipient(_) => {
                EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient
            }
            Self::ModuleLweCat3Recipient(_) => {
                EnvelopeSecretKeyFormDescriptor::ModuleLweCat3Recipient
            }
            Self::ElGamalBls12_381Recipient(_) => {
                EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient
            }
            Self::ElGamalBn254Recipient(_) => {
                EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient
            }
            Self::AlternativeDDualRecipient(_) => {
                EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient
            }
            Self::MlKem1024PairwiseEphemeral(_) => {
                EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral
            }
            Self::MlKem1024P384PairwiseEphemeral(_) => {
                EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral
            }
        }
    }

    /// Projects the owning [`EnvelopeAlgebraIdentifier`].
    #[must_use]
    pub const fn envelope_algebra(&self) -> EnvelopeAlgebraIdentifier {
        self.form_descriptor().envelope_algebra()
    }
}

impl PopStatementView {
    /// Projects the closed [`PopStatementFormDescriptor`] matching this view variant.
    #[must_use]
    pub const fn form_descriptor(&self) -> PopStatementFormDescriptor {
        match self {
            Self::MlweCat5T1ShortKeyPop(_) => PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
            Self::MlweCat3T1ShortKeyPop(_) => PopStatementFormDescriptor::MlweCat3T1ShortKeyPop,
            Self::SchnorrBls12_381Pop(_) => PopStatementFormDescriptor::SchnorrBls12_381Pop,
            Self::SchnorrBn254Pop(_) => PopStatementFormDescriptor::SchnorrBn254Pop,
            Self::AlternativeDDualPop(_) => PopStatementFormDescriptor::AlternativeDDualPop,
            Self::MlKem1024PairwiseDeviceBinding(_) => {
                PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding
            }
            Self::MlKem1024P384PairwiseDeviceBinding(_) => {
                PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding
            }
        }
    }

    /// Projects the owning [`EnvelopeAlgebraIdentifier`].
    #[must_use]
    pub const fn envelope_algebra(&self) -> EnvelopeAlgebraIdentifier {
        self.form_descriptor().envelope_algebra()
    }
}

impl EnvelopeView {
    /// Projects the closed [`EnvelopeProductFormDescriptor`] matching this view variant.
    #[must_use]
    pub const fn form_descriptor(&self) -> EnvelopeProductFormDescriptor {
        match self {
            Self::C12MpCat5AssetMlwe(_) => EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
            Self::C12MpCat3AssetMlwe(_) => EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe,
            Self::BonehBoyenBls12_381AssetElGamal(_) => {
                EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal
            }
            Self::BonehBoyenBls12_381EntitlementElGamal(_) => {
                EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal
            }
            Self::BonehBoyenBn254AssetElGamal(_) => {
                EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal
            }
            Self::BonehBoyenBn254EntitlementElGamal(_) => {
                EnvelopeProductFormDescriptor::BonehBoyenBn254EntitlementElGamal
            }
            Self::AlternativeDDualEntitlement(_) => {
                EnvelopeProductFormDescriptor::AlternativeDDualEntitlement
            }
            Self::MlKem1024PairwiseSecretSync(_) => {
                EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync
            }
            Self::MlKem1024P384PairwiseSecretSync(_) => {
                EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync
            }
        }
    }

    /// Projects the owning [`EnvelopeAlgebraIdentifier`].
    #[must_use]
    pub const fn envelope_algebra(&self) -> EnvelopeAlgebraIdentifier {
        self.form_descriptor().envelope_algebra()
    }

    /// Projects the wrapped [`CredentialForm`] (`None` for `Q17g` pairwise sync forms).
    #[must_use]
    pub const fn credential_form(&self) -> Option<CredentialForm> {
        self.form_descriptor().credential_form()
    }

    /// Projects the wrapped [`IdentityScope`] (`None` for `Q17g` pairwise sync forms).
    #[must_use]
    pub const fn identity_scope(&self) -> Option<IdentityScope> {
        self.form_descriptor().identity_scope()
    }
}

impl WrapCoinsView {
    /// Projects the closed [`WrapCoinsFormDescriptor`] matching this view variant.
    #[must_use]
    pub const fn form_descriptor(&self) -> WrapCoinsFormDescriptor {
        match self {
            Self::C12MpCat5AssetMlwe(_) => WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
            Self::C12MpCat3AssetMlwe(_) => WrapCoinsFormDescriptor::C12MpCat3AssetMlwe,
            Self::BonehBoyenBls12_381AssetElGamal(_) => {
                WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal
            }
            Self::BonehBoyenBls12_381EntitlementElGamal(_) => {
                WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal
            }
            Self::BonehBoyenBn254AssetElGamal(_) => {
                WrapCoinsFormDescriptor::BonehBoyenBn254AssetElGamal
            }
            Self::BonehBoyenBn254EntitlementElGamal(_) => {
                WrapCoinsFormDescriptor::BonehBoyenBn254EntitlementElGamal
            }
            Self::AlternativeDDualEntitlement(_) => {
                WrapCoinsFormDescriptor::AlternativeDDualEntitlement
            }
            Self::MlKem1024PairwiseSecretSync(_) => {
                WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync
            }
            Self::MlKem1024P384PairwiseSecretSync(_) => {
                WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync
            }
        }
    }

    /// Projects the owning [`EnvelopeAlgebraIdentifier`].
    #[must_use]
    pub const fn envelope_algebra(&self) -> EnvelopeAlgebraIdentifier {
        self.form_descriptor().envelope_algebra()
    }

    /// Projects the wrapped [`CredentialForm`] (`None` for `Q17g` pairwise hedged-coin forms).
    #[must_use]
    pub const fn credential_form(&self) -> Option<CredentialForm> {
        self.form_descriptor().credential_form()
    }

    /// Projects the wrapped [`IdentityScope`] (`None` for `Q17g` pairwise hedged-coin forms).
    #[must_use]
    pub const fn identity_scope(&self) -> Option<IdentityScope> {
        self.form_descriptor().identity_scope()
    }
}
