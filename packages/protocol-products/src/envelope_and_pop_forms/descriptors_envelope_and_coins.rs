//! Closed bounded form-descriptor implementations and `FieldFrameSchema` definitions for [`EnvelopeProductFormDescriptor`] and [`WrapCoinsFormDescriptor`].

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseScope};
use canonical_codec::field_frame::FieldDescriptor;

use crate::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES, CredentialForm, IdentityScope,
};
use crate::key_commitment::ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES;

use super::descriptors::{bounded_bytes_descriptor, build_schema, fixed_bytes_descriptor};
use super::identifiers::{admit_by_name, admit_by_wire_code};
use super::interface::{
    AES_256_GCM_NONCE_BYTES, BLS12_381_ELGAMAL_ENVELOPE_ABI_BYTES,
    BN254_ELGAMAL_ENVELOPE_ABI_BYTES, ELGAMAL_WRAP_COINS_ABI_BYTES, EnvelopeAlgebraIdentifier,
    EnvelopeFormSchemaReturn, EnvelopeFormsDomain, EnvelopeProductFormDescriptor,
    EnvelopeProductFormDescriptorAdmissionReturn, FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES,
    MAX_ALTERNATIVE_D_ENVELOPE_ABI_BYTES, MAX_ALTERNATIVE_D_WRAP_COINS_ABI_BYTES,
    MAX_ML_KEM_1024_P384_PAIRWISE_ENVELOPE_ABI_BYTES, MAX_ML_KEM_1024_PAIRWISE_ENVELOPE_ABI_BYTES,
    MAX_MLWE_ENVELOPE_ABI_BYTES, MAX_MLWE_ENVELOPE_CT_KEM_BYTES, MAX_MLWE_ENVELOPE_CT_PAY_BYTES,
    MAX_MLWE_WRAP_COINS_ABI_BYTES, MAX_MLWE_WRAP_COINS_BYTES,
    MAX_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES, MIN_MLWE_ENVELOPE_CT_KEM_BYTES,
    MIN_MLWE_ENVELOPE_CT_PAY_BYTES, MIN_MLWE_WRAP_COINS_BYTES,
    MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES, ML_KEM_1024_P384_PAIRWISE_WRAP_COINS_ABI_BYTES,
    ML_KEM_1024_PAIRWISE_WRAP_COINS_ABI_BYTES, P384_SECRET_SCALAR_BYTES, WrapCoinsFormDescriptor,
    WrapCoinsFormDescriptorAdmissionReturn,
};
use super::interface_error::EnvelopeFormsError;

impl EnvelopeProductFormDescriptor {
    /// Complete ordered array of all nine closed [`EnvelopeProductFormDescriptor`] variants.
    pub const ALL: [Self; 9] = [
        Self::C12MpCat5AssetMlwe,
        Self::BonehBoyenBls12_381AssetElGamal,
        Self::BonehBoyenBls12_381EntitlementElGamal,
        Self::BonehBoyenBn254AssetElGamal,
        Self::BonehBoyenBn254EntitlementElGamal,
        Self::AlternativeDDualEntitlement,
        Self::MlKem1024PairwiseSecretSync,
        Self::MlKem1024P384PairwiseSecretSync,
        Self::C12MpCat3AssetMlwe,
    ];

    /// Total canonical lowercase snake-case spelling (`"envelope_*"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::C12MpCat5AssetMlwe => "envelope_c12_mp_cat5_asset_mlwe",
            Self::BonehBoyenBls12_381AssetElGamal => "envelope_boneh_boyen_bls12_381_asset_elgamal",
            Self::BonehBoyenBls12_381EntitlementElGamal => {
                "envelope_boneh_boyen_bls12_381_entitlement_elgamal"
            }
            Self::BonehBoyenBn254AssetElGamal => "envelope_boneh_boyen_bn254_asset_elgamal",
            Self::BonehBoyenBn254EntitlementElGamal => {
                "envelope_boneh_boyen_bn254_entitlement_elgamal"
            }
            Self::AlternativeDDualEntitlement => "envelope_alternative_d_dual_entitlement",
            Self::MlKem1024PairwiseSecretSync => "envelope_ml_kem_1024_pairwise_secret_sync",
            Self::MlKem1024P384PairwiseSecretSync => {
                "envelope_ml_kem_1024_p384_pairwise_secret_sync"
            }
            Self::C12MpCat3AssetMlwe => "envelope_c12_mp_cat3_asset_mlwe",
        }
    }

    /// Admits boundary text into [`EnvelopeProductFormDescriptor`].
    pub fn try_from_name(name: &str) -> EnvelopeProductFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            EnvelopeFormsDomain::EnvelopeProductForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=9_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::C12MpCat5AssetMlwe => 1,
            Self::BonehBoyenBls12_381AssetElGamal => 2,
            Self::BonehBoyenBls12_381EntitlementElGamal => 3,
            Self::BonehBoyenBn254AssetElGamal => 4,
            Self::BonehBoyenBn254EntitlementElGamal => 5,
            Self::AlternativeDDualEntitlement => 6,
            Self::MlKem1024PairwiseSecretSync => 7,
            Self::MlKem1024P384PairwiseSecretSync => 8,
            Self::C12MpCat3AssetMlwe => 9,
        }
    }

    /// Admits a boundary `u8` wire code into [`EnvelopeProductFormDescriptor`].
    pub fn try_from_wire_code(wire_code: u8) -> EnvelopeProductFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            EnvelopeFormsDomain::EnvelopeProductForm,
            wire_code,
        )
    }

    /// Projects the owning [`EnvelopeAlgebraIdentifier`].
    #[must_use]
    pub const fn envelope_algebra(self) -> EnvelopeAlgebraIdentifier {
        match self {
            Self::C12MpCat5AssetMlwe => EnvelopeAlgebraIdentifier::ModuleLweCat5,
            Self::C12MpCat3AssetMlwe => EnvelopeAlgebraIdentifier::ModuleLweCat3,
            Self::BonehBoyenBls12_381AssetElGamal | Self::BonehBoyenBls12_381EntitlementElGamal => {
                EnvelopeAlgebraIdentifier::ElGamalBls12_381
            }
            Self::BonehBoyenBn254AssetElGamal | Self::BonehBoyenBn254EntitlementElGamal => {
                EnvelopeAlgebraIdentifier::ElGamalBn254
            }
            Self::AlternativeDDualEntitlement => EnvelopeAlgebraIdentifier::DualModuleLweBls12_381,
            Self::MlKem1024PairwiseSecretSync => EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
            Self::MlKem1024P384PairwiseSecretSync => {
                EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise
            }
        }
    }

    /// Maps a [`CredentialForm`] to its unique recipient delivery [`EnvelopeProductFormDescriptor`].
    #[must_use]
    pub const fn from_credential_form(credential_form: CredentialForm) -> Self {
        match credential_form {
            CredentialForm::C12MpCat5Asset => Self::C12MpCat5AssetMlwe,
            CredentialForm::C12MpCat3Asset => Self::C12MpCat3AssetMlwe,
            CredentialForm::BonehBoyenBls12_381Asset => Self::BonehBoyenBls12_381AssetElGamal,
            CredentialForm::BonehBoyenBls12_381Entitlement => {
                Self::BonehBoyenBls12_381EntitlementElGamal
            }
            CredentialForm::BonehBoyenBn254Asset => Self::BonehBoyenBn254AssetElGamal,
            CredentialForm::BonehBoyenBn254Entitlement => Self::BonehBoyenBn254EntitlementElGamal,
            CredentialForm::AlternativeDDualEntitlement => Self::AlternativeDDualEntitlement,
        }
    }

    /// Projects the wrapped [`CredentialForm`] for recipient delivery forms (`None` for `Q17g` pairwise sync forms).
    #[must_use]
    pub const fn credential_form(self) -> Option<CredentialForm> {
        match self {
            Self::C12MpCat5AssetMlwe => Some(CredentialForm::C12MpCat5Asset),
            Self::C12MpCat3AssetMlwe => Some(CredentialForm::C12MpCat3Asset),
            Self::BonehBoyenBls12_381AssetElGamal => Some(CredentialForm::BonehBoyenBls12_381Asset),
            Self::BonehBoyenBls12_381EntitlementElGamal => {
                Some(CredentialForm::BonehBoyenBls12_381Entitlement)
            }
            Self::BonehBoyenBn254AssetElGamal => Some(CredentialForm::BonehBoyenBn254Asset),
            Self::BonehBoyenBn254EntitlementElGamal => {
                Some(CredentialForm::BonehBoyenBn254Entitlement)
            }
            Self::AlternativeDDualEntitlement => Some(CredentialForm::AlternativeDDualEntitlement),
            Self::MlKem1024PairwiseSecretSync | Self::MlKem1024P384PairwiseSecretSync => None,
        }
    }

    /// Projects the wrapped [`IdentityScope`] for recipient delivery forms (`None` for `Q17g` pairwise sync forms).
    #[must_use]
    pub const fn identity_scope(self) -> Option<IdentityScope> {
        match self.credential_form() {
            Some(cf) => Some(cf.identity_scope()),
            None => None,
        }
    }

    /// Returns the validated `FieldFrameSchema` defining this envelope form's `EvmAbiCodec` layout.
    pub fn schema(self) -> EnvelopeFormSchemaReturn {
        match self {
            Self::C12MpCat5AssetMlwe | Self::C12MpCat3AssetMlwe => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes64,
                    bounded_bytes_descriptor(
                        MIN_MLWE_ENVELOPE_CT_KEM_BYTES,
                        MAX_MLWE_ENVELOPE_CT_KEM_BYTES,
                    ),
                    bounded_bytes_descriptor(
                        MIN_MLWE_ENVELOPE_CT_PAY_BYTES,
                        MAX_MLWE_ENVELOPE_CT_PAY_BYTES,
                    ),
                ],
                MAX_MLWE_ENVELOPE_ABI_BYTES,
            ),
            Self::BonehBoyenBls12_381AssetElGamal | Self::BonehBoyenBls12_381EntitlementElGamal => {
                build_schema(
                    vec![
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        fixed_bytes_descriptor(BLS12_381_EIP2537_G1_BYTES),
                        fixed_bytes_descriptor(BLS12_381_EIP2537_G1_BYTES),
                        fixed_bytes_descriptor(BLS12_381_EIP2537_G2_BYTES),
                        fixed_bytes_descriptor(BLS12_381_EIP2537_G2_BYTES),
                    ],
                    BLS12_381_ELGAMAL_ENVELOPE_ABI_BYTES,
                )
            }
            Self::BonehBoyenBn254AssetElGamal | Self::BonehBoyenBn254EntitlementElGamal => {
                build_schema(
                    vec![
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        fixed_bytes_descriptor(BN254_EIP196_G1_BYTES),
                        fixed_bytes_descriptor(BN254_EIP196_G1_BYTES),
                        fixed_bytes_descriptor(BN254_EIP197_G2_BYTES),
                        fixed_bytes_descriptor(BN254_EIP197_G2_BYTES),
                    ],
                    BN254_ELGAMAL_ENVELOPE_ABI_BYTES,
                )
            }
            Self::AlternativeDDualEntitlement => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes64,
                    bounded_bytes_descriptor(
                        MIN_MLWE_ENVELOPE_CT_KEM_BYTES,
                        MAX_MLWE_ENVELOPE_CT_KEM_BYTES,
                    ),
                    bounded_bytes_descriptor(
                        MIN_MLWE_ENVELOPE_CT_PAY_BYTES,
                        MAX_MLWE_ENVELOPE_CT_PAY_BYTES,
                    ),
                    fixed_bytes_descriptor(BLS12_381_EIP2537_G1_BYTES),
                    fixed_bytes_descriptor(BLS12_381_EIP2537_G1_BYTES),
                    fixed_bytes_descriptor(BLS12_381_EIP2537_G2_BYTES),
                    fixed_bytes_descriptor(BLS12_381_EIP2537_G2_BYTES),
                ],
                MAX_ALTERNATIVE_D_ENVELOPE_ABI_BYTES,
            ),
            Self::MlKem1024PairwiseSecretSync => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes64,
                    fixed_bytes_descriptor(FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES),
                    fixed_bytes_descriptor(AES_256_GCM_NONCE_BYTES),
                    bounded_bytes_descriptor(
                        MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES,
                        MAX_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES,
                    ),
                ],
                MAX_ML_KEM_1024_PAIRWISE_ENVELOPE_ABI_BYTES,
            ),
            Self::MlKem1024P384PairwiseSecretSync => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes64,
                    fixed_bytes_descriptor(FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES),
                    fixed_bytes_descriptor(ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES),
                    fixed_bytes_descriptor(AES_256_GCM_NONCE_BYTES),
                    bounded_bytes_descriptor(
                        MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES,
                        MAX_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES,
                    ),
                ],
                MAX_ML_KEM_1024_P384_PAIRWISE_ENVELOPE_ABI_BYTES,
            ),
        }
    }
}

impl TryFrom<&str> for EnvelopeProductFormDescriptor {
    type Error = EnvelopeFormsError;

    fn try_from(value: &str) -> EnvelopeProductFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for EnvelopeProductFormDescriptor {
    type Error = EnvelopeFormsError;

    fn try_from(value: u8) -> EnvelopeProductFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl WrapCoinsFormDescriptor {
    /// Complete ordered array of all nine closed [`WrapCoinsFormDescriptor`] variants.
    pub const ALL: [Self; 9] = [
        Self::C12MpCat5AssetMlwe,
        Self::BonehBoyenBls12_381AssetElGamal,
        Self::BonehBoyenBls12_381EntitlementElGamal,
        Self::BonehBoyenBn254AssetElGamal,
        Self::BonehBoyenBn254EntitlementElGamal,
        Self::AlternativeDDualEntitlement,
        Self::MlKem1024PairwiseSecretSync,
        Self::MlKem1024P384PairwiseSecretSync,
        Self::C12MpCat3AssetMlwe,
    ];

    /// Total canonical lowercase snake-case spelling (`"wrap_coins_*"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::C12MpCat5AssetMlwe => "wrap_coins_c12_mp_cat5_asset_mlwe",
            Self::BonehBoyenBls12_381AssetElGamal => {
                "wrap_coins_boneh_boyen_bls12_381_asset_elgamal"
            }
            Self::BonehBoyenBls12_381EntitlementElGamal => {
                "wrap_coins_boneh_boyen_bls12_381_entitlement_elgamal"
            }
            Self::BonehBoyenBn254AssetElGamal => "wrap_coins_boneh_boyen_bn254_asset_elgamal",
            Self::BonehBoyenBn254EntitlementElGamal => {
                "wrap_coins_boneh_boyen_bn254_entitlement_elgamal"
            }
            Self::AlternativeDDualEntitlement => "wrap_coins_alternative_d_dual_entitlement",
            Self::MlKem1024PairwiseSecretSync => "wrap_coins_ml_kem_1024_pairwise_secret_sync",
            Self::MlKem1024P384PairwiseSecretSync => {
                "wrap_coins_ml_kem_1024_p384_pairwise_secret_sync"
            }
            Self::C12MpCat3AssetMlwe => "wrap_coins_c12_mp_cat3_asset_mlwe",
        }
    }

    /// Admits boundary text into [`WrapCoinsFormDescriptor`].
    pub fn try_from_name(name: &str) -> WrapCoinsFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            EnvelopeFormsDomain::WrapCoinsForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=9_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::C12MpCat5AssetMlwe => 1,
            Self::BonehBoyenBls12_381AssetElGamal => 2,
            Self::BonehBoyenBls12_381EntitlementElGamal => 3,
            Self::BonehBoyenBn254AssetElGamal => 4,
            Self::BonehBoyenBn254EntitlementElGamal => 5,
            Self::AlternativeDDualEntitlement => 6,
            Self::MlKem1024PairwiseSecretSync => 7,
            Self::MlKem1024P384PairwiseSecretSync => 8,
            Self::C12MpCat3AssetMlwe => 9,
        }
    }

    /// Admits a boundary `u8` wire code into [`WrapCoinsFormDescriptor`].
    pub fn try_from_wire_code(wire_code: u8) -> WrapCoinsFormDescriptorAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            EnvelopeFormsDomain::WrapCoinsForm,
            wire_code,
        )
    }

    /// Maps an [`EnvelopeProductFormDescriptor`] to its unique [`WrapCoinsFormDescriptor`].
    #[must_use]
    pub const fn from_envelope_form(envelope_form: EnvelopeProductFormDescriptor) -> Self {
        match envelope_form {
            EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe => Self::C12MpCat5AssetMlwe,
            EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe => Self::C12MpCat3AssetMlwe,
            EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal => {
                Self::BonehBoyenBls12_381AssetElGamal
            }
            EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal => {
                Self::BonehBoyenBls12_381EntitlementElGamal
            }
            EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal => {
                Self::BonehBoyenBn254AssetElGamal
            }
            EnvelopeProductFormDescriptor::BonehBoyenBn254EntitlementElGamal => {
                Self::BonehBoyenBn254EntitlementElGamal
            }
            EnvelopeProductFormDescriptor::AlternativeDDualEntitlement => {
                Self::AlternativeDDualEntitlement
            }
            EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync => {
                Self::MlKem1024PairwiseSecretSync
            }
            EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync => {
                Self::MlKem1024P384PairwiseSecretSync
            }
        }
    }

    /// Projects the paired [`EnvelopeProductFormDescriptor`].
    #[must_use]
    pub const fn envelope_form(self) -> EnvelopeProductFormDescriptor {
        match self {
            Self::C12MpCat5AssetMlwe => EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
            Self::C12MpCat3AssetMlwe => EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe,
            Self::BonehBoyenBls12_381AssetElGamal => {
                EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal
            }
            Self::BonehBoyenBls12_381EntitlementElGamal => {
                EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal
            }
            Self::BonehBoyenBn254AssetElGamal => {
                EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal
            }
            Self::BonehBoyenBn254EntitlementElGamal => {
                EnvelopeProductFormDescriptor::BonehBoyenBn254EntitlementElGamal
            }
            Self::AlternativeDDualEntitlement => {
                EnvelopeProductFormDescriptor::AlternativeDDualEntitlement
            }
            Self::MlKem1024PairwiseSecretSync => {
                EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync
            }
            Self::MlKem1024P384PairwiseSecretSync => {
                EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync
            }
        }
    }

    /// Projects the owning [`EnvelopeAlgebraIdentifier`].
    #[must_use]
    pub const fn envelope_algebra(self) -> EnvelopeAlgebraIdentifier {
        self.envelope_form().envelope_algebra()
    }

    /// Projects the wrapped [`CredentialForm`] (`None` for `Q17g` pairwise hedged-coin forms).
    #[must_use]
    pub const fn credential_form(self) -> Option<CredentialForm> {
        self.envelope_form().credential_form()
    }

    /// Projects the wrapped [`IdentityScope`] (`None` for `Q17g` pairwise hedged-coin forms).
    #[must_use]
    pub const fn identity_scope(self) -> Option<IdentityScope> {
        self.envelope_form().identity_scope()
    }

    /// Projects the [`SingleUseScope`] (`AssetScope`, `EntitlementScope`, or `Unscoped` on `Q17g` pairwise forms).
    #[must_use]
    pub const fn single_use_scope(self) -> SingleUseScope {
        match self.identity_scope() {
            Some(scope) => scope.to_single_use_scope(),
            None => SingleUseScope::Unscoped,
        }
    }

    /// Projects the [`SingleUseFormDescriptor`] (`AssetScoped`, `EntitlementScoped`, or `Unscoped` on `Q17g` pairwise forms).
    #[must_use]
    pub const fn single_use_form_descriptor(
        self,
        secret_form: SecretFormDescriptor,
    ) -> SingleUseFormDescriptor {
        match self.identity_scope() {
            Some(scope) => scope.to_single_use_form_descriptor(secret_form),
            None => SingleUseFormDescriptor::Unscoped { secret_form },
        }
    }

    /// Projects the required [`SecretMaterialKind`] (`ProtocolWitness` on recipient forms vs `EphemeralPairingSecret` on `Q17g` pairwise forms per `IW-05@v2`).
    #[must_use]
    pub const fn secret_material_kind(self) -> SecretMaterialKind {
        if self.envelope_algebra().is_recipient_delivery_algebra() {
            SecretMaterialKind::ProtocolWitness
        } else {
            SecretMaterialKind::EphemeralPairingSecret
        }
    }

    /// Returns the validated `FieldFrameSchema` defining this wrap-coins form's `EvmAbiCodec` layout.
    pub fn schema(self) -> EnvelopeFormSchemaReturn {
        match self {
            Self::C12MpCat5AssetMlwe | Self::C12MpCat3AssetMlwe => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    bounded_bytes_descriptor(MIN_MLWE_WRAP_COINS_BYTES, MAX_MLWE_WRAP_COINS_BYTES),
                ],
                MAX_MLWE_WRAP_COINS_ABI_BYTES,
            ),
            Self::BonehBoyenBls12_381AssetElGamal
            | Self::BonehBoyenBls12_381EntitlementElGamal
            | Self::BonehBoyenBn254AssetElGamal
            | Self::BonehBoyenBn254EntitlementElGamal => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                ],
                ELGAMAL_WRAP_COINS_ABI_BYTES,
            ),
            Self::AlternativeDDualEntitlement => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    bounded_bytes_descriptor(MIN_MLWE_WRAP_COINS_BYTES, MAX_MLWE_WRAP_COINS_BYTES),
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                ],
                MAX_ALTERNATIVE_D_WRAP_COINS_ABI_BYTES,
            ),
            Self::MlKem1024PairwiseSecretSync => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes32,
                ],
                ML_KEM_1024_PAIRWISE_WRAP_COINS_ABI_BYTES,
            ),
            Self::MlKem1024P384PairwiseSecretSync => build_schema(
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes32,
                    fixed_bytes_descriptor(P384_SECRET_SCALAR_BYTES),
                ],
                ML_KEM_1024_P384_PAIRWISE_WRAP_COINS_ABI_BYTES,
            ),
        }
    }
}

impl TryFrom<&str> for WrapCoinsFormDescriptor {
    type Error = EnvelopeFormsError;

    fn try_from(value: &str) -> WrapCoinsFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for WrapCoinsFormDescriptor {
    type Error = EnvelopeFormsError;

    fn try_from(value: u8) -> WrapCoinsFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
