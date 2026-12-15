//! Reusable `test-support` byte-fixture helpers, `Overrides`, and `build_*` builders for [`EnvelopePublicKeyProduct`] and its six typed views.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapper,
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES, EIP2537_FP_WORD_BYTES, EIP2537_FP_ZERO_PAD_BYTES,
};
use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParamsOverrides,
    build_compatibility_suite_id,
};
use crate::key_commitment::{
    ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES, InitialPqKeyCommitmentViewOverrides, PqKeyCommitment,
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor, PqKeyCommitmentView,
    build_initial_pq_key_commitment_view, build_pq_key_commitment,
};

use super::interface::{
    EnvelopePublicKeyFormDescriptor, FIPS203_ML_KEM_1024_ENCAPSULATION_KEY_BYTES,
    FIPS203_ML_KEM_1024_POLY_VECTOR_BYTES, MIN_MLWE_PUBLIC_VECTOR_TB_BYTES,
    MLWE_MATRIX_SEED_B_BYTES, SEC1_UNCOMPRESSED_POINT_TAG,
};
use super::interface_keys_and_pop::{
    AlternativeDPublicKeyView, ElGamalBls12_381PublicKeyView, ElGamalBn254PublicKeyView,
    EnvelopePublicKeyProduct, EnvelopePublicKeyProductConstructorParams,
    EnvelopePublicKeyProductReceiptParams, EnvelopePublicKeyView,
    MlKem1024P384PairwisePublicKeyView, MlKem1024PairwisePublicKeyView, MlweEnvelopePublicKeyView,
};

pub(super) const DEFAULT_MATRIX_SEED_B_BYTE: u8 = 0x13;
pub(super) const DEFAULT_PUBLIC_VECTOR_TB_BYTE: u8 = 0x24;
pub(super) const DEFAULT_BLS_PK1_G1_BYTE: u8 = 0x35;
pub(super) const DEFAULT_BLS_PK2_G2_BYTE: u8 = 0x46;
pub(super) const DEFAULT_BN_PK1_G1_BYTE: u8 = 0x57;
pub(super) const DEFAULT_BN_PK2_G2_BYTE: u8 = 0x68;
pub(super) const DEFAULT_FIPS203_COEFF: u16 = 1_234;
pub(super) const DEFAULT_FIPS203_RHO_SEED_BYTE: u8 = 0x79;
pub(super) const DEFAULT_P384_COORD_X_BYTE: u8 = 0x8A;
pub(super) const DEFAULT_P384_COORD_Y_BYTE: u8 = 0x9B;
pub(super) const DEFAULT_READER_PQ_COMMITMENT_BYTE: u8 = 0xAC;
pub(super) const DEFAULT_ROOT_PQ_COMMITMENT_BYTE: u8 = 0xBD;

pub(super) fn canonical_eip2537_g1_bytes(fill_byte: u8) -> [u8; BLS12_381_EIP2537_G1_BYTES] {
    let mut out = [0_u8; BLS12_381_EIP2537_G1_BYTES];
    for word in out.as_chunks_mut::<EIP2537_FP_WORD_BYTES>().0 {
        word[EIP2537_FP_ZERO_PAD_BYTES..].fill(fill_byte);
    }
    out
}

pub(super) fn canonical_eip2537_g2_bytes(fill_byte: u8) -> [u8; BLS12_381_EIP2537_G2_BYTES] {
    let mut out = [0_u8; BLS12_381_EIP2537_G2_BYTES];
    for word in out.as_chunks_mut::<EIP2537_FP_WORD_BYTES>().0 {
        word[EIP2537_FP_ZERO_PAD_BYTES..].fill(fill_byte);
    }
    out
}

pub(super) fn pack_fips203_coeff_pair(c0: u16, c1: u16) -> [u8; 3] {
    let b0 = u8::try_from(c0 & 0x00FF_u16).expect("masked low 8 bits fit in u8");
    let b1 = u8::try_from(((c0 >> 8) & 0x000F_u16) | ((c1 & 0x000F_u16) << 4))
        .expect("two packed 4-bit nibbles fit in u8");
    let b2 = u8::try_from((c1 >> 4) & 0x00FF_u16).expect("masked upper 8 bits fit in u8");
    [b0, b1, b2]
}

pub(super) fn canonical_fips203_ek_bytes(coeff_value: u16, rho_seed_byte: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(FIPS203_ML_KEM_1024_ENCAPSULATION_KEY_BYTES);
    let triple = pack_fips203_coeff_pair(coeff_value, coeff_value);
    for _ in 0..(FIPS203_ML_KEM_1024_POLY_VECTOR_BYTES / 3) {
        out.extend_from_slice(&triple);
    }
    out.resize(FIPS203_ML_KEM_1024_ENCAPSULATION_KEY_BYTES, rho_seed_byte);
    out
}

pub(super) fn canonical_p384_sec1_uncompressed_bytes(x_byte: u8, y_byte: u8) -> Vec<u8> {
    let mut out = vec![0_u8; ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES];
    out[0] = SEC1_UNCOMPRESSED_POINT_TAG;
    out[1..49].fill(x_byte);
    out[49..ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES].fill(y_byte);
    out
}

pub(super) fn default_initial_pq_anchor(commitment_byte: u8) -> PqKeyCommitment {
    build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
        form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        view: Some(PqKeyCommitmentView::InitialAnchor(
            build_initial_pq_key_commitment_view(InitialPqKeyCommitmentViewOverrides {
                scheme_id: None,
                commitment: Some([commitment_byte; BYTES64_IDENTIFIER_BYTES]),
            }),
        )),
    })
}

pub(super) const fn secret_form_for_material_kind(
    material_kind: SecretMaterialKind,
    declared_byte_length: usize,
) -> SecretFormDescriptor {
    match material_kind {
        SecretMaterialKind::IdentitySigningKey => SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length,
        },
        SecretMaterialKind::PostQuantumAnchorKey => SecretFormDescriptor::PostQuantumAnchorKey {
            declared_byte_length,
        },
        SecretMaterialKind::RecipientEnvelopeSecret => {
            SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length,
            }
        }
        SecretMaterialKind::IssuanceSecret => SecretFormDescriptor::IssuanceSecret {
            declared_byte_length,
        },
        SecretMaterialKind::HolderSeed => SecretFormDescriptor::HolderSeed {
            declared_byte_length,
        },
        SecretMaterialKind::PublisherDerivationSeed => {
            SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length,
            }
        }
        SecretMaterialKind::WrappingKey => SecretFormDescriptor::WrappingKey {
            declared_byte_length,
        },
        SecretMaterialKind::DecryptedCredential => SecretFormDescriptor::DecryptedCredential {
            declared_byte_length,
        },
        SecretMaterialKind::PieceGroupKey => SecretFormDescriptor::PieceGroupKey {
            declared_byte_length,
        },
        SecretMaterialKind::VerificationSecret => SecretFormDescriptor::VerificationSecret {
            declared_byte_length,
        },
        SecretMaterialKind::CipherState => SecretFormDescriptor::CipherState {
            declared_byte_length,
        },
        SecretMaterialKind::EphemeralPairingSecret => {
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length,
            }
        }
        SecretMaterialKind::TrapdoorSetupIntermediate => {
            SecretFormDescriptor::TrapdoorSetupIntermediate {
                declared_byte_length,
            }
        }
        SecretMaterialKind::ProtocolWitness => SecretFormDescriptor::ProtocolWitness {
            declared_byte_length,
        },
        SecretMaterialKind::DerivedKeyMaterial => SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length,
        },
        SecretMaterialKind::EntropyDraw => SecretFormDescriptor::EntropyDraw {
            declared_byte_length,
        },
    }
}

pub(super) fn wrap_secret_for_kind(
    material_kind: SecretMaterialKind,
    secret_bytes: Vec<u8>,
) -> SecretWrapper {
    let declared_byte_length = secret_bytes.len();
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form_for_material_kind(
            material_kind,
            declared_byte_length,
        )),
        secret_bytes: Some(secret_bytes),
    })
}

/// Optional field overrides for [`build_mlwe_envelope_public_key_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct MlweEnvelopePublicKeyViewOverrides {
    /// Optional replacement [`CompatibilitySuiteId`].
    pub suite_id: Option<CompatibilitySuiteId>,
    /// Optional replacement `32`-byte matrix seed `B`.
    pub matrix_seed_b: Option<[u8; MLWE_MATRIX_SEED_B_BYTES]>,
    /// Optional replacement public vector `t_B`.
    pub public_vector_t_b: Option<Vec<u8>>,
}

/// Builds a valid [`MlweEnvelopePublicKeyView`].
pub fn build_mlwe_envelope_public_key_view(
    overrides: MlweEnvelopePublicKeyViewOverrides,
) -> MlweEnvelopePublicKeyView {
    MlweEnvelopePublicKeyView {
        suite_id: overrides.suite_id.unwrap_or_else(|| {
            build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default())
        }),
        matrix_seed_b: overrides
            .matrix_seed_b
            .unwrap_or([DEFAULT_MATRIX_SEED_B_BYTE; MLWE_MATRIX_SEED_B_BYTES]),
        public_vector_t_b: overrides.public_vector_t_b.unwrap_or_else(|| {
            vec![DEFAULT_PUBLIC_VECTOR_TB_BYTE; MIN_MLWE_PUBLIC_VECTOR_TB_BYTES]
        }),
    }
}

/// Optional field overrides for [`build_elgamal_bls12_381_public_key_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ElGamalBls12_381PublicKeyViewOverrides {
    /// Optional replacement [`CompatibilitySuiteId`].
    pub suite_id: Option<CompatibilitySuiteId>,
    /// Optional replacement `128`-byte `EIP-2537` `G1` point `pk_1`.
    pub pk1_g1: Option<[u8; BLS12_381_EIP2537_G1_BYTES]>,
    /// Optional replacement `256`-byte `EIP-2537` `G2` point `pk_2`.
    pub pk2_g2: Option<[u8; BLS12_381_EIP2537_G2_BYTES]>,
}

/// Builds a valid [`ElGamalBls12_381PublicKeyView`].
pub fn build_elgamal_bls12_381_public_key_view(
    overrides: ElGamalBls12_381PublicKeyViewOverrides,
) -> ElGamalBls12_381PublicKeyView {
    ElGamalBls12_381PublicKeyView {
        suite_id: overrides.suite_id.unwrap_or_else(|| {
            build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default())
        }),
        pk1_g1: overrides
            .pk1_g1
            .unwrap_or_else(|| canonical_eip2537_g1_bytes(DEFAULT_BLS_PK1_G1_BYTE)),
        pk2_g2: overrides
            .pk2_g2
            .unwrap_or_else(|| canonical_eip2537_g2_bytes(DEFAULT_BLS_PK2_G2_BYTE)),
    }
}

/// Optional field overrides for [`build_elgamal_bn254_public_key_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ElGamalBn254PublicKeyViewOverrides {
    /// Optional replacement [`CompatibilitySuiteId`].
    pub suite_id: Option<CompatibilitySuiteId>,
    /// Optional replacement `64`-byte `BN254` `G1` point `pk_1`.
    pub pk1_g1: Option<[u8; BN254_EIP196_G1_BYTES]>,
    /// Optional replacement `128`-byte `BN254` `G2` point `pk_2`.
    pub pk2_g2: Option<[u8; BN254_EIP197_G2_BYTES]>,
}

/// Builds a valid [`ElGamalBn254PublicKeyView`].
pub fn build_elgamal_bn254_public_key_view(
    overrides: ElGamalBn254PublicKeyViewOverrides,
) -> ElGamalBn254PublicKeyView {
    ElGamalBn254PublicKeyView {
        suite_id: overrides.suite_id.unwrap_or_else(|| {
            build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default())
        }),
        pk1_g1: overrides
            .pk1_g1
            .unwrap_or([DEFAULT_BN_PK1_G1_BYTE; BN254_EIP196_G1_BYTES]),
        pk2_g2: overrides
            .pk2_g2
            .unwrap_or([DEFAULT_BN_PK2_G2_BYTE; BN254_EIP197_G2_BYTES]),
    }
}

/// Optional field overrides for [`build_alternative_d_public_key_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AlternativeDPublicKeyViewOverrides {
    /// Optional replacement [`CompatibilitySuiteId`].
    pub suite_id: Option<CompatibilitySuiteId>,
    /// Optional replacement `32`-byte matrix seed `B`.
    pub matrix_seed_b: Option<[u8; MLWE_MATRIX_SEED_B_BYTES]>,
    /// Optional replacement public vector `t_B`.
    pub public_vector_t_b: Option<Vec<u8>>,
    /// Optional replacement `128`-byte `EIP-2537` `G1` point `pk_1`.
    pub pk1_g1: Option<[u8; BLS12_381_EIP2537_G1_BYTES]>,
    /// Optional replacement `256`-byte `EIP-2537` `G2` point `pk_2`.
    pub pk2_g2: Option<[u8; BLS12_381_EIP2537_G2_BYTES]>,
}

/// Builds a valid [`AlternativeDPublicKeyView`].
pub fn build_alternative_d_public_key_view(
    overrides: AlternativeDPublicKeyViewOverrides,
) -> AlternativeDPublicKeyView {
    AlternativeDPublicKeyView {
        suite_id: overrides.suite_id.unwrap_or_else(|| {
            build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default())
        }),
        matrix_seed_b: overrides
            .matrix_seed_b
            .unwrap_or([DEFAULT_MATRIX_SEED_B_BYTE; MLWE_MATRIX_SEED_B_BYTES]),
        public_vector_t_b: overrides.public_vector_t_b.unwrap_or_else(|| {
            vec![DEFAULT_PUBLIC_VECTOR_TB_BYTE; MIN_MLWE_PUBLIC_VECTOR_TB_BYTES]
        }),
        pk1_g1: overrides
            .pk1_g1
            .unwrap_or_else(|| canonical_eip2537_g1_bytes(DEFAULT_BLS_PK1_G1_BYTE)),
        pk2_g2: overrides
            .pk2_g2
            .unwrap_or_else(|| canonical_eip2537_g2_bytes(DEFAULT_BLS_PK2_G2_BYTE)),
    }
}

/// Optional field overrides for [`build_ml_kem_1024_pairwise_public_key_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct MlKem1024PairwisePublicKeyViewOverrides {
    /// Optional replacement initial reader [`PqKeyCommitment`].
    pub reader_pq_key_commitment: Option<PqKeyCommitment>,
    /// Optional replacement `1,568`-byte `FIPS 203` `ML-KEM-1024` `ek`.
    pub encapsulation_key_ek: Option<Vec<u8>>,
}

/// Builds a valid [`MlKem1024PairwisePublicKeyView`].
pub fn build_ml_kem_1024_pairwise_public_key_view(
    overrides: MlKem1024PairwisePublicKeyViewOverrides,
) -> MlKem1024PairwisePublicKeyView {
    MlKem1024PairwisePublicKeyView {
        reader_pq_key_commitment: overrides
            .reader_pq_key_commitment
            .unwrap_or_else(|| default_initial_pq_anchor(DEFAULT_READER_PQ_COMMITMENT_BYTE)),
        encapsulation_key_ek: overrides.encapsulation_key_ek.unwrap_or_else(|| {
            canonical_fips203_ek_bytes(DEFAULT_FIPS203_COEFF, DEFAULT_FIPS203_RHO_SEED_BYTE)
        }),
    }
}

/// Optional field overrides for [`build_ml_kem_1024_p384_pairwise_public_key_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct MlKem1024P384PairwisePublicKeyViewOverrides {
    /// Optional replacement initial reader [`PqKeyCommitment`].
    pub reader_pq_key_commitment: Option<PqKeyCommitment>,
    /// Optional replacement `1,568`-byte `FIPS 203` `ML-KEM-1024` `ek`.
    pub encapsulation_key_ek: Option<Vec<u8>>,
    /// Optional replacement `97`-byte uncompressed `SEC1` `P-384` public key.
    pub p384_public_key_sec1: Option<Vec<u8>>,
}

/// Builds a valid [`MlKem1024P384PairwisePublicKeyView`].
pub fn build_ml_kem_1024_p384_pairwise_public_key_view(
    overrides: MlKem1024P384PairwisePublicKeyViewOverrides,
) -> MlKem1024P384PairwisePublicKeyView {
    MlKem1024P384PairwisePublicKeyView {
        reader_pq_key_commitment: overrides
            .reader_pq_key_commitment
            .unwrap_or_else(|| default_initial_pq_anchor(DEFAULT_READER_PQ_COMMITMENT_BYTE)),
        encapsulation_key_ek: overrides.encapsulation_key_ek.unwrap_or_else(|| {
            canonical_fips203_ek_bytes(DEFAULT_FIPS203_COEFF, DEFAULT_FIPS203_RHO_SEED_BYTE)
        }),
        p384_public_key_sec1: overrides.p384_public_key_sec1.unwrap_or_else(|| {
            canonical_p384_sec1_uncompressed_bytes(
                DEFAULT_P384_COORD_X_BYTE,
                DEFAULT_P384_COORD_Y_BYTE,
            )
        }),
    }
}

pub(super) fn default_public_key_view_for_form(
    form: EnvelopePublicKeyFormDescriptor,
) -> EnvelopePublicKeyView {
    match form {
        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient => {
            EnvelopePublicKeyView::ModuleLweCat5Recipient(build_mlwe_envelope_public_key_view(
                MlweEnvelopePublicKeyViewOverrides::default(),
            ))
        }
        EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient => {
            EnvelopePublicKeyView::ModuleLweCat3Recipient(build_mlwe_envelope_public_key_view(
                MlweEnvelopePublicKeyViewOverrides::default(),
            ))
        }
        EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient => {
            EnvelopePublicKeyView::ElGamalBls12_381Recipient(
                build_elgamal_bls12_381_public_key_view(
                    ElGamalBls12_381PublicKeyViewOverrides::default(),
                ),
            )
        }
        EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient => {
            EnvelopePublicKeyView::ElGamalBn254Recipient(build_elgamal_bn254_public_key_view(
                ElGamalBn254PublicKeyViewOverrides::default(),
            ))
        }
        EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient => {
            EnvelopePublicKeyView::AlternativeDDualRecipient(build_alternative_d_public_key_view(
                AlternativeDPublicKeyViewOverrides::default(),
            ))
        }
        EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral => {
            EnvelopePublicKeyView::MlKem1024PairwiseEphemeral(
                build_ml_kem_1024_pairwise_public_key_view(
                    MlKem1024PairwisePublicKeyViewOverrides::default(),
                ),
            )
        }
        EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral => {
            EnvelopePublicKeyView::MlKem1024P384PairwiseEphemeral(
                build_ml_kem_1024_p384_pairwise_public_key_view(
                    MlKem1024P384PairwisePublicKeyViewOverrides::default(),
                ),
            )
        }
    }
}

/// Optional field overrides for [`build_envelope_public_key_product_constructor_params`] and [`build_envelope_public_key_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct EnvelopePublicKeyProductConstructorParamsOverrides {
    /// Optional replacement [`EnvelopePublicKeyFormDescriptor`].
    pub form_descriptor: Option<EnvelopePublicKeyFormDescriptor>,
    /// Optional replacement [`EnvelopePublicKeyView`].
    pub view: Option<EnvelopePublicKeyView>,
}

/// Builds valid [`EnvelopePublicKeyProductConstructorParams`], aligning unspecified `form_descriptor` or `view`.
pub fn build_envelope_public_key_product_constructor_params(
    overrides: EnvelopePublicKeyProductConstructorParamsOverrides,
) -> EnvelopePublicKeyProductConstructorParams {
    match overrides.view {
        Some(explicit_view) => EnvelopePublicKeyProductConstructorParams {
            form_descriptor: overrides
                .form_descriptor
                .unwrap_or_else(|| explicit_view.form_descriptor()),
            view: explicit_view,
        },
        None => {
            let form_descriptor = overrides
                .form_descriptor
                .unwrap_or(EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient);
            EnvelopePublicKeyProductConstructorParams {
                form_descriptor,
                view: default_public_key_view_for_form(form_descriptor),
            }
        }
    }
}

/// Builds a real [`EnvelopePublicKeyProduct`] via [`EnvelopePublicKeyProduct::try_new`].
pub fn build_envelope_public_key_product(
    overrides: EnvelopePublicKeyProductConstructorParamsOverrides,
) -> EnvelopePublicKeyProduct {
    EnvelopePublicKeyProduct::try_new(build_envelope_public_key_product_constructor_params(
        overrides,
    ))
    .expect("built EnvelopePublicKeyProductConstructorParams satisfy public-key invariants")
}

/// Optional field overrides for [`build_envelope_public_key_product_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EnvelopePublicKeyProductReceiptParamsOverrides {
    /// Optional replacement accepted [`EnvelopePublicKeyFormDescriptor`].
    pub accepted_form: Option<EnvelopePublicKeyFormDescriptor>,
}

/// Builds [`EnvelopePublicKeyProductReceiptParams`].
pub fn build_envelope_public_key_product_receipt_params(
    overrides: EnvelopePublicKeyProductReceiptParamsOverrides,
) -> EnvelopePublicKeyProductReceiptParams {
    EnvelopePublicKeyProductReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient),
    }
}
