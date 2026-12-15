//! Unit tests asserting exact `FieldDescriptor` sequences (`schema.descriptors()`), `EvmAbiCodec` frame ceilings (`*ABI_BYTES`), and `1`-byte-version-prefixed product ceilings (`*ENCODED_BYTES`) across all 18 closed `EnvelopeProductFormDescriptor` and `WrapCoinsFormDescriptor` variants (`CR-04@v2`, `IW-05@v2`, `S32@v2`, `XA-01@v2`).

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use canonical_codec::field_frame::{ByteLengthBounds, FieldDescriptor};

use crate::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES,
};
use crate::deployment_identity::ENCODING_VERSION_TAG_BYTES;
use crate::key_commitment::ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES;

use super::{
    AES_256_GCM_NONCE_BYTES, BLS12_381_ELGAMAL_ENVELOPE_ABI_BYTES,
    BLS12_381_ELGAMAL_ENVELOPE_ENCODED_BYTES, BN254_ELGAMAL_ENVELOPE_ABI_BYTES,
    BN254_ELGAMAL_ENVELOPE_ENCODED_BYTES, ELGAMAL_WRAP_COINS_ABI_BYTES,
    ELGAMAL_WRAP_COINS_ENCODED_BYTES, EnvelopeProductFormDescriptor,
    FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES, MAX_ALTERNATIVE_D_ENVELOPE_ABI_BYTES,
    MAX_ALTERNATIVE_D_ENVELOPE_ENCODED_BYTES, MAX_ALTERNATIVE_D_WRAP_COINS_ABI_BYTES,
    MAX_ALTERNATIVE_D_WRAP_COINS_ENCODED_BYTES, MAX_ML_KEM_1024_P384_PAIRWISE_ENVELOPE_ABI_BYTES,
    MAX_ML_KEM_1024_P384_PAIRWISE_ENVELOPE_ENCODED_BYTES,
    MAX_ML_KEM_1024_PAIRWISE_ENVELOPE_ABI_BYTES, MAX_ML_KEM_1024_PAIRWISE_ENVELOPE_ENCODED_BYTES,
    MAX_MLWE_ENVELOPE_ABI_BYTES, MAX_MLWE_ENVELOPE_CT_KEM_BYTES, MAX_MLWE_ENVELOPE_CT_PAY_BYTES,
    MAX_MLWE_ENVELOPE_ENCODED_BYTES, MAX_MLWE_WRAP_COINS_ABI_BYTES, MAX_MLWE_WRAP_COINS_BYTES,
    MAX_MLWE_WRAP_COINS_ENCODED_BYTES, MAX_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES,
    MIN_MLWE_ENVELOPE_CT_KEM_BYTES, MIN_MLWE_ENVELOPE_CT_PAY_BYTES, MIN_MLWE_WRAP_COINS_BYTES,
    MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES, ML_KEM_1024_P384_PAIRWISE_WRAP_COINS_ABI_BYTES,
    ML_KEM_1024_P384_PAIRWISE_WRAP_COINS_ENCODED_BYTES, ML_KEM_1024_PAIRWISE_WRAP_COINS_ABI_BYTES,
    ML_KEM_1024_PAIRWISE_WRAP_COINS_ENCODED_BYTES, P384_SECRET_SCALAR_BYTES,
    WrapCoinsFormDescriptor,
};

/// Covers: CR-04@v2, IW-05@v2, S32@v2, XA-01@v2, BRANCH-FORM-DESCRIPTOR-SCHEMA@v2
/// Contract: schema(self) across all 18 closed variants of EnvelopeProductFormDescriptor (9) and WrapCoinsFormDescriptor (9) returns Ok(FieldFrameSchema) with exact FieldDescriptor sequence and exact *ABI_BYTES ceiling constant (1 byte below *ENCODED_BYTES).
/// Arrange: ALL variants of EnvelopeProductFormDescriptor and WrapCoinsFormDescriptor plus ByteLengthBounds for lattice, curve, and Q17g pairwise fields.
/// Act: invoke schema() on every closed variant of EnvelopeProductFormDescriptor and WrapCoinsFormDescriptor.
/// Assert: every schema() returns Ok(FieldFrameSchema) whose descriptors() and max_encoded_bytes() equal the exact *ABI_BYTES specification for all 18 variants, and ENCODING_VERSION_TAG_BYTES + *ABI_BYTES == *ENCODED_BYTES.
#[test]
fn all_eighteen_envelope_and_wrap_coins_form_descriptors_produce_exact_evm_abi_schemas_and_ceilings()
 {
    // Arrange
    let ct_kem_bounds = ByteLengthBounds {
        min_bytes: MIN_MLWE_ENVELOPE_CT_KEM_BYTES,
        max_bytes: MAX_MLWE_ENVELOPE_CT_KEM_BYTES,
    };
    let ct_pay_bounds = ByteLengthBounds {
        min_bytes: MIN_MLWE_ENVELOPE_CT_PAY_BYTES,
        max_bytes: MAX_MLWE_ENVELOPE_CT_PAY_BYTES,
    };
    let wrap_bounds = ByteLengthBounds {
        min_bytes: MIN_MLWE_WRAP_COINS_BYTES,
        max_bytes: MAX_MLWE_WRAP_COINS_BYTES,
    };
    let bls_g1 = ByteLengthBounds {
        min_bytes: BLS12_381_EIP2537_G1_BYTES,
        max_bytes: BLS12_381_EIP2537_G1_BYTES,
    };
    let bls_g2 = ByteLengthBounds {
        min_bytes: BLS12_381_EIP2537_G2_BYTES,
        max_bytes: BLS12_381_EIP2537_G2_BYTES,
    };
    let bn_g1 = ByteLengthBounds {
        min_bytes: BN254_EIP196_G1_BYTES,
        max_bytes: BN254_EIP196_G1_BYTES,
    };
    let bn_g2 = ByteLengthBounds {
        min_bytes: BN254_EIP197_G2_BYTES,
        max_bytes: BN254_EIP197_G2_BYTES,
    };
    let ct_mlkem_bounds = ByteLengthBounds {
        min_bytes: FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES,
        max_bytes: FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES,
    };
    let p384_pk_bounds = ByteLengthBounds {
        min_bytes: ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES,
        max_bytes: ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES,
    };
    let p384_sk_bounds = ByteLengthBounds {
        min_bytes: P384_SECRET_SCALAR_BYTES,
        max_bytes: P384_SECRET_SCALAR_BYTES,
    };
    let nonce_bounds = ByteLengthBounds {
        min_bytes: AES_256_GCM_NONCE_BYTES,
        max_bytes: AES_256_GCM_NONCE_BYTES,
    };
    let wrapped_secrets_bounds = ByteLengthBounds {
        min_bytes: MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES,
        max_bytes: MAX_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES,
    };

    // Act
    let env_outcomes =
        EnvelopeProductFormDescriptor::ALL.map(EnvelopeProductFormDescriptor::schema);
    let coin_outcomes = WrapCoinsFormDescriptor::ALL.map(WrapCoinsFormDescriptor::schema);

    // Assert
    for (idx, outcome) in env_outcomes.into_iter().enumerate() {
        let schema = outcome.expect("EnvelopeProductFormDescriptor::schema succeeds");
        match EnvelopeProductFormDescriptor::ALL[idx] {
            EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe
            | EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe => {
                assert_eq!(schema.max_encoded_bytes(), MAX_MLWE_ENVELOPE_ABI_BYTES);
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES.checked_add(MAX_MLWE_ENVELOPE_ABI_BYTES),
                    Some(MAX_MLWE_ENVELOPE_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(ct_kem_bounds),
                        FieldDescriptor::Bytes(ct_pay_bounds),
                    ]
                );
            }
            EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal
            | EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    BLS12_381_ELGAMAL_ENVELOPE_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES.checked_add(BLS12_381_ELGAMAL_ENVELOPE_ABI_BYTES),
                    Some(BLS12_381_ELGAMAL_ENVELOPE_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(bls_g1),
                        FieldDescriptor::Bytes(bls_g1),
                        FieldDescriptor::Bytes(bls_g2),
                        FieldDescriptor::Bytes(bls_g2),
                    ]
                );
            }
            EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal
            | EnvelopeProductFormDescriptor::BonehBoyenBn254EntitlementElGamal => {
                assert_eq!(schema.max_encoded_bytes(), BN254_ELGAMAL_ENVELOPE_ABI_BYTES);
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES.checked_add(BN254_ELGAMAL_ENVELOPE_ABI_BYTES),
                    Some(BN254_ELGAMAL_ENVELOPE_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(bn_g1),
                        FieldDescriptor::Bytes(bn_g1),
                        FieldDescriptor::Bytes(bn_g2),
                        FieldDescriptor::Bytes(bn_g2),
                    ]
                );
            }
            EnvelopeProductFormDescriptor::AlternativeDDualEntitlement => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_ALTERNATIVE_D_ENVELOPE_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES.checked_add(MAX_ALTERNATIVE_D_ENVELOPE_ABI_BYTES),
                    Some(MAX_ALTERNATIVE_D_ENVELOPE_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(ct_kem_bounds),
                        FieldDescriptor::Bytes(ct_pay_bounds),
                        FieldDescriptor::Bytes(bls_g1),
                        FieldDescriptor::Bytes(bls_g1),
                        FieldDescriptor::Bytes(bls_g2),
                        FieldDescriptor::Bytes(bls_g2),
                    ]
                );
            }
            EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_ML_KEM_1024_PAIRWISE_ENVELOPE_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES
                        .checked_add(MAX_ML_KEM_1024_PAIRWISE_ENVELOPE_ABI_BYTES),
                    Some(MAX_ML_KEM_1024_PAIRWISE_ENVELOPE_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(ct_mlkem_bounds),
                        FieldDescriptor::Bytes(nonce_bounds),
                        FieldDescriptor::Bytes(wrapped_secrets_bounds),
                    ]
                );
            }
            EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_ML_KEM_1024_P384_PAIRWISE_ENVELOPE_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES
                        .checked_add(MAX_ML_KEM_1024_P384_PAIRWISE_ENVELOPE_ABI_BYTES),
                    Some(MAX_ML_KEM_1024_P384_PAIRWISE_ENVELOPE_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(ct_mlkem_bounds),
                        FieldDescriptor::Bytes(p384_pk_bounds),
                        FieldDescriptor::Bytes(nonce_bounds),
                        FieldDescriptor::Bytes(wrapped_secrets_bounds),
                    ]
                );
            }
        }
    }

    for (idx, outcome) in coin_outcomes.into_iter().enumerate() {
        let schema = outcome.expect("WrapCoinsFormDescriptor::schema succeeds");
        match WrapCoinsFormDescriptor::ALL[idx] {
            WrapCoinsFormDescriptor::C12MpCat5AssetMlwe
            | WrapCoinsFormDescriptor::C12MpCat3AssetMlwe => {
                assert_eq!(schema.max_encoded_bytes(), MAX_MLWE_WRAP_COINS_ABI_BYTES);
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES.checked_add(MAX_MLWE_WRAP_COINS_ABI_BYTES),
                    Some(MAX_MLWE_WRAP_COINS_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(wrap_bounds),
                    ]
                );
            }
            WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal
            | WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal
            | WrapCoinsFormDescriptor::BonehBoyenBn254AssetElGamal
            | WrapCoinsFormDescriptor::BonehBoyenBn254EntitlementElGamal => {
                assert_eq!(schema.max_encoded_bytes(), ELGAMAL_WRAP_COINS_ABI_BYTES);
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES.checked_add(ELGAMAL_WRAP_COINS_ABI_BYTES),
                    Some(ELGAMAL_WRAP_COINS_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                    ]
                );
            }
            WrapCoinsFormDescriptor::AlternativeDDualEntitlement => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_ALTERNATIVE_D_WRAP_COINS_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES.checked_add(MAX_ALTERNATIVE_D_WRAP_COINS_ABI_BYTES),
                    Some(MAX_ALTERNATIVE_D_WRAP_COINS_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(wrap_bounds),
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                    ]
                );
            }
            WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    ML_KEM_1024_PAIRWISE_WRAP_COINS_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES
                        .checked_add(ML_KEM_1024_PAIRWISE_WRAP_COINS_ABI_BYTES),
                    Some(ML_KEM_1024_PAIRWISE_WRAP_COINS_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes32,
                    ]
                );
            }
            WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    ML_KEM_1024_P384_PAIRWISE_WRAP_COINS_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES
                        .checked_add(ML_KEM_1024_P384_PAIRWISE_WRAP_COINS_ABI_BYTES),
                    Some(ML_KEM_1024_P384_PAIRWISE_WRAP_COINS_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes(p384_sk_bounds),
                    ]
                );
            }
        }
    }
} // all_eighteen_envelope_and_wrap_coins_form_descriptors_produce_exact_evm_abi_schemas_and_ceilings
