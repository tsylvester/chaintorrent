//! Unit tests asserting exact `FieldDescriptor` sequences (`schema.descriptors()`), `EvmAbiCodec` frame ceilings (`*ABI_BYTES`), and `1`-byte-version-prefixed product ceilings (`*ENCODED_BYTES`) across all 21 closed public-key, secret-key, and PoP `*FormDescriptor` variants (`CR-04@v2`, `IW-05@v2`, `LC-08@v2`, `S32@v2`, `XA-01@v2`).

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use canonical_codec::field_frame::{ByteLengthBounds, FieldDescriptor};

use crate::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES,
};
use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ENCODING_VERSION_TAG_BYTES, EVM_PRINCIPAL_ID_BYTES,
};
use crate::key_commitment::{ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES};

use super::{
    BLS12_381_PUBLIC_KEY_ABI_BYTES, BLS12_381_PUBLIC_KEY_ENCODED_BYTES,
    BLS12_381_SCHNORR_POP_STATEMENT_ABI_BYTES, BLS12_381_SCHNORR_POP_STATEMENT_ENCODED_BYTES,
    BN254_PUBLIC_KEY_ABI_BYTES, BN254_PUBLIC_KEY_ENCODED_BYTES,
    BN254_SCHNORR_POP_STATEMENT_ABI_BYTES, BN254_SCHNORR_POP_STATEMENT_ENCODED_BYTES,
    ELGAMAL_SECRET_KEY_ABI_BYTES, ELGAMAL_SECRET_KEY_ENCODED_BYTES,
    EnvelopePublicKeyFormDescriptor, EnvelopeSecretKeyFormDescriptor,
    FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES, FIPS203_ML_KEM_1024_ENCAPSULATION_KEY_BYTES,
    MAX_ALTERNATIVE_D_DUAL_POP_STATEMENT_ABI_BYTES,
    MAX_ALTERNATIVE_D_DUAL_POP_STATEMENT_ENCODED_BYTES, MAX_ALTERNATIVE_D_PUBLIC_KEY_ABI_BYTES,
    MAX_ALTERNATIVE_D_PUBLIC_KEY_ENCODED_BYTES, MAX_ALTERNATIVE_D_SECRET_KEY_ABI_BYTES,
    MAX_ALTERNATIVE_D_SECRET_KEY_ENCODED_BYTES, MAX_MLWE_PUBLIC_KEY_ABI_BYTES,
    MAX_MLWE_PUBLIC_KEY_ENCODED_BYTES, MAX_MLWE_PUBLIC_VECTOR_TB_BYTES,
    MAX_MLWE_SECRET_KEY_ABI_BYTES, MAX_MLWE_SECRET_KEY_BYTES, MAX_MLWE_SECRET_KEY_ENCODED_BYTES,
    MAX_MLWE_T1_POP_PROOF_BYTES, MAX_MLWE_T1_POP_STATEMENT_ABI_BYTES,
    MAX_MLWE_T1_POP_STATEMENT_ENCODED_BYTES, MIN_MLWE_PUBLIC_VECTOR_TB_BYTES,
    MIN_MLWE_SECRET_KEY_BYTES, MIN_MLWE_T1_POP_PROOF_BYTES,
    ML_KEM_1024_P384_PAIRWISE_PUBLIC_KEY_ABI_BYTES,
    ML_KEM_1024_P384_PAIRWISE_PUBLIC_KEY_ENCODED_BYTES,
    ML_KEM_1024_P384_PAIRWISE_SECRET_KEY_ABI_BYTES,
    ML_KEM_1024_P384_PAIRWISE_SECRET_KEY_ENCODED_BYTES, ML_KEM_1024_PAIRWISE_PUBLIC_KEY_ABI_BYTES,
    ML_KEM_1024_PAIRWISE_PUBLIC_KEY_ENCODED_BYTES, ML_KEM_1024_PAIRWISE_SECRET_KEY_ABI_BYTES,
    ML_KEM_1024_PAIRWISE_SECRET_KEY_ENCODED_BYTES, P384_SECRET_SCALAR_BYTES,
    PAIRWISE_DEVICE_BINDING_POP_ABI_BYTES, PAIRWISE_DEVICE_BINDING_POP_ENCODED_BYTES,
    PopStatementFormDescriptor,
};

/// Covers: CR-04@v2, IW-05@v2, LC-08@v2, S32@v2, XA-01@v2, BRANCH-FORM-DESCRIPTOR-SCHEMA@v2
/// Contract: schema(self) across all 21 closed variants of EnvelopePublicKeyFormDescriptor (7), EnvelopeSecretKeyFormDescriptor (7), and PopStatementFormDescriptor (7) returns Ok(FieldFrameSchema) with exact FieldDescriptor sequence and exact *ABI_BYTES ceiling constant (1 byte below the corresponding *ENCODED_BYTES versioned product ceiling).
/// Arrange: ALL variants of EnvelopePublicKeyFormDescriptor, EnvelopeSecretKeyFormDescriptor, and PopStatementFormDescriptor plus ByteLengthBounds for lattice, curve, and Q17g pairwise fields.
/// Act: invoke schema() on every closed variant across all three *FormDescriptor enums.
/// Assert: every schema() returns Ok(FieldFrameSchema) whose descriptors() and max_encoded_bytes() equal the exact *ABI_BYTES specification across all 21 variants, and ENCODING_VERSION_TAG_BYTES + *ABI_BYTES == *ENCODED_BYTES.
#[test]
fn all_twenty_one_key_and_pop_form_descriptors_produce_exact_evm_abi_schemas_and_ceilings() {
    // Arrange
    let tb_bounds = ByteLengthBounds {
        min_bytes: MIN_MLWE_PUBLIC_VECTOR_TB_BYTES,
        max_bytes: MAX_MLWE_PUBLIC_VECTOR_TB_BYTES,
    };
    let sk_bounds = ByteLengthBounds {
        min_bytes: MIN_MLWE_SECRET_KEY_BYTES,
        max_bytes: MAX_MLWE_SECRET_KEY_BYTES,
    };
    let t1_bounds = ByteLengthBounds {
        min_bytes: MIN_MLWE_T1_POP_PROOF_BYTES,
        max_bytes: MAX_MLWE_T1_POP_PROOF_BYTES,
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
    let ek_bounds = ByteLengthBounds {
        min_bytes: FIPS203_ML_KEM_1024_ENCAPSULATION_KEY_BYTES,
        max_bytes: FIPS203_ML_KEM_1024_ENCAPSULATION_KEY_BYTES,
    };
    let dk_bounds = ByteLengthBounds {
        min_bytes: FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES,
        max_bytes: FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES,
    };
    let p384_pk_bounds = ByteLengthBounds {
        min_bytes: ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES,
        max_bytes: ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES,
    };
    let p384_sk_bounds = ByteLengthBounds {
        min_bytes: P384_SECRET_SCALAR_BYTES,
        max_bytes: P384_SECRET_SCALAR_BYTES,
    };
    let principal_bounds = ByteLengthBounds {
        min_bytes: EVM_PRINCIPAL_ID_BYTES,
        max_bytes: BYTES64_IDENTIFIER_BYTES,
    };
    let mldsa_sig_bounds = ByteLengthBounds {
        min_bytes: ML_DSA_87_SIGNATURE_BYTES,
        max_bytes: ML_DSA_87_SIGNATURE_BYTES,
    };

    // Act
    let pk_outcomes =
        EnvelopePublicKeyFormDescriptor::ALL.map(EnvelopePublicKeyFormDescriptor::schema);
    let sk_outcomes =
        EnvelopeSecretKeyFormDescriptor::ALL.map(EnvelopeSecretKeyFormDescriptor::schema);
    let pop_outcomes = PopStatementFormDescriptor::ALL.map(PopStatementFormDescriptor::schema);

    // Assert
    for (idx, outcome) in pk_outcomes.into_iter().enumerate() {
        let schema = outcome.expect("EnvelopePublicKeyFormDescriptor::schema succeeds");
        match EnvelopePublicKeyFormDescriptor::ALL[idx] {
            EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient
            | EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient => {
                assert_eq!(schema.max_encoded_bytes(), MAX_MLWE_PUBLIC_KEY_ABI_BYTES);
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES.checked_add(MAX_MLWE_PUBLIC_KEY_ABI_BYTES),
                    Some(MAX_MLWE_PUBLIC_KEY_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes(tb_bounds),
                    ]
                );
            }
            EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient => {
                assert_eq!(schema.max_encoded_bytes(), BLS12_381_PUBLIC_KEY_ABI_BYTES);
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES.checked_add(BLS12_381_PUBLIC_KEY_ABI_BYTES),
                    Some(BLS12_381_PUBLIC_KEY_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(bls_g1),
                        FieldDescriptor::Bytes(bls_g2),
                    ]
                );
            }
            EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient => {
                assert_eq!(schema.max_encoded_bytes(), BN254_PUBLIC_KEY_ABI_BYTES);
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES.checked_add(BN254_PUBLIC_KEY_ABI_BYTES),
                    Some(BN254_PUBLIC_KEY_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(bn_g1),
                        FieldDescriptor::Bytes(bn_g2),
                    ]
                );
            }
            EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_ALTERNATIVE_D_PUBLIC_KEY_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES.checked_add(MAX_ALTERNATIVE_D_PUBLIC_KEY_ABI_BYTES),
                    Some(MAX_ALTERNATIVE_D_PUBLIC_KEY_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes(tb_bounds),
                        FieldDescriptor::Bytes(bls_g1),
                        FieldDescriptor::Bytes(bls_g2),
                    ]
                );
            }
            EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    ML_KEM_1024_PAIRWISE_PUBLIC_KEY_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES
                        .checked_add(ML_KEM_1024_PAIRWISE_PUBLIC_KEY_ABI_BYTES),
                    Some(ML_KEM_1024_PAIRWISE_PUBLIC_KEY_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(ek_bounds),
                    ]
                );
            }
            EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    ML_KEM_1024_P384_PAIRWISE_PUBLIC_KEY_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES
                        .checked_add(ML_KEM_1024_P384_PAIRWISE_PUBLIC_KEY_ABI_BYTES),
                    Some(ML_KEM_1024_P384_PAIRWISE_PUBLIC_KEY_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(ek_bounds),
                        FieldDescriptor::Bytes(p384_pk_bounds),
                    ]
                );
            }
        }
    }

    for (idx, outcome) in sk_outcomes.into_iter().enumerate() {
        let schema = outcome.expect("EnvelopeSecretKeyFormDescriptor::schema succeeds");
        match EnvelopeSecretKeyFormDescriptor::ALL[idx] {
            EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient
            | EnvelopeSecretKeyFormDescriptor::ModuleLweCat3Recipient => {
                assert_eq!(schema.max_encoded_bytes(), MAX_MLWE_SECRET_KEY_ABI_BYTES);
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES.checked_add(MAX_MLWE_SECRET_KEY_ABI_BYTES),
                    Some(MAX_MLWE_SECRET_KEY_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(sk_bounds),
                    ]
                );
            }
            EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient
            | EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient => {
                assert_eq!(schema.max_encoded_bytes(), ELGAMAL_SECRET_KEY_ABI_BYTES);
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES.checked_add(ELGAMAL_SECRET_KEY_ABI_BYTES),
                    Some(ELGAMAL_SECRET_KEY_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                    ]
                );
            }
            EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_ALTERNATIVE_D_SECRET_KEY_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES.checked_add(MAX_ALTERNATIVE_D_SECRET_KEY_ABI_BYTES),
                    Some(MAX_ALTERNATIVE_D_SECRET_KEY_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(sk_bounds),
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                    ]
                );
            }
            EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    ML_KEM_1024_PAIRWISE_SECRET_KEY_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES
                        .checked_add(ML_KEM_1024_PAIRWISE_SECRET_KEY_ABI_BYTES),
                    Some(ML_KEM_1024_PAIRWISE_SECRET_KEY_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(dk_bounds),
                    ]
                );
            }
            EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    ML_KEM_1024_P384_PAIRWISE_SECRET_KEY_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES
                        .checked_add(ML_KEM_1024_P384_PAIRWISE_SECRET_KEY_ABI_BYTES),
                    Some(ML_KEM_1024_P384_PAIRWISE_SECRET_KEY_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(dk_bounds),
                        FieldDescriptor::Bytes(p384_sk_bounds),
                    ]
                );
            }
        }
    }

    for (idx, outcome) in pop_outcomes.into_iter().enumerate() {
        let schema = outcome.expect("PopStatementFormDescriptor::schema succeeds");
        match PopStatementFormDescriptor::ALL[idx] {
            PopStatementFormDescriptor::MlweCat5T1ShortKeyPop
            | PopStatementFormDescriptor::MlweCat3T1ShortKeyPop => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_MLWE_T1_POP_STATEMENT_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES.checked_add(MAX_MLWE_T1_POP_STATEMENT_ABI_BYTES),
                    Some(MAX_MLWE_T1_POP_STATEMENT_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes(principal_bounds),
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(t1_bounds),
                    ]
                );
            }
            PopStatementFormDescriptor::SchnorrBls12_381Pop => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    BLS12_381_SCHNORR_POP_STATEMENT_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES
                        .checked_add(BLS12_381_SCHNORR_POP_STATEMENT_ABI_BYTES),
                    Some(BLS12_381_SCHNORR_POP_STATEMENT_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes(principal_bounds),
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(bls_g1),
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes(bls_g2),
                        FieldDescriptor::Bytes32,
                    ]
                );
            }
            PopStatementFormDescriptor::SchnorrBn254Pop => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    BN254_SCHNORR_POP_STATEMENT_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES.checked_add(BN254_SCHNORR_POP_STATEMENT_ABI_BYTES),
                    Some(BN254_SCHNORR_POP_STATEMENT_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes(principal_bounds),
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(bn_g1),
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes(bn_g2),
                        FieldDescriptor::Bytes32,
                    ]
                );
            }
            PopStatementFormDescriptor::AlternativeDDualPop => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_ALTERNATIVE_D_DUAL_POP_STATEMENT_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES
                        .checked_add(MAX_ALTERNATIVE_D_DUAL_POP_STATEMENT_ABI_BYTES),
                    Some(MAX_ALTERNATIVE_D_DUAL_POP_STATEMENT_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes(principal_bounds),
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(t1_bounds),
                        FieldDescriptor::Bytes(bls_g1),
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes(bls_g2),
                        FieldDescriptor::Bytes32,
                    ]
                );
            }
            PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding
            | PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    PAIRWISE_DEVICE_BINDING_POP_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES.checked_add(PAIRWISE_DEVICE_BINDING_POP_ABI_BYTES),
                    Some(PAIRWISE_DEVICE_BINDING_POP_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(mldsa_sig_bounds),
                    ]
                );
            }
        }
    }
} // all_twenty_one_key_and_pop_form_descriptors_produce_exact_evm_abi_schemas_and_ceilings
