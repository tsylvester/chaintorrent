//! Unit tests asserting exact `FieldDescriptor` sequences (`schema.descriptors()`) and `EvmAbiCodec` frame ceilings (`schema.max_encoded_bytes()`) across all `14` [`DeliveryStatementFormDescriptor`] variants and all `10` [`DeliveryProofFormDescriptor`] variants.

#![allow(clippy::expect_used, clippy::panic)]

use canonical_codec::field_frame::{ByteLengthBounds, FieldDescriptor};

use crate::credential_forms::BN254_EIP197_G2_BYTES;
use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EVM_UINT256_ENTITLEMENT_ID_BYTES,
};
use crate::envelope_and_pop_forms::{
    BLS12_381_ELGAMAL_ENVELOPE_ENCODED_BYTES, BLS12_381_PUBLIC_KEY_ENCODED_BYTES,
    BN254_ELGAMAL_ENVELOPE_ENCODED_BYTES, BN254_PUBLIC_KEY_ENCODED_BYTES,
    MAX_ALTERNATIVE_D_ENVELOPE_ENCODED_BYTES, MAX_ALTERNATIVE_D_PUBLIC_KEY_ENCODED_BYTES,
    MAX_MLWE_ENVELOPE_ENCODED_BYTES, MAX_MLWE_PUBLIC_KEY_ENCODED_BYTES,
};

use super::{
    CHAINED_SCHNORR_BLS12_381_MINT_STATEMENT_MAX_ENCODED_BYTES,
    CHAINED_SCHNORR_BLS12_381_TRANSFER_STATEMENT_MAX_ENCODED_BYTES,
    CHAINED_SCHNORR_BN254_MINT_STATEMENT_MAX_ENCODED_BYTES,
    CHAINED_SCHNORR_BN254_TRANSFER_STATEMENT_MAX_ENCODED_BYTES, DeliveryProofFormDescriptor,
    DeliveryStatementFormDescriptor, MAX_ALTERNATIVE_D_MINT_STATEMENT_ENCODED_BYTES,
    MAX_ALTERNATIVE_D_REGIME_A_MINT_PROOF_ENCODED_BYTES,
    MAX_ALTERNATIVE_D_REGIME_A_TRANSFER_PROOF_ENCODED_BYTES,
    MAX_ALTERNATIVE_D_REGIME_B_MINT_PROOF_ENCODED_BYTES,
    MAX_ALTERNATIVE_D_REGIME_B_TRANSFER_PROOF_ENCODED_BYTES,
    MAX_ALTERNATIVE_D_TRANSFER_STATEMENT_ENCODED_BYTES, MAX_LNP22_REGIME_A_PROOF_BYTES,
    MAX_LNP22_REGIME_A_PROOF_ENCODED_BYTES, MAX_LNP22_REGIME_B_PROOF_BYTES,
    MAX_LNP22_REGIME_B_PROOF_ENCODED_BYTES, MAX_UNCHAINED_LNP22_STATEMENT_ENCODED_BYTES,
    MIN_ALTERNATIVE_D_ENVELOPE_ENCODED_BYTES, MIN_ALTERNATIVE_D_PUBLIC_KEY_ENCODED_BYTES,
    MIN_LNP22_REGIME_A_PROOF_BYTES, MIN_LNP22_REGIME_B_PROOF_BYTES,
    MIN_MLWE_ENVELOPE_ENCODED_BYTES, MIN_MLWE_PUBLIC_KEY_ENCODED_BYTES,
    SCHNORR_BN254_G2_FIRST_MESSAGE_MINT_PROOF_ENCODED_BYTES,
    SCHNORR_BN254_G2_FIRST_MESSAGE_TRANSFER_PROOF_ENCODED_BYTES,
    SCHNORR_G2_DIRECT_MINT_PROOF_ENCODED_BYTES, SCHNORR_G2_DIRECT_TRANSFER_PROOF_ENCODED_BYTES,
};

/// Covers: CD-01, CD-02, CR-09, S32, XA-01, BRANCH-FORM-DESCRIPTOR-SCHEMA
/// Contract: schema(self) across all 14 closed variants of DeliveryStatementFormDescriptor and all 10 closed variants of DeliveryProofFormDescriptor returns Ok(FieldFrameSchema) with exact FieldDescriptor sequence and exact max_encoded_bytes ceiling constant.
/// Arrange: ALL variants of DeliveryStatementFormDescriptor and DeliveryProofFormDescriptor plus the common 22-field statement header descriptors and ByteLengthBounds for principals, entitlements, embedded sub-frames, BN254 G2 first messages, and LNP22 Regime B/Regime A ABDLOP slices.
/// Act: invoke schema() on every closed variant of DeliveryStatementFormDescriptor::ALL and DeliveryProofFormDescriptor::ALL.
/// Assert: every schema() returns Ok(FieldFrameSchema) whose descriptors() and max_encoded_bytes() equal the exact specification for all 24 variants.
#[test]
fn all_fourteen_statement_and_ten_proof_form_descriptors_produce_exact_evm_abi_schemas_and_ceilings()
 {
    // Arrange
    let principal_bounds = ByteLengthBounds {
        min_bytes: EVM_PRINCIPAL_ID_BYTES,
        max_bytes: BYTES64_IDENTIFIER_BYTES,
    };
    let entitlement_bounds = ByteLengthBounds {
        min_bytes: EVM_UINT256_ENTITLEMENT_ID_BYTES,
        max_bytes: BYTES64_IDENTIFIER_BYTES,
    };
    let common_header: [FieldDescriptor; 22] = [
        FieldDescriptor::Uint16,
        FieldDescriptor::Uint8,
        FieldDescriptor::Uint8,
        FieldDescriptor::Uint8,
        FieldDescriptor::Uint16,
        FieldDescriptor::Bytes64,
        FieldDescriptor::Uint64,
        FieldDescriptor::Uint8,
        FieldDescriptor::Bytes(principal_bounds),
        FieldDescriptor::Uint8,
        FieldDescriptor::Bytes64,
        FieldDescriptor::Bytes64,
        FieldDescriptor::Uint8,
        FieldDescriptor::Bytes(entitlement_bounds),
        FieldDescriptor::Bytes(entitlement_bounds),
        FieldDescriptor::Uint64,
        FieldDescriptor::Uint64,
        FieldDescriptor::Bytes(principal_bounds),
        FieldDescriptor::Bytes(principal_bounds),
        FieldDescriptor::Uint16,
        FieldDescriptor::Bytes64,
        FieldDescriptor::Uint64,
    ];
    let bls_pk = FieldDescriptor::Bytes(ByteLengthBounds {
        min_bytes: BLS12_381_PUBLIC_KEY_ENCODED_BYTES,
        max_bytes: BLS12_381_PUBLIC_KEY_ENCODED_BYTES,
    });
    let bls_env = FieldDescriptor::Bytes(ByteLengthBounds {
        min_bytes: BLS12_381_ELGAMAL_ENVELOPE_ENCODED_BYTES,
        max_bytes: BLS12_381_ELGAMAL_ENVELOPE_ENCODED_BYTES,
    });
    let bn_pk = FieldDescriptor::Bytes(ByteLengthBounds {
        min_bytes: BN254_PUBLIC_KEY_ENCODED_BYTES,
        max_bytes: BN254_PUBLIC_KEY_ENCODED_BYTES,
    });
    let bn_env = FieldDescriptor::Bytes(ByteLengthBounds {
        min_bytes: BN254_ELGAMAL_ENVELOPE_ENCODED_BYTES,
        max_bytes: BN254_ELGAMAL_ENVELOPE_ENCODED_BYTES,
    });
    let mlwe_pk = FieldDescriptor::Bytes(ByteLengthBounds {
        min_bytes: MIN_MLWE_PUBLIC_KEY_ENCODED_BYTES,
        max_bytes: MAX_MLWE_PUBLIC_KEY_ENCODED_BYTES,
    });
    let mlwe_env = FieldDescriptor::Bytes(ByteLengthBounds {
        min_bytes: MIN_MLWE_ENVELOPE_ENCODED_BYTES,
        max_bytes: MAX_MLWE_ENVELOPE_ENCODED_BYTES,
    });
    let alt_d_pk = FieldDescriptor::Bytes(ByteLengthBounds {
        min_bytes: MIN_ALTERNATIVE_D_PUBLIC_KEY_ENCODED_BYTES,
        max_bytes: MAX_ALTERNATIVE_D_PUBLIC_KEY_ENCODED_BYTES,
    });
    let alt_d_env = FieldDescriptor::Bytes(ByteLengthBounds {
        min_bytes: MIN_ALTERNATIVE_D_ENVELOPE_ENCODED_BYTES,
        max_bytes: MAX_ALTERNATIVE_D_ENVELOPE_ENCODED_BYTES,
    });
    let bn_g2 = FieldDescriptor::Bytes(ByteLengthBounds {
        min_bytes: BN254_EIP197_G2_BYTES,
        max_bytes: BN254_EIP197_G2_BYTES,
    });
    let regime_b_abdlop = FieldDescriptor::Bytes(ByteLengthBounds {
        min_bytes: MIN_LNP22_REGIME_B_PROOF_BYTES,
        max_bytes: MAX_LNP22_REGIME_B_PROOF_BYTES,
    });
    let regime_a_abdlop = FieldDescriptor::Bytes(ByteLengthBounds {
        min_bytes: MIN_LNP22_REGIME_A_PROOF_BYTES,
        max_bytes: MAX_LNP22_REGIME_A_PROOF_BYTES,
    });

    // Act
    let stmt_outcomes =
        DeliveryStatementFormDescriptor::ALL.map(DeliveryStatementFormDescriptor::schema);
    let proof_outcomes = DeliveryProofFormDescriptor::ALL.map(DeliveryProofFormDescriptor::schema);

    // Assert
    for (idx, outcome) in stmt_outcomes.into_iter().enumerate() {
        let schema = outcome.expect("DeliveryStatementFormDescriptor::schema succeeds");
        let mut expected = common_header.to_vec();
        match DeliveryStatementFormDescriptor::ALL[idx] {
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint
            | DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementMint => {
                expected.extend_from_slice(&[bls_pk, bls_env]);
                assert_eq!(
                    schema.max_encoded_bytes(),
                    CHAINED_SCHNORR_BLS12_381_MINT_STATEMENT_MAX_ENCODED_BYTES
                );
            }
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer
            | DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementTransfer => {
                expected.extend_from_slice(&[
                    bls_pk,
                    bls_pk,
                    FieldDescriptor::Bytes64,
                    bls_env,
                    bls_env,
                ]);
                assert_eq!(
                    schema.max_encoded_bytes(),
                    CHAINED_SCHNORR_BLS12_381_TRANSFER_STATEMENT_MAX_ENCODED_BYTES
                );
            }
            DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint
            | DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementMint => {
                expected.extend_from_slice(&[bn_pk, bn_env]);
                assert_eq!(
                    schema.max_encoded_bytes(),
                    CHAINED_SCHNORR_BN254_MINT_STATEMENT_MAX_ENCODED_BYTES
                );
            }
            DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetTransfer
            | DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementTransfer => {
                expected.extend_from_slice(&[
                    bn_pk,
                    bn_pk,
                    FieldDescriptor::Bytes64,
                    bn_env,
                    bn_env,
                ]);
                assert_eq!(
                    schema.max_encoded_bytes(),
                    CHAINED_SCHNORR_BN254_TRANSFER_STATEMENT_MAX_ENCODED_BYTES
                );
            }
            DeliveryStatementFormDescriptor::UnchainedLnp22RegimeBAsset
            | DeliveryStatementFormDescriptor::UnchainedLnp22RegimeAAsset => {
                expected.extend_from_slice(&[mlwe_pk, mlwe_env]);
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_UNCHAINED_LNP22_STATEMENT_ENCODED_BYTES
                );
            }
            DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint
            | DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeAMint => {
                expected.extend_from_slice(&[FieldDescriptor::Bytes64, alt_d_pk, alt_d_env]);
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_ALTERNATIVE_D_MINT_STATEMENT_ENCODED_BYTES
                );
            }
            DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer
            | DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeATransfer => {
                expected.extend_from_slice(&[
                    FieldDescriptor::Bytes64,
                    alt_d_pk,
                    alt_d_pk,
                    FieldDescriptor::Bytes64,
                    alt_d_env,
                    alt_d_env,
                ]);
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_ALTERNATIVE_D_TRANSFER_STATEMENT_ENCODED_BYTES
                );
            }
        }
        assert_eq!(schema.descriptors(), expected.as_slice());
    }

    for (idx, outcome) in proof_outcomes.into_iter().enumerate() {
        let schema = outcome.expect("DeliveryProofFormDescriptor::schema succeeds");
        match DeliveryProofFormDescriptor::ALL[idx] {
            DeliveryProofFormDescriptor::SchnorrG2DirectMint => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    SCHNORR_G2_DIRECT_MINT_PROOF_ENCODED_BYTES
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                    ]
                );
            }
            DeliveryProofFormDescriptor::SchnorrG2DirectTransfer => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    SCHNORR_G2_DIRECT_TRANSFER_PROOF_ENCODED_BYTES
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                    ]
                );
            }
            DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    SCHNORR_BN254_G2_FIRST_MESSAGE_MINT_PROOF_ENCODED_BYTES
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        bn_g2,
                        bn_g2,
                        bn_g2,
                    ]
                );
            }
            DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageTransfer => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    SCHNORR_BN254_G2_FIRST_MESSAGE_TRANSFER_PROOF_ENCODED_BYTES
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        bn_g2,
                        bn_g2,
                        bn_g2,
                    ]
                );
            }
            DeliveryProofFormDescriptor::Lnp22VeRegimeB => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_LNP22_REGIME_B_PROOF_ENCODED_BYTES
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        regime_b_abdlop,
                    ]
                );
            }
            DeliveryProofFormDescriptor::Lnp22VeRegimeA => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_LNP22_REGIME_A_PROOF_ENCODED_BYTES
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        regime_a_abdlop,
                    ]
                );
            }
            DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBMint => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_ALTERNATIVE_D_REGIME_B_MINT_PROOF_ENCODED_BYTES
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        regime_b_abdlop,
                    ]
                );
            }
            DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBTransfer => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_ALTERNATIVE_D_REGIME_B_TRANSFER_PROOF_ENCODED_BYTES
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        regime_b_abdlop,
                    ]
                );
            }
            DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeAMint => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_ALTERNATIVE_D_REGIME_A_MINT_PROOF_ENCODED_BYTES
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        regime_a_abdlop,
                    ]
                );
            }
            DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeATransfer => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_ALTERNATIVE_D_REGIME_A_TRANSFER_PROOF_ENCODED_BYTES
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint16,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        regime_a_abdlop,
                    ]
                );
            }
        }
    }
} // all_fourteen_statement_and_ten_proof_form_descriptors_produce_exact_evm_abi_schemas_and_ceilings
