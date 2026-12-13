//! Unit tests for `<*FormDescriptor>::schema` field-descriptor sequences and `EvmAbiCodec` frame ceilings across all 30 closed credential-form descriptors (`CR-08`, `XA-01`).

#![allow(clippy::expect_used, clippy::panic)]

use canonical_codec::field_frame::{ByteLengthBounds, FieldDescriptor};

use super::{
    BLS12_381_CREDENTIAL_ENCODED_BYTES, BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES,
    BLS12_381_PARAMETER_SET_ENCODED_BYTES, BN254_CREDENTIAL_ENCODED_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES, BN254_PARAMETER_SET_ENCODED_BYTES,
    BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES, BONEH_BOYEN_MINT_WITNESS_ENCODED_BYTES,
    BONEH_BOYEN_TRANSFER_WITNESS_ENCODED_BYTES, CredentialProductFormDescriptor,
    IssuanceSecretFormDescriptor, MAX_ALTERNATIVE_D_CREDENTIAL_ENCODED_BYTES,
    MAX_ALTERNATIVE_D_ISSUANCE_SECRET_ENCODED_BYTES, MAX_ALTERNATIVE_D_MINT_WITNESS_ENCODED_BYTES,
    MAX_ALTERNATIVE_D_PARAMETER_SET_ENCODED_BYTES,
    MAX_ALTERNATIVE_D_TRANSFER_WITNESS_ENCODED_BYTES, MAX_C12_MP_COSET_PERTURBATION_R_BYTES,
    MAX_C12_MP_CREDENTIAL_E_REST_BYTES, MAX_C12_MP_CREDENTIAL_ENCODED_BYTES,
    MAX_C12_MP_HINT_Z_PUB_BYTES, MAX_C12_MP_ISSUANCE_SECRET_ENCODED_BYTES,
    MAX_C12_MP_MATRIX_A_BYTES, MAX_C12_MP_MINT_WITNESS_ENCODED_BYTES,
    MAX_C12_MP_PARAMETER_SET_ENCODED_BYTES, MAX_C12_MP_SYNDROME_U_BYTES,
    MAX_C12_MP_TRANSFER_WITNESS_ENCODED_BYTES, MAX_C12_MP_TRAPDOOR_T0_BYTES,
    MIN_C12_MP_COSET_PERTURBATION_R_BYTES, MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
    MIN_C12_MP_HINT_Z_PUB_BYTES, MIN_C12_MP_MATRIX_A_BYTES, MIN_C12_MP_SYNDROME_U_BYTES,
    MIN_C12_MP_TRAPDOOR_T0_BYTES, ParameterSetFormDescriptor, ReissueWitnessFormDescriptor,
    WitnessOrigin,
};

/// Covers: CR-08, XA-01, BRANCH-FORM-DESCRIPTOR-SCHEMA
/// Contract: schema(self) across all 30 closed variants of ParameterSetFormDescriptor, IssuanceSecretFormDescriptor, CredentialProductFormDescriptor, and ReissueWitnessFormDescriptor builds a validated FieldFrameSchema with exact field descriptors and max_encoded_bytes ceiling.
/// Arrange: ALL variants across ParameterSetFormDescriptor (6), IssuanceSecretFormDescriptor (6), CredentialProductFormDescriptor (6), and ReissueWitnessFormDescriptor (12).
/// Act: invoke schema() on every closed form-descriptor variant.
/// Assert: every schema() call returns Ok(FieldFrameSchema) matching its exact declared FieldDescriptor sequence and max_encoded_bytes ceiling constant.
#[test]
fn all_thirty_form_descriptors_produce_exact_evm_abi_field_frame_schemas_and_ceilings() {
    // Arrange
    let matrix_bounds = ByteLengthBounds {
        min_bytes: MIN_C12_MP_MATRIX_A_BYTES,
        max_bytes: MAX_C12_MP_MATRIX_A_BYTES,
    };
    let syndrome_bounds = ByteLengthBounds {
        min_bytes: MIN_C12_MP_SYNDROME_U_BYTES,
        max_bytes: MAX_C12_MP_SYNDROME_U_BYTES,
    };
    let hint_bounds = ByteLengthBounds {
        min_bytes: MIN_C12_MP_HINT_Z_PUB_BYTES,
        max_bytes: MAX_C12_MP_HINT_Z_PUB_BYTES,
    };
    let trapdoor_bounds = ByteLengthBounds {
        min_bytes: MIN_C12_MP_TRAPDOOR_T0_BYTES,
        max_bytes: MAX_C12_MP_TRAPDOOR_T0_BYTES,
    };
    let e_rest_bounds = ByteLengthBounds {
        min_bytes: MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
        max_bytes: MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
    };
    let coset_bounds = ByteLengthBounds {
        min_bytes: MIN_C12_MP_COSET_PERTURBATION_R_BYTES,
        max_bytes: MAX_C12_MP_COSET_PERTURBATION_R_BYTES,
    };
    let bls_g1_bounds = ByteLengthBounds {
        min_bytes: BLS12_381_EIP2537_G1_BYTES,
        max_bytes: BLS12_381_EIP2537_G1_BYTES,
    };
    let bls_g2_bounds = ByteLengthBounds {
        min_bytes: BLS12_381_EIP2537_G2_BYTES,
        max_bytes: BLS12_381_EIP2537_G2_BYTES,
    };
    let bn_g1_bounds = ByteLengthBounds {
        min_bytes: BN254_EIP196_G1_BYTES,
        max_bytes: BN254_EIP196_G1_BYTES,
    };
    let bn_g2_bounds = ByteLengthBounds {
        min_bytes: BN254_EIP197_G2_BYTES,
        max_bytes: BN254_EIP197_G2_BYTES,
    };

    // Act
    let param_schemas = ParameterSetFormDescriptor::ALL.map(|d| (d, d.schema()));
    let sec_schemas = IssuanceSecretFormDescriptor::ALL.map(|d| (d, d.schema()));
    let cred_schemas = CredentialProductFormDescriptor::ALL.map(|d| (d, d.schema()));
    let wit_schemas = ReissueWitnessFormDescriptor::ALL.map(|d| (d, d.schema()));

    // Assert
    for (desc, outcome) in param_schemas {
        let schema = outcome.expect("ParameterSetFormDescriptor::schema succeeds");
        match desc {
            ParameterSetFormDescriptor::C12MpAsset => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_C12_MP_PARAMETER_SET_ENCODED_BYTES
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(matrix_bounds),
                        FieldDescriptor::Bytes(syndrome_bounds),
                        FieldDescriptor::Bytes(hint_bounds),
                    ]
                );
            }
            ParameterSetFormDescriptor::BonehBoyenBls12_381Asset
            | ParameterSetFormDescriptor::BonehBoyenBls12_381Entitlement => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    BLS12_381_PARAMETER_SET_ENCODED_BYTES
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(bls_g1_bounds),
                        FieldDescriptor::Bytes(bls_g1_bounds),
                        FieldDescriptor::Bytes(bls_g1_bounds),
                        FieldDescriptor::Bytes(bls_g2_bounds),
                        FieldDescriptor::Bytes(bls_g2_bounds),
                    ]
                );
            }
            ParameterSetFormDescriptor::BonehBoyenBn254Asset
            | ParameterSetFormDescriptor::BonehBoyenBn254Entitlement => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    BN254_PARAMETER_SET_ENCODED_BYTES
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(bn_g1_bounds),
                        FieldDescriptor::Bytes(bn_g1_bounds),
                        FieldDescriptor::Bytes(bn_g1_bounds),
                        FieldDescriptor::Bytes(bn_g2_bounds),
                        FieldDescriptor::Bytes(bn_g2_bounds),
                    ]
                );
            }
            ParameterSetFormDescriptor::AlternativeDDualEntitlement => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_ALTERNATIVE_D_PARAMETER_SET_ENCODED_BYTES
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(matrix_bounds),
                        FieldDescriptor::Bytes(syndrome_bounds),
                        FieldDescriptor::Bytes(hint_bounds),
                        FieldDescriptor::Bytes(bls_g1_bounds),
                        FieldDescriptor::Bytes(bls_g1_bounds),
                        FieldDescriptor::Bytes(bls_g1_bounds),
                        FieldDescriptor::Bytes(bls_g2_bounds),
                        FieldDescriptor::Bytes(bls_g2_bounds),
                    ]
                );
            }
        }
    }

    for (desc, outcome) in sec_schemas {
        let schema = outcome.expect("IssuanceSecretFormDescriptor::schema succeeds");
        match desc {
            IssuanceSecretFormDescriptor::C12MpAsset => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_C12_MP_ISSUANCE_SECRET_ENCODED_BYTES
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(trapdoor_bounds),
                    ]
                );
            }
            IssuanceSecretFormDescriptor::AlternativeDDualEntitlement => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_ALTERNATIVE_D_ISSUANCE_SECRET_ENCODED_BYTES
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(trapdoor_bounds),
                        FieldDescriptor::Bytes32,
                    ]
                );
            }
            _ => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes32,
                    ]
                );
            }
        }
    }

    for (desc, outcome) in cred_schemas {
        let schema = outcome.expect("CredentialProductFormDescriptor::schema succeeds");
        match desc {
            CredentialProductFormDescriptor::C12MpAsset => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_C12_MP_CREDENTIAL_ENCODED_BYTES
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(e_rest_bounds),
                    ]
                );
            }
            CredentialProductFormDescriptor::BonehBoyenBls12_381Asset
            | CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    BLS12_381_CREDENTIAL_ENCODED_BYTES
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(bls_g1_bounds),
                        FieldDescriptor::Bytes(bls_g2_bounds),
                    ]
                );
            }
            CredentialProductFormDescriptor::BonehBoyenBn254Asset
            | CredentialProductFormDescriptor::BonehBoyenBn254Entitlement => {
                assert_eq!(schema.max_encoded_bytes(), BN254_CREDENTIAL_ENCODED_BYTES);
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(bn_g1_bounds),
                        FieldDescriptor::Bytes(bn_g2_bounds),
                    ]
                );
            }
            CredentialProductFormDescriptor::AlternativeDDualEntitlement => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_ALTERNATIVE_D_CREDENTIAL_ENCODED_BYTES
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(e_rest_bounds),
                        FieldDescriptor::Bytes(bls_g1_bounds),
                        FieldDescriptor::Bytes(bls_g2_bounds),
                    ]
                );
            }
        }
    }

    for (desc, outcome) in wit_schemas {
        let schema = outcome.expect("ReissueWitnessFormDescriptor::schema succeeds");
        match desc {
            ReissueWitnessFormDescriptor::C12MpAssetMint => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_C12_MP_MINT_WITNESS_ENCODED_BYTES
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(e_rest_bounds),
                    ]
                );
            }
            ReissueWitnessFormDescriptor::C12MpAssetTransfer => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_C12_MP_TRANSFER_WITNESS_ENCODED_BYTES
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(e_rest_bounds),
                        FieldDescriptor::Bytes(coset_bounds),
                    ]
                );
            }
            ReissueWitnessFormDescriptor::AlternativeDDualEntitlementMint => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_ALTERNATIVE_D_MINT_WITNESS_ENCODED_BYTES
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(e_rest_bounds),
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes32,
                    ]
                );
            }
            ReissueWitnessFormDescriptor::AlternativeDDualEntitlementTransfer => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_ALTERNATIVE_D_TRANSFER_WITNESS_ENCODED_BYTES
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(e_rest_bounds),
                        FieldDescriptor::Bytes(coset_bounds),
                        FieldDescriptor::Bytes32,
                    ]
                );
            }
            _ => match desc.witness_origin() {
                WitnessOrigin::MintIssuance => {
                    assert_eq!(
                        schema.max_encoded_bytes(),
                        BONEH_BOYEN_MINT_WITNESS_ENCODED_BYTES
                    );
                    assert_eq!(
                        schema.descriptors(),
                        &[
                            FieldDescriptor::Uint8,
                            FieldDescriptor::Uint8,
                            FieldDescriptor::Uint8,
                            FieldDescriptor::Bytes64,
                            FieldDescriptor::Bytes32,
                            FieldDescriptor::Bytes32,
                        ]
                    );
                }
                WitnessOrigin::TransferReissue => {
                    assert_eq!(
                        schema.max_encoded_bytes(),
                        BONEH_BOYEN_TRANSFER_WITNESS_ENCODED_BYTES
                    );
                    assert_eq!(
                        schema.descriptors(),
                        &[
                            FieldDescriptor::Uint8,
                            FieldDescriptor::Uint8,
                            FieldDescriptor::Uint8,
                            FieldDescriptor::Bytes64,
                            FieldDescriptor::Bytes32,
                        ]
                    );
                }
            },
        }
    }
} // all_thirty_form_descriptors_produce_exact_evm_abi_field_frame_schemas_and_ceilings
