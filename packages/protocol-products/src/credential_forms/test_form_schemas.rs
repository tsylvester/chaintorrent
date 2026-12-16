//! Unit tests for `<*FormDescriptor>::schema` field-descriptor sequences and `EvmAbiCodec` frame ceilings across all 35 closed credential-form descriptors (`CR-08@v3`, `XA-01@v3`).

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use canonical_codec::field_frame::{
    ByteLengthBoundsOverrides, FieldDescriptor, build_byte_length_bounds,
};

use super::{
    BLS12_381_CREDENTIAL_ABI_BYTES, BLS12_381_CREDENTIAL_ENCODED_BYTES, BLS12_381_EIP2537_G1_BYTES,
    BLS12_381_EIP2537_G2_BYTES, BLS12_381_PARAMETER_SET_ABI_BYTES,
    BLS12_381_PARAMETER_SET_ENCODED_BYTES, BN254_CREDENTIAL_ABI_BYTES,
    BN254_CREDENTIAL_ENCODED_BYTES, BN254_EIP196_G1_BYTES, BN254_EIP197_G2_BYTES,
    BN254_PARAMETER_SET_ABI_BYTES, BN254_PARAMETER_SET_ENCODED_BYTES,
    BONEH_BOYEN_ISSUANCE_SECRET_ABI_BYTES, BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES,
    BONEH_BOYEN_MINT_WITNESS_ABI_BYTES, BONEH_BOYEN_MINT_WITNESS_ENCODED_BYTES,
    BONEH_BOYEN_TRANSFER_WITNESS_ABI_BYTES, BONEH_BOYEN_TRANSFER_WITNESS_ENCODED_BYTES,
    CredentialProductFormDescriptor, ENCODING_VERSION_TAG_BYTES, IssuanceSecretFormDescriptor,
    MAX_ALTERNATIVE_D_CREDENTIAL_ABI_BYTES, MAX_ALTERNATIVE_D_CREDENTIAL_ENCODED_BYTES,
    MAX_ALTERNATIVE_D_ISSUANCE_SECRET_ABI_BYTES, MAX_ALTERNATIVE_D_ISSUANCE_SECRET_ENCODED_BYTES,
    MAX_ALTERNATIVE_D_MINT_WITNESS_ABI_BYTES, MAX_ALTERNATIVE_D_MINT_WITNESS_ENCODED_BYTES,
    MAX_ALTERNATIVE_D_PARAMETER_SET_ABI_BYTES, MAX_ALTERNATIVE_D_PARAMETER_SET_ENCODED_BYTES,
    MAX_ALTERNATIVE_D_TRANSFER_WITNESS_ABI_BYTES, MAX_ALTERNATIVE_D_TRANSFER_WITNESS_ENCODED_BYTES,
    MAX_C12_MP_COSET_PERTURBATION_R_BYTES, MAX_C12_MP_CREDENTIAL_ABI_BYTES,
    MAX_C12_MP_CREDENTIAL_E_REST_BYTES, MAX_C12_MP_CREDENTIAL_ENCODED_BYTES,
    MAX_C12_MP_HINT_Z_PUB_BYTES, MAX_C12_MP_ISSUANCE_SECRET_ABI_BYTES,
    MAX_C12_MP_ISSUANCE_SECRET_ENCODED_BYTES, MAX_C12_MP_MATRIX_A_BYTES,
    MAX_C12_MP_MINT_WITNESS_ABI_BYTES, MAX_C12_MP_MINT_WITNESS_ENCODED_BYTES,
    MAX_C12_MP_PARAMETER_SET_ABI_BYTES, MAX_C12_MP_PARAMETER_SET_ENCODED_BYTES,
    MAX_C12_MP_SYNDROME_U_BYTES, MAX_C12_MP_TRANSFER_WITNESS_ABI_BYTES,
    MAX_C12_MP_TRANSFER_WITNESS_ENCODED_BYTES, MAX_C12_MP_TRAPDOOR_T0_BYTES,
    MIN_C12_MP_COSET_PERTURBATION_R_BYTES, MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
    MIN_C12_MP_HINT_Z_PUB_BYTES, MIN_C12_MP_MATRIX_A_BYTES, MIN_C12_MP_SYNDROME_U_BYTES,
    MIN_C12_MP_TRAPDOOR_T0_BYTES, ParameterSetFormDescriptor, ReissueWitnessFormDescriptor,
};

/// Covers: CR-08@v3, XA-01@v3, BRANCH-FORM-DESCRIPTOR-SCHEMA@v3
/// Contract: schema(self) across all 35 closed variants of ParameterSetFormDescriptor (7), IssuanceSecretFormDescriptor (7), CredentialProductFormDescriptor (7), and ReissueWitnessFormDescriptor (14) builds a validated FieldFrameSchema with exact field descriptors and *ABI_BYTES max_encoded_bytes ceiling (including 942_400 and 943_616 enclosing 786_432-byte MAX_C12_MP_MATRIX_A_BYTES) distinct from 1 + *ABI_BYTES *ENCODED_BYTES versioned product ceilings (942_401 and 943_617).
/// Arrange: built ByteLengthBounds fixtures and ALL variants across ParameterSetFormDescriptor (7), IssuanceSecretFormDescriptor (7), CredentialProductFormDescriptor (7), and ReissueWitnessFormDescriptor (14).
/// Act: invoke schema() on every closed form-descriptor variant.
/// Assert: MAX_C12_MP_MATRIX_A_BYTES equals 786_432, parameter-set ABI/versioned ceilings equal 942_400/942_401 and 943_616/943_617, every schema() call returns Ok(FieldFrameSchema) matching its exact declared FieldDescriptor sequence and *ABI_BYTES ceiling constant, and every *ENCODED_BYTES ceiling equals ENCODING_VERSION_TAG_BYTES + *ABI_BYTES.
#[test]
fn all_thirty_five_form_descriptors_produce_exact_evm_abi_field_frame_schemas_and_ceilings() {
    // Arrange
    let matrix_bounds = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(MIN_C12_MP_MATRIX_A_BYTES),
        max_bytes: Some(MAX_C12_MP_MATRIX_A_BYTES),
    });
    let syndrome_bounds = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(MIN_C12_MP_SYNDROME_U_BYTES),
        max_bytes: Some(MAX_C12_MP_SYNDROME_U_BYTES),
    });
    let hint_bounds = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(MIN_C12_MP_HINT_Z_PUB_BYTES),
        max_bytes: Some(MAX_C12_MP_HINT_Z_PUB_BYTES),
    });
    let trapdoor_bounds = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(MIN_C12_MP_TRAPDOOR_T0_BYTES),
        max_bytes: Some(MAX_C12_MP_TRAPDOOR_T0_BYTES),
    });
    let e_rest_bounds = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(MIN_C12_MP_CREDENTIAL_E_REST_BYTES),
        max_bytes: Some(MAX_C12_MP_CREDENTIAL_E_REST_BYTES),
    });
    let coset_bounds = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(MIN_C12_MP_COSET_PERTURBATION_R_BYTES),
        max_bytes: Some(MAX_C12_MP_COSET_PERTURBATION_R_BYTES),
    });
    let bls_g1_bounds = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(BLS12_381_EIP2537_G1_BYTES),
        max_bytes: Some(BLS12_381_EIP2537_G1_BYTES),
    });
    let bls_g2_bounds = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(BLS12_381_EIP2537_G2_BYTES),
        max_bytes: Some(BLS12_381_EIP2537_G2_BYTES),
    });
    let bn_g1_bounds = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(BN254_EIP196_G1_BYTES),
        max_bytes: Some(BN254_EIP196_G1_BYTES),
    });
    let bn_g2_bounds = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(BN254_EIP197_G2_BYTES),
        max_bytes: Some(BN254_EIP197_G2_BYTES),
    });

    // Act
    let param_schemas = ParameterSetFormDescriptor::ALL.map(|d| (d, d.schema()));
    let sec_schemas = IssuanceSecretFormDescriptor::ALL.map(|d| (d, d.schema()));
    let cred_schemas = CredentialProductFormDescriptor::ALL.map(|d| (d, d.schema()));
    let wit_schemas = ReissueWitnessFormDescriptor::ALL.map(|d| (d, d.schema()));

    // Assert
    assert_eq!(MAX_C12_MP_MATRIX_A_BYTES, 786_432);
    assert_eq!(MAX_C12_MP_PARAMETER_SET_ABI_BYTES, 942_400);
    assert_eq!(MAX_C12_MP_PARAMETER_SET_ENCODED_BYTES, 942_401);
    assert_eq!(MAX_ALTERNATIVE_D_PARAMETER_SET_ABI_BYTES, 943_616);
    assert_eq!(MAX_ALTERNATIVE_D_PARAMETER_SET_ENCODED_BYTES, 943_617);
    for (desc, outcome) in param_schemas {
        let schema = outcome.expect("ParameterSetFormDescriptor::schema succeeds");
        match desc {
            ParameterSetFormDescriptor::C12MpCat5Asset
            | ParameterSetFormDescriptor::C12MpCat3Asset => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_C12_MP_PARAMETER_SET_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES + MAX_C12_MP_PARAMETER_SET_ABI_BYTES,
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
                    BLS12_381_PARAMETER_SET_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES + BLS12_381_PARAMETER_SET_ABI_BYTES,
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
                assert_eq!(schema.max_encoded_bytes(), BN254_PARAMETER_SET_ABI_BYTES);
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES + BN254_PARAMETER_SET_ABI_BYTES,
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
                    MAX_ALTERNATIVE_D_PARAMETER_SET_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES + MAX_ALTERNATIVE_D_PARAMETER_SET_ABI_BYTES,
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
            IssuanceSecretFormDescriptor::C12MpCat5Asset
            | IssuanceSecretFormDescriptor::C12MpCat3Asset => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_C12_MP_ISSUANCE_SECRET_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES + MAX_C12_MP_ISSUANCE_SECRET_ABI_BYTES,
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
                    MAX_ALTERNATIVE_D_ISSUANCE_SECRET_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES + MAX_ALTERNATIVE_D_ISSUANCE_SECRET_ABI_BYTES,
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
            IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset
            | IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement
            | IssuanceSecretFormDescriptor::BonehBoyenBn254Asset
            | IssuanceSecretFormDescriptor::BonehBoyenBn254Entitlement => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    BONEH_BOYEN_ISSUANCE_SECRET_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES + BONEH_BOYEN_ISSUANCE_SECRET_ABI_BYTES,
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
            CredentialProductFormDescriptor::C12MpCat5Asset
            | CredentialProductFormDescriptor::C12MpCat3Asset => {
                assert_eq!(schema.max_encoded_bytes(), MAX_C12_MP_CREDENTIAL_ABI_BYTES);
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES + MAX_C12_MP_CREDENTIAL_ABI_BYTES,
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
                assert_eq!(schema.max_encoded_bytes(), BLS12_381_CREDENTIAL_ABI_BYTES);
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES + BLS12_381_CREDENTIAL_ABI_BYTES,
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
                assert_eq!(schema.max_encoded_bytes(), BN254_CREDENTIAL_ABI_BYTES);
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES + BN254_CREDENTIAL_ABI_BYTES,
                    BN254_CREDENTIAL_ENCODED_BYTES
                );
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
                    MAX_ALTERNATIVE_D_CREDENTIAL_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES + MAX_ALTERNATIVE_D_CREDENTIAL_ABI_BYTES,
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
            ReissueWitnessFormDescriptor::C12MpCat5AssetMint
            | ReissueWitnessFormDescriptor::C12MpCat3AssetMint => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_C12_MP_MINT_WITNESS_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES + MAX_C12_MP_MINT_WITNESS_ABI_BYTES,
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
            ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer
            | ReissueWitnessFormDescriptor::C12MpCat3AssetTransfer => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_C12_MP_TRANSFER_WITNESS_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES + MAX_C12_MP_TRANSFER_WITNESS_ABI_BYTES,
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
                    MAX_ALTERNATIVE_D_MINT_WITNESS_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES + MAX_ALTERNATIVE_D_MINT_WITNESS_ABI_BYTES,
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
                    MAX_ALTERNATIVE_D_TRANSFER_WITNESS_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES + MAX_ALTERNATIVE_D_TRANSFER_WITNESS_ABI_BYTES,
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
            ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint
            | ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementMint
            | ReissueWitnessFormDescriptor::BonehBoyenBn254AssetMint
            | ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementMint => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    BONEH_BOYEN_MINT_WITNESS_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES + BONEH_BOYEN_MINT_WITNESS_ABI_BYTES,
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
            ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetTransfer
            | ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementTransfer
            | ReissueWitnessFormDescriptor::BonehBoyenBn254AssetTransfer
            | ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementTransfer => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    BONEH_BOYEN_TRANSFER_WITNESS_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES + BONEH_BOYEN_TRANSFER_WITNESS_ABI_BYTES,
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
        }
    }
} // all_thirty_five_form_descriptors_produce_exact_evm_abi_field_frame_schemas_and_ceilings
