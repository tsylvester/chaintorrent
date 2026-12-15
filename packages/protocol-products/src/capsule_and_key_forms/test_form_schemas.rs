//! Unit tests for `<*FormDescriptor>::schema` field-descriptor sequences, `*ABI_BYTES` schema ceilings, and `1 + *ABI_BYTES` `*ENCODED_BYTES` versioned ceilings across all 31 closed capsule and key form descriptors (`CR-06@v2`, `CR-08@v2`, `R01`, `XA-01@v2`).

#![allow(clippy::expect_used, clippy::panic)]

use canonical_codec::field_frame::{ByteLengthBounds, FieldDescriptor};

use crate::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES,
};

use super::{
    BLS12_381_CAPSULE_ABI_BYTES, BLS12_381_CAPSULE_ENCODED_BYTES,
    BLS12_381_ENCAPSULATED_KEY_ABI_BYTES, BLS12_381_ENCAPSULATED_KEY_ENCODED_BYTES,
    BLS12_381_GT_ENCAPSULATED_KEY_BYTES, BLS12_381_SIDECAR_ENTRY_ABI_BYTES,
    BLS12_381_SIDECAR_ENTRY_ENCODED_BYTES, BN254_CAPSULE_ABI_BYTES, BN254_CAPSULE_ENCODED_BYTES,
    BN254_ENCAPSULATED_KEY_ABI_BYTES, BN254_ENCAPSULATED_KEY_ENCODED_BYTES,
    BN254_GT_ENCAPSULATED_KEY_BYTES, BN254_SIDECAR_ENTRY_ABI_BYTES,
    BN254_SIDECAR_ENTRY_ENCODED_BYTES, BYTES64_ENCAPSULATED_KEY_ABI_BYTES,
    BYTES64_ENCAPSULATED_KEY_ENCODED_BYTES, CapsuleFormDescriptor, ENCODING_VERSION_TAG_BYTES,
    EncapsulatedKeyFormDescriptor, FormDescriptorSchemaReturn, MAX_ALTERNATIVE_D_CAPSULE_ABI_BYTES,
    MAX_ALTERNATIVE_D_CAPSULE_ENCODED_BYTES, MAX_ALTERNATIVE_D_SIDECAR_ENTRY_ABI_BYTES,
    MAX_ALTERNATIVE_D_SIDECAR_ENTRY_ENCODED_BYTES, MAX_C12_MP_CAPSULE_ABI_BYTES,
    MAX_C12_MP_CAPSULE_C_A_BYTES, MAX_C12_MP_CAPSULE_C_U_BYTES, MAX_C12_MP_CAPSULE_ENCODED_BYTES,
    MAX_C12_MP_SIDECAR_ENTRY_ABI_BYTES, MAX_C12_MP_SIDECAR_ENTRY_ENCODED_BYTES,
    MIN_C12_MP_CAPSULE_C_A_BYTES, MIN_C12_MP_CAPSULE_C_U_BYTES, PIECE_GROUP_KEY_ABI_BYTES,
    PIECE_GROUP_KEY_ENCODED_BYTES, PieceGroupKeyFormDescriptor, SidecarEntryFormDescriptor,
    WRAPPED_PIECE_GROUP_KEY_ABI_BYTES, WRAPPED_PIECE_GROUP_KEY_ENCODED_BYTES,
    WrappedPieceGroupKeyFormDescriptor,
};

struct EvaluatedSchema<D> {
    descriptor: D,
    outcome: FormDescriptorSchemaReturn,
}

/// Covers: CR-06@v2, CR-08@v2, R01, XA-01@v2, BRANCH-FORM-DESCRIPTOR-SCHEMA@v2
/// Contract: schema(self) across all 31 closed variants of CapsuleFormDescriptor (7), EncapsulatedKeyFormDescriptor (7), PieceGroupKeyFormDescriptor (2), WrappedPieceGroupKeyFormDescriptor (4), and SidecarEntryFormDescriptor (11) builds a validated FieldFrameSchema with exact O(1) field descriptors and *ABI_BYTES max_encoded_bytes ceiling distinct from the 1 + *ABI_BYTES *ENCODED_BYTES versioned ceiling.
/// Arrange: ALL variants across all five closed *FormDescriptor sets and expected ByteLengthBounds for C12-MP c_a/c_u, BLS12-381 G1/G2/GT, and BN254 G1/G2/GT payloads.
/// Act: invoke schema() on every closed form-descriptor variant across all five descriptor sets.
/// Assert: every schema() call returns Ok(FieldFrameSchema) matching its exact declared FieldDescriptor slice, exact *ABI_BYTES max_encoded_bytes ceiling, and checked 1 + *ABI_BYTES *ENCODED_BYTES versioned ceiling.
#[test]
fn all_thirty_one_form_descriptors_produce_exact_evm_abi_field_frame_schemas_and_ceilings() {
    // Arrange
    let c_a_bounds = ByteLengthBounds {
        min_bytes: MIN_C12_MP_CAPSULE_C_A_BYTES,
        max_bytes: MAX_C12_MP_CAPSULE_C_A_BYTES,
    };
    let c_u_bounds = ByteLengthBounds {
        min_bytes: MIN_C12_MP_CAPSULE_C_U_BYTES,
        max_bytes: MAX_C12_MP_CAPSULE_C_U_BYTES,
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
    let bls_gt_bounds = ByteLengthBounds {
        min_bytes: BLS12_381_GT_ENCAPSULATED_KEY_BYTES,
        max_bytes: BLS12_381_GT_ENCAPSULATED_KEY_BYTES,
    };
    let bn_gt_bounds = ByteLengthBounds {
        min_bytes: BN254_GT_ENCAPSULATED_KEY_BYTES,
        max_bytes: BN254_GT_ENCAPSULATED_KEY_BYTES,
    };

    // Act
    let capsule_schemas = CapsuleFormDescriptor::ALL.map(|descriptor| EvaluatedSchema {
        descriptor,
        outcome: descriptor.schema(),
    });
    let ek_schemas = EncapsulatedKeyFormDescriptor::ALL.map(|descriptor| EvaluatedSchema {
        descriptor,
        outcome: descriptor.schema(),
    });
    let pgk_schemas = PieceGroupKeyFormDescriptor::ALL.map(|descriptor| EvaluatedSchema {
        descriptor,
        outcome: descriptor.schema(),
    });
    let wpgk_schemas = WrappedPieceGroupKeyFormDescriptor::ALL.map(|descriptor| EvaluatedSchema {
        descriptor,
        outcome: descriptor.schema(),
    });
    let sidecar_schemas = SidecarEntryFormDescriptor::ALL.map(|descriptor| EvaluatedSchema {
        descriptor,
        outcome: descriptor.schema(),
    });

    // Assert
    for entry in capsule_schemas {
        let schema = entry
            .outcome
            .expect("CapsuleFormDescriptor::schema succeeds");
        match entry.descriptor {
            CapsuleFormDescriptor::C12MpCat5Asset | CapsuleFormDescriptor::C12MpCat3Asset => {
                assert_eq!(schema.max_encoded_bytes(), MAX_C12_MP_CAPSULE_ABI_BYTES);
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES.checked_add(schema.max_encoded_bytes()),
                    Some(MAX_C12_MP_CAPSULE_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(c_a_bounds),
                        FieldDescriptor::Bytes(c_u_bounds),
                    ]
                );
            }
            CapsuleFormDescriptor::BonehBoyenBls12_381Asset
            | CapsuleFormDescriptor::BonehBoyenBls12_381Entitlement => {
                assert_eq!(schema.max_encoded_bytes(), BLS12_381_CAPSULE_ABI_BYTES);
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES.checked_add(schema.max_encoded_bytes()),
                    Some(BLS12_381_CAPSULE_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(bls_g2_bounds),
                        FieldDescriptor::Bytes(bls_g1_bounds),
                        FieldDescriptor::Bytes(bls_g1_bounds),
                    ]
                );
            }
            CapsuleFormDescriptor::BonehBoyenBn254Asset
            | CapsuleFormDescriptor::BonehBoyenBn254Entitlement => {
                assert_eq!(schema.max_encoded_bytes(), BN254_CAPSULE_ABI_BYTES);
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES.checked_add(schema.max_encoded_bytes()),
                    Some(BN254_CAPSULE_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(bn_g2_bounds),
                        FieldDescriptor::Bytes(bn_g1_bounds),
                        FieldDescriptor::Bytes(bn_g1_bounds),
                    ]
                );
            }
            CapsuleFormDescriptor::AlternativeDDualEntitlement => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_ALTERNATIVE_D_CAPSULE_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES.checked_add(schema.max_encoded_bytes()),
                    Some(MAX_ALTERNATIVE_D_CAPSULE_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(c_a_bounds),
                        FieldDescriptor::Bytes(c_u_bounds),
                        FieldDescriptor::Bytes(bls_g2_bounds),
                        FieldDescriptor::Bytes(bls_g1_bounds),
                        FieldDescriptor::Bytes(bls_g1_bounds),
                    ]
                );
            }
        }
    }

    for entry in ek_schemas {
        let schema = entry
            .outcome
            .expect("EncapsulatedKeyFormDescriptor::schema succeeds");
        match entry.descriptor {
            EncapsulatedKeyFormDescriptor::C12MpCat5Asset
            | EncapsulatedKeyFormDescriptor::C12MpCat3Asset
            | EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    BYTES64_ENCAPSULATED_KEY_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES.checked_add(schema.max_encoded_bytes()),
                    Some(BYTES64_ENCAPSULATED_KEY_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                    ]
                );
            }
            EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset
            | EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Entitlement => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    BLS12_381_ENCAPSULATED_KEY_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES.checked_add(schema.max_encoded_bytes()),
                    Some(BLS12_381_ENCAPSULATED_KEY_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(bls_gt_bounds),
                    ]
                );
            }
            EncapsulatedKeyFormDescriptor::BonehBoyenBn254Asset
            | EncapsulatedKeyFormDescriptor::BonehBoyenBn254Entitlement => {
                assert_eq!(schema.max_encoded_bytes(), BN254_ENCAPSULATED_KEY_ABI_BYTES);
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES.checked_add(schema.max_encoded_bytes()),
                    Some(BN254_ENCAPSULATED_KEY_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes(bn_gt_bounds),
                    ]
                );
            }
        }
    }

    for entry in pgk_schemas {
        let schema = entry
            .outcome
            .expect("PieceGroupKeyFormDescriptor::schema succeeds");
        assert_eq!(schema.max_encoded_bytes(), PIECE_GROUP_KEY_ABI_BYTES);
        assert_eq!(
            ENCODING_VERSION_TAG_BYTES.checked_add(schema.max_encoded_bytes()),
            Some(PIECE_GROUP_KEY_ENCODED_BYTES)
        );
        assert_eq!(
            schema.descriptors(),
            &[
                FieldDescriptor::Uint8,
                FieldDescriptor::Bytes64,
                FieldDescriptor::Uint64,
                FieldDescriptor::Bytes32,
            ]
        );
    }

    for entry in wpgk_schemas {
        let schema = entry
            .outcome
            .expect("WrappedPieceGroupKeyFormDescriptor::schema succeeds");
        assert_eq!(
            schema.max_encoded_bytes(),
            WRAPPED_PIECE_GROUP_KEY_ABI_BYTES
        );
        assert_eq!(
            ENCODING_VERSION_TAG_BYTES.checked_add(schema.max_encoded_bytes()),
            Some(WRAPPED_PIECE_GROUP_KEY_ENCODED_BYTES)
        );
        assert_eq!(
            schema.descriptors(),
            &[
                FieldDescriptor::Uint8,
                FieldDescriptor::Uint8,
                FieldDescriptor::Bytes64,
                FieldDescriptor::Bytes64,
                FieldDescriptor::Uint64,
                FieldDescriptor::Bytes32,
            ]
        );
    }

    for entry in sidecar_schemas {
        let schema = entry
            .outcome
            .expect("SidecarEntryFormDescriptor::schema succeeds");
        match entry.descriptor {
            SidecarEntryFormDescriptor::C12MpCat5AssetKmac256
            | SidecarEntryFormDescriptor::C12MpCat3AssetKmac256 => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_C12_MP_SIDECAR_ENTRY_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES.checked_add(schema.max_encoded_bytes()),
                    Some(MAX_C12_MP_SIDECAR_ENTRY_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Uint64,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes(c_a_bounds),
                        FieldDescriptor::Bytes(c_u_bounds),
                    ]
                );
            }
            SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetKmac256
            | SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetBlake3Keyed
            | SidecarEntryFormDescriptor::BonehBoyenBls12_381EntitlementKmac256
            | SidecarEntryFormDescriptor::BonehBoyenBls12_381EntitlementBlake3Keyed => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    BLS12_381_SIDECAR_ENTRY_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES.checked_add(schema.max_encoded_bytes()),
                    Some(BLS12_381_SIDECAR_ENTRY_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Uint64,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes(bls_g2_bounds),
                        FieldDescriptor::Bytes(bls_g1_bounds),
                        FieldDescriptor::Bytes(bls_g1_bounds),
                    ]
                );
            }
            SidecarEntryFormDescriptor::BonehBoyenBn254AssetKmac256
            | SidecarEntryFormDescriptor::BonehBoyenBn254AssetBlake3Keyed
            | SidecarEntryFormDescriptor::BonehBoyenBn254EntitlementKmac256
            | SidecarEntryFormDescriptor::BonehBoyenBn254EntitlementBlake3Keyed => {
                assert_eq!(schema.max_encoded_bytes(), BN254_SIDECAR_ENTRY_ABI_BYTES);
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES.checked_add(schema.max_encoded_bytes()),
                    Some(BN254_SIDECAR_ENTRY_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Uint64,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes(bn_g2_bounds),
                        FieldDescriptor::Bytes(bn_g1_bounds),
                        FieldDescriptor::Bytes(bn_g1_bounds),
                    ]
                );
            }
            SidecarEntryFormDescriptor::AlternativeDDualEntitlementKmac256 => {
                assert_eq!(
                    schema.max_encoded_bytes(),
                    MAX_ALTERNATIVE_D_SIDECAR_ENTRY_ABI_BYTES
                );
                assert_eq!(
                    ENCODING_VERSION_TAG_BYTES.checked_add(schema.max_encoded_bytes()),
                    Some(MAX_ALTERNATIVE_D_SIDECAR_ENTRY_ENCODED_BYTES)
                );
                assert_eq!(
                    schema.descriptors(),
                    &[
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Uint8,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Uint64,
                        FieldDescriptor::Bytes32,
                        FieldDescriptor::Bytes(c_a_bounds),
                        FieldDescriptor::Bytes(c_u_bounds),
                        FieldDescriptor::Bytes(bls_g2_bounds),
                        FieldDescriptor::Bytes(bls_g1_bounds),
                        FieldDescriptor::Bytes(bls_g1_bounds),
                    ]
                );
            }
        }
    }
} // all_thirty_one_form_descriptors_produce_exact_evm_abi_field_frame_schemas_and_ceilings
