//! Unit tests proving [`super::CtMerkleDeclaration::try_new`] complete Option C1 capability-set enforcement across
//! all six [`hashing_port::declaration::HashingDeclarationSetField`] targets and exact capacity-ceiling enforcement
//! across all seven [`hashing_port::declaration::HashingBoundedField`] targets for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use hashing_port::declaration::{
    HashingBoundedField, HashingByteInputRole, HashingCrossSlotRelation, HashingCustomizationMode,
    HashingDeclarationSetField, HashingMemberDeclarationConstructorParamsOverrides,
    build_hashing_member_declaration_constructor_params,
};
use protocol_products::merkle_commitment::{
    MerkleCodecKind, MerkleObjectRole, PlaintextRootDisclosureMode,
};

use super::{
    CtMerkleDeclaration, CtMerkleDeclarationConstructorParamsOverrides, CtMerkleDeclarationError,
    build_ct_merkle_declaration_constructor_params,
};

/// Covers: CR-02@v2, CR-11, BRANCH-DECLARATION-TRY-NEW-INCOMPLETE-CAPABILITY-SET
/// Contract: CtMerkleDeclaration::try_new refuses narrowed non-empty capability BTreeSets across all six HashingDeclarationSetField targets.
/// Arrange: table of six constructor params, each narrowing one capability BTreeSet to a single closed variant while keeping all other invariants valid.
/// Act: invoke CtMerkleDeclaration::try_new on each narrowed fixture.
/// Assert: returns IncompleteCapabilitySet naming the exact HashingDeclarationSetField, expected_count, and actual_count 1.
#[test]
fn ct_merkle_declaration_try_new_refuses_incomplete_capability_sets_across_all_six_fields() {
    // Arrange
    let cases = [
        (
            "object_roles",
            build_ct_merkle_declaration_constructor_params(
                CtMerkleDeclarationConstructorParamsOverrides {
                    member_declaration_params: Some(
                        build_hashing_member_declaration_constructor_params(
                            HashingMemberDeclarationConstructorParamsOverrides {
                                accepted_object_roles: Some(BTreeSet::from([
                                    MerkleObjectRole::Plaintext,
                                ])),
                                ..Default::default()
                            },
                        ),
                    ),
                    admitted_settings: None,
                },
            ),
            HashingDeclarationSetField::ObjectRoles,
            4_usize,
        ),
        (
            "disclosure_modes",
            build_ct_merkle_declaration_constructor_params(
                CtMerkleDeclarationConstructorParamsOverrides {
                    member_declaration_params: Some(
                        build_hashing_member_declaration_constructor_params(
                            HashingMemberDeclarationConstructorParamsOverrides {
                                accepted_disclosure_modes: Some(BTreeSet::from([
                                    PlaintextRootDisclosureMode::Public,
                                ])),
                                ..Default::default()
                            },
                        ),
                    ),
                    admitted_settings: None,
                },
            ),
            HashingDeclarationSetField::DisclosureModes,
            3_usize,
        ),
        (
            "codec_kinds",
            build_ct_merkle_declaration_constructor_params(
                CtMerkleDeclarationConstructorParamsOverrides {
                    member_declaration_params: Some(
                        build_hashing_member_declaration_constructor_params(
                            HashingMemberDeclarationConstructorParamsOverrides {
                                accepted_codec_kinds: Some(BTreeSet::from([
                                    MerkleCodecKind::FieldFrame,
                                ])),
                                ..Default::default()
                            },
                        ),
                    ),
                    admitted_settings: None,
                },
            ),
            HashingDeclarationSetField::CodecKinds,
            2_usize,
        ),
        (
            "byte_input_roles",
            build_ct_merkle_declaration_constructor_params(
                CtMerkleDeclarationConstructorParamsOverrides {
                    member_declaration_params: Some(
                        build_hashing_member_declaration_constructor_params(
                            HashingMemberDeclarationConstructorParamsOverrides {
                                accepted_byte_input_roles: Some(BTreeSet::from([
                                    HashingByteInputRole::AsServedPlaintext,
                                ])),
                                ..Default::default()
                            },
                        ),
                    ),
                    admitted_settings: None,
                },
            ),
            HashingDeclarationSetField::ByteInputRoles,
            5_usize,
        ),
        (
            "customization_modes",
            build_ct_merkle_declaration_constructor_params(
                CtMerkleDeclarationConstructorParamsOverrides {
                    member_declaration_params: Some(
                        build_hashing_member_declaration_constructor_params(
                            HashingMemberDeclarationConstructorParamsOverrides {
                                accepted_customization_modes: Some(BTreeSet::from([
                                    HashingCustomizationMode::DomainSeparated,
                                ])),
                                ..Default::default()
                            },
                        ),
                    ),
                    admitted_settings: None,
                },
            ),
            HashingDeclarationSetField::CustomizationModes,
            2_usize,
        ),
        (
            "cross_slot_relations",
            build_ct_merkle_declaration_constructor_params(
                CtMerkleDeclarationConstructorParamsOverrides {
                    member_declaration_params: Some(
                        build_hashing_member_declaration_constructor_params(
                            HashingMemberDeclarationConstructorParamsOverrides {
                                cross_slot_relations: Some(BTreeSet::from([
                                    HashingCrossSlotRelation::ConfidentialSourceRequiresSecretOutput,
                                ])),
                                ..Default::default()
                            },
                        ),
                    ),
                    admitted_settings: None,
                },
            ),
            HashingDeclarationSetField::CrossSlotRelations,
            4_usize,
        ),
    ];

    for (label, params, expected_field, expected_count) in cases {
        // Act
        let outcome = CtMerkleDeclaration::try_new(params);

        // Assert
        assert_eq!(
            outcome,
            Err(CtMerkleDeclarationError::IncompleteCapabilitySet {
                field: expected_field,
                expected_count,
                actual_count: 1,
            }),
            "incomplete capability set `{label}`"
        );
    }
} // ct_merkle_declaration_try_new_refuses_incomplete_capability_sets_across_all_six_fields

/// Covers: CR-02@v2, CR-11, BRANCH-DECLARATION-TRY-NEW-CAPACITY-CEILING-MISMATCH
/// Contract: CtMerkleDeclaration::try_new refuses any family-admissible byte capacity ceiling that differs from its protocol-fixed CT_MERKLE_MAX_* bound.
/// Arrange: table of seven constructor params, each narrowing one of the seven byte capacity ceilings below its protocol-fixed CT_MERKLE_MAX_* constant.
/// Act: invoke CtMerkleDeclaration::try_new on each narrowed-ceiling fixture.
/// Assert: returns CapacityCeilingMismatch naming the exact HashingBoundedField, expected_bytes, and actual_bytes.
#[test]
fn ct_merkle_declaration_try_new_refuses_mismatched_capacity_ceilings_across_all_seven_fields() {
    // Arrange
    let cases = [
        (
            "max_public_input_bytes",
            build_ct_merkle_declaration_constructor_params(
                CtMerkleDeclarationConstructorParamsOverrides {
                    member_declaration_params: Some(
                        build_hashing_member_declaration_constructor_params(
                            HashingMemberDeclarationConstructorParamsOverrides {
                                max_public_input_bytes: Some(4_096),
                                ..Default::default()
                            },
                        ),
                    ),
                    admitted_settings: None,
                },
            ),
            HashingBoundedField::MaxPublicInputBytes,
            16_777_216_usize,
            4_096_usize,
        ),
        (
            "max_secret_input_bytes",
            build_ct_merkle_declaration_constructor_params(
                CtMerkleDeclarationConstructorParamsOverrides {
                    member_declaration_params: Some(
                        build_hashing_member_declaration_constructor_params(
                            HashingMemberDeclarationConstructorParamsOverrides {
                                max_secret_input_bytes: Some(1_024),
                                ..Default::default()
                            },
                        ),
                    ),
                    admitted_settings: None,
                },
            ),
            HashingBoundedField::MaxSecretInputBytes,
            65_536_usize,
            1_024_usize,
        ),
        (
            "max_single_use_input_bytes",
            build_ct_merkle_declaration_constructor_params(
                CtMerkleDeclarationConstructorParamsOverrides {
                    member_declaration_params: Some(
                        build_hashing_member_declaration_constructor_params(
                            HashingMemberDeclarationConstructorParamsOverrides {
                                max_single_use_input_bytes: Some(2_048),
                                ..Default::default()
                            },
                        ),
                    ),
                    admitted_settings: None,
                },
            ),
            HashingBoundedField::MaxSingleUseInputBytes,
            65_536_usize,
            2_048_usize,
        ),
        (
            "max_verified_slice_bytes",
            build_ct_merkle_declaration_constructor_params(
                CtMerkleDeclarationConstructorParamsOverrides {
                    member_declaration_params: Some(
                        build_hashing_member_declaration_constructor_params(
                            HashingMemberDeclarationConstructorParamsOverrides {
                                max_verified_slice_bytes: Some(16_384),
                                ..Default::default()
                            },
                        ),
                    ),
                    admitted_settings: None,
                },
            ),
            HashingBoundedField::MaxVerifiedSliceBytes,
            1_048_576_usize,
            16_384_usize,
        ),
        (
            "max_domain_tag_bytes",
            build_ct_merkle_declaration_constructor_params(
                CtMerkleDeclarationConstructorParamsOverrides {
                    member_declaration_params: Some(
                        build_hashing_member_declaration_constructor_params(
                            HashingMemberDeclarationConstructorParamsOverrides {
                                max_domain_tag_bytes: Some(128),
                                ..Default::default()
                            },
                        ),
                    ),
                    admitted_settings: None,
                },
            ),
            HashingBoundedField::MaxDomainTagBytes,
            256_usize,
            128_usize,
        ),
        (
            "max_xof_output_bytes",
            build_ct_merkle_declaration_constructor_params(
                CtMerkleDeclarationConstructorParamsOverrides {
                    member_declaration_params: Some(
                        build_hashing_member_declaration_constructor_params(
                            HashingMemberDeclarationConstructorParamsOverrides {
                                max_xof_output_bytes: Some(8_192),
                                ..Default::default()
                            },
                        ),
                    ),
                    admitted_settings: None,
                },
            ),
            HashingBoundedField::MaxXofOutputBytes,
            262_144_usize,
            8_192_usize,
        ),
        (
            "max_secret_xof_output_bytes",
            build_ct_merkle_declaration_constructor_params(
                CtMerkleDeclarationConstructorParamsOverrides {
                    member_declaration_params: Some(
                        build_hashing_member_declaration_constructor_params(
                            HashingMemberDeclarationConstructorParamsOverrides {
                                max_secret_xof_output_bytes: Some(4_096),
                                ..Default::default()
                            },
                        ),
                    ),
                    admitted_settings: None,
                },
            ),
            HashingBoundedField::MaxSecretXofOutputBytes,
            262_144_usize,
            4_096_usize,
        ),
    ];

    for (label, params, expected_field, expected_bytes, actual_bytes) in cases {
        // Act
        let outcome = CtMerkleDeclaration::try_new(params);

        // Assert
        assert_eq!(
            outcome,
            Err(CtMerkleDeclarationError::CapacityCeilingMismatch {
                field: expected_field,
                expected_bytes,
                actual_bytes,
            }),
            "capacity ceiling mismatch `{label}`"
        );
    }
} // ct_merkle_declaration_try_new_refuses_mismatched_capacity_ceilings_across_all_seven_fields
