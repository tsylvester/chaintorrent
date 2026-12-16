//! Unit tests proving Option C1 scheme exclusions, non-empty capability `BTreeSet`s, and capacity bounds on
//! [`HashingMemberDeclaration`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MAX_VERIFIED_SLICE_BYTES, MerkleObjectRole, PlaintextRootDisclosureMode,
};

use super::{
    HashingBoundedField, HashingCrashRepetition, HashingDeclarationError,
    HashingDeclarationSetField, HashingEffectProfile, HashingIdentifier, HashingMemberDeclaration,
    HashingMemberDeclarationConstructorParamsOverrides, HashingPostAdmissionRefusalBehavior,
    HashingSecurityTier, MAX_HASHING_DOMAIN_TAG_BYTES, MAX_HASHING_PUBLIC_INPUT_BYTES,
    MAX_HASHING_SECRET_INPUT_BYTES, MAX_HASHING_SECRET_XOF_OUTPUT_BYTES,
    MAX_HASHING_SINGLE_USE_INPUT_BYTES, MAX_HASHING_XOF_OUTPUT_BYTES,
    build_hashing_member_declaration_constructor_params,
};

/// Covers: CR-02, CR-11, PR-02, BRANCH-MEMBER-DECLARATION-OPTION-C1-VIOLATION, BRANCH-MEMBER-DECLARATION-EMPTY-SET, BRANCH-MEMBER-DECLARATION-BOUND-OUT-OF-RANGE, BRANCH-MEMBER-DECLARATION-VALID
/// Contract: HashingMemberDeclaration::try_new refuses Option C1 violations on Blake3Bao1k, empty capability BTreeSets, and 0 or over-ceiling byte bounds, and admits valid CtMerkle512_4kV1 and Blake3Bao1k declarations.
/// Arrange: valid CtMerkle and Blake3Bao declarations plus table of Option C1, empty-set, and zero/over-ceiling bound violations.
/// Act: evaluate HashingMemberDeclaration::try_new across all valid and invalid cases.
/// Assert: valid declarations expose every accessor and fixed leaf-concrete profile while each violation returns its exact typed HashingDeclarationError.
#[test]
fn member_declaration_enforces_option_c1_non_empty_sets_and_capacity_bounds() {
    // Arrange
    let valid_ct_params = build_hashing_member_declaration_constructor_params(Default::default());
    let valid_bao_params = build_hashing_member_declaration_constructor_params(
        HashingMemberDeclarationConstructorParamsOverrides {
            commitment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
            ..Default::default()
        },
    );

    let refusal_cases = vec![
        (
            "blake3_public_disclosure",
            build_hashing_member_declaration_constructor_params(
                HashingMemberDeclarationConstructorParamsOverrides {
                    commitment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
                    accepted_disclosure_modes: Some(BTreeSet::from([
                        PlaintextRootDisclosureMode::Public,
                    ])),
                    ..Default::default()
                },
            ),
            HashingDeclarationError::PublicOrClaimSetRequiresCtMerkle512 {
                actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            },
        ),
        (
            "blake3_claim_set_role",
            build_hashing_member_declaration_constructor_params(
                HashingMemberDeclarationConstructorParamsOverrides {
                    commitment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
                    accepted_object_roles: Some(BTreeSet::from([MerkleObjectRole::ClaimSet])),
                    ..Default::default()
                },
            ),
            HashingDeclarationError::PublicOrClaimSetRequiresCtMerkle512 {
                actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            },
        ),
        (
            "empty_object_roles",
            build_hashing_member_declaration_constructor_params(
                HashingMemberDeclarationConstructorParamsOverrides {
                    accepted_object_roles: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            HashingDeclarationError::EmptyMemberDeclarationSet {
                field: HashingDeclarationSetField::ObjectRoles,
            },
        ),
        (
            "empty_disclosure_modes",
            build_hashing_member_declaration_constructor_params(
                HashingMemberDeclarationConstructorParamsOverrides {
                    accepted_disclosure_modes: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            HashingDeclarationError::EmptyMemberDeclarationSet {
                field: HashingDeclarationSetField::DisclosureModes,
            },
        ),
        (
            "empty_codec_kinds",
            build_hashing_member_declaration_constructor_params(
                HashingMemberDeclarationConstructorParamsOverrides {
                    accepted_codec_kinds: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            HashingDeclarationError::EmptyMemberDeclarationSet {
                field: HashingDeclarationSetField::CodecKinds,
            },
        ),
        (
            "empty_byte_input_roles",
            build_hashing_member_declaration_constructor_params(
                HashingMemberDeclarationConstructorParamsOverrides {
                    accepted_byte_input_roles: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            HashingDeclarationError::EmptyMemberDeclarationSet {
                field: HashingDeclarationSetField::ByteInputRoles,
            },
        ),
        (
            "empty_customization_modes",
            build_hashing_member_declaration_constructor_params(
                HashingMemberDeclarationConstructorParamsOverrides {
                    accepted_customization_modes: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            HashingDeclarationError::EmptyMemberDeclarationSet {
                field: HashingDeclarationSetField::CustomizationModes,
            },
        ),
        (
            "empty_cross_slot_relations",
            build_hashing_member_declaration_constructor_params(
                HashingMemberDeclarationConstructorParamsOverrides {
                    cross_slot_relations: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            HashingDeclarationError::EmptyMemberDeclarationSet {
                field: HashingDeclarationSetField::CrossSlotRelations,
            },
        ),
        (
            "zero_max_public_input_bytes",
            build_hashing_member_declaration_constructor_params(
                HashingMemberDeclarationConstructorParamsOverrides {
                    max_public_input_bytes: Some(0),
                    ..Default::default()
                },
            ),
            HashingDeclarationError::FormBoundOutOfRange {
                field: HashingBoundedField::MaxPublicInputBytes,
                min_bytes: 1,
                max_bytes: MAX_HASHING_PUBLIC_INPUT_BYTES,
                actual_bytes: 0,
            },
        ),
        (
            "over_max_secret_input_bytes",
            build_hashing_member_declaration_constructor_params(
                HashingMemberDeclarationConstructorParamsOverrides {
                    max_secret_input_bytes: Some(MAX_HASHING_SECRET_INPUT_BYTES + 1),
                    ..Default::default()
                },
            ),
            HashingDeclarationError::FormBoundOutOfRange {
                field: HashingBoundedField::MaxSecretInputBytes,
                min_bytes: 1,
                max_bytes: MAX_HASHING_SECRET_INPUT_BYTES,
                actual_bytes: MAX_HASHING_SECRET_INPUT_BYTES + 1,
            },
        ),
        (
            "over_max_single_use_input_bytes",
            build_hashing_member_declaration_constructor_params(
                HashingMemberDeclarationConstructorParamsOverrides {
                    max_single_use_input_bytes: Some(MAX_HASHING_SINGLE_USE_INPUT_BYTES + 1),
                    ..Default::default()
                },
            ),
            HashingDeclarationError::FormBoundOutOfRange {
                field: HashingBoundedField::MaxSingleUseInputBytes,
                min_bytes: 1,
                max_bytes: MAX_HASHING_SINGLE_USE_INPUT_BYTES,
                actual_bytes: MAX_HASHING_SINGLE_USE_INPUT_BYTES + 1,
            },
        ),
        (
            "zero_max_verified_slice_bytes",
            build_hashing_member_declaration_constructor_params(
                HashingMemberDeclarationConstructorParamsOverrides {
                    max_verified_slice_bytes: Some(0),
                    ..Default::default()
                },
            ),
            HashingDeclarationError::FormBoundOutOfRange {
                field: HashingBoundedField::MaxVerifiedSliceBytes,
                min_bytes: 1,
                max_bytes: MAX_VERIFIED_SLICE_BYTES,
                actual_bytes: 0,
            },
        ),
        (
            "over_max_domain_tag_bytes",
            build_hashing_member_declaration_constructor_params(
                HashingMemberDeclarationConstructorParamsOverrides {
                    max_domain_tag_bytes: Some(MAX_HASHING_DOMAIN_TAG_BYTES + 1),
                    ..Default::default()
                },
            ),
            HashingDeclarationError::FormBoundOutOfRange {
                field: HashingBoundedField::MaxDomainTagBytes,
                min_bytes: 1,
                max_bytes: MAX_HASHING_DOMAIN_TAG_BYTES,
                actual_bytes: MAX_HASHING_DOMAIN_TAG_BYTES + 1,
            },
        ),
        (
            "zero_max_xof_output_bytes",
            build_hashing_member_declaration_constructor_params(
                HashingMemberDeclarationConstructorParamsOverrides {
                    max_xof_output_bytes: Some(0),
                    ..Default::default()
                },
            ),
            HashingDeclarationError::FormBoundOutOfRange {
                field: HashingBoundedField::MaxXofOutputBytes,
                min_bytes: 1,
                max_bytes: MAX_HASHING_XOF_OUTPUT_BYTES,
                actual_bytes: 0,
            },
        ),
        (
            "over_max_secret_xof_output_bytes",
            build_hashing_member_declaration_constructor_params(
                HashingMemberDeclarationConstructorParamsOverrides {
                    max_secret_xof_output_bytes: Some(MAX_HASHING_SECRET_XOF_OUTPUT_BYTES + 1),
                    ..Default::default()
                },
            ),
            HashingDeclarationError::FormBoundOutOfRange {
                field: HashingBoundedField::MaxSecretXofOutputBytes,
                min_bytes: 1,
                max_bytes: MAX_HASHING_SECRET_XOF_OUTPUT_BYTES,
                actual_bytes: MAX_HASHING_SECRET_XOF_OUTPUT_BYTES + 1,
            },
        ),
    ];

    // Act
    let ct_decl = HashingMemberDeclaration::try_new(valid_ct_params).expect("CtMerkle valid");
    let bao_decl = HashingMemberDeclaration::try_new(valid_bao_params).expect("Blake3Bao valid");

    // Assert
    assert_eq!(ct_decl.identifier(), HashingIdentifier::CtMerkle);
    assert_eq!(
        ct_decl.commitment_scheme_id(),
        CommitmentSchemeId::CtMerkle512_4kV1
    );
    assert_eq!(
        ct_decl.security_tier(),
        HashingSecurityTier::PostQuantumCategory5
    );
    assert_eq!(ct_decl.accepted_object_roles().len(), 4);
    assert_eq!(ct_decl.accepted_disclosure_modes().len(), 3);
    assert_eq!(ct_decl.accepted_codec_kinds().len(), 2);
    assert_eq!(ct_decl.accepted_byte_input_roles().len(), 5);
    assert_eq!(ct_decl.accepted_customization_modes().len(), 2);
    assert_eq!(ct_decl.cross_slot_relations().len(), 4);
    assert_eq!(
        ct_decl.max_public_input_bytes(),
        MAX_HASHING_PUBLIC_INPUT_BYTES
    );
    assert_eq!(
        ct_decl.max_secret_input_bytes(),
        MAX_HASHING_SECRET_INPUT_BYTES
    );
    assert_eq!(
        ct_decl.max_single_use_input_bytes(),
        MAX_HASHING_SINGLE_USE_INPUT_BYTES
    );
    assert_eq!(ct_decl.max_verified_slice_bytes(), MAX_VERIFIED_SLICE_BYTES);
    assert_eq!(ct_decl.max_domain_tag_bytes(), MAX_HASHING_DOMAIN_TAG_BYTES);
    assert_eq!(ct_decl.max_xof_output_bytes(), MAX_HASHING_XOF_OUTPUT_BYTES);
    assert_eq!(
        ct_decl.max_secret_xof_output_bytes(),
        MAX_HASHING_SECRET_XOF_OUTPUT_BYTES
    );
    assert!(ct_decl.inner_selections().is_empty());
    assert_eq!(
        ct_decl.effect_profile(),
        HashingEffectProfile::PureInProcessDeterministic
    );
    assert_eq!(
        ct_decl.crash_repetition(),
        HashingCrashRepetition::SafeDeterministicReplay
    );
    assert_eq!(
        ct_decl.post_admission_refusal_behavior(),
        HashingPostAdmissionRefusalBehavior::CanRaisePreEffectValueRefusalOnly
    );
    assert_eq!(bao_decl.identifier(), HashingIdentifier::Blake3Bao);
    assert!(
        !bao_decl
            .accepted_disclosure_modes()
            .contains(&PlaintextRootDisclosureMode::Public)
    );
    assert!(
        !bao_decl
            .accepted_object_roles()
            .contains(&MerkleObjectRole::ClaimSet)
    );

    for (name, bad_params, expected_err) in refusal_cases {
        let actual = HashingMemberDeclaration::try_new(bad_params);
        assert_eq!(
            actual,
            Err(expected_err),
            "{name}: unexpected declaration outcome"
        );
    }
} // member_declaration_enforces_option_c1_non_empty_sets_and_capacity_bounds
