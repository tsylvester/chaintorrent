//! Unit tests proving [`super::CtMerkleDeclaration::try_new`] family-level refusal propagation, identity, commitment
//! scheme, and Category 5 security-tier enforcement, and canonical declaration sealing and projections for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use hashing_port::declaration::{
    HashingBoundedField, HashingByteInputRole, HashingCrashRepetition, HashingCrossSlotRelation,
    HashingCustomizationMode, HashingDeclarationError, HashingDeclarationSetField,
    HashingEffectProfile, HashingIdentifier, HashingMemberDeclarationConstructorParamsOverrides,
    HashingPostAdmissionRefusalBehavior, HashingSecurityTier,
    build_hashing_member_declaration_constructor_params,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, PlaintextRootDisclosureMode,
};

use crate::settings::{
    CT_MERKLE_MEMBER_IDENTIFIER, CtMerkleSettingsConstructorParamsOverrides,
    build_ct_merkle_settings,
};

use super::{
    CtMerkleDeclaration, CtMerkleDeclarationConstructorParamsOverrides, CtMerkleDeclarationError,
    build_ct_merkle_declaration_constructor_params,
};

/// Covers: CR-02@v2, CR-11, BRANCH-DECLARATION-TRY-NEW-FAMILY-REFUSAL
/// Contract: CtMerkleDeclaration::try_new delegates structural admission to HashingMemberDeclaration::try_new first and propagates any family-level HashingDeclarationError unchanged.
/// Arrange: table of family-violating constructor params (Option C1 Public disclosure under Blake3Bao1k, empty capability BTreeSet, zero capacity bound, and over-ceiling capacity bound).
/// Act: invoke CtMerkleDeclaration::try_new on each invalid params fixture.
/// Assert: every case returns Err(CtMerkleDeclarationError::HashingDeclaration(expected_family_error)).
#[test]
fn ct_merkle_declaration_try_new_propagates_family_level_hashing_declaration_refusals() {
    // Arrange
    let cases = [
        (
            "option_c1_public_under_blake3_bao_1k",
            build_ct_merkle_declaration_constructor_params(
                CtMerkleDeclarationConstructorParamsOverrides {
                    member_declaration_params: Some(
                        build_hashing_member_declaration_constructor_params(
                            HashingMemberDeclarationConstructorParamsOverrides {
                                identifier: Some(HashingIdentifier::CtMerkle),
                                commitment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
                                accepted_disclosure_modes: Some(BTreeSet::from(
                                    PlaintextRootDisclosureMode::ALL,
                                )),
                                ..Default::default()
                            },
                        ),
                    ),
                    admitted_settings: None,
                },
            ),
            HashingDeclarationError::PublicOrClaimSetRequiresCtMerkle512 {
                actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            },
        ),
        (
            "empty_object_roles_set",
            build_ct_merkle_declaration_constructor_params(
                CtMerkleDeclarationConstructorParamsOverrides {
                    member_declaration_params: Some(
                        build_hashing_member_declaration_constructor_params(
                            HashingMemberDeclarationConstructorParamsOverrides {
                                accepted_object_roles: Some(BTreeSet::new()),
                                ..Default::default()
                            },
                        ),
                    ),
                    admitted_settings: None,
                },
            ),
            HashingDeclarationError::EmptyMemberDeclarationSet {
                field: HashingDeclarationSetField::ObjectRoles,
            },
        ),
        (
            "zero_max_public_input_bytes",
            build_ct_merkle_declaration_constructor_params(
                CtMerkleDeclarationConstructorParamsOverrides {
                    member_declaration_params: Some(
                        build_hashing_member_declaration_constructor_params(
                            HashingMemberDeclarationConstructorParamsOverrides {
                                max_public_input_bytes: Some(0),
                                ..Default::default()
                            },
                        ),
                    ),
                    admitted_settings: None,
                },
            ),
            HashingDeclarationError::FormBoundOutOfRange {
                field: HashingBoundedField::MaxPublicInputBytes,
                min_bytes: 1,
                max_bytes: 16_777_216,
                actual_bytes: 0,
            },
        ),
        (
            "over_ceiling_max_xof_output_bytes",
            build_ct_merkle_declaration_constructor_params(
                CtMerkleDeclarationConstructorParamsOverrides {
                    member_declaration_params: Some(
                        build_hashing_member_declaration_constructor_params(
                            HashingMemberDeclarationConstructorParamsOverrides {
                                max_xof_output_bytes: Some(262_145),
                                ..Default::default()
                            },
                        ),
                    ),
                    admitted_settings: None,
                },
            ),
            HashingDeclarationError::FormBoundOutOfRange {
                field: HashingBoundedField::MaxXofOutputBytes,
                min_bytes: 1,
                max_bytes: 262_144,
                actual_bytes: 262_145,
            },
        ),
    ];

    for (label, params, expected_inner) in cases {
        // Act
        let outcome = CtMerkleDeclaration::try_new(params);

        // Assert
        assert_eq!(
            outcome,
            Err(CtMerkleDeclarationError::HashingDeclaration(expected_inner)),
            "family refusal case `{label}`"
        );
    }
} // ct_merkle_declaration_try_new_propagates_family_level_hashing_declaration_refusals

/// Covers: CR-02@v2, CR-11, BRANCH-DECLARATION-TRY-NEW-IDENTITY-OR-TIER-MISMATCH
/// Contract: CtMerkleDeclaration::try_new refuses family-valid declarations whose member identifier, commitment scheme, or security tier differs from CT-MERKLE-512-4K-V1.
/// Arrange: table of three family-valid constructor params overriding identifier to Blake3Bao, commitment_scheme_id to Blake3Bao1k (with CtMerkle identifier), and security_tier to Classical128.
/// Act: invoke CtMerkleDeclaration::try_new on each params fixture.
/// Assert: returns MemberIdentifierMismatch, CommitmentSchemeMismatch, and SecurityTierMismatch respectively.
#[test]
fn ct_merkle_declaration_try_new_refuses_member_identifier_scheme_and_security_tier_mismatches() {
    // Arrange
    let cases = [
        (
            "member_identifier_mismatch",
            build_ct_merkle_declaration_constructor_params(
                CtMerkleDeclarationConstructorParamsOverrides {
                    member_declaration_params: Some(
                        build_hashing_member_declaration_constructor_params(
                            HashingMemberDeclarationConstructorParamsOverrides {
                                identifier: Some(HashingIdentifier::Blake3Bao),
                                ..Default::default()
                            },
                        ),
                    ),
                    admitted_settings: None,
                },
            ),
            CtMerkleDeclarationError::MemberIdentifierMismatch {
                expected: HashingIdentifier::CtMerkle,
                actual: HashingIdentifier::Blake3Bao,
            },
        ),
        (
            "commitment_scheme_mismatch",
            build_ct_merkle_declaration_constructor_params(
                CtMerkleDeclarationConstructorParamsOverrides {
                    member_declaration_params: Some(
                        build_hashing_member_declaration_constructor_params(
                            HashingMemberDeclarationConstructorParamsOverrides {
                                identifier: Some(HashingIdentifier::CtMerkle),
                                commitment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
                                security_tier: Some(HashingSecurityTier::PostQuantumCategory5),
                                ..Default::default()
                            },
                        ),
                    ),
                    admitted_settings: None,
                },
            ),
            CtMerkleDeclarationError::CommitmentSchemeMismatch {
                expected: CommitmentSchemeId::CtMerkle512_4kV1,
                actual: CommitmentSchemeId::Blake3Bao1k,
            },
        ),
        (
            "security_tier_mismatch",
            build_ct_merkle_declaration_constructor_params(
                CtMerkleDeclarationConstructorParamsOverrides {
                    member_declaration_params: Some(
                        build_hashing_member_declaration_constructor_params(
                            HashingMemberDeclarationConstructorParamsOverrides {
                                security_tier: Some(HashingSecurityTier::Classical128),
                                ..Default::default()
                            },
                        ),
                    ),
                    admitted_settings: None,
                },
            ),
            CtMerkleDeclarationError::SecurityTierMismatch {
                expected: HashingSecurityTier::PostQuantumCategory5,
                actual: HashingSecurityTier::Classical128,
            },
        ),
    ];

    for (label, params, expected_error) in cases {
        // Act
        let outcome = CtMerkleDeclaration::try_new(params);

        // Assert
        assert_eq!(outcome, Err(expected_error), "mismatch case `{label}`");
    }
} // ct_merkle_declaration_try_new_refuses_member_identifier_scheme_and_security_tier_mismatches

/// Covers: CR-02@v2, CR-11, BRANCH-DECLARATION-TRY-NEW-VALID-AND-ACCESSORS
/// Contract: CtMerkleDeclaration::canonical_member_declaration_params and try_new seal protocol-fixed CT-MERKLE-512-4K-V1 capabilities, effect profile, verification-secret descriptor, and optional CtMerkleSettings.
/// Arrange: canonical member declaration params paired with None and with Some(CtMerkleSettings).
/// Act: construct both CtMerkleDeclaration instances via try_new and inspect member_declaration, into_member_declaration, admitted_settings, and verification_secret_form.
/// Assert: projections match CtMerkle, CtMerkle512_4kV1, PostQuantumCategory5, full capability sets, empty inner_selections, PureInProcessDeterministic, SafeDeterministicReplay, CanRaisePreEffectValueRefusalOnly, and 32-byte MemoryOnly VerificationSecret.
#[test]
fn ct_merkle_declaration_canonical_params_try_new_and_accessors_seal_protocol_fixed_metadata() {
    // Arrange
    let settings = build_ct_merkle_settings(CtMerkleSettingsConstructorParamsOverrides::default());
    let unbound_params = build_ct_merkle_declaration_constructor_params(
        CtMerkleDeclarationConstructorParamsOverrides {
            member_declaration_params: None,
            admitted_settings: Some(None),
        },
    );
    let bound_params = build_ct_merkle_declaration_constructor_params(
        CtMerkleDeclarationConstructorParamsOverrides {
            member_declaration_params: None,
            admitted_settings: Some(Some(settings)),
        },
    );

    // Act
    let canonical = CtMerkleDeclaration::canonical_member_declaration_params();
    let unbound = CtMerkleDeclaration::try_new(unbound_params).expect("unbound canonical valid");
    let bound = CtMerkleDeclaration::try_new(bound_params).expect("bound canonical valid");
    let secret_form = bound.verification_secret_form();
    let borrowed_member = bound.member_declaration().clone();
    let owned_member = bound.clone().into_member_declaration();

    // Assert
    assert_eq!(canonical.identifier, CT_MERKLE_MEMBER_IDENTIFIER);
    assert_eq!(
        canonical.commitment_scheme_id,
        CommitmentSchemeId::CtMerkle512_4kV1
    );
    assert_eq!(
        canonical.security_tier,
        HashingSecurityTier::PostQuantumCategory5
    );
    assert_eq!(unbound.admitted_settings(), None);
    assert_eq!(bound.admitted_settings(), Some(settings));
    assert_eq!(
        secret_form,
        SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 32,
        }
    );
    assert_eq!(
        secret_form.material_kind(),
        SecretMaterialKind::VerificationSecret
    );
    assert_eq!(secret_form.custody_class(), SecretCustodyClass::MemoryOnly);
    assert_eq!(borrowed_member, owned_member);
    assert_eq!(owned_member.identifier(), HashingIdentifier::CtMerkle);
    assert_eq!(
        owned_member.commitment_scheme_id(),
        CommitmentSchemeId::CtMerkle512_4kV1
    );
    assert_eq!(
        owned_member.security_tier(),
        HashingSecurityTier::PostQuantumCategory5
    );
    assert_eq!(
        *owned_member.accepted_object_roles(),
        BTreeSet::from(MerkleObjectRole::ALL)
    );
    assert_eq!(
        *owned_member.accepted_disclosure_modes(),
        BTreeSet::from(PlaintextRootDisclosureMode::ALL)
    );
    assert_eq!(
        *owned_member.accepted_codec_kinds(),
        BTreeSet::from(MerkleCodecKind::ALL)
    );
    assert_eq!(
        *owned_member.accepted_byte_input_roles(),
        BTreeSet::from(HashingByteInputRole::ALL)
    );
    assert_eq!(
        *owned_member.accepted_customization_modes(),
        BTreeSet::from(HashingCustomizationMode::ALL)
    );
    assert_eq!(
        *owned_member.cross_slot_relations(),
        BTreeSet::from(HashingCrossSlotRelation::ALL)
    );
    assert!(owned_member.inner_selections().is_empty());
    assert_eq!(
        owned_member.effect_profile(),
        HashingEffectProfile::PureInProcessDeterministic
    );
    assert_eq!(
        owned_member.crash_repetition(),
        HashingCrashRepetition::SafeDeterministicReplay
    );
    assert_eq!(
        owned_member.post_admission_refusal_behavior(),
        HashingPostAdmissionRefusalBehavior::CanRaisePreEffectValueRefusalOnly
    );
} // ct_merkle_declaration_canonical_params_try_new_and_accessors_seal_protocol_fixed_metadata
