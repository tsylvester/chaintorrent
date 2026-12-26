//! Unit tests proving static `BLAKE3`/`Bao` capability constants, Option C1 exclusions,
//! [`super::blake3_bao_declaration`], `test-support` builders, and [`super::mock_blake3_bao_declaration`].

#![allow(clippy::expect_used)]

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::secret_wrapper::{MAX_SECRET_BYTE_LENGTH, MIN_SECRET_BYTE_LENGTH};
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH,
};
use hashing_port::declaration::{
    HashingByteInputRole, HashingCrashRepetition, HashingCrossSlotRelation,
    HashingCustomizationMode, HashingEffectProfile, HashingIdentifier,
    HashingMemberDeclarationConstructorParamsOverrides, HashingPostAdmissionRefusalBehavior,
    HashingSecurityTier, MAX_HASHING_DOMAIN_TAG_BYTES, MAX_HASHING_PUBLIC_INPUT_BYTES,
    MAX_HASHING_SECRET_INPUT_BYTES, MAX_HASHING_SECRET_XOF_OUTPUT_BYTES,
    MAX_HASHING_SINGLE_USE_INPUT_BYTES, MAX_HASHING_XOF_OUTPUT_BYTES,
    build_hashing_member_declaration,
};
use protocol_products::merkle_commitment::{
    BLAKE3_BAO_1K_LEAF_BYTES, BLAKE3_BAO_CHAINING_VALUE_BYTES, BLAKE3_BAO_PARENT_NODE_BYTES,
    CommitmentSchemeId, MAX_VERIFIED_SLICE_BYTES, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind,
    MerkleObjectRole, PlaintextRootDisclosureMode,
};

use crate::settings::{Blake3BaoSettingsOverrides, build_blake3_bao_settings};

use super::{
    BLAKE3_BAO_ACCEPTED_BYTE_INPUT_ROLES, BLAKE3_BAO_ACCEPTED_CODEC_KINDS,
    BLAKE3_BAO_ACCEPTED_CUSTOMIZATION_MODES, BLAKE3_BAO_ACCEPTED_DISCLOSURE_MODES,
    BLAKE3_BAO_ACCEPTED_OBJECT_ROLES, BLAKE3_BAO_COMMITMENT_SCHEME_ID,
    BLAKE3_BAO_CROSS_SLOT_RELATIONS, BLAKE3_BAO_IDENTIFIER, BLAKE3_BAO_MAX_DOMAIN_TAG_BYTES,
    BLAKE3_BAO_MAX_PUBLIC_INPUT_BYTES, BLAKE3_BAO_MAX_SECRET_INPUT_BYTES,
    BLAKE3_BAO_MAX_SECRET_XOF_OUTPUT_BYTES, BLAKE3_BAO_MAX_SINGLE_USE_INPUT_BYTES,
    BLAKE3_BAO_MAX_VERIFIED_SLICE_BYTES, BLAKE3_BAO_MAX_XOF_OUTPUT_BYTES, BLAKE3_BAO_SECURITY_TIER,
    Blake3BaoDeclarationDepsOverrides, Blake3BaoDeclarationErrorReturn, Blake3BaoDeclarationFn,
    Blake3BaoDeclarationParamsOverrides, Blake3BaoDeclarationPayloadOverrides,
    Blake3BaoDeclarationSuccessReturnOverrides, blake3_bao_declaration,
    build_blake3_bao_declaration_deps, build_blake3_bao_declaration_params,
    build_blake3_bao_declaration_payload, build_blake3_bao_declaration_success_return,
    mock_blake3_bao_declaration,
};

const fn assert_send_sync_static_error<T: Error + Send + Sync + 'static>() {}

const _: () = assert_send_sync_static_error::<Blake3BaoDeclarationErrorReturn>();

fn assert_strictly_ascending<T: Ord + std::fmt::Debug>(items: &[T], label: &str) {
    assert!(!items.is_empty(), "{label} must be non-empty");
    for pair in items.windows(2) {
        assert_eq!(
            pair[0].cmp(&pair[1]),
            Ordering::Less,
            "{label} elements {:?} and {:?} must be strictly ascending",
            pair[0],
            pair[1]
        );
    }
}

/// Covers: CR-02@v2, CR-11
/// Contract: static BLAKE3/Bao identity, Option C1 capability arrays, and seven capacity ceilings match Blake3Bao/Blake3Bao1k/Classical128 invariants, strict Ord ordering, Option C1 exclusions, and wrapper bounds.
/// Arrange: the exported BLAKE3_BAO_* identity constants, six capability arrays, and seven capacity ceiling constants.
/// Act: inspect scheme geometry, check strict ascending Ord across every capability array, collect sets for Option C1 exclusion checks, and compare every capacity ceiling against exact byte values and family/wrapper bounds.
/// Assert: identity/scheme/tier match Blake3Bao/Blake3Bao1k/Classical128 with 1024/32/64/64 geometry, every capability array is strictly ascending and excludes ClaimSet, Public, and ClaimSetTranscript, and all seven ceilings match exact family maximums within SecretWrapper and SingleUseWrapper bounds.
#[test]
fn static_constants_enforce_option_c1_strict_ord_ordering_and_family_capacity_bounds() {
    // Arrange
    let object_roles = BLAKE3_BAO_ACCEPTED_OBJECT_ROLES;
    let disclosure_modes = BLAKE3_BAO_ACCEPTED_DISCLOSURE_MODES;
    let codec_kinds = BLAKE3_BAO_ACCEPTED_CODEC_KINDS;
    let byte_input_roles = BLAKE3_BAO_ACCEPTED_BYTE_INPUT_ROLES;
    let customization_modes = BLAKE3_BAO_ACCEPTED_CUSTOMIZATION_MODES;
    let cross_slot_relations = BLAKE3_BAO_CROSS_SLOT_RELATIONS;

    // Act
    let scheme_geometry = (
        BLAKE3_BAO_COMMITMENT_SCHEME_ID.leaf_byte_length(),
        BLAKE3_BAO_COMMITMENT_SCHEME_ID.chaining_value_byte_length(),
        BLAKE3_BAO_COMMITMENT_SCHEME_ID.parent_node_byte_length(),
        MERKLE_ROOT_BYTE_LENGTH,
    );
    let object_role_set = BTreeSet::from(object_roles);
    let disclosure_mode_set = BTreeSet::from(disclosure_modes);
    let byte_input_role_set = BTreeSet::from(byte_input_roles);

    // Assert
    assert_eq!(BLAKE3_BAO_IDENTIFIER, HashingIdentifier::Blake3Bao);
    assert_eq!(BLAKE3_BAO_IDENTIFIER.name(), "blake3_bao");
    assert_eq!(
        BLAKE3_BAO_COMMITMENT_SCHEME_ID,
        CommitmentSchemeId::Blake3Bao1k
    );
    assert_eq!(BLAKE3_BAO_COMMITMENT_SCHEME_ID.name(), "blake3_bao_1k");
    assert_eq!(BLAKE3_BAO_SECURITY_TIER, HashingSecurityTier::Classical128);
    assert_eq!(BLAKE3_BAO_SECURITY_TIER.name(), "classical_128");
    assert_eq!(
        scheme_geometry,
        (
            BLAKE3_BAO_1K_LEAF_BYTES,
            BLAKE3_BAO_CHAINING_VALUE_BYTES,
            BLAKE3_BAO_PARENT_NODE_BYTES,
            64,
        )
    );
    assert_eq!(scheme_geometry, (1_024, 32, 64, 64));

    assert_strictly_ascending(&object_roles, "BLAKE3_BAO_ACCEPTED_OBJECT_ROLES");
    assert_strictly_ascending(&disclosure_modes, "BLAKE3_BAO_ACCEPTED_DISCLOSURE_MODES");
    assert_strictly_ascending(&codec_kinds, "BLAKE3_BAO_ACCEPTED_CODEC_KINDS");
    assert_strictly_ascending(&byte_input_roles, "BLAKE3_BAO_ACCEPTED_BYTE_INPUT_ROLES");
    assert_strictly_ascending(
        &customization_modes,
        "BLAKE3_BAO_ACCEPTED_CUSTOMIZATION_MODES",
    );
    assert_strictly_ascending(&cross_slot_relations, "BLAKE3_BAO_CROSS_SLOT_RELATIONS");

    assert_eq!(
        object_roles,
        [
            MerkleObjectRole::Plaintext,
            MerkleObjectRole::Ciphertext,
            MerkleObjectRole::Sidecar,
        ]
    );
    assert!(!object_role_set.contains(&MerkleObjectRole::ClaimSet));
    assert_eq!(
        disclosure_modes,
        [
            PlaintextRootDisclosureMode::Keyed,
            PlaintextRootDisclosureMode::Absent,
        ]
    );
    assert!(!disclosure_mode_set.contains(&PlaintextRootDisclosureMode::Public));
    assert_eq!(
        codec_kinds,
        [MerkleCodecKind::FieldFrame, MerkleCodecKind::EvmAbi]
    );
    assert_eq!(
        byte_input_roles,
        [
            HashingByteInputRole::AsServedPlaintext,
            HashingByteInputRole::EncryptedPayload,
            HashingByteInputRole::HeaderSidecar,
            HashingByteInputRole::DomainMessage,
        ]
    );
    assert!(!byte_input_role_set.contains(&HashingByteInputRole::ClaimSetTranscript));
    assert_eq!(
        customization_modes,
        [
            HashingCustomizationMode::Uncustomized,
            HashingCustomizationMode::DomainSeparated,
        ]
    );
    assert_eq!(
        cross_slot_relations,
        [
            HashingCrossSlotRelation::KeyedPlaintextRequiresMatchingVerificationSecret,
            HashingCrossSlotRelation::ExpectedRootMatchesCandidateSlice,
            HashingCrossSlotRelation::CustodyChallengeMatchesScheme,
            HashingCrossSlotRelation::ConfidentialSourceRequiresSecretOutput,
        ]
    );

    assert_eq!(BLAKE3_BAO_MAX_PUBLIC_INPUT_BYTES, 16_777_216);
    assert_eq!(
        BLAKE3_BAO_MAX_PUBLIC_INPUT_BYTES,
        MAX_HASHING_PUBLIC_INPUT_BYTES
    );
    assert_eq!(BLAKE3_BAO_MAX_SECRET_INPUT_BYTES, 65_536);
    assert_eq!(
        BLAKE3_BAO_MAX_SECRET_INPUT_BYTES,
        MAX_HASHING_SECRET_INPUT_BYTES
    );
    assert_eq!(BLAKE3_BAO_MAX_SINGLE_USE_INPUT_BYTES, 65_536);
    assert_eq!(
        BLAKE3_BAO_MAX_SINGLE_USE_INPUT_BYTES,
        MAX_HASHING_SINGLE_USE_INPUT_BYTES
    );
    assert_eq!(BLAKE3_BAO_MAX_VERIFIED_SLICE_BYTES, 1_048_576);
    assert_eq!(
        BLAKE3_BAO_MAX_VERIFIED_SLICE_BYTES,
        MAX_VERIFIED_SLICE_BYTES
    );
    assert_eq!(BLAKE3_BAO_MAX_DOMAIN_TAG_BYTES, 256);
    assert_eq!(
        BLAKE3_BAO_MAX_DOMAIN_TAG_BYTES,
        MAX_HASHING_DOMAIN_TAG_BYTES
    );
    assert_eq!(BLAKE3_BAO_MAX_XOF_OUTPUT_BYTES, 262_144);
    assert_eq!(
        BLAKE3_BAO_MAX_XOF_OUTPUT_BYTES,
        MAX_HASHING_XOF_OUTPUT_BYTES
    );
    assert_eq!(BLAKE3_BAO_MAX_SECRET_XOF_OUTPUT_BYTES, 262_144);
    assert_eq!(
        BLAKE3_BAO_MAX_SECRET_XOF_OUTPUT_BYTES,
        MAX_HASHING_SECRET_XOF_OUTPUT_BYTES
    );

    assert!(
        (MIN_SECRET_BYTE_LENGTH..=MAX_SECRET_BYTE_LENGTH)
            .contains(&BLAKE3_BAO_MAX_SECRET_INPUT_BYTES)
    );
    assert!(
        (MIN_SECRET_BYTE_LENGTH..=MAX_SECRET_BYTE_LENGTH)
            .contains(&BLAKE3_BAO_MAX_SECRET_XOF_OUTPUT_BYTES)
    );
    assert!(
        (MIN_SINGLE_USE_BYTE_LENGTH..=MAX_SINGLE_USE_BYTE_LENGTH)
            .contains(&BLAKE3_BAO_MAX_SINGLE_USE_INPUT_BYTES)
    );
} // static_constants_enforce_option_c1_strict_ord_ordering_and_family_capacity_bounds

/// Covers: CR-02@v2, CR-11, BRANCH-DECLARE-BLAKE3-BAO-MEMBER@v2
/// Contract: given any pre-fold admitted Blake3BaoSettings token, blake3_bao_declaration returns Ok(Blake3BaoDeclarationSuccessReturn { declaration }) with Blake3Bao identity, Blake3Bao1k scheme, Classical128 tier, Option C1 capability sets, exact family ceilings, empty inner_selections, and deterministic pure in-process profile.
/// Arrange: built deps, params, admitted payload, and blake3_bao_declaration bound to Blake3BaoDeclarationFn.
/// Act: invoke blake3_bao_declaration twice over identical admitted inputs.
/// Assert: both calls return identical Ok results whose HashingMemberDeclaration matches every expected identity, capability set, Option C1 exclusion, ceiling, empty inner_selections, effect_profile, crash_repetition, and post_admission_refusal_behavior accessor.
#[test]
fn blake3_bao_declaration_returns_validated_classical128_option_c1_member_declaration() {
    // Arrange
    let deps = build_blake3_bao_declaration_deps(Blake3BaoDeclarationDepsOverrides::default());
    let params =
        build_blake3_bao_declaration_params(Blake3BaoDeclarationParamsOverrides::default());
    let payload =
        build_blake3_bao_declaration_payload(Blake3BaoDeclarationPayloadOverrides::default());
    let declare_fn: Blake3BaoDeclarationFn = blake3_bao_declaration;

    // Act
    let first_outcome = declare_fn(&deps, params, payload);
    let second_outcome = declare_fn(&deps, params, payload);

    // Assert
    assert_eq!(first_outcome, second_outcome);
    let declaration = first_outcome
        .expect("admitted Blake3BaoSettings must yield a validated HashingMemberDeclaration")
        .declaration;

    assert_eq!(declaration.identifier(), HashingIdentifier::Blake3Bao);
    assert_eq!(
        declaration.commitment_scheme_id(),
        CommitmentSchemeId::Blake3Bao1k
    );
    assert_eq!(
        declaration.security_tier(),
        HashingSecurityTier::Classical128
    );
    assert_eq!(
        declaration.accepted_object_roles(),
        &BTreeSet::from([
            MerkleObjectRole::Plaintext,
            MerkleObjectRole::Ciphertext,
            MerkleObjectRole::Sidecar,
        ])
    );
    assert!(
        !declaration
            .accepted_object_roles()
            .contains(&MerkleObjectRole::ClaimSet)
    );
    assert_eq!(
        declaration.accepted_disclosure_modes(),
        &BTreeSet::from([
            PlaintextRootDisclosureMode::Keyed,
            PlaintextRootDisclosureMode::Absent,
        ])
    );
    assert!(
        !declaration
            .accepted_disclosure_modes()
            .contains(&PlaintextRootDisclosureMode::Public)
    );
    assert_eq!(
        declaration.accepted_codec_kinds(),
        &BTreeSet::from([MerkleCodecKind::FieldFrame, MerkleCodecKind::EvmAbi])
    );
    assert_eq!(
        declaration.accepted_byte_input_roles(),
        &BTreeSet::from([
            HashingByteInputRole::AsServedPlaintext,
            HashingByteInputRole::EncryptedPayload,
            HashingByteInputRole::HeaderSidecar,
            HashingByteInputRole::DomainMessage,
        ])
    );
    assert!(
        !declaration
            .accepted_byte_input_roles()
            .contains(&HashingByteInputRole::ClaimSetTranscript)
    );
    assert_eq!(
        declaration.accepted_customization_modes(),
        &BTreeSet::from([
            HashingCustomizationMode::Uncustomized,
            HashingCustomizationMode::DomainSeparated,
        ])
    );
    assert_eq!(
        declaration.cross_slot_relations(),
        &BTreeSet::from(HashingCrossSlotRelation::ALL)
    );

    assert_eq!(declaration.max_public_input_bytes(), 16_777_216);
    assert_eq!(declaration.max_secret_input_bytes(), 65_536);
    assert_eq!(declaration.max_single_use_input_bytes(), 65_536);
    assert_eq!(declaration.max_verified_slice_bytes(), 1_048_576);
    assert_eq!(declaration.max_domain_tag_bytes(), 256);
    assert_eq!(declaration.max_xof_output_bytes(), 262_144);
    assert_eq!(declaration.max_secret_xof_output_bytes(), 262_144);

    assert!(declaration.inner_selections().is_empty());
    assert_eq!(
        declaration.effect_profile(),
        HashingEffectProfile::PureInProcessDeterministic
    );
    assert_eq!(
        declaration.crash_repetition(),
        HashingCrashRepetition::SafeDeterministicReplay
    );
    assert_eq!(
        declaration.post_admission_refusal_behavior(),
        HashingPostAdmissionRefusalBehavior::CanRaisePreEffectValueRefusalOnly
    );
} // blake3_bao_declaration_returns_validated_classical128_option_c1_member_declaration

/// Covers: CR-02@v2, CR-11, BRANCH-DECLARE-BLAKE3-BAO-MEMBER@v2
/// Contract: test-support builders construct valid defaults, honor explicit overrides, and mock_blake3_bao_declaration conforms to Blake3BaoDeclarationFn returning the canonical Blake3Bao declaration.
/// Arrange: admitted Blake3BaoSettings override, a distinct narrower valid HashingMemberDeclaration override, built deps/params/payload, and mock_blake3_bao_declaration bound to Blake3BaoDeclarationFn.
/// Act: invoke default and overridden builders plus mock_blake3_bao_declaration and blake3_bao_declaration.
/// Assert: default payload carries Blake3Bao settings, explicit payload override is preserved, default success return matches blake3_bao_declaration and mock_blake3_bao_declaration, and explicit declaration override replaces max_public_input_bytes with 1_024.
#[test]
fn builders_and_function_mock_produce_valid_declaration_surface_and_respect_overrides() {
    // Arrange
    let custom_settings = build_blake3_bao_settings(Blake3BaoSettingsOverrides::default());
    let custom_declaration =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            commitment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
            max_public_input_bytes: Some(1_024),
            ..Default::default()
        });
    let deps = build_blake3_bao_declaration_deps(Blake3BaoDeclarationDepsOverrides::default());
    let params =
        build_blake3_bao_declaration_params(Blake3BaoDeclarationParamsOverrides::default());
    let mock_fn: Blake3BaoDeclarationFn = mock_blake3_bao_declaration;

    // Act
    let default_payload =
        build_blake3_bao_declaration_payload(Blake3BaoDeclarationPayloadOverrides::default());
    let overridden_payload =
        build_blake3_bao_declaration_payload(Blake3BaoDeclarationPayloadOverrides {
            settings: Some(custom_settings),
        });
    let default_return = build_blake3_bao_declaration_success_return(
        Blake3BaoDeclarationSuccessReturnOverrides::default(),
    );
    let overridden_return =
        build_blake3_bao_declaration_success_return(Blake3BaoDeclarationSuccessReturnOverrides {
            declaration: Some(custom_declaration.clone()),
        });
    let real_outcome = blake3_bao_declaration(&deps, params, default_payload);
    let mock_outcome = mock_fn(&deps, params, overridden_payload);

    // Assert
    assert_eq!(
        default_payload.settings.member_identifier(),
        HashingIdentifier::Blake3Bao
    );
    assert_eq!(overridden_payload.settings, custom_settings);
    assert_eq!(real_outcome, Ok(default_return.clone()));
    assert_eq!(mock_outcome, Ok(default_return));
    assert_eq!(overridden_return.declaration, custom_declaration);
    assert_eq!(
        overridden_return.declaration.max_public_input_bytes(),
        1_024
    );
} // builders_and_function_mock_produce_valid_declaration_surface_and_respect_overrides
