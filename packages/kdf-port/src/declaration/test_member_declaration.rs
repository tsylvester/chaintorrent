//! Unit tests for `KdfMemberDeclaration` and canonical `KMAC256` and classical `BLAKE3` declarations.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use super::{
    ALL_KEY_INPUT_KINDS, BLAKE3_KEYED_ACCEPTED_CONTEXT_KINDS,
    BLAKE3_KEYED_ACCEPTED_DOMAIN_PROFILES, BLAKE3_KEYED_ACCEPTED_OPERATION_MODES,
    BLAKE3_KEYED_CROSS_SLOT_RELATIONS, KMAC256_ACCEPTED_CONTEXT_KINDS,
    KMAC256_ACCEPTED_DOMAIN_PROFILES, KMAC256_ACCEPTED_OPERATION_MODES,
    KMAC256_CROSS_SLOT_RELATIONS, KdfCrashRepetition, KdfDeclarationDomain, KdfDeclarationError,
    KdfDomainProfile, KdfFinalityDeclaration, KdfIdentifier, KdfKeyInputKind, KdfMemberDeclaration,
    KdfMemberDeclarationConstructorParamsOverrides, KdfOperationMode, MAX_KDF_CONTEXT_BYTES,
    MAX_KDF_CUSTOMIZATION_BYTES, MAX_KDF_KEY_BYTES, MAX_KDF_OUTPUT_BYTES,
    MIN_KDF_CUSTOMIZATION_BYTES, MIN_KDF_KEY_BYTES, MIN_KDF_OUTPUT_BYTES,
    build_kdf_member_declaration_constructor_params,
};

/// Covers: CR-05, CR-11, BRANCH-MEMBER-DECLARATION-EMPTY-SET, BRANCH-MEMBER-DECLARATION-UNSUPPORTED-MODE-OR-SECONDARY-KEY, BRANCH-MEMBER-DECLARATION-UNSUPPORTED-DOMAIN-PROFILE, BRANCH-MEMBER-DECLARATION-INVALID-BYTE-BOUNDS, BRANCH-MEMBER-DECLARATION-INVALID-EFFECT-OR-REFUSAL-POLICY, BRANCH-MEMBER-DECLARATION-VALID-AND-CANONICAL
/// Contract: KdfMemberDeclaration::try_new validates non-empty mandatory capability sets, mode/secondary-key consistency, classical vs post-quantum domain profiles, byte bounds, and pure stateless effect/refusal flags, and KdfIdentifier::canonical_declaration constructs valid KMAC256 and classical BLAKE3 declarations.
/// Arrange: KdfMemberDeclarationConstructorParams built via build_kdf_member_declaration_constructor_params across every empty-set, mode, profile, bound, and policy violation plus canonical Kmac256 and Blake3Keyed declarations.
/// Act: invoke KdfMemberDeclaration::try_new and KdfIdentifier::canonical_declaration and inspect every accessor.
/// Assert: every invalid declaration parameter bundle returns its exact KdfDeclarationError variant and canonical declarations expose exact capability sets, bounds, and pure stateless policies.
#[test]
fn member_declaration_enforces_capability_bounds_effect_invariants_and_canonical_tables() {
    // Arrange
    let empty_set_cases = [
        (
            "empty accepted_operation_modes",
            build_kdf_member_declaration_constructor_params(
                KdfMemberDeclarationConstructorParamsOverrides {
                    accepted_operation_modes: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            KdfDeclarationDomain::OperationMode,
        ),
        (
            "empty accepted_domain_profiles",
            build_kdf_member_declaration_constructor_params(
                KdfMemberDeclarationConstructorParamsOverrides {
                    accepted_domain_profiles: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            KdfDeclarationDomain::DomainProfile,
        ),
        (
            "empty accepted_primary_key_kinds",
            build_kdf_member_declaration_constructor_params(
                KdfMemberDeclarationConstructorParamsOverrides {
                    accepted_primary_key_kinds: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            KdfDeclarationDomain::KeyInputKind,
        ),
        (
            "empty accepted_context_kinds",
            build_kdf_member_declaration_constructor_params(
                KdfMemberDeclarationConstructorParamsOverrides {
                    accepted_context_kinds: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            KdfDeclarationDomain::ContextKind,
        ),
        (
            "empty required_cross_slot_relations",
            build_kdf_member_declaration_constructor_params(
                KdfMemberDeclarationConstructorParamsOverrides {
                    required_cross_slot_relations: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            KdfDeclarationDomain::CrossSlotRelation,
        ),
    ];
    let blake3_dual_mode = build_kdf_member_declaration_constructor_params(
        KdfMemberDeclarationConstructorParamsOverrides {
            member: Some(KdfIdentifier::Blake3Keyed),
            accepted_operation_modes: Some(BTreeSet::from([
                KdfOperationMode::DomainSeparatedDerivation,
                KdfOperationMode::DualPrfCombine,
            ])),
            ..Default::default()
        },
    );
    let kmac_missing_secondary = build_kdf_member_declaration_constructor_params(
        KdfMemberDeclarationConstructorParamsOverrides {
            member: Some(KdfIdentifier::Kmac256),
            accepted_secondary_key_kinds: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let blake3_spurious_secondary = build_kdf_member_declaration_constructor_params(
        KdfMemberDeclarationConstructorParamsOverrides {
            member: Some(KdfIdentifier::Blake3Keyed),
            accepted_secondary_key_kinds: Some(BTreeSet::from([KdfKeyInputKind::MultiUseSecret])),
            ..Default::default()
        },
    );
    let kmac_single_mode_with_dual_profile = build_kdf_member_declaration_constructor_params(
        KdfMemberDeclarationConstructorParamsOverrides {
            member: Some(KdfIdentifier::Kmac256),
            accepted_operation_modes: Some(BTreeSet::from([
                KdfOperationMode::DomainSeparatedDerivation,
            ])),
            accepted_secondary_key_kinds: Some(BTreeSet::new()),
            accepted_domain_profiles: Some(BTreeSet::from([
                KdfDomainProfile::PublisherRoot,
                KdfDomainProfile::AlternativeDDualKem,
            ])),
            ..Default::default()
        },
    );
    let blake3_with_pq_profile = build_kdf_member_declaration_constructor_params(
        KdfMemberDeclarationConstructorParamsOverrides {
            member: Some(KdfIdentifier::Blake3Keyed),
            accepted_domain_profiles: Some(BTreeSet::from([
                KdfDomainProfile::PublisherRoot,
                KdfDomainProfile::KemEncapsulatedKey,
            ])),
            ..Default::default()
        },
    );
    let invalid_bound_cases = [
        (
            "key min below MIN_KDF_KEY_BYTES",
            KdfMemberDeclarationConstructorParamsOverrides {
                min_key_bytes: Some(MIN_KDF_KEY_BYTES - 1),
                ..Default::default()
            },
            MIN_KDF_KEY_BYTES - 1,
            MAX_KDF_KEY_BYTES,
            MAX_KDF_KEY_BYTES,
        ),
        (
            "key min > max",
            KdfMemberDeclarationConstructorParamsOverrides {
                min_key_bytes: Some(64),
                max_key_bytes: Some(32),
                ..Default::default()
            },
            64,
            32,
            MAX_KDF_KEY_BYTES,
        ),
        (
            "key max > MAX_KDF_KEY_BYTES",
            KdfMemberDeclarationConstructorParamsOverrides {
                max_key_bytes: Some(MAX_KDF_KEY_BYTES + 1),
                ..Default::default()
            },
            MIN_KDF_KEY_BYTES,
            MAX_KDF_KEY_BYTES + 1,
            MAX_KDF_KEY_BYTES,
        ),
        (
            "customization min == 0",
            KdfMemberDeclarationConstructorParamsOverrides {
                min_customization_bytes: Some(0),
                ..Default::default()
            },
            0,
            MAX_KDF_CUSTOMIZATION_BYTES,
            MAX_KDF_CUSTOMIZATION_BYTES,
        ),
        (
            "customization max > MAX_KDF_CUSTOMIZATION_BYTES",
            KdfMemberDeclarationConstructorParamsOverrides {
                max_customization_bytes: Some(MAX_KDF_CUSTOMIZATION_BYTES + 1),
                ..Default::default()
            },
            MIN_KDF_CUSTOMIZATION_BYTES,
            MAX_KDF_CUSTOMIZATION_BYTES + 1,
            MAX_KDF_CUSTOMIZATION_BYTES,
        ),
        (
            "max_context_bytes == 0",
            KdfMemberDeclarationConstructorParamsOverrides {
                max_context_bytes: Some(0),
                ..Default::default()
            },
            1,
            0,
            MAX_KDF_CONTEXT_BYTES,
        ),
        (
            "max_context_bytes > MAX_KDF_CONTEXT_BYTES",
            KdfMemberDeclarationConstructorParamsOverrides {
                max_context_bytes: Some(MAX_KDF_CONTEXT_BYTES + 1),
                ..Default::default()
            },
            1,
            MAX_KDF_CONTEXT_BYTES + 1,
            MAX_KDF_CONTEXT_BYTES,
        ),
        (
            "output min < MIN_KDF_OUTPUT_BYTES",
            KdfMemberDeclarationConstructorParamsOverrides {
                min_output_bytes: Some(MIN_KDF_OUTPUT_BYTES - 1),
                ..Default::default()
            },
            MIN_KDF_OUTPUT_BYTES - 1,
            MAX_KDF_OUTPUT_BYTES,
            MAX_KDF_OUTPUT_BYTES,
        ),
        (
            "output min > max",
            KdfMemberDeclarationConstructorParamsOverrides {
                min_output_bytes: Some(128),
                max_output_bytes: Some(64),
                ..Default::default()
            },
            128,
            64,
            MAX_KDF_OUTPUT_BYTES,
        ),
        (
            "output max > MAX_KDF_OUTPUT_BYTES",
            KdfMemberDeclarationConstructorParamsOverrides {
                max_output_bytes: Some(MAX_KDF_OUTPUT_BYTES + 1),
                ..Default::default()
            },
            MIN_KDF_OUTPUT_BYTES,
            MAX_KDF_OUTPUT_BYTES + 1,
            MAX_KDF_OUTPUT_BYTES,
        ),
    ];
    let bad_finalities = [
        KdfFinalityDeclaration::Compensable,
        KdfFinalityDeclaration::Resumable,
        KdfFinalityDeclaration::Terminal,
    ];
    let bad_crash = build_kdf_member_declaration_constructor_params(
        KdfMemberDeclarationConstructorParamsOverrides {
            crash_repetition: Some(KdfCrashRepetition::KeyedIdempotentCustody),
            ..Default::default()
        },
    );
    let bad_refusal_flags = [(false, false), (true, true), (false, true)];

    // Act
    let blake3_dual_res = KdfMemberDeclaration::try_new(blake3_dual_mode);
    let kmac_missing_sec_res = KdfMemberDeclaration::try_new(kmac_missing_secondary);
    let blake3_spurious_sec_res = KdfMemberDeclaration::try_new(blake3_spurious_secondary);
    let kmac_single_dual_prof_res =
        KdfMemberDeclaration::try_new(kmac_single_mode_with_dual_profile);
    let blake3_pq_prof_res = KdfMemberDeclaration::try_new(blake3_with_pq_profile);
    let bad_crash_res = KdfMemberDeclaration::try_new(bad_crash);
    let kmac_decl = KdfIdentifier::Kmac256
        .canonical_declaration()
        .expect("canonical KMAC256 declaration valid");
    let blake3_decl = KdfIdentifier::Blake3Keyed
        .canonical_declaration()
        .expect("canonical Blake3Keyed declaration valid");

    // Assert
    for (case_name, params, expected_domain) in empty_set_cases {
        assert_eq!(
            KdfMemberDeclaration::try_new(params),
            Err(KdfDeclarationError::EmptyDeclarationCapabilitySet {
                domain: expected_domain,
            }),
            "{case_name}"
        );
    }
    assert_eq!(
        blake3_dual_res,
        Err(KdfDeclarationError::UnsupportedMemberOperationMode {
            member: KdfIdentifier::Blake3Keyed,
            operation_mode: KdfOperationMode::DualPrfCombine,
        })
    );
    assert_eq!(
        kmac_missing_sec_res,
        Err(KdfDeclarationError::SecondaryKeySetInconsistentWithMode {
            member: KdfIdentifier::Kmac256,
        })
    );
    assert_eq!(
        blake3_spurious_sec_res,
        Err(KdfDeclarationError::SecondaryKeySetInconsistentWithMode {
            member: KdfIdentifier::Blake3Keyed,
        })
    );
    assert_eq!(
        kmac_single_dual_prof_res,
        Err(KdfDeclarationError::UnsupportedMemberDomainProfile {
            member: KdfIdentifier::Kmac256,
            domain_profile: KdfDomainProfile::AlternativeDDualKem,
        })
    );
    assert_eq!(
        blake3_pq_prof_res,
        Err(KdfDeclarationError::UnsupportedMemberDomainProfile {
            member: KdfIdentifier::Blake3Keyed,
            domain_profile: KdfDomainProfile::KemEncapsulatedKey,
        })
    );
    for (case_name, overrides, expected_min, expected_max, expected_ceiling) in invalid_bound_cases
    {
        let params = build_kdf_member_declaration_constructor_params(overrides);
        assert_eq!(
            KdfMemberDeclaration::try_new(params),
            Err(KdfDeclarationError::InvalidDeclarationByteBounds {
                min_bytes: expected_min,
                max_bytes: expected_max,
                ceiling_bytes: expected_ceiling,
            }),
            "{case_name}"
        );
    }
    for bad_finality in bad_finalities {
        let params = build_kdf_member_declaration_constructor_params(
            KdfMemberDeclarationConstructorParamsOverrides {
                finality: Some(bad_finality),
                ..Default::default()
            },
        );
        assert_eq!(
            KdfMemberDeclaration::try_new(params),
            Err(KdfDeclarationError::IrreversibleEffectForbiddenOnKdfPort {
                finality: bad_finality,
            })
        );
    }
    assert_eq!(
        bad_crash_res,
        Err(KdfDeclarationError::InvalidCrashRepetitionForPureKdf {
            crash_repetition: KdfCrashRepetition::KeyedIdempotentCustody,
        })
    );
    for (can_raise, post_effect) in bad_refusal_flags {
        let params = build_kdf_member_declaration_constructor_params(
            KdfMemberDeclarationConstructorParamsOverrides {
                can_raise_post_admission_refusal: Some(can_raise),
                post_effect_refusal_possible: Some(post_effect),
                ..Default::default()
            },
        );
        assert_eq!(
            KdfMemberDeclaration::try_new(params),
            Err(KdfDeclarationError::InvalidPostAdmissionRefusalFlags {
                can_raise_post_admission_refusal: can_raise,
                post_effect_refusal_possible: post_effect,
            })
        );
    }

    assert_eq!(kmac_decl.member(), KdfIdentifier::Kmac256);
    assert_eq!(
        kmac_decl
            .accepted_operation_modes()
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        KMAC256_ACCEPTED_OPERATION_MODES
    );
    assert_eq!(
        kmac_decl
            .accepted_domain_profiles()
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        KMAC256_ACCEPTED_DOMAIN_PROFILES
    );
    assert_eq!(
        kmac_decl
            .accepted_primary_key_kinds()
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        ALL_KEY_INPUT_KINDS
    );
    assert_eq!(
        kmac_decl
            .accepted_secondary_key_kinds()
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        ALL_KEY_INPUT_KINDS
    );
    assert_eq!(
        kmac_decl
            .accepted_context_kinds()
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        KMAC256_ACCEPTED_CONTEXT_KINDS
    );
    assert_eq!(
        kmac_decl
            .required_cross_slot_relations()
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        KMAC256_CROSS_SLOT_RELATIONS
    );
    assert_eq!(kmac_decl.min_key_bytes(), MIN_KDF_KEY_BYTES);
    assert_eq!(kmac_decl.max_key_bytes(), MAX_KDF_KEY_BYTES);
    assert_eq!(
        kmac_decl.min_customization_bytes(),
        MIN_KDF_CUSTOMIZATION_BYTES
    );
    assert_eq!(
        kmac_decl.max_customization_bytes(),
        MAX_KDF_CUSTOMIZATION_BYTES
    );
    assert_eq!(kmac_decl.max_context_bytes(), MAX_KDF_CONTEXT_BYTES);
    assert_eq!(kmac_decl.min_output_bytes(), MIN_KDF_OUTPUT_BYTES);
    assert_eq!(kmac_decl.max_output_bytes(), MAX_KDF_OUTPUT_BYTES);
    assert_eq!(
        kmac_decl.finality(),
        KdfFinalityDeclaration::NoIrreversibleEffect
    );
    assert_eq!(
        kmac_decl.crash_repetition(),
        KdfCrashRepetition::StatelessDeterministic
    );
    assert!(kmac_decl.can_raise_post_admission_refusal());
    assert!(!kmac_decl.post_effect_refusal_possible());

    assert_eq!(blake3_decl.member(), KdfIdentifier::Blake3Keyed);
    assert_eq!(
        blake3_decl
            .accepted_operation_modes()
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        BLAKE3_KEYED_ACCEPTED_OPERATION_MODES
    );
    assert_eq!(
        blake3_decl
            .accepted_domain_profiles()
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        BLAKE3_KEYED_ACCEPTED_DOMAIN_PROFILES
    );
    assert_eq!(
        blake3_decl
            .accepted_primary_key_kinds()
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        ALL_KEY_INPUT_KINDS
    );
    assert!(blake3_decl.accepted_secondary_key_kinds().is_empty());
    assert_eq!(
        blake3_decl
            .accepted_context_kinds()
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        BLAKE3_KEYED_ACCEPTED_CONTEXT_KINDS
    );
    assert_eq!(
        blake3_decl
            .required_cross_slot_relations()
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        BLAKE3_KEYED_CROSS_SLOT_RELATIONS
    );
    assert_eq!(blake3_decl.min_key_bytes(), MIN_KDF_KEY_BYTES);
    assert_eq!(blake3_decl.max_key_bytes(), MAX_KDF_KEY_BYTES);
    assert_eq!(
        blake3_decl.min_customization_bytes(),
        MIN_KDF_CUSTOMIZATION_BYTES
    );
    assert_eq!(
        blake3_decl.max_customization_bytes(),
        MAX_KDF_CUSTOMIZATION_BYTES
    );
    assert_eq!(blake3_decl.max_context_bytes(), MAX_KDF_CONTEXT_BYTES);
    assert_eq!(blake3_decl.min_output_bytes(), MIN_KDF_OUTPUT_BYTES);
    assert_eq!(blake3_decl.max_output_bytes(), MAX_KDF_OUTPUT_BYTES);
    assert_eq!(
        blake3_decl.finality(),
        KdfFinalityDeclaration::NoIrreversibleEffect
    );
    assert_eq!(
        blake3_decl.crash_repetition(),
        KdfCrashRepetition::StatelessDeterministic
    );
    assert!(blake3_decl.can_raise_post_admission_refusal());
    assert!(!blake3_decl.post_effect_refusal_possible());
} // member_declaration_enforces_capability_bounds_effect_invariants_and_canonical_tables
