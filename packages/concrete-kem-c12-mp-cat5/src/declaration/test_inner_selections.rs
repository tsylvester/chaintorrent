//! Unit tests for [`super::C12MpCat5InnerSelections::try_new`] declared-family, entropy, and hashing profile refusal branches.

use std::collections::BTreeSet;

use entropy_port::declaration::{
    EntropyDrawBoundsConstructorParamsOverrides, EntropyHandleScopeConstructorParamsOverrides,
    build_entropy_draw_bounds, build_entropy_handle_scope,
};
use hashing_port::declaration::{
    HashingByteInputRole, HashingCustomizationMode, HashingIdentifier, HashingOperationKind,
    HashingSecurityTier,
};

use super::{
    C12_MP_CAT5_MIN_HASHING_XOF_CEILING_BYTES, C12MpCat5DeclarationError, C12MpCat5InnerFamily,
    C12MpCat5InnerSelections, C12MpCat5InnerSelectionsConstructorParamsOverrides,
    build_c12_mp_cat5_inner_selections_constructor_params,
};

/// Covers: CR-08, BRANCH-INNER-SELECTIONS-REFUSE-FAMILY-SET-MISMATCH
/// Contract: C12MpCat5InnerSelections::try_new refuses any declared_families set differing from { Entropy, Hashing, Kdf } with InnerFamiliesSetMismatch while admitting the complete three-family set.
/// Arrange: canonical constructor params alongside four incomplete declared_families sets (empty, missing Entropy, missing Hashing, missing Kdf).
/// Act: invoke C12MpCat5InnerSelections::try_new on the canonical baseline and each incomplete set.
/// Assert: canonical baseline succeeds and every incomplete set returns Err(InnerFamiliesSetMismatch { expected, actual }).
#[test]
fn inner_selections_try_new_refuses_incomplete_declared_family_sets() {
    // Arrange
    let expected_set = BTreeSet::from([
        C12MpCat5InnerFamily::Entropy,
        C12MpCat5InnerFamily::Hashing,
        C12MpCat5InnerFamily::Kdf,
    ]);
    let canonical_params = build_c12_mp_cat5_inner_selections_constructor_params(
        C12MpCat5InnerSelectionsConstructorParamsOverrides::default(),
    );
    let cases = [
        (
            "empty_set",
            build_c12_mp_cat5_inner_selections_constructor_params(
                C12MpCat5InnerSelectionsConstructorParamsOverrides {
                    declared_families: Some(BTreeSet::new()),
                    ..C12MpCat5InnerSelectionsConstructorParamsOverrides::default()
                },
            ),
            BTreeSet::new(),
        ),
        (
            "missing_entropy",
            build_c12_mp_cat5_inner_selections_constructor_params(
                C12MpCat5InnerSelectionsConstructorParamsOverrides {
                    declared_families: Some(BTreeSet::from([
                        C12MpCat5InnerFamily::Hashing,
                        C12MpCat5InnerFamily::Kdf,
                    ])),
                    ..C12MpCat5InnerSelectionsConstructorParamsOverrides::default()
                },
            ),
            BTreeSet::from([C12MpCat5InnerFamily::Hashing, C12MpCat5InnerFamily::Kdf]),
        ),
        (
            "missing_hashing",
            build_c12_mp_cat5_inner_selections_constructor_params(
                C12MpCat5InnerSelectionsConstructorParamsOverrides {
                    declared_families: Some(BTreeSet::from([
                        C12MpCat5InnerFamily::Entropy,
                        C12MpCat5InnerFamily::Kdf,
                    ])),
                    ..C12MpCat5InnerSelectionsConstructorParamsOverrides::default()
                },
            ),
            BTreeSet::from([C12MpCat5InnerFamily::Entropy, C12MpCat5InnerFamily::Kdf]),
        ),
        (
            "missing_kdf",
            build_c12_mp_cat5_inner_selections_constructor_params(
                C12MpCat5InnerSelectionsConstructorParamsOverrides {
                    declared_families: Some(BTreeSet::from([
                        C12MpCat5InnerFamily::Entropy,
                        C12MpCat5InnerFamily::Hashing,
                    ])),
                    ..C12MpCat5InnerSelectionsConstructorParamsOverrides::default()
                },
            ),
            BTreeSet::from([C12MpCat5InnerFamily::Entropy, C12MpCat5InnerFamily::Hashing]),
        ),
    ];

    // Act & Assert
    assert!(C12MpCat5InnerSelections::try_new(canonical_params).is_ok());
    for (case_name, params, actual_set) in cases {
        assert_eq!(
            C12MpCat5InnerSelections::try_new(params),
            Err(C12MpCat5DeclarationError::InnerFamiliesSetMismatch {
                expected: expected_set.clone(),
                actual: actual_set,
            }),
            "case {case_name} must fail with InnerFamiliesSetMismatch"
        );
    }
} // inner_selections_try_new_refuses_incomplete_declared_family_sets

/// Covers: CR-08, BRANCH-INNER-SELECTIONS-REFUSE-ENTROPY-BOUNDS-OR-SCOPE
/// Contract: C12MpCat5InnerSelections::try_new refuses entropy_draw_bounds differing from 32..=512 ahead of entropy_handle_scope disagreements, and refuses handle scopes whose allowed_draw_bounds differ from 32..=512.
/// Arrange: canonical constructor params plus out-of-range draw intervals (16..=512, 64..=512, 32..=256, 32..=1024), a 32..=512 draw interval paired with a 64..=256 handle scope, and a combined 16..=512 draw interval + 64..=256 handle scope precedence check.
/// Act: invoke C12MpCat5InnerSelections::try_new on the canonical baseline and each invalid entropy profile case.
/// Assert: canonical baseline succeeds, non-32..=512 intervals return Err(InvalidEntropyDrawInterval) even when handle_scope also disagrees, and mismatched handle scope returns Err(EntropyHandleScopeDisagreement).
#[test]
fn inner_selections_try_new_refuses_non_canonical_entropy_draw_intervals_and_mismatched_handle_scopes()
 {
    // Arrange
    let canonical_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(32),
        max_draw_byte_length: Some(512),
    });
    let narrower_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(64),
        max_draw_byte_length: Some(256),
    });
    let mismatched_scope =
        build_entropy_handle_scope(EntropyHandleScopeConstructorParamsOverrides {
            member_draw_bounds: None,
            holder_draw_bounds: Some(narrower_bounds),
        });
    let canonical_params = build_c12_mp_cat5_inner_selections_constructor_params(
        C12MpCat5InnerSelectionsConstructorParamsOverrides::default(),
    );
    let cases = [
        (
            "min_below_32",
            build_c12_mp_cat5_inner_selections_constructor_params(
                C12MpCat5InnerSelectionsConstructorParamsOverrides {
                    entropy_draw_bounds: Some(build_entropy_draw_bounds(
                        EntropyDrawBoundsConstructorParamsOverrides {
                            min_draw_byte_length: Some(16),
                            max_draw_byte_length: Some(512),
                        },
                    )),
                    ..C12MpCat5InnerSelectionsConstructorParamsOverrides::default()
                },
            ),
            C12MpCat5DeclarationError::InvalidEntropyDrawInterval {
                min_draw_bytes: 16,
                max_draw_bytes: 512,
            },
        ),
        (
            "min_above_32",
            build_c12_mp_cat5_inner_selections_constructor_params(
                C12MpCat5InnerSelectionsConstructorParamsOverrides {
                    entropy_draw_bounds: Some(build_entropy_draw_bounds(
                        EntropyDrawBoundsConstructorParamsOverrides {
                            min_draw_byte_length: Some(64),
                            max_draw_byte_length: Some(512),
                        },
                    )),
                    ..C12MpCat5InnerSelectionsConstructorParamsOverrides::default()
                },
            ),
            C12MpCat5DeclarationError::InvalidEntropyDrawInterval {
                min_draw_bytes: 64,
                max_draw_bytes: 512,
            },
        ),
        (
            "max_below_512",
            build_c12_mp_cat5_inner_selections_constructor_params(
                C12MpCat5InnerSelectionsConstructorParamsOverrides {
                    entropy_draw_bounds: Some(build_entropy_draw_bounds(
                        EntropyDrawBoundsConstructorParamsOverrides {
                            min_draw_byte_length: Some(32),
                            max_draw_byte_length: Some(256),
                        },
                    )),
                    ..C12MpCat5InnerSelectionsConstructorParamsOverrides::default()
                },
            ),
            C12MpCat5DeclarationError::InvalidEntropyDrawInterval {
                min_draw_bytes: 32,
                max_draw_bytes: 256,
            },
        ),
        (
            "max_above_512",
            build_c12_mp_cat5_inner_selections_constructor_params(
                C12MpCat5InnerSelectionsConstructorParamsOverrides {
                    entropy_draw_bounds: Some(build_entropy_draw_bounds(
                        EntropyDrawBoundsConstructorParamsOverrides {
                            min_draw_byte_length: Some(32),
                            max_draw_byte_length: Some(1_024),
                        },
                    )),
                    ..C12MpCat5InnerSelectionsConstructorParamsOverrides::default()
                },
            ),
            C12MpCat5DeclarationError::InvalidEntropyDrawInterval {
                min_draw_bytes: 32,
                max_draw_bytes: 1_024,
            },
        ),
        (
            "draw_interval_checked_before_handle_scope",
            build_c12_mp_cat5_inner_selections_constructor_params(
                C12MpCat5InnerSelectionsConstructorParamsOverrides {
                    entropy_draw_bounds: Some(build_entropy_draw_bounds(
                        EntropyDrawBoundsConstructorParamsOverrides {
                            min_draw_byte_length: Some(16),
                            max_draw_byte_length: Some(512),
                        },
                    )),
                    entropy_handle_scope: Some(mismatched_scope),
                    ..C12MpCat5InnerSelectionsConstructorParamsOverrides::default()
                },
            ),
            C12MpCat5DeclarationError::InvalidEntropyDrawInterval {
                min_draw_bytes: 16,
                max_draw_bytes: 512,
            },
        ),
        (
            "handle_scope_disagrees_with_32_to_512",
            build_c12_mp_cat5_inner_selections_constructor_params(
                C12MpCat5InnerSelectionsConstructorParamsOverrides {
                    entropy_handle_scope: Some(mismatched_scope),
                    ..C12MpCat5InnerSelectionsConstructorParamsOverrides::default()
                },
            ),
            C12MpCat5DeclarationError::EntropyHandleScopeDisagreement {
                expected_bounds: canonical_bounds,
                actual_bounds: narrower_bounds,
            },
        ),
    ];

    // Act & Assert
    assert!(C12MpCat5InnerSelections::try_new(canonical_params).is_ok());
    for (case_name, params, expected_error) in cases {
        assert_eq!(
            C12MpCat5InnerSelections::try_new(params),
            Err(expected_error),
            "case {case_name} failed"
        );
    }
} // inner_selections_try_new_refuses_non_canonical_entropy_draw_intervals_and_mismatched_handle_scopes

/// Covers: CR-08, BRANCH-INNER-SELECTIONS-REFUSE-HASHING-PROFILE
/// Contract: C12MpCat5InnerSelections::try_new checks hashing_member, hashing_security_tier, hashing_customization_mode, hashing_byte_input_role, hashing_operations, and min_hashing_xof_ceiling_bytes in declared order and refuses any non-canonical Category 5 CtMerkle hashing selection.
/// Arrange: canonical constructor params alongside cases violating each of the six hashing invariants (including multi-violation precedence checks).
/// Act: invoke C12MpCat5InnerSelections::try_new on the canonical baseline and every hashing refusal case.
/// Assert: canonical baseline succeeds and each invalid case returns its exact C12MpCat5DeclarationError variant in check order.
#[test]
fn inner_selections_try_new_refuses_non_canonical_hashing_profile_fields_in_check_order() {
    // Arrange
    let expected_ops = BTreeSet::from([
        HashingOperationKind::DigestBytes64,
        HashingOperationKind::ExpandXof,
    ]);
    let missing_expand_ops = BTreeSet::from([HashingOperationKind::DigestBytes64]);
    let extra_merkle_ops = BTreeSet::from([
        HashingOperationKind::CommitMerkle,
        HashingOperationKind::DigestBytes64,
        HashingOperationKind::ExpandXof,
    ]);
    let canonical_params = build_c12_mp_cat5_inner_selections_constructor_params(
        C12MpCat5InnerSelectionsConstructorParamsOverrides::default(),
    );
    let cases = [
        (
            "blake3_bao_member_checked_first",
            build_c12_mp_cat5_inner_selections_constructor_params(
                C12MpCat5InnerSelectionsConstructorParamsOverrides {
                    hashing_member: Some(HashingIdentifier::Blake3Bao),
                    hashing_security_tier: Some(HashingSecurityTier::Classical128),
                    ..C12MpCat5InnerSelectionsConstructorParamsOverrides::default()
                },
            ),
            C12MpCat5DeclarationError::UnexpectedHashingMember {
                expected: HashingIdentifier::CtMerkle,
                actual: HashingIdentifier::Blake3Bao,
            },
        ),
        (
            "classical_128_tier",
            build_c12_mp_cat5_inner_selections_constructor_params(
                C12MpCat5InnerSelectionsConstructorParamsOverrides {
                    hashing_security_tier: Some(HashingSecurityTier::Classical128),
                    hashing_customization_mode: Some(HashingCustomizationMode::Uncustomized),
                    ..C12MpCat5InnerSelectionsConstructorParamsOverrides::default()
                },
            ),
            C12MpCat5DeclarationError::InsufficientHashingSecurityTier {
                expected: HashingSecurityTier::PostQuantumCategory5,
                actual: HashingSecurityTier::Classical128,
            },
        ),
        (
            "uncustomized_mode",
            build_c12_mp_cat5_inner_selections_constructor_params(
                C12MpCat5InnerSelectionsConstructorParamsOverrides {
                    hashing_customization_mode: Some(HashingCustomizationMode::Uncustomized),
                    ..C12MpCat5InnerSelectionsConstructorParamsOverrides::default()
                },
            ),
            C12MpCat5DeclarationError::UnsupportedHashingCustomization {
                required_mode: HashingCustomizationMode::DomainSeparated,
            },
        ),
        (
            "non_domain_message_input_role",
            build_c12_mp_cat5_inner_selections_constructor_params(
                C12MpCat5InnerSelectionsConstructorParamsOverrides {
                    hashing_byte_input_role: Some(HashingByteInputRole::AsServedPlaintext),
                    ..C12MpCat5InnerSelectionsConstructorParamsOverrides::default()
                },
            ),
            C12MpCat5DeclarationError::UnsupportedHashingInputRole {
                required_role: HashingByteInputRole::DomainMessage,
            },
        ),
        (
            "missing_expand_xof_operation",
            build_c12_mp_cat5_inner_selections_constructor_params(
                C12MpCat5InnerSelectionsConstructorParamsOverrides {
                    hashing_operations: Some(missing_expand_ops.clone()),
                    ..C12MpCat5InnerSelectionsConstructorParamsOverrides::default()
                },
            ),
            C12MpCat5DeclarationError::HashingOperationsSetMismatch {
                expected: expected_ops.clone(),
                actual: missing_expand_ops,
            },
        ),
        (
            "extra_commit_merkle_operation",
            build_c12_mp_cat5_inner_selections_constructor_params(
                C12MpCat5InnerSelectionsConstructorParamsOverrides {
                    hashing_operations: Some(extra_merkle_ops.clone()),
                    ..C12MpCat5InnerSelectionsConstructorParamsOverrides::default()
                },
            ),
            C12MpCat5DeclarationError::HashingOperationsSetMismatch {
                expected: expected_ops,
                actual: extra_merkle_ops,
            },
        ),
        (
            "xof_ceiling_floor_mismatch",
            build_c12_mp_cat5_inner_selections_constructor_params(
                C12MpCat5InnerSelectionsConstructorParamsOverrides {
                    min_hashing_xof_ceiling_bytes: Some(65_536),
                    ..C12MpCat5InnerSelectionsConstructorParamsOverrides::default()
                },
            ),
            C12MpCat5DeclarationError::InvalidHashingXofCeilingFloor {
                expected_min_bytes: C12_MP_CAT5_MIN_HASHING_XOF_CEILING_BYTES,
                actual_min_bytes: 65_536,
            },
        ),
    ];

    // Act & Assert
    assert!(C12MpCat5InnerSelections::try_new(canonical_params).is_ok());
    for (case_name, params, expected_error) in cases {
        assert_eq!(
            C12MpCat5InnerSelections::try_new(params),
            Err(expected_error),
            "case {case_name} failed"
        );
    }
} // inner_selections_try_new_refuses_non_canonical_hashing_profile_fields_in_check_order
