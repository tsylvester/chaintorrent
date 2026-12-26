//! Unit tests for closed diagnostic classifiers, closed-set ordering, `Blake3KeyedKdfFailureDetail`
//! classification/formatting/source chaining, `Blake3KeyedKdfError` construction, size bound,
//! borrow accessors, and boundary-wrapper source projections.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::collections::hash_map::DefaultHasher;
use std::error::Error;
use std::hash::{Hash, Hasher};

use boundary_wrappers::secret_wrapper::{SecretMaterialKind, SecretWrapperError};
use boundary_wrappers::single_use_wrapper::{
    SingleUsePayloadKind, SingleUseScope, SingleUseWrapperConstructorParamsOverrides,
    SingleUseWrapperError, build_single_use_wrapper,
};
use kdf_port::declaration::{
    KdfContextKind, KdfDomainProfile, KdfIdentifier, KdfOperationMode, MAX_KDF_CONTEXT_BYTES,
    MAX_KDF_CUSTOMIZATION_BYTES, MAX_KDF_KEY_BYTES, MAX_KDF_OUTPUT_BYTES,
    MIN_KDF_CUSTOMIZATION_BYTES, MIN_KDF_KEY_BYTES, MIN_KDF_OUTPUT_BYTES,
};
use kdf_port::error::{
    KdfDisposition, KdfPreEffectDisposition, KdfUnconsumedInputs, KdfUnconsumedInputsOverrides,
    KdfUnconsumedKeyInput, build_kdf_unconsumed_inputs,
};

use super::{
    Blake3KeyedFramingReason, Blake3KeyedFramingStage, Blake3KeyedKdfError,
    Blake3KeyedKdfErrorKind, Blake3KeyedKdfErrorParams, Blake3KeyedKdfErrorParamsOverrides,
    Blake3KeyedKdfFailureDetail, build_blake3_keyed_kdf_error, build_blake3_keyed_kdf_error_params,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn stable_hash<T: Hash>(value: &T) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

/// Covers: CR-05@v2, BRANCH-ERROR-IDENTIFIER-SPELLING
/// Contract: every closed variant of Blake3KeyedFramingStage, Blake3KeyedFramingReason, and Blake3KeyedKdfErrorKind maps to its distinct canonical lowercase snake-case &'static str spelling.
/// Arrange: ALL arrays of Blake3KeyedFramingStage, Blake3KeyedFramingReason, and Blake3KeyedKdfErrorKind alongside expected canonical spelling arrays.
/// Act: map name() across every variant in each ALL array and collect distinct names into BTreeSet.
/// Assert: every array matches the exact expected canonical snake-case spellings and contains zero duplicates.
#[test]
fn closed_error_classifiers_expose_distinct_canonical_snake_case_spellings() {
    // Arrange
    let expected_stages = [
        "domain_customization",
        "key_material",
        "public_transcript",
        "output_descriptor",
    ];
    let expected_reasons = [
        "length_prefix_overflow",
        "buffer_limit_exceeded",
        "malformed_context_encoding",
        "field_count_mismatch",
    ];
    let expected_kinds = [
        "operation_mode_refused",
        "domain_profile_refused",
        "context_kind_refused",
        "secondary_key_forbidden",
        "primary_key_length_invalid",
        "customization_label_invalid",
        "derivation_context_empty",
        "derivation_context_oversized",
        "output_width_invalid",
        "canonical_framing_failed",
        "key_material_schedule_failed",
        "secret_boundary_custody",
        "single_use_boundary_custody",
    ];

    // Act
    let stage_names = Blake3KeyedFramingStage::ALL.map(Blake3KeyedFramingStage::name);
    let reason_names = Blake3KeyedFramingReason::ALL.map(Blake3KeyedFramingReason::name);
    let kind_names = Blake3KeyedKdfErrorKind::ALL.map(Blake3KeyedKdfErrorKind::name);

    // Assert
    assert_eq!(stage_names, expected_stages);
    assert_eq!(reason_names, expected_reasons);
    assert_eq!(kind_names, expected_kinds);
    assert_eq!(
        BTreeSet::from(stage_names).len(),
        Blake3KeyedFramingStage::ALL.len()
    );
    assert_eq!(
        BTreeSet::from(reason_names).len(),
        Blake3KeyedFramingReason::ALL.len()
    );
    assert_eq!(
        BTreeSet::from(kind_names).len(),
        Blake3KeyedKdfErrorKind::ALL.len()
    );
} // closed_error_classifiers_expose_distinct_canonical_snake_case_spellings

/// Covers: CR-05@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: Blake3KeyedFramingStage::ALL, Blake3KeyedFramingReason::ALL, and Blake3KeyedKdfErrorKind::ALL are strictly ascending under Ord, match BTreeSet iteration order, and produce distinct hashes.
/// Arrange: ALL slices of all three closed unit-variant classifier enums.
/// Act: compare adjacent pairs via Ord/PartialOrd, collect each ALL slice into a BTreeSet, and hash every variant.
/// Assert: every adjacent pair satisfies Ordering::Less, BTreeSet iteration matches ALL order, and hashes are distinct within each enum.
#[test]
fn closed_error_classifiers_order_strictly_ascending_matching_all_and_btreeset() {
    // Arrange
    let stages = Blake3KeyedFramingStage::ALL;
    let reasons = Blake3KeyedFramingReason::ALL;
    let kinds = Blake3KeyedKdfErrorKind::ALL;

    // Act
    let stage_set: Vec<Blake3KeyedFramingStage> = BTreeSet::from(stages).into_iter().collect();
    let reason_set: Vec<Blake3KeyedFramingReason> = BTreeSet::from(reasons).into_iter().collect();
    let kind_set: Vec<Blake3KeyedKdfErrorKind> = BTreeSet::from(kinds).into_iter().collect();
    let stage_hashes: BTreeSet<u64> = stages.iter().map(stable_hash).collect();
    let reason_hashes: BTreeSet<u64> = reasons.iter().map(stable_hash).collect();
    let kind_hashes: BTreeSet<u64> = kinds.iter().map(stable_hash).collect();

    // Assert
    for pair in stages.windows(2) {
        assert_eq!(pair[0].cmp(&pair[1]), Ordering::Less);
        assert_eq!(pair[0].partial_cmp(&pair[1]), Some(Ordering::Less));
    }
    for pair in reasons.windows(2) {
        assert_eq!(pair[0].cmp(&pair[1]), Ordering::Less);
        assert_eq!(pair[0].partial_cmp(&pair[1]), Some(Ordering::Less));
    }
    for pair in kinds.windows(2) {
        assert_eq!(pair[0].cmp(&pair[1]), Ordering::Less);
        assert_eq!(pair[0].partial_cmp(&pair[1]), Some(Ordering::Less));
    }
    assert_eq!(stage_set, stages.to_vec());
    assert_eq!(reason_set, reasons.to_vec());
    assert_eq!(kind_set, kinds.to_vec());
    assert_eq!(stage_hashes.len(), stages.len());
    assert_eq!(reason_hashes.len(), reasons.len());
    assert_eq!(kind_hashes.len(), kinds.len());
} // closed_error_classifiers_order_strictly_ascending_matching_all_and_btreeset

/// Covers: CR-05@v2, BRANCH-FAILURE-DETAIL-CONFINEMENT-AND-BOUNDS
/// Contract: all eleven confinement, byte-bound, framing, and key-schedule variants of Blake3KeyedKdfFailureDetail map to their exact Blake3KeyedKdfErrorKind, format secret-free Display text from identifier names and numeric bounds, and return None from Error::source.
/// Arrange: a table covering all eleven non-wrapper variants of Blake3KeyedKdfFailureDetail with expected Blake3KeyedKdfErrorKind and expected substrings.
/// Act: evaluate kind(), Display formatting, and Error::source() on each variant, and verify Send + Sync + 'static.
/// Assert: every variant maps to its matching kind, Display contains the kind name and every identifier spelling and numeric bound, Error::source() is None, and all eleven kinds are covered without overlap.
#[test]
fn failure_detail_confinement_bounds_framing_and_schedule_variants_map_kind_display_and_none_source()
 {
    // Arrange
    assert_send_sync_static::<Blake3KeyedKdfFailureDetail>();
    let cases: &[(
        Blake3KeyedKdfFailureDetail,
        Blake3KeyedKdfErrorKind,
        &[&str],
    )] = &[
        (
            Blake3KeyedKdfFailureDetail::OperationModeRefused {
                operation_mode: KdfOperationMode::DualPrfCombine,
            },
            Blake3KeyedKdfErrorKind::OperationModeRefused,
            &["operation_mode_refused", "dual_prf_combine"],
        ),
        (
            Blake3KeyedKdfFailureDetail::DomainProfileRefused {
                domain_profile: KdfDomainProfile::KemEncapsulatedKey,
            },
            Blake3KeyedKdfErrorKind::DomainProfileRefused,
            &["domain_profile_refused", "kem_encapsulated_key"],
        ),
        (
            Blake3KeyedKdfFailureDetail::ContextKindRefused {
                context_kind: KdfContextKind::DualKemCapsuleTranscript,
            },
            Blake3KeyedKdfErrorKind::ContextKindRefused,
            &["context_kind_refused", "dual_kem_capsule_transcript"],
        ),
        (
            Blake3KeyedKdfFailureDetail::SecondaryKeyForbidden,
            Blake3KeyedKdfErrorKind::SecondaryKeyForbidden,
            &["secondary_key_forbidden"],
        ),
        (
            Blake3KeyedKdfFailureDetail::PrimaryKeyLengthInvalid {
                actual_bytes: 8,
                min_bytes: MIN_KDF_KEY_BYTES,
                max_bytes: MAX_KDF_KEY_BYTES,
            },
            Blake3KeyedKdfErrorKind::PrimaryKeyLengthInvalid,
            &["primary_key_length_invalid", "8", "16", "1024"],
        ),
        (
            Blake3KeyedKdfFailureDetail::CustomizationLabelInvalid {
                actual_bytes: 0,
                min_bytes: MIN_KDF_CUSTOMIZATION_BYTES,
                max_bytes: MAX_KDF_CUSTOMIZATION_BYTES,
            },
            Blake3KeyedKdfErrorKind::CustomizationLabelInvalid,
            &["customization_label_invalid", "0", "1", "256"],
        ),
        (
            Blake3KeyedKdfFailureDetail::DerivationContextEmpty {
                context_kind: KdfContextKind::DeploymentPieceGroup,
            },
            Blake3KeyedKdfErrorKind::DerivationContextEmpty,
            &["derivation_context_empty", "deployment_piece_group"],
        ),
        (
            Blake3KeyedKdfFailureDetail::DerivationContextOversized {
                actual_bytes: 300_000,
                max_bytes: MAX_KDF_CONTEXT_BYTES,
            },
            Blake3KeyedKdfErrorKind::DerivationContextOversized,
            &["derivation_context_oversized", "300000", "262144"],
        ),
        (
            Blake3KeyedKdfFailureDetail::OutputWidthInvalid {
                requested_bytes: 16,
                expected_min_bytes: MIN_KDF_OUTPUT_BYTES,
                expected_max_bytes: MAX_KDF_OUTPUT_BYTES,
            },
            Blake3KeyedKdfErrorKind::OutputWidthInvalid,
            &["output_width_invalid", "16", "32", "262144"],
        ),
        (
            Blake3KeyedKdfFailureDetail::CanonicalFramingFailed {
                stage: Blake3KeyedFramingStage::DomainCustomization,
                reason: Blake3KeyedFramingReason::LengthPrefixOverflow,
                actual_bytes: 512,
                max_bytes: 256,
            },
            Blake3KeyedKdfErrorKind::CanonicalFramingFailed,
            &[
                "canonical_framing_failed",
                "domain_customization",
                "length_prefix_overflow",
                "512",
                "256",
            ],
        ),
        (
            Blake3KeyedKdfFailureDetail::KeyMaterialScheduleFailed {
                expected_bytes: 64,
                actual_bytes: 32,
            },
            Blake3KeyedKdfErrorKind::KeyMaterialScheduleFailed,
            &["key_material_schedule_failed", "64", "32"],
        ),
    ];

    // Act
    let mut seen_kinds = BTreeSet::new();
    for &(detail, expected_kind, expected_tokens) in cases {
        let actual_kind = detail.kind();
        let rendered = detail.to_string();
        let source = detail.source();
        seen_kinds.insert(actual_kind);

        // Assert
        assert_eq!(actual_kind, expected_kind);
        assert!(source.is_none());
        for token in expected_tokens {
            assert!(
                rendered.contains(token),
                "rendered detail `{rendered}` must contain `{token}`"
            );
        }
    }

    assert_eq!(seen_kinds.len(), 11_usize);
} // failure_detail_confinement_bounds_framing_and_schedule_variants_map_kind_display_and_none_source

/// Covers: CR-05@v2, BRANCH-FAILURE-DETAIL-BOUNDARY-WRAPPER-SOURCE
/// Contract: SecretBoundaryCustody and SingleUseBoundaryCustody preserve upstream boundary-wrapper errors unchanged with matching Blake3KeyedKdfErrorKind, delegated secret-free Display text, exact PartialEq/Eq, and Error::source chaining.
/// Arrange: SecretBoundaryCustody wrapping MemoryOnlySecretPersistenceRefused and SingleUseBoundaryCustody wrapping HolderAssistedGrantRefusedForScope and nested SecretWrapper(EmptyDigestKey).
/// Act: evaluate kind(), Display output, Error::source() downcasting, and equality comparisons.
/// Assert: each variant yields its exact kind, Display delegates to the upstream error's Display text, Error::source() downcasts to the exact upstream boundary error, and distinct sources compare unequal.
#[test]
fn failure_detail_boundary_wrapper_variants_chain_upstream_sources_unchanged() {
    // Arrange
    let secret_err = SecretWrapperError::MemoryOnlySecretPersistenceRefused {
        material_kind: SecretMaterialKind::PieceGroupKey,
    };
    let secret_detail = Blake3KeyedKdfFailureDetail::SecretBoundaryCustody { source: secret_err };
    let other_secret_detail = Blake3KeyedKdfFailureDetail::SecretBoundaryCustody {
        source: SecretWrapperError::EmptyDigestKey,
    };

    let single_use_err = SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
        scope: SingleUseScope::EntitlementScope,
    };
    let single_use_detail = Blake3KeyedKdfFailureDetail::SingleUseBoundaryCustody {
        source: single_use_err,
    };
    let nested_single_use_err =
        SingleUseWrapperError::SecretWrapper(SecretWrapperError::EmptyDigestKey);
    let nested_single_use_detail = Blake3KeyedKdfFailureDetail::SingleUseBoundaryCustody {
        source: nested_single_use_err,
    };

    // Act
    let secret_rendered = secret_detail.to_string();
    let single_use_rendered = single_use_detail.to_string();
    let chained_secret = secret_detail
        .source()
        .and_then(|err| err.downcast_ref::<SecretWrapperError>())
        .copied();
    let chained_single_use = single_use_detail
        .source()
        .and_then(|err| err.downcast_ref::<SingleUseWrapperError>())
        .copied();
    let chained_nested = nested_single_use_detail
        .source()
        .and_then(|err| err.downcast_ref::<SingleUseWrapperError>())
        .copied();

    // Assert
    assert_eq!(
        secret_detail.kind(),
        Blake3KeyedKdfErrorKind::SecretBoundaryCustody
    );
    assert_eq!(chained_secret, Some(secret_err));
    assert!(secret_rendered.contains("secret_boundary_custody"));
    assert!(secret_rendered.contains(&secret_err.to_string()));
    assert_ne!(secret_detail, other_secret_detail);

    assert_eq!(
        single_use_detail.kind(),
        Blake3KeyedKdfErrorKind::SingleUseBoundaryCustody
    );
    assert_eq!(chained_single_use, Some(single_use_err));
    assert!(single_use_rendered.contains("single_use_boundary_custody"));
    assert!(single_use_rendered.contains(&single_use_err.to_string()));
    assert_eq!(chained_nested, Some(nested_single_use_err));
    assert_ne!(single_use_detail, nested_single_use_detail);
} // failure_detail_boundary_wrapper_variants_chain_upstream_sources_unchanged

/// Covers: CR-05@v2, BRANCH-MEMBER-ERROR-CONSTRUCT-AND-ACCESSORS
/// Contract: Blake3KeyedKdfError::new pins member to Blake3Keyed, reports ValueRefusal pre-effect disposition, projects domain_profile/detail/kind/unconsumed_inputs/has_unconsumed_inputs, is Send + Sync + 'static, and satisfies size_of <= 64.
/// Arrange: an empty-input error with domain_profile = None and a populated-input error with primary and secondary single-use wrappers and domain_profile = Some(PublisherPieceGroupKey).
/// Act: construct both Blake3KeyedKdfError values and query every borrow accessor and std::mem::size_of.
/// Assert: size_of::<Blake3KeyedKdfError>() <= 64, both pin member to Blake3Keyed and disposition/pre_effect_disposition to ValueRefusal, domain_profile/detail/kind match inputs, empty error reports is_empty(), count() == 0, and has_unconsumed_inputs() == false, and populated error reports count() == 2 and has_unconsumed_inputs() == true.
#[test]
fn member_error_construction_pins_blake3_keyed_and_projects_all_accessors() {
    // Arrange
    assert_send_sync_static::<Blake3KeyedKdfError>();
    assert_send_sync_static::<Blake3KeyedKdfErrorParams>();
    let detail_empty = Blake3KeyedKdfFailureDetail::OutputWidthInvalid {
        requested_bytes: 12,
        expected_min_bytes: 32,
        expected_max_bytes: 32,
    };
    let detail_populated = Blake3KeyedKdfFailureDetail::SecondaryKeyForbidden;
    let populated_inputs = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
        secondary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
        ))),
        ..Default::default()
    });
    let empty_params = build_blake3_keyed_kdf_error_params(Blake3KeyedKdfErrorParamsOverrides {
        domain_profile: Some(None),
        detail: Some(detail_empty),
        unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
    });
    let populated_params =
        build_blake3_keyed_kdf_error_params(Blake3KeyedKdfErrorParamsOverrides {
            domain_profile: Some(Some(KdfDomainProfile::PublisherPieceGroupKey)),
            detail: Some(detail_populated),
            unconsumed_inputs: Some(populated_inputs),
        });

    // Act
    let empty_error = Blake3KeyedKdfError::new(empty_params);
    let populated_error = Blake3KeyedKdfError::new(populated_params);

    // Assert
    assert!(std::mem::size_of::<Blake3KeyedKdfError>() <= 64_usize);
    assert_eq!(empty_error.member(), KdfIdentifier::Blake3Keyed);
    assert_eq!(empty_error.disposition(), KdfDisposition::ValueRefusal);
    assert_eq!(
        empty_error.pre_effect_disposition(),
        KdfPreEffectDisposition::ValueRefusal
    );
    assert_eq!(empty_error.domain_profile(), None);
    assert_eq!(empty_error.detail(), detail_empty);
    assert_eq!(
        empty_error.kind(),
        Blake3KeyedKdfErrorKind::OutputWidthInvalid
    );
    assert!(empty_error.unconsumed_inputs().is_empty());
    assert_eq!(empty_error.unconsumed_inputs().count(), 0_usize);
    assert!(!empty_error.has_unconsumed_inputs());

    assert_eq!(populated_error.member(), KdfIdentifier::Blake3Keyed);
    assert_eq!(populated_error.disposition(), KdfDisposition::ValueRefusal);
    assert_eq!(
        populated_error.pre_effect_disposition(),
        KdfPreEffectDisposition::ValueRefusal
    );
    assert_eq!(
        populated_error.domain_profile(),
        Some(KdfDomainProfile::PublisherPieceGroupKey)
    );
    assert_eq!(populated_error.detail(), detail_populated);
    assert_eq!(
        populated_error.kind(),
        Blake3KeyedKdfErrorKind::SecondaryKeyForbidden
    );
    assert_eq!(populated_error.unconsumed_inputs().count(), 2_usize);
    assert!(populated_error.has_unconsumed_inputs());
} // member_error_construction_pins_blake3_keyed_and_projects_all_accessors

/// Covers: CR-05@v2, BRANCH-MEMBER-ERROR-BOUNDARY-SOURCE-PROJECTION
/// Contract: secret_wrapper_source returns Some only on SecretBoundaryCustody and single_use_wrapper_source returns Some only on SingleUseBoundaryCustody, returning None across all other variants.
/// Arrange: Blake3KeyedKdfError instances covering SecretBoundaryCustody, SingleUseBoundaryCustody, and all eleven non-custody Blake3KeyedKdfFailureDetail variants.
/// Act: call secret_wrapper_source() and single_use_wrapper_source() on every instance.
/// Assert: SecretBoundaryCustody yields Some(secret_err) and None; SingleUseBoundaryCustody yields None and Some(single_use_err); all eleven non-custody variants yield (None, None).
#[test]
fn member_error_boundary_source_projections_match_exact_custody_variants_only() {
    // Arrange
    let secret_err = SecretWrapperError::ByteLengthMismatch {
        declared_byte_length: 32,
        actual_byte_length: 16,
    };
    let single_use_err = SingleUseWrapperError::PayloadKindMismatch {
        expected_kind: SingleUsePayloadKind::Secret,
        actual_kind: SingleUsePayloadKind::Public,
    };
    let secret_error = build_blake3_keyed_kdf_error(Blake3KeyedKdfErrorParamsOverrides {
        detail: Some(Blake3KeyedKdfFailureDetail::SecretBoundaryCustody { source: secret_err }),
        unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
        ..Default::default()
    });
    let single_use_error = build_blake3_keyed_kdf_error(Blake3KeyedKdfErrorParamsOverrides {
        detail: Some(Blake3KeyedKdfFailureDetail::SingleUseBoundaryCustody {
            source: single_use_err,
        }),
        unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
        ..Default::default()
    });
    let non_custody_details = [
        Blake3KeyedKdfFailureDetail::OperationModeRefused {
            operation_mode: KdfOperationMode::DualPrfCombine,
        },
        Blake3KeyedKdfFailureDetail::DomainProfileRefused {
            domain_profile: KdfDomainProfile::KemEncapsulatedKey,
        },
        Blake3KeyedKdfFailureDetail::ContextKindRefused {
            context_kind: KdfContextKind::PairwiseSessionTranscript,
        },
        Blake3KeyedKdfFailureDetail::SecondaryKeyForbidden,
        Blake3KeyedKdfFailureDetail::PrimaryKeyLengthInvalid {
            actual_bytes: 4,
            min_bytes: MIN_KDF_KEY_BYTES,
            max_bytes: MAX_KDF_KEY_BYTES,
        },
        Blake3KeyedKdfFailureDetail::CustomizationLabelInvalid {
            actual_bytes: 0,
            min_bytes: MIN_KDF_CUSTOMIZATION_BYTES,
            max_bytes: MAX_KDF_CUSTOMIZATION_BYTES,
        },
        Blake3KeyedKdfFailureDetail::DerivationContextEmpty {
            context_kind: KdfContextKind::BoundedPublicTranscript,
        },
        Blake3KeyedKdfFailureDetail::DerivationContextOversized {
            actual_bytes: 262_145,
            max_bytes: MAX_KDF_CONTEXT_BYTES,
        },
        Blake3KeyedKdfFailureDetail::OutputWidthInvalid {
            requested_bytes: 8,
            expected_min_bytes: MIN_KDF_OUTPUT_BYTES,
            expected_max_bytes: MAX_KDF_OUTPUT_BYTES,
        },
        Blake3KeyedKdfFailureDetail::CanonicalFramingFailed {
            stage: Blake3KeyedFramingStage::KeyMaterial,
            reason: Blake3KeyedFramingReason::FieldCountMismatch,
            actual_bytes: 12,
            max_bytes: 32,
        },
        Blake3KeyedKdfFailureDetail::KeyMaterialScheduleFailed {
            expected_bytes: 32,
            actual_bytes: 16,
        },
    ];

    // Act
    let secret_from_secret = secret_error.secret_wrapper_source();
    let single_use_from_secret = secret_error.single_use_wrapper_source();
    let secret_from_single_use = single_use_error.secret_wrapper_source();
    let single_use_from_single_use = single_use_error.single_use_wrapper_source();
    let non_custody_projections: Vec<(Option<SecretWrapperError>, Option<SingleUseWrapperError>)> =
        non_custody_details
            .into_iter()
            .map(|detail| {
                let err = build_blake3_keyed_kdf_error(Blake3KeyedKdfErrorParamsOverrides {
                    detail: Some(detail),
                    unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
                    ..Default::default()
                });
                (err.secret_wrapper_source(), err.single_use_wrapper_source())
            })
            .collect();

    // Assert
    assert_eq!(secret_from_secret, Some(secret_err));
    assert_eq!(single_use_from_secret, None);
    assert_eq!(secret_from_single_use, None);
    assert_eq!(single_use_from_single_use, Some(single_use_err));
    assert_eq!(non_custody_projections.len(), 11_usize);
    for (secret_src, single_use_src) in non_custody_projections {
        assert_eq!(secret_src, None);
        assert_eq!(single_use_src, None);
    }
} // member_error_boundary_source_projections_match_exact_custody_variants_only
