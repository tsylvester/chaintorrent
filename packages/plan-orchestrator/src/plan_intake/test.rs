//! Unit tests for closed-set ordering, `PlanDocumentVersion`, `PlanDocumentByteCeilingPreset`, `PlanDocumentByteCeiling`, `PlanName`, `StageParameterKey`, `BoundedPlanText`, and `PlanIntakePrimitiveError::Display`.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::error::Error;

use chain_port::ledger_views::ChainIdentifier;
use protocol_products::compatibility_suite::{
    SuiteHashToScalarIdentifier, SuiteTargetGroupEncodingIdentifier,
};

use crate::error::{
    ConfigurationRefusalDetail, IntakeConfigurationRefusalParamsOverrides,
    OrchestratorFamilyIdentifier, OrchestratorRecoveryAction, build_configuration_refusal,
};

use super::interface::{
    BoundedPlanText, DEFAULT_MAX_PLAN_DOCUMENT_BYTES, MAX_PLAN_DOCUMENT_BYTE_CEILING,
    MAX_PLAN_NAME_BYTE_LENGTH, MAX_STAGE_PARAMETER_KEY_BYTE_LENGTH,
    MAX_STAGE_PARAMETER_STRING_BYTE_LENGTH, MIN_PLAN_DOCUMENT_BYTE_CEILING,
    PlanDocumentByteCeiling, PlanDocumentByteCeilingPreset, PlanDocumentVersion,
    PlanIntakePrimitiveError, PlanName, StageParameterKey,
};
use super::interface_document::PlanCompatibilityReleaseBinding;
use super::interface_selection::AdmittedMemberSelection;
use super::mock::{
    BoundedPlanTextConstructorParamsOverrides, PlanDocumentByteCeilingParamsOverrides,
    PlanDocumentByteCeilingPresetParamsOverrides, PlanNameConstructorParamsOverrides,
    StageParameterKeyConstructorParamsOverrides, all_46_family_member_selections,
    build_bounded_plan_text_constructor_params, build_plan_document_byte_ceiling_params,
    build_plan_document_byte_ceiling_preset_params, build_plan_name_constructor_params,
    build_stage_parameter_key_constructor_params,
};

/// Covers: XA-01@v2, IC-05@v2, IC-09@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord ranks PlanDocumentVersion::ALL, PlanDocumentByteCeilingPreset::ALL, AdmittedMemberSelection across all 46 families in OrchestratorFamilyIdentifier::ALL order, and PlanCompatibilityReleaseBinding variants in strictly ascending canonical order matching BTreeSet iteration.
/// Arrange: PlanDocumentVersion::ALL, PlanDocumentByteCeilingPreset::ALL, all_46_family_member_selections(), and ordered PlanCompatibilityReleaseBinding variants.
/// Act: compare adjacent pairs and insert every closed set into BTreeSet collections.
/// Assert: every adjacent pair is strictly ascending, BTreeSet iteration matches slice order, and family ordering matches OrchestratorFamilyIdentifier::ALL.
#[test]
fn closed_sets_rank_in_strictly_ascending_canonical_order() {
    // Arrange
    let versions = PlanDocumentVersion::ALL;
    let presets = PlanDocumentByteCeilingPreset::ALL;
    let all_members = all_46_family_member_selections();
    let compat_variants = [
        PlanCompatibilityReleaseBinding::DualStagePurePostQuantumLattice,
        PlanCompatibilityReleaseBinding::DualStageHybridDualCombiner {
            hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256,
            target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
        },
        PlanCompatibilityReleaseBinding::DualStageHybridDualCombiner {
            hash_to_scalar: SuiteHashToScalarIdentifier::CShake256Wide,
            target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bn254Eip197,
        },
        PlanCompatibilityReleaseBinding::DualStageClassicalPairingLaunch {
            hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256,
            target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
        },
        PlanCompatibilityReleaseBinding::PostQuantumOnlyPurePostQuantumLattice,
        PlanCompatibilityReleaseBinding::PostQuantumOnlyHybridDualCombiner {
            hash_to_scalar: SuiteHashToScalarIdentifier::CShake256Wide,
            target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
        },
    ];

    // Act
    let version_set: BTreeSet<PlanDocumentVersion> = versions.into_iter().collect();
    let preset_set: BTreeSet<PlanDocumentByteCeilingPreset> = presets.into_iter().collect();
    let member_set: BTreeSet<AdmittedMemberSelection> = all_members.iter().copied().collect();
    let compat_set: BTreeSet<PlanCompatibilityReleaseBinding> =
        compat_variants.into_iter().collect();
    let distinct_families: Vec<OrchestratorFamilyIdentifier> = {
        let mut seen = Vec::new();
        for selection in &all_members {
            let family = selection.family();
            if seen.last().copied() != Some(family) {
                seen.push(family);
            }
        }
        seen
    };

    // Assert
    assert_eq!(
        version_set.into_iter().collect::<Vec<_>>(),
        versions.to_vec()
    );
    for pair in presets.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert_eq!(preset_set.into_iter().collect::<Vec<_>>(), presets.to_vec());
    for pair in all_members.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert_eq!(member_set.into_iter().collect::<Vec<_>>(), all_members);
    assert_eq!(
        distinct_families,
        OrchestratorFamilyIdentifier::ALL.to_vec()
    );
    assert!(
        AdmittedMemberSelection::Chain(ChainIdentifier::Base)
            < AdmittedMemberSelection::Chain(ChainIdentifier::ChainPq)
    );
    for pair in compat_variants.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert_eq!(
        compat_set.into_iter().collect::<Vec<_>>(),
        compat_variants.to_vec()
    );
} // closed_sets_rank_in_strictly_ascending_canonical_order

/// Covers: XA-01@v2, IC-05@v2, BRANCH-DOC-VERSION-SPELLING, BRANCH-DOC-VERSION-ADMITTED, BRANCH-DOC-VERSION-UNSUPPORTED
/// Contract: PlanDocumentVersion::name maps V1 to "v1", try_from_name admits "v1", and unrecognized spellings return ConfigurationRefusal carrying UnsupportedSchemaVersion with declared_version_byte_length without echoing untrusted text.
/// Arrange: PlanDocumentVersion::V1 and unrecognized candidate spellings ("", "V1", " v1", "v2_future").
/// Act: evaluate name() and try_from_name() across all cases.
/// Assert: V1 maps to "v1" and round-trips Ok(V1); every unrecognized spelling fails with UnsupportedSchemaVersion { declared_version_byte_length }, FixPlanDocumentAndRetry, and Display omitting raw text.
#[test]
fn plan_document_version_admits_v1_and_refuses_unknown_spellings() {
    // Arrange
    let rejected_cases = ["", "V1", " v1", "v2_future"];

    // Act
    let canonical = PlanDocumentVersion::V1.name();
    let admitted = PlanDocumentVersion::try_from_name(canonical);
    let refused_results: Vec<(&str, _)> = rejected_cases
        .into_iter()
        .map(|candidate| (candidate, PlanDocumentVersion::try_from_name(candidate)))
        .collect();

    // Assert
    assert_eq!(canonical, "v1");
    assert_eq!(admitted, Ok(PlanDocumentVersion::V1));
    for (candidate, result) in refused_results {
        let refusal = result.expect_err("unrecognized schema version must fail closed");
        assert_eq!(
            refusal,
            build_configuration_refusal(IntakeConfigurationRefusalParamsOverrides {
                detail: Some(ConfigurationRefusalDetail::UnsupportedSchemaVersion {
                    declared_version_byte_length: candidate.len(),
                }),
            })
        );
        assert_eq!(
            refusal.recovery_action(),
            OrchestratorRecoveryAction::FixPlanDocumentAndRetry
        );
        assert!(refusal.source().is_none());
        if !candidate.is_empty() {
            assert!(!refusal.to_string().contains(candidate));
        }
    }
} // plan_document_version_admits_v1_and_refuses_unknown_spellings

/// Covers: XA-01@v2, BRANCH-BYTE-CEILING-PRESET-PROJECTIONS, BRANCH-BYTE-CEILING-BELOW-MIN, BRANCH-BYTE-CEILING-EXCEEDS-MAX, BRANCH-BYTE-CEILING-VALID, BRANCH-BYTE-CEILING-PRESET-AND-ACCESSORS
/// Contract: PlanDocumentByteCeilingPreset maps presets to exact names and bounds, PlanDocumentByteCeiling::try_new rejects values below 64 or above 1_048_576 and admits 64..=1_048_576, and from_preset plus accessors yield exact compile-time ceilings.
/// Arrange: all three presets, below-min (0, 63), above-max (1_048_577), and in-range (64, 262_144, 1_048_576) byte ceilings.
/// Act: call name(), byte_ceiling(), from_preset(), try_new(), as_non_zero(), and as_usize().
/// Assert: every preset projection, valid construction, and out-of-bounds error variant matches exact expected values.
#[test]
fn byte_ceiling_presets_and_bounds_enforce_pre_parse_limits() {
    // Arrange
    let preset_expectations = [
        (
            PlanDocumentByteCeilingPreset::Minimum,
            "minimum",
            MIN_PLAN_DOCUMENT_BYTE_CEILING,
        ),
        (
            PlanDocumentByteCeilingPreset::Standard,
            "standard",
            DEFAULT_MAX_PLAN_DOCUMENT_BYTES,
        ),
        (
            PlanDocumentByteCeilingPreset::Maximum,
            "maximum",
            MAX_PLAN_DOCUMENT_BYTE_CEILING,
        ),
    ];

    let too_small_cases = [0_usize, MIN_PLAN_DOCUMENT_BYTE_CEILING.saturating_sub(1)];
    let too_large = MAX_PLAN_DOCUMENT_BYTE_CEILING.saturating_add(1);

    // Act
    let preset_outcomes: Vec<_> = preset_expectations
        .into_iter()
        .map(|(preset, expected_name, expected_bytes)| {
            let preset_params = build_plan_document_byte_ceiling_preset_params(
                PlanDocumentByteCeilingPresetParamsOverrides {
                    preset: Some(preset),
                },
            );
            let ceiling = PlanDocumentByteCeiling::from_preset(preset_params);
            let custom = PlanDocumentByteCeiling::try_new(build_plan_document_byte_ceiling_params(
                PlanDocumentByteCeilingParamsOverrides {
                    max_bytes: Some(expected_bytes),
                },
            ));
            (
                preset.name(),
                preset.byte_ceiling(),
                ceiling,
                custom,
                expected_name,
                expected_bytes,
            )
        })
        .collect();
    let below_min_outcomes: Vec<_> = too_small_cases
        .into_iter()
        .map(|too_small| {
            let params =
                build_plan_document_byte_ceiling_params(PlanDocumentByteCeilingParamsOverrides {
                    max_bytes: Some(too_small),
                });
            (too_small, PlanDocumentByteCeiling::try_new(params))
        })
        .collect();
    let above_max_outcome = PlanDocumentByteCeiling::try_new(
        build_plan_document_byte_ceiling_params(PlanDocumentByteCeilingParamsOverrides {
            max_bytes: Some(too_large),
        }),
    );
    let min_from_preset =
        PlanDocumentByteCeiling::from_preset(build_plan_document_byte_ceiling_preset_params(
            PlanDocumentByteCeilingPresetParamsOverrides {
                preset: Some(PlanDocumentByteCeilingPreset::Minimum),
            },
        ));

    // Assert
    for (actual_name, actual_bytes, ceiling, custom, expected_name, expected_bytes) in
        preset_outcomes
    {
        assert_eq!(actual_name, expected_name);
        assert_eq!(actual_bytes, expected_bytes);
        assert_eq!(ceiling.as_usize(), expected_bytes);
        assert_eq!(ceiling.as_non_zero().get(), expected_bytes);
        assert_eq!(custom, Ok(ceiling));
    }

    for (too_small, outcome) in below_min_outcomes {
        assert_eq!(
            outcome,
            Err(PlanIntakePrimitiveError::ByteCeilingBelowMinimum {
                actual_byte_ceiling: too_small,
                min_byte_ceiling: MIN_PLAN_DOCUMENT_BYTE_CEILING,
            })
        );
    }

    assert_eq!(
        above_max_outcome,
        Err(PlanIntakePrimitiveError::ByteCeilingExceedsMaximum {
            actual_byte_ceiling: too_large,
            max_byte_ceiling: MAX_PLAN_DOCUMENT_BYTE_CEILING,
        })
    );
    assert_eq!(min_from_preset.as_usize(), MIN_PLAN_DOCUMENT_BYTE_CEILING);
} // byte_ceiling_presets_and_bounds_enforce_pre_parse_limits

/// Covers: XA-01@v2, IC-05@v2, BRANCH-PLAN-NAME-EMPTY, BRANCH-PLAN-NAME-EXCEEDS-MAX, BRANCH-PLAN-NAME-INVALID-LEADING-BYTE, BRANCH-PLAN-NAME-INVALID-SUBSEQUENT-BYTE, BRANCH-PLAN-NAME-VALID-AND-ACCESSORS
/// Contract: PlanName::try_new rejects empty strings, >128-byte strings, non-lowercase-ASCII leading bytes, and invalid subsequent bytes at lowest offending index, while admitting valid bounded lowercase identifiers with matching as_str and Display.
/// Arrange: valid 128-byte and hyphenated plan names alongside empty, 129-byte, digit-leading, and uppercase-subsequent candidates.
/// Act: invoke PlanName::try_new on each candidate and inspect as_str() and Display on admitted values.
/// Assert: admitted values return exact as_str/Display and every invalid candidate returns its exact PlanIntakePrimitiveError variant.
#[test]
fn plan_name_validates_length_and_canonical_ascii_bytes() {
    // Arrange
    let max_valid = "a".repeat(MAX_PLAN_NAME_BYTE_LENGTH);
    let over_max = "a".repeat(MAX_PLAN_NAME_BYTE_LENGTH.saturating_add(1));
    let hyphen_valid = build_plan_name_constructor_params(PlanNameConstructorParamsOverrides {
        raw: Some("a0_b-9".to_owned()),
    });

    // Act
    let ok_max = PlanName::try_new(build_plan_name_constructor_params(
        PlanNameConstructorParamsOverrides {
            raw: Some(max_valid.clone()),
        },
    ));
    let ok_hyphen = PlanName::try_new(hyphen_valid);
    let err_empty = PlanName::try_new(build_plan_name_constructor_params(
        PlanNameConstructorParamsOverrides {
            raw: Some(String::new()),
        },
    ));
    let err_over = PlanName::try_new(build_plan_name_constructor_params(
        PlanNameConstructorParamsOverrides {
            raw: Some(over_max),
        },
    ));
    let err_leading = PlanName::try_new(build_plan_name_constructor_params(
        PlanNameConstructorParamsOverrides {
            raw: Some("9plan".to_owned()),
        },
    ));
    let err_subsequent = PlanName::try_new(build_plan_name_constructor_params(
        PlanNameConstructorParamsOverrides {
            raw: Some("plan_Bad!".to_owned()),
        },
    ));

    // Assert
    let ok_max = ok_max.expect("128-byte lowercase plan name must succeed");
    assert_eq!(ok_max.as_str(), max_valid);
    assert_eq!(ok_max.to_string(), max_valid);
    let ok_hyphen = ok_hyphen.expect("hyphenated lowercase plan name must succeed");
    assert_eq!(ok_hyphen.as_str(), "a0_b-9");
    assert_eq!(ok_hyphen.to_string(), "a0_b-9");
    assert_eq!(err_empty, Err(PlanIntakePrimitiveError::EmptyPlanName));
    assert_eq!(
        err_over,
        Err(PlanIntakePrimitiveError::PlanNameExceedsMaximum {
            actual_byte_length: MAX_PLAN_NAME_BYTE_LENGTH.saturating_add(1),
            max_byte_length: MAX_PLAN_NAME_BYTE_LENGTH,
        })
    );
    assert_eq!(
        err_leading,
        Err(PlanIntakePrimitiveError::InvalidPlanNameByte {
            byte_index: 0,
            byte: b'9',
        })
    );
    assert_eq!(
        err_subsequent,
        Err(PlanIntakePrimitiveError::InvalidPlanNameByte {
            byte_index: 5,
            byte: b'B',
        })
    );
} // plan_name_validates_length_and_canonical_ascii_bytes

/// Covers: XA-01@v2, IC-05@v2, BRANCH-PARAM-KEY-EMPTY, BRANCH-PARAM-KEY-EXCEEDS-MAX, BRANCH-PARAM-KEY-INVALID-LEADING-BYTE, BRANCH-PARAM-KEY-INVALID-SUBSEQUENT-BYTE, BRANCH-PARAM-KEY-VALID-AND-ACCESSORS
/// Contract: StageParameterKey::try_new enforces non-empty <=128-byte snake-case ASCII ([a-z][a-z0-9_]*) rejecting hyphens and uppercase at lowest offending index, while admitted keys expose matching as_str and Display.
/// Arrange: valid 128-byte and snake-case keys alongside empty, 129-byte, underscore-leading, and hyphen-containing candidates.
/// Act: invoke StageParameterKey::try_new on each candidate and inspect as_str() and Display.
/// Assert: valid keys succeed with matching as_str/Display and invalid candidates return exact PlanIntakePrimitiveError variants.
#[test]
fn stage_parameter_key_validates_canonical_snake_case_bounds() {
    // Arrange
    let max_valid = "k".repeat(MAX_STAGE_PARAMETER_KEY_BYTE_LENGTH);
    let over_max = "k".repeat(MAX_STAGE_PARAMETER_KEY_BYTE_LENGTH.saturating_add(1));
    let snake_valid =
        build_stage_parameter_key_constructor_params(StageParameterKeyConstructorParamsOverrides {
            raw: Some("max_retry_count_1".to_owned()),
        });

    // Act
    let ok_max = StageParameterKey::try_new(build_stage_parameter_key_constructor_params(
        StageParameterKeyConstructorParamsOverrides {
            raw: Some(max_valid.clone()),
        },
    ));
    let ok_snake = StageParameterKey::try_new(snake_valid);
    let err_empty = StageParameterKey::try_new(build_stage_parameter_key_constructor_params(
        StageParameterKeyConstructorParamsOverrides {
            raw: Some(String::new()),
        },
    ));
    let err_over = StageParameterKey::try_new(build_stage_parameter_key_constructor_params(
        StageParameterKeyConstructorParamsOverrides {
            raw: Some(over_max),
        },
    ));
    let err_leading = StageParameterKey::try_new(build_stage_parameter_key_constructor_params(
        StageParameterKeyConstructorParamsOverrides {
            raw: Some("_key".to_owned()),
        },
    ));
    let err_hyphen = StageParameterKey::try_new(build_stage_parameter_key_constructor_params(
        StageParameterKeyConstructorParamsOverrides {
            raw: Some("bad-key".to_owned()),
        },
    ));

    // Assert
    let ok_max = ok_max.expect("128-byte snake-case key must succeed");
    assert_eq!(ok_max.as_str(), max_valid);
    assert_eq!(ok_max.to_string(), max_valid);
    let ok_snake = ok_snake.expect("snake-case key must succeed");
    assert_eq!(ok_snake.as_str(), "max_retry_count_1");
    assert_eq!(ok_snake.to_string(), "max_retry_count_1");
    assert_eq!(err_empty, Err(PlanIntakePrimitiveError::EmptyParameterKey));
    assert_eq!(
        err_over,
        Err(PlanIntakePrimitiveError::ParameterKeyExceedsMaximum {
            actual_byte_length: MAX_STAGE_PARAMETER_KEY_BYTE_LENGTH.saturating_add(1),
            max_byte_length: MAX_STAGE_PARAMETER_KEY_BYTE_LENGTH,
        })
    );
    assert_eq!(
        err_leading,
        Err(PlanIntakePrimitiveError::InvalidParameterKeyByte {
            byte_index: 0,
            byte: b'_',
        })
    );
    assert_eq!(
        err_hyphen,
        Err(PlanIntakePrimitiveError::InvalidParameterKeyByte {
            byte_index: 3,
            byte: b'-',
        })
    );
} // stage_parameter_key_validates_canonical_snake_case_bounds

/// Covers: XA-01@v2, BRANCH-PLAN-TEXT-EXCEEDS-MAX, BRANCH-PLAN-TEXT-CONTROL-BYTE, BRANCH-PLAN-TEXT-VALID-AND-ACCESSORS
/// Contract: BoundedPlanText::try_new admits empty and <=256-byte control-byte-free UTF-8 text with matching as_str and Display, and refuses >256-byte text or ASCII control bytes (< 0x20 or 0x7F) at lowest offending index.
/// Arrange: empty string, 256-byte printable UTF-8 text, 257-byte text, newline-containing text, and DEL (0x7F)-containing text.
/// Act: invoke BoundedPlanText::try_new across all candidates and read as_str() and Display.
/// Assert: empty and 256-byte printable text succeed; oversized and control-byte texts return exact PlanIntakePrimitiveError variants.
#[test]
fn bounded_plan_text_validates_length_and_forbids_control_bytes() {
    // Arrange
    let empty_params =
        build_bounded_plan_text_constructor_params(BoundedPlanTextConstructorParamsOverrides {
            raw: Some(String::new()),
        });
    let max_valid = "x".repeat(MAX_STAGE_PARAMETER_STRING_BYTE_LENGTH);
    let over_max = "x".repeat(MAX_STAGE_PARAMETER_STRING_BYTE_LENGTH.saturating_add(1));

    // Act
    let ok_empty = BoundedPlanText::try_new(empty_params);
    let ok_max = BoundedPlanText::try_new(build_bounded_plan_text_constructor_params(
        BoundedPlanTextConstructorParamsOverrides {
            raw: Some(max_valid.clone()),
        },
    ));
    let err_over = BoundedPlanText::try_new(build_bounded_plan_text_constructor_params(
        BoundedPlanTextConstructorParamsOverrides {
            raw: Some(over_max),
        },
    ));
    let err_newline = BoundedPlanText::try_new(build_bounded_plan_text_constructor_params(
        BoundedPlanTextConstructorParamsOverrides {
            raw: Some("ab\ncd".to_owned()),
        },
    ));
    let err_del = BoundedPlanText::try_new(build_bounded_plan_text_constructor_params(
        BoundedPlanTextConstructorParamsOverrides {
            raw: Some("abc\x7F".to_owned()),
        },
    ));

    // Assert
    let ok_empty = ok_empty.expect("empty BoundedPlanText is admitted");
    assert_eq!(ok_empty.as_str(), "");
    assert_eq!(ok_empty.to_string(), "");
    let ok_max = ok_max.expect("256-byte printable BoundedPlanText is admitted");
    assert_eq!(ok_max.as_str(), max_valid);
    assert_eq!(ok_max.to_string(), max_valid);
    assert_eq!(
        err_over,
        Err(PlanIntakePrimitiveError::PlanTextExceedsMaximum {
            actual_byte_length: MAX_STAGE_PARAMETER_STRING_BYTE_LENGTH.saturating_add(1),
            max_byte_length: MAX_STAGE_PARAMETER_STRING_BYTE_LENGTH,
        })
    );
    assert_eq!(
        err_newline,
        Err(PlanIntakePrimitiveError::InvalidPlanTextControlByte {
            byte_index: 2,
            byte: b'\n',
        })
    );
    assert_eq!(
        err_del,
        Err(PlanIntakePrimitiveError::InvalidPlanTextControlByte {
            byte_index: 3,
            byte: 0x7F,
        })
    );
} // bounded_plan_text_validates_length_and_forbids_control_bytes

/// Covers: XA-01@v2, BRANCH-PRIMITIVE-ERROR-DISPLAY
/// Contract: every PlanIntakePrimitiveError variant implements Display and std::error::Error with secret-free diagnostics citing numeric lengths, ceilings, indices, or byte values.
/// Arrange: one instance of all 10 closed PlanIntakePrimitiveError variants.
/// Act: format each variant via Display and inspect source().
/// Assert: every formatted message is non-empty, cites its numeric fields, and reports source() == None.
#[test]
fn primitive_error_display_formats_all_variants_without_secrets() {
    // Arrange
    let cases = [
        (
            PlanIntakePrimitiveError::ByteCeilingBelowMinimum {
                actual_byte_ceiling: 32,
                min_byte_ceiling: 64,
            },
            &["32", "64"][..],
        ),
        (
            PlanIntakePrimitiveError::ByteCeilingExceedsMaximum {
                actual_byte_ceiling: 2_000_000,
                max_byte_ceiling: 1_048_576,
            },
            &["2000000", "1048576"][..],
        ),
        (PlanIntakePrimitiveError::EmptyPlanName, &["plan"][..]),
        (
            PlanIntakePrimitiveError::PlanNameExceedsMaximum {
                actual_byte_length: 129,
                max_byte_length: 128,
            },
            &["129", "128"][..],
        ),
        (
            PlanIntakePrimitiveError::InvalidPlanNameByte {
                byte_index: 4,
                byte: 0x41,
            },
            &["4", "0x41"][..],
        ),
        (
            PlanIntakePrimitiveError::EmptyParameterKey,
            &["parameter"][..],
        ),
        (
            PlanIntakePrimitiveError::ParameterKeyExceedsMaximum {
                actual_byte_length: 130,
                max_byte_length: 128,
            },
            &["130", "128"][..],
        ),
        (
            PlanIntakePrimitiveError::InvalidParameterKeyByte {
                byte_index: 2,
                byte: 0x2D,
            },
            &["2", "0x2d"][..],
        ),
        (
            PlanIntakePrimitiveError::PlanTextExceedsMaximum {
                actual_byte_length: 300,
                max_byte_length: 256,
            },
            &["300", "256"][..],
        ),
        (
            PlanIntakePrimitiveError::InvalidPlanTextControlByte {
                byte_index: 7,
                byte: 0x0A,
            },
            &["7", "0x0a"][..],
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(err, expected_tokens)| (err.to_string(), err.source().is_none(), expected_tokens))
        .collect();

    // Assert
    for (rendered, source_is_none, expected_tokens) in outcomes {
        assert!(!rendered.is_empty());
        assert!(source_is_none);
        let lowered = rendered.to_ascii_lowercase();
        for token in expected_tokens {
            assert!(
                lowered.contains(&token.to_ascii_lowercase()),
                "expected '{token}' inside '{rendered}'"
            );
        }
    }
} // primitive_error_display_formats_all_variants_without_secrets
