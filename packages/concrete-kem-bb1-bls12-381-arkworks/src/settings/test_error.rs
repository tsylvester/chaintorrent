//! Unit tests proving `CR-08` refusal, secret-free diagnostic, persisted malformed-corpus replay, and deterministic seeded shrinking property contracts for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use kem_port::declaration::KemIdentifier;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use super::{
    Bb1Bls12_381ArkworksSettings, Bb1Bls12_381ArkworksSettingsAdmissionDepsOverrides,
    Bb1Bls12_381ArkworksSettingsAdmissionParamsOverrides, Bb1Bls12_381ArkworksSettingsCorruptions,
    Bb1Bls12_381ArkworksSettingsError, NonObjectJsonValueKind,
    admit_bb1_bls12_381_arkworks_settings, build_bb1_bls12_381_arkworks_settings_admission_deps,
    build_bb1_bls12_381_arkworks_settings_admission_params,
    invalidate_bb1_bls12_381_arkworks_settings, malformed_bb1_bls12_381_arkworks_settings_corpus,
    malformed_bb1_bls12_381_arkworks_settings_strategy,
};

/// Covers: CR-08, BRANCH-REFUSE-NON-OBJECT-DOCUMENT, BRANCH-SETTINGS-ERROR-MEMBER
/// Contract: admit_bb1_bls12_381_arkworks_settings refuses every non-object JSON value kind (Null, Bool, Number, String, Array) with NonObjectDocument bound to KemIdentifier::Bb1Bls12_381Arkworks without retaining or formatting raw JSON values.
/// Arrange: built deps, built params, and a table of invalidated non-object documents for all five NonObjectJsonValueKind variants including a sentinel secret string.
/// Act: invoke admit_bb1_bls12_381_arkworks_settings on every row in the non-object table.
/// Assert: every row returns the exact expected NonObjectDocument refusal, reports KemIdentifier::Bb1Bls12_381Arkworks from member(), returns None from Error::source(), renders actual_kind.name() in Display, and omits raw sentinel values from Display and Debug.
#[test]
fn admit_settings_refuses_all_five_non_object_json_kinds_without_leaking_values() {
    // Arrange
    let deps = build_bb1_bls12_381_arkworks_settings_admission_deps(
        Bb1Bls12_381ArkworksSettingsAdmissionDepsOverrides::default(),
    );
    let params = build_bb1_bls12_381_arkworks_settings_admission_params(
        Bb1Bls12_381ArkworksSettingsAdmissionParamsOverrides::default(),
    );
    let sentinel = "SENTINEL_RAW_NON_OBJECT_SECRET";
    let cases = [
        (
            "BRANCH-REFUSE-NON-OBJECT-DOCUMENT::null",
            invalidate_bb1_bls12_381_arkworks_settings(Bb1Bls12_381ArkworksSettingsCorruptions {
                replacement_document: Some(serde_json::Value::Null),
                ..Default::default()
            }),
            NonObjectJsonValueKind::Null,
        ),
        (
            "BRANCH-REFUSE-NON-OBJECT-DOCUMENT::bool",
            invalidate_bb1_bls12_381_arkworks_settings(Bb1Bls12_381ArkworksSettingsCorruptions {
                replacement_document: Some(serde_json::Value::Bool(true)),
                ..Default::default()
            }),
            NonObjectJsonValueKind::Bool,
        ),
        (
            "BRANCH-REFUSE-NON-OBJECT-DOCUMENT::number",
            invalidate_bb1_bls12_381_arkworks_settings(Bb1Bls12_381ArkworksSettingsCorruptions {
                replacement_document: Some(serde_json::Value::Number(serde_json::Number::from(
                    42_u64,
                ))),
                ..Default::default()
            }),
            NonObjectJsonValueKind::Number,
        ),
        (
            "BRANCH-REFUSE-NON-OBJECT-DOCUMENT::string",
            invalidate_bb1_bls12_381_arkworks_settings(Bb1Bls12_381ArkworksSettingsCorruptions {
                replacement_document: Some(serde_json::Value::String(String::from(sentinel))),
                ..Default::default()
            }),
            NonObjectJsonValueKind::String,
        ),
        (
            "BRANCH-REFUSE-NON-OBJECT-DOCUMENT::array",
            invalidate_bb1_bls12_381_arkworks_settings(Bb1Bls12_381ArkworksSettingsCorruptions {
                replacement_document: Some(serde_json::Value::Array(vec![
                    serde_json::Value::String(String::from(sentinel)),
                ])),
                ..Default::default()
            }),
            NonObjectJsonValueKind::Array,
        ),
    ];

    // Act
    let results: Vec<(
        &str,
        Result<Bb1Bls12_381ArkworksSettings, Bb1Bls12_381ArkworksSettingsError>,
        NonObjectJsonValueKind,
    )> = cases
        .into_iter()
        .map(|(case_name, document, expected_kind)| {
            let outcome = admit_bb1_bls12_381_arkworks_settings(&deps, params, document);
            (case_name, outcome, expected_kind)
        })
        .collect();

    // Assert
    for (case_name, outcome, expected_kind) in results {
        let expected_error = Bb1Bls12_381ArkworksSettingsError::NonObjectDocument {
            member: KemIdentifier::Bb1Bls12_381Arkworks,
            actual_kind: expected_kind,
        };
        assert_eq!(outcome, Err(expected_error.clone()), "case {case_name}");
        if let Err(actual_error) = outcome {
            let rendered_display = actual_error.to_string();
            let rendered_debug = format!("{actual_error:?}");
            assert_eq!(
                actual_error.member(),
                KemIdentifier::Bb1Bls12_381Arkworks,
                "case {case_name}"
            );
            assert!(actual_error.source().is_none(), "case {case_name}");
            assert!(
                rendered_display.contains(expected_kind.name()),
                "case {case_name}: display missing kind"
            );
            assert!(
                !rendered_display.contains(sentinel) && !rendered_debug.contains(sentinel),
                "case {case_name}: sentinel leaked into diagnostics"
            );
        }
    }
} // admit_settings_refuses_all_five_non_object_json_kinds_without_leaking_values

/// Covers: CR-08, BRANCH-REFUSE-EXTRA-KEYS, BRANCH-SETTINGS-ERROR-MEMBER
/// Contract: admit_bb1_bls12_381_arkworks_settings refuses any non-empty JSON object (single-key, multi-key, empty-key, Unicode-key, and nested-value) with UnexpectedKeys holding only sorted distinct key names and discarding all values without leaking sentinel secrets into Display or Debug.
/// Arrange: built deps, built params, and a table of invalidated non-empty JSON objects carrying sentinel secret values across single-key, multi-key, empty-key, Unicode-key, and nested-value shapes.
/// Act: invoke admit_bb1_bls12_381_arkworks_settings on every row in the extra-keys table.
/// Assert: every row returns UnexpectedKeys with KemIdentifier::Bb1Bls12_381Arkworks and the exact sorted BTreeSet of keys, reports member() == Bb1Bls12_381Arkworks and source() == None, and never leaks sentinel secret values into Display or Debug.
#[test]
fn admit_settings_refuses_extra_keys_sorted_and_secret_free() {
    // Arrange
    let deps = build_bb1_bls12_381_arkworks_settings_admission_deps(
        Bb1Bls12_381ArkworksSettingsAdmissionDepsOverrides::default(),
    );
    let params = build_bb1_bls12_381_arkworks_settings_admission_params(
        Bb1Bls12_381ArkworksSettingsAdmissionParamsOverrides::default(),
    );
    let sentinel = "SENTINEL_UNEXPECTED_KEY_SECRET_MATERIAL";
    let mut nested_inner = serde_json::Map::new();
    nested_inner.insert(
        String::from("deep_secret"),
        serde_json::Value::String(String::from(sentinel)),
    );
    let cases = [
        (
            "BRANCH-REFUSE-EXTRA-KEYS::default_invalidator",
            invalidate_bb1_bls12_381_arkworks_settings(
                Bb1Bls12_381ArkworksSettingsCorruptions::default(),
            ),
            BTreeSet::from([String::from("unexpected_setting")]),
        ),
        (
            "BRANCH-REFUSE-EXTRA-KEYS::single_key",
            invalidate_bb1_bls12_381_arkworks_settings(Bb1Bls12_381ArkworksSettingsCorruptions {
                unexpected_entries: Some(BTreeMap::from([(
                    String::from("curve"),
                    serde_json::Value::String(String::from(sentinel)),
                )])),
                ..Default::default()
            }),
            BTreeSet::from([String::from("curve")]),
        ),
        (
            "BRANCH-REFUSE-EXTRA-KEYS::multi_key",
            invalidate_bb1_bls12_381_arkworks_settings(Bb1Bls12_381ArkworksSettingsCorruptions {
                unexpected_entries: Some(BTreeMap::from([
                    (
                        String::from("zeta"),
                        serde_json::Value::String(String::from(sentinel)),
                    ),
                    (String::from("alpha"), serde_json::Value::Bool(false)),
                    (
                        String::from("mu"),
                        serde_json::Value::Number(serde_json::Number::from(9_u64)),
                    ),
                ])),
                ..Default::default()
            }),
            BTreeSet::from([
                String::from("alpha"),
                String::from("mu"),
                String::from("zeta"),
            ]),
        ),
        (
            "BRANCH-REFUSE-EXTRA-KEYS::empty_key",
            invalidate_bb1_bls12_381_arkworks_settings(Bb1Bls12_381ArkworksSettingsCorruptions {
                unexpected_entries: Some(BTreeMap::from([(
                    String::new(),
                    serde_json::Value::String(String::from(sentinel)),
                )])),
                ..Default::default()
            }),
            BTreeSet::from([String::new()]),
        ),
        (
            "BRANCH-REFUSE-EXTRA-KEYS::unicode_key",
            invalidate_bb1_bls12_381_arkworks_settings(Bb1Bls12_381ArkworksSettingsCorruptions {
                unexpected_entries: Some(BTreeMap::from([
                    (
                        String::from("cl\u{00e9}_\u{1f511}"),
                        serde_json::Value::String(String::from(sentinel)),
                    ),
                    (
                        String::from("\u{03b1}\u{03b2}\u{03b3}"),
                        serde_json::Value::Null,
                    ),
                ])),
                ..Default::default()
            }),
            BTreeSet::from([
                String::from("cl\u{00e9}_\u{1f511}"),
                String::from("\u{03b1}\u{03b2}\u{03b3}"),
            ]),
        ),
        (
            "BRANCH-REFUSE-EXTRA-KEYS::nested_value",
            invalidate_bb1_bls12_381_arkworks_settings(Bb1Bls12_381ArkworksSettingsCorruptions {
                unexpected_entries: Some(BTreeMap::from([(
                    String::from("nested"),
                    serde_json::Value::Object(nested_inner),
                )])),
                ..Default::default()
            }),
            BTreeSet::from([String::from("nested")]),
        ),
    ];

    // Act
    let results: Vec<(
        &str,
        Result<Bb1Bls12_381ArkworksSettings, Bb1Bls12_381ArkworksSettingsError>,
        BTreeSet<String>,
    )> = cases
        .into_iter()
        .map(|(case_name, document, expected_keys)| {
            let outcome = admit_bb1_bls12_381_arkworks_settings(&deps, params, document);
            (case_name, outcome, expected_keys)
        })
        .collect();

    // Assert
    for (case_name, outcome, expected_keys) in results {
        let expected_error = Bb1Bls12_381ArkworksSettingsError::UnexpectedKeys {
            member: KemIdentifier::Bb1Bls12_381Arkworks,
            unexpected_keys: expected_keys,
        };
        assert_eq!(outcome, Err(expected_error), "case {case_name}");
        if let Err(actual_error) = outcome {
            let rendered_display = actual_error.to_string();
            let rendered_debug = format!("{actual_error:?}");
            assert_eq!(
                actual_error.member(),
                KemIdentifier::Bb1Bls12_381Arkworks,
                "case {case_name}"
            );
            assert!(actual_error.source().is_none(), "case {case_name}");
            assert!(
                !rendered_display.contains(sentinel) && !rendered_debug.contains(sentinel),
                "case {case_name}: sentinel leaked into diagnostics"
            );
        }
    }
} // admit_settings_refuses_extra_keys_sorted_and_secret_free

fn expected_refusal_for_malformed_document(
    document: &serde_json::Value,
) -> Option<Bb1Bls12_381ArkworksSettingsError> {
    match document {
        serde_json::Value::Null => Some(Bb1Bls12_381ArkworksSettingsError::NonObjectDocument {
            member: KemIdentifier::Bb1Bls12_381Arkworks,
            actual_kind: NonObjectJsonValueKind::Null,
        }),
        serde_json::Value::Bool(_) => Some(Bb1Bls12_381ArkworksSettingsError::NonObjectDocument {
            member: KemIdentifier::Bb1Bls12_381Arkworks,
            actual_kind: NonObjectJsonValueKind::Bool,
        }),
        serde_json::Value::Number(_) => {
            Some(Bb1Bls12_381ArkworksSettingsError::NonObjectDocument {
                member: KemIdentifier::Bb1Bls12_381Arkworks,
                actual_kind: NonObjectJsonValueKind::Number,
            })
        }
        serde_json::Value::String(_) => {
            Some(Bb1Bls12_381ArkworksSettingsError::NonObjectDocument {
                member: KemIdentifier::Bb1Bls12_381Arkworks,
                actual_kind: NonObjectJsonValueKind::String,
            })
        }
        serde_json::Value::Array(_) => Some(Bb1Bls12_381ArkworksSettingsError::NonObjectDocument {
            member: KemIdentifier::Bb1Bls12_381Arkworks,
            actual_kind: NonObjectJsonValueKind::Array,
        }),
        serde_json::Value::Object(entries) if entries.is_empty() => None,
        serde_json::Value::Object(entries) => {
            let unexpected_keys: BTreeSet<String> = entries.keys().cloned().collect();
            Some(Bb1Bls12_381ArkworksSettingsError::UnexpectedKeys {
                member: KemIdentifier::Bb1Bls12_381Arkworks,
                unexpected_keys,
            })
        }
    }
}

/// Covers: CR-08, BRANCH-REFUSE-NON-OBJECT-DOCUMENT, BRANCH-REFUSE-EXTRA-KEYS, BRANCH-SETTINGS-ERROR-MEMBER
/// Contract: persisted malformed_bb1_bls12_381_arkworks_settings_corpus covers all five NonObjectJsonValueKind variants plus single-key, multi-key, empty-key, Unicode-key, and nested-value JSON objects, and admit_bb1_bls12_381_arkworks_settings refuses every sample with the exact typed secret-free error.
/// Arrange: built deps, built params, and the persisted malformed_bb1_bls12_381_arkworks_settings_corpus.
/// Act: replay every corpus entry through admit_bb1_bls12_381_arkworks_settings and track which non-object kinds and object shapes appeared.
/// Assert: every corpus sample fails with the exact expected refusal, reports member() == Bb1Bls12_381Arkworks and source() == None, never leaks SENTINEL_ values into Display or Debug, and all five non-object kinds plus all five object shapes were exercised.
#[test]
fn persisted_malformed_settings_corpus_replays_all_kinds_and_object_shapes() {
    // Arrange
    let deps = build_bb1_bls12_381_arkworks_settings_admission_deps(
        Bb1Bls12_381ArkworksSettingsAdmissionDepsOverrides::default(),
    );
    let params = build_bb1_bls12_381_arkworks_settings_admission_params(
        Bb1Bls12_381ArkworksSettingsAdmissionParamsOverrides::default(),
    );
    let corpus = malformed_bb1_bls12_381_arkworks_settings_corpus();
    let mut seen_non_object_kinds = BTreeSet::new();
    let mut saw_single_key = false;
    let mut saw_multi_key = false;
    let mut saw_empty_key = false;
    let mut saw_unicode_key = false;
    let mut saw_nested_value = false;

    // Act
    let mut outcomes = Vec::with_capacity(corpus.len());
    for sample in corpus {
        if let serde_json::Value::Object(entries) = &sample {
            if entries.len() == 1 {
                saw_single_key = true;
            }
            if entries.len() > 1 {
                saw_multi_key = true;
            }
            if entries.contains_key("") {
                saw_empty_key = true;
            }
            if entries.keys().any(|key| !key.is_ascii()) {
                saw_unicode_key = true;
            }
            if entries
                .values()
                .any(|value| matches!(value, serde_json::Value::Object(_)))
            {
                saw_nested_value = true;
            }
        }
        let expected = expected_refusal_for_malformed_document(&sample);
        let actual = admit_bb1_bls12_381_arkworks_settings(&deps, params, sample);
        outcomes.push((expected, actual));
    }

    // Assert
    for (index, (expected, actual)) in outcomes.into_iter().enumerate() {
        let Some(expected_error) = expected else {
            assert!(
                expected.is_some(),
                "corpus sample {index} must not be an empty JSON object"
            );
            continue;
        };
        assert_eq!(actual, Err(expected_error), "corpus sample {index}");
        if let Err(actual_error) = actual {
            assert_eq!(
                actual_error.member(),
                KemIdentifier::Bb1Bls12_381Arkworks,
                "corpus sample {index}"
            );
            assert!(actual_error.source().is_none(), "corpus sample {index}");
            let rendered_display = actual_error.to_string();
            let rendered_debug = format!("{actual_error:?}");
            assert!(
                !rendered_display.contains("SENTINEL_") && !rendered_debug.contains("SENTINEL_"),
                "corpus sample {index}: sentinel leaked into diagnostics"
            );
            match actual_error {
                Bb1Bls12_381ArkworksSettingsError::NonObjectDocument { actual_kind, .. } => {
                    seen_non_object_kinds.insert(actual_kind);
                }
                Bb1Bls12_381ArkworksSettingsError::UnexpectedKeys {
                    unexpected_keys, ..
                } => {
                    assert!(!unexpected_keys.is_empty(), "corpus sample {index}");
                }
            }
        }
    }
    assert_eq!(
        seen_non_object_kinds,
        NonObjectJsonValueKind::ALL.into_iter().collect()
    );
    assert!(saw_single_key);
    assert!(saw_multi_key);
    assert!(saw_empty_key);
    assert!(saw_unicode_key);
    assert!(saw_nested_value);
} // persisted_malformed_settings_corpus_replays_all_kinds_and_object_shapes

/// Covers: CR-08, BRANCH-REFUSE-NON-OBJECT-DOCUMENT, BRANCH-REFUSE-EXTRA-KEYS, BRANCH-SETTINGS-ERROR-MEMBER
/// Contract: deterministic seeded malformed_bb1_bls12_381_arkworks_settings_strategy generates bounded malformed documents that admit_bb1_bls12_381_arkworks_settings refuses across every generated sample and supports shrinking via ValueTree.
/// Arrange: built deps, built params, fixed ChaCha seed [0xBB; 32], bounded 64-case TestRunner with failure_persistence disabled, and malformed_bb1_bls12_381_arkworks_settings_strategy.
/// Act: draw 64 deterministic samples plus one shrunk sample from malformed_bb1_bls12_381_arkworks_settings_strategy and evaluate each through admit_bb1_bls12_381_arkworks_settings.
/// Assert: all 64 samples generate without failure (yielding at least 64 evaluated samples), and every generated and shrunk sample fails with the exact expected Bb1Bls12_381ArkworksSettingsError and reports member() == KemIdentifier::Bb1Bls12_381Arkworks and source() == None.
#[test]
fn seeded_malformed_settings_strategy_and_shrinking_always_refuse() {
    // Arrange
    let deps = build_bb1_bls12_381_arkworks_settings_admission_deps(
        Bb1Bls12_381ArkworksSettingsAdmissionDepsOverrides::default(),
    );
    let params = build_bb1_bls12_381_arkworks_settings_admission_params(
        Bb1Bls12_381ArkworksSettingsAdmissionParamsOverrides::default(),
    );
    let strategy = malformed_bb1_bls12_381_arkworks_settings_strategy();
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 64,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0xBB_u8; 32]),
    );

    // Act
    let mut generation_failures = Vec::new();
    let mut sampled_outcomes = Vec::with_capacity(64);
    for case_index in 0..64_usize {
        match strategy.new_tree(&mut runner) {
            Ok(mut tree) => {
                let sample = tree.current();
                let expected = expected_refusal_for_malformed_document(&sample);
                let actual = admit_bb1_bls12_381_arkworks_settings(&deps, params, sample);
                sampled_outcomes.push((case_index, expected, actual));
                if tree.simplify() {
                    let shrunk = tree.current();
                    let shrunk_expected = expected_refusal_for_malformed_document(&shrunk);
                    let shrunk_actual =
                        admit_bb1_bls12_381_arkworks_settings(&deps, params, shrunk);
                    sampled_outcomes.push((case_index, shrunk_expected, shrunk_actual));
                }
            }
            Err(reason) => generation_failures.push((case_index, reason)),
        }
    }

    // Assert
    assert!(
        generation_failures.is_empty(),
        "strategy failed to generate samples: {generation_failures:?}"
    );
    assert!(sampled_outcomes.len() >= 64);
    for (case_index, expected, actual) in sampled_outcomes {
        let Some(expected_error) = expected else {
            assert!(
                expected.is_some(),
                "generated sample {case_index} must not be an empty JSON object"
            );
            continue;
        };
        assert_eq!(actual, Err(expected_error), "generated sample {case_index}");
        if let Err(actual_error) = actual {
            assert_eq!(
                actual_error.member(),
                KemIdentifier::Bb1Bls12_381Arkworks,
                "generated sample {case_index}"
            );
            assert!(
                actual_error.source().is_none(),
                "generated sample {case_index}"
            );
        }
    }
} // seeded_malformed_settings_strategy_and_shrinking_always_refuse
