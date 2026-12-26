//! Unit and property-based tests for deterministic `RFC 6979` `ECDSA P-256` zero-setting
//! configuration admission (`CR-03`, `LC08`).

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::error::Error;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use signature_port::declaration::SignatureIdentifier;

use crate::settings::{
    AdmitP256SettingsDepsOverrides, AdmitP256SettingsFn, AdmitP256SettingsParamsOverrides,
    AdmitP256SettingsPayloadOverrides, P256_SETTINGS_FUZZ_REGRESSION_CORPUS, P256NonObjectJsonKind,
    P256SettingsError, P256SettingsFuzzRegressionCaseOverrides, P256SettingsOverrides,
    admit_p256_settings, arb_malformed_p256_settings, build_admit_p256_settings_deps,
    build_admit_p256_settings_params, build_admit_p256_settings_payload, build_p256_settings,
    build_p256_settings_fuzz_regression_case, mock_admit_p256_settings,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-03@v2, LC08, BRANCH-ADMIT-EMPTY-OBJECT, BRANCH-MEMBER-IDENTIFIER-P256
/// Contract: when payload is an empty JSON object {}, admit_p256_settings admits P256Settings bound to SignatureIdentifier::P256, and mock_admit_p256_settings matches AdmitP256SettingsFn returning the same admitted value.
/// Arrange: built AdmitP256SettingsDeps, AdmitP256SettingsParams, AdmitP256SettingsFn bindings for admit_p256_settings and mock_admit_p256_settings, and an empty JSON object {}.
/// Act: invoke admit_p256_settings and mock_admit_p256_settings through AdmitP256SettingsFn and read member_identifier().
/// Assert: both return Ok(build_p256_settings(Default::default())) and member_identifier() equals SignatureIdentifier::P256 ("p256").
#[test]
fn admit_p256_settings_admits_empty_json_object() {
    // Arrange
    let deps = build_admit_p256_settings_deps(AdmitP256SettingsDepsOverrides::default());
    let params = build_admit_p256_settings_params(AdmitP256SettingsParamsOverrides::default());
    let payload = serde_json::Value::Object(serde_json::Map::new());
    let admit_fn: AdmitP256SettingsFn = admit_p256_settings;
    let mock_fn: AdmitP256SettingsFn = mock_admit_p256_settings;

    // Act
    let outcome = admit_fn(&deps, params, payload);
    let mock_outcome = mock_fn(&deps, params, serde_json::Value::Null);
    let built = build_p256_settings(P256SettingsOverrides::default());
    let member = built.member_identifier();

    // Assert
    assert_eq!(outcome, Ok(built));
    assert_eq!(mock_outcome, Ok(built));
    assert_eq!(member, SignatureIdentifier::P256);
    assert_eq!(member.name(), "p256");
} // admit_p256_settings_admits_empty_json_object

/// Covers: CR-03@v2, LC08, BRANCH-REFUSE-NON-OBJECT, BRANCH-MEMBER-IDENTIFIER-P256
/// Contract: when payload is Null, Bool, Number, String, or Array, admit_p256_settings fails closed with ExpectedEmptyObject carrying the exact P256NonObjectJsonKind while discarding raw JSON values.
/// Arrange: five-row case table spanning Null, Bool(false), Number(256), String("SENSITIVE_P256_RAW_SECRET"), and Array(["SENSITIVE_P256_RAW_SECRET"]) with built deps and params.
/// Act: invoke admit_p256_settings across each non-object JSON payload and inspect member_identifier(), source(), Display, and Debug.
/// Assert: P256SettingsError satisfies Send + Sync + 'static, each case returns Err(ExpectedEmptyObject { actual_kind }), member_identifier() equals SignatureIdentifier::P256, source() is None, Display includes "p256" and actual_kind.name(), and neither Display nor Debug contains "SENSITIVE_P256_RAW_SECRET".
#[test]
fn admit_p256_settings_refuses_every_non_object_json_kind_without_leaking_values() {
    // Arrange
    assert_send_sync_static::<P256SettingsError>();
    let deps = build_admit_p256_settings_deps(AdmitP256SettingsDepsOverrides::default());
    let params = build_admit_p256_settings_params(AdmitP256SettingsParamsOverrides::default());
    let cases = [
        (
            "null_document_BRANCH-REFUSE-NON-OBJECT",
            serde_json::Value::Null,
            P256NonObjectJsonKind::Null,
        ),
        (
            "bool_document_BRANCH-REFUSE-NON-OBJECT",
            serde_json::Value::Bool(false),
            P256NonObjectJsonKind::Bool,
        ),
        (
            "number_document_BRANCH-REFUSE-NON-OBJECT",
            serde_json::json!(256),
            P256NonObjectJsonKind::Number,
        ),
        (
            "string_document_BRANCH-REFUSE-NON-OBJECT",
            serde_json::Value::String(String::from("SENSITIVE_P256_RAW_SECRET")),
            P256NonObjectJsonKind::String,
        ),
        (
            "array_document_BRANCH-REFUSE-NON-OBJECT",
            serde_json::json!(["SENSITIVE_P256_RAW_SECRET"]),
            P256NonObjectJsonKind::Array,
        ),
    ];

    for (case_name, payload, expected_kind) in cases {
        // Act
        let outcome = admit_p256_settings(&deps, params, payload);
        let expected_error = P256SettingsError::ExpectedEmptyObject {
            actual_kind: expected_kind,
        };
        let member = expected_error.member_identifier();
        let display_rendered = expected_error.to_string();
        let debug_rendered = format!("{expected_error:?}");

        // Assert
        assert_eq!(outcome, Err(expected_error.clone()), "{case_name}");
        assert_eq!(member, SignatureIdentifier::P256, "{case_name}");
        assert!(expected_error.source().is_none(), "{case_name}");
        assert!(display_rendered.contains("p256"), "{case_name}");
        assert!(
            display_rendered.contains(expected_kind.name()),
            "{case_name}"
        );
        assert!(
            !display_rendered.contains("SENSITIVE_P256_RAW_SECRET"),
            "{case_name}",
        );
        assert!(
            !debug_rendered.contains("SENSITIVE_P256_RAW_SECRET"),
            "{case_name}",
        );
    }
} // admit_p256_settings_refuses_every_non_object_json_kind_without_leaking_values

/// Covers: CR-03@v2, LC08, BRANCH-REFUSE-EXTRA-KEYS, BRANCH-MEMBER-IDENTIFIER-P256
/// Contract: when payload is a non-empty JSON object, admit_p256_settings discards all associated JSON values and fails closed with UnexpectedConfigurationKeys holding the key names in deterministic ascending BTreeSet order.
/// Arrange: JSON object inserting out-of-order keys "zeta_timeout", "clef_\u{00e9}", "", and "alpha_entropy_port" carrying secret-like values "SENSITIVE_P256_VALUE_9999".
/// Act: invoke admit_p256_settings over the non-empty JSON object and inspect the returned error's key order, member_identifier(), source(), Display, and Debug.
/// Assert: returns Err(UnexpectedConfigurationKeys) with exact ascending key sequence ["", "alpha_entropy_port", "clef_\u{00e9}", "zeta_timeout"], member_identifier() equals SignatureIdentifier::P256, source() is None, Display includes "p256" and the key names, and neither Display nor Debug contains "SENSITIVE_P256_VALUE_9999".
#[test]
fn admit_p256_settings_refuses_extra_keys_in_ascending_order_without_leaking_values() {
    // Arrange
    let deps = build_admit_p256_settings_deps(AdmitP256SettingsDepsOverrides::default());
    let params = build_admit_p256_settings_params(AdmitP256SettingsParamsOverrides::default());
    let mut entries = serde_json::Map::new();
    entries.insert(String::from("zeta_timeout"), serde_json::json!(5000));
    entries.insert(
        String::from("clef_\u{00e9}"),
        serde_json::Value::String(String::from("SENSITIVE_P256_VALUE_9999")),
    );
    entries.insert(
        String::new(),
        serde_json::json!({"nested": "SENSITIVE_P256_VALUE_9999"}),
    );
    entries.insert(
        String::from("alpha_entropy_port"),
        serde_json::Value::Bool(true),
    );
    let payload = serde_json::Value::Object(entries);

    // Act
    let outcome = admit_p256_settings(&deps, params, payload);
    let expected_keys = BTreeSet::from([
        String::new(),
        String::from("alpha_entropy_port"),
        String::from("clef_\u{00e9}"),
        String::from("zeta_timeout"),
    ]);
    let expected_error = P256SettingsError::UnexpectedConfigurationKeys {
        unexpected_keys: expected_keys,
    };
    let member = expected_error.member_identifier();
    let display_rendered = expected_error.to_string();
    let debug_rendered = format!("{expected_error:?}");

    // Assert
    assert_eq!(outcome, Err(expected_error.clone()));
    if let Err(P256SettingsError::UnexpectedConfigurationKeys { unexpected_keys }) = outcome {
        let ordered: Vec<String> = unexpected_keys.into_iter().collect();
        assert_eq!(
            ordered,
            vec![
                String::new(),
                String::from("alpha_entropy_port"),
                String::from("clef_\u{00e9}"),
                String::from("zeta_timeout"),
            ],
        );
    }
    assert_eq!(member, SignatureIdentifier::P256);
    assert!(expected_error.source().is_none());
    assert!(display_rendered.contains("p256"));
    assert!(display_rendered.contains("alpha_entropy_port"));
    assert!(display_rendered.contains("clef_\u{00e9}"));
    assert!(display_rendered.contains("zeta_timeout"));
    assert!(!display_rendered.contains("SENSITIVE_P256_VALUE_9999"));
    assert!(!debug_rendered.contains("SENSITIVE_P256_VALUE_9999"));
} // admit_p256_settings_refuses_extra_keys_in_ascending_order_without_leaking_values

/// Covers: CR-03@v2, LC08, BRANCH-NON-OBJECT-JSON-KIND-NAME
/// Contract: P256NonObjectJsonKind::ALL lists all five non-object kinds in strictly ascending Ord order and name() maps each variant to its distinct static lowercase spelling.
/// Arrange: P256NonObjectJsonKind::ALL and a reversed copy collected into a BTreeSet.
/// Act: evaluate name() on every variant in ALL, collect distinct spellings into a BTreeSet, and check adjacent Ord comparisons.
/// Assert: ALL equals [Null, Bool, Number, String, Array], adjacent pairs satisfy left < right, BTreeSet from reversed variants reproduces ALL, and name() produces 5 distinct spellings ["null", "bool", "number", "string", "array"].
#[test]
fn p256_non_object_json_kind_all_ordering_and_distinct_names() {
    // Arrange
    let all = P256NonObjectJsonKind::ALL;
    let reversed = [
        P256NonObjectJsonKind::Array,
        P256NonObjectJsonKind::String,
        P256NonObjectJsonKind::Number,
        P256NonObjectJsonKind::Bool,
        P256NonObjectJsonKind::Null,
    ];

    // Act
    let spellings = all.map(P256NonObjectJsonKind::name);
    let distinct_spellings: BTreeSet<&'static str> = spellings.into_iter().collect();
    let ordered_from_set: Vec<P256NonObjectJsonKind> = reversed
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let strictly_ascending = all.windows(2).all(|pair| pair[0] < pair[1]);

    // Assert
    assert_eq!(
        all,
        [
            P256NonObjectJsonKind::Null,
            P256NonObjectJsonKind::Bool,
            P256NonObjectJsonKind::Number,
            P256NonObjectJsonKind::String,
            P256NonObjectJsonKind::Array,
        ],
    );
    assert!(strictly_ascending);
    assert_eq!(ordered_from_set, all);
    assert_eq!(spellings, ["null", "bool", "number", "string", "array"]);
    assert_eq!(distinct_spellings.len(), 5);
} // p256_non_object_json_kind_all_ordering_and_distinct_names

/// Covers: CR-03@v2, LC08, BRANCH-MEMBER-IDENTIFIER-P256
/// Contract: owned settings types support canonical total ordering and builder construction, and member_identifier() on P256Settings and both P256SettingsError variants returns SignatureIdentifier::P256.
/// Arrange: built AdmitP256SettingsDeps, AdmitP256SettingsParams, AdmitP256SettingsPayload, P256Settings, three ordered P256SettingsFuzzRegressionCase fixtures, and both P256SettingsError variants.
/// Act: compare owned structs under Ord, deduplicate fieldless values in BTreeSet, and call member_identifier() on settings and both error variants.
/// Assert: fieldless structs compare Ordering::Equal and deduplicate to length 1, regression cases order by name then raw_json_bytes, and every member_identifier() returns SignatureIdentifier::P256.
#[test]
fn p256_settings_owned_types_ordering_and_member_identifier_projection() {
    // Arrange
    let deps = build_admit_p256_settings_deps(AdmitP256SettingsDepsOverrides::default());
    let params = build_admit_p256_settings_params(AdmitP256SettingsParamsOverrides::default());
    let payload = build_admit_p256_settings_payload(AdmitP256SettingsPayloadOverrides::default());
    let settings = build_p256_settings(P256SettingsOverrides::default());
    let lower_case =
        build_p256_settings_fuzz_regression_case(P256SettingsFuzzRegressionCaseOverrides {
            name: Some("alpha_case"),
            raw_json_bytes: Some(b"false"),
        });
    let same_name_higher_bytes =
        build_p256_settings_fuzz_regression_case(P256SettingsFuzzRegressionCaseOverrides {
            name: Some("alpha_case"),
            raw_json_bytes: Some(b"null"),
        });
    let higher_case =
        build_p256_settings_fuzz_regression_case(P256SettingsFuzzRegressionCaseOverrides {
            name: Some("zeta_case"),
            raw_json_bytes: Some(b"false"),
        });
    let non_object_err = P256SettingsError::ExpectedEmptyObject {
        actual_kind: P256NonObjectJsonKind::Bool,
    };
    let extra_keys_err = P256SettingsError::UnexpectedConfigurationKeys {
        unexpected_keys: BTreeSet::from([String::from("extra")]),
    };

    // Act
    let deps_set = BTreeSet::from([deps, deps]);
    let params_set = BTreeSet::from([params, params]);
    let payload_set = BTreeSet::from([payload, payload]);
    let settings_set = BTreeSet::from([settings, settings]);
    let case_order_by_name = lower_case.cmp(&higher_case);
    let case_order_by_bytes = lower_case.cmp(&same_name_higher_bytes);
    let settings_id = settings.member_identifier();
    let non_object_id = non_object_err.member_identifier();
    let extra_keys_id = extra_keys_err.member_identifier();

    // Assert
    assert_eq!(deps.cmp(&deps), Ordering::Equal);
    assert_eq!(params.cmp(&params), Ordering::Equal);
    assert_eq!(payload.cmp(&payload), Ordering::Equal);
    assert_eq!(settings.cmp(&settings), Ordering::Equal);
    assert_eq!(deps_set.len(), 1);
    assert_eq!(params_set.len(), 1);
    assert_eq!(payload_set.len(), 1);
    assert_eq!(settings_set.len(), 1);
    assert_eq!(case_order_by_name, Ordering::Less);
    assert_eq!(case_order_by_bytes, Ordering::Less);
    assert_eq!(settings_id, SignatureIdentifier::P256);
    assert_eq!(non_object_id, SignatureIdentifier::P256);
    assert_eq!(extra_keys_id, SignatureIdentifier::P256);
} // p256_settings_owned_types_ordering_and_member_identifier_projection

/// Covers: CR-03@v2, LC08, BRANCH-REFUSE-NON-OBJECT, BRANCH-REFUSE-EXTRA-KEYS, BRANCH-MEMBER-IDENTIFIER-P256
/// Contract: static persisted P256_SETTINGS_FUZZ_REGRESSION_CORPUS fixtures replay ahead of newly generated seeded arb_malformed_p256_settings proptest samples, and every replayed or generated malformed document is refused closed with the exact expected P256SettingsError.
/// Arrange: P256_SETTINGS_FUZZ_REGRESSION_CORPUS, default built P256SettingsFuzzRegressionCase, deterministic ChaCha-seeded TestRunner, and arb_malformed_p256_settings() strategy.
/// Act: replay every persisted regression fixture first, then generate and admit 192 seeded malformed serde_json::Value samples tracking observed kinds and extra-key shape categories.
/// Assert: every persisted regression fixture parses as JSON and refuses with the exact expected P256SettingsError without leaking secret text, every generated malformed sample refuses with the exact expected P256SettingsError projecting SignatureIdentifier::P256, all five P256NonObjectJsonKind variants are observed, and extra-key objects are observed.
#[test]
fn admit_p256_settings_replays_persisted_regression_corpus_before_seeded_malformed_proptest() {
    // Arrange
    let deps = build_admit_p256_settings_deps(AdmitP256SettingsDepsOverrides::default());
    let params = build_admit_p256_settings_params(AdmitP256SettingsParamsOverrides::default());
    let default_case = build_p256_settings_fuzz_regression_case(
        P256SettingsFuzzRegressionCaseOverrides::default(),
    );
    let strategy = arb_malformed_p256_settings();
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 192,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x25_u8; 32]),
    );
    let mut observed_kinds = BTreeSet::new();
    let mut observed_extra_keys = false;
    let mut corpus_outcomes = Vec::new();
    let mut proptest_outcomes = Vec::new();

    // Act
    for regression in P256_SETTINGS_FUZZ_REGRESSION_CORPUS
        .iter()
        .copied()
        .chain(std::iter::once(default_case))
    {
        let parsed: serde_json::Value = serde_json::from_slice(regression.raw_json_bytes)
            .expect("persisted P256SettingsFuzzRegressionCase must contain valid UTF-8 JSON");
        let outcome = admit_p256_settings(&deps, params, parsed.clone());
        corpus_outcomes.push((regression.name, parsed, outcome));
    }
    for _ in 0_u32..192_u32 {
        let tree = strategy
            .new_tree(&mut runner)
            .expect("arb_malformed_p256_settings must construct a valid value tree");
        let generated = tree.current();
        let outcome = admit_p256_settings(&deps, params, generated.clone());
        proptest_outcomes.push((generated, outcome));
    }

    // Assert
    for (case_name, parsed, outcome) in corpus_outcomes {
        let expected_error = match parsed {
            serde_json::Value::Null => P256SettingsError::ExpectedEmptyObject {
                actual_kind: P256NonObjectJsonKind::Null,
            },
            serde_json::Value::Bool(_) => P256SettingsError::ExpectedEmptyObject {
                actual_kind: P256NonObjectJsonKind::Bool,
            },
            serde_json::Value::Number(_) => P256SettingsError::ExpectedEmptyObject {
                actual_kind: P256NonObjectJsonKind::Number,
            },
            serde_json::Value::String(_) => P256SettingsError::ExpectedEmptyObject {
                actual_kind: P256NonObjectJsonKind::String,
            },
            serde_json::Value::Array(_) => P256SettingsError::ExpectedEmptyObject {
                actual_kind: P256NonObjectJsonKind::Array,
            },
            serde_json::Value::Object(entries) => {
                assert!(
                    !entries.is_empty(),
                    "regression fixture {case_name} must not be empty object",
                );
                P256SettingsError::UnexpectedConfigurationKeys {
                    unexpected_keys: entries.into_iter().map(|(key, _value)| key).collect(),
                }
            }
        };
        assert_eq!(outcome, Err(expected_error.clone()), "{case_name}");
        assert_eq!(
            expected_error.member_identifier(),
            SignatureIdentifier::P256,
            "{case_name}",
        );
        assert!(expected_error.source().is_none(), "{case_name}");
        let rendered = expected_error.to_string();
        assert!(!rendered.contains("SENSITIVE_"), "{case_name}");
        assert!(
            !rendered.contains("00112233445566778899aabbccddeeff"),
            "{case_name}",
        );
    }

    for (generated, outcome) in proptest_outcomes {
        if let Err(ref actual_err) = outcome {
            assert_eq!(actual_err.member_identifier(), SignatureIdentifier::P256);
        }
        match generated {
            serde_json::Value::Null => {
                observed_kinds.insert(P256NonObjectJsonKind::Null);
                assert_eq!(
                    outcome,
                    Err(P256SettingsError::ExpectedEmptyObject {
                        actual_kind: P256NonObjectJsonKind::Null,
                    }),
                );
            }
            serde_json::Value::Bool(_) => {
                observed_kinds.insert(P256NonObjectJsonKind::Bool);
                assert_eq!(
                    outcome,
                    Err(P256SettingsError::ExpectedEmptyObject {
                        actual_kind: P256NonObjectJsonKind::Bool,
                    }),
                );
            }
            serde_json::Value::Number(_) => {
                observed_kinds.insert(P256NonObjectJsonKind::Number);
                assert_eq!(
                    outcome,
                    Err(P256SettingsError::ExpectedEmptyObject {
                        actual_kind: P256NonObjectJsonKind::Number,
                    }),
                );
            }
            serde_json::Value::String(_) => {
                observed_kinds.insert(P256NonObjectJsonKind::String);
                assert_eq!(
                    outcome,
                    Err(P256SettingsError::ExpectedEmptyObject {
                        actual_kind: P256NonObjectJsonKind::String,
                    }),
                );
            }
            serde_json::Value::Array(_) => {
                observed_kinds.insert(P256NonObjectJsonKind::Array);
                assert_eq!(
                    outcome,
                    Err(P256SettingsError::ExpectedEmptyObject {
                        actual_kind: P256NonObjectJsonKind::Array,
                    }),
                );
            }
            serde_json::Value::Object(entries) => {
                observed_extra_keys = true;
                assert!(!entries.is_empty());
                let expected_keys: BTreeSet<String> =
                    entries.into_iter().map(|(key, _value)| key).collect();
                assert_eq!(
                    outcome,
                    Err(P256SettingsError::UnexpectedConfigurationKeys {
                        unexpected_keys: expected_keys,
                    }),
                );
            }
        }
    }

    assert_eq!(observed_kinds, BTreeSet::from(P256NonObjectJsonKind::ALL),);
    assert!(observed_extra_keys);
} // admit_p256_settings_replays_persisted_regression_corpus_before_seeded_malformed_proptest
