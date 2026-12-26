//! Unit and property-based tests for Stage-2 `Chain_PQ` chain-forms zero-setting configuration admission (`CR-09`, `LC-13`, `LC04`).

use std::collections::BTreeSet;
use std::error::Error;

use chain_forms_port::declaration::ChainFormsIdentifier;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use crate::settings::{
    AdmitPqChainFormsSettingsDepsOverrides, AdmitPqChainFormsSettingsFn,
    AdmitPqChainFormsSettingsParamsOverrides, AdmitPqChainFormsSettingsSuccessReturn,
    AdmitPqChainFormsSettingsSuccessReturnOverrides, MAX_REPORTED_UNEXPECTED_KEYS,
    PqChainFormsSettingsConfigurationRefusal, PqChainFormsSettingsOverrides, SettingsJsonValueKind,
    admit_pq_chain_forms_settings, arb_malformed_pq_chain_forms_settings_document,
    build_admit_pq_chain_forms_settings_deps, build_admit_pq_chain_forms_settings_params,
    build_admit_pq_chain_forms_settings_success_return, build_pq_chain_forms_settings,
    mock_admit_pq_chain_forms_settings, persisted_pq_chain_forms_settings_regression_cases,
};

const DETERMINISTIC_PROPTEST_SEED: [u8; 32] = [
    0x50, 0x51, 0x5F, 0x53, 0x45, 0x54, 0x54, 0x49, 0x4E, 0x47, 0x53, 0x5F, 0x50, 0x52, 0x4F, 0x50,
    0x54, 0x45, 0x53, 0x54, 0x5F, 0x53, 0x45, 0x45, 0x44, 0x5F, 0x56, 0x31, 0x5F, 0x30, 0x30, 0x31,
];

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn assert_no_secret_leak(
    case_label: &str,
    error: &PqChainFormsSettingsConfigurationRefusal,
    secret: &str,
) {
    let display = error.to_string();
    let debug = format!("{error:?}");
    assert!(
        !display.contains(secret),
        "case `{case_label}` Display leaked JSON property value",
    );
    assert!(
        !debug.contains(secret),
        "case `{case_label}` Debug leaked JSON property value",
    );
}

/// Covers: CR-09, LC-13, LC04, BRANCH-SETTINGS-JSON-KIND-NAME-AND-ORDER
/// Contract: SettingsJsonValueKind::ALL enumerates Null, Boolean, Number, Text, Array, and Object in strictly ascending Ord order, BTreeSet reproduces ALL, name(self) maps each variant exhaustively to its canonical lowercase spelling, and MAX_REPORTED_UNEXPECTED_KEYS equals 16.
/// Arrange: SettingsJsonValueKind::ALL.
/// Act: check adjacent Ord pairs, round-trip reversed variants through BTreeSet, and collect name(self) spellings.
/// Assert: MAX_REPORTED_UNEXPECTED_KEYS == 16, ALL strictly ascends under Ord, BTreeSet reproduces ALL, and spellings equal ["null", "boolean", "number", "text", "array", "object"].
#[test]
fn settings_json_value_kind_order_and_canonical_spellings() {
    // Arrange
    let all = SettingsJsonValueKind::ALL;

    // Act
    let sorted: Vec<SettingsJsonValueKind> = all
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let spellings: Vec<&'static str> = all.into_iter().map(SettingsJsonValueKind::name).collect();

    // Assert
    assert_eq!(MAX_REPORTED_UNEXPECTED_KEYS, 16);
    assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(sorted, all.to_vec());
    assert_eq!(
        spellings,
        vec!["null", "boolean", "number", "text", "array", "object"],
    );
} // settings_json_value_kind_order_and_canonical_spellings

/// Covers: CR-09, LC-13, LC04, BRANCH-SETTINGS-ADMIT-EMPTY-OBJECT, BRANCH-SETTINGS-MEMBER-IDENTIFIER-READ
/// Contract: admit_pq_chain_forms_settings admits an empty JSON object {} for ChainFormsIdentifier::Pq into AdmitPqChainFormsSettingsSuccessReturn whose settings.member_identifier() equals ChainFormsIdentifier::Pq, matching AdmitPqChainFormsSettingsFn alongside mock_admit_pq_chain_forms_settings.
/// Arrange: built deps, params with member_identifier = ChainFormsIdentifier::Pq, empty JSON object {}, expected success return, and function pointers.
/// Act: invoke admit_pq_chain_forms_settings on {} and mock_admit_pq_chain_forms_settings on Null, then read member_identifier().
/// Assert: both calls return Ok matching the built success return and settings.member_identifier() equals ChainFormsIdentifier::Pq.
#[test]
fn admit_settings_accepts_empty_object_and_reads_pq_member_identifier() {
    // Arrange
    let deps =
        build_admit_pq_chain_forms_settings_deps(AdmitPqChainFormsSettingsDepsOverrides::default());
    let params = build_admit_pq_chain_forms_settings_params(
        AdmitPqChainFormsSettingsParamsOverrides::default(),
    );
    let expected_settings = build_pq_chain_forms_settings(PqChainFormsSettingsOverrides::default());
    let expected_return = build_admit_pq_chain_forms_settings_success_return(
        AdmitPqChainFormsSettingsSuccessReturnOverrides {
            settings: Some(expected_settings),
        },
    );
    let admit_fn: AdmitPqChainFormsSettingsFn = admit_pq_chain_forms_settings;
    let mock_fn: AdmitPqChainFormsSettingsFn = mock_admit_pq_chain_forms_settings;

    // Act
    let actual = admit_fn(&deps, params, serde_json::json!({}));
    let mocked = mock_fn(&deps, params, serde_json::Value::Null);

    // Assert
    assert_eq!(actual, Ok(expected_return));
    assert_eq!(mocked, Ok(expected_return));
    assert_eq!(
        expected_return.settings.member_identifier(),
        ChainFormsIdentifier::Pq,
    );
} // admit_settings_accepts_empty_object_and_reads_pq_member_identifier

/// Covers: CR-09, LC-13, LC04, BRANCH-SETTINGS-REFUSE-WRONG-MEMBER-IDENTIFIER
/// Contract: admit_pq_chain_forms_settings refuses ChainFormsIdentifier::Evm before inspecting payload across empty object, non-object, and secret-carrying extra-key objects.
/// Arrange: deps, params with member_identifier = ChainFormsIdentifier::Evm, and three payloads carrying a secret sentinel.
/// Act: invoke admit_pq_chain_forms_settings on each payload.
/// Assert: every call returns Err(UnexpectedMemberIdentifier { expected_member: Pq, actual_member: Evm }), Error::source is None, and Display/Debug omit the secret sentinel.
#[test]
fn admit_settings_refuses_wrong_member_identifier_before_payload_inspection() {
    // Arrange
    let deps =
        build_admit_pq_chain_forms_settings_deps(AdmitPqChainFormsSettingsDepsOverrides::default());
    let evm_params =
        build_admit_pq_chain_forms_settings_params(AdmitPqChainFormsSettingsParamsOverrides {
            member_identifier: Some(ChainFormsIdentifier::Evm),
        });
    let secret = "TOP_SECRET_PQ_ROUTING_SENTINEL";
    let cases = [
        ("evm_empty_object", serde_json::json!({})),
        (
            "evm_non_object",
            serde_json::Value::String(secret.to_owned()),
        ),
        ("evm_extra_keys", serde_json::json!({ "rpc_url": secret })),
    ];

    // Act & Assert
    for (label, payload) in cases {
        let outcome = admit_pq_chain_forms_settings(&deps, evm_params, payload);

        let expected = PqChainFormsSettingsConfigurationRefusal::UnexpectedMemberIdentifier {
            expected_member: ChainFormsIdentifier::Pq,
            actual_member: ChainFormsIdentifier::Evm,
        };
        assert_eq!(outcome, Err(expected.clone()), "case `{label}`");
        assert!(expected.source().is_none(), "case `{label}` source");
        if let Err(err) = outcome {
            assert_no_secret_leak(label, &err, secret);
        }
    }
} // admit_settings_refuses_wrong_member_identifier_before_payload_inspection

/// Covers: CR-09, LC-13, LC04, BRANCH-SETTINGS-REFUSE-NON-OBJECT-DOCUMENT
/// Contract: admit_pq_chain_forms_settings refuses all five non-object JSON kinds (Null, Bool, Number, String, Array) with NonObjectDocument carrying the matching SettingsJsonValueKind and never leaks payload values.
/// Arrange: deps, Pq params, and all five non-object JSON payloads with secret sentinels inside String and Array.
/// Act: invoke admit_pq_chain_forms_settings on each payload.
/// Assert: each row returns Err(NonObjectDocument { actual_kind }), Display contains actual_kind.name(), source is None, and Display/Debug omit the secret sentinel.
#[test]
fn admit_settings_refuses_all_five_non_object_json_kinds() {
    // Arrange
    let deps =
        build_admit_pq_chain_forms_settings_deps(AdmitPqChainFormsSettingsDepsOverrides::default());
    let params = build_admit_pq_chain_forms_settings_params(
        AdmitPqChainFormsSettingsParamsOverrides::default(),
    );
    let secret = "SECRET_PQ_NON_OBJECT_SENTINEL";
    let cases = [
        ("null", serde_json::Value::Null, SettingsJsonValueKind::Null),
        (
            "boolean",
            serde_json::Value::Bool(false),
            SettingsJsonValueKind::Boolean,
        ),
        (
            "number",
            serde_json::json!(512),
            SettingsJsonValueKind::Number,
        ),
        (
            "text",
            serde_json::Value::String(secret.to_owned()),
            SettingsJsonValueKind::Text,
        ),
        (
            "array",
            serde_json::json!([secret, { "nested": secret }]),
            SettingsJsonValueKind::Array,
        ),
    ];

    // Act & Assert
    for (label, payload, expected_kind) in cases {
        let outcome = admit_pq_chain_forms_settings(&deps, params, payload);

        let expected = PqChainFormsSettingsConfigurationRefusal::NonObjectDocument {
            actual_kind: expected_kind,
        };
        assert_eq!(outcome, Err(expected), "case `{label}`");
        if let Err(err) = outcome {
            assert!(err.source().is_none(), "case `{label}` source");
            assert!(
                err.to_string().contains(expected_kind.name()),
                "case `{label}` Display missing kind name",
            );
            assert_no_secret_leak(label, &err, secret);
        }
    }
} // admit_settings_refuses_all_five_non_object_json_kinds

/// Covers: CR-09, LC-13, LC04, BRANCH-SETTINGS-REFUSE-EXTRA-KEYS
/// Contract: admit_pq_chain_forms_settings refuses non-empty JSON objects with UnexpectedConfigurationKeys carrying up to MAX_REPORTED_UNEXPECTED_KEYS top-level keys in deterministic ascending lexicographic order alongside exact total_unexpected_keys, without leaking property values.
/// Arrange: deps, Pq params, a small unsorted 3-key JSON object, and an adversarial 24-key JSON object exceeding MAX_REPORTED_UNEXPECTED_KEYS, both carrying secret property values.
/// Act: invoke admit_pq_chain_forms_settings on both objects.
/// Assert: the small object reports all 3 sorted keys with total_unexpected_keys == 3; the 24-key object reports the 16 lexicographically smallest keys in ascending order with total_unexpected_keys == 24; neither leaks property values.
#[test]
fn admit_settings_refuses_extra_keys_sorted_and_bounded() {
    // Arrange
    let deps =
        build_admit_pq_chain_forms_settings_deps(AdmitPqChainFormsSettingsDepsOverrides::default());
    let params = build_admit_pq_chain_forms_settings_params(
        AdmitPqChainFormsSettingsParamsOverrides::default(),
    );
    let secret = "SECRET_PQ_EXTRA_KEY_VALUE";
    let small_payload = serde_json::json!({
        "zeta_key": secret,
        "alpha_key": secret,
        "middle_key": { "nested": secret },
    });
    let total_wide_keys = MAX_REPORTED_UNEXPECTED_KEYS.saturating_add(8);
    let mut wide_map = serde_json::Map::new();
    for index in (0..total_wide_keys).rev() {
        wide_map.insert(
            format!("key_{index:02}"),
            serde_json::Value::String(secret.to_owned()),
        );
    }
    let expected_bounded_keys: Vec<String> = (0..MAX_REPORTED_UNEXPECTED_KEYS)
        .map(|index| format!("key_{index:02}"))
        .collect();

    // Act
    let small_outcome = admit_pq_chain_forms_settings(&deps, params, small_payload);
    let wide_outcome =
        admit_pq_chain_forms_settings(&deps, params, serde_json::Value::Object(wide_map));

    // Assert
    assert_eq!(
        small_outcome,
        Err(
            PqChainFormsSettingsConfigurationRefusal::UnexpectedConfigurationKeys {
                member_identifier: ChainFormsIdentifier::Pq,
                unexpected_keys: vec![
                    "alpha_key".to_owned(),
                    "middle_key".to_owned(),
                    "zeta_key".to_owned(),
                ],
                total_unexpected_keys: 3,
            },
        ),
    );
    assert_eq!(
        wide_outcome,
        Err(
            PqChainFormsSettingsConfigurationRefusal::UnexpectedConfigurationKeys {
                member_identifier: ChainFormsIdentifier::Pq,
                unexpected_keys: expected_bounded_keys,
                total_unexpected_keys: total_wide_keys,
            },
        ),
    );
    if let Err(err) = small_outcome {
        assert_no_secret_leak("small_extra_keys", &err, secret);
    }
    if let Err(err) = wide_outcome {
        assert_no_secret_leak("wide_extra_keys", &err, secret);
    }
} // admit_settings_refuses_extra_keys_sorted_and_bounded

/// Covers: CR-09, LC-13, LC04, BRANCH-SETTINGS-REFUSAL-DISPLAY-AND-SOURCE
/// Contract: PqChainFormsSettingsConfigurationRefusal is Send + Sync + 'static, returns None from std::error::Error::source, and Display renders secret-free diagnostic details using ChainFormsIdentifier::name, SettingsJsonValueKind::name, and bounded sorted unexpected key names.
/// Arrange: UnexpectedMemberIdentifier, NonObjectDocument, UnexpectedConfigurationKeys (exact), and UnexpectedConfigurationKeys (truncated count > reported len).
/// Act: format each variant via Display and query std::error::Error::source().
/// Assert: every variant returns None from source() and Display contains every expected canonical spelling, count, and key name.
#[test]
fn refusal_display_and_error_source_render_secret_free_diagnostics() {
    // Arrange
    assert_send_sync_static::<PqChainFormsSettingsConfigurationRefusal>();
    let cases = [
        (
            "unexpected_member_identifier",
            PqChainFormsSettingsConfigurationRefusal::UnexpectedMemberIdentifier {
                expected_member: ChainFormsIdentifier::Pq,
                actual_member: ChainFormsIdentifier::Evm,
            },
            vec!["pq", "evm"],
        ),
        (
            "non_object_document",
            PqChainFormsSettingsConfigurationRefusal::NonObjectDocument {
                actual_kind: SettingsJsonValueKind::Array,
            },
            vec!["array"],
        ),
        (
            "unexpected_keys_exact",
            PqChainFormsSettingsConfigurationRefusal::UnexpectedConfigurationKeys {
                member_identifier: ChainFormsIdentifier::Pq,
                unexpected_keys: vec!["alpha".to_owned(), "beta".to_owned()],
                total_unexpected_keys: 2,
            },
            vec!["pq", "2", "alpha", "beta"],
        ),
        (
            "unexpected_keys_truncated",
            PqChainFormsSettingsConfigurationRefusal::UnexpectedConfigurationKeys {
                member_identifier: ChainFormsIdentifier::Pq,
                unexpected_keys: vec!["key_00".to_owned()],
                total_unexpected_keys: 24,
            },
            vec!["pq", "24", "key_00"],
        ),
    ];

    // Act & Assert
    for (label, refusal, expected_fragments) in cases {
        let rendered = refusal.to_string();
        assert!(refusal.source().is_none(), "case `{label}` source");
        for fragment in expected_fragments {
            assert!(
                rendered.contains(fragment),
                "case `{label}` Display `{rendered}` missing `{fragment}`",
            );
        }
    }
} // refusal_display_and_error_source_render_secret_free_diagnostics

/// Covers: CR-09, LC-13, LC04, BRANCH-SETTINGS-REFUSE-WRONG-MEMBER-IDENTIFIER, BRANCH-SETTINGS-REFUSE-NON-OBJECT-DOCUMENT, BRANCH-SETTINGS-REFUSE-EXTRA-KEYS, BRANCH-SETTINGS-ADMIT-EMPTY-OBJECT
/// Contract: persisted regression fixtures and deterministic proptest malformed documents satisfy every zero-setting admission invariant without panic or unbounded key reporting.
/// Arrange: deps, persisted_pq_chain_forms_settings_regression_cases(), and a deterministic TestRunner over arb_malformed_pq_chain_forms_settings_document().
/// Act: replay every persisted regression fixture and run 64 deterministic seeded malformed-document cases against admit_pq_chain_forms_settings.
/// Assert: persisted {} for Pq succeeds, persisted Evm and malformed fixtures fail with their exact refusal variant, and every generated malformed document returns NonObjectDocument or bounded sorted UnexpectedConfigurationKeys with unexpected_keys.len() <= MAX_REPORTED_UNEXPECTED_KEYS.
#[test]
fn persisted_regressions_and_proptest_malformed_documents_satisfy_contract() {
    // Arrange
    let deps =
        build_admit_pq_chain_forms_settings_deps(AdmitPqChainFormsSettingsDepsOverrides::default());
    let regressions = persisted_pq_chain_forms_settings_regression_cases();
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 64,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &DETERMINISTIC_PROPTEST_SEED),
    );
    let pq_params = build_admit_pq_chain_forms_settings_params(
        AdmitPqChainFormsSettingsParamsOverrides::default(),
    );

    // Act & Assert: persisted regressions first
    for (index, case) in regressions.iter().enumerate() {
        let parsed = serde_json::from_slice::<serde_json::Value>(&case.raw_json_bytes);
        assert!(parsed.is_ok(), "regression case {index} must be valid JSON");
        if let Ok(payload) = parsed {
            let params = build_admit_pq_chain_forms_settings_params(
                AdmitPqChainFormsSettingsParamsOverrides {
                    member_identifier: Some(case.member_identifier),
                },
            );
            let outcome = admit_pq_chain_forms_settings(&deps, params, payload.clone());
            match case.member_identifier {
                ChainFormsIdentifier::Evm => {
                    assert_eq!(
                        outcome,
                        Err(
                            PqChainFormsSettingsConfigurationRefusal::UnexpectedMemberIdentifier {
                                expected_member: ChainFormsIdentifier::Pq,
                                actual_member: ChainFormsIdentifier::Evm,
                            },
                        ),
                        "regression case {index}",
                    );
                }
                ChainFormsIdentifier::Pq => {
                    match payload {
                        serde_json::Value::Object(map) if map.is_empty() => {
                            assert_eq!(
                                outcome,
                                Ok(AdmitPqChainFormsSettingsSuccessReturn {
                                    settings: build_pq_chain_forms_settings(
                                        PqChainFormsSettingsOverrides::default(),
                                    ),
                                }),
                                "regression case {index}",
                            );
                        }
                        serde_json::Value::Object(map) => {
                            let expected_total = map.len();
                            let expected_keys: Vec<String> = map
                                .keys()
                                .cloned()
                                .collect::<BTreeSet<_>>()
                                .into_iter()
                                .take(MAX_REPORTED_UNEXPECTED_KEYS)
                                .collect();
                            assert_eq!(
                            outcome,
                            Err(
                                PqChainFormsSettingsConfigurationRefusal::UnexpectedConfigurationKeys {
                                    member_identifier: ChainFormsIdentifier::Pq,
                                    unexpected_keys: expected_keys,
                                    total_unexpected_keys: expected_total,
                                },
                            ),
                            "regression case {index}",
                        );
                        }
                        serde_json::Value::Null
                        | serde_json::Value::Bool(_)
                        | serde_json::Value::Number(_)
                        | serde_json::Value::String(_)
                        | serde_json::Value::Array(_) => {
                            assert!(
                            matches!(
                                outcome,
                                Err(PqChainFormsSettingsConfigurationRefusal::NonObjectDocument { .. }),
                            ),
                            "regression case {index}",
                        );
                        }
                    }
                }
            }
        }
    }

    // Act & Assert: deterministic seeded malformed documents
    let prop_result = runner.run(&arb_malformed_pq_chain_forms_settings_document(), |doc| {
        let outcome = admit_pq_chain_forms_settings(&deps, pq_params, doc.clone());
        match doc {
            serde_json::Value::Null => {
                assert_eq!(
                    outcome,
                    Err(
                        PqChainFormsSettingsConfigurationRefusal::NonObjectDocument {
                            actual_kind: SettingsJsonValueKind::Null,
                        }
                    ),
                );
            }
            serde_json::Value::Bool(_) => {
                assert_eq!(
                    outcome,
                    Err(
                        PqChainFormsSettingsConfigurationRefusal::NonObjectDocument {
                            actual_kind: SettingsJsonValueKind::Boolean,
                        }
                    ),
                );
            }
            serde_json::Value::Number(_) => {
                assert_eq!(
                    outcome,
                    Err(
                        PqChainFormsSettingsConfigurationRefusal::NonObjectDocument {
                            actual_kind: SettingsJsonValueKind::Number,
                        }
                    ),
                );
            }
            serde_json::Value::String(_) => {
                assert_eq!(
                    outcome,
                    Err(
                        PqChainFormsSettingsConfigurationRefusal::NonObjectDocument {
                            actual_kind: SettingsJsonValueKind::Text,
                        }
                    ),
                );
            }
            serde_json::Value::Array(_) => {
                assert_eq!(
                    outcome,
                    Err(
                        PqChainFormsSettingsConfigurationRefusal::NonObjectDocument {
                            actual_kind: SettingsJsonValueKind::Array,
                        }
                    ),
                );
            }
            serde_json::Value::Object(map) => {
                let total = map.len();
                assert!(total > 0);
                let expected_keys: Vec<String> = map
                    .keys()
                    .cloned()
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .take(MAX_REPORTED_UNEXPECTED_KEYS)
                    .collect();
                assert!(expected_keys.len() <= MAX_REPORTED_UNEXPECTED_KEYS);
                assert_eq!(
                    outcome,
                    Err(
                        PqChainFormsSettingsConfigurationRefusal::UnexpectedConfigurationKeys {
                            member_identifier: ChainFormsIdentifier::Pq,
                            unexpected_keys: expected_keys,
                            total_unexpected_keys: total,
                        },
                    ),
                );
            }
        }
        Ok(())
    });
    assert!(prop_result.is_ok(), "proptest failed: {prop_result:?}");
} // persisted_regressions_and_proptest_malformed_documents_satisfy_contract
