//! Unit tests proving [`super::admit_ct_merkle_settings`], [`super::CtMerkleSettingsConfigurationRefusal`]
//! `member_identifier` and `Display`, persisted reduced regression replay, and shrinking malformed-JSON `proptest`
//! refusal for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use hashing_port::declaration::HashingIdentifier;
use proptest::test_runner::{Config, FileFailurePersistence, RngAlgorithm, TestRng, TestRunner};

use super::{
    AdmitCtMerkleSettingsDeps, AdmitCtMerkleSettingsDepsOverrides, AdmitCtMerkleSettingsFn,
    AdmitCtMerkleSettingsParams, AdmitCtMerkleSettingsParamsOverrides,
    AdmitCtMerkleSettingsSuccessReturnOverrides, CtMerkleNonObjectJsonKind, CtMerkleSettings,
    CtMerkleSettingsConfigurationRefusal, CtMerkleSettingsConstructorParams,
    CtMerkleSettingsConstructorParamsCorruptions, CtMerkleSettingsConstructorParamsOverrides,
    MAX_REPORTED_UNEXPECTED_SETTING_KEYS, admit_ct_merkle_settings,
    arb_malformed_ct_merkle_settings_json, build_admit_ct_merkle_settings_deps,
    build_admit_ct_merkle_settings_params, build_admit_ct_merkle_settings_success_return,
    build_ct_merkle_settings_constructor_params, invalidate_ct_merkle_settings_constructor_params,
    mock_admit_ct_merkle_settings,
};

const fn assert_send_sync_static_error<T: Error + Send + Sync + 'static>() {}

/// Covers: CR-02@v2, BRANCH-ADMIT-SETTINGS-MEMBER-MISMATCH@v2
/// Contract: admit_ct_merkle_settings refuses a mismatched HashingIdentifier ahead of JSON payload inspection with MemberIdentifierMismatch while dropping payload uninspected.
/// Arrange: built AdmitCtMerkleSettingsDeps, AdmitCtMerkleSettingsParams overridden to HashingIdentifier::Blake3Bao, and a non-empty secret-bearing payload produced via invalidate_ct_merkle_settings_constructor_params.
/// Act: invoke admit_ct_merkle_settings(&deps, params, payload).
/// Assert: returns Err(CtMerkleSettingsConfigurationRefusal::MemberIdentifierMismatch { expected: CtMerkle, actual: Blake3Bao }) rather than UnexpectedConfigurationKeys, and omits the secret payload value from Display and Debug.
#[test]
fn admit_settings_refuses_mismatched_member_identifier_ahead_of_payload_inspection() {
    // Arrange
    let secret_payload_value = "uninspected-blake3-secret-value";
    let deps = build_admit_ct_merkle_settings_deps(AdmitCtMerkleSettingsDepsOverrides::default());
    let params = build_admit_ct_merkle_settings_params(AdmitCtMerkleSettingsParamsOverrides {
        member_identifier: Some(HashingIdentifier::Blake3Bao),
    });
    let payload = invalidate_ct_merkle_settings_constructor_params(
        CtMerkleSettingsConstructorParamsCorruptions {
            non_object_value: None,
            extra_keys: Some(BTreeMap::from([(
                String::from("unexpected_for_ct_merkle"),
                serde_json::Value::String(String::from(secret_payload_value)),
            )])),
        },
    );

    // Act
    let outcome = admit_ct_merkle_settings(&deps, params, payload);

    // Assert
    let expected_refusal = CtMerkleSettingsConfigurationRefusal::MemberIdentifierMismatch {
        expected: HashingIdentifier::CtMerkle,
        actual: HashingIdentifier::Blake3Bao,
    };
    assert_eq!(outcome, Err(expected_refusal));
    let actual_refusal = outcome.expect_err("mismatched member identifier must be refused");
    assert!(!actual_refusal.to_string().contains(secret_payload_value));
    assert!(!format!("{actual_refusal:?}").contains(secret_payload_value));
} // admit_settings_refuses_mismatched_member_identifier_ahead_of_payload_inspection

/// Covers: CR-02@v2, BRANCH-ADMIT-SETTINGS-NON-OBJECT-REFUSAL@v2
/// Contract: admit_ct_merkle_settings with CT_MERKLE_MEMBER_IDENTIFIER refuses every non-object JSON payload kind with NonObjectDocument and drops raw payload content.
/// Arrange: built AdmitCtMerkleSettingsDeps, default AdmitCtMerkleSettingsParams, and table of all five non-object JSON payloads via invalidate_ct_merkle_settings_constructor_params including a sentinel secret string.
/// Act: invoke admit_ct_merkle_settings(&deps, params, payload) for each non-object payload.
/// Assert: every call returns Err(CtMerkleSettingsConfigurationRefusal::NonObjectDocument { actual_kind }) and omits the sentinel secret string from Display and Debug.
#[test]
fn admit_settings_refuses_every_non_object_payload_with_secret_free_refusal() {
    // Arrange
    let secret_scalar = "admit-non-object-secret-scalar";
    let deps = build_admit_ct_merkle_settings_deps(AdmitCtMerkleSettingsDepsOverrides::default());
    let params =
        build_admit_ct_merkle_settings_params(AdmitCtMerkleSettingsParamsOverrides::default());
    let cases = [
        (
            "null",
            invalidate_ct_merkle_settings_constructor_params(
                CtMerkleSettingsConstructorParamsCorruptions {
                    non_object_value: Some(serde_json::Value::Null),
                    extra_keys: None,
                },
            ),
            CtMerkleSettingsConfigurationRefusal::NonObjectDocument {
                actual_kind: CtMerkleNonObjectJsonKind::Null,
            },
        ),
        (
            "bool",
            invalidate_ct_merkle_settings_constructor_params(
                CtMerkleSettingsConstructorParamsCorruptions {
                    non_object_value: Some(serde_json::Value::Bool(false)),
                    extra_keys: None,
                },
            ),
            CtMerkleSettingsConfigurationRefusal::NonObjectDocument {
                actual_kind: CtMerkleNonObjectJsonKind::Bool,
            },
        ),
        (
            "number",
            invalidate_ct_merkle_settings_constructor_params(
                CtMerkleSettingsConstructorParamsCorruptions {
                    non_object_value: Some(serde_json::json!(4096)),
                    extra_keys: None,
                },
            ),
            CtMerkleSettingsConfigurationRefusal::NonObjectDocument {
                actual_kind: CtMerkleNonObjectJsonKind::Number,
            },
        ),
        (
            "string",
            invalidate_ct_merkle_settings_constructor_params(
                CtMerkleSettingsConstructorParamsCorruptions {
                    non_object_value: Some(serde_json::Value::String(String::from(secret_scalar))),
                    extra_keys: None,
                },
            ),
            CtMerkleSettingsConfigurationRefusal::NonObjectDocument {
                actual_kind: CtMerkleNonObjectJsonKind::String,
            },
        ),
        (
            "array",
            invalidate_ct_merkle_settings_constructor_params(
                CtMerkleSettingsConstructorParamsCorruptions {
                    non_object_value: Some(serde_json::json!([1, 2, 3])),
                    extra_keys: None,
                },
            ),
            CtMerkleSettingsConfigurationRefusal::NonObjectDocument {
                actual_kind: CtMerkleNonObjectJsonKind::Array,
            },
        ),
    ];

    for (label, payload, expected_refusal) in cases {
        // Act
        let outcome = admit_ct_merkle_settings(&deps, params, payload);

        // Assert
        assert_eq!(outcome, Err(expected_refusal), "case `{label}`");
        let actual_refusal = outcome.expect_err("non-object JSON payload must be refused");
        assert!(
            !actual_refusal.to_string().contains(secret_scalar),
            "case `{label}` Display omits secret scalar"
        );
        assert!(
            !format!("{actual_refusal:?}").contains(secret_scalar),
            "case `{label}` Debug omits secret scalar"
        );
    }
} // admit_settings_refuses_every_non_object_payload_with_secret_free_refusal

/// Covers: CR-02@v2, BRANCH-ADMIT-SETTINGS-EXTRA-KEYS-REFUSAL@v2
/// Contract: admit_ct_merkle_settings with CT_MERKLE_MEMBER_IDENTIFIER refuses non-empty JSON objects with UnexpectedConfigurationKeys carrying exact total_unexpected_key_count and bounded lexicographically smallest key names without property values.
/// Arrange: built AdmitCtMerkleSettingsDeps, default AdmitCtMerkleSettingsParams, and a 19-key invalidated settings object carrying sentinel secret property values.
/// Act: invoke admit_ct_merkle_settings(&deps, params, payload).
/// Assert: returns Err(UnexpectedConfigurationKeys { total_unexpected_key_count: 19, unexpected_keys }) holding the 16 smallest keys (extra_00..=extra_15) with zero sentinel secret values in Display or Debug.
#[test]
fn admit_settings_refuses_extra_configuration_keys_with_bounded_sorted_key_set() {
    // Arrange
    let secret_prop = "admit-extra-key-secret-property";
    let deps = build_admit_ct_merkle_settings_deps(AdmitCtMerkleSettingsDepsOverrides::default());
    let params =
        build_admit_ct_merkle_settings_params(AdmitCtMerkleSettingsParamsOverrides::default());
    let extra_entries: BTreeMap<String, serde_json::Value> = (0_usize..19_usize)
        .map(|idx| {
            (
                format!("extra_{idx:02}"),
                serde_json::Value::String(format!("{secret_prop}-{idx}")),
            )
        })
        .collect();
    let payload = invalidate_ct_merkle_settings_constructor_params(
        CtMerkleSettingsConstructorParamsCorruptions {
            non_object_value: None,
            extra_keys: Some(extra_entries),
        },
    );
    let expected_keys: BTreeSet<String> = (0_usize..MAX_REPORTED_UNEXPECTED_SETTING_KEYS)
        .map(|idx| format!("extra_{idx:02}"))
        .collect();

    // Act
    let outcome = admit_ct_merkle_settings(&deps, params, payload);

    // Assert
    let expected_refusal = CtMerkleSettingsConfigurationRefusal::UnexpectedConfigurationKeys {
        total_unexpected_key_count: 19,
        unexpected_keys: expected_keys,
    };
    assert_eq!(outcome, Err(expected_refusal));
    let actual_refusal = outcome.expect_err("extra configuration keys must be refused");
    assert!(!actual_refusal.to_string().contains(secret_prop));
    assert!(!format!("{actual_refusal:?}").contains(secret_prop));
} // admit_settings_refuses_extra_configuration_keys_with_bounded_sorted_key_set

/// Covers: CR-02@v2, BRANCH-ADMIT-SETTINGS-EMPTY-OBJECT-SUCCESS@v2
/// Contract: admit_ct_merkle_settings with CT_MERKLE_MEMBER_IDENTIFIER and an empty JSON object {} returns Ok(AdmitCtMerkleSettingsSuccessReturn) sealing HashingIdentifier::CtMerkle and conforms to AdmitCtMerkleSettingsFn alongside mock_admit_ct_merkle_settings.
/// Arrange: built AdmitCtMerkleSettingsDeps, default AdmitCtMerkleSettingsParams, empty JSON object payload {} for admit_ct_merkle_settings, JSON null payload for mock_admit_ct_merkle_settings, and AdmitCtMerkleSettingsFn function pointers for both.
/// Act: invoke each function pointer with (&deps, params, its arranged payload).
/// Assert: both calls return Ok(expected_success) with settings.member_identifier() == HashingIdentifier::CtMerkle.
#[test]
fn admit_settings_admits_empty_object_and_matches_function_pointer_signature() {
    // Arrange
    let deps = build_admit_ct_merkle_settings_deps(AdmitCtMerkleSettingsDepsOverrides::default());
    let params =
        build_admit_ct_merkle_settings_params(AdmitCtMerkleSettingsParamsOverrides::default());
    let real_fn: AdmitCtMerkleSettingsFn = admit_ct_merkle_settings;
    let mock_fn: AdmitCtMerkleSettingsFn = mock_admit_ct_merkle_settings;
    let expected_success = build_admit_ct_merkle_settings_success_return(
        AdmitCtMerkleSettingsSuccessReturnOverrides::default(),
    );

    // Act
    let real_outcome = real_fn(&deps, params, serde_json::json!({}));
    let mock_outcome = mock_fn(&deps, params, serde_json::Value::Null);

    // Assert
    assert_eq!(real_outcome, Ok(expected_success));
    assert_eq!(mock_outcome, Ok(expected_success));
    assert_eq!(
        real_outcome
            .expect("empty JSON object must succeed")
            .settings
            .member_identifier(),
        HashingIdentifier::CtMerkle
    );
} // admit_settings_admits_empty_object_and_matches_function_pointer_signature

/// Covers: CR-02@v2, BRANCH-REFUSAL-DISPLAY-AND-MEMBER-IDENTIFIER
/// Contract: CtMerkleSettingsConfigurationRefusal::member_identifier returns HashingIdentifier::CtMerkle across all three variants and Display renders canonical identifier/kind spellings or total_unexpected_key_count and comma-joined sorted unexpected_keys with zero raw JSON property values.
/// Arrange: MemberIdentifierMismatch (CtMerkle vs Blake3Bao), NonObjectDocument (Array), and UnexpectedConfigurationKeys (count 4, keys {"gamma", "alpha"}).
/// Act: project member_identifier(), Display::to_string(), and Error::source() across all three refusal variants.
/// Assert: member_identifier() == HashingIdentifier::CtMerkle on all three, Display texts carry canonical spellings and deterministic "alpha, gamma" comma-joined ordering, all three Display strings are distinct, and Error::source() is None on a Send + Sync + 'static error type.
#[test]
fn configuration_refusal_reports_ct_merkle_member_identifier_and_renders_secret_free_display() {
    // Arrange
    assert_send_sync_static_error::<CtMerkleSettingsConfigurationRefusal>();
    let mismatch = CtMerkleSettingsConfigurationRefusal::MemberIdentifierMismatch {
        expected: HashingIdentifier::CtMerkle,
        actual: HashingIdentifier::Blake3Bao,
    };
    let non_object = CtMerkleSettingsConfigurationRefusal::NonObjectDocument {
        actual_kind: CtMerkleNonObjectJsonKind::Array,
    };
    let unexpected_keys = CtMerkleSettingsConfigurationRefusal::UnexpectedConfigurationKeys {
        total_unexpected_key_count: 4,
        unexpected_keys: BTreeSet::from([String::from("gamma"), String::from("alpha")]),
    };

    // Act
    let mismatch_display = mismatch.to_string();
    let non_object_display = non_object.to_string();
    let unexpected_display = unexpected_keys.to_string();

    // Assert
    for refusal in [&mismatch, &non_object, &unexpected_keys] {
        assert_eq!(refusal.member_identifier(), HashingIdentifier::CtMerkle);
        assert!(refusal.source().is_none());
    }
    assert!(mismatch_display.contains("ct_merkle"));
    assert!(mismatch_display.contains("blake3_bao"));
    assert!(non_object_display.contains("array"));
    assert!(unexpected_display.contains('4'));
    assert!(unexpected_display.contains("alpha, gamma"));
    let distinct_messages = BTreeSet::from([
        mismatch_display.as_str(),
        non_object_display.as_str(),
        unexpected_display.as_str(),
    ]);
    assert_eq!(distinct_messages.len(), 3);
} // configuration_refusal_reports_ct_merkle_member_identifier_and_renders_secret_free_display

fn assert_malformed_json_refused_identically(
    deps: &AdmitCtMerkleSettingsDeps,
    params: AdmitCtMerkleSettingsParams,
    constructor_params: CtMerkleSettingsConstructorParams,
    case_label: &str,
    malformed: serde_json::Value,
) {
    let try_new_err = CtMerkleSettings::try_new(constructor_params)
        .expect_err("malformed settings JSON must be refused by CtMerkleSettings::try_new");
    let admit_err = admit_ct_merkle_settings(deps, params, malformed.clone())
        .expect_err("malformed settings JSON must be refused by admit_ct_merkle_settings");
    assert_eq!(
        try_new_err, admit_err,
        "case `{case_label}` try_new vs admit refusal"
    );

    let expected_refusal = match &malformed {
        serde_json::Value::Null => CtMerkleSettingsConfigurationRefusal::NonObjectDocument {
            actual_kind: CtMerkleNonObjectJsonKind::Null,
        },
        serde_json::Value::Bool(_) => CtMerkleSettingsConfigurationRefusal::NonObjectDocument {
            actual_kind: CtMerkleNonObjectJsonKind::Bool,
        },
        serde_json::Value::Number(_) => CtMerkleSettingsConfigurationRefusal::NonObjectDocument {
            actual_kind: CtMerkleNonObjectJsonKind::Number,
        },
        serde_json::Value::String(_) => CtMerkleSettingsConfigurationRefusal::NonObjectDocument {
            actual_kind: CtMerkleNonObjectJsonKind::String,
        },
        serde_json::Value::Array(_) => CtMerkleSettingsConfigurationRefusal::NonObjectDocument {
            actual_kind: CtMerkleNonObjectJsonKind::Array,
        },
        serde_json::Value::Object(map) => {
            assert!(
                !map.is_empty(),
                "case `{case_label}` rejected map is non-empty"
            );
            let expected_retained = map.len().min(MAX_REPORTED_UNEXPECTED_SETTING_KEYS);
            let all_sorted: BTreeSet<String> = map.keys().cloned().collect();
            let smallest_from_map: BTreeSet<String> =
                all_sorted.into_iter().take(expected_retained).collect();
            CtMerkleSettingsConfigurationRefusal::UnexpectedConfigurationKeys {
                total_unexpected_key_count: map.len(),
                unexpected_keys: smallest_from_map,
            }
        }
    };
    assert_eq!(
        try_new_err, expected_refusal,
        "case `{case_label}` try_new expected refusal"
    );
    assert_eq!(
        admit_err, expected_refusal,
        "case `{case_label}` admit expected refusal"
    );
}

/// Covers: CR-02@v2, BRANCH-SETTINGS-TRY-NEW-NON-OBJECT-REFUSAL, BRANCH-SETTINGS-TRY-NEW-EXTRA-KEYS-REFUSAL, BRANCH-ADMIT-SETTINGS-NON-OBJECT-REFUSAL@v2, BRANCH-ADMIT-SETTINGS-EXTRA-KEYS-REFUSAL@v2
/// Contract: persisted reduced regression fixtures and every sample from arb_malformed_ct_merkle_settings_json are refused identically by CtMerkleSettings::try_new and admit_ct_merkle_settings without healing or exceeding MAX_REPORTED_UNEXPECTED_SETTING_KEYS.
/// Arrange: built AdmitCtMerkleSettingsDeps, default AdmitCtMerkleSettingsParams, nine named persisted reduced regression JSON fixtures (null, scalar bool/number/string, empty array, empty-string key, Unicode key, nested container, and 24-key wide object), and a seeded proptest TestRunner over arb_malformed_ct_merkle_settings_json.
/// Act: replay every persisted regression fixture first, then run 64 seeded proptest cases from arb_malformed_ct_merkle_settings_json.
/// Assert: every replayed regression fixture and every generated proptest payload returns matching NonObjectDocument or bounded UnexpectedConfigurationKeys refusals from try_new and admit_ct_merkle_settings.
#[test]
fn persisted_regressions_and_malformed_proptest_generator_always_refuse_without_healing() {
    // Arrange
    let deps = build_admit_ct_merkle_settings_deps(AdmitCtMerkleSettingsDepsOverrides::default());
    let params =
        build_admit_ct_merkle_settings_params(AdmitCtMerkleSettingsParamsOverrides::default());
    let wide_extra_keys: BTreeMap<String, serde_json::Value> = (0_usize..24_usize)
        .map(|idx| (format!("reg_key_{idx:02}"), serde_json::json!([idx, true])))
        .collect();
    let wide_object = invalidate_ct_merkle_settings_constructor_params(
        CtMerkleSettingsConstructorParamsCorruptions {
            non_object_value: None,
            extra_keys: Some(wide_extra_keys),
        },
    );
    let persisted_regressions = [
        (
            "null",
            build_ct_merkle_settings_constructor_params(
                CtMerkleSettingsConstructorParamsOverrides {
                    raw_settings: Some(serde_json::Value::Null),
                },
            ),
            serde_json::Value::Null,
        ),
        (
            "bool_false",
            build_ct_merkle_settings_constructor_params(
                CtMerkleSettingsConstructorParamsOverrides {
                    raw_settings: Some(serde_json::Value::Bool(false)),
                },
            ),
            serde_json::Value::Bool(false),
        ),
        (
            "number_zero",
            build_ct_merkle_settings_constructor_params(
                CtMerkleSettingsConstructorParamsOverrides {
                    raw_settings: Some(serde_json::json!(0)),
                },
            ),
            serde_json::json!(0),
        ),
        (
            "empty_string_scalar",
            build_ct_merkle_settings_constructor_params(
                CtMerkleSettingsConstructorParamsOverrides {
                    raw_settings: Some(serde_json::Value::String(String::new())),
                },
            ),
            serde_json::Value::String(String::new()),
        ),
        (
            "empty_array",
            build_ct_merkle_settings_constructor_params(
                CtMerkleSettingsConstructorParamsOverrides {
                    raw_settings: Some(serde_json::json!([])),
                },
            ),
            serde_json::json!([]),
        ),
        (
            "empty_key_object",
            build_ct_merkle_settings_constructor_params(
                CtMerkleSettingsConstructorParamsOverrides {
                    raw_settings: Some(serde_json::json!({ "": null })),
                },
            ),
            serde_json::json!({ "": null }),
        ),
        (
            "unicode_key_object",
            build_ct_merkle_settings_constructor_params(
                CtMerkleSettingsConstructorParamsOverrides {
                    raw_settings: Some(serde_json::json!({ "\u{03BB}_setting": [true, "nested"] })),
                },
            ),
            serde_json::json!({ "\u{03BB}_setting": [true, "nested"] }),
        ),
        (
            "nested_container_object",
            build_ct_merkle_settings_constructor_params(
                CtMerkleSettingsConstructorParamsOverrides {
                    raw_settings: Some(serde_json::json!({ "outer": { "inner": 1 } })),
                },
            ),
            serde_json::json!({ "outer": { "inner": 1 } }),
        ),
        (
            "wide_24_key_object",
            build_ct_merkle_settings_constructor_params(
                CtMerkleSettingsConstructorParamsOverrides {
                    raw_settings: Some(wide_object.clone()),
                },
            ),
            wide_object,
        ),
    ];
    let config = Config {
        cases: 64,
        source_file: Some(file!()),
        failure_persistence: Some(Box::new(FileFailurePersistence::WithSource(
            "proptest-regressions",
        ))),
        ..Config::default()
    };
    let mut runner = TestRunner::new_with_rng(
        config,
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0xC7_u8; 32]),
    );
    let strategy = arb_malformed_ct_merkle_settings_json();

    // Act
    for (case_label, constructor_params, regression) in persisted_regressions {
        assert_malformed_json_refused_identically(
            &deps,
            params,
            constructor_params,
            case_label,
            regression,
        );
    }
    let proptest_result = runner.run(&strategy, |malformed| {
        let constructor_params = build_ct_merkle_settings_constructor_params(
            CtMerkleSettingsConstructorParamsOverrides {
                raw_settings: Some(malformed.clone()),
            },
        );
        assert_malformed_json_refused_identically(
            &deps,
            params,
            constructor_params,
            "proptest_sample",
            malformed,
        );
        Ok(())
    });

    // Assert
    assert!(
        proptest_result.is_ok(),
        "shrinking malformed settings proptest strategy failed: {proptest_result:?}"
    );
} // persisted_regressions_and_malformed_proptest_generator_always_refuse_without_healing
