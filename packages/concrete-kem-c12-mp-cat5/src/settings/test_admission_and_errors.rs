//! Unit tests proving standalone `admit_c12_mp_cat5_settings`, seeded malformed-document refusal, secret-free configuration-error formatting and `Error::source`, and canonical closed-set ordering in [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use kem_port::declaration::KemIdentifier;
use proptest::test_runner::{Config, FileFailurePersistence, RngAlgorithm, TestRng, TestRunner};

use super::{
    AdmitC12MpCat5SettingsDeps, AdmitC12MpCat5SettingsDepsOverrides, AdmitC12MpCat5SettingsFn,
    AdmitC12MpCat5SettingsParams, AdmitC12MpCat5SettingsParamsOverrides,
    AdmitC12MpCat5SettingsSuccessReturn, AdmitC12MpCat5SettingsSuccessReturnOverrides,
    C12MpCat5Settings, C12MpCat5SettingsConfigurationError,
    C12MpCat5SettingsConstructorParamsCorruptions, C12MpCat5SettingsConstructorParamsOverrides,
    C12MpCat5SettingsDomain, C12MpCat5SettingsJsonValueKind, MAX_REPORTED_UNEXPECTED_SETTINGS_KEYS,
    admit_c12_mp_cat5_settings, build_admit_c12_mp_cat5_settings_deps,
    build_admit_c12_mp_cat5_settings_params, build_admit_c12_mp_cat5_settings_success_return,
    build_c12_mp_cat5_settings, build_c12_mp_cat5_settings_constructor_params,
    invalidate_c12_mp_cat5_settings_constructor_params,
    malformed_c12_mp_cat5_settings_document_strategy, mock_admit_c12_mp_cat5_settings,
};

/// Covers: CR-08, BRANCH-ADMIT-REFUSE-MEMBER-IDENTIFIER-MISMATCH
/// Contract: admit_c12_mp_cat5_settings refuses mismatched params.expected_member ahead of inspecting payload.
/// Arrange: valid deps, params overriding expected_member to DualC12Bls12_381, and a corrupted non-object Null payload.
/// Act: invoke admit_c12_mp_cat5_settings(deps, params, payload).
/// Assert: returns Err(MemberIdentifierMismatch { expected: C12MpCat5, actual: DualC12Bls12_381 }).
#[test]
fn admit_settings_refuses_foreign_member_identifier_ahead_of_payload() {
    // Arrange
    let deps =
        build_admit_c12_mp_cat5_settings_deps(AdmitC12MpCat5SettingsDepsOverrides::default());
    let params = build_admit_c12_mp_cat5_settings_params(AdmitC12MpCat5SettingsParamsOverrides {
        expected_member: Some(KemIdentifier::DualC12Bls12_381),
    });
    let payload = invalidate_c12_mp_cat5_settings_constructor_params(
        C12MpCat5SettingsConstructorParamsCorruptions {
            raw_document: Some(serde_json::Value::Null),
            ..Default::default()
        },
    );

    // Act
    let outcome = admit_c12_mp_cat5_settings(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(
            C12MpCat5SettingsConfigurationError::MemberIdentifierMismatch {
                expected: KemIdentifier::C12MpCat5,
                actual: KemIdentifier::DualC12Bls12_381,
            }
        )
    );
} // admit_settings_refuses_foreign_member_identifier_ahead_of_payload

/// Covers: CR-08, BRANCH-ADMIT-REFUSE-NON-OBJECT-PAYLOAD
/// Contract: admit_c12_mp_cat5_settings refuses Null, Bool, Number, String, and Array payloads closed without default healing.
/// Arrange: built deps and params for C12MpCat5 paired with invalidated non-object payloads across all five non-object JSON value kinds.
/// Act: invoke admit_c12_mp_cat5_settings on each non-object payload.
/// Assert: every call returns Err(NonObjectDocument { member: C12MpCat5, expected_kind: Object, actual_kind }).
#[test]
fn admit_settings_refuses_non_object_payloads() {
    // Arrange
    let deps =
        build_admit_c12_mp_cat5_settings_deps(AdmitC12MpCat5SettingsDepsOverrides::default());
    let params =
        build_admit_c12_mp_cat5_settings_params(AdmitC12MpCat5SettingsParamsOverrides::default());
    let cases = [
        (
            serde_json::Value::Null,
            C12MpCat5SettingsJsonValueKind::Null,
        ),
        (
            serde_json::Value::Bool(false),
            C12MpCat5SettingsJsonValueKind::Bool,
        ),
        (
            serde_json::json!(-7),
            C12MpCat5SettingsJsonValueKind::Number,
        ),
        (
            serde_json::Value::String(String::from("none")),
            C12MpCat5SettingsJsonValueKind::Text,
        ),
        (
            serde_json::json!([1, 2]),
            C12MpCat5SettingsJsonValueKind::Array,
        ),
    ];

    // Act & Assert
    for (bad_value, expected_kind) in cases {
        // Arrange
        let payload = invalidate_c12_mp_cat5_settings_constructor_params(
            C12MpCat5SettingsConstructorParamsCorruptions {
                raw_document: Some(bad_value),
                ..Default::default()
            },
        );

        // Act
        let outcome = admit_c12_mp_cat5_settings(&deps, params, payload);

        // Assert
        assert_eq!(
            outcome,
            Err(C12MpCat5SettingsConfigurationError::NonObjectDocument {
                member: KemIdentifier::C12MpCat5,
                expected_kind: C12MpCat5SettingsJsonValueKind::Object,
                actual_kind: expected_kind,
            })
        );
    }
} // admit_settings_refuses_non_object_payloads

fn assert_malformed_document_refused(
    deps: &AdmitC12MpCat5SettingsDeps,
    params: AdmitC12MpCat5SettingsParams,
    case_label: &str,
    malformed_payload: serde_json::Value,
) {
    let expected_error = match &malformed_payload {
        serde_json::Value::Null => C12MpCat5SettingsConfigurationError::NonObjectDocument {
            member: KemIdentifier::C12MpCat5,
            expected_kind: C12MpCat5SettingsJsonValueKind::Object,
            actual_kind: C12MpCat5SettingsJsonValueKind::Null,
        },
        serde_json::Value::Bool(_) => C12MpCat5SettingsConfigurationError::NonObjectDocument {
            member: KemIdentifier::C12MpCat5,
            expected_kind: C12MpCat5SettingsJsonValueKind::Object,
            actual_kind: C12MpCat5SettingsJsonValueKind::Bool,
        },
        serde_json::Value::Number(_) => C12MpCat5SettingsConfigurationError::NonObjectDocument {
            member: KemIdentifier::C12MpCat5,
            expected_kind: C12MpCat5SettingsJsonValueKind::Object,
            actual_kind: C12MpCat5SettingsJsonValueKind::Number,
        },
        serde_json::Value::String(_) => C12MpCat5SettingsConfigurationError::NonObjectDocument {
            member: KemIdentifier::C12MpCat5,
            expected_kind: C12MpCat5SettingsJsonValueKind::Object,
            actual_kind: C12MpCat5SettingsJsonValueKind::Text,
        },
        serde_json::Value::Array(_) => C12MpCat5SettingsConfigurationError::NonObjectDocument {
            member: KemIdentifier::C12MpCat5,
            expected_kind: C12MpCat5SettingsJsonValueKind::Object,
            actual_kind: C12MpCat5SettingsJsonValueKind::Array,
        },
        serde_json::Value::Object(entries) => {
            assert!(
                !entries.is_empty(),
                "case `{case_label}` malformed JSON object must be non-empty"
            );
            let sorted_keys: BTreeSet<String> = entries.keys().cloned().collect();
            let reported_keys: BTreeSet<String> = sorted_keys
                .into_iter()
                .take(MAX_REPORTED_UNEXPECTED_SETTINGS_KEYS)
                .collect();
            C12MpCat5SettingsConfigurationError::UnexpectedConfigurationKeys {
                member: KemIdentifier::C12MpCat5,
                unexpected_key_count: entries.len(),
                reported_keys,
            }
        }
    };

    let outcome = admit_c12_mp_cat5_settings(deps, params, malformed_payload);
    assert_eq!(
        outcome,
        Err(expected_error),
        "case `{case_label}` admit_c12_mp_cat5_settings whole-error refusal"
    );
}

/// Covers: CR-08, BRANCH-ADMIT-REFUSE-EXTRA-KEYS
/// Contract: admit_c12_mp_cat5_settings refuses non-empty JSON objects with bounded key diagnostics and refuses persisted reduced malformed regression fixtures ahead of shrinking seeded samples from malformed_c12_mp_cat5_settings_document_strategy.
/// Arrange: an 18-key invalidated settings object, persisted reduced malformed regression payloads built via invalidate_c12_mp_cat5_settings_constructor_params, and a deterministic ChaCha-seeded TestRunner configured with FileFailurePersistence over malformed_c12_mp_cat5_settings_document_strategy.
/// Act: invoke admit_c12_mp_cat5_settings on the 18-key object, replay every persisted regression fixture first, and run 64 shrinking seeded proptest cases.
/// Assert: the 18-key object fails with unexpected_key_count 18 and the 16 smallest keys, and every replayed regression fixture and seeded proptest sample fails closed with exact whole-error NonObjectDocument or bounded UnexpectedConfigurationKeys equality.
#[test]
fn admit_settings_refuses_extra_keys_and_seeded_malformed_documents() {
    // Arrange
    let deps =
        build_admit_c12_mp_cat5_settings_deps(AdmitC12MpCat5SettingsDepsOverrides::default());
    let params =
        build_admit_c12_mp_cat5_settings_params(AdmitC12MpCat5SettingsParamsOverrides::default());
    let mut eighteen_keys = serde_json::Map::new();
    for index in 0_u8..18_u8 {
        eighteen_keys.insert(
            format!("extra_{index:02}"),
            serde_json::json!("ignored_value"),
        );
    }
    let eighteen_key_payload = invalidate_c12_mp_cat5_settings_constructor_params(
        C12MpCat5SettingsConstructorParamsCorruptions {
            unexpected_keys: Some(eighteen_keys),
            ..Default::default()
        },
    );
    let expected_reported: BTreeSet<String> = (0_u8..16_u8)
        .map(|index| format!("extra_{index:02}"))
        .collect();

    let mut empty_key_map = serde_json::Map::new();
    empty_key_map.insert(String::new(), serde_json::Value::Null);
    let mut nested_key_map = serde_json::Map::new();
    nested_key_map.insert(
        String::from("nested_override"),
        serde_json::json!({ "inner": 1 }),
    );
    let persisted_regressions = [
        (
            "null",
            invalidate_c12_mp_cat5_settings_constructor_params(
                C12MpCat5SettingsConstructorParamsCorruptions {
                    raw_document: Some(serde_json::Value::Null),
                    ..Default::default()
                },
            ),
        ),
        (
            "bool_false",
            invalidate_c12_mp_cat5_settings_constructor_params(
                C12MpCat5SettingsConstructorParamsCorruptions {
                    raw_document: Some(serde_json::Value::Bool(false)),
                    ..Default::default()
                },
            ),
        ),
        (
            "number_zero",
            invalidate_c12_mp_cat5_settings_constructor_params(
                C12MpCat5SettingsConstructorParamsCorruptions {
                    raw_document: Some(serde_json::json!(0)),
                    ..Default::default()
                },
            ),
        ),
        (
            "empty_string",
            invalidate_c12_mp_cat5_settings_constructor_params(
                C12MpCat5SettingsConstructorParamsCorruptions {
                    raw_document: Some(serde_json::Value::String(String::new())),
                    ..Default::default()
                },
            ),
        ),
        (
            "empty_array",
            invalidate_c12_mp_cat5_settings_constructor_params(
                C12MpCat5SettingsConstructorParamsCorruptions {
                    raw_document: Some(serde_json::json!([])),
                    ..Default::default()
                },
            ),
        ),
        (
            "empty_key_object",
            invalidate_c12_mp_cat5_settings_constructor_params(
                C12MpCat5SettingsConstructorParamsCorruptions {
                    unexpected_keys: Some(empty_key_map),
                    ..Default::default()
                },
            ),
        ),
        (
            "nested_object_key",
            invalidate_c12_mp_cat5_settings_constructor_params(
                C12MpCat5SettingsConstructorParamsCorruptions {
                    unexpected_keys: Some(nested_key_map),
                    ..Default::default()
                },
            ),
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
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0xC5_u8; 32]),
    );
    let strategy = malformed_c12_mp_cat5_settings_document_strategy();

    // Act
    let eighteen_key_outcome = admit_c12_mp_cat5_settings(&deps, params, eighteen_key_payload);
    for (case_label, regression_payload) in persisted_regressions {
        assert_malformed_document_refused(&deps, params, case_label, regression_payload);
    }
    let proptest_outcome = runner.run(&strategy, |malformed_payload| {
        assert_malformed_document_refused(
            &deps,
            params,
            "seeded_proptest_sample",
            malformed_payload,
        );
        Ok(())
    });

    // Assert
    assert_eq!(
        eighteen_key_outcome,
        Err(
            C12MpCat5SettingsConfigurationError::UnexpectedConfigurationKeys {
                member: KemIdentifier::C12MpCat5,
                unexpected_key_count: 18,
                reported_keys: expected_reported,
            }
        )
    );
    assert!(
        proptest_outcome.is_ok(),
        "shrinking malformed settings proptest strategy failed: {proptest_outcome:?}"
    );
} // admit_settings_refuses_extra_keys_and_seeded_malformed_documents

/// Covers: CR-08, BRANCH-ADMIT-EMPTY-OBJECT
/// Contract: admit_c12_mp_cat5_settings and mock_admit_c12_mp_cat5_settings both conform to AdmitC12MpCat5SettingsFn and admit an empty JSON object {}.
/// Arrange: built deps, params for KemIdentifier::C12MpCat5, and an empty JSON object payload from build_c12_mp_cat5_settings_constructor_params.
/// Act: invoke admit_c12_mp_cat5_settings and mock_admit_c12_mp_cat5_settings via AdmitC12MpCat5SettingsFn pointers.
/// Assert: both return Ok(AdmitC12MpCat5SettingsSuccessReturn { settings }) matching build_admit_c12_mp_cat5_settings_success_return.
#[test]
fn admit_settings_admits_empty_json_object_and_matches_function_signature() {
    // Arrange
    let deps =
        build_admit_c12_mp_cat5_settings_deps(AdmitC12MpCat5SettingsDepsOverrides::default());
    let params =
        build_admit_c12_mp_cat5_settings_params(AdmitC12MpCat5SettingsParamsOverrides::default());
    let payload = build_c12_mp_cat5_settings_constructor_params(
        C12MpCat5SettingsConstructorParamsOverrides::default(),
    )
    .raw_document;
    let production_fn: AdmitC12MpCat5SettingsFn = admit_c12_mp_cat5_settings;
    let mock_fn: AdmitC12MpCat5SettingsFn = mock_admit_c12_mp_cat5_settings;

    // Act
    let production_outcome = production_fn(&deps, params, payload.clone());
    let mock_outcome = mock_fn(&deps, params, payload);

    // Assert
    let expected = build_admit_c12_mp_cat5_settings_success_return(
        AdmitC12MpCat5SettingsSuccessReturnOverrides::default(),
    );
    assert_eq!(production_outcome, Ok(expected));
    assert_eq!(mock_outcome, Ok(expected));
} // admit_settings_admits_empty_json_object_and_matches_function_signature

/// Covers: CR-08, BRANCH-CONFIGURATION-ERROR-DISPLAY-SECRET-FREE, BRANCH-CONFIGURATION-ERROR-SOURCE-NONE
/// Contract: C12MpCat5SettingsConfigurationError formats secret-free canonical diagnostics without Debug variant text or untrusted JSON field values, reports None from Error::source, and satisfies Send + Sync + 'static.
/// Arrange: all five C12MpCat5SettingsConfigurationError variants, including an UnexpectedConfigurationKeys refusal generated from an untrusted JSON object holding a secret-like field value.
/// Act: format every variant via Display and query std::error::Error::source on each.
/// Assert: Display outputs include canonical snake-case names, wire codes, key counts, and key names while omitting untrusted field values and Debug identifier text, and Error::source is None for all five variants.
#[test]
fn configuration_error_display_is_secret_free_and_source_is_none() {
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<C12MpCat5SettingsConfigurationError>();

    // Arrange
    let secret_sentinel = "SENSITIVE_TRAPDOOR_SEED_VALUE_DO_NOT_ECHO";
    let mut untrusted_entries = serde_json::Map::new();
    untrusted_entries.insert(
        String::from("trapdoor_seed"),
        serde_json::Value::String(String::from(secret_sentinel)),
    );
    untrusted_entries.insert(
        String::from("alpha_override"),
        serde_json::Value::String(String::from(secret_sentinel)),
    );
    let extra_keys_err = C12MpCat5Settings::try_new(build_c12_mp_cat5_settings_constructor_params(
        C12MpCat5SettingsConstructorParamsOverrides {
            raw_document: Some(invalidate_c12_mp_cat5_settings_constructor_params(
                C12MpCat5SettingsConstructorParamsCorruptions {
                    unexpected_keys: Some(untrusted_entries),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    ))
    .expect_err("extra configuration keys must fail closed");

    let unknown_name_err = C12MpCat5SettingsDomain::try_from_name("unrecognized_domain_token")
        .expect_err("unrecognized domain name must fail closed");
    let unknown_code_err = C12MpCat5SettingsJsonValueKind::try_from_wire_code(0_u8)
        .expect_err("reserved zero wire code must fail closed");
    let mismatch_err = C12MpCat5Settings::try_new(build_c12_mp_cat5_settings_constructor_params(
        C12MpCat5SettingsConstructorParamsOverrides {
            expected_member: Some(KemIdentifier::C12MpCat3),
            ..Default::default()
        },
    ))
    .expect_err("foreign member must fail closed");
    let non_object_err = C12MpCat5Settings::try_new(build_c12_mp_cat5_settings_constructor_params(
        C12MpCat5SettingsConstructorParamsOverrides {
            raw_document: Some(invalidate_c12_mp_cat5_settings_constructor_params(
                C12MpCat5SettingsConstructorParamsCorruptions {
                    raw_document: Some(serde_json::json!([secret_sentinel])),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    ))
    .expect_err("array document must fail closed");

    // Act
    let unknown_name_msg = unknown_name_err.to_string();
    let unknown_code_msg = unknown_code_err.to_string();
    let mismatch_msg = mismatch_err.to_string();
    let non_object_msg = non_object_err.to_string();
    let extra_keys_msg = extra_keys_err.to_string();

    // Assert
    assert!(unknown_name_msg.contains("domain"));
    assert!(unknown_name_msg.contains("unrecognized_domain_token"));
    assert!(!unknown_name_msg.contains("JsonValueKind"));

    assert!(unknown_code_msg.contains("json_value_kind"));
    assert!(unknown_code_msg.contains('0'));
    assert!(!unknown_code_msg.contains("JsonValueKind"));

    assert!(mismatch_msg.contains("c12_mp_cat5"));
    assert!(mismatch_msg.contains("c12_mp_cat3"));
    assert!(!mismatch_msg.contains("C12MpCat5"));
    assert!(!mismatch_msg.contains("C12MpCat3"));

    assert!(non_object_msg.contains("c12_mp_cat5"));
    assert!(non_object_msg.contains("object"));
    assert!(non_object_msg.contains("array"));
    assert!(!non_object_msg.contains(secret_sentinel));
    assert!(!non_object_msg.contains("C12MpCat5"));

    assert!(extra_keys_msg.contains("c12_mp_cat5"));
    assert!(extra_keys_msg.contains('2'));
    assert!(extra_keys_msg.contains("alpha_override"));
    assert!(extra_keys_msg.contains("trapdoor_seed"));
    assert!(!extra_keys_msg.contains(secret_sentinel));
    assert!(!extra_keys_msg.contains("C12MpCat5"));

    for error in [
        &unknown_name_err,
        &unknown_code_err,
        &mismatch_err,
        &non_object_err,
        &extra_keys_err,
    ] {
        assert!(error.source().is_none());
    }
} // configuration_error_display_is_secret_free_and_source_is_none

/// Covers: CR-08, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord and BTreeSet ordering across C12MpCat5SettingsDomain, C12MpCat5SettingsJsonValueKind, C12MpCat5Settings, AdmitC12MpCat5SettingsDeps, AdmitC12MpCat5SettingsParams, and AdmitC12MpCat5SettingsSuccessReturn are total, deterministic, and strictly ascending over ALL and wire_code.
/// Arrange: ALL slices for both closed-set enums and reverse-inserted BTreeSet collections of settings, deps, params, and success-return values.
/// Act: compare consecutive pairs in ALL and collect values into BTreeSet instances.
/// Assert: every ALL slice is strictly ascending in Ord and wire_code, and BTreeSet iteration matches canonical declaration and field order.
#[test]
fn closed_sets_and_ordered_settings_records_obey_canonical_total_order() {
    // Arrange
    let params_cat3 =
        build_admit_c12_mp_cat5_settings_params(AdmitC12MpCat5SettingsParamsOverrides {
            expected_member: Some(KemIdentifier::C12MpCat3),
        });
    let params_cat5 =
        build_admit_c12_mp_cat5_settings_params(AdmitC12MpCat5SettingsParamsOverrides {
            expected_member: Some(KemIdentifier::C12MpCat5),
        });
    let params_dual =
        build_admit_c12_mp_cat5_settings_params(AdmitC12MpCat5SettingsParamsOverrides {
            expected_member: Some(KemIdentifier::DualC12Bls12_381),
        });
    let settings =
        build_c12_mp_cat5_settings(C12MpCat5SettingsConstructorParamsOverrides::default());
    let deps =
        build_admit_c12_mp_cat5_settings_deps(AdmitC12MpCat5SettingsDepsOverrides::default());
    let success = build_admit_c12_mp_cat5_settings_success_return(
        AdmitC12MpCat5SettingsSuccessReturnOverrides::default(),
    );

    // Act
    let domain_set: BTreeSet<C12MpCat5SettingsDomain> =
        C12MpCat5SettingsDomain::ALL.into_iter().rev().collect();
    let kind_set: BTreeSet<C12MpCat5SettingsJsonValueKind> = C12MpCat5SettingsJsonValueKind::ALL
        .into_iter()
        .rev()
        .collect();
    let params_set: BTreeSet<AdmitC12MpCat5SettingsParams> =
        BTreeSet::from([params_dual, params_cat3, params_cat5]);
    let settings_set: BTreeSet<C12MpCat5Settings> = BTreeSet::from([settings, settings]);
    let deps_set: BTreeSet<AdmitC12MpCat5SettingsDeps> = BTreeSet::from([deps, deps]);
    let success_set: BTreeSet<AdmitC12MpCat5SettingsSuccessReturn> =
        BTreeSet::from([success, success]);

    // Assert
    for pair in C12MpCat5SettingsDomain::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in C12MpCat5SettingsJsonValueKind::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    let ordered_domains: Vec<C12MpCat5SettingsDomain> = domain_set.into_iter().collect();
    assert_eq!(ordered_domains, C12MpCat5SettingsDomain::ALL);
    let ordered_kinds: Vec<C12MpCat5SettingsJsonValueKind> = kind_set.into_iter().collect();
    assert_eq!(ordered_kinds, C12MpCat5SettingsJsonValueKind::ALL);
    let ordered_params: Vec<AdmitC12MpCat5SettingsParams> = params_set.into_iter().collect();
    assert_eq!(ordered_params, vec![params_cat5, params_cat3, params_dual]);
    assert_eq!(settings_set.len(), 1);
    assert_eq!(deps_set.len(), 1);
    assert_eq!(success_set.len(), 1);
} // closed_sets_and_ordered_settings_records_obey_canonical_total_order
