//! Unit and property-based tests for `ML-DSA-87` zero-setting configuration admission (`CR-03`).

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::error::Error;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use signature_port::declaration::SignatureIdentifier;

use crate::settings::{
    AdmitMlDsa87SettingsDepsOverrides, AdmitMlDsa87SettingsFn, AdmitMlDsa87SettingsParamsOverrides,
    AdmitMlDsa87SettingsSuccessReturn, AdmitMlDsa87SettingsSuccessReturnOverrides,
    ML_DSA_87_MEMBER_IDENTIFIER, MlDsa87Settings, MlDsa87SettingsConfigurationRefusal,
    MlDsa87SettingsFuzzRegressionCaseOverrides, MlDsa87SettingsParams,
    MlDsa87SettingsParamsOverrides, MlDsa87SettingsUnexpectedJsonKind, UnexpectedConfigurationKeys,
    UnexpectedConfigurationKeysParamsOverrides, UnknownUnexpectedJsonKindNameError,
    UnknownUnexpectedJsonKindNameErrorParamsOverrides, admit_ml_dsa_87_settings,
    arb_malformed_ml_dsa_87_settings_value, build_admit_ml_dsa_87_settings_deps,
    build_admit_ml_dsa_87_settings_params, build_admit_ml_dsa_87_settings_success_return,
    build_ml_dsa_87_settings, build_ml_dsa_87_settings_fuzz_regression_case,
    build_ml_dsa_87_settings_params, build_unexpected_configuration_keys,
    build_unexpected_configuration_keys_params, build_unknown_unexpected_json_kind_name_error,
    build_unknown_unexpected_json_kind_name_error_params, build_valid_ml_dsa_87_settings_value,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-03@v2, BRANCH-SETTINGS-ADMIT-EMPTY-OBJECT@v2
/// Contract: when payload is an empty JSON object ({}), admit_ml_dsa_87_settings admits the zero-setting MlDsa87Settings value bound to SignatureIdentifier::MlDsa87.
/// Arrange: built AdmitMlDsa87SettingsDeps, built AdmitMlDsa87SettingsParams, AdmitMlDsa87SettingsFn binding, and built empty JSON object {}.
/// Act: evaluate admit_ml_dsa_87_settings over the empty JSON object.
/// Assert: returns Ok(AdmitMlDsa87SettingsSuccessReturn) whose settings equals MlDsa87Settings::new(MlDsa87SettingsParams {}) and projects SignatureIdentifier::MlDsa87 ("ml_dsa_87").
#[test]
fn admit_ml_dsa_87_settings_admits_empty_json_object() {
    // Arrange
    let deps = build_admit_ml_dsa_87_settings_deps(AdmitMlDsa87SettingsDepsOverrides);
    let params = build_admit_ml_dsa_87_settings_params(AdmitMlDsa87SettingsParamsOverrides);
    let payload = build_valid_ml_dsa_87_settings_value();
    let admit_fn: AdmitMlDsa87SettingsFn = admit_ml_dsa_87_settings;

    // Act
    let outcome = admit_fn(&deps, params, payload);

    // Assert
    let expected = AdmitMlDsa87SettingsSuccessReturn {
        settings: MlDsa87Settings::new(MlDsa87SettingsParams {}),
    };
    assert_eq!(outcome, Ok(expected));
    assert_eq!(
        expected.settings.member_identifier(),
        SignatureIdentifier::MlDsa87
    );
    assert_eq!(expected.settings.member_identifier().name(), "ml_dsa_87");
} // admit_ml_dsa_87_settings_admits_empty_json_object

/// Covers: CR-03@v2, BRANCH-SETTINGS-REFUSE-NON-OBJECT@v2
/// Contract: when payload is Null, Bool, Number, String, or Array, admit_ml_dsa_87_settings fails closed with NonObjectDocument carrying the exact MlDsa87SettingsUnexpectedJsonKind without healing into {} or retaining raw payload values.
/// Arrange: five-row case table spanning Null, Bool(false), Number(87), String("SENSITIVE_STRING_PAYLOAD_7788"), and Array([{}]) with built AdmitMlDsa87SettingsDeps and AdmitMlDsa87SettingsParams.
/// Act: evaluate admit_ml_dsa_87_settings for each non-object JSON payload.
/// Assert: each case returns Err(NonObjectDocument { actual_kind }), Error::source is None, Display renders "ml_dsa_87" and actual_kind.name(), and neither Display nor Debug retains the raw string payload.
#[test]
fn admit_ml_dsa_87_settings_refuses_every_non_object_json_kind() {
    // Arrange
    let deps = build_admit_ml_dsa_87_settings_deps(AdmitMlDsa87SettingsDepsOverrides);
    let params = build_admit_ml_dsa_87_settings_params(AdmitMlDsa87SettingsParamsOverrides);
    let cases = [
        (
            "null_document_BRANCH-SETTINGS-REFUSE-NON-OBJECT",
            serde_json::Value::Null,
            MlDsa87SettingsUnexpectedJsonKind::Null,
        ),
        (
            "bool_document_BRANCH-SETTINGS-REFUSE-NON-OBJECT",
            serde_json::Value::Bool(false),
            MlDsa87SettingsUnexpectedJsonKind::Bool,
        ),
        (
            "number_document_BRANCH-SETTINGS-REFUSE-NON-OBJECT",
            serde_json::json!(87),
            MlDsa87SettingsUnexpectedJsonKind::Number,
        ),
        (
            "string_document_BRANCH-SETTINGS-REFUSE-NON-OBJECT",
            serde_json::Value::String("SENSITIVE_STRING_PAYLOAD_7788".to_owned()),
            MlDsa87SettingsUnexpectedJsonKind::String,
        ),
        (
            "array_document_BRANCH-SETTINGS-REFUSE-NON-OBJECT",
            serde_json::json!([{}]),
            MlDsa87SettingsUnexpectedJsonKind::Array,
        ),
    ];

    for (case_name, payload, expected_kind) in cases {
        // Act
        let outcome = admit_ml_dsa_87_settings(&deps, params, payload);

        // Assert
        let expected_error = MlDsa87SettingsConfigurationRefusal::NonObjectDocument {
            actual_kind: expected_kind,
        };
        assert_eq!(outcome, Err(expected_error.clone()), "{case_name}");
        assert!(expected_error.source().is_none(), "{case_name}");
        let rendered = expected_error.to_string();
        let debug_rendered = format!("{expected_error:?}");
        assert!(rendered.contains("ml_dsa_87"), "{case_name}");
        assert!(rendered.contains(expected_kind.name()), "{case_name}");
        assert!(
            !rendered.contains("SENSITIVE_STRING_PAYLOAD_7788"),
            "{case_name}",
        );
        assert!(
            !debug_rendered.contains("SENSITIVE_STRING_PAYLOAD_7788"),
            "{case_name}",
        );
    }
} // admit_ml_dsa_87_settings_refuses_every_non_object_json_kind

/// Covers: CR-03@v2, BRANCH-SETTINGS-REFUSE-EXTRA-KEYS@v2
/// Contract: when payload is a non-empty JSON object, admit_ml_dsa_87_settings discards all raw JSON field values and refuses closed with ExtraConfigurationKeys holding the unexpected key names in canonical lexicographic order.
/// Arrange: JSON object inserting "zeta_timeout", "middle_key_material", and "alpha_context" with secret-like payload text "RAW_SIGNING_SEED_DO_NOT_RETAIN".
/// Act: evaluate admit_ml_dsa_87_settings over the non-empty JSON object.
/// Assert: returns Err(ExtraConfigurationKeys) with keys ["alpha_context", "middle_key_material", "zeta_timeout"], Error::source is None, Display renders "ml_dsa_87" and the sorted key names, and neither Display nor Debug contains "RAW_SIGNING_SEED_DO_NOT_RETAIN".
#[test]
fn admit_ml_dsa_87_settings_refuses_extra_configuration_keys_without_leaking_raw_values() {
    // Arrange
    let deps = build_admit_ml_dsa_87_settings_deps(AdmitMlDsa87SettingsDepsOverrides);
    let params = build_admit_ml_dsa_87_settings_params(AdmitMlDsa87SettingsParamsOverrides);
    let mut map = serde_json::Map::new();
    map.insert("zeta_timeout".to_owned(), serde_json::json!(255));
    map.insert(
        "middle_key_material".to_owned(),
        serde_json::Value::String("RAW_SIGNING_SEED_DO_NOT_RETAIN".to_owned()),
    );
    map.insert(
        "alpha_context".to_owned(),
        serde_json::json!({"nested_secret": "RAW_SIGNING_SEED_DO_NOT_RETAIN"}),
    );
    let payload = serde_json::Value::Object(map);

    // Act
    let outcome = admit_ml_dsa_87_settings(&deps, params, payload);

    // Assert
    let expected_unexpected_keys =
        build_unexpected_configuration_keys(UnexpectedConfigurationKeysParamsOverrides {
            primary_key: Some("zeta_timeout".to_owned()),
            additional_keys: Some(BTreeSet::from([
                "alpha_context".to_owned(),
                "middle_key_material".to_owned(),
            ])),
        });
    let expected_error = MlDsa87SettingsConfigurationRefusal::ExtraConfigurationKeys {
        unexpected_keys: expected_unexpected_keys,
    };
    assert_eq!(outcome, Err(expected_error.clone()));
    assert!(expected_error.source().is_none());
    let rendered = expected_error.to_string();
    let debug_rendered = format!("{expected_error:?}");
    assert!(rendered.contains("ml_dsa_87"));
    assert!(rendered.contains("alpha_context, middle_key_material, zeta_timeout"));
    assert!(!rendered.contains("RAW_SIGNING_SEED_DO_NOT_RETAIN"));
    assert!(!debug_rendered.contains("RAW_SIGNING_SEED_DO_NOT_RETAIN"));
} // admit_ml_dsa_87_settings_refuses_extra_configuration_keys_without_leaking_raw_values

/// Covers: CR-03@v2, BRANCH-SETTINGS-REFUSE-NON-OBJECT@v2, BRANCH-SETTINGS-REFUSE-EXTRA-KEYS@v2
/// Contract: persisted MlDsa87SettingsFuzzRegressionCase fixtures replay ahead of seeded arb_malformed_ml_dsa_87_settings_value samples, and every replayed or generated malformed settings JSON value is refused closed.
/// Arrange: built MlDsa87SettingsFuzzRegressionCase fixture, deterministic ChaCha-seeded TestRunner, and arb_malformed_ml_dsa_87_settings_value strategy.
/// Act: decode and evaluate the persisted regression fixture first, then generate and evaluate 128 seeded malformed serde_json::Value documents.
/// Assert: persisted regression fixture refuses with ExtraConfigurationKeys omitting its raw secret value, every seeded malformed sample returns the exact NonObjectDocument or ExtraConfigurationKeys refusal matching its JSON shape, and all five non-object kinds plus extra-key objects are exercised.
#[test]
fn admit_ml_dsa_87_settings_replays_persisted_fuzz_regression_before_seeded_malformed_proptest() {
    // Arrange
    let deps = build_admit_ml_dsa_87_settings_deps(AdmitMlDsa87SettingsDepsOverrides);
    let params = build_admit_ml_dsa_87_settings_params(AdmitMlDsa87SettingsParamsOverrides);
    let regression_case = build_ml_dsa_87_settings_fuzz_regression_case(
        MlDsa87SettingsFuzzRegressionCaseOverrides::default(),
    );
    let strategy = arb_malformed_ml_dsa_87_settings_value();
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 128,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x87_u8; 32]),
    );
    let mut observed_kinds = BTreeSet::new();
    let mut observed_extra_keys = false;

    // Act
    let regression_value: serde_json::Value = serde_json::from_slice(
        &regression_case.raw_json_bytes,
    )
    .expect("persisted MlDsa87SettingsFuzzRegressionCase fixture contains valid UTF-8 JSON");
    let regression_outcome = admit_ml_dsa_87_settings(&deps, params, regression_value);

    // Assert
    let expected_regression_error = MlDsa87SettingsConfigurationRefusal::ExtraConfigurationKeys {
        unexpected_keys: build_unexpected_configuration_keys(
            UnexpectedConfigurationKeysParamsOverrides {
                primary_key: Some("secret_seed".to_owned()),
                additional_keys: Some(BTreeSet::new()),
            },
        ),
    };
    assert_eq!(regression_outcome, Err(expected_regression_error.clone()));
    assert!(
        !expected_regression_error
            .to_string()
            .contains("00112233445566778899aabbccddeeff"),
    );
    assert!(!format!("{expected_regression_error:?}").contains("00112233445566778899aabbccddeeff"),);

    for _ in 0..128_u32 {
        let tree = strategy
            .new_tree(&mut runner)
            .expect("arb_malformed_ml_dsa_87_settings_value builds a valid value tree");
        let generated = tree.current();
        let outcome = admit_ml_dsa_87_settings(&deps, params, generated.clone());
        let actual_kind = match generated {
            serde_json::Value::Null => MlDsa87SettingsUnexpectedJsonKind::Null,
            serde_json::Value::Bool(_) => MlDsa87SettingsUnexpectedJsonKind::Bool,
            serde_json::Value::Number(_) => MlDsa87SettingsUnexpectedJsonKind::Number,
            serde_json::Value::String(_) => MlDsa87SettingsUnexpectedJsonKind::String,
            serde_json::Value::Array(_) => MlDsa87SettingsUnexpectedJsonKind::Array,
            serde_json::Value::Object(entries) => {
                observed_extra_keys = true;
                let mut key_iter = entries.into_iter().map(|(key, _value)| key);
                let primary_key = key_iter.next().expect(
                    "arb_malformed_ml_dsa_87_settings_value objects contain at least one key",
                );
                let additional_keys: BTreeSet<String> = key_iter.collect();
                let expected_keys = build_unexpected_configuration_keys(
                    UnexpectedConfigurationKeysParamsOverrides {
                        primary_key: Some(primary_key),
                        additional_keys: Some(additional_keys),
                    },
                );
                assert!(!expected_keys.keys().is_empty());
                assert_eq!(
                    outcome,
                    Err(
                        MlDsa87SettingsConfigurationRefusal::ExtraConfigurationKeys {
                            unexpected_keys: expected_keys,
                        }
                    ),
                );
                continue;
            }
        };
        observed_kinds.insert(actual_kind);
        assert_eq!(
            outcome,
            Err(MlDsa87SettingsConfigurationRefusal::NonObjectDocument { actual_kind }),
        );
    }
    assert_eq!(
        observed_kinds,
        BTreeSet::from(MlDsa87SettingsUnexpectedJsonKind::ALL),
    );
    assert!(observed_extra_keys);
} // admit_ml_dsa_87_settings_replays_persisted_fuzz_regression_before_seeded_malformed_proptest

/// Covers: CR-03@v2, BRANCH-SETTINGS-VALUE-CONSTRUCT-AND-MEMBER-ID
/// Contract: MlDsa87Settings::new constructs the sealed settings value infallibly and member_identifier on MlDsa87Settings and both MlDsa87SettingsConfigurationRefusal variants projects SignatureIdentifier::MlDsa87.
/// Arrange: built MlDsa87SettingsParams alongside NonObjectDocument and ExtraConfigurationKeys refusal variants.
/// Act: construct MlDsa87Settings::new and query member_identifier on settings and both refusal variants.
/// Assert: constructed settings equals build_ml_dsa_87_settings, ML_DSA_87_MEMBER_IDENTIFIER and every member_identifier() return SignatureIdentifier::MlDsa87, and error types satisfy Send + Sync + 'static.
#[test]
fn ml_dsa_87_settings_and_refusals_project_member_identifier() {
    // Arrange
    assert_send_sync_static::<MlDsa87SettingsConfigurationRefusal>();
    assert_send_sync_static::<UnknownUnexpectedJsonKindNameError>();
    let params = build_ml_dsa_87_settings_params(MlDsa87SettingsParamsOverrides);
    let non_object_refusal = MlDsa87SettingsConfigurationRefusal::NonObjectDocument {
        actual_kind: MlDsa87SettingsUnexpectedJsonKind::Bool,
    };
    let extra_keys_refusal = MlDsa87SettingsConfigurationRefusal::ExtraConfigurationKeys {
        unexpected_keys: build_unexpected_configuration_keys(
            UnexpectedConfigurationKeysParamsOverrides::default(),
        ),
    };

    // Act
    let settings = MlDsa87Settings::new(params);
    let settings_member = settings.member_identifier();
    let non_object_member = non_object_refusal.member_identifier();
    let extra_keys_member = extra_keys_refusal.member_identifier();

    // Assert
    assert_eq!(
        settings,
        build_ml_dsa_87_settings(MlDsa87SettingsParamsOverrides)
    );
    assert_eq!(ML_DSA_87_MEMBER_IDENTIFIER, SignatureIdentifier::MlDsa87);
    assert_eq!(settings_member, SignatureIdentifier::MlDsa87);
    assert_eq!(non_object_member, SignatureIdentifier::MlDsa87);
    assert_eq!(extra_keys_member, SignatureIdentifier::MlDsa87);
} // ml_dsa_87_settings_and_refusals_project_member_identifier

/// Covers: CR-03@v2, BRANCH-UNEXPECTED-KEYS-CONSTRUCT-AND-PROJECT
/// Contract: UnexpectedConfigurationKeys::new merges primary_key into additional_keys infallibly with deduplication and canonical lexicographic order, and keys() / into_keys() project the non-empty BTreeSet.
/// Arrange: UnexpectedConfigurationKeysParams with primary_key "omega" overlapping out-of-order additional_keys {"delta", "omega", "alpha"}.
/// Act: construct UnexpectedConfigurationKeys::new, inspect keys(), and consume into_keys().
/// Assert: keys() is non-empty with canonical iteration ["alpha", "delta", "omega"], and into_keys() returns that exact BTreeSet.
#[test]
fn unexpected_configuration_keys_deduplicates_and_orders_keys_lexicographically() {
    // Arrange
    let params =
        build_unexpected_configuration_keys_params(UnexpectedConfigurationKeysParamsOverrides {
            primary_key: Some("omega".to_owned()),
            additional_keys: Some(BTreeSet::from([
                "delta".to_owned(),
                "omega".to_owned(),
                "alpha".to_owned(),
            ])),
        });

    // Act
    let unexpected = UnexpectedConfigurationKeys::new(params);
    let ordered_keys: Vec<String> = unexpected.keys().iter().cloned().collect();
    let owned_set = unexpected.into_keys();

    // Assert
    assert!(!ordered_keys.is_empty());
    assert_eq!(
        ordered_keys,
        vec!["alpha".to_owned(), "delta".to_owned(), "omega".to_owned()],
    );
    assert_eq!(
        owned_set,
        BTreeSet::from(["alpha".to_owned(), "delta".to_owned(), "omega".to_owned(),]),
    );
} // unexpected_configuration_keys_deduplicates_and_orders_keys_lexicographically

/// Covers: CR-03@v2, BRANCH-JSON-KIND-SPELLING, BRANCH-JSON-KIND-ADMIT-KNOWN-NAME
/// Contract: every closed variant of MlDsa87SettingsUnexpectedJsonKind has a distinct static lowercase spelling in ALL, and try_from_name / TryFrom<&str> admits each known spelling back to its unique variant.
/// Arrange: five-row case table pairing Null, Bool, Number, String, and Array with their exact lowercase spellings.
/// Act: evaluate name(), try_from_name, and TryFrom<&str> across every row and collect spellings into a BTreeSet.
/// Assert: ALL equals the five variants in declared order, all five spellings are distinct, name() matches each expected literal, and both admission paths return Ok(expected_kind).
#[test]
fn unexpected_json_kind_spellings_and_known_name_admissions_round_trip() {
    // Arrange
    let cases = [
        (
            "null_BRANCH-JSON-KIND-SPELLING_BRANCH-JSON-KIND-ADMIT-KNOWN-NAME",
            MlDsa87SettingsUnexpectedJsonKind::Null,
            "null",
        ),
        (
            "bool_BRANCH-JSON-KIND-SPELLING_BRANCH-JSON-KIND-ADMIT-KNOWN-NAME",
            MlDsa87SettingsUnexpectedJsonKind::Bool,
            "bool",
        ),
        (
            "number_BRANCH-JSON-KIND-SPELLING_BRANCH-JSON-KIND-ADMIT-KNOWN-NAME",
            MlDsa87SettingsUnexpectedJsonKind::Number,
            "number",
        ),
        (
            "string_BRANCH-JSON-KIND-SPELLING_BRANCH-JSON-KIND-ADMIT-KNOWN-NAME",
            MlDsa87SettingsUnexpectedJsonKind::String,
            "string",
        ),
        (
            "array_BRANCH-JSON-KIND-SPELLING_BRANCH-JSON-KIND-ADMIT-KNOWN-NAME",
            MlDsa87SettingsUnexpectedJsonKind::Array,
            "array",
        ),
    ];
    let mut distinct_spellings = BTreeSet::new();

    for (case_name, kind, expected_spelling) in cases {
        // Act
        let actual_spelling = kind.name();
        let admitted_direct = MlDsa87SettingsUnexpectedJsonKind::try_from_name(expected_spelling);
        let admitted_trait = MlDsa87SettingsUnexpectedJsonKind::try_from(expected_spelling);
        distinct_spellings.insert(actual_spelling);

        // Assert
        assert_eq!(actual_spelling, expected_spelling, "{case_name}");
        assert_eq!(admitted_direct, Ok(kind), "{case_name}");
        assert_eq!(admitted_trait, Ok(kind), "{case_name}");
    }

    assert_eq!(
        MlDsa87SettingsUnexpectedJsonKind::ALL,
        [
            MlDsa87SettingsUnexpectedJsonKind::Null,
            MlDsa87SettingsUnexpectedJsonKind::Bool,
            MlDsa87SettingsUnexpectedJsonKind::Number,
            MlDsa87SettingsUnexpectedJsonKind::String,
            MlDsa87SettingsUnexpectedJsonKind::Array,
        ],
    );
    assert_eq!(distinct_spellings.len(), 5);
} // unexpected_json_kind_spellings_and_known_name_admissions_round_trip

/// Covers: CR-03@v2, BRANCH-JSON-KIND-REFUSE-UNKNOWN-NAME
/// Contract: boundary names absent from MlDsa87SettingsUnexpectedJsonKind::ALL — including "object", uppercase text, whitespace-padded text, and empty text — are refused with UnknownUnexpectedJsonKindNameError preserving unrecognized_name.
/// Arrange: five-row case table spanning "object", "", "NULL", "integer", and " null ".
/// Act: evaluate MlDsa87SettingsUnexpectedJsonKind::try_from_name, TryFrom<&str>, UnknownUnexpectedJsonKindNameError::new, and unrecognized_name() across each case.
/// Assert: both admission paths return Err(expected_error), expected_error equals build_unknown_unexpected_json_kind_name_error, unrecognized_name() matches the input slice, Display includes the rejected text, and Error::source is None.
#[test]
fn unexpected_json_kind_refuses_object_and_unrecognized_names() {
    // Arrange
    let cases = [
        (
            "disallowed_object_kind_BRANCH-JSON-KIND-REFUSE-UNKNOWN-NAME",
            "object",
        ),
        ("empty_name_BRANCH-JSON-KIND-REFUSE-UNKNOWN-NAME", ""),
        (
            "uppercase_null_BRANCH-JSON-KIND-REFUSE-UNKNOWN-NAME",
            "NULL",
        ),
        (
            "non_json_kind_integer_BRANCH-JSON-KIND-REFUSE-UNKNOWN-NAME",
            "integer",
        ),
        ("padded_null_BRANCH-JSON-KIND-REFUSE-UNKNOWN-NAME", " null "),
    ];

    for (case_name, rejected_text) in cases {
        // Act
        let direct_outcome = MlDsa87SettingsUnexpectedJsonKind::try_from_name(rejected_text);
        let trait_outcome = MlDsa87SettingsUnexpectedJsonKind::try_from(rejected_text);
        let constructed_error = UnknownUnexpectedJsonKindNameError::new(
            build_unknown_unexpected_json_kind_name_error_params(
                UnknownUnexpectedJsonKindNameErrorParamsOverrides {
                    unrecognized_name: Some(rejected_text.to_owned()),
                },
            ),
        );

        // Assert
        let built_error = build_unknown_unexpected_json_kind_name_error(
            UnknownUnexpectedJsonKindNameErrorParamsOverrides {
                unrecognized_name: Some(rejected_text.to_owned()),
            },
        );
        assert_eq!(constructed_error, built_error, "{case_name}");
        assert_eq!(
            direct_outcome,
            Err(constructed_error.clone()),
            "{case_name}"
        );
        assert_eq!(trait_outcome, Err(constructed_error.clone()), "{case_name}");
        assert_eq!(
            constructed_error.unrecognized_name(),
            rejected_text,
            "{case_name}",
        );
        assert!(
            constructed_error.to_string().contains(rejected_text),
            "{case_name}",
        );
        assert!(constructed_error.source().is_none(), "{case_name}");
    }
} // unexpected_json_kind_refuses_object_and_unrecognized_names

/// Covers: CR-03@v2, BRANCH-CLOSED-SET-AND-VALUE-ORDER
/// Contract: derived PartialOrd and Ord order MlDsa87SettingsUnexpectedJsonKind strictly in ALL declaration order (Null < Bool < Number < String < Array) and order every ordered settings struct by its declared fields in declared order.
/// Arrange: out-of-order MlDsa87SettingsUnexpectedJsonKind variants and single-field variations across UnknownUnexpectedJsonKindNameErrorParams, MlDsa87SettingsParams, MlDsa87Settings, UnexpectedConfigurationKeysParams, UnexpectedConfigurationKeys, AdmitMlDsa87SettingsDeps, AdmitMlDsa87SettingsParams, AdmitMlDsa87SettingsSuccessReturn, and MlDsa87SettingsFuzzRegressionCase.
/// Act: compare pairs through PartialOrd / Ord and collect values into BTreeSet instances.
/// Assert: ALL is strictly ascending, BTreeSet over kinds iterates in exact ALL order, multi-field structs order by declared field precedence, and fieldless/unit-sealed values compare Ordering::Equal and deduplicate to length 1 in BTreeSet.
#[test]
fn closed_set_and_struct_values_obey_canonical_total_ordering() {
    // Arrange
    let reversed_kinds = [
        MlDsa87SettingsUnexpectedJsonKind::Array,
        MlDsa87SettingsUnexpectedJsonKind::String,
        MlDsa87SettingsUnexpectedJsonKind::Number,
        MlDsa87SettingsUnexpectedJsonKind::Bool,
        MlDsa87SettingsUnexpectedJsonKind::Null,
    ];
    let lower_name_params = build_unknown_unexpected_json_kind_name_error_params(
        UnknownUnexpectedJsonKindNameErrorParamsOverrides {
            unrecognized_name: Some("alpha".to_owned()),
        },
    );
    let higher_name_params = build_unknown_unexpected_json_kind_name_error_params(
        UnknownUnexpectedJsonKindNameErrorParamsOverrides {
            unrecognized_name: Some("zeta".to_owned()),
        },
    );
    let lower_primary_keys_params =
        build_unexpected_configuration_keys_params(UnexpectedConfigurationKeysParamsOverrides {
            primary_key: Some("alpha".to_owned()),
            additional_keys: Some(BTreeSet::from(["zeta".to_owned()])),
        });
    let higher_primary_keys_params =
        build_unexpected_configuration_keys_params(UnexpectedConfigurationKeysParamsOverrides {
            primary_key: Some("beta".to_owned()),
            additional_keys: Some(BTreeSet::from(["aaa".to_owned()])),
        });
    let same_primary_higher_additional_params =
        build_unexpected_configuration_keys_params(UnexpectedConfigurationKeysParamsOverrides {
            primary_key: Some("beta".to_owned()),
            additional_keys: Some(BTreeSet::from(["zzz".to_owned()])),
        });
    let lower_keys =
        build_unexpected_configuration_keys(UnexpectedConfigurationKeysParamsOverrides {
            primary_key: Some("alpha".to_owned()),
            additional_keys: Some(BTreeSet::new()),
        });
    let higher_keys =
        build_unexpected_configuration_keys(UnexpectedConfigurationKeysParamsOverrides {
            primary_key: Some("beta".to_owned()),
            additional_keys: Some(BTreeSet::new()),
        });
    let lower_regression =
        build_ml_dsa_87_settings_fuzz_regression_case(MlDsa87SettingsFuzzRegressionCaseOverrides {
            raw_json_bytes: Some(b"false".to_vec()),
        });
    let higher_regression =
        build_ml_dsa_87_settings_fuzz_regression_case(MlDsa87SettingsFuzzRegressionCaseOverrides {
            raw_json_bytes: Some(b"true".to_vec()),
        });
    let settings_params_a = build_ml_dsa_87_settings_params(MlDsa87SettingsParamsOverrides);
    let settings_params_b = build_ml_dsa_87_settings_params(MlDsa87SettingsParamsOverrides);
    let settings_a = build_ml_dsa_87_settings(MlDsa87SettingsParamsOverrides);
    let settings_b = build_ml_dsa_87_settings(MlDsa87SettingsParamsOverrides);
    let deps_a = build_admit_ml_dsa_87_settings_deps(AdmitMlDsa87SettingsDepsOverrides);
    let deps_b = build_admit_ml_dsa_87_settings_deps(AdmitMlDsa87SettingsDepsOverrides);
    let admit_params_a = build_admit_ml_dsa_87_settings_params(AdmitMlDsa87SettingsParamsOverrides);
    let admit_params_b = build_admit_ml_dsa_87_settings_params(AdmitMlDsa87SettingsParamsOverrides);
    let success_a = build_admit_ml_dsa_87_settings_success_return(
        AdmitMlDsa87SettingsSuccessReturnOverrides::default(),
    );
    let success_b = build_admit_ml_dsa_87_settings_success_return(
        AdmitMlDsa87SettingsSuccessReturnOverrides::default(),
    );

    // Act
    let ordered_kinds: Vec<MlDsa87SettingsUnexpectedJsonKind> =
        BTreeSet::from(reversed_kinds).into_iter().collect();
    let ordered_name_params: Vec<_> =
        BTreeSet::from([higher_name_params.clone(), lower_name_params.clone()])
            .into_iter()
            .collect();
    let ordered_keys_params: Vec<_> = BTreeSet::from([
        same_primary_higher_additional_params.clone(),
        higher_primary_keys_params.clone(),
        lower_primary_keys_params.clone(),
    ])
    .into_iter()
    .collect();
    let ordered_keys: Vec<_> = BTreeSet::from([higher_keys.clone(), lower_keys.clone()])
        .into_iter()
        .collect();
    let ordered_regressions: Vec<_> =
        BTreeSet::from([higher_regression.clone(), lower_regression.clone()])
            .into_iter()
            .collect();

    // Assert
    assert!(
        MlDsa87SettingsUnexpectedJsonKind::ALL
            .windows(2)
            .all(|pair| pair[0] < pair[1] && pair[0].partial_cmp(&pair[1]) == Some(Ordering::Less)),
    );
    assert_eq!(ordered_kinds, MlDsa87SettingsUnexpectedJsonKind::ALL);
    assert_eq!(
        ordered_name_params,
        vec![lower_name_params, higher_name_params]
    );
    assert_eq!(
        ordered_keys_params,
        vec![
            lower_primary_keys_params,
            higher_primary_keys_params,
            same_primary_higher_additional_params,
        ],
    );
    assert_eq!(ordered_keys, vec![lower_keys, higher_keys]);
    assert_eq!(
        ordered_regressions,
        vec![lower_regression, higher_regression]
    );
    assert_eq!(settings_params_a.cmp(&settings_params_b), Ordering::Equal);
    assert_eq!(
        BTreeSet::from([settings_params_a, settings_params_b]).len(),
        1,
    );
    assert_eq!(settings_a.cmp(&settings_b), Ordering::Equal);
    assert_eq!(BTreeSet::from([settings_a, settings_b]).len(), 1);
    assert_eq!(deps_a.cmp(&deps_b), Ordering::Equal);
    assert_eq!(BTreeSet::from([deps_a, deps_b]).len(), 1);
    assert_eq!(admit_params_a.cmp(&admit_params_b), Ordering::Equal);
    assert_eq!(BTreeSet::from([admit_params_a, admit_params_b]).len(), 1);
    assert_eq!(success_a.cmp(&success_b), Ordering::Equal);
    assert_eq!(BTreeSet::from([success_a, success_b]).len(), 1);
} // closed_set_and_struct_values_obey_canonical_total_ordering
