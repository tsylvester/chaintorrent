//! Unit and property-based tests for `AES-256-CTR` zero-setting configuration admission (`CR-01`).

use std::cell::{Cell, RefCell};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use cipher_port::declaration::CipherIdentifier;
use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestRng, TestRunner,
};
use proptest::{prop_assert, prop_assert_eq};

use super::{
    AdmitSettingsDepsOverrides, AdmitSettingsFn, AdmitSettingsParamsOverrides,
    AdmitSettingsPayload, AdmitSettingsPayloadCorruptions, AdmitSettingsPayloadOverrides,
    AdmitSettingsSuccessReturnOverrides, Aes256CtrSettingsOverrides, Aes256CtrSettingsRefusal,
    SETTINGS_REGRESSION_CASES, SettingsRegressionCaseOverrides, UnexpectedJsonValueKind,
    admit_settings, arb_malformed_settings_document, build_admit_settings_deps,
    build_admit_settings_params, build_admit_settings_payload, build_admit_settings_success_return,
    build_aes_256_ctr_settings, build_empty_settings_document, build_settings_regression_case,
    invalidate_admit_settings_payload, mock_admit_settings,
};

const fn assert_send_sync_static_error<T: Error + Send + Sync + 'static>() {}

fn expected_refusal_for_malformed_document(
    case_label: &str,
    document: &serde_json::Value,
) -> Aes256CtrSettingsRefusal {
    match document {
        serde_json::Value::Null => Aes256CtrSettingsRefusal::NonObjectDocument {
            member: CipherIdentifier::Aes256Ctr,
            actual_kind: UnexpectedJsonValueKind::Null,
        },
        serde_json::Value::Bool(_) => Aes256CtrSettingsRefusal::NonObjectDocument {
            member: CipherIdentifier::Aes256Ctr,
            actual_kind: UnexpectedJsonValueKind::Boolean,
        },
        serde_json::Value::Number(_) => Aes256CtrSettingsRefusal::NonObjectDocument {
            member: CipherIdentifier::Aes256Ctr,
            actual_kind: UnexpectedJsonValueKind::Number,
        },
        serde_json::Value::String(_) => Aes256CtrSettingsRefusal::NonObjectDocument {
            member: CipherIdentifier::Aes256Ctr,
            actual_kind: UnexpectedJsonValueKind::Text,
        },
        serde_json::Value::Array(_) => Aes256CtrSettingsRefusal::NonObjectDocument {
            member: CipherIdentifier::Aes256Ctr,
            actual_kind: UnexpectedJsonValueKind::Array,
        },
        serde_json::Value::Object(entries) => {
            assert!(
                !entries.is_empty(),
                "case `{case_label}` malformed JSON object must contain at least one key"
            );
            let unexpected_keys: BTreeSet<String> = entries.keys().cloned().collect();
            Aes256CtrSettingsRefusal::UnexpectedKeys {
                member: CipherIdentifier::Aes256Ctr,
                unexpected_keys,
            }
        }
    }
}

/// Covers: CR-01, BRANCH-JSON-VALUE-KIND-NAME
/// Contract: UnexpectedJsonValueKind::ALL lists all five closed non-object JSON kinds in strictly ascending Ord order and name() maps each variant to its distinct static lowercase snake-case spelling.
/// Arrange: UnexpectedJsonValueKind::ALL and a reversed copy of all five variants.
/// Act: evaluate name() on every variant in ALL, collect distinct spellings into a BTreeSet, check adjacent Ord/PartialOrd comparisons, and sort the reversed array through a BTreeSet.
/// Assert: spellings equal ["null", "boolean", "number", "text", "array"] with 5 distinct entries, every adjacent pair satisfies left < right under Ord and PartialOrd, and BTreeSet reproduces ALL.
#[test]
fn unexpected_json_value_kind_all_order_and_distinct_names() {
    // Arrange
    let all_kinds = UnexpectedJsonValueKind::ALL;
    let reversed = [
        UnexpectedJsonValueKind::Array,
        UnexpectedJsonValueKind::Text,
        UnexpectedJsonValueKind::Number,
        UnexpectedJsonValueKind::Boolean,
        UnexpectedJsonValueKind::Null,
    ];

    // Act
    let spellings: Vec<&'static str> = all_kinds
        .into_iter()
        .map(UnexpectedJsonValueKind::name)
        .collect();
    let distinct_spellings: BTreeSet<&'static str> = spellings.iter().copied().collect();
    let ordered: Vec<UnexpectedJsonValueKind> = reversed
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(
        spellings,
        vec!["null", "boolean", "number", "text", "array"]
    );
    assert_eq!(distinct_spellings.len(), 5);
    for pair in all_kinds.windows(2) {
        assert!(pair[0] < pair[1]);
        assert_eq!(pair[0].cmp(&pair[1]), Ordering::Less);
        assert_eq!(pair[0].partial_cmp(&pair[1]), Some(Ordering::Less));
    }
    assert_eq!(ordered, all_kinds);
} // unexpected_json_value_kind_all_order_and_distinct_names

/// Covers: CR-01, BRANCH-PAYLOAD-ADMIT-EMPTY-OBJECT
/// Contract: AdmitSettingsPayload::try_from admits an empty JSON object {} and narrows it to AdmitSettingsPayload {}.
/// Arrange: empty JSON object from build_empty_settings_document and expected payload from build_admit_settings_payload.
/// Act: invoke AdmitSettingsPayload::try_from on the empty JSON object.
/// Assert: returns Ok(expected_payload).
#[test]
fn admit_settings_payload_try_from_admits_empty_json_object() {
    // Arrange
    let document = build_empty_settings_document();
    let expected = build_admit_settings_payload(AdmitSettingsPayloadOverrides::default());

    // Act
    let outcome = AdmitSettingsPayload::try_from(document);

    // Assert
    assert_eq!(outcome, Ok(expected));
} // admit_settings_payload_try_from_admits_empty_json_object

/// Covers: CR-01, BRANCH-PAYLOAD-REFUSE-NON-OBJECT, BRANCH-SETTINGS-MEMBER-ACCESSOR
/// Contract: AdmitSettingsPayload::try_from refuses every non-object JSON kind with NonObjectDocument carrying CipherIdentifier::Aes256Ctr and actual_kind while discarding raw JSON values.
/// Arrange: five-row table of Null, Boolean, Number, Text (with sentinel secret), and Array (with sentinel secret) constructed via invalidate_admit_settings_payload.
/// Act: invoke AdmitSettingsPayload::try_from on each non-object document and inspect member(), source(), Display, and Debug.
/// Assert: Aes256CtrSettingsRefusal satisfies Error + Send + Sync + 'static, each call returns the exact NonObjectDocument error with member() == CipherIdentifier::Aes256Ctr, source() is None, Display includes "aes_256_ctr" and actual_kind.name(), and neither Display nor Debug contains the sentinel secret.
#[test]
fn admit_settings_payload_try_from_refuses_every_non_object_kind() {
    // Arrange
    assert_send_sync_static_error::<Aes256CtrSettingsRefusal>();
    let sentinel = "SENTINEL_PAYLOAD_NON_OBJECT_SECRET";
    let cases = [
        (
            "null",
            serde_json::Value::Null,
            UnexpectedJsonValueKind::Null,
        ),
        (
            "boolean",
            serde_json::Value::Bool(true),
            UnexpectedJsonValueKind::Boolean,
        ),
        (
            "number",
            serde_json::json!(64),
            UnexpectedJsonValueKind::Number,
        ),
        (
            "text",
            serde_json::Value::String(String::from(sentinel)),
            UnexpectedJsonValueKind::Text,
        ),
        (
            "array",
            serde_json::json!([sentinel, 16]),
            UnexpectedJsonValueKind::Array,
        ),
    ];

    for (case_label, replacement, expected_kind) in cases {
        let document = invalidate_admit_settings_payload(AdmitSettingsPayloadCorruptions {
            replacement_document: Some(replacement),
            extra_entries: None,
        });
        let expected_error = Aes256CtrSettingsRefusal::NonObjectDocument {
            member: CipherIdentifier::Aes256Ctr,
            actual_kind: expected_kind,
        };

        // Act
        let outcome = AdmitSettingsPayload::try_from(document);

        // Assert
        assert_eq!(outcome, Err(expected_error), "case `{case_label}`");
        let err = outcome.expect_err("non-object JSON value must be refused");
        assert_eq!(
            err.member(),
            CipherIdentifier::Aes256Ctr,
            "case `{case_label}`"
        );
        assert!(err.source().is_none(), "case `{case_label}`");
        let display_rendered = err.to_string();
        let debug_rendered = format!("{err:?}");
        assert!(
            display_rendered.contains("aes_256_ctr"),
            "case `{case_label}` Display names member"
        );
        assert!(
            display_rendered.contains(expected_kind.name()),
            "case `{case_label}` Display names actual_kind"
        );
        assert!(
            !display_rendered.contains(sentinel),
            "case `{case_label}` Display omits sentinel secret"
        );
        assert!(
            !debug_rendered.contains(sentinel),
            "case `{case_label}` Debug omits sentinel secret"
        );
    }
} // admit_settings_payload_try_from_refuses_every_non_object_kind

/// Covers: CR-01, BRANCH-PAYLOAD-REFUSE-EXTRA-KEYS, BRANCH-SETTINGS-MEMBER-ACCESSOR
/// Contract: AdmitSettingsPayload::try_from refuses non-empty JSON objects with UnexpectedKeys holding deterministic ascending key names in BTreeSet<String> while dropping all JSON values.
/// Arrange: default corrupted payload and a multi-key object with out-of-order empty, ASCII cipher-parameter, and Unicode keys carrying sentinel secret values constructed via invalidate_admit_settings_payload.
/// Act: invoke AdmitSettingsPayload::try_from on both non-empty JSON objects and inspect key order, member(), source(), Display, and Debug.
/// Assert: default corruption returns UnexpectedKeys {"unexpected_setting"}, multi-key object returns exact ascending sequence ["", "block_bytes", "counter_layout", "iv_\u{00e9}", "key_bytes"], member() equals CipherIdentifier::Aes256Ctr, source() is None, Display includes "aes_256_ctr" and key names, and neither Display nor Debug contains the sentinel secret.
#[test]
fn admit_settings_payload_try_from_refuses_extra_keys_in_ascending_order() {
    // Arrange
    let sentinel = "SENTINEL_PAYLOAD_EXTRA_KEY_SECRET";
    let default_corrupt =
        invalidate_admit_settings_payload(AdmitSettingsPayloadCorruptions::default());
    let multi_corrupt = invalidate_admit_settings_payload(AdmitSettingsPayloadCorruptions {
        replacement_document: None,
        extra_entries: Some(BTreeMap::from([
            (
                String::from("key_bytes"),
                serde_json::Value::String(String::from(sentinel)),
            ),
            (
                String::from("iv_\u{00e9}"),
                serde_json::json!({ "nested": sentinel }),
            ),
            (String::new(), serde_json::json!([sentinel])),
            (
                String::from("counter_layout"),
                serde_json::Value::String(String::from("96/32")),
            ),
            (String::from("block_bytes"), serde_json::json!(16)),
        ])),
    });
    let expected_default = Aes256CtrSettingsRefusal::UnexpectedKeys {
        member: CipherIdentifier::Aes256Ctr,
        unexpected_keys: BTreeSet::from([String::from("unexpected_setting")]),
    };
    let expected_multi = Aes256CtrSettingsRefusal::UnexpectedKeys {
        member: CipherIdentifier::Aes256Ctr,
        unexpected_keys: BTreeSet::from([
            String::new(),
            String::from("block_bytes"),
            String::from("counter_layout"),
            String::from("iv_\u{00e9}"),
            String::from("key_bytes"),
        ]),
    };

    // Act
    let default_outcome = AdmitSettingsPayload::try_from(default_corrupt);
    let multi_outcome = AdmitSettingsPayload::try_from(multi_corrupt);

    // Assert
    assert_eq!(default_outcome, Err(expected_default));
    assert_eq!(multi_outcome, Err(expected_multi));
    let err = multi_outcome.expect_err("multi-key JSON object must be refused");
    assert_eq!(err.member(), CipherIdentifier::Aes256Ctr);
    assert!(err.source().is_none());
    let display_rendered = err.to_string();
    let debug_rendered = format!("{err:?}");
    if let Aes256CtrSettingsRefusal::UnexpectedKeys {
        unexpected_keys, ..
    } = err
    {
        let ordered: Vec<String> = unexpected_keys.into_iter().collect();
        assert_eq!(
            ordered,
            vec![
                String::new(),
                String::from("block_bytes"),
                String::from("counter_layout"),
                String::from("iv_\u{00e9}"),
                String::from("key_bytes"),
            ]
        );
    }
    assert!(display_rendered.contains("aes_256_ctr"));
    assert!(display_rendered.contains("block_bytes"));
    assert!(display_rendered.contains("counter_layout"));
    assert!(display_rendered.contains("iv_\u{00e9}"));
    assert!(display_rendered.contains("key_bytes"));
    assert!(!display_rendered.contains(sentinel));
    assert!(!debug_rendered.contains(sentinel));
} // admit_settings_payload_try_from_refuses_extra_keys_in_ascending_order

/// Covers: CR-01, BRANCH-ADMIT-EMPTY-SETTINGS, BRANCH-SETTINGS-MEMBER-ACCESSOR
/// Contract: admit_settings admits an empty JSON object {} and constructs Aes256CtrSettings bound to CipherIdentifier::Aes256Ctr, matching builders and mock_admit_settings.
/// Arrange: built AdmitSettingsDeps, AdmitSettingsParams, empty JSON object, built Aes256CtrSettings and AdmitSettingsSuccessReturn, and AdmitSettingsFn function pointers for admit_settings and mock_admit_settings.
/// Act: invoke admit_settings and mock_admit_settings via AdmitSettingsFn, read settings.member(), and compare two built settings values under Ord and BTreeSet.
/// Assert: both return Ok(expected), settings.member() equals CipherIdentifier::Aes256Ctr ("aes_256_ctr"), Ord yields Ordering::Equal, and BTreeSet deduplicates equal settings to length 1.
#[test]
fn admit_settings_admits_empty_object_and_binds_aes_256_ctr_member() {
    // Arrange
    let deps = build_admit_settings_deps(AdmitSettingsDepsOverrides::default());
    let params = build_admit_settings_params(AdmitSettingsParamsOverrides::default());
    let document = build_empty_settings_document();
    let first_settings = build_aes_256_ctr_settings(Aes256CtrSettingsOverrides::default());
    let second_settings = build_aes_256_ctr_settings(Aes256CtrSettingsOverrides::default());
    let expected = build_admit_settings_success_return(AdmitSettingsSuccessReturnOverrides {
        settings: Some(first_settings),
    });
    let admit_fn: AdmitSettingsFn = admit_settings;
    let mock_fn: AdmitSettingsFn = mock_admit_settings;

    // Act
    let outcome = admit_fn(&deps, params, document);
    let mock_outcome = mock_fn(&deps, params, serde_json::Value::Null);
    let ordering = first_settings.cmp(&second_settings);
    let deduped = BTreeSet::from([first_settings, second_settings]);

    // Assert
    assert_eq!(outcome, Ok(expected));
    assert_eq!(mock_outcome, Ok(expected));
    let admitted = outcome.expect("empty JSON object must be admitted");
    assert_eq!(admitted.settings.member(), CipherIdentifier::Aes256Ctr);
    assert_eq!(admitted.settings.member().name(), "aes_256_ctr");
    assert_eq!(ordering, Ordering::Equal);
    assert_eq!(deduped.len(), 1);
} // admit_settings_admits_empty_object_and_binds_aes_256_ctr_member

/// Covers: CR-01, BRANCH-REFUSE-NON-OBJECT-SETTINGS, BRANCH-SETTINGS-MEMBER-ACCESSOR
/// Contract: admit_settings propagates NonObjectDocument unchanged for every non-object JSON kind without constructing Aes256CtrSettings or leaking raw JSON values.
/// Arrange: built deps, params, and five-row table across Null, Boolean, Number, Text (with sentinel secret), and Array (with sentinel secret) via invalidate_admit_settings_payload.
/// Act: invoke admit_settings(&deps, params, document) on each non-object document and inspect member(), source(), Display, and Debug.
/// Assert: each returns the exact NonObjectDocument error with member() == CipherIdentifier::Aes256Ctr, source() is None, Display includes "aes_256_ctr" and actual_kind.name(), and neither Display nor Debug contains the sentinel secret.
#[test]
fn admit_settings_refuses_non_object_documents_without_leaking_values() {
    // Arrange
    let deps = build_admit_settings_deps(AdmitSettingsDepsOverrides::default());
    let params = build_admit_settings_params(AdmitSettingsParamsOverrides::default());
    let sentinel = "SENTINEL_ADMIT_NON_OBJECT_SECRET";
    let cases = [
        (
            "null",
            serde_json::Value::Null,
            UnexpectedJsonValueKind::Null,
        ),
        (
            "boolean",
            serde_json::Value::Bool(false),
            UnexpectedJsonValueKind::Boolean,
        ),
        (
            "number",
            serde_json::json!(-256),
            UnexpectedJsonValueKind::Number,
        ),
        (
            "text",
            serde_json::Value::String(String::from(sentinel)),
            UnexpectedJsonValueKind::Text,
        ),
        (
            "array",
            serde_json::json!([sentinel, true]),
            UnexpectedJsonValueKind::Array,
        ),
    ];

    for (case_label, replacement, expected_kind) in cases {
        let document = invalidate_admit_settings_payload(AdmitSettingsPayloadCorruptions {
            replacement_document: Some(replacement),
            extra_entries: None,
        });
        let expected_error = Aes256CtrSettingsRefusal::NonObjectDocument {
            member: CipherIdentifier::Aes256Ctr,
            actual_kind: expected_kind,
        };

        // Act
        let outcome = admit_settings(&deps, params, document);

        // Assert
        assert_eq!(outcome, Err(expected_error), "case `{case_label}`");
        let err = outcome.expect_err("non-object settings document must be refused");
        assert_eq!(
            err.member(),
            CipherIdentifier::Aes256Ctr,
            "case `{case_label}`"
        );
        assert!(err.source().is_none(), "case `{case_label}`");
        let display_rendered = err.to_string();
        let debug_rendered = format!("{err:?}");
        assert!(
            display_rendered.contains("aes_256_ctr"),
            "case `{case_label}` Display names member"
        );
        assert!(
            display_rendered.contains(expected_kind.name()),
            "case `{case_label}` Display names actual_kind"
        );
        assert!(
            !display_rendered.contains(sentinel),
            "case `{case_label}` Display omits sentinel secret"
        );
        assert!(
            !debug_rendered.contains(sentinel),
            "case `{case_label}` Debug omits sentinel secret"
        );
    }
} // admit_settings_refuses_non_object_documents_without_leaking_values

/// Covers: CR-01, BRANCH-REFUSE-EXTRA-KEYS-SETTINGS, BRANCH-SETTINGS-MEMBER-ACCESSOR
/// Contract: admit_settings propagates UnexpectedKeys unchanged with deterministic ascending key names and zero JSON values for any non-empty JSON object.
/// Arrange: built deps, params, default extra-key document, and multi-key document with cipher-parameter and Unicode keys carrying sentinel secret values constructed via invalidate_admit_settings_payload.
/// Act: invoke admit_settings on both non-empty JSON objects and inspect member(), source(), Display, and Debug.
/// Assert: default corruption returns UnexpectedKeys {"unexpected_setting"}, multi-key document returns UnexpectedKeys with sorted keys ["", "counter_bits", "iv_bits", "max_addressable_bytes", "\u{03BB}_iv"], member() equals CipherIdentifier::Aes256Ctr, source() is None, and neither Display nor Debug contains the sentinel secret.
#[test]
fn admit_settings_refuses_extra_keys_without_leaking_values() {
    // Arrange
    let deps = build_admit_settings_deps(AdmitSettingsDepsOverrides::default());
    let params = build_admit_settings_params(AdmitSettingsParamsOverrides::default());
    let sentinel = "SENTINEL_ADMIT_EXTRA_KEY_SECRET";
    let default_corrupt =
        invalidate_admit_settings_payload(AdmitSettingsPayloadCorruptions::default());
    let multi_corrupt = invalidate_admit_settings_payload(AdmitSettingsPayloadCorruptions {
        replacement_document: None,
        extra_entries: Some(BTreeMap::from([
            (
                String::from("max_addressable_bytes"),
                serde_json::Value::String(String::from(sentinel)),
            ),
            (
                String::from("\u{03BB}_iv"),
                serde_json::json!({ "raw_key": sentinel }),
            ),
            (String::from("iv_bits"), serde_json::json!(96)),
            (String::new(), serde_json::json!([sentinel])),
            (String::from("counter_bits"), serde_json::json!(32)),
        ])),
    });
    let expected_default = Aes256CtrSettingsRefusal::UnexpectedKeys {
        member: CipherIdentifier::Aes256Ctr,
        unexpected_keys: BTreeSet::from([String::from("unexpected_setting")]),
    };
    let expected_multi = Aes256CtrSettingsRefusal::UnexpectedKeys {
        member: CipherIdentifier::Aes256Ctr,
        unexpected_keys: BTreeSet::from([
            String::new(),
            String::from("counter_bits"),
            String::from("iv_bits"),
            String::from("max_addressable_bytes"),
            String::from("\u{03BB}_iv"),
        ]),
    };

    // Act
    let default_outcome = admit_settings(&deps, params, default_corrupt);
    let multi_outcome = admit_settings(&deps, params, multi_corrupt);

    // Assert
    assert_eq!(default_outcome, Err(expected_default));
    assert_eq!(multi_outcome, Err(expected_multi));
    let err = multi_outcome.expect_err("multi-key settings document must be refused");
    assert_eq!(err.member(), CipherIdentifier::Aes256Ctr);
    assert!(err.source().is_none());
    let display_rendered = err.to_string();
    let debug_rendered = format!("{err:?}");
    assert!(display_rendered.contains("aes_256_ctr"));
    assert!(display_rendered.contains("counter_bits"));
    assert!(display_rendered.contains("iv_bits"));
    assert!(display_rendered.contains("max_addressable_bytes"));
    assert!(display_rendered.contains("\u{03BB}_iv"));
    assert!(!display_rendered.contains(sentinel));
    assert!(!debug_rendered.contains(sentinel));
} // admit_settings_refuses_extra_keys_without_leaking_values

/// Covers: CR-01, BRANCH-PAYLOAD-REFUSE-NON-OBJECT, BRANCH-PAYLOAD-REFUSE-EXTRA-KEYS, BRANCH-REFUSE-NON-OBJECT-SETTINGS, BRANCH-REFUSE-EXTRA-KEYS-SETTINGS, BRANCH-SETTINGS-MEMBER-ACCESSOR
/// Contract: persisted SettingsRegressionCase fixtures replayed ahead of seeded samples and every shrinking sample from arb_malformed_settings_document are refused identically by AdmitSettingsPayload::try_from and admit_settings with exact Aes256CtrSettingsRefusal values and secret-free diagnostics.
/// Arrange: built deps, params, SETTINGS_REGRESSION_CASES plus default build_settings_regression_case fixture, arb_malformed_settings_document(), and a ChaCha-seeded proptest TestRunner configured with FileFailurePersistence::SourceParallel("proptest-regressions") over 64 bounded cases.
/// Act: replay all persisted SettingsRegressionCase fixtures first, then execute the 64-case shrinking proptest run across both AdmitSettingsPayload::try_from and admit_settings.
/// Assert: every persisted regression fixture parses and fails closed with exact NonObjectDocument or UnexpectedKeys, member() == CipherIdentifier::Aes256Ctr, source() is None, Display omits all SENTINEL_ values, and the 64-case proptest run succeeds covering non-object kinds and non-empty objects.
#[test]
fn persisted_regressions_and_seeded_malformed_documents_are_refused() {
    // Arrange
    let deps = build_admit_settings_deps(AdmitSettingsDepsOverrides::default());
    let params = build_admit_settings_params(AdmitSettingsParamsOverrides::default());
    let default_case = build_settings_regression_case(SettingsRegressionCaseOverrides::default());
    let persisted_cases: Vec<_> = SETTINGS_REGRESSION_CASES
        .iter()
        .copied()
        .chain(std::iter::once(default_case))
        .collect();
    let strategy = arb_malformed_settings_document();
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 64,
            source_file: Some(file!()),
            failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
                "proptest-regressions",
            ))),
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0xA2_u8; 32]),
    );

    // Act
    let regression_outcomes: Vec<_> = persisted_cases
        .iter()
        .map(|fixture| {
            let document: serde_json::Value = serde_json::from_str(fixture.raw_json)
                .expect("persisted SettingsRegressionCase raw_json must parse as valid JSON");
            let expected = expected_refusal_for_malformed_document(fixture.case_name, &document);
            let payload_outcome = AdmitSettingsPayload::try_from(document.clone());
            let admit_outcome = admit_settings(&deps, params, document);
            (fixture.case_name, expected, payload_outcome, admit_outcome)
        })
        .collect();

    let observed_non_object_kinds = RefCell::new(BTreeSet::new());
    let observed_extra_keys_count = Cell::new(0_usize);
    let proptest_result = runner.run(&strategy, |document| {
        prop_assert!(
            !matches!(&document, serde_json::Value::Object(entries) if entries.is_empty()),
            "generated malformed JSON object must contain at least one key"
        );
        let expected = expected_refusal_for_malformed_document("proptest_malformed", &document);
        let payload_outcome = AdmitSettingsPayload::try_from(document.clone());
        let admit_outcome = admit_settings(&deps, params, document);
        prop_assert_eq!(payload_outcome, Err(expected.clone()));
        prop_assert_eq!(admit_outcome.clone(), Err(expected));
        let Err(err) = admit_outcome else {
            return Err(TestCaseError::fail(
                "generated malformed document must be refused",
            ));
        };
        prop_assert_eq!(err.member(), CipherIdentifier::Aes256Ctr);
        prop_assert!(err.source().is_none());
        let display_rendered = err.to_string();
        prop_assert!(display_rendered.contains("aes_256_ctr"));
        prop_assert!(!display_rendered.contains("SENTINEL_SECRET_KEY_MATERIAL"));
        match &err {
            Aes256CtrSettingsRefusal::NonObjectDocument { actual_kind, .. } => {
                observed_non_object_kinds.borrow_mut().insert(*actual_kind);
            }
            Aes256CtrSettingsRefusal::UnexpectedKeys { .. } => {
                observed_extra_keys_count.set(observed_extra_keys_count.get().saturating_add(1));
            }
        }
        Ok(())
    });

    // Assert
    assert!(persisted_cases.len() >= 9);
    for (case_name, expected, payload_outcome, admit_outcome) in regression_outcomes {
        assert_eq!(
            payload_outcome,
            Err(expected.clone()),
            "regression `{case_name}` payload"
        );
        assert_eq!(
            admit_outcome,
            Err(expected),
            "regression `{case_name}` admit"
        );
        let err = admit_outcome.expect_err("persisted regression case must be refused");
        assert_eq!(err.member(), CipherIdentifier::Aes256Ctr);
        assert!(err.source().is_none());
        let display_rendered = err.to_string();
        assert!(display_rendered.contains("aes_256_ctr"));
        assert!(!display_rendered.contains("SENTINEL_"));
    }
    assert!(
        proptest_result.is_ok(),
        "seeded proptest run failed: {proptest_result:?}"
    );
    assert_eq!(
        observed_non_object_kinds.into_inner(),
        UnexpectedJsonValueKind::ALL.into_iter().collect()
    );
    assert!(observed_extra_keys_count.get() > 0);
} // persisted_regressions_and_seeded_malformed_documents_are_refused
