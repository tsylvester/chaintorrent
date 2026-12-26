//! Unit, property-based, and conformance tests for extra-key bounds, UTF-8 truncation, order independence, persisted regression replay, and seeded `proptest` coverage in [`super`] (`CR-09@v2`, `LC-13`).

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::num::NonZeroUsize;

use chain_forms_port::declaration::ChainFormsIdentifier;
use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestRng, TestRunner,
};

use crate::settings::{
    EvmChainFormsSettingsConformanceCheck, EvmChainFormsSettingsConformanceDepsOverrides,
    EvmChainFormsSettingsConformanceError, EvmChainFormsSettingsConformanceParamsOverrides,
    EvmChainFormsSettingsConformancePayloadOverrides, EvmChainFormsSettingsDepsOverrides,
    EvmChainFormsSettingsDocumentCorruptions, EvmChainFormsSettingsError,
    EvmChainFormsSettingsParamsOverrides, EvmChainFormsSettingsRefusalKind,
    EvmChainFormsSettingsRegressionCaseOverrides, MAX_REPORTED_KEY_BYTES,
    MAX_REPORTED_UNEXPECTED_KEYS, RunEvmChainFormsSettingsConformanceFn,
    admit_evm_chain_forms_settings, build_evm_chain_forms_settings_conformance_deps,
    build_evm_chain_forms_settings_conformance_params,
    build_evm_chain_forms_settings_conformance_payload, build_evm_chain_forms_settings_deps,
    build_evm_chain_forms_settings_params, build_evm_chain_forms_settings_regression_case,
    invalidate_evm_chain_forms_settings_document, malformed_evm_chain_forms_settings_strategy,
    mock_admit_evm_chain_forms_settings, persisted_evm_chain_forms_settings_regression_cases,
    run_evm_chain_forms_settings_conformance,
};

fn assert_no_secret_leak(case_label: &str, error: &EvmChainFormsSettingsError, secret: &str) {
    let display = error.to_string();
    let debug = format!("{error:?}");
    assert!(
        !display.contains(secret),
        "case `{case_label}` Display leaked JSON property value"
    );
    assert!(
        !debug.contains(secret),
        "case `{case_label}` Debug leaked JSON property value"
    );
}

/// Covers: CR-09@v2, LC-13, BRANCH-ADMIT-SETTINGS-REFUSE-EXTRA-KEYS@v2
/// Contract: admit_evm_chain_forms_settings refuses JSON objects with 1..=MAX_REPORTED_UNEXPECTED_KEYS keys each at most MAX_REPORTED_KEY_BYTES bytes, returning UnexpectedKeys with exact BTreeSet keys, exact NonZeroUsize count, truncated_key_names == false, and retaining zero property values.
/// Arrange: deps, params (Evm), and table covering single key, empty key "", exact 128-byte key, and exact 16 keys carrying nested secret sentinel values.
/// Act: invoke admit_evm_chain_forms_settings on each object.
/// Assert: each row returns Err(UnexpectedKeys { reported_keys, total_key_count, truncated_key_names: false }), kind == UnexpectedKeys, source is None, and Display/Debug omit the secret sentinel.
#[test]
fn admit_settings_refuses_unbounded_extra_keys_without_truncation_or_value_leaks() {
    // Arrange
    let deps = build_evm_chain_forms_settings_deps(EvmChainFormsSettingsDepsOverrides::default());
    let params =
        build_evm_chain_forms_settings_params(EvmChainFormsSettingsParamsOverrides::default());
    let secret = "SECRET_JSON_PROPERTY_VALUE_SENTINEL";
    let exact_128_key = "a".repeat(MAX_REPORTED_KEY_BYTES);
    let exact_16_keys: BTreeMap<String, serde_json::Value> = (0..MAX_REPORTED_UNEXPECTED_KEYS)
        .map(|index| {
            (
                format!("knob_{index:02}"),
                serde_json::json!({"nested_secret": secret, "depth": [secret]}),
            )
        })
        .collect();
    let exact_16_expected: BTreeSet<String> = exact_16_keys.keys().cloned().collect();

    let cases = [
        (
            "single_key_BRANCH-ADMIT-SETTINGS-REFUSE-EXTRA-KEYS@v2",
            BTreeMap::from([(
                "rpc_url".to_owned(),
                serde_json::Value::String(secret.to_owned()),
            )]),
            BTreeSet::from(["rpc_url".to_owned()]),
        ),
        (
            "empty_key_BRANCH-ADMIT-SETTINGS-REFUSE-EXTRA-KEYS@v2",
            BTreeMap::from([(String::new(), serde_json::json!({"k": secret}))]),
            BTreeSet::from([String::new()]),
        ),
        (
            "exact_128_byte_key_BRANCH-ADMIT-SETTINGS-REFUSE-EXTRA-KEYS@v2",
            BTreeMap::from([(
                exact_128_key.clone(),
                serde_json::Value::String(secret.to_owned()),
            )]),
            BTreeSet::from([exact_128_key]),
        ),
        (
            "exact_16_keys_BRANCH-ADMIT-SETTINGS-REFUSE-EXTRA-KEYS@v2",
            exact_16_keys,
            exact_16_expected,
        ),
    ];

    // Act & Assert
    for (label, entries, expected_keys) in cases {
        let total_key_count = NonZeroUsize::new(entries.len()).unwrap();
        let payload = invalidate_evm_chain_forms_settings_document(
            EvmChainFormsSettingsDocumentCorruptions {
                replacement_value: None,
                extra_entries: Some(entries),
            },
        );
        let outcome = admit_evm_chain_forms_settings(&deps, params, payload);

        assert_eq!(
            outcome,
            Err(EvmChainFormsSettingsError::UnexpectedKeys {
                reported_keys: expected_keys,
                total_key_count,
                truncated_key_names: false,
            }),
            "case `{label}`"
        );
        let err = outcome.unwrap_err();
        assert_eq!(
            err.kind(),
            EvmChainFormsSettingsRefusalKind::UnexpectedKeys,
            "case `{label}`"
        );
        assert!(err.source().is_none(), "case `{label}`");
        assert_no_secret_leak(label, &err, secret);
    }
} // admit_settings_refuses_unbounded_extra_keys_without_truncation_or_value_leaks

/// Covers: CR-09@v2, LC-13, BRANCH-ADMIT-SETTINGS-REFUSE-EXTRA-KEYS-BOUNDED@v2
/// Contract: admit_evm_chain_forms_settings bounds reported_keys to at most MAX_REPORTED_UNEXPECTED_KEYS lexicographically smallest keys truncated on valid UTF-8 boundaries at MAX_REPORTED_KEY_BYTES, sets truncated_key_names iff any reported key was truncated, stays deterministic across insertion order, and never retains property values.
/// Arrange: deps, params (Evm), and table covering >16 short keys (forward and reverse insertion), overlong 2/3/4-byte UTF-8 keys straddling byte 128, >16 keys with an evicted overlong key (truncated_key_names == false), >16 keys with a retained overlong key (truncated_key_names == true), and exact-plus-overlong prefix collision in both insertion orders.
/// Act: invoke admit_evm_chain_forms_settings on each object.
/// Assert: each row matches exact expected reported_keys, total_key_count, truncated_key_names, reported_keys.len() <= MAX_REPORTED_UNEXPECTED_KEYS, every reported key length <= MAX_REPORTED_KEY_BYTES, and Display/Debug omit the secret sentinel.
#[test]
fn admit_settings_bounds_wide_objects_and_multibyte_keys_deterministically() {
    // Arrange
    let deps = build_evm_chain_forms_settings_deps(EvmChainFormsSettingsDepsOverrides::default());
    let params =
        build_evm_chain_forms_settings_params(EvmChainFormsSettingsParamsOverrides::default());
    let secret = "BOUNDED_SECRET_VALUE_SENTINEL";

    let mut wide_forward = serde_json::Map::new();
    let mut wide_reverse = serde_json::Map::new();
    let wide_total = MAX_REPORTED_UNEXPECTED_KEYS.saturating_add(10);
    for index in 0..wide_total {
        wide_forward.insert(format!("k_{index:02}"), serde_json::json!(secret));
    }
    for index in (0..wide_total).rev() {
        wide_reverse.insert(format!("k_{index:02}"), serde_json::json!(secret));
    }
    let expected_wide_keys: BTreeSet<String> = (0..MAX_REPORTED_UNEXPECTED_KEYS)
        .map(|index| format!("k_{index:02}"))
        .collect();

    let mut evicted_overlong = BTreeMap::new();
    evicted_overlong.insert(
        format!("zzz_{}", "x".repeat(MAX_REPORTED_KEY_BYTES)),
        serde_json::json!(secret),
    );
    for index in 0..MAX_REPORTED_UNEXPECTED_KEYS {
        evicted_overlong.insert(format!("a_{index:02}"), serde_json::json!(secret));
    }
    let expected_evicted_keys: BTreeSet<String> = (0..MAX_REPORTED_UNEXPECTED_KEYS)
        .map(|index| format!("a_{index:02}"))
        .collect();

    let mut retained_overlong = BTreeMap::new();
    let small_overlong_key = format!("a0_{}", "q".repeat(MAX_REPORTED_KEY_BYTES));
    let small_overlong_prefix = format!("a0_{}", "q".repeat(125));
    retained_overlong.insert(small_overlong_key, serde_json::json!(secret));
    for index in 0..MAX_REPORTED_UNEXPECTED_KEYS {
        retained_overlong.insert(format!("b_{index:02}"), serde_json::json!(secret));
    }
    let mut expected_retained_keys: BTreeSet<String> = (0..MAX_REPORTED_UNEXPECTED_KEYS
        .saturating_sub(1))
        .map(|index| format!("b_{index:02}"))
        .collect();
    expected_retained_keys.insert(small_overlong_prefix);

    let two_byte_key = format!(
        "{}\u{00E9}",
        "a".repeat(MAX_REPORTED_KEY_BYTES.saturating_sub(1))
    );
    let three_byte_key = format!(
        "{}\u{4E2D}",
        "b".repeat(MAX_REPORTED_KEY_BYTES.saturating_sub(2))
    );
    let four_byte_key = format!(
        "{}\u{1F680}",
        "c".repeat(MAX_REPORTED_KEY_BYTES.saturating_sub(3))
    );
    let mut multibyte_map = BTreeMap::new();
    multibyte_map.insert(two_byte_key, serde_json::json!(secret));
    multibyte_map.insert(three_byte_key, serde_json::json!(secret));
    multibyte_map.insert(four_byte_key, serde_json::json!(secret));
    let expected_multibyte_keys =
        BTreeSet::from(["a".repeat(127), "b".repeat(126), "c".repeat(125)]);

    let exact_prefix = "p".repeat(MAX_REPORTED_KEY_BYTES);
    let longer_same_prefix = format!("{exact_prefix}suffix");
    let mut collision_a = serde_json::Map::new();
    collision_a.insert(exact_prefix.clone(), serde_json::json!(secret));
    collision_a.insert(longer_same_prefix.clone(), serde_json::json!(secret));
    let mut collision_b = serde_json::Map::new();
    collision_b.insert(longer_same_prefix, serde_json::json!(secret));
    collision_b.insert(exact_prefix.clone(), serde_json::json!(secret));

    let max_plus_one = MAX_REPORTED_UNEXPECTED_KEYS.saturating_add(1);
    let cases = [
        (
            "wide_forward_BRANCH-ADMIT-SETTINGS-REFUSE-EXTRA-KEYS-BOUNDED@v2",
            invalidate_evm_chain_forms_settings_document(
                EvmChainFormsSettingsDocumentCorruptions {
                    replacement_value: Some(serde_json::Value::Object(wide_forward)),
                    extra_entries: None,
                },
            ),
            expected_wide_keys.clone(),
            wide_total,
            false,
        ),
        (
            "wide_reverse_BRANCH-ADMIT-SETTINGS-REFUSE-EXTRA-KEYS-BOUNDED@v2",
            invalidate_evm_chain_forms_settings_document(
                EvmChainFormsSettingsDocumentCorruptions {
                    replacement_value: Some(serde_json::Value::Object(wide_reverse)),
                    extra_entries: None,
                },
            ),
            expected_wide_keys,
            wide_total,
            false,
        ),
        (
            "evicted_overlong_BRANCH-ADMIT-SETTINGS-REFUSE-EXTRA-KEYS-BOUNDED@v2",
            invalidate_evm_chain_forms_settings_document(
                EvmChainFormsSettingsDocumentCorruptions {
                    replacement_value: None,
                    extra_entries: Some(evicted_overlong),
                },
            ),
            expected_evicted_keys,
            max_plus_one,
            false,
        ),
        (
            "retained_overlong_BRANCH-ADMIT-SETTINGS-REFUSE-EXTRA-KEYS-BOUNDED@v2",
            invalidate_evm_chain_forms_settings_document(
                EvmChainFormsSettingsDocumentCorruptions {
                    replacement_value: None,
                    extra_entries: Some(retained_overlong),
                },
            ),
            expected_retained_keys,
            max_plus_one,
            true,
        ),
        (
            "multibyte_utf8_boundaries_BRANCH-ADMIT-SETTINGS-REFUSE-EXTRA-KEYS-BOUNDED@v2",
            invalidate_evm_chain_forms_settings_document(
                EvmChainFormsSettingsDocumentCorruptions {
                    replacement_value: None,
                    extra_entries: Some(multibyte_map),
                },
            ),
            expected_multibyte_keys,
            3,
            true,
        ),
        (
            "prefix_collision_exact_first_BRANCH-ADMIT-SETTINGS-REFUSE-EXTRA-KEYS-BOUNDED@v2",
            invalidate_evm_chain_forms_settings_document(
                EvmChainFormsSettingsDocumentCorruptions {
                    replacement_value: Some(serde_json::Value::Object(collision_a)),
                    extra_entries: None,
                },
            ),
            BTreeSet::from([exact_prefix.clone()]),
            2,
            true,
        ),
        (
            "prefix_collision_overlong_first_BRANCH-ADMIT-SETTINGS-REFUSE-EXTRA-KEYS-BOUNDED@v2",
            invalidate_evm_chain_forms_settings_document(
                EvmChainFormsSettingsDocumentCorruptions {
                    replacement_value: Some(serde_json::Value::Object(collision_b)),
                    extra_entries: None,
                },
            ),
            BTreeSet::from([exact_prefix]),
            2,
            true,
        ),
    ];

    // Act & Assert
    for (label, payload, expected_keys, expected_total, expected_truncated) in cases {
        let total_key_count = NonZeroUsize::new(expected_total).unwrap();
        let outcome = admit_evm_chain_forms_settings(&deps, params, payload);

        assert_eq!(
            outcome,
            Err(EvmChainFormsSettingsError::UnexpectedKeys {
                reported_keys: expected_keys,
                total_key_count,
                truncated_key_names: expected_truncated,
            }),
            "case `{label}`"
        );
        let err = outcome.unwrap_err();
        if let EvmChainFormsSettingsError::UnexpectedKeys { reported_keys, .. } = &err {
            assert!(reported_keys.len() <= MAX_REPORTED_UNEXPECTED_KEYS);
            assert!(
                reported_keys
                    .iter()
                    .all(|key| key.len() <= MAX_REPORTED_KEY_BYTES)
            );
        }
        assert_no_secret_leak(label, &err, secret);
    }
} // admit_settings_bounds_wide_objects_and_multibyte_keys_deterministically

/// Covers: CR-09@v2, LC-13, BRANCH-ADMIT-SETTINGS-REFUSE-NON-EVM-MEMBER@v2, BRANCH-ADMIT-SETTINGS-REFUSE-NON-OBJECT-DOCUMENT@v2, BRANCH-ADMIT-SETTINGS-REFUSE-EXTRA-KEYS@v2, BRANCH-ADMIT-SETTINGS-REFUSE-EXTRA-KEYS-BOUNDED@v2, BRANCH-ADMIT-SETTINGS-ACCEPT-EMPTY-OBJECT@v2
/// Contract: run_evm_chain_forms_settings_conformance replays persisted regressions ahead of deterministic seeded proptest samples across malformed_evm_chain_forms_settings_strategy, passes against admit_evm_chain_forms_settings, and refuses broken admission or invalid regression JSON.
/// Arrange: conformance deps for real admit_evm_chain_forms_settings and mock_admit_evm_chain_forms_settings, default deterministic params and persisted regression payload, plus an invalid-JSON regression payload.
/// Act: invoke run_evm_chain_forms_settings_conformance via RunEvmChainFormsSettingsConformanceFn and run shrinking proptest over malformed_evm_chain_forms_settings_strategy.
/// Assert: real admission returns Ok with cases_verified >= persisted_cases.len() + seeded_cases, mock admission fails with MalformedDocumentAccepted, invalid regression JSON fails with InvalidRegressionJson { case_index: 0 }, and every seeded proptest sample fails closed within bounds.
#[test]
fn conformance_runner_and_seeded_proptest_enforce_fail_closed_settings_bounds() {
    // Arrange
    let runner_fn: RunEvmChainFormsSettingsConformanceFn = run_evm_chain_forms_settings_conformance;
    let real_deps = build_evm_chain_forms_settings_conformance_deps(
        EvmChainFormsSettingsConformanceDepsOverrides::default(),
    );
    let mock_deps = build_evm_chain_forms_settings_conformance_deps(
        EvmChainFormsSettingsConformanceDepsOverrides {
            admit_settings: Some(mock_admit_evm_chain_forms_settings),
        },
    );
    let params = build_evm_chain_forms_settings_conformance_params(
        EvmChainFormsSettingsConformanceParamsOverrides::default(),
    );
    let payload = build_evm_chain_forms_settings_conformance_payload(
        EvmChainFormsSettingsConformancePayloadOverrides::default(),
    );
    let persisted_count = persisted_evm_chain_forms_settings_regression_cases().len();
    let bad_json_payload = build_evm_chain_forms_settings_conformance_payload(
        EvmChainFormsSettingsConformancePayloadOverrides {
            regression_cases: Some(vec![build_evm_chain_forms_settings_regression_case(
                EvmChainFormsSettingsRegressionCaseOverrides {
                    expected_member: Some(ChainFormsIdentifier::Evm),
                    raw_json_bytes: Some(b"{not valid json".to_vec()),
                },
            )]),
        },
    );

    // Act
    let real_outcome = runner_fn(&real_deps, params, payload.clone());
    let mock_outcome = runner_fn(&mock_deps, params, payload);
    let bad_json_outcome = runner_fn(&real_deps, params, bad_json_payload);

    let deps = build_evm_chain_forms_settings_deps(EvmChainFormsSettingsDepsOverrides::default());
    let evm_params =
        build_evm_chain_forms_settings_params(EvmChainFormsSettingsParamsOverrides::default());
    let mut prop_runner = TestRunner::new_with_rng(
        Config {
            cases: 64,
            failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
                "proptest-regressions",
            ))),
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed),
    );
    let prop_outcome = prop_runner.run(&malformed_evm_chain_forms_settings_strategy(), |doc| {
        let outcome = admit_evm_chain_forms_settings(&deps, evm_params, doc);
        match outcome {
            Err(EvmChainFormsSettingsError::NonObjectDocument { .. }) => Ok(()),
            Err(EvmChainFormsSettingsError::UnexpectedKeys { reported_keys, .. }) => {
                if reported_keys.len() > MAX_REPORTED_UNEXPECTED_KEYS {
                    return Err(TestCaseError::fail("reported_keys exceeded ceiling"));
                }
                if reported_keys
                    .iter()
                    .any(|key| key.len() > MAX_REPORTED_KEY_BYTES)
                {
                    return Err(TestCaseError::fail("reported key exceeded byte ceiling"));
                }
                Ok(())
            }
            Err(EvmChainFormsSettingsError::MemberMismatch { .. }) | Ok(_) => Err(
                TestCaseError::fail("malformed settings document not refused"),
            ),
        }
    });

    // Assert
    let summary = real_outcome.unwrap();
    let expected_min_cases =
        persisted_count.saturating_add(usize::try_from(params.seeded_cases).unwrap());
    assert!(summary.cases_verified >= expected_min_cases);
    assert_eq!(
        mock_outcome,
        Err(
            EvmChainFormsSettingsConformanceError::MalformedDocumentAccepted {
                check: EvmChainFormsSettingsConformanceCheck::MemberMismatch,
                expected_member: ChainFormsIdentifier::Pq,
            }
        )
    );
    assert_eq!(
        bad_json_outcome,
        Err(EvmChainFormsSettingsConformanceError::InvalidRegressionJson { case_index: 0 })
    );
    assert!(prop_outcome.is_ok(), "proptest failed: {prop_outcome:?}");
} // conformance_runner_and_seeded_proptest_enforce_fail_closed_settings_bounds
