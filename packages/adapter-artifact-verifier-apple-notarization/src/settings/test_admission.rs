//! Unit tests covering JSON value admission, raw byte-slice admission, duplicate-key detection, `proptest` valid/malformed strategies, and persisted regression case replay for [`super`].

use std::error::Error;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use serde_json::{Map, Value, json};

use super::{
    AppleNotarizationSettingsDomain, AppleNotarizationSettingsField,
    AppleNotarizationVerifierSettings, AppleNotarizationVerifierSettingsAdmissionDeps,
    AppleNotarizationVerifierSettingsAdmissionParams,
    AppleNotarizationVerifierSettingsConstructorParamsOverrides,
    AppleNotarizationVerifierSettingsError, HistoricalSignerPolicy, MAX_SETTINGS_DOCUMENT_BYTES,
    MAX_SETTINGS_JSON_DEPTH, MAX_SETTINGS_TOP_LEVEL_KEYS, MIN_SETTINGS_DOCUMENT_BYTES,
    StapledTicketPolicy, admit_apple_notarization_verifier_settings,
    admit_apple_notarization_verifier_settings_bytes,
    arb_apple_notarization_verifier_settings_bytes, arb_apple_notarization_verifier_settings_json,
    arb_malformed_apple_notarization_verifier_settings_bytes,
    arb_malformed_apple_notarization_verifier_settings_json,
    build_apple_notarization_verifier_settings_bytes,
    build_apple_notarization_verifier_settings_json,
    persisted_apple_notarization_verifier_settings_regression_cases,
};

/// Covers: XA-01, BRANCH-ADMIT-VALUE-REFUSE-JSON-DEPTH, BRANCH-ADMIT-VALUE-REFUSE-NON-OBJECT-ROOT, BRANCH-ADMIT-VALUE-REFUSE-EXCESS-KEYS, BRANCH-ADMIT-VALUE-REFUSE-UNKNOWN-KEY
/// Contract: `admit_apple_notarization_verifier_settings` refuses JSON nesting depth `> 4`, non-object roots, `> 16` top-level keys, and unknown keys fail-closed.
/// Arrange: JSON payloads with depth 5, array root, 17 top-level keys, and an unrecognized key.
/// Act: call `admit_apple_notarization_verifier_settings` on each payload.
/// Assert: each call returns the exact expected structural refusal variant with `Error::source() == None`.
#[test]
fn admit_value_refuses_depth_non_object_excess_keys_and_unknown_key() {
    // Arrange
    let deps = AppleNotarizationVerifierSettingsAdmissionDeps {};
    let params = AppleNotarizationVerifierSettingsAdmissionParams {};
    let too_deep = json!({"a": {"b": {"c": {"d": {}}}}});
    let non_object = json!([1, 2, 3]);
    let mut excess_map = Map::new();
    for idx in 0..=MAX_SETTINGS_TOP_LEVEL_KEYS {
        excess_map.insert(format!("k{idx}"), Value::from(1_u64));
    }
    let excess_keys = Value::Object(excess_map);
    let unknown_key = json!({"rogue_setting": true});

    // Act
    let r_deep = admit_apple_notarization_verifier_settings(&deps, params, &too_deep);
    let r_non_obj = admit_apple_notarization_verifier_settings(&deps, params, &non_object);
    let r_excess = admit_apple_notarization_verifier_settings(&deps, params, &excess_keys);
    let r_unknown = admit_apple_notarization_verifier_settings(&deps, params, &unknown_key);

    // Assert
    assert_eq!(
        r_deep,
        Err(
            AppleNotarizationVerifierSettingsError::JsonDepthExceedsMaximum {
                max_depth: MAX_SETTINGS_JSON_DEPTH,
                actual_depth: MAX_SETTINGS_JSON_DEPTH.saturating_add(1),
            }
        )
    );
    assert_eq!(
        r_non_obj,
        Err(AppleNotarizationVerifierSettingsError::RootNotJsonObject)
    );
    assert_eq!(
        r_excess,
        Err(
            AppleNotarizationVerifierSettingsError::TopLevelKeyCountExceedsMaximum {
                max_keys: MAX_SETTINGS_TOP_LEVEL_KEYS,
                actual_keys: MAX_SETTINGS_TOP_LEVEL_KEYS.saturating_add(1),
            }
        )
    );
    assert_eq!(
        r_unknown,
        Err(AppleNotarizationVerifierSettingsError::UnknownSettingKey {
            key: "rogue_setting".to_owned(),
        })
    );
    if let Err(err) = r_unknown {
        assert!(err.source().is_none());
    }
}

/// Covers: XA-01, XA-08@v2, S30@v2, BRANCH-ADMIT-VALUE-REFUSE-INVALID-FIELD-TYPE, BRANCH-ADMIT-VALUE-REFUSE-UNKNOWN-CLOSED-IDENTIFIER
/// Contract: `admit_apple_notarization_verifier_settings` refuses wrong JSON value types on any recognized key and unrecognized string spellings on closed identifier fields.
/// Arrange: JSON objects carrying wrong scalar types (float, negative, int-for-string, string-for-int) and unknown spellings for `schema_version`, `stapled_ticket_policy`, and `historical_signer_policy`.
/// Act: invoke `admit_apple_notarization_verifier_settings` on each payload.
/// Assert: each payload returns the exact `InvalidFieldType` or `UnknownIdentifierName` refusal naming the offending field or domain.
#[test]
fn admit_value_refuses_invalid_field_types_and_unknown_closed_identifiers() {
    // Arrange
    let deps = AppleNotarizationVerifierSettingsAdmissionDeps {};
    let params = AppleNotarizationVerifierSettingsAdmissionParams {};
    let type_cases = [
        (
            json!({"schema_version": 1}),
            AppleNotarizationSettingsField::SchemaVersion,
        ),
        (
            json!({"trusted_root_id": 42}),
            AppleNotarizationSettingsField::TrustedRootId,
        ),
        (
            json!({"stapled_ticket_policy": true}),
            AppleNotarizationSettingsField::TicketPolicy,
        ),
        (
            json!({"min_notarization_ticket_version": -1}),
            AppleNotarizationSettingsField::MinTicketVersion,
        ),
        (
            json!({"historical_signer_policy": 0}),
            AppleNotarizationSettingsField::SignerLifecycle,
        ),
        (
            json!({"max_trusted_signer_keys": "64"}),
            AppleNotarizationSettingsField::TrustedKeyLimit,
        ),
        (
            json!({"max_certificate_chain_depth": 2.5}),
            AppleNotarizationSettingsField::CertChainDepth,
        ),
        (
            json!({"max_artifact_bytes": 1.25}),
            AppleNotarizationSettingsField::ArtifactByteCeiling,
        ),
        (
            json!({"max_signature_bundle_bytes": null}),
            AppleNotarizationSettingsField::BundleByteCeiling,
        ),
        (
            json!({"max_notarization_receipt_bytes": []}),
            AppleNotarizationSettingsField::ReceiptByteCeiling,
        ),
        (
            json!({"max_clock_skew_millis": -5}),
            AppleNotarizationSettingsField::ClockSkewMillis,
        ),
        (
            json!({"call_deadline_millis": "1000"}),
            AppleNotarizationSettingsField::CallDeadlineMillis,
        ),
        (
            json!({"max_retry_attempts": false}),
            AppleNotarizationSettingsField::RetryAttempts,
        ),
        (
            json!({"retry_initial_backoff_millis": {}}),
            AppleNotarizationSettingsField::InitialBackoffMillis,
        ),
        (
            json!({"retry_max_backoff_millis": 1.1}),
            AppleNotarizationSettingsField::MaxBackoffMillis,
        ),
        (
            json!({"retry_jitter_ratio_bps": -10}),
            AppleNotarizationSettingsField::JitterRatioBps,
        ),
    ];
    let unknown_version = json!({"schema_version": "v2"});
    let unknown_ticket = json!({"stapled_ticket_policy": "disabled"});
    let unknown_signer = json!({"historical_signer_policy": "allow_revoked"});

    // Act
    let type_results: Vec<_> = type_cases
        .iter()
        .map(|(payload, _)| admit_apple_notarization_verifier_settings(&deps, params, payload))
        .collect();
    let r_version = admit_apple_notarization_verifier_settings(&deps, params, &unknown_version);
    let r_ticket = admit_apple_notarization_verifier_settings(&deps, params, &unknown_ticket);
    let r_signer = admit_apple_notarization_verifier_settings(&deps, params, &unknown_signer);

    // Assert
    for (result, (_, field)) in type_results.into_iter().zip(type_cases) {
        assert_eq!(
            result,
            Err(AppleNotarizationVerifierSettingsError::InvalidFieldType { field })
        );
    }
    assert_eq!(
        r_version,
        Err(
            AppleNotarizationVerifierSettingsError::UnknownIdentifierName {
                domain: AppleNotarizationSettingsDomain::SchemaVersion,
                unrecognized_name: "v2".to_owned(),
            }
        )
    );
    assert_eq!(
        r_ticket,
        Err(
            AppleNotarizationVerifierSettingsError::UnknownIdentifierName {
                domain: AppleNotarizationSettingsDomain::TicketPolicy,
                unrecognized_name: "disabled".to_owned(),
            }
        )
    );
    assert_eq!(
        r_signer,
        Err(
            AppleNotarizationVerifierSettingsError::UnknownIdentifierName {
                domain: AppleNotarizationSettingsDomain::SignerLifecycle,
                unrecognized_name: "allow_revoked".to_owned(),
            }
        )
    );
}

/// Covers: XA-01, SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-ADMIT-VALUE-PROPAGATE-CONSTRUCTOR-REFUSAL, BRANCH-ADMIT-VALUE-SUCCESS
/// Contract: `admit_apple_notarization_verifier_settings` propagates constructor refusals unchanged, admits `{}` as fail-closed shipped defaults, and admits fully specified valid objects.
/// Arrange: an empty object `{}`, a custom valid object, and an object with `retry_max_backoff_millis > call_deadline_millis`.
/// Act: invoke `admit_apple_notarization_verifier_settings` on each payload.
/// Assert: `{}` equals `shipped_defaults()`, custom valid object preserves all overrides, and the invalid schedule propagates `MaxBackoffExceedsCallDeadline`.
#[test]
fn admit_value_succeeds_on_defaults_and_custom_and_propagates_constructor_refusal() {
    // Arrange
    let deps = AppleNotarizationVerifierSettingsAdmissionDeps {};
    let params = AppleNotarizationVerifierSettingsAdmissionParams {};
    let empty_object = json!({});
    let custom_object = build_apple_notarization_verifier_settings_json(
        AppleNotarizationVerifierSettingsConstructorParamsOverrides {
            trusted_root_id: Some("apple-custom-root.v2".to_owned()),
            stapled_ticket_policy: Some(StapledTicketPolicy::StapledOnly),
            historical_signer_policy: Some(HistoricalSignerPolicy::ActiveOnly),
            call_deadline_millis: Some(15_000),
            retry_initial_backoff_millis: Some(500),
            retry_max_backoff_millis: Some(5_000),
            ..Default::default()
        },
    );
    let invalid_schedule = json!({
        "call_deadline_millis": 1_000,
        "retry_initial_backoff_millis": 200,
        "retry_max_backoff_millis": 2_000
    });

    // Act
    let r_empty = admit_apple_notarization_verifier_settings(&deps, params, &empty_object);
    let r_custom = admit_apple_notarization_verifier_settings(&deps, params, &custom_object);
    let r_invalid = admit_apple_notarization_verifier_settings(&deps, params, &invalid_schedule);

    // Assert
    assert_eq!(
        r_empty,
        Ok(AppleNotarizationVerifierSettings::shipped_defaults())
    );
    let Ok(custom_settings) = r_custom else {
        assert!(r_custom.is_ok());
        return;
    };
    assert_eq!(custom_settings.trusted_root_id(), "apple-custom-root.v2");
    assert_eq!(
        custom_settings.stapled_ticket_policy(),
        StapledTicketPolicy::StapledOnly
    );
    assert_eq!(
        custom_settings.historical_signer_policy(),
        HistoricalSignerPolicy::ActiveOnly
    );
    assert_eq!(custom_settings.call_deadline_millis(), 15_000);
    assert_eq!(
        r_invalid,
        Err(
            AppleNotarizationVerifierSettingsError::MaxBackoffExceedsCallDeadline {
                max_backoff_millis: 2_000,
                call_deadline_millis: 1_000,
            }
        )
    );
}

/// Covers: XA-01, BRANCH-ADMIT-BYTES-REFUSE-TOO-SMALL, BRANCH-ADMIT-BYTES-REFUSE-EXCEEDS-MAX, BRANCH-ADMIT-BYTES-REFUSE-INVALID-UTF8, BRANCH-ADMIT-BYTES-REFUSE-MALFORMED-JSON, BRANCH-ADMIT-BYTES-REFUSE-DUPLICATE-KEY, BRANCH-ADMIT-BYTES-DELEGATE-VALUE-ADMISSION
/// Contract: `admit_apple_notarization_verifier_settings_bytes` enforces pre-parse size bounds, UTF-8 validity, strict JSON syntax, and duplicate-key rejection (including escaped keys and nested objects) before delegating to value admission.
/// Arrange: empty, oversized, invalid UTF-8, malformed JSON, duplicate top-level/escaped/nested keys, and valid JSON byte slices.
/// Act: invoke `admit_apple_notarization_verifier_settings_bytes` on each byte slice.
/// Assert: each invalid slice returns its exact expected refusal and the valid byte slice admits the expected settings.
#[test]
fn admit_bytes_enforces_pre_parse_gates_duplicate_keys_and_delegates() {
    // Arrange
    let deps = AppleNotarizationVerifierSettingsAdmissionDeps {};
    let params = AppleNotarizationVerifierSettingsAdmissionParams {};
    let oversized_len = MAX_SETTINGS_DOCUMENT_BYTES.saturating_add(1);
    let oversized = vec![b' '; oversized_len];
    let invalid_utf8 = [0xFF_u8, 0xFE_u8, 0x00_u8];
    let malformed = b"{\"schema_version\": \"v1\"";
    let dup_top = b"{\"max_retry_attempts\": 1, \"max_retry_attempts\": 2}";
    let dup_escaped = b"{\"\\u0061\": 1, \"a\": 2}";
    let dup_nested = b"{\"nested\": {\"x\": 1, \"x\": 2}}";
    let valid_bytes = build_apple_notarization_verifier_settings_bytes(
        AppleNotarizationVerifierSettingsConstructorParamsOverrides::default(),
    );

    // Act
    let r_small = admit_apple_notarization_verifier_settings_bytes(&deps, params, b"{");
    let r_big = admit_apple_notarization_verifier_settings_bytes(&deps, params, &oversized);
    let r_utf8 = admit_apple_notarization_verifier_settings_bytes(&deps, params, &invalid_utf8);
    let r_malformed = admit_apple_notarization_verifier_settings_bytes(&deps, params, malformed);
    let r_dup_top = admit_apple_notarization_verifier_settings_bytes(&deps, params, dup_top);
    let r_dup_esc = admit_apple_notarization_verifier_settings_bytes(&deps, params, dup_escaped);
    let r_dup_nested = admit_apple_notarization_verifier_settings_bytes(&deps, params, dup_nested);
    let r_valid = admit_apple_notarization_verifier_settings_bytes(&deps, params, &valid_bytes);

    // Assert
    assert_eq!(
        r_small,
        Err(AppleNotarizationVerifierSettingsError::DocumentTooSmall {
            min_bytes: MIN_SETTINGS_DOCUMENT_BYTES,
            actual_bytes: 1,
        })
    );
    assert_eq!(
        r_big,
        Err(
            AppleNotarizationVerifierSettingsError::DocumentExceedsMaximumBytes {
                max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
                actual_bytes: oversized_len,
            }
        )
    );
    assert_eq!(
        r_utf8,
        Err(AppleNotarizationVerifierSettingsError::InvalidUtf8Document)
    );
    assert_eq!(
        r_malformed,
        Err(AppleNotarizationVerifierSettingsError::MalformedJsonDocument)
    );
    assert_eq!(
        r_dup_top,
        Err(AppleNotarizationVerifierSettingsError::DuplicateJsonKey {
            key: "max_retry_attempts".to_owned(),
        })
    );
    assert_eq!(
        r_dup_esc,
        Err(AppleNotarizationVerifierSettingsError::DuplicateJsonKey {
            key: "a".to_owned(),
        })
    );
    assert_eq!(
        r_dup_nested,
        Err(AppleNotarizationVerifierSettingsError::DuplicateJsonKey {
            key: "x".to_owned(),
        })
    );
    assert_eq!(
        r_valid,
        Ok(AppleNotarizationVerifierSettings::shipped_defaults())
    );
}

/// Covers: XA-01, SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-ADMIT-VALUE-SUCCESS, BRANCH-ADMIT-BYTES-DELEGATE-VALUE-ADMISSION
/// Contract: persisted regression cases replay their exact expected refusals, valid `proptest` strategies always admit, and malformed `proptest` strategies always fail closed with `Error::source() == None`.
/// Arrange: all persisted regression cases plus deterministic `TestRunner` samples from all four `arb_*` strategies.
/// Act: replay every persisted case and evaluate 16 samples from each valid and malformed strategy.
/// Assert: every persisted case matches its exact `expected_error`, every valid sample succeeds, and every malformed sample returns `Err` with non-empty `Display` and `source() == None`.
#[test]
fn persisted_regressions_and_proptest_strategies_hold_invariants() {
    // Arrange
    let deps = AppleNotarizationVerifierSettingsAdmissionDeps {};
    let params = AppleNotarizationVerifierSettingsAdmissionParams {};
    let cases = persisted_apple_notarization_verifier_settings_regression_cases();
    let mut runner = TestRunner::deterministic();
    let valid_json_strat = arb_apple_notarization_verifier_settings_json();
    let valid_bytes_strat = arb_apple_notarization_verifier_settings_bytes();
    let malformed_json_strat = arb_malformed_apple_notarization_verifier_settings_json();
    let malformed_bytes_strat = arb_malformed_apple_notarization_verifier_settings_bytes();

    // Act
    let replayed: Vec<_> = cases
        .iter()
        .map(|case| {
            admit_apple_notarization_verifier_settings_bytes(&deps, params, &case.raw_bytes)
        })
        .collect();

    // Assert
    for (outcome, case) in replayed.into_iter().zip(cases) {
        assert_eq!(outcome, Err(case.expected_error), "case {}", case.label);
    }
    for _ in 0..16_usize {
        if let Ok(tree) = valid_json_strat.new_tree(&mut runner) {
            let sample = tree.current();
            let res = admit_apple_notarization_verifier_settings(&deps, params, &sample);
            assert!(res.is_ok(), "expected valid JSON sample to admit: {res:?}");
        }
        if let Ok(tree) = valid_bytes_strat.new_tree(&mut runner) {
            let sample = tree.current();
            let res = admit_apple_notarization_verifier_settings_bytes(&deps, params, &sample);
            assert!(res.is_ok(), "expected valid bytes sample to admit: {res:?}");
        }
        if let Ok(tree) = malformed_json_strat.new_tree(&mut runner) {
            let sample = tree.current();
            let res = admit_apple_notarization_verifier_settings(&deps, params, &sample);
            assert!(res.is_err(), "expected malformed JSON sample to fail");
            if let Err(err) = res {
                assert!(!err.to_string().is_empty());
                assert!(err.source().is_none());
            }
        }
        if let Ok(tree) = malformed_bytes_strat.new_tree(&mut runner) {
            let sample = tree.current();
            let res = admit_apple_notarization_verifier_settings_bytes(&deps, params, &sample);
            assert!(res.is_err(), "expected malformed bytes sample to fail");
            if let Err(err) = res {
                assert!(!err.to_string().is_empty());
                assert!(err.source().is_none());
            }
        }
    }
}
