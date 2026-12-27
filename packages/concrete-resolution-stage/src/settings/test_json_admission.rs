//! Unit, property, and persisted fuzz-regression replay tests for [`super::Settings::admit_json_bytes`] and [`super::Settings::admit_json_value`].

use std::collections::BTreeSet;

use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentAndVoucherDomain, IntentAndVoucherFormsError,
};
use resolution_stage_port::declaration::{
    HealthProbeComponent, ResolutionOperatingMode, ResolutionStageDeclarationDomain,
    ResolutionStageDeclarationError, ResolutionStageIdentifier,
};
use serde_json::{Map, Value, json};

use super::interface::{
    ExpectedJsonValueKind, MAX_SETTINGS_JSON_BYTES, MAX_SETTINGS_JSON_DEPTH,
    MAX_SETTINGS_JSON_FIELDS, MAX_SETTINGS_STRING_BYTES, ResolutionSettingsError,
    ResolutionSettingsField, Settings,
};
use super::mock::{SettingsRegressionCaseOverrides, build_settings_regression_case};
use super::mock_generators::{
    arb_malformed_settings_json_bytes, arb_malformed_settings_json_value,
    arb_valid_settings_json_bytes, arb_valid_settings_json_value,
};

/// Covers: XA-01, BRANCH-ADMIT-BYTES-EMPTY, BRANCH-ADMIT-BYTES-EXCEEDS-MAX, BRANCH-ADMIT-BYTES-SYNTAX-INVALID, BRANCH-ADMIT-BYTES-DELEGATES-TO-VALUE
/// Contract: admit_json_bytes refuses empty, oversized, and syntax-invalid byte payloads before delegation and delegates valid JSON bytes identically to admit_json_value.
/// Arrange: empty bytes, MAX_SETTINGS_JSON_BYTES + 1 bytes, invalid JSON bytes, and a valid DefaultHedged JSON byte payload.
/// Act: invoke Settings::admit_json_bytes on all four slices and compare valid delegation against Settings::admit_json_value.
/// Assert: empty returns EmptyJsonInput, oversized returns JsonByteLengthExceedsMaximum, malformed syntax returns JsonSyntaxInvalid with positive coordinates, and valid bytes match admit_json_value.
#[test]
fn admit_json_bytes_enforces_pre_parse_bounds_and_delegates_valid_json() {
    // Arrange
    let empty: &[u8] = b"";
    let oversized = vec![b' '; MAX_SETTINGS_JSON_BYTES.saturating_add(1_usize)];
    let bad_syntax = b"{\n  \"schema_version\": [}";
    let valid_bytes = br#"{"schema_version":1,"operating_mode":"cache_only"}"#;
    let valid_value = json!({"schema_version": 1_u16, "operating_mode": "cache_only"});

    // Act
    let empty_res = Settings::admit_json_bytes(empty);
    let oversized_res = Settings::admit_json_bytes(&oversized);
    let syntax_res = Settings::admit_json_bytes(bad_syntax);
    let valid_res = Settings::admit_json_bytes(valid_bytes);
    let direct_value_res = Settings::admit_json_value(&valid_value);

    // Assert
    assert_eq!(empty_res, Err(ResolutionSettingsError::EmptyJsonInput));
    assert_eq!(
        oversized_res,
        Err(ResolutionSettingsError::JsonByteLengthExceedsMaximum {
            actual_bytes: MAX_SETTINGS_JSON_BYTES.saturating_add(1_usize),
            max_bytes: MAX_SETTINGS_JSON_BYTES,
        })
    );
    match syntax_res {
        Err(ResolutionSettingsError::JsonSyntaxInvalid { line, column }) => {
            assert!(line >= 1_usize);
            assert!(column >= 1_usize);
        }
        other => assert_eq!(
            other,
            Err(ResolutionSettingsError::JsonSyntaxInvalid {
                line: 2_usize,
                column: 24_usize,
            })
        ),
    }
    assert!(valid_res.is_ok());
    assert_eq!(valid_res, direct_value_res);
} // admit_json_bytes_enforces_pre_parse_bounds_and_delegates_valid_json

/// Covers: XA-01, BRANCH-ADMIT-VALUE-DEPTH-EXCEEDS-MAX, BRANCH-ADMIT-VALUE-ROOT-NOT-OBJECT, BRANCH-ADMIT-VALUE-FIELD-COUNT-EXCEEDS-MAX
/// Contract: admit_json_value refuses nesting depth above MAX_SETTINGS_JSON_DEPTH, non-object roots, and objects exceeding MAX_SETTINGS_JSON_FIELDS.
/// Arrange: a depth-5 nested JSON object, non-object root values, and a 33-key JSON object.
/// Act: invoke Settings::admit_json_value on each document.
/// Assert: depth-5 returns JsonDepthExceedsMaximum(4), non-objects return JsonRootNotObject, and 33 keys returns JsonFieldCountExceedsMaximum(33, 32).
#[test]
fn admit_json_value_enforces_depth_root_object_and_field_count_ceilings() {
    // Arrange
    let too_deep = json!({"a": {"b": {"c": {"d": 1_u64}}}});
    let non_objects = [
        Value::Null,
        Value::Bool(false),
        json!(1_u64),
        json!("cache_only"),
        json!([]),
    ];
    let mut too_many_fields = Map::new();
    let over_limit = MAX_SETTINGS_JSON_FIELDS.saturating_add(1_usize);
    for idx in 0_usize..over_limit {
        let _ = too_many_fields.insert(format!("key_{idx}"), Value::from(1_u64));
    }
    let key_flood = Value::Object(too_many_fields);

    // Act
    let deep_res = Settings::admit_json_value(&too_deep);
    let flood_res = Settings::admit_json_value(&key_flood);

    // Assert
    assert_eq!(
        deep_res,
        Err(ResolutionSettingsError::JsonDepthExceedsMaximum {
            max_depth: MAX_SETTINGS_JSON_DEPTH,
        })
    );
    for root in &non_objects {
        assert_eq!(
            Settings::admit_json_value(root),
            Err(ResolutionSettingsError::JsonRootNotObject)
        );
    }
    assert_eq!(
        flood_res,
        Err(ResolutionSettingsError::JsonFieldCountExceedsMaximum {
            actual_fields: over_limit,
            max_fields: MAX_SETTINGS_JSON_FIELDS,
        })
    );
} // admit_json_value_enforces_depth_root_object_and_field_count_ceilings

/// Covers: XA-01, BRANCH-ADMIT-VALUE-UNKNOWN-FIELD, BRANCH-ADMIT-VALUE-FIELD-TYPE-MISMATCH, BRANCH-ADMIT-VALUE-FIELD-RANGE-OR-STRING-BOUNDS-REFUSED
/// Contract: admit_json_value fails closed on unknown keys, JSON value-kind mismatches, negative/overflowing integers, and strings exceeding MAX_SETTINGS_STRING_BYTES.
/// Arrange: documents with an unknown key, mismatched field types across all value kinds, negative and u16-overflowing numbers, and 65-byte strings.
/// Act: invoke Settings::admit_json_value on each document.
/// Assert: each returns the exact UnknownField, FieldTypeMismatch, FieldValueOutOfRange, or FieldStringLengthExceedsMaximum error.
#[test]
fn admit_json_value_refuses_unknown_fields_type_mismatches_and_bounds() {
    // Arrange
    let long_text = "x".repeat(MAX_SETTINGS_STRING_BYTES.saturating_add(1_usize));
    let unknown_key_doc = json!({"unexpected_setting": true});
    let type_mismatch_cases = [
        (
            json!({"schema_version": "1"}),
            ResolutionSettingsField::SchemaVersion,
            ExpectedJsonValueKind::UnsignedInteger,
        ),
        (
            json!({"operating_mode": 1_u64}),
            ResolutionSettingsField::OperatingMode,
            ExpectedJsonValueKind::Text,
        ),
        (
            json!({"automatic_grant_requests_consented": "yes"}),
            ResolutionSettingsField::AutomaticGrantRequestsConsented,
            ExpectedJsonValueKind::Boolean,
        ),
        (
            json!({"required_health_probe_components": "plaintext_cas"}),
            ResolutionSettingsField::RequiredHealthProbeComponents,
            ExpectedJsonValueKind::StringArray,
        ),
        (
            json!({"required_health_probe_components": [42_u64]}),
            ResolutionSettingsField::RequiredHealthProbeComponents,
            ExpectedJsonValueKind::StringArray,
        ),
    ];
    let range_cases = [
        (
            json!({"hedge_delay_millis": -5_i64}),
            ResolutionSettingsField::HedgeDelayMillis,
        ),
        (
            json!({"grant_request_batch_size": 70_000_u64}),
            ResolutionSettingsField::GrantRequestBatchSize,
        ),
    ];
    let long_string_cases = [
        (
            json!({"operating_mode": long_text.clone()}),
            ResolutionSettingsField::OperatingMode,
        ),
        (
            json!({"caip2_namespace": long_text.clone()}),
            ResolutionSettingsField::Caip2Namespace,
        ),
        (
            json!({"required_health_probe_components": [long_text.clone()]}),
            ResolutionSettingsField::RequiredHealthProbeComponents,
        ),
    ];

    // Act
    let unknown_outcome = Settings::admit_json_value(&unknown_key_doc);
    let type_outcomes: Vec<_> = type_mismatch_cases
        .into_iter()
        .map(|(doc, field, expected_kind)| (Settings::admit_json_value(&doc), field, expected_kind))
        .collect();
    let range_outcomes: Vec<_> = range_cases
        .into_iter()
        .map(|(doc, field)| (Settings::admit_json_value(&doc), field))
        .collect();
    let string_outcomes: Vec<_> = long_string_cases
        .into_iter()
        .map(|(doc, field)| (Settings::admit_json_value(&doc), field))
        .collect();

    // Assert
    assert_eq!(
        unknown_outcome,
        Err(ResolutionSettingsError::UnknownField {
            unrecognized_field: "unexpected_setting".to_owned(),
        })
    );
    for (outcome, field, expected_kind) in type_outcomes {
        assert_eq!(
            outcome,
            Err(ResolutionSettingsError::FieldTypeMismatch {
                field,
                expected_kind,
            })
        );
    }
    for (outcome, field) in range_outcomes {
        assert_eq!(
            outcome,
            Err(ResolutionSettingsError::FieldValueOutOfRange { field })
        );
    }
    for (outcome, field) in string_outcomes {
        assert_eq!(
            outcome,
            Err(ResolutionSettingsError::FieldStringLengthExceedsMaximum {
                field,
                actual_bytes: long_text.len(),
                max_bytes: MAX_SETTINGS_STRING_BYTES,
            })
        );
    }
} // admit_json_value_refuses_unknown_fields_type_mismatches_and_bounds

/// Covers: XA-01, SI-13, SI-20, BRANCH-ADMIT-VALUE-UNKNOWN-UPSTREAM-IDENTIFIER, BRANCH-ADMIT-VALUE-DUPLICATE-HEALTH-PROBE-COMPONENT, BRANCH-ADMIT-VALUE-CACHE-ONLY-DISALLOWS-HEDGED-FIELD
/// Contract: admit_json_value wraps unknown upstream identifiers in InvalidCaip2Namespace or DeclarationPolicy, refuses duplicate probe components, and refuses all five DefaultHedged-only keys in CacheOnly mode.
/// Arrange: documents with unknown operating_mode, caip2_namespace, and health probe component, duplicate plaintext_cas entries, and each of the five hedged-only fields paired with operating_mode "cache_only".
/// Act: invoke Settings::admit_json_value on each document.
/// Assert: each returns the exact typed refusal error.
#[test]
fn admit_json_value_refuses_unknown_upstream_ids_duplicates_and_cache_only_hedged_fields() {
    // Arrange
    let bad_mode = json!({"operating_mode": "turbo_mode"});
    let bad_ns = json!({"caip2_namespace": "solana"});
    let bad_comp = json!({"required_health_probe_components": ["nonexistent_probe"]});
    let dup_comp = json!({"required_health_probe_components": ["plaintext_cas", "plaintext_cas"]});
    let cache_only_hedged_cases = [
        (
            json!({"operating_mode": "cache_only", "grant_request_batch_size": 10_u16}),
            ResolutionSettingsField::GrantRequestBatchSize,
        ),
        (
            json!({"operating_mode": "cache_only", "caip2_namespace": "eip155"}),
            ResolutionSettingsField::Caip2Namespace,
        ),
        (
            json!({"operating_mode": "cache_only", "prefetch_concurrency": 2_u16}),
            ResolutionSettingsField::PrefetchConcurrency,
        ),
        (
            json!({"operating_mode": "cache_only", "defer_prefetch_on_metered_network": true}),
            ResolutionSettingsField::DeferPrefetchOnMeteredNetwork,
        ),
        (
            json!({"operating_mode": "cache_only", "defer_prefetch_on_battery_power": false}),
            ResolutionSettingsField::DeferPrefetchOnBatteryPower,
        ),
    ];

    // Act
    let bad_mode_res = Settings::admit_json_value(&bad_mode);
    let bad_ns_res = Settings::admit_json_value(&bad_ns);
    let bad_comp_res = Settings::admit_json_value(&bad_comp);
    let dup_comp_res = Settings::admit_json_value(&dup_comp);
    let cache_only_hedged_outcomes: Vec<_> = cache_only_hedged_cases
        .into_iter()
        .map(|(doc, field)| (Settings::admit_json_value(&doc), field))
        .collect();

    // Assert
    assert_eq!(
        bad_mode_res,
        Err(ResolutionSettingsError::DeclarationPolicy(
            ResolutionStageDeclarationError::UnknownIdentifierName {
                domain: ResolutionStageDeclarationDomain::OperatingMode,
                unrecognized_name: "turbo_mode".to_owned(),
            }
        ))
    );
    assert_eq!(
        bad_ns_res,
        Err(ResolutionSettingsError::InvalidCaip2Namespace(
            IntentAndVoucherFormsError::UnknownIdentifierName {
                domain: IntentAndVoucherDomain::Caip2ChainNamespace,
                unrecognized_name: "solana".to_owned(),
            }
        ))
    );
    assert_eq!(
        bad_comp_res,
        Err(ResolutionSettingsError::DeclarationPolicy(
            ResolutionStageDeclarationError::UnknownIdentifierName {
                domain: ResolutionStageDeclarationDomain::HealthComponent,
                unrecognized_name: "nonexistent_probe".to_owned(),
            }
        ))
    );
    assert_eq!(
        dup_comp_res,
        Err(ResolutionSettingsError::DuplicateHealthProbeComponent {
            component: HealthProbeComponent::PlaintextCas,
        })
    );
    for (outcome, field) in cache_only_hedged_outcomes {
        assert_eq!(
            outcome,
            Err(ResolutionSettingsError::FieldDisallowedInCacheOnlyMode { field })
        );
    }
} // admit_json_value_refuses_unknown_upstream_ids_duplicates_and_cache_only_hedged_fields

/// Covers: XA-01, PR-03, PR-09, PR-10, PR-11, LC-12, SI-13, SI-20, BRANCH-ADMIT-VALUE-VALID-DEFAULTS-AND-OVERRIDES
/// Contract: admit_json_value merges omitted fields with mode-scoped shipped defaults and applies explicit overrides cleanly across both operating modes.
/// Arrange: an explicit DefaultHedged JSON object overriding every admitted field and a minimal CacheOnly JSON object omitting optional fields.
/// Act: invoke Settings::admit_json_value on both documents.
/// Assert: explicit overrides match every field on DefaultHedged, and CacheOnly defaults consent to false and probe components to {PlaintextCas, IngestEndpoint}.
#[test]
fn admit_json_value_merges_mode_scoped_defaults_and_explicit_overrides() {
    // Arrange
    let explicit_hedged = json!({
        "schema_version": 1_u16,
        "operating_mode": "default_hedged",
        "automatic_grant_requests_consented": true,
        "ciphertext_prefetch_consented": false,
        "first_run_doubling_disclosed": true,
        "hedge_delay_millis": 250_u64,
        "bounded_grant_wait_millis": 20_000_u64,
        "health_probe_deadline_millis": 2_500_u64,
        "required_health_probe_components": ["plaintext_cas", "key_custody"],
        "grant_request_batch_size": 128_u16,
        "caip2_namespace": "chainpq",
        "prefetch_concurrency": 8_u16,
        "defer_prefetch_on_metered_network": false,
        "defer_prefetch_on_battery_power": false,
        "outage_packument_max_versions": 512_u16
    });
    let minimal_cache_only = json!({"operating_mode": "cache_only"});

    // Act
    let hedged_res = Settings::admit_json_value(&explicit_hedged);
    let cache_res = Settings::admit_json_value(&minimal_cache_only);

    // Assert
    let Ok(hedged) = hedged_res else {
        assert!(hedged_res.is_ok());
        return;
    };
    assert_eq!(hedged.hedge_delay_millis(), 250_u64);
    assert_eq!(hedged.bounded_grant_wait_millis(), 20_000_u64);
    assert_eq!(hedged.health_probe_deadline_millis(), 2_500_u64);
    assert_eq!(
        hedged.health_probe_policy().required_components(),
        &BTreeSet::from([
            HealthProbeComponent::PlaintextCas,
            HealthProbeComponent::KeyCustody,
        ])
    );
    assert_eq!(hedged.outage_packument_max_versions(), 512_u16);
    if let Some(batch) = hedged.grant_batch_policy() {
        assert_eq!(batch.max_batch_size(), 128_u16);
        assert_eq!(batch.caip2_namespace(), Caip2ChainNamespace::ChainPq);
        assert!(!batch.require_zero_price_on_base());
    } else {
        assert!(hedged.grant_batch_policy().is_some());
    }
    if let Some(prefetch) = hedged.prefetch_policy() {
        assert_eq!(prefetch.max_concurrency(), 8_u16);
        assert!(!prefetch.defer_on_metered_network());
        assert!(!prefetch.defer_on_battery_power());
    } else {
        assert!(hedged.prefetch_policy().is_some());
    }

    let Ok(cache) = cache_res else {
        assert!(cache_res.is_ok());
        return;
    };
    assert_eq!(cache.operating_mode(), ResolutionOperatingMode::CacheOnly);
    assert!(!cache.consent_state().automatic_grant_requests_consented());
    assert!(!cache.consent_state().ciphertext_prefetch_consented());
    assert!(!cache.consent_state().first_run_doubling_disclosed());
    assert_eq!(
        cache.health_probe_policy().required_components(),
        &BTreeSet::from([
            HealthProbeComponent::PlaintextCas,
            HealthProbeComponent::IngestEndpoint,
        ])
    );
} // admit_json_value_merges_mode_scoped_defaults_and_explicit_overrides

/// Covers: XA-01, PR-03, PR-09, PR-10, PR-11, LC-12, SI-13, SI-20, BRANCH-ADMIT-BYTES-DELEGATES-TO-VALUE, BRANCH-ADMIT-VALUE-VALID-DEFAULTS-AND-OVERRIDES
/// Contract: every sample from arb_valid_settings_json_value and arb_valid_settings_json_bytes admits cleanly, while every sample from arb_malformed_settings_json_value and arb_malformed_settings_json_bytes is refused without panicking.
/// Arrange: deterministic ChaCha-seeded TestRunner over valid and malformed JSON value and byte strategies.
/// Act: execute 48 seeded samples per strategy against Settings::admit_json_value and Settings::admit_json_bytes.
/// Assert: all valid samples return Ok with ResolutionStageIdentifier::HedgedResolution and all malformed samples return Err.
#[test]
fn proptest_valid_and_malformed_generators_satisfy_admission_contracts() {
    // Arrange
    let seed = [0x32_u8; 32];
    let config = Config {
        cases: 48_u32,
        ..Config::default()
    };
    let mut valid_val_runner = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
    );
    let mut valid_bytes_runner = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
    );
    let mut malformed_val_runner = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
    );
    let mut malformed_bytes_runner =
        TestRunner::new_with_rng(config, TestRng::from_seed(RngAlgorithm::ChaCha, &seed));

    // Act
    let valid_val_res = valid_val_runner.run(&arb_valid_settings_json_value(), |doc| {
        let admitted = Settings::admit_json_value(&doc);
        match admitted {
            Ok(settings) => {
                assert_eq!(
                    settings.member_id(),
                    ResolutionStageIdentifier::HedgedResolution
                );
                Ok(())
            }
            Err(err) => Err(proptest::test_runner::TestCaseError::fail(err.to_string())),
        }
    });
    let valid_bytes_res = valid_bytes_runner.run(&arb_valid_settings_json_bytes(), |bytes| {
        let admitted = Settings::admit_json_bytes(&bytes);
        match admitted {
            Ok(settings) => {
                assert_eq!(
                    settings.member_id(),
                    ResolutionStageIdentifier::HedgedResolution
                );
                Ok(())
            }
            Err(err) => Err(proptest::test_runner::TestCaseError::fail(err.to_string())),
        }
    });
    let malformed_val_res = malformed_val_runner.run(&arb_malformed_settings_json_value(), |doc| {
        let outcome = Settings::admit_json_value(&doc);
        if outcome.is_err() {
            Ok(())
        } else {
            Err(proptest::test_runner::TestCaseError::fail(
                "malformed settings JSON value unexpectedly admitted",
            ))
        }
    });
    let malformed_bytes_res =
        malformed_bytes_runner.run(&arb_malformed_settings_json_bytes(), |bytes| {
            let outcome = Settings::admit_json_bytes(&bytes);
            if outcome.is_err() {
                Ok(())
            } else {
                Err(proptest::test_runner::TestCaseError::fail(
                    "malformed settings JSON bytes unexpectedly admitted",
                ))
            }
        });

    // Assert
    assert!(valid_val_res.is_ok());
    assert!(valid_bytes_res.is_ok());
    assert!(malformed_val_res.is_ok());
    assert!(malformed_bytes_res.is_ok());
} // proptest_valid_and_malformed_generators_satisfy_admission_contracts

/// Covers: XA-01, BRANCH-ADMIT-BYTES-EMPTY, BRANCH-ADMIT-BYTES-SYNTAX-INVALID, BRANCH-ADMIT-VALUE-DEPTH-EXCEEDS-MAX, BRANCH-ADMIT-VALUE-UNKNOWN-FIELD
/// Contract: persisted SettingsRegressionCase corpus replays deterministically against Settings::admit_json_bytes without panicking.
/// Arrange: persisted SettingsRegressionCase fixtures covering empty, malformed UTF-8, deep nesting, unknown key, and valid default object inputs.
/// Act: replay every SettingsRegressionCase::raw_input through Settings::admit_json_bytes.
/// Assert: each persisted regression case produces its expected deterministic Ok or Err outcome.
#[test]
fn persisted_fuzz_regression_cases_replay_deterministically() {
    // Arrange
    let valid_case = build_settings_regression_case(SettingsRegressionCaseOverrides::default());
    let malformed_cases = [
        build_settings_regression_case(SettingsRegressionCaseOverrides {
            raw_input: Some(Vec::new()),
        }),
        build_settings_regression_case(SettingsRegressionCaseOverrides {
            raw_input: Some(vec![0xFF_u8, 0x00_u8, 0xFE_u8]),
        }),
        build_settings_regression_case(SettingsRegressionCaseOverrides {
            raw_input: Some(br#"{"a":{"b":{"c":{"d":1}}}}"#.to_vec()),
        }),
        build_settings_regression_case(SettingsRegressionCaseOverrides {
            raw_input: Some(br#"{"unknown_key":1}"#.to_vec()),
        }),
    ];

    // Act
    let valid_outcome = Settings::admit_json_bytes(&valid_case.raw_input);

    // Assert
    assert!(valid_outcome.is_ok());
    for case in &malformed_cases {
        let outcome = Settings::admit_json_bytes(&case.raw_input);
        assert!(outcome.is_err());
    }
} // persisted_fuzz_regression_cases_replay_deterministically
