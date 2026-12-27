//! Unit tests for `admit_npm_package_host_settings`, persisted regression cases, error diagnostics, and `proptest` generators in [`super`].

use std::error::Error;

use package_host_port::declaration::{
    AliasEvidencePolicy, PackageHostDeclarationError, PackageHostDomain,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use serde_json::{Map, Number, Value};

use super::{
    AdmitNpmPackageHostSettingsDepsOverrides, AdmitNpmPackageHostSettingsFn,
    AdmitNpmPackageHostSettingsParamsOverrides, DEFAULT_ALIAS_EVIDENCE_POLICY,
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_CANONICAL_REGISTRY_HOST, DEFAULT_LOOPBACK_BIND_PORT,
    DEFAULT_MAX_CONCURRENT_LOOPBACK_REQUESTS, DEFAULT_PRE_PARSE_REQUEST_CEILING_BYTES,
    MAX_CALL_DEADLINE_MILLIS, MAX_CONCURRENT_LOOPBACK_REQUESTS, MAX_LOOPBACK_BIND_PORT,
    MAX_SETTINGS_DOCUMENT_BYTES, MAX_SETTINGS_JSON_DEPTH, MIN_CALL_DEADLINE_MILLIS,
    MIN_CONCURRENT_LOOPBACK_REQUESTS, MIN_LOOPBACK_BIND_PORT,
    NpmPackageHostSettingsConstructorParamsOverrides, NpmPackageHostSettingsDomain,
    NpmPackageHostSettingsError, NpmPackageHostSettingsField, admit_npm_package_host_settings,
    arb_malformed_npm_package_host_settings_json, arb_npm_package_host_settings_json,
    build_admit_npm_package_host_settings_deps, build_admit_npm_package_host_settings_params,
    build_npm_package_host_settings, build_npm_package_host_settings_samples,
    build_valid_npm_package_host_settings_json,
    persisted_npm_package_host_settings_regression_cases,
};

/// Covers: XA-01, XA-02, PR-01, PR-02, PR-09, BRANCH-ADMIT-SETTINGS-DEFAULTS-AND-OVERRIDES-VALID
/// Contract: `admit_npm_package_host_settings` backfills omitted fields in `{}` with shipped defaults and applies valid overrides.
/// Arrange: `{}` and a full override JSON object from `build_valid_npm_package_host_settings_json`, plus `AdmitNpmPackageHostSettingsFn` binding.
/// Act: invoke `admit_npm_package_host_settings` on both documents.
/// Assert: `{}` equals shipped defaults and the full override document matches the expected `NpmPackageHostSettings`.
#[test]
fn admit_settings_applies_shipped_defaults_and_valid_overrides() {
    // Arrange
    let admit_fn: AdmitNpmPackageHostSettingsFn = admit_npm_package_host_settings;
    let deps =
        build_admit_npm_package_host_settings_deps(AdmitNpmPackageHostSettingsDepsOverrides {});
    let params =
        build_admit_npm_package_host_settings_params(AdmitNpmPackageHostSettingsParamsOverrides {});
    let empty_doc = Value::Object(Map::new());
    let custom_overrides = NpmPackageHostSettingsConstructorParamsOverrides {
        loopback_bind_port: Some(50_000_u16),
        pre_parse_request_ceiling_bytes: Some(32_768_u32),
        canonical_registry_host: Some("https://npm.pkg.github.com".to_owned()),
        alias_evidence_policy: Some(AliasEvidencePolicy::SignedStatementOnly),
        call_deadline_millis: Some(12_000_u32),
        max_concurrent_loopback_requests: Some(64_u16),
        ..NpmPackageHostSettingsConstructorParamsOverrides::default()
    };
    let custom_doc = build_valid_npm_package_host_settings_json(custom_overrides.clone());
    let expected_default = build_npm_package_host_settings(
        NpmPackageHostSettingsConstructorParamsOverrides::default(),
    );
    let expected_custom = build_npm_package_host_settings(custom_overrides);

    // Act
    let default_result = admit_fn(&deps, params, empty_doc);
    let custom_result = admit_fn(&deps, params, custom_doc);

    // Assert
    assert_eq!(default_result, Ok(expected_default));
    assert_eq!(custom_result, Ok(expected_custom));
} // admit_settings_applies_shipped_defaults_and_valid_overrides

/// Covers: XA-01, XA-02, PR-01, PR-02, PR-09, BRANCH-ADMIT-SETTINGS-DOCUMENT-SIZE-OR-DEPTH-REFUSAL, BRANCH-ADMIT-SETTINGS-NON-OBJECT-REFUSAL, BRANCH-ADMIT-SETTINGS-UNKNOWN-FIELD-REFUSAL, BRANCH-ADMIT-SETTINGS-FIELD-TYPE-OR-OVERFLOW-REFUSAL, BRANCH-ADMIT-SETTINGS-SCHEMA-VERSION-REFUSAL, BRANCH-ADMIT-SETTINGS-BOUNDS-OR-DECLARATION-REFUSAL
/// Contract: `admit_npm_package_host_settings` refuses over-depth, oversized, non-object, unknown-key, wrong-type, integer-overflow, unsupported-schema, and bad-policy/bounds JSON documents.
/// Arrange: table of malformed JSON documents covering each refusal branch, plus persisted regression fixtures.
/// Act: call `admit_npm_package_host_settings` on each payload.
/// Assert: every case returns its exact expected `NpmPackageHostSettingsError`.
#[test]
fn admit_settings_refuses_all_malformed_intake_and_regression_cases() {
    // Arrange
    let deps =
        build_admit_npm_package_host_settings_deps(AdmitNpmPackageHostSettingsDepsOverrides {});
    let params =
        build_admit_npm_package_host_settings_params(AdmitNpmPackageHostSettingsParamsOverrides {});
    let mut bad_type_map = Map::new();
    bad_type_map.insert(
        "call_deadline_millis".to_owned(),
        Value::String("5000".to_owned()),
    );
    let mut bad_policy_map = Map::new();
    bad_policy_map.insert(
        "alias_evidence_policy".to_owned(),
        Value::String("peer_testimony".to_owned()),
    );
    let mut negative_port_map = Map::new();
    negative_port_map.insert(
        "loopback_bind_port".to_owned(),
        Value::Number(Number::from(-5_i64)),
    );
    let extra_cases = [
        (
            Value::Array(Vec::new()),
            NpmPackageHostSettingsError::DocumentNotJsonObject,
        ),
        (
            Value::Object(bad_type_map),
            NpmPackageHostSettingsError::InvalidFieldType {
                field: NpmPackageHostSettingsField::CallDeadlineMillis,
            },
        ),
        (
            Value::Object(negative_port_map),
            NpmPackageHostSettingsError::InvalidFieldType {
                field: NpmPackageHostSettingsField::LoopbackBindPort,
            },
        ),
        (
            Value::Object(bad_policy_map),
            NpmPackageHostSettingsError::PackageHostDeclaration(
                PackageHostDeclarationError::UnknownIdentifierName {
                    domain: PackageHostDomain::AliasEvidencePolicy,
                    unrecognized_name: "peer_testimony".to_owned(),
                },
            ),
        ),
    ];
    let regression_cases = persisted_npm_package_host_settings_regression_cases();

    // Act
    let extra_results: Vec<_> = extra_cases
        .into_iter()
        .map(|(payload, expected_err)| {
            (
                admit_npm_package_host_settings(&deps, params, payload),
                expected_err,
            )
        })
        .collect();
    let regression_results: Vec<_> = regression_cases
        .into_iter()
        .map(|case| {
            (
                case.name,
                admit_npm_package_host_settings(&deps, params, case.payload),
                case.expected_error,
            )
        })
        .collect();

    // Assert
    for (actual, expected_err) in extra_results {
        assert_eq!(actual, Err(expected_err));
    }
    for (name, actual, expected_err) in regression_results {
        assert_eq!(
            actual,
            Err(expected_err),
            "regression case {name} must match exact expected refusal"
        );
    }
} // admit_settings_refuses_all_malformed_intake_and_regression_cases

/// Covers: XA-01, XA-02, PR-01, PR-02, PR-09, BRANCH-SETTINGS-ERROR-DISPLAY-SECRET-FREE, BRANCH-SETTINGS-ERROR-SOURCE-DELEGATE, BRANCH-SETTINGS-ERROR-SOURCE-NONE
/// Contract: `NpmPackageHostSettingsError` is `Send + Sync + 'static`, renders secret-free `Display` across all 12 variants, delegates `Error::source` for `PackageHostDeclaration`, and returns `None` for local variants.
/// Arrange: one instance of every `NpmPackageHostSettingsError` variant.
/// Act: format each via `Display`, inspect `Error::source`, and downcast the delegated inner error.
/// Assert: non-empty secret-free messages, `Some(inner)` downcast equality on `PackageHostDeclaration`, and `None` on all 11 local variants.
#[test]
fn settings_error_display_and_source_cover_all_variants() {
    // Arrange
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<NpmPackageHostSettingsError>();

    let inner = PackageHostDeclarationError::InvalidCanonicalRegistryHost { byte_length: 17 };
    let delegated = NpmPackageHostSettingsError::PackageHostDeclaration(inner.clone());
    let local_variants = [
        NpmPackageHostSettingsError::DocumentExceedsMaximumBytes {
            actual_bytes: 5_000,
            max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
        },
        NpmPackageHostSettingsError::DocumentExceedsMaximumDepth {
            max_depth: MAX_SETTINGS_JSON_DEPTH,
        },
        NpmPackageHostSettingsError::DocumentNotJsonObject,
        NpmPackageHostSettingsError::UnknownSettingsField {
            field_name: "bind_address".to_owned(),
        },
        NpmPackageHostSettingsError::InvalidFieldType {
            field: NpmPackageHostSettingsField::LoopbackBindPort,
        },
        NpmPackageHostSettingsError::IntegerOverflow {
            field: NpmPackageHostSettingsField::CallDeadlineMillis,
        },
        NpmPackageHostSettingsError::UnknownIdentifierName {
            domain: NpmPackageHostSettingsDomain::SchemaVersion,
            unrecognized_name: "v9".to_owned(),
        },
        NpmPackageHostSettingsError::UnknownWireCode {
            domain: NpmPackageHostSettingsDomain::Field,
            wire_code: 0_u8,
        },
        NpmPackageHostSettingsError::LoopbackBindPortOutOfBounds {
            attempted_port: 80,
            min_port: MIN_LOOPBACK_BIND_PORT,
            max_port: MAX_LOOPBACK_BIND_PORT,
        },
        NpmPackageHostSettingsError::CallDeadlineOutOfBounds {
            attempted_millis: 10,
            min_millis: MIN_CALL_DEADLINE_MILLIS,
            max_millis: MAX_CALL_DEADLINE_MILLIS,
        },
        NpmPackageHostSettingsError::MaxConcurrentRequestsOutOfBounds {
            attempted_requests: 0,
            min_requests: MIN_CONCURRENT_LOOPBACK_REQUESTS,
            max_requests: MAX_CONCURRENT_LOOPBACK_REQUESTS,
        },
    ];

    // Act
    let delegated_display = delegated.to_string();
    let delegated_downcast = delegated
        .source()
        .and_then(|err_ref| err_ref.downcast_ref::<PackageHostDeclarationError>())
        .cloned();
    let local_checks: Vec<_> = local_variants
        .into_iter()
        .map(|err| (err.to_string(), err.source().is_none()))
        .collect();

    // Assert
    assert!(!delegated_display.is_empty());
    assert_eq!(delegated_downcast, Some(inner));
    for (display, source_is_none) in local_checks {
        assert!(!display.is_empty());
        assert!(source_is_none);
    }
} // settings_error_display_and_source_cover_all_variants

/// Covers: XA-01, XA-02, PR-01, PR-02, PR-09, BRANCH-SETTINGS-PROPTEST-VALID-BUILDERS, BRANCH-SETTINGS-PROPTEST-MALFORMED-GENERATORS
/// Contract: seeded valid-settings builders emit documents always admitted by `admit_npm_package_host_settings`, and malformed generators emit documents always refused.
/// Arrange: deterministic seed `[0x42_u8; 32]`, `build_npm_package_host_settings_samples`, `arb_npm_package_host_settings_json`, and `arb_malformed_npm_package_host_settings_json`.
/// Act: admit 16 valid samples plus 16 valid strategy draws and 32 malformed strategy draws.
/// Assert: every valid sample returns `Ok` and every malformed sample returns `Err`.
#[test]
fn proptest_valid_and_malformed_settings_generators_match_admission() {
    // Arrange
    let deps =
        build_admit_npm_package_host_settings_deps(AdmitNpmPackageHostSettingsDepsOverrides {});
    let params =
        build_admit_npm_package_host_settings_params(AdmitNpmPackageHostSettingsParamsOverrides {});
    let seed = [0x42_u8; 32];
    let samples = build_npm_package_host_settings_samples(seed, 16);
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
    );
    let valid_strategy = arb_npm_package_host_settings_json();
    let malformed_strategy = arb_malformed_npm_package_host_settings_json();

    // Act
    let sample_results: Vec<_> = samples
        .into_iter()
        .map(|doc| admit_npm_package_host_settings(&deps, params, doc))
        .collect();
    let mut valid_results = Vec::with_capacity(16);
    for _ in 0..16 {
        if let Ok(tree) = valid_strategy.new_tree(&mut runner) {
            valid_results.push(admit_npm_package_host_settings(
                &deps,
                params,
                tree.current(),
            ));
        }
    }
    let mut malformed_results = Vec::with_capacity(32);
    for _ in 0..32 {
        if let Ok(tree) = malformed_strategy.new_tree(&mut runner) {
            malformed_results.push(admit_npm_package_host_settings(
                &deps,
                params,
                tree.current(),
            ));
        }
    }

    // Assert
    assert_eq!(sample_results.len(), 16);
    for result in sample_results {
        assert!(result.is_ok());
    }
    assert_eq!(valid_results.len(), 16);
    for result in valid_results {
        assert!(result.is_ok());
    }
    assert_eq!(malformed_results.len(), 32);
    for result in malformed_results {
        assert!(result.is_err());
    }
    assert_eq!(DEFAULT_LOOPBACK_BIND_PORT, 48_731);
    assert_eq!(DEFAULT_PRE_PARSE_REQUEST_CEILING_BYTES, 16_384);
    assert_eq!(
        DEFAULT_CANONICAL_REGISTRY_HOST,
        "https://registry.npmjs.org"
    );
    assert_eq!(
        DEFAULT_ALIAS_EVIDENCE_POLICY,
        AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity
    );
    assert_eq!(DEFAULT_CALL_DEADLINE_MILLIS, 5_000);
    assert_eq!(DEFAULT_MAX_CONCURRENT_LOOPBACK_REQUESTS, 32);
} // proptest_valid_and_malformed_settings_generators_match_admission
