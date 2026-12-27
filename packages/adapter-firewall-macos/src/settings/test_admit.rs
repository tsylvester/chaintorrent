//! Unit tests for [`admit_macos_firewall_settings`], regression fixtures, and malformed-input `proptest` strategies in [`super`].

use std::error::Error as StdError;

use firewall_port::declaration::{
    FirewallConsentPolicy, FirewallDeclarationError, FirewallDomain, FirewallInterfaceScope,
    FirewallPortMappingPolicy, FirewallPortSelectionMode, FirewallPrivilegeScope,
};
use proptest::test_runner::{Config, TestRunner};
use serde_json::{Map, Value, json};

use super::admit_macos_firewall_settings;
use super::interface::{
    AdmitMacosFirewallSettingsFn, DEFAULT_MACOS_CALL_DEADLINE_MILLIS, DEFAULT_MACOS_CONSENT_POLICY,
    DEFAULT_MACOS_ENVELOPE_END_PORT, DEFAULT_MACOS_ENVELOPE_START_PORT,
    DEFAULT_MACOS_INTERFACE_SCOPE, DEFAULT_MACOS_MAX_EXPLICIT_PORT_SPAN,
    DEFAULT_MACOS_PF_ANCHOR_NAMESPACE, DEFAULT_MACOS_PORT_MAPPING_POLICY,
    DEFAULT_MACOS_PORT_SELECTION_MODE, DEFAULT_MACOS_PRIVILEGE_SCOPE, DEFAULT_MACOS_RETRY_ATTEMPTS,
    DEFAULT_MACOS_RETRY_BACKOFF_MILLIS, DEFAULT_MACOS_RULE_LABEL_PREFIX, MACOS_FIREWALL_PLATFORM,
    MACOS_SETTINGS_SCHEMA_VERSION, MAX_MACOS_SETTINGS_DOCUMENT_BYTES,
    MAX_MACOS_SETTINGS_JSON_DEPTH, MAX_MACOS_SETTINGS_OBJECT_KEYS, MacosFirewallBackendMode,
    MacosFirewallSettingsDomain, MacosFirewallSettingsError, MacosFirewallSettingsField,
};
use super::mock::{
    AdmitMacosFirewallSettingsDepsOverrides, AdmitMacosFirewallSettingsParamsOverrides,
    MACOS_FIREWALL_SETTINGS_REGRESSION_CASES, MacosFirewallSettingsJsonOverrides,
    MacosFirewallSettingsOverrides, arb_malformed_macos_firewall_settings_json_value,
    build_admit_macos_firewall_settings_deps, build_admit_macos_firewall_settings_params,
    build_macos_firewall_settings, build_macos_firewall_settings_json,
};

// Covers: XA-01, SI-19, ST-06, BRANCH-ADMIT-DEFAULTS-AND-INVARIANT-CHECK, BRANCH-SETTINGS-VALID
// Contract: admit_macos_firewall_settings matches AdmitMacosFirewallSettingsFn, populates exact fail-closed defaults for minimal JSON, and admits fully populated valid JSON documents.
// Arrange: AdmitMacosFirewallSettingsFn pointer, default deps/params, minimal schema_version 1 JSON, fully populated custom JSON, and expected default MacosFirewallSettings.
// Act:     invoke admit_fn on both minimal and explicit JSON payloads.
// Assert:  minimal payload equals expected_default with all fail-closed defaults, and explicit payload succeeds with every custom field preserved.
#[test]
fn admit_populates_fail_closed_defaults_and_admits_explicit_document() {
    // Arrange
    let admit_fn: AdmitMacosFirewallSettingsFn = admit_macos_firewall_settings;
    let deps = build_admit_macos_firewall_settings_deps(
        AdmitMacosFirewallSettingsDepsOverrides::default(),
    );
    let params = build_admit_macos_firewall_settings_params(
        AdmitMacosFirewallSettingsParamsOverrides::default(),
    );
    let minimal = json!({ "schema_version": 1 });
    let explicit = build_macos_firewall_settings_json(MacosFirewallSettingsJsonOverrides {
        pf_anchor_name: Some("com.chaintorrent.pf.custom".to_owned()),
        rule_label_prefix: Some("chaintorrent.custom".to_owned()),
        backend_mode: Some(MacosFirewallBackendMode::PfAnchorOnly.name().to_owned()),
        admitted_port_range_start: Some(50_000),
        admitted_port_range_end: Some(50_100),
        max_explicit_port_span: Some(32),
        default_port_selection_mode: Some(
            FirewallPortSelectionMode::ExplicitRange.name().to_owned(),
        ),
        default_interface_scope: Some(FirewallInterfaceScope::LocalNetwork.name().to_owned()),
        default_port_mapping_policy: Some(FirewallPortMappingPolicy::Off.name().to_owned()),
        default_consent_policy: Some(FirewallConsentPolicy::PreConsented.name().to_owned()),
        default_privilege_scope: Some(FirewallPrivilegeScope::ElevatedSystemRule.name().to_owned()),
        call_deadline_millis: Some(15_000),
        max_retry_attempts: Some(4),
        retry_backoff_millis: Some(500),
        ..MacosFirewallSettingsJsonOverrides::default()
    });
    let expected_default = build_macos_firewall_settings(MacosFirewallSettingsOverrides::default());

    // Act
    let minimal_res = admit_fn(&deps, params, minimal);
    let explicit_res = admit_fn(&deps, params, explicit);

    // Assert
    assert_eq!(minimal_res, Ok(expected_default));
    if let Ok(settings) = minimal_res {
        assert_eq!(settings.platform(), MACOS_FIREWALL_PLATFORM);
        assert_eq!(settings.schema_version(), MACOS_SETTINGS_SCHEMA_VERSION);
        assert_eq!(
            settings.pf_anchor_name().as_str(),
            DEFAULT_MACOS_PF_ANCHOR_NAMESPACE
        );
        assert_eq!(
            settings.rule_label_prefix().as_str(),
            DEFAULT_MACOS_RULE_LABEL_PREFIX
        );
        assert_eq!(
            settings.backend_mode(),
            MacosFirewallBackendMode::ApplicationFirewallOnly
        );
        assert_eq!(
            settings.admitted_port_envelope().start_port(),
            DEFAULT_MACOS_ENVELOPE_START_PORT
        );
        assert_eq!(
            settings.admitted_port_envelope().end_port(),
            DEFAULT_MACOS_ENVELOPE_END_PORT
        );
        assert_eq!(
            settings.max_explicit_port_span(),
            DEFAULT_MACOS_MAX_EXPLICIT_PORT_SPAN
        );
        assert_eq!(
            settings.default_port_selection_mode(),
            DEFAULT_MACOS_PORT_SELECTION_MODE
        );
        assert_eq!(
            settings.default_interface_scope(),
            DEFAULT_MACOS_INTERFACE_SCOPE
        );
        assert_eq!(
            settings.default_port_mapping_policy(),
            DEFAULT_MACOS_PORT_MAPPING_POLICY
        );
        assert_eq!(
            settings.default_consent_policy(),
            DEFAULT_MACOS_CONSENT_POLICY
        );
        assert_eq!(
            settings.default_privilege_scope(),
            DEFAULT_MACOS_PRIVILEGE_SCOPE
        );
        assert_eq!(
            settings.call_deadline_millis(),
            DEFAULT_MACOS_CALL_DEADLINE_MILLIS
        );
        assert_eq!(settings.max_retry_attempts(), DEFAULT_MACOS_RETRY_ATTEMPTS);
        assert_eq!(
            settings.retry_backoff_millis(),
            DEFAULT_MACOS_RETRY_BACKOFF_MILLIS
        );
    }
    assert!(explicit_res.is_ok());
    if let Ok(settings) = explicit_res {
        assert_eq!(
            settings.pf_anchor_name().as_str(),
            "com.chaintorrent.pf.custom"
        );
        assert_eq!(settings.rule_label_prefix().as_str(), "chaintorrent.custom");
        assert_eq!(
            settings.backend_mode(),
            MacosFirewallBackendMode::PfAnchorOnly
        );
        assert_eq!(settings.admitted_port_envelope().start_port(), 50_000);
        assert_eq!(settings.admitted_port_envelope().end_port(), 50_100);
        assert_eq!(settings.max_explicit_port_span(), 32);
        assert_eq!(
            settings.default_port_selection_mode(),
            FirewallPortSelectionMode::ExplicitRange
        );
        assert_eq!(
            settings.default_interface_scope(),
            FirewallInterfaceScope::LocalNetwork
        );
        assert_eq!(
            settings.default_port_mapping_policy(),
            FirewallPortMappingPolicy::Off
        );
        assert_eq!(
            settings.default_consent_policy(),
            FirewallConsentPolicy::PreConsented
        );
        assert_eq!(
            settings.default_privilege_scope(),
            FirewallPrivilegeScope::ElevatedSystemRule
        );
        assert_eq!(settings.call_deadline_millis(), 15_000);
        assert_eq!(settings.max_retry_attempts(), 4);
        assert_eq!(settings.retry_backoff_millis(), 500);
    }
}

// Covers: XA-01, BRANCH-ADMIT-NON-OBJECT-DOCUMENT, BRANCH-ADMIT-EXCEEDS-KEY-CEILING, BRANCH-ADMIT-EXCEEDS-DEPTH-OR-SIZE-CEILING
// Contract: admit_macos_firewall_settings refuses non-object JSON roots, > 16 top-level keys, depth > 4, and byte size > 8192 ahead of field extraction.
// Arrange: default deps/params, a JSON array root, an object with 17 keys, a depth-5 nested object, and an object with an 8192-byte string value.
// Act:     call admit_macos_firewall_settings on each structurally invalid document.
// Assert:  returns exact whole-error NonObjectDocument, DocumentExceedsKeyCeiling, DocumentExceedsDepthCeiling, and DocumentExceedsSizeCeiling values.
#[test]
fn admit_refuses_structural_bounds_violations() {
    // Arrange
    let deps = build_admit_macos_firewall_settings_deps(
        AdmitMacosFirewallSettingsDepsOverrides::default(),
    );
    let params = build_admit_macos_firewall_settings_params(
        AdmitMacosFirewallSettingsParamsOverrides::default(),
    );
    let non_object = json!(["not", "an", "object"]);
    let mut too_many_keys = Map::new();
    for index in 0..=MAX_MACOS_SETTINGS_OBJECT_KEYS {
        too_many_keys.insert(format!("k{index}"), json!(1));
    }
    let deep_payload = json!({ "schema_version": { "a": { "b": { "c": { "d": 1 } } } } });
    let oversized_payload = json!({
        "schema_version": 1,
        "pf_anchor_name": "a".repeat(MAX_MACOS_SETTINGS_DOCUMENT_BYTES),
    });

    // Act
    let non_object_res = admit_macos_firewall_settings(&deps, params, non_object);
    let keys_res = admit_macos_firewall_settings(&deps, params, Value::Object(too_many_keys));
    let depth_res = admit_macos_firewall_settings(&deps, params, deep_payload);
    let size_res = admit_macos_firewall_settings(&deps, params, oversized_payload);

    // Assert
    assert_eq!(
        non_object_res,
        Err(MacosFirewallSettingsError::NonObjectDocument)
    );
    assert_eq!(
        keys_res,
        Err(MacosFirewallSettingsError::DocumentExceedsKeyCeiling {
            observed_keys: MAX_MACOS_SETTINGS_OBJECT_KEYS + 1,
            max_keys: MAX_MACOS_SETTINGS_OBJECT_KEYS,
        })
    );
    assert_eq!(
        depth_res,
        Err(MacosFirewallSettingsError::DocumentExceedsDepthCeiling {
            observed_depth: MAX_MACOS_SETTINGS_JSON_DEPTH + 1,
            max_depth: MAX_MACOS_SETTINGS_JSON_DEPTH,
        })
    );
    assert_eq!(
        size_res,
        Err(MacosFirewallSettingsError::DocumentExceedsSizeCeiling {
            observed_bytes: MAX_MACOS_SETTINGS_DOCUMENT_BYTES + 2,
            max_bytes: MAX_MACOS_SETTINGS_DOCUMENT_BYTES,
        })
    );
}

// Covers: XA-01, BRANCH-ADMIT-UNKNOWN-SETTING-KEY, BRANCH-ADMIT-MISSING-SCHEMA-VERSION, BRANCH-ADMIT-INVALID-FIELD-TYPE
// Contract: admit_macos_firewall_settings fails closed on unknown keys, missing schema_version, and invalid or out-of-range JSON field types (including explicit null).
// Arrange: default deps/params, a document with unknown key "unknown_knob", a document missing schema_version, and 16 invalid-type documents covering every admitted field.
// Act:     call admit_macos_firewall_settings on each document.
// Assert:  returns exact whole-error UnknownSettingKey, MissingRequiredField, and InvalidFieldType values for each offending field.
#[test]
fn admit_refuses_unknown_key_missing_schema_and_invalid_field_types() {
    // Arrange
    let deps = build_admit_macos_firewall_settings_deps(
        AdmitMacosFirewallSettingsDepsOverrides::default(),
    );
    let params = build_admit_macos_firewall_settings_params(
        AdmitMacosFirewallSettingsParamsOverrides::default(),
    );
    let unknown_key_doc = json!({ "schema_version": 1, "unknown_knob": true });
    let missing_schema_doc = json!({ "pf_anchor_name": "com.chaintorrent.pf" });
    let invalid_type_cases = [
        (
            json!({ "schema_version": "1" }),
            MacosFirewallSettingsField::SchemaVersion,
        ),
        (
            json!({ "schema_version": 70_000 }),
            MacosFirewallSettingsField::SchemaVersion,
        ),
        (
            json!({ "schema_version": 1, "pf_anchor_name": Value::Null }),
            MacosFirewallSettingsField::PfAnchorName,
        ),
        (
            json!({ "schema_version": 1, "rule_label_prefix": 42 }),
            MacosFirewallSettingsField::RuleLabelPrefix,
        ),
        (
            json!({ "schema_version": 1, "backend_mode": false }),
            MacosFirewallSettingsField::BackendMode,
        ),
        (
            json!({ "schema_version": 1, "admitted_port_range_start": -1 }),
            MacosFirewallSettingsField::AdmittedPortRangeStart,
        ),
        (
            json!({ "schema_version": 1, "admitted_port_range_end": 70_000 }),
            MacosFirewallSettingsField::AdmittedPortRangeEnd,
        ),
        (
            json!({ "schema_version": 1, "max_explicit_port_span": "16" }),
            MacosFirewallSettingsField::MaxExplicitPortSpan,
        ),
        (
            json!({ "schema_version": 1, "default_port_selection_mode": 1 }),
            MacosFirewallSettingsField::DefaultPortSelectionMode,
        ),
        (
            json!({ "schema_version": 1, "default_interface_scope": true }),
            MacosFirewallSettingsField::DefaultInterfaceScope,
        ),
        (
            json!({ "schema_version": 1, "default_port_mapping_policy": Value::Null }),
            MacosFirewallSettingsField::DefaultPortMappingPolicy,
        ),
        (
            json!({ "schema_version": 1, "default_consent_policy": 0 }),
            MacosFirewallSettingsField::DefaultConsentPolicy,
        ),
        (
            json!({ "schema_version": 1, "default_privilege_scope": [] }),
            MacosFirewallSettingsField::DefaultPrivilegeScope,
        ),
        (
            json!({ "schema_version": 1, "call_deadline_millis": -10 }),
            MacosFirewallSettingsField::CallDeadlineMillis,
        ),
        (
            json!({ "schema_version": 1, "max_retry_attempts": 256 }),
            MacosFirewallSettingsField::MaxRetryAttempts,
        ),
        (
            json!({ "schema_version": 1, "retry_backoff_millis": "250" }),
            MacosFirewallSettingsField::RetryBackoffMillis,
        ),
    ];

    // Act
    let unknown_key_res = admit_macos_firewall_settings(&deps, params, unknown_key_doc);
    let missing_schema_res = admit_macos_firewall_settings(&deps, params, missing_schema_doc);
    let type_results: Vec<_> = invalid_type_cases
        .iter()
        .map(|(doc, _)| admit_macos_firewall_settings(&deps, params, doc.clone()))
        .collect();

    // Assert
    assert_eq!(
        unknown_key_res,
        Err(MacosFirewallSettingsError::UnknownSettingKey {
            unrecognized_key: "unknown_knob".to_owned(),
        })
    );
    assert_eq!(
        missing_schema_res,
        Err(MacosFirewallSettingsError::MissingRequiredField {
            field: MacosFirewallSettingsField::SchemaVersion,
        })
    );
    for (result, (_, expected_field)) in type_results.into_iter().zip(invalid_type_cases.iter()) {
        assert_eq!(
            result,
            Err(MacosFirewallSettingsError::InvalidFieldType {
                field: *expected_field,
            })
        );
    }
}

// Covers: XA-01, SI-19, ST-06, BRANCH-ADMIT-IDENTIFIER-OR-VALUE-REFUSAL
// Contract: admit_macos_firewall_settings propagates FirewallDeclarationError wrapped in FirewallDeclaration and surfaces UnknownIdentifierName for unknown backend_mode.
// Arrange: default deps/params and JSON documents with a leading-dash pf_anchor_name, inverted port range, unknown default_consent_policy, and unknown backend_mode.
// Act:     call admit_macos_firewall_settings on each document.
// Assert:  returns exact whole-error FirewallDeclaration wrapping the upstream FirewallDeclarationError or UnknownIdentifierName for BackendMode.
#[test]
fn admit_refuses_invalid_identifiers_labels_and_port_ranges() {
    // Arrange
    let deps = build_admit_macos_firewall_settings_deps(
        AdmitMacosFirewallSettingsDepsOverrides::default(),
    );
    let params = build_admit_macos_firewall_settings_params(
        AdmitMacosFirewallSettingsParamsOverrides::default(),
    );
    let bad_label = json!({ "schema_version": 1, "pf_anchor_name": "-leading-dash" });
    let inverted_ports = json!({
        "schema_version": 1,
        "admitted_port_range_start": 50_100,
        "admitted_port_range_end": 50_000,
    });
    let bad_consent = json!({ "schema_version": 1, "default_consent_policy": "allow_all" });
    let bad_backend = json!({ "schema_version": 1, "backend_mode": "iptables" });

    // Act
    let label_res = admit_macos_firewall_settings(&deps, params, bad_label);
    let port_res = admit_macos_firewall_settings(&deps, params, inverted_ports);
    let consent_res = admit_macos_firewall_settings(&deps, params, bad_consent);
    let backend_res = admit_macos_firewall_settings(&deps, params, bad_backend);

    // Assert
    assert_eq!(
        label_res,
        Err(MacosFirewallSettingsError::FirewallDeclaration(
            FirewallDeclarationError::InvalidRuleLabelSyntax {
                offending_byte: b'-',
                byte_offset: 0,
            }
        ))
    );
    assert_eq!(
        port_res,
        Err(MacosFirewallSettingsError::FirewallDeclaration(
            FirewallDeclarationError::InvertedPortRange {
                start_port: 50_100,
                end_port: 50_000,
            }
        ))
    );
    assert_eq!(
        consent_res,
        Err(MacosFirewallSettingsError::FirewallDeclaration(
            FirewallDeclarationError::UnknownIdentifierName {
                domain: FirewallDomain::ConsentPolicy,
                unrecognized_name: "allow_all".to_owned(),
            }
        ))
    );
    assert_eq!(
        backend_res,
        Err(MacosFirewallSettingsError::UnknownIdentifierName {
            domain: MacosFirewallSettingsDomain::BackendMode,
            unrecognized_name: "iptables".to_owned(),
        })
    );
}

// Covers: XA-01, SI-19, ST-06, BRANCH-ADMIT-NON-OBJECT-DOCUMENT, BRANCH-ADMIT-EXCEEDS-KEY-CEILING, BRANCH-ADMIT-EXCEEDS-DEPTH-OR-SIZE-CEILING, BRANCH-ADMIT-UNKNOWN-SETTING-KEY, BRANCH-ADMIT-MISSING-SCHEMA-VERSION, BRANCH-ADMIT-INVALID-FIELD-TYPE, BRANCH-ADMIT-IDENTIFIER-OR-VALUE-REFUSAL, BRANCH-ADMIT-DEFAULTS-AND-INVARIANT-CHECK
// Contract: All persisted regression fixtures and generated shrinking malformed JSON documents are refused cleanly with non-empty Display diagnostics.
// Arrange: default deps/params, MACOS_FIREWALL_SETTINGS_REGRESSION_CASES, and a 64-case proptest TestRunner over arb_malformed_macos_firewall_settings_json_value.
// Act:     parse and admit every regression fixture and run the proptest strategy through admit_macos_firewall_settings.
// Assert:  every regression fixture parses as valid JSON, is refused with non-empty Display text, and the proptest run succeeds.
#[test]
fn admit_replays_regression_fixtures_and_malformed_proptest_strategy() {
    // Arrange
    let deps = build_admit_macos_firewall_settings_deps(
        AdmitMacosFirewallSettingsDepsOverrides::default(),
    );
    let params = build_admit_macos_firewall_settings_params(
        AdmitMacosFirewallSettingsParamsOverrides::default(),
    );
    let mut runner = TestRunner::new(Config {
        cases: 64,
        ..Config::default()
    });

    // Act
    let regression_results: Vec<_> = MACOS_FIREWALL_SETTINGS_REGRESSION_CASES
        .iter()
        .map(|case| {
            let parsed = serde_json::from_slice::<Value>(case.raw_bytes);
            (
                case.name,
                parsed.map(|val| admit_macos_firewall_settings(&deps, params, val)),
            )
        })
        .collect();
    let strategy_run = runner.run(&arb_malformed_macos_firewall_settings_json_value(), |val| {
        let res = admit_macos_firewall_settings(&deps, params, val);
        assert!(res.is_err());
        if let Err(err) = res {
            assert!(!err.to_string().is_empty());
        }
        Ok(())
    });

    // Assert
    for (name, parsed_res) in regression_results {
        assert!(parsed_res.is_ok(), "fixture {name} must be valid JSON");
        if let Ok(admit_res) = parsed_res {
            assert!(admit_res.is_err(), "fixture {name} must be refused");
            if let Err(err) = admit_res {
                assert!(!err.to_string().is_empty(), "fixture {name} must format");
            }
        }
    }
    assert!(strategy_run.is_ok());
}

// Covers: XA-01, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-DELEGATE, BRANCH-ERROR-SOURCE-NONE
// Contract: Every MacosFirewallSettingsError variant renders non-empty secret-free Display text, FirewallDeclaration delegates source() to Some(inner), local variants return None, and MacosFirewallSettingsError is Send + Sync + 'static.
// Arrange: compile-time Send + Sync + 'static check, a FirewallDeclaration variant wrapping an upstream FirewallDeclarationError, and an array of all 18 local MacosFirewallSettingsError variants.
// Act:     format each variant via to_string() and inspect std::error::Error::source() with downcast_ref::<FirewallDeclarationError>().
// Assert:  every variant formats non-empty Display text, FirewallDeclaration source downcasts to Some(upstream), and every local variant returns source() == None.
#[test]
fn settings_error_display_source_and_thread_safety() {
    // Arrange
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<MacosFirewallSettingsError>();

    let upstream = FirewallDeclarationError::UnknownIdentifierName {
        domain: FirewallDomain::ConsentPolicy,
        unrecognized_name: "bogus".to_owned(),
    };
    let delegated = MacosFirewallSettingsError::FirewallDeclaration(upstream.clone());
    let local_variants = [
        MacosFirewallSettingsError::UnknownIdentifierName {
            domain: MacosFirewallSettingsDomain::BackendMode,
            unrecognized_name: "bad".to_owned(),
        },
        MacosFirewallSettingsError::UnknownWireCode {
            domain: MacosFirewallSettingsDomain::SettingsField,
            unrecognized_code: 42,
        },
        MacosFirewallSettingsError::NonObjectDocument,
        MacosFirewallSettingsError::DocumentExceedsSizeCeiling {
            observed_bytes: 9_000,
            max_bytes: 8_192,
        },
        MacosFirewallSettingsError::DocumentExceedsDepthCeiling {
            observed_depth: 5,
            max_depth: 4,
        },
        MacosFirewallSettingsError::DocumentExceedsKeyCeiling {
            observed_keys: 17,
            max_keys: 16,
        },
        MacosFirewallSettingsError::UnknownSettingKey {
            unrecognized_key: "foo".to_owned(),
        },
        MacosFirewallSettingsError::MissingRequiredField {
            field: MacosFirewallSettingsField::SchemaVersion,
        },
        MacosFirewallSettingsError::InvalidFieldType {
            field: MacosFirewallSettingsField::CallDeadlineMillis,
        },
        MacosFirewallSettingsError::UnsupportedSchemaVersion {
            found_version: 9,
            supported_version: 1,
        },
        MacosFirewallSettingsError::PfAnchorNameExceedsMaximum {
            actual_bytes: 64,
            max_bytes: 63,
        },
        MacosFirewallSettingsError::RuleLabelPrefixExceedsMaximum {
            actual_bytes: 49,
            max_bytes: 48,
        },
        MacosFirewallSettingsError::PrivilegedPortEnvelopeRefused {
            start_port: 80,
            min_unprivileged_port: 1_024,
        },
        MacosFirewallSettingsError::ExplicitPortSpanOutOfBounds {
            span: 65,
            min_span: 1,
            max_allowed_span: 64,
        },
        MacosFirewallSettingsError::IncompatibleBackendAndPrivilegeScope {
            backend_mode: MacosFirewallBackendMode::PfAnchorOnly,
            privilege_scope: FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
        },
        MacosFirewallSettingsError::CallDeadlineOutOfBounds {
            deadline_millis: 100,
            min_millis: 500,
            max_millis: 60_000,
        },
        MacosFirewallSettingsError::RetryAttemptsExceedMaximum {
            attempts: 6,
            max_attempts: 5,
        },
        MacosFirewallSettingsError::RetryBackoffOutOfBounds {
            backoff_millis: 50,
            min_millis: 100,
            max_allowed_millis: 5_000,
        },
    ];

    // Act
    let delegated_display = delegated.to_string();
    let delegated_source = delegated
        .source()
        .and_then(|err| err.downcast_ref::<FirewallDeclarationError>())
        .cloned();

    // Assert
    assert!(!delegated_display.is_empty());
    assert_eq!(delegated_source, Some(upstream));
    for variant in &local_variants {
        assert!(!variant.to_string().is_empty());
        assert!(variant.source().is_none());
    }
}
