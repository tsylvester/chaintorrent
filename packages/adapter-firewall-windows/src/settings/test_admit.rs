//! Unit tests for `admit_windows_firewall_settings` covering pre-decode JSON intake bounds, object structure, unknown fields, schema version, field-type / integer-range refusals, and persisted/generated regression cases.

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use serde_json::{Value, json};

use super::admit_windows_firewall_settings;
use super::interface::{
    MAX_WINDOWS_FIREWALL_SETTINGS_JSON_BYTES, MAX_WINDOWS_FIREWALL_SETTINGS_JSON_DEPTH,
    WINDOWS_FIREWALL_SETTINGS_SCHEMA_VERSION, WindowsFirewallSettingsError,
    WindowsFirewallSettingsField,
};
use super::mock::{
    AdmitWindowsFirewallSettingsDepsOverrides, AdmitWindowsFirewallSettingsParamsOverrides,
    arb_malformed_windows_firewall_settings_json, build_admit_windows_firewall_settings_deps,
    build_admit_windows_firewall_settings_params,
    build_valid_windows_firewall_settings_json_profiles,
    persisted_windows_firewall_settings_regression_cases,
};

/// Covers: XA-01, BRANCH-ADMIT-DEPTH-EXCEEDS-MAXIMUM
/// Contract: admit_windows_firewall_settings aborts ahead of serialization and decoding when JSON nesting depth exceeds 4.
/// Arrange: JSON object nested to depth 5 (`{"a":{"b":{"c":{"d":{"e":1}}}}}`).
/// Act: call admit_windows_firewall_settings with the over-deep payload.
/// Assert: returns Err(DocumentDepthExceedsMaximum { actual_depth: 5, max_depth: 4 }).
#[test]
fn admit_refuses_json_depth_exceeding_maximum() {
    // Arrange
    let deps = build_admit_windows_firewall_settings_deps(
        AdmitWindowsFirewallSettingsDepsOverrides::default(),
    );
    let params = build_admit_windows_firewall_settings_params(
        AdmitWindowsFirewallSettingsParamsOverrides::default(),
    );
    let payload = json!({ "a": { "b": { "c": { "d": { "e": 1 } } } } });

    // Act
    let outcome = admit_windows_firewall_settings(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(WindowsFirewallSettingsError::DocumentDepthExceedsMaximum {
            actual_depth: 5,
            max_depth: MAX_WINDOWS_FIREWALL_SETTINGS_JSON_DEPTH,
        })
    );
} // admit_refuses_json_depth_exceeding_maximum

/// Covers: XA-01, BRANCH-ADMIT-SIZE-EXCEEDS-MAXIMUM
/// Contract: admit_windows_firewall_settings refuses serialized JSON documents exceeding 4_096 bytes ahead of field decoding.
/// Arrange: JSON object with a 4_096-byte string value so serialized length exceeds 4_096 bytes.
/// Act: call admit_windows_firewall_settings with the oversized payload.
/// Assert: returns Err(DocumentSizeExceedsMaximum { actual_bytes, max_bytes: 4_096 }) with actual_bytes > 4_096.
#[test]
fn admit_refuses_json_size_exceeding_maximum() {
    // Arrange
    let deps = build_admit_windows_firewall_settings_deps(
        AdmitWindowsFirewallSettingsDepsOverrides::default(),
    );
    let params = build_admit_windows_firewall_settings_params(
        AdmitWindowsFirewallSettingsParamsOverrides::default(),
    );
    let payload = json!({
        "schema_version": 1,
        "rule_label_prefix": "x".repeat(MAX_WINDOWS_FIREWALL_SETTINGS_JSON_BYTES),
    });
    let expected_bytes = serde_json::to_vec(&payload).map_or(0, |bytes| bytes.len());

    // Act
    let outcome = admit_windows_firewall_settings(&deps, params, payload);

    // Assert
    assert!(expected_bytes > MAX_WINDOWS_FIREWALL_SETTINGS_JSON_BYTES);
    assert_eq!(
        outcome,
        Err(WindowsFirewallSettingsError::DocumentSizeExceedsMaximum {
            actual_bytes: expected_bytes,
            max_bytes: MAX_WINDOWS_FIREWALL_SETTINGS_JSON_BYTES,
        })
    );
} // admit_refuses_json_size_exceeding_maximum

/// Covers: XA-01, BRANCH-ADMIT-NOT-JSON-OBJECT
/// Contract: admit_windows_firewall_settings fails closed on null, boolean, number, string, and array JSON root values.
/// Arrange: five non-object JSON root values (null, true, 1, "obj", [1]).
/// Act: call admit_windows_firewall_settings on each root value.
/// Assert: every call returns Err(DocumentNotJsonObject).
#[test]
fn admit_refuses_non_object_json_roots() {
    // Arrange
    let deps = build_admit_windows_firewall_settings_deps(
        AdmitWindowsFirewallSettingsDepsOverrides::default(),
    );
    let params = build_admit_windows_firewall_settings_params(
        AdmitWindowsFirewallSettingsParamsOverrides::default(),
    );
    let roots = [Value::Null, json!(true), json!(1), json!("obj"), json!([1])];

    // Act
    let outcomes: Vec<_> = roots
        .into_iter()
        .map(|root| admit_windows_firewall_settings(&deps, params, root))
        .collect();

    // Assert
    for outcome in outcomes {
        assert_eq!(
            outcome,
            Err(WindowsFirewallSettingsError::DocumentNotJsonObject)
        );
    }
} // admit_refuses_non_object_json_roots

/// Covers: XA-01, BRANCH-ADMIT-UNKNOWN-FIELD
/// Contract: admit_windows_firewall_settings fails closed when any JSON object key is unrecognized.
/// Arrange: JSON object with schema_version 1 and unknown key "target_platform".
/// Act: call admit_windows_firewall_settings.
/// Assert: returns Err(UnknownSettingsField { field_name: "target_platform" }).
#[test]
fn admit_refuses_unknown_settings_field() {
    // Arrange
    let deps = build_admit_windows_firewall_settings_deps(
        AdmitWindowsFirewallSettingsDepsOverrides::default(),
    );
    let params = build_admit_windows_firewall_settings_params(
        AdmitWindowsFirewallSettingsParamsOverrides::default(),
    );
    let payload = json!({
        "schema_version": 1,
        "target_platform": "linux",
    });

    // Act
    let outcome = admit_windows_firewall_settings(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(WindowsFirewallSettingsError::UnknownSettingsField {
            field_name: "target_platform".to_owned(),
        })
    );
} // admit_refuses_unknown_settings_field

/// Covers: XA-01, BRANCH-ADMIT-MISSING-OR-INVALID-SCHEMA-VERSION
/// Contract: admit_windows_firewall_settings refuses missing, non-unsigned-integer, and u16-overflowing schema_version values.
/// Arrange: three JSON objects with omitted schema_version, string "1", and integer 70_000.
/// Act: call admit_windows_firewall_settings on each object.
/// Assert: returns MissingSchemaVersion, FieldTypeMismatch(SchemaVersion), and FieldIntegerOutOfRange(SchemaVersion).
#[test]
fn admit_refuses_missing_or_invalid_schema_version() {
    // Arrange
    let deps = build_admit_windows_firewall_settings_deps(
        AdmitWindowsFirewallSettingsDepsOverrides::default(),
    );
    let params = build_admit_windows_firewall_settings_params(
        AdmitWindowsFirewallSettingsParamsOverrides::default(),
    );
    let missing = json!({});
    let wrong_type = json!({ "schema_version": "1" });
    let out_of_range = json!({ "schema_version": 70_000_u64 });

    // Act
    let missing_outcome = admit_windows_firewall_settings(&deps, params, missing);
    let wrong_type_outcome = admit_windows_firewall_settings(&deps, params, wrong_type);
    let out_of_range_outcome = admit_windows_firewall_settings(&deps, params, out_of_range);

    // Assert
    assert_eq!(
        missing_outcome,
        Err(WindowsFirewallSettingsError::MissingSchemaVersion)
    );
    assert_eq!(
        wrong_type_outcome,
        Err(WindowsFirewallSettingsError::FieldTypeMismatch {
            field: WindowsFirewallSettingsField::SchemaVersion,
        })
    );
    assert_eq!(
        out_of_range_outcome,
        Err(WindowsFirewallSettingsError::FieldIntegerOutOfRange {
            field: WindowsFirewallSettingsField::SchemaVersion,
        })
    );
} // admit_refuses_missing_or_invalid_schema_version

/// Covers: XA-01, BRANCH-ADMIT-UNSUPPORTED-SCHEMA-VERSION
/// Contract: admit_windows_firewall_settings refuses decoded u16 schema_version values other than 1.
/// Arrange: JSON object with schema_version 2.
/// Act: call admit_windows_firewall_settings.
/// Assert: returns Err(UnsupportedSchemaVersion { actual_version: 2, expected_version: 1 }).
#[test]
fn admit_refuses_unsupported_schema_version() {
    // Arrange
    let deps = build_admit_windows_firewall_settings_deps(
        AdmitWindowsFirewallSettingsDepsOverrides::default(),
    );
    let params = build_admit_windows_firewall_settings_params(
        AdmitWindowsFirewallSettingsParamsOverrides::default(),
    );
    let payload = json!({ "schema_version": 2 });

    // Act
    let outcome = admit_windows_firewall_settings(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(WindowsFirewallSettingsError::UnsupportedSchemaVersion {
            actual_version: 2_u16,
            expected_version: WINDOWS_FIREWALL_SETTINGS_SCHEMA_VERSION,
        })
    );
} // admit_refuses_unsupported_schema_version

/// Covers: XA-01, BRANCH-ADMIT-FIELD-TYPE-OR-INTEGER-RANGE-REFUSAL
/// Contract: admit_windows_firewall_settings refuses wrong JSON value types across optional fields and u16 overflows on port/span fields.
/// Arrange: payloads with wrong types for string and integer fields plus u16 overflows on port_envelope_start, port_envelope_end, and max_explicit_range_ports.
/// Act: call admit_windows_firewall_settings on each payload.
/// Assert: each call returns the exact FieldTypeMismatch or FieldIntegerOutOfRange naming the offending WindowsFirewallSettingsField.
#[test]
fn admit_refuses_field_type_mismatches_and_integer_overflows() {
    // Arrange
    let deps = build_admit_windows_firewall_settings_deps(
        AdmitWindowsFirewallSettingsDepsOverrides::default(),
    );
    let params = build_admit_windows_firewall_settings_params(
        AdmitWindowsFirewallSettingsParamsOverrides::default(),
    );
    let type_cases = [
        (
            json!({ "schema_version": 1, "rule_label_prefix": 123 }),
            WindowsFirewallSettingsField::RuleLabelPrefix,
        ),
        (
            json!({ "schema_version": 1, "port_envelope_start": "1024" }),
            WindowsFirewallSettingsField::PortEnvelopeStart,
        ),
        (
            json!({ "schema_version": 1, "port_envelope_end": false }),
            WindowsFirewallSettingsField::PortEnvelopeEnd,
        ),
        (
            json!({ "schema_version": 1, "max_explicit_range_ports": -1 }),
            WindowsFirewallSettingsField::MaxExplicitRangePorts,
        ),
        (
            json!({ "schema_version": 1, "consent_policy": 1 }),
            WindowsFirewallSettingsField::ConsentPolicy,
        ),
        (
            json!({ "schema_version": 1, "privilege_scope": true }),
            WindowsFirewallSettingsField::PrivilegeScope,
        ),
        (
            json!({ "schema_version": 1, "default_protocol": [] }),
            WindowsFirewallSettingsField::DefaultProtocol,
        ),
        (
            json!({ "schema_version": 1, "default_port_selection_mode": {} }),
            WindowsFirewallSettingsField::DefaultPortSelectionMode,
        ),
        (
            json!({ "schema_version": 1, "default_interface_scope": null }),
            WindowsFirewallSettingsField::DefaultInterfaceScope,
        ),
        (
            json!({ "schema_version": 1, "default_port_mapping_policy": 0 }),
            WindowsFirewallSettingsField::DefaultPortMappingPolicy,
        ),
        (
            json!({ "schema_version": 1, "profile_scope": 1 }),
            WindowsFirewallSettingsField::ProfileScope,
        ),
        (
            json!({ "schema_version": 1, "call_deadline_millis": "10000" }),
            WindowsFirewallSettingsField::CallDeadlineMillis,
        ),
    ];
    let range_cases = [
        (
            json!({ "schema_version": 1, "port_envelope_start": 65_536_u64 }),
            WindowsFirewallSettingsField::PortEnvelopeStart,
        ),
        (
            json!({ "schema_version": 1, "port_envelope_end": 70_000_u64 }),
            WindowsFirewallSettingsField::PortEnvelopeEnd,
        ),
        (
            json!({ "schema_version": 1, "max_explicit_range_ports": 65_536_u64 }),
            WindowsFirewallSettingsField::MaxExplicitRangePorts,
        ),
    ];

    // Act
    let type_outcomes: Vec<_> = type_cases
        .into_iter()
        .map(|(payload, field)| {
            (
                admit_windows_firewall_settings(&deps, params, payload),
                field,
            )
        })
        .collect();
    let range_outcomes: Vec<_> = range_cases
        .into_iter()
        .map(|(payload, field)| {
            (
                admit_windows_firewall_settings(&deps, params, payload),
                field,
            )
        })
        .collect();

    // Assert
    for (outcome, field) in type_outcomes {
        assert_eq!(
            outcome,
            Err(WindowsFirewallSettingsError::FieldTypeMismatch { field })
        );
    }
    for (outcome, field) in range_outcomes {
        assert_eq!(
            outcome,
            Err(WindowsFirewallSettingsError::FieldIntegerOutOfRange { field })
        );
    }
} // admit_refuses_field_type_mismatches_and_integer_overflows

/// Covers: XA-01, SI-19, ST-06, BRANCH-ADMIT-VALID-DEFAULTS-AND-OVERRIDES
/// Contract: every valid JSON profile admits cleanly, every persisted regression case fails with its exact expected error, and bounded malformed-JSON samples fail closed without panic.
/// Arrange: valid JSON profiles, persisted regression cases, and 32 deterministic samples from arb_malformed_windows_firewall_settings_json.
/// Act: admit every valid profile, replay every regression case, and evaluate 32 bounded malformed samples.
/// Assert: all valid profiles return Ok, all regression cases equal Err(expected_error), and all malformed samples return Err with non-empty Display text.
#[test]
fn valid_profiles_regression_cases_and_malformed_generator_hold() {
    // Arrange
    let deps = build_admit_windows_firewall_settings_deps(
        AdmitWindowsFirewallSettingsDepsOverrides::default(),
    );
    let params = build_admit_windows_firewall_settings_params(
        AdmitWindowsFirewallSettingsParamsOverrides::default(),
    );
    let profiles = build_valid_windows_firewall_settings_json_profiles();
    let regressions = persisted_windows_firewall_settings_regression_cases();
    let strategy = arb_malformed_windows_firewall_settings_json();
    let mut runner = TestRunner::deterministic();

    // Act
    let profile_outcomes: Vec<_> = profiles
        .into_iter()
        .map(|profile| admit_windows_firewall_settings(&deps, params, profile))
        .collect();
    let regression_outcomes: Vec<_> = regressions
        .into_iter()
        .map(|case| {
            let outcome = admit_windows_firewall_settings(&deps, params, case.payload);
            (case.label, outcome, case.expected_error)
        })
        .collect();
    let mut malformed_outcomes = Vec::with_capacity(32);
    for _ in 0..32 {
        let tree = strategy.new_tree(&mut runner);
        if let Ok(valid_tree) = tree {
            malformed_outcomes.push(admit_windows_firewall_settings(
                &deps,
                params,
                valid_tree.current(),
            ));
        }
    }

    // Assert
    for outcome in profile_outcomes {
        assert!(outcome.is_ok());
    }
    for (label, outcome, expected) in regression_outcomes {
        assert_eq!(outcome, Err(expected), "case {label}");
    }
    assert_eq!(malformed_outcomes.len(), 32);
    for outcome in malformed_outcomes {
        assert!(outcome.is_err());
        if let Err(refusal) = outcome {
            assert!(!refusal.to_string().is_empty());
        }
    }
} // valid_profiles_regression_cases_and_malformed_generator_hold
