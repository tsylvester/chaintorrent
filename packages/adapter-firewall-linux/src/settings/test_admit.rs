//! Unit tests for JSON bytes and `serde_json::Value` boundary admission, persisted regression replay, and shrinking malformed-settings strategies in [`super`].

use std::error::Error;

use firewall_port::declaration::{
    FirewallConsentPolicy, FirewallDeclarationError, FirewallDomain, FirewallPortMappingPolicy,
    FirewallPrivilegeScope,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use serde_json::{Map, Value, json};

use super::{
    LinuxFirewallBackend, LinuxFirewallPortEnvelopeField, LinuxFirewallSettings,
    LinuxFirewallSettingsError, LinuxFirewallSettingsField, LinuxFirewallSettingsJsonOverrides,
    MAX_SETTINGS_DOCUMENT_BYTES, MAX_SETTINGS_JSON_DEPTH, MAX_SETTINGS_OBJECT_KEYS,
    admit_linux_firewall_settings, admit_linux_firewall_settings_bytes,
    build_linux_firewall_settings_json, malformed_linux_firewall_settings_bytes_strategy,
    malformed_linux_firewall_settings_json_strategy,
    persisted_linux_firewall_settings_bytes_regression_cases,
    persisted_linux_firewall_settings_json_regression_cases,
};

/// Covers: XA-01, BRANCH-ADMIT-BYTES-EXCEEDS-MAXIMUM, BRANCH-ADMIT-BYTES-INVALID-JSON
/// Contract: `admit_linux_firewall_settings_bytes` refuses oversized raw byte buffers before JSON parsing and refuses malformed UTF-8/JSON with `InvalidJsonEncoding`.
/// Arrange: 4097-byte buffer, truncated JSON bytes, and invalid UTF-8 bytes.
/// Act: invoke `admit_linux_firewall_settings_bytes` on each buffer.
/// Assert: oversized buffer returns `DocumentExceedsMaximumBytes` and malformed inputs return `InvalidJsonEncoding`.
#[test]
fn admit_bytes_refuses_oversized_and_invalid_json_buffers() {
    // Arrange
    let oversized = vec![b' '; MAX_SETTINGS_DOCUMENT_BYTES + 1];
    let truncated = b"{\"backend\":\"nftables\"";
    let invalid_utf8 = [0xFF_u8, 0xFE_u8];

    // Act
    let oversized_res = admit_linux_firewall_settings_bytes(&oversized);
    let truncated_res = admit_linux_firewall_settings_bytes(truncated);
    let utf8_res = admit_linux_firewall_settings_bytes(&invalid_utf8);

    // Assert
    assert_eq!(
        oversized_res,
        Err(LinuxFirewallSettingsError::DocumentExceedsMaximumBytes {
            actual_bytes: MAX_SETTINGS_DOCUMENT_BYTES + 1,
            max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
        })
    );
    assert_eq!(
        truncated_res,
        Err(LinuxFirewallSettingsError::InvalidJsonEncoding)
    );
    assert_eq!(
        utf8_res,
        Err(LinuxFirewallSettingsError::InvalidJsonEncoding)
    );
} // admit_bytes_refuses_oversized_and_invalid_json_buffers

/// Covers: XA-01, BRANCH-ADMIT-VALUE-NOT-OBJECT, BRANCH-ADMIT-VALUE-EXCEEDS-DEPTH, BRANCH-ADMIT-VALUE-EXCEEDS-MAXIMUM-BYTES, BRANCH-ADMIT-VALUE-TOO-MANY-KEYS
/// Contract: `admit_linux_firewall_settings` refuses non-object roots, depth > 2, serialized payloads > 4096 bytes, and objects with > 16 keys.
/// Arrange: non-object values, depth-3 object, oversized object, wide root object, and wide nested `admitted_port_envelope` object.
/// Act: invoke `admit_linux_firewall_settings` on each payload.
/// Assert: each payload returns its exact structural refusal error.
#[test]
fn admit_value_enforces_structural_ceilings() {
    // Arrange
    let non_objects = [
        Value::Null,
        json!(true),
        json!(7),
        json!("text"),
        json!([1]),
    ];
    let too_deep = json!({ "admitted_port_envelope": { "start_port": { "deep": 1 } } });
    let oversized = json!({ "chain_name": "a".repeat(MAX_SETTINGS_DOCUMENT_BYTES) });
    let mut wide_root = Map::new();
    let mut wide_envelope = Map::new();
    for idx in 0..=MAX_SETTINGS_OBJECT_KEYS {
        let _ = wide_root.insert(format!("k{idx}"), json!(idx));
        let _ = wide_envelope.insert(format!("e{idx}"), json!(idx));
    }
    let wide_root_doc = Value::Object(wide_root);
    let wide_env_doc = json!({ "admitted_port_envelope": Value::Object(wide_envelope) });
    let oversized_len = serde_json::to_vec(&oversized).map(|v| v.len()).unwrap_or(0);

    // Act
    let non_object_results: Vec<_> = non_objects
        .iter()
        .map(admit_linux_firewall_settings)
        .collect();
    let deep_res = admit_linux_firewall_settings(&too_deep);
    let oversized_res = admit_linux_firewall_settings(&oversized);
    let wide_root_res = admit_linux_firewall_settings(&wide_root_doc);
    let wide_env_res = admit_linux_firewall_settings(&wide_env_doc);

    // Assert
    for result in non_object_results {
        assert_eq!(
            result,
            Err(LinuxFirewallSettingsError::DocumentNotJsonObject)
        );
    }
    assert_eq!(
        deep_res,
        Err(LinuxFirewallSettingsError::DocumentExceedsMaximumDepth {
            max_depth: MAX_SETTINGS_JSON_DEPTH,
        })
    );
    assert_eq!(
        oversized_res,
        Err(LinuxFirewallSettingsError::DocumentExceedsMaximumBytes {
            actual_bytes: oversized_len,
            max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
        })
    );
    assert_eq!(
        wide_root_res,
        Err(LinuxFirewallSettingsError::TooManyObjectKeys {
            actual_keys: MAX_SETTINGS_OBJECT_KEYS + 1,
            max_keys: MAX_SETTINGS_OBJECT_KEYS,
        })
    );
    assert_eq!(
        wide_env_res,
        Err(LinuxFirewallSettingsError::TooManyObjectKeys {
            actual_keys: MAX_SETTINGS_OBJECT_KEYS + 1,
            max_keys: MAX_SETTINGS_OBJECT_KEYS,
        })
    );
} // admit_value_enforces_structural_ceilings

/// Covers: XA-01, BRANCH-ADMIT-VALUE-UNKNOWN-KEY, BRANCH-ADMIT-VALUE-INVALID-FIELD-TYPE, BRANCH-ADMIT-VALUE-INTEGER-OUT-OF-RANGE
/// Contract: `admit_linux_firewall_settings` refuses unknown root/envelope keys, mismatched field types across all top-level keys, and `u16`-overflowing integers.
/// Arrange: unknown top-level/envelope keys, one wrong-typed payload per top-level field, and `u16`-overflowing integer payloads.
/// Act: invoke `admit_linux_firewall_settings` on each payload.
/// Assert: each payload fails with the exact key, field, or overflow error.
#[test]
fn admit_value_refuses_unknown_keys_invalid_types_and_u16_overflow() {
    // Arrange
    let unknown_root = json!({ "unknown_top": true });
    let unknown_env = json!({
        "admitted_port_envelope": {
            "start_port": 49_152,
            "end_port": 65_535,
            "unknown_nested": 1
        }
    });
    let wrong_types = [
        (json!({ "backend": 1 }), LinuxFirewallSettingsField::Backend),
        (
            json!({ "chain_name": 1 }),
            LinuxFirewallSettingsField::ChainName,
        ),
        (
            json!({ "rule_label_prefix": false }),
            LinuxFirewallSettingsField::RuleLabelPrefix,
        ),
        (
            json!({ "admitted_port_envelope": "49152..65535" }),
            LinuxFirewallSettingsField::AdmittedPortEnvelope,
        ),
        (
            json!({ "max_explicit_range_ports": "16" }),
            LinuxFirewallSettingsField::MaxExplicitRangePorts,
        ),
        (
            json!({ "allow_privileged_ports": "false" }),
            LinuxFirewallSettingsField::AllowPrivilegedPorts,
        ),
        (
            json!({ "consent_policy": 1 }),
            LinuxFirewallSettingsField::ConsentPolicy,
        ),
        (
            json!({ "privilege_scope": 1 }),
            LinuxFirewallSettingsField::PrivilegeScope,
        ),
        (
            json!({ "port_mapping_policy": true }),
            LinuxFirewallSettingsField::PortMappingPolicy,
        ),
        (
            json!({ "call_deadline_millis": -1 }),
            LinuxFirewallSettingsField::CallDeadlineMillis,
        ),
    ];
    let overflow_max_span = json!({ "max_explicit_range_ports": 70_000_u64 });
    let overflow_start_port = json!({
        "admitted_port_envelope": { "start_port": 70_000_u64, "end_port": 65_535 }
    });
    let overflow_end_port = json!({
        "admitted_port_envelope": { "start_port": 49_152, "end_port": 70_000_u64 }
    });

    // Act
    let unknown_root_res = admit_linux_firewall_settings(&unknown_root);
    let unknown_env_res = admit_linux_firewall_settings(&unknown_env);
    let overflow_span_res = admit_linux_firewall_settings(&overflow_max_span);
    let overflow_start_res = admit_linux_firewall_settings(&overflow_start_port);
    let overflow_end_res = admit_linux_firewall_settings(&overflow_end_port);

    // Assert
    assert_eq!(
        unknown_root_res,
        Err(LinuxFirewallSettingsError::UnknownSettingKey {
            key: "unknown_top".to_owned(),
        })
    );
    assert_eq!(
        unknown_env_res,
        Err(LinuxFirewallSettingsError::UnknownPortEnvelopeKey {
            key: "unknown_nested".to_owned(),
        })
    );
    for (doc, field) in wrong_types {
        assert_eq!(
            admit_linux_firewall_settings(&doc),
            Err(LinuxFirewallSettingsError::InvalidFieldType { field })
        );
    }
    assert_eq!(
        overflow_span_res,
        Err(LinuxFirewallSettingsError::IntegerOutOfU16Range {
            field: LinuxFirewallSettingsField::MaxExplicitRangePorts,
        })
    );
    assert_eq!(
        overflow_start_res,
        Err(LinuxFirewallSettingsError::PortOutOfU16Range {
            field: LinuxFirewallPortEnvelopeField::StartPort,
        })
    );
    assert_eq!(
        overflow_end_res,
        Err(LinuxFirewallSettingsError::PortOutOfU16Range {
            field: LinuxFirewallPortEnvelopeField::EndPort,
        })
    );
} // admit_value_refuses_unknown_keys_invalid_types_and_u16_overflow

/// Covers: XA-01, SI-19, ST-06, BRANCH-ADMIT-VALUE-PORT-ENVELOPE-MALFORMED, BRANCH-ADMIT-VALUE-DECLARATION-IDENTIFIER-REFUSAL
/// Contract: `admit_linux_firewall_settings` refuses missing/non-integer/invalid port envelope fields and surfaces `firewall_port::declaration` identifier refusals intact.
/// Arrange: missing `start_port`/`end_port`, non-integer ports, zero/inverted ranges, and invalid `consent_policy`/`privilege_scope`/`port_mapping_policy` names.
/// Act: invoke `admit_linux_firewall_settings` on each payload.
/// Assert: each payload fails with its exact `LinuxFirewallSettingsError` variant and wrapped `FirewallDeclarationError`.
#[test]
fn admit_value_refuses_malformed_port_envelopes_and_declaration_identifiers() {
    // Arrange
    let missing_start = json!({ "admitted_port_envelope": { "end_port": 65_535 } });
    let missing_end = json!({ "admitted_port_envelope": { "start_port": 49_152 } });
    let bad_start_type = json!({
        "admitted_port_envelope": { "start_port": "49152", "end_port": 65_535 }
    });
    let bad_end_type = json!({
        "admitted_port_envelope": { "start_port": 49_152, "end_port": -5 }
    });
    let zero_port = json!({
        "admitted_port_envelope": { "start_port": 0, "end_port": 65_535 }
    });
    let inverted = json!({
        "admitted_port_envelope": { "start_port": 60_000, "end_port": 50_000 }
    });
    let bad_consent = json!({ "consent_policy": "always" });
    let bad_privilege = json!({ "privilege_scope": "root" });
    let bad_mapping = json!({ "port_mapping_policy": "maybe" });

    // Act
    let missing_start_res = admit_linux_firewall_settings(&missing_start);
    let missing_end_res = admit_linux_firewall_settings(&missing_end);
    let bad_start_res = admit_linux_firewall_settings(&bad_start_type);
    let bad_end_res = admit_linux_firewall_settings(&bad_end_type);
    let zero_res = admit_linux_firewall_settings(&zero_port);
    let inverted_res = admit_linux_firewall_settings(&inverted);
    let consent_res = admit_linux_firewall_settings(&bad_consent);
    let privilege_res = admit_linux_firewall_settings(&bad_privilege);
    let mapping_res = admit_linux_firewall_settings(&bad_mapping);

    // Assert
    assert_eq!(
        missing_start_res,
        Err(LinuxFirewallSettingsError::MissingPortEnvelopeField {
            field: LinuxFirewallPortEnvelopeField::StartPort,
        })
    );
    assert_eq!(
        missing_end_res,
        Err(LinuxFirewallSettingsError::MissingPortEnvelopeField {
            field: LinuxFirewallPortEnvelopeField::EndPort,
        })
    );
    assert_eq!(
        bad_start_res,
        Err(LinuxFirewallSettingsError::InvalidPortEnvelopeFieldType {
            field: LinuxFirewallPortEnvelopeField::StartPort,
        })
    );
    assert_eq!(
        bad_end_res,
        Err(LinuxFirewallSettingsError::InvalidPortEnvelopeFieldType {
            field: LinuxFirewallPortEnvelopeField::EndPort,
        })
    );
    assert_eq!(
        zero_res,
        Err(LinuxFirewallSettingsError::FirewallDeclaration(
            FirewallDeclarationError::ZeroFirewallPort
        ))
    );
    assert_eq!(
        inverted_res,
        Err(LinuxFirewallSettingsError::FirewallDeclaration(
            FirewallDeclarationError::InvertedPortRange {
                start_port: 60_000_u16,
                end_port: 50_000_u16,
            }
        ))
    );
    assert_eq!(
        consent_res,
        Err(LinuxFirewallSettingsError::FirewallDeclaration(
            FirewallDeclarationError::UnknownIdentifierName {
                domain: FirewallDomain::ConsentPolicy,
                unrecognized_name: "always".to_owned(),
            }
        ))
    );
    assert_eq!(
        privilege_res,
        Err(LinuxFirewallSettingsError::FirewallDeclaration(
            FirewallDeclarationError::UnknownIdentifierName {
                domain: FirewallDomain::PrivilegeScope,
                unrecognized_name: "root".to_owned(),
            }
        ))
    );
    assert_eq!(
        mapping_res,
        Err(LinuxFirewallSettingsError::FirewallDeclaration(
            FirewallDeclarationError::UnknownIdentifierName {
                domain: FirewallDomain::PortMappingPolicy,
                unrecognized_name: "maybe".to_owned(),
            }
        ))
    );
} // admit_value_refuses_malformed_port_envelopes_and_declaration_identifiers

/// Covers: XA-01, SI-19, ST-06, BRANCH-ADMIT-VALUE-VALID
/// Contract: `admit_linux_firewall_settings` and `admit_linux_firewall_settings_bytes` admit valid empty and fully-populated JSON documents including elevated privileged-port envelopes.
/// Arrange: an empty object `{}` and a full `ufw` document with elevated privileged ports `80..=443`.
/// Act: admit both via `admit_linux_firewall_settings` and raw UTF-8 JSON bytes via `admit_linux_firewall_settings_bytes`.
/// Assert: `{}` matches `LinuxFirewallSettings::default_settings()` and the `ufw` document preserves every configured field.
#[test]
fn admit_value_and_bytes_accept_valid_default_and_custom_documents() {
    // Arrange
    let empty_doc = json!({});
    let custom_doc = build_linux_firewall_settings_json(LinuxFirewallSettingsJsonOverrides {
        backend: Some(LinuxFirewallBackend::Ufw),
        chain_name: Some("ct_ufw_chain".to_owned()),
        rule_label_prefix: Some("ct.ufw".to_owned()),
        start_port: Some(80_u16),
        end_port: Some(443_u16),
        max_explicit_range_ports: Some(32_u16),
        allow_privileged_ports: Some(true),
        consent_policy: Some(FirewallConsentPolicy::PreConsented),
        privilege_scope: Some(FirewallPrivilegeScope::ElevatedSystemRule),
        port_mapping_policy: Some(FirewallPortMappingPolicy::Off),
        call_deadline_millis: Some(25_000_u64),
    });
    let custom_bytes = serde_json::to_vec(&custom_doc).unwrap_or_default();

    // Act
    let default_res = admit_linux_firewall_settings(&empty_doc);
    let custom_val_res = admit_linux_firewall_settings(&custom_doc);
    let custom_bytes_res = admit_linux_firewall_settings_bytes(&custom_bytes);

    // Assert
    assert_eq!(default_res, Ok(LinuxFirewallSettings::default_settings()));
    assert_eq!(custom_val_res, custom_bytes_res);
    assert!(custom_val_res.is_ok());
    if let Ok(settings) = custom_val_res {
        assert_eq!(settings.backend(), LinuxFirewallBackend::Ufw);
        assert_eq!(settings.chain_name().as_str(), "ct_ufw_chain");
        assert_eq!(settings.rule_label_prefix().as_str(), "ct.ufw");
        assert_eq!(settings.admitted_port_envelope().start_port(), 80_u16);
        assert_eq!(settings.admitted_port_envelope().end_port(), 443_u16);
        assert_eq!(settings.max_explicit_range_ports(), 32_u16);
        assert!(settings.allow_privileged_ports());
        assert_eq!(
            settings.consent_policy(),
            FirewallConsentPolicy::PreConsented
        );
        assert_eq!(
            settings.privilege_scope(),
            FirewallPrivilegeScope::ElevatedSystemRule
        );
        assert_eq!(
            settings.port_mapping_policy(),
            FirewallPortMappingPolicy::Off
        );
        assert_eq!(settings.call_deadline().as_millis(), 25_000_u64);
    }
} // admit_value_and_bytes_accept_valid_default_and_custom_documents

/// Covers: XA-01, SI-19, ST-06, BRANCH-ADMIT-BYTES-EXCEEDS-MAXIMUM, BRANCH-ADMIT-BYTES-INVALID-JSON, BRANCH-ADMIT-VALUE-NOT-OBJECT, BRANCH-ADMIT-VALUE-EXCEEDS-DEPTH, BRANCH-ADMIT-VALUE-TOO-MANY-KEYS, BRANCH-ADMIT-VALUE-UNKNOWN-KEY, BRANCH-ADMIT-VALUE-DECLARATION-IDENTIFIER-REFUSAL
/// Contract: Every persisted bytes/JSON regression fixture replays to its exact expected error, and malformed `proptest` strategies always produce well-formed refusals.
/// Arrange: persisted bytes and JSON regression cases plus deterministic `TestRunner` over both malformed strategies.
/// Act: replay every persisted fixture and draw 32 samples from each malformed strategy.
/// Assert: every persisted case equals its expected whole error and every strategy sample returns `Err` with non-empty `Display` and consistent `Error::source`.
#[test]
fn persisted_regression_cases_and_malformed_strategies_fail_closed() {
    // Arrange
    let byte_cases = persisted_linux_firewall_settings_bytes_regression_cases();
    let json_cases = persisted_linux_firewall_settings_json_regression_cases();
    let bytes_strategy = malformed_linux_firewall_settings_bytes_strategy();
    let json_strategy = malformed_linux_firewall_settings_json_strategy();
    let mut runner = TestRunner::deterministic();

    // Act
    let byte_outcomes: Vec<_> = byte_cases
        .into_iter()
        .map(|case| {
            (
                case.label,
                admit_linux_firewall_settings_bytes(&case.raw_bytes),
                case.expected_error,
            )
        })
        .collect();
    let json_outcomes: Vec<_> = json_cases
        .into_iter()
        .map(|case| {
            (
                case.label,
                admit_linux_firewall_settings(&case.document),
                case.expected_error,
            )
        })
        .collect();
    let mut strategy_byte_outcomes = Vec::with_capacity(32);
    let mut strategy_json_outcomes = Vec::with_capacity(32);
    for _ in 0..32 {
        let bytes_tree = bytes_strategy.new_tree(&mut runner);
        if let Ok(tree) = bytes_tree {
            strategy_byte_outcomes.push(Some(admit_linux_firewall_settings_bytes(&tree.current())));
        } else {
            strategy_byte_outcomes.push(None);
        }
        let json_tree = json_strategy.new_tree(&mut runner);
        if let Ok(tree) = json_tree {
            strategy_json_outcomes.push(Some(admit_linux_firewall_settings(&tree.current())));
        } else {
            strategy_json_outcomes.push(None);
        }
    }

    // Assert
    for (label, outcome, expected_error) in byte_outcomes {
        assert_eq!(outcome, Err(expected_error), "case {label}");
    }
    for (label, outcome, expected_error) in json_outcomes {
        assert_eq!(outcome, Err(expected_error), "case {label}");
    }
    for sample in strategy_byte_outcomes {
        assert!(sample.is_some());
        if let Some(outcome) = sample {
            assert!(outcome.is_err());
            if let Err(refusal) = outcome {
                assert!(!refusal.to_string().is_empty());
                if let LinuxFirewallSettingsError::FirewallDeclaration(ref inner) = refusal {
                    assert_eq!(
                        refusal
                            .source()
                            .and_then(|s| s.downcast_ref::<FirewallDeclarationError>()),
                        Some(inner)
                    );
                } else {
                    assert!(refusal.source().is_none());
                }
            }
        }
    }
    for sample in strategy_json_outcomes {
        assert!(sample.is_some());
        if let Some(outcome) = sample {
            assert!(outcome.is_err());
            if let Err(refusal) = outcome {
                assert!(!refusal.to_string().is_empty());
            }
        }
    }
} // persisted_regression_cases_and_malformed_strategies_fail_closed
