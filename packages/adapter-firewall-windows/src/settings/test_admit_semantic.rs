//! Unit tests for `admit_windows_firewall_settings` covering upstream declaration refusals, closed-set enum name refusals, semantic bounds refusals, and valid default/override admission.

use std::error::Error;

use firewall_port::declaration::{
    FirewallConsentPolicy, FirewallDeclarationError, FirewallDomain, FirewallInterfaceScope,
    FirewallPortMappingPolicy, FirewallPortSelectionMode, FirewallPrivilegeScope,
    FirewallTransportProtocol, MIN_UNPRIVILEGED_FIREWALL_PORT,
};
use serde_json::json;

use super::admit_windows_firewall_settings;
use super::interface::{
    AdmitWindowsFirewallSettingsFn, DEFAULT_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS,
    DEFAULT_WINDOWS_FIREWALL_CONSENT_POLICY, DEFAULT_WINDOWS_FIREWALL_INTERFACE_SCOPE,
    DEFAULT_WINDOWS_FIREWALL_MAX_EXPLICIT_RANGE_PORTS, DEFAULT_WINDOWS_FIREWALL_PORT_ENVELOPE_END,
    DEFAULT_WINDOWS_FIREWALL_PORT_ENVELOPE_START, DEFAULT_WINDOWS_FIREWALL_PORT_MAPPING_POLICY,
    DEFAULT_WINDOWS_FIREWALL_PORT_SELECTION_MODE, DEFAULT_WINDOWS_FIREWALL_PRIVILEGE_SCOPE,
    DEFAULT_WINDOWS_FIREWALL_PROFILE_SCOPE, DEFAULT_WINDOWS_FIREWALL_PROTOCOL,
    DEFAULT_WINDOWS_FIREWALL_RULE_PREFIX, MAX_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS,
    MAX_WINDOWS_FIREWALL_EXPLICIT_RANGE_PORTS, MAX_WINDOWS_FIREWALL_RULE_PREFIX_BYTES,
    MIN_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS, WINDOWS_FIREWALL_SETTINGS_SCHEMA_VERSION,
    WINDOWS_FIREWALL_TARGET_PLATFORM, WindowsFirewallProfileScope, WindowsFirewallSettingsDomain,
    WindowsFirewallSettingsError,
};
use super::mock::{
    AdmitWindowsFirewallSettingsDepsOverrides, AdmitWindowsFirewallSettingsParamsOverrides,
    WindowsFirewallSettingsJsonOverrides, build_admit_windows_firewall_settings_deps,
    build_admit_windows_firewall_settings_params, build_windows_firewall_settings_json,
    mock_admit_windows_firewall_settings,
};

/// Covers: XA-01, BRANCH-ADMIT-RULE-PREFIX-DECLARATION-REFUSAL
/// Contract: admit_windows_firewall_settings delegates rule_label_prefix syntax validation to FirewallRuleLabel::try_new and preserves FirewallDeclarationError unchanged as Error::source().
/// Arrange: JSON objects with empty rule_label_prefix and leading-hyphen "-bad" rule_label_prefix.
/// Act: call admit_windows_firewall_settings on both payloads.
/// Assert: both return FirewallDeclaration wrapping EmptyRuleLabel / InvalidRuleLabelSyntax and expose the exact inner error via source().
#[test]
fn admit_refuses_invalid_rule_label_prefix_via_declaration() {
    // Arrange
    let deps = build_admit_windows_firewall_settings_deps(
        AdmitWindowsFirewallSettingsDepsOverrides::default(),
    );
    let params = build_admit_windows_firewall_settings_params(
        AdmitWindowsFirewallSettingsParamsOverrides::default(),
    );
    let empty_payload = json!({ "schema_version": 1, "rule_label_prefix": "" });
    let syntax_payload = json!({ "schema_version": 1, "rule_label_prefix": "-bad" });

    // Act
    let empty_outcome = admit_windows_firewall_settings(&deps, params, empty_payload);
    let syntax_outcome = admit_windows_firewall_settings(&deps, params, syntax_payload);

    // Assert
    let expected_empty = FirewallDeclarationError::EmptyRuleLabel;
    let expected_syntax = FirewallDeclarationError::InvalidRuleLabelSyntax {
        offending_byte: b'-',
        byte_offset: 0,
    };
    assert_eq!(
        empty_outcome,
        Err(WindowsFirewallSettingsError::FirewallDeclaration(
            expected_empty.clone()
        ))
    );
    if let Err(ref err) = empty_outcome {
        assert_eq!(
            err.source()
                .and_then(|src| src.downcast_ref::<FirewallDeclarationError>()),
            Some(&expected_empty)
        );
    }
    assert_eq!(
        syntax_outcome,
        Err(WindowsFirewallSettingsError::FirewallDeclaration(
            expected_syntax.clone()
        ))
    );
    if let Err(ref err) = syntax_outcome {
        assert_eq!(
            err.source()
                .and_then(|src| src.downcast_ref::<FirewallDeclarationError>()),
            Some(&expected_syntax)
        );
    }
} // admit_refuses_invalid_rule_label_prefix_via_declaration

/// Covers: ST-06, BRANCH-ADMIT-PORT-ENVELOPE-DECLARATION-REFUSAL
/// Contract: admit_windows_firewall_settings delegates port_envelope validation to FirewallPortRange::try_new and preserves ZeroFirewallPort and InvertedPortRange unchanged.
/// Arrange: JSON objects with port_envelope_start = 0 and inverted 5_000..=4_000.
/// Act: call admit_windows_firewall_settings on both payloads.
/// Assert: returns FirewallDeclaration(ZeroFirewallPort) and FirewallDeclaration(InvertedPortRange { start_port: 5_000, end_port: 4_000 }) with matching source() downcasts.
#[test]
fn admit_refuses_invalid_port_envelope_via_declaration() {
    // Arrange
    let deps = build_admit_windows_firewall_settings_deps(
        AdmitWindowsFirewallSettingsDepsOverrides::default(),
    );
    let params = build_admit_windows_firewall_settings_params(
        AdmitWindowsFirewallSettingsParamsOverrides::default(),
    );
    let zero_payload = json!({ "schema_version": 1, "port_envelope_start": 0 });
    let inverted_payload = json!({
        "schema_version": 1,
        "port_envelope_start": 5_000,
        "port_envelope_end": 4_000,
    });

    // Act
    let zero_outcome = admit_windows_firewall_settings(&deps, params, zero_payload);
    let inverted_outcome = admit_windows_firewall_settings(&deps, params, inverted_payload);

    // Assert
    let expected_zero = FirewallDeclarationError::ZeroFirewallPort;
    let expected_inverted = FirewallDeclarationError::InvertedPortRange {
        start_port: 5_000_u16,
        end_port: 4_000_u16,
    };
    assert_eq!(
        zero_outcome,
        Err(WindowsFirewallSettingsError::FirewallDeclaration(
            expected_zero.clone()
        ))
    );
    if let Err(ref err) = zero_outcome {
        assert_eq!(
            err.source()
                .and_then(|src| src.downcast_ref::<FirewallDeclarationError>()),
            Some(&expected_zero)
        );
    }
    assert_eq!(
        inverted_outcome,
        Err(WindowsFirewallSettingsError::FirewallDeclaration(
            expected_inverted.clone()
        ))
    );
    if let Err(ref err) = inverted_outcome {
        assert_eq!(
            err.source()
                .and_then(|src| src.downcast_ref::<FirewallDeclarationError>()),
            Some(&expected_inverted)
        );
    }
} // admit_refuses_invalid_port_envelope_via_declaration

/// Covers: XA-01, SI-19, ST-06, BRANCH-ADMIT-ENUM-NAME-REFUSAL
/// Contract: admit_windows_firewall_settings refuses unrecognized closed-set names across all six firewall-port enum fields and profile_scope.
/// Arrange: seven JSON payloads each supplying an unrecognized spelling for one closed-set field.
/// Act: call admit_windows_firewall_settings on each payload.
/// Assert: upstream enum fields return FirewallDeclaration(UnknownIdentifierName) and profile_scope returns UnknownName(ProfileScope).
#[test]
fn admit_refuses_unknown_closed_set_enum_names() {
    // Arrange
    let deps = build_admit_windows_firewall_settings_deps(
        AdmitWindowsFirewallSettingsDepsOverrides::default(),
    );
    let params = build_admit_windows_firewall_settings_params(
        AdmitWindowsFirewallSettingsParamsOverrides::default(),
    );
    let cases = [
        (
            json!({ "schema_version": 1, "consent_policy": "allow_all" }),
            WindowsFirewallSettingsError::FirewallDeclaration(
                FirewallDeclarationError::UnknownIdentifierName {
                    domain: FirewallDomain::ConsentPolicy,
                    unrecognized_name: "allow_all".to_owned(),
                },
            ),
        ),
        (
            json!({ "schema_version": 1, "privilege_scope": "kernel" }),
            WindowsFirewallSettingsError::FirewallDeclaration(
                FirewallDeclarationError::UnknownIdentifierName {
                    domain: FirewallDomain::PrivilegeScope,
                    unrecognized_name: "kernel".to_owned(),
                },
            ),
        ),
        (
            json!({ "schema_version": 1, "default_protocol": "sctp" }),
            WindowsFirewallSettingsError::FirewallDeclaration(
                FirewallDeclarationError::UnknownIdentifierName {
                    domain: FirewallDomain::TransportProtocol,
                    unrecognized_name: "sctp".to_owned(),
                },
            ),
        ),
        (
            json!({ "schema_version": 1, "default_port_selection_mode": "sequential" }),
            WindowsFirewallSettingsError::FirewallDeclaration(
                FirewallDeclarationError::UnknownIdentifierName {
                    domain: FirewallDomain::PortSelectionMode,
                    unrecognized_name: "sequential".to_owned(),
                },
            ),
        ),
        (
            json!({ "schema_version": 1, "default_interface_scope": "vpn_only" }),
            WindowsFirewallSettingsError::FirewallDeclaration(
                FirewallDeclarationError::UnknownIdentifierName {
                    domain: FirewallDomain::InterfaceScope,
                    unrecognized_name: "vpn_only".to_owned(),
                },
            ),
        ),
        (
            json!({ "schema_version": 1, "default_port_mapping_policy": "auto" }),
            WindowsFirewallSettingsError::FirewallDeclaration(
                FirewallDeclarationError::UnknownIdentifierName {
                    domain: FirewallDomain::PortMappingPolicy,
                    unrecognized_name: "auto".to_owned(),
                },
            ),
        ),
        (
            json!({ "schema_version": 1, "profile_scope": "public_only" }),
            WindowsFirewallSettingsError::UnknownName {
                domain: WindowsFirewallSettingsDomain::ProfileScope,
                unrecognized_name: "public_only".to_owned(),
            },
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(payload, expected)| {
            (
                admit_windows_firewall_settings(&deps, params, payload),
                expected,
            )
        })
        .collect();

    // Assert
    for (outcome, expected) in outcomes {
        assert_eq!(outcome, Err(expected));
    }
} // admit_refuses_unknown_closed_set_enum_names

/// Covers: XA-01, SI-19, ST-06, BRANCH-ADMIT-SEMANTIC-BOUNDS-REFUSAL
/// Contract: admit_windows_firewall_settings enforces all WindowsFirewallSettings::try_new semantic bounds without silent clamping.
/// Arrange: four JSON payloads violating prefix length (>64), privileged port under UnprivilegedApplicationPrompt, max_explicit_range_ports > envelope, and call_deadline_millis > 60_000.
/// Act: call admit_windows_firewall_settings on each payload.
/// Assert: each payload fails with the exact expected semantic-bounds WindowsFirewallSettingsError.
#[test]
fn admit_refuses_semantic_bounds_violations_without_clamping() {
    // Arrange
    let deps = build_admit_windows_firewall_settings_deps(
        AdmitWindowsFirewallSettingsDepsOverrides::default(),
    );
    let params = build_admit_windows_firewall_settings_params(
        AdmitWindowsFirewallSettingsParamsOverrides::default(),
    );
    let prefix_payload = json!({ "schema_version": 1, "rule_label_prefix": "a".repeat(65) });
    let priv_payload = json!({
        "schema_version": 1,
        "port_envelope_start": 443,
        "port_envelope_end": 2_000,
    });
    let span_payload = json!({
        "schema_version": 1,
        "port_envelope_start": 6_881,
        "port_envelope_end": 6_882,
        "max_explicit_range_ports": 3,
    });
    let deadline_payload = json!({
        "schema_version": 1,
        "call_deadline_millis": 60_001,
    });

    // Act
    let prefix_outcome = admit_windows_firewall_settings(&deps, params, prefix_payload);
    let priv_outcome = admit_windows_firewall_settings(&deps, params, priv_payload);
    let span_outcome = admit_windows_firewall_settings(&deps, params, span_payload);
    let deadline_outcome = admit_windows_firewall_settings(&deps, params, deadline_payload);

    // Assert
    assert_eq!(
        prefix_outcome,
        Err(
            WindowsFirewallSettingsError::RuleLabelPrefixExceedsMaximum {
                actual_bytes: 65,
                max_bytes: MAX_WINDOWS_FIREWALL_RULE_PREFIX_BYTES,
            }
        )
    );
    assert_eq!(
        priv_outcome,
        Err(
            WindowsFirewallSettingsError::PrivilegedPortEnvelopeRequiresElevation {
                start_port: 443_u16,
                min_unprivileged_port: MIN_UNPRIVILEGED_FIREWALL_PORT,
            }
        )
    );
    assert_eq!(
        span_outcome,
        Err(WindowsFirewallSettingsError::InvalidMaxExplicitRangePorts {
            max_explicit_range_ports: 3_u16,
            max_allowed_span: MAX_WINDOWS_FIREWALL_EXPLICIT_RANGE_PORTS,
            envelope_port_count: 2_u16,
        })
    );
    assert_eq!(
        deadline_outcome,
        Err(WindowsFirewallSettingsError::CallDeadlineOutOfBounds {
            actual_millis: 60_001_u64,
            min_millis: MIN_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS,
            max_millis: MAX_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS,
        })
    );
} // admit_refuses_semantic_bounds_violations_without_clamping

/// Covers: XA-01, SI-19, ST-06, BRANCH-ADMIT-VALID-DEFAULTS-AND-OVERRIDES
/// Contract: admit_windows_firewall_settings admits minimal schema_version-only documents with exact fail-closed defaults and full override documents via both production function pointer and mock forwarder.
/// Arrange: minimal {"schema_version": 1} payload and fully overridden JSON payload from build_windows_firewall_settings_json.
/// Act: admit minimal payload through AdmitWindowsFirewallSettingsFn and full override payload through mock_admit_windows_firewall_settings.
/// Assert: minimal payload matches every fail-closed default constant; full override payload matches every overridden field.
#[test]
fn admit_accepts_minimal_defaults_and_full_overrides() {
    // Arrange
    let deps = build_admit_windows_firewall_settings_deps(
        AdmitWindowsFirewallSettingsDepsOverrides::default(),
    );
    let params = build_admit_windows_firewall_settings_params(
        AdmitWindowsFirewallSettingsParamsOverrides::default(),
    );
    let admit_fn: AdmitWindowsFirewallSettingsFn = admit_windows_firewall_settings;
    let minimal_payload = json!({ "schema_version": WINDOWS_FIREWALL_SETTINGS_SCHEMA_VERSION });
    let override_payload =
        build_windows_firewall_settings_json(WindowsFirewallSettingsJsonOverrides {
            rule_label_prefix: Some("ct.custom_winfw".to_owned()),
            port_envelope_start: Some(443_u16),
            port_envelope_end: Some(8_443_u16),
            max_explicit_range_ports: Some(32_u16),
            consent_policy: Some(FirewallConsentPolicy::PreConsented),
            privilege_scope: Some(FirewallPrivilegeScope::ElevatedSystemRule),
            default_protocol: Some(FirewallTransportProtocol::Tcp),
            default_port_selection_mode: Some(FirewallPortSelectionMode::ExplicitRange),
            default_interface_scope: Some(FirewallInterfaceScope::LocalNetwork),
            default_port_mapping_policy: Some(FirewallPortMappingPolicy::Off),
            profile_scope: Some(WindowsFirewallProfileScope::PrivateAndDomain),
            call_deadline_millis: Some(25_000_u64),
            ..Default::default()
        });

    // Act
    let defaults_outcome = admit_fn(&deps, params, minimal_payload);
    let overrides_outcome = mock_admit_windows_firewall_settings(&deps, params, override_payload);

    // Assert
    assert!(defaults_outcome.is_ok());
    if let Ok(defaults) = defaults_outcome {
        assert_eq!(defaults.target_platform(), WINDOWS_FIREWALL_TARGET_PLATFORM);
        assert_eq!(
            defaults.schema_version(),
            WINDOWS_FIREWALL_SETTINGS_SCHEMA_VERSION
        );
        assert_eq!(
            defaults.rule_label_prefix().as_str(),
            DEFAULT_WINDOWS_FIREWALL_RULE_PREFIX
        );
        assert_eq!(
            defaults.port_envelope().start_port(),
            DEFAULT_WINDOWS_FIREWALL_PORT_ENVELOPE_START
        );
        assert_eq!(
            defaults.port_envelope().end_port(),
            DEFAULT_WINDOWS_FIREWALL_PORT_ENVELOPE_END
        );
        assert_eq!(
            defaults.max_explicit_range_ports(),
            DEFAULT_WINDOWS_FIREWALL_MAX_EXPLICIT_RANGE_PORTS
        );
        assert_eq!(
            defaults.consent_policy(),
            DEFAULT_WINDOWS_FIREWALL_CONSENT_POLICY
        );
        assert_eq!(
            defaults.privilege_scope(),
            DEFAULT_WINDOWS_FIREWALL_PRIVILEGE_SCOPE
        );
        assert_eq!(
            defaults.default_protocol(),
            DEFAULT_WINDOWS_FIREWALL_PROTOCOL
        );
        assert_eq!(
            defaults.default_port_selection_mode(),
            DEFAULT_WINDOWS_FIREWALL_PORT_SELECTION_MODE
        );
        assert_eq!(
            defaults.default_interface_scope(),
            DEFAULT_WINDOWS_FIREWALL_INTERFACE_SCOPE
        );
        assert_eq!(
            defaults.default_port_mapping_policy(),
            DEFAULT_WINDOWS_FIREWALL_PORT_MAPPING_POLICY
        );
        assert_eq!(
            defaults.profile_scope(),
            DEFAULT_WINDOWS_FIREWALL_PROFILE_SCOPE
        );
        assert_eq!(
            defaults.call_deadline_millis(),
            DEFAULT_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS
        );
    }
    assert!(overrides_outcome.is_ok());
    if let Ok(overridden) = overrides_outcome {
        assert_eq!(overridden.rule_label_prefix().as_str(), "ct.custom_winfw");
        assert_eq!(overridden.port_envelope().start_port(), 443_u16);
        assert_eq!(overridden.port_envelope().end_port(), 8_443_u16);
        assert_eq!(overridden.max_explicit_range_ports(), 32_u16);
        assert_eq!(
            overridden.consent_policy(),
            FirewallConsentPolicy::PreConsented
        );
        assert_eq!(
            overridden.privilege_scope(),
            FirewallPrivilegeScope::ElevatedSystemRule
        );
        assert_eq!(
            overridden.default_protocol(),
            FirewallTransportProtocol::Tcp
        );
        assert_eq!(
            overridden.default_port_selection_mode(),
            FirewallPortSelectionMode::ExplicitRange
        );
        assert_eq!(
            overridden.default_interface_scope(),
            FirewallInterfaceScope::LocalNetwork
        );
        assert_eq!(
            overridden.default_port_mapping_policy(),
            FirewallPortMappingPolicy::Off
        );
        assert_eq!(
            overridden.profile_scope(),
            WindowsFirewallProfileScope::PrivateAndDomain
        );
        assert_eq!(overridden.call_deadline_millis(), 25_000_u64);
    }
} // admit_accepts_minimal_defaults_and_full_overrides
