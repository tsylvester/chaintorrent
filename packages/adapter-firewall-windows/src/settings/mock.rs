//! Test-support `Option`-override builders, valid JSON document builders, standalone function mock, persisted regression fixtures, and shrinking malformed-JSON generators for [`super`].

use firewall_port::declaration::{
    FirewallConsentPolicy, FirewallDeclarationError, FirewallDomain, FirewallInterfaceScope,
    FirewallPortMappingPolicy, FirewallPortRange, FirewallPortRangeConstructorParamsOverrides,
    FirewallPortSelectionMode, FirewallPrivilegeScope, FirewallRuleLabel,
    FirewallRuleLabelConstructorParamsOverrides, FirewallTransportProtocol,
    MIN_UNPRIVILEGED_FIREWALL_PORT, build_firewall_port_range, build_firewall_rule_label,
};
use proptest::prelude::{BoxedStrategy, Just, Strategy, prop_oneof};
use serde_json::{Map, Value, json};

use super::admit_windows_firewall_settings;
use super::interface::{
    AdmitWindowsFirewallSettingsDeps, AdmitWindowsFirewallSettingsParams,
    AdmitWindowsFirewallSettingsReturn, DEFAULT_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS,
    DEFAULT_WINDOWS_FIREWALL_CONSENT_POLICY, DEFAULT_WINDOWS_FIREWALL_INTERFACE_SCOPE,
    DEFAULT_WINDOWS_FIREWALL_MAX_EXPLICIT_RANGE_PORTS, DEFAULT_WINDOWS_FIREWALL_PORT_ENVELOPE_END,
    DEFAULT_WINDOWS_FIREWALL_PORT_ENVELOPE_START, DEFAULT_WINDOWS_FIREWALL_PORT_MAPPING_POLICY,
    DEFAULT_WINDOWS_FIREWALL_PORT_SELECTION_MODE, DEFAULT_WINDOWS_FIREWALL_PRIVILEGE_SCOPE,
    DEFAULT_WINDOWS_FIREWALL_PROFILE_SCOPE, DEFAULT_WINDOWS_FIREWALL_PROTOCOL,
    DEFAULT_WINDOWS_FIREWALL_RULE_PREFIX, MAX_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS,
    MAX_WINDOWS_FIREWALL_EXPLICIT_RANGE_PORTS, MAX_WINDOWS_FIREWALL_RULE_PREFIX_BYTES,
    MAX_WINDOWS_FIREWALL_SETTINGS_JSON_BYTES, MAX_WINDOWS_FIREWALL_SETTINGS_JSON_DEPTH,
    MIN_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS, WINDOWS_FIREWALL_SETTINGS_SCHEMA_VERSION,
    WindowsFirewallProfileScope, WindowsFirewallSettings, WindowsFirewallSettingsConstructorParams,
    WindowsFirewallSettingsDomain, WindowsFirewallSettingsError, WindowsFirewallSettingsField,
};

/// Test-support override struct for [`AdmitWindowsFirewallSettingsDeps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitWindowsFirewallSettingsDepsOverrides {}

/// Builds an [`AdmitWindowsFirewallSettingsDeps`] value from overrides.
#[must_use]
pub const fn build_admit_windows_firewall_settings_deps(
    _overrides: AdmitWindowsFirewallSettingsDepsOverrides,
) -> AdmitWindowsFirewallSettingsDeps {
    AdmitWindowsFirewallSettingsDeps {}
}

/// Test-support override struct for [`AdmitWindowsFirewallSettingsParams`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitWindowsFirewallSettingsParamsOverrides {}

/// Builds an [`AdmitWindowsFirewallSettingsParams`] value from overrides.
#[must_use]
pub const fn build_admit_windows_firewall_settings_params(
    _overrides: AdmitWindowsFirewallSettingsParamsOverrides,
) -> AdmitWindowsFirewallSettingsParams {
    AdmitWindowsFirewallSettingsParams {}
}

/// Test-support override struct for [`WindowsFirewallSettingsConstructorParams`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindowsFirewallSettingsConstructorParamsOverrides {
    /// Optional override for `rule_label_prefix`.
    pub rule_label_prefix: Option<FirewallRuleLabel>,
    /// Optional override for `port_envelope`.
    pub port_envelope: Option<FirewallPortRange>,
    /// Optional override for `max_explicit_range_ports`.
    pub max_explicit_range_ports: Option<u16>,
    /// Optional override for `consent_policy`.
    pub consent_policy: Option<FirewallConsentPolicy>,
    /// Optional override for `privilege_scope`.
    pub privilege_scope: Option<FirewallPrivilegeScope>,
    /// Optional override for `default_protocol`.
    pub default_protocol: Option<FirewallTransportProtocol>,
    /// Optional override for `default_port_selection_mode`.
    pub default_port_selection_mode: Option<FirewallPortSelectionMode>,
    /// Optional override for `default_interface_scope`.
    pub default_interface_scope: Option<FirewallInterfaceScope>,
    /// Optional override for `default_port_mapping_policy`.
    pub default_port_mapping_policy: Option<FirewallPortMappingPolicy>,
    /// Optional override for `profile_scope`.
    pub profile_scope: Option<WindowsFirewallProfileScope>,
    /// Optional override for `call_deadline_millis`.
    pub call_deadline_millis: Option<u64>,
}

/// Builds valid [`WindowsFirewallSettingsConstructorParams`] from fail-closed defaults and overrides.
#[must_use]
pub fn build_windows_firewall_settings_constructor_params(
    overrides: WindowsFirewallSettingsConstructorParamsOverrides,
) -> WindowsFirewallSettingsConstructorParams {
    let rule_label_prefix = overrides.rule_label_prefix.unwrap_or_else(|| {
        build_firewall_rule_label(FirewallRuleLabelConstructorParamsOverrides {
            label: Some(DEFAULT_WINDOWS_FIREWALL_RULE_PREFIX.to_owned()),
        })
    });
    let port_envelope = overrides.port_envelope.unwrap_or_else(|| {
        build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
            start_port: Some(DEFAULT_WINDOWS_FIREWALL_PORT_ENVELOPE_START),
            end_port: Some(DEFAULT_WINDOWS_FIREWALL_PORT_ENVELOPE_END),
        })
    });
    WindowsFirewallSettingsConstructorParams {
        rule_label_prefix,
        port_envelope,
        max_explicit_range_ports: overrides
            .max_explicit_range_ports
            .unwrap_or(DEFAULT_WINDOWS_FIREWALL_MAX_EXPLICIT_RANGE_PORTS),
        consent_policy: overrides
            .consent_policy
            .unwrap_or(DEFAULT_WINDOWS_FIREWALL_CONSENT_POLICY),
        privilege_scope: overrides
            .privilege_scope
            .unwrap_or(DEFAULT_WINDOWS_FIREWALL_PRIVILEGE_SCOPE),
        default_protocol: overrides
            .default_protocol
            .unwrap_or(DEFAULT_WINDOWS_FIREWALL_PROTOCOL),
        default_port_selection_mode: overrides
            .default_port_selection_mode
            .unwrap_or(DEFAULT_WINDOWS_FIREWALL_PORT_SELECTION_MODE),
        default_interface_scope: overrides
            .default_interface_scope
            .unwrap_or(DEFAULT_WINDOWS_FIREWALL_INTERFACE_SCOPE),
        default_port_mapping_policy: overrides
            .default_port_mapping_policy
            .unwrap_or(DEFAULT_WINDOWS_FIREWALL_PORT_MAPPING_POLICY),
        profile_scope: overrides
            .profile_scope
            .unwrap_or(DEFAULT_WINDOWS_FIREWALL_PROFILE_SCOPE),
        call_deadline_millis: overrides
            .call_deadline_millis
            .unwrap_or(DEFAULT_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS),
    }
}

/// Test-support override struct for [`WindowsFirewallSettings`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindowsFirewallSettingsOverrides {
    /// Optional override for `rule_label_prefix`.
    pub rule_label_prefix: Option<FirewallRuleLabel>,
    /// Optional override for `port_envelope`.
    pub port_envelope: Option<FirewallPortRange>,
    /// Optional override for `max_explicit_range_ports`.
    pub max_explicit_range_ports: Option<u16>,
    /// Optional override for `consent_policy`.
    pub consent_policy: Option<FirewallConsentPolicy>,
    /// Optional override for `privilege_scope`.
    pub privilege_scope: Option<FirewallPrivilegeScope>,
    /// Optional override for `default_protocol`.
    pub default_protocol: Option<FirewallTransportProtocol>,
    /// Optional override for `default_port_selection_mode`.
    pub default_port_selection_mode: Option<FirewallPortSelectionMode>,
    /// Optional override for `default_interface_scope`.
    pub default_interface_scope: Option<FirewallInterfaceScope>,
    /// Optional override for `default_port_mapping_policy`.
    pub default_port_mapping_policy: Option<FirewallPortMappingPolicy>,
    /// Optional override for `profile_scope`.
    pub profile_scope: Option<WindowsFirewallProfileScope>,
    /// Optional override for `call_deadline_millis`.
    pub call_deadline_millis: Option<u64>,
}

/// Builds a valid [`WindowsFirewallSettings`] from fail-closed defaults and overrides.
#[must_use]
pub fn build_windows_firewall_settings(
    overrides: WindowsFirewallSettingsOverrides,
) -> WindowsFirewallSettings {
    let params = build_windows_firewall_settings_constructor_params(
        WindowsFirewallSettingsConstructorParamsOverrides {
            rule_label_prefix: overrides.rule_label_prefix,
            port_envelope: overrides.port_envelope,
            max_explicit_range_ports: overrides.max_explicit_range_ports,
            consent_policy: overrides.consent_policy,
            privilege_scope: overrides.privilege_scope,
            default_protocol: overrides.default_protocol,
            default_port_selection_mode: overrides.default_port_selection_mode,
            default_interface_scope: overrides.default_interface_scope,
            default_port_mapping_policy: overrides.default_port_mapping_policy,
            profile_scope: overrides.profile_scope,
            call_deadline_millis: overrides.call_deadline_millis,
        },
    );
    WindowsFirewallSettings {
        rule_label_prefix: params.rule_label_prefix,
        port_envelope: params.port_envelope,
        max_explicit_range_ports: params.max_explicit_range_ports,
        consent_policy: params.consent_policy,
        privilege_scope: params.privilege_scope,
        default_protocol: params.default_protocol,
        default_port_selection_mode: params.default_port_selection_mode,
        default_interface_scope: params.default_interface_scope,
        default_port_mapping_policy: params.default_port_mapping_policy,
        profile_scope: params.profile_scope,
        call_deadline_millis: params.call_deadline_millis,
    }
}

/// Test-support override struct for [`build_windows_firewall_settings_json`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindowsFirewallSettingsJsonOverrides {
    /// Optional override for `schema_version`.
    pub schema_version: Option<u16>,
    /// Optional override for `rule_label_prefix`.
    pub rule_label_prefix: Option<String>,
    /// Optional override for `port_envelope_start`.
    pub port_envelope_start: Option<u16>,
    /// Optional override for `port_envelope_end`.
    pub port_envelope_end: Option<u16>,
    /// Optional override for `max_explicit_range_ports`.
    pub max_explicit_range_ports: Option<u16>,
    /// Optional override for `consent_policy`.
    pub consent_policy: Option<FirewallConsentPolicy>,
    /// Optional override for `privilege_scope`.
    pub privilege_scope: Option<FirewallPrivilegeScope>,
    /// Optional override for `default_protocol`.
    pub default_protocol: Option<FirewallTransportProtocol>,
    /// Optional override for `default_port_selection_mode`.
    pub default_port_selection_mode: Option<FirewallPortSelectionMode>,
    /// Optional override for `default_interface_scope`.
    pub default_interface_scope: Option<FirewallInterfaceScope>,
    /// Optional override for `default_port_mapping_policy`.
    pub default_port_mapping_policy: Option<FirewallPortMappingPolicy>,
    /// Optional override for `profile_scope`.
    pub profile_scope: Option<WindowsFirewallProfileScope>,
    /// Optional override for `call_deadline_millis`.
    pub call_deadline_millis: Option<u64>,
}

/// Builds a valid [`serde_json::Value`] configuration document from fail-closed defaults and overrides.
#[must_use]
pub fn build_windows_firewall_settings_json(
    overrides: WindowsFirewallSettingsJsonOverrides,
) -> Value {
    let mut object = Map::new();
    let _ = object.insert(
        WindowsFirewallSettingsField::SchemaVersion
            .name()
            .to_owned(),
        json!(
            overrides
                .schema_version
                .unwrap_or(WINDOWS_FIREWALL_SETTINGS_SCHEMA_VERSION)
        ),
    );
    let _ = object.insert(
        WindowsFirewallSettingsField::RuleLabelPrefix
            .name()
            .to_owned(),
        json!(
            overrides
                .rule_label_prefix
                .unwrap_or_else(|| DEFAULT_WINDOWS_FIREWALL_RULE_PREFIX.to_owned())
        ),
    );
    let _ = object.insert(
        WindowsFirewallSettingsField::PortEnvelopeStart
            .name()
            .to_owned(),
        json!(
            overrides
                .port_envelope_start
                .unwrap_or(DEFAULT_WINDOWS_FIREWALL_PORT_ENVELOPE_START)
        ),
    );
    let _ = object.insert(
        WindowsFirewallSettingsField::PortEnvelopeEnd
            .name()
            .to_owned(),
        json!(
            overrides
                .port_envelope_end
                .unwrap_or(DEFAULT_WINDOWS_FIREWALL_PORT_ENVELOPE_END)
        ),
    );
    let _ = object.insert(
        WindowsFirewallSettingsField::MaxExplicitRangePorts
            .name()
            .to_owned(),
        json!(
            overrides
                .max_explicit_range_ports
                .unwrap_or(DEFAULT_WINDOWS_FIREWALL_MAX_EXPLICIT_RANGE_PORTS)
        ),
    );
    let _ = object.insert(
        WindowsFirewallSettingsField::ConsentPolicy
            .name()
            .to_owned(),
        json!(
            overrides
                .consent_policy
                .unwrap_or(DEFAULT_WINDOWS_FIREWALL_CONSENT_POLICY)
                .name()
        ),
    );
    let _ = object.insert(
        WindowsFirewallSettingsField::PrivilegeScope
            .name()
            .to_owned(),
        json!(
            overrides
                .privilege_scope
                .unwrap_or(DEFAULT_WINDOWS_FIREWALL_PRIVILEGE_SCOPE)
                .name()
        ),
    );
    let _ = object.insert(
        WindowsFirewallSettingsField::DefaultProtocol
            .name()
            .to_owned(),
        json!(
            overrides
                .default_protocol
                .unwrap_or(DEFAULT_WINDOWS_FIREWALL_PROTOCOL)
                .name()
        ),
    );
    let _ = object.insert(
        WindowsFirewallSettingsField::DefaultPortSelectionMode
            .name()
            .to_owned(),
        json!(
            overrides
                .default_port_selection_mode
                .unwrap_or(DEFAULT_WINDOWS_FIREWALL_PORT_SELECTION_MODE)
                .name()
        ),
    );
    let _ = object.insert(
        WindowsFirewallSettingsField::DefaultInterfaceScope
            .name()
            .to_owned(),
        json!(
            overrides
                .default_interface_scope
                .unwrap_or(DEFAULT_WINDOWS_FIREWALL_INTERFACE_SCOPE)
                .name()
        ),
    );
    let _ = object.insert(
        WindowsFirewallSettingsField::DefaultPortMappingPolicy
            .name()
            .to_owned(),
        json!(
            overrides
                .default_port_mapping_policy
                .unwrap_or(DEFAULT_WINDOWS_FIREWALL_PORT_MAPPING_POLICY)
                .name()
        ),
    );
    let _ = object.insert(
        WindowsFirewallSettingsField::ProfileScope.name().to_owned(),
        json!(
            overrides
                .profile_scope
                .unwrap_or(DEFAULT_WINDOWS_FIREWALL_PROFILE_SCOPE)
                .name()
        ),
    );
    let _ = object.insert(
        WindowsFirewallSettingsField::CallDeadlineMillis
            .name()
            .to_owned(),
        json!(
            overrides
                .call_deadline_millis
                .unwrap_or(DEFAULT_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS)
        ),
    );
    Value::Object(object)
}

/// Builds a multi-sample corpus of distinct valid [`serde_json::Value`] settings documents covering defaults and boundary configurations.
#[must_use]
pub fn build_valid_windows_firewall_settings_json_profiles() -> Vec<Value> {
    vec![
        json!({ "schema_version": WINDOWS_FIREWALL_SETTINGS_SCHEMA_VERSION }),
        build_windows_firewall_settings_json(WindowsFirewallSettingsJsonOverrides::default()),
        build_windows_firewall_settings_json(WindowsFirewallSettingsJsonOverrides {
            rule_label_prefix: Some("a".repeat(MAX_WINDOWS_FIREWALL_RULE_PREFIX_BYTES)),
            port_envelope_start: Some(80_u16),
            port_envelope_end: Some(443_u16),
            max_explicit_range_ports: Some(MAX_WINDOWS_FIREWALL_EXPLICIT_RANGE_PORTS),
            consent_policy: Some(FirewallConsentPolicy::PreConsented),
            privilege_scope: Some(FirewallPrivilegeScope::ElevatedSystemRule),
            default_protocol: Some(FirewallTransportProtocol::Tcp),
            default_port_selection_mode: Some(FirewallPortSelectionMode::ExplicitRange),
            default_interface_scope: Some(FirewallInterfaceScope::LocalNetwork),
            default_port_mapping_policy: Some(FirewallPortMappingPolicy::Off),
            profile_scope: Some(WindowsFirewallProfileScope::PrivateAndDomain),
            call_deadline_millis: Some(MIN_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS),
            ..Default::default()
        }),
        build_windows_firewall_settings_json(WindowsFirewallSettingsJsonOverrides {
            rule_label_prefix: Some("ct".to_owned()),
            port_envelope_start: Some(6_881_u16),
            port_envelope_end: Some(6_881_u16),
            max_explicit_range_ports: Some(1_u16),
            consent_policy: Some(FirewallConsentPolicy::Disabled),
            default_protocol: Some(FirewallTransportProtocol::Udp),
            default_port_selection_mode: Some(FirewallPortSelectionMode::ExplicitPort),
            default_interface_scope: Some(FirewallInterfaceScope::Loopback),
            profile_scope: Some(WindowsFirewallProfileScope::AllProfiles),
            call_deadline_millis: Some(MAX_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS),
            ..Default::default()
        }),
    ]
}

/// Standalone function mock forwarding directly to [`admit_windows_firewall_settings`].
pub fn mock_admit_windows_firewall_settings(
    deps: &AdmitWindowsFirewallSettingsDeps,
    params: AdmitWindowsFirewallSettingsParams,
    payload: Value,
) -> AdmitWindowsFirewallSettingsReturn {
    admit_windows_firewall_settings(deps, params, payload)
}

/// Persisted malformed-settings regression fixture replayed by both unit tests and `fuzz/fuzz_targets/settings.rs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsFirewallSettingsRegressionCase {
    /// Stable regression fixture label.
    pub label: &'static str,
    /// Untrusted `serde_json::Value` payload triggering refusal.
    pub payload: Value,
    /// Exact expected whole [`WindowsFirewallSettingsError`].
    pub expected_error: WindowsFirewallSettingsError,
}

/// Returns the persisted malformed-settings regression corpus replayed by `test.rs` and `fuzz/fuzz_targets/settings.rs`.
#[must_use]
pub fn persisted_windows_firewall_settings_regression_cases()
-> Vec<WindowsFirewallSettingsRegressionCase> {
    vec![
        WindowsFirewallSettingsRegressionCase {
            label: "nested-depth-exceeds-maximum",
            payload: json!({ "a": { "b": { "c": { "d": { "e": 1 } } } } }),
            expected_error: WindowsFirewallSettingsError::DocumentDepthExceedsMaximum {
                actual_depth: 5,
                max_depth: MAX_WINDOWS_FIREWALL_SETTINGS_JSON_DEPTH,
            },
        },
        WindowsFirewallSettingsRegressionCase {
            label: "root-is-array-not-object",
            payload: json!([1, 2, 3]),
            expected_error: WindowsFirewallSettingsError::DocumentNotJsonObject,
        },
        WindowsFirewallSettingsRegressionCase {
            label: "unknown-top-level-key",
            payload: json!({ "schema_version": 1, "platform": "linux" }),
            expected_error: WindowsFirewallSettingsError::UnknownSettingsField {
                field_name: "platform".to_owned(),
            },
        },
        WindowsFirewallSettingsRegressionCase {
            label: "missing-schema-version",
            payload: json!({ "rule_label_prefix": "chaintorrent.winfw" }),
            expected_error: WindowsFirewallSettingsError::MissingSchemaVersion,
        },
        WindowsFirewallSettingsRegressionCase {
            label: "unsupported-schema-version-2",
            payload: json!({ "schema_version": 2 }),
            expected_error: WindowsFirewallSettingsError::UnsupportedSchemaVersion {
                actual_version: 2_u16,
                expected_version: WINDOWS_FIREWALL_SETTINGS_SCHEMA_VERSION,
            },
        },
        WindowsFirewallSettingsRegressionCase {
            label: "schema-version-u16-overflow",
            payload: json!({ "schema_version": 70_000_u64 }),
            expected_error: WindowsFirewallSettingsError::FieldIntegerOutOfRange {
                field: WindowsFirewallSettingsField::SchemaVersion,
            },
        },
        WindowsFirewallSettingsRegressionCase {
            label: "rule-label-prefix-65-bytes",
            payload: json!({ "schema_version": 1, "rule_label_prefix": "a".repeat(65) }),
            expected_error: WindowsFirewallSettingsError::RuleLabelPrefixExceedsMaximum {
                actual_bytes: 65,
                max_bytes: MAX_WINDOWS_FIREWALL_RULE_PREFIX_BYTES,
            },
        },
        WindowsFirewallSettingsRegressionCase {
            label: "rule-label-prefix-invalid-leading-hyphen",
            payload: json!({ "schema_version": 1, "rule_label_prefix": "-bad" }),
            expected_error: WindowsFirewallSettingsError::FirewallDeclaration(
                FirewallDeclarationError::InvalidRuleLabelSyntax {
                    offending_byte: b'-',
                    byte_offset: 0,
                },
            ),
        },
        WindowsFirewallSettingsRegressionCase {
            label: "privileged-port-without-elevation",
            payload: json!({ "schema_version": 1, "port_envelope_start": 443, "port_envelope_end": 2000 }),
            expected_error: WindowsFirewallSettingsError::PrivilegedPortEnvelopeRequiresElevation {
                start_port: 443_u16,
                min_unprivileged_port: MIN_UNPRIVILEGED_FIREWALL_PORT,
            },
        },
        WindowsFirewallSettingsRegressionCase {
            label: "unknown-profile-scope-name",
            payload: json!({ "schema_version": 1, "profile_scope": "public_only" }),
            expected_error: WindowsFirewallSettingsError::UnknownName {
                domain: WindowsFirewallSettingsDomain::ProfileScope,
                unrecognized_name: "public_only".to_owned(),
            },
        },
        WindowsFirewallSettingsRegressionCase {
            label: "unknown-consent-policy-name",
            payload: json!({ "schema_version": 1, "consent_policy": "allow_all" }),
            expected_error: WindowsFirewallSettingsError::FirewallDeclaration(
                FirewallDeclarationError::UnknownIdentifierName {
                    domain: FirewallDomain::ConsentPolicy,
                    unrecognized_name: "allow_all".to_owned(),
                },
            ),
        },
        WindowsFirewallSettingsRegressionCase {
            label: "call-deadline-below-minimum",
            payload: json!({ "schema_version": 1, "call_deadline_millis": 499 }),
            expected_error: WindowsFirewallSettingsError::CallDeadlineOutOfBounds {
                actual_millis: 499_u64,
                min_millis: MIN_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS,
                max_millis: MAX_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS,
            },
        },
    ]
}

/// Shrinking `proptest` generator producing malformed `serde_json::Value` documents covering every pre-fold settings refusal class.
pub fn arb_malformed_windows_firewall_settings_json() -> BoxedStrategy<Value> {
    prop_oneof![
        Just(Value::Null),
        Just(json!(true)),
        Just(json!(42)),
        Just(json!("not-an-object")),
        Just(json!([1, 2, 3])),
        (5_usize..=8_usize).prop_map(|depth| {
            let mut value = json!(1);
            for _ in 0..depth {
                value = json!({ "n": value });
            }
            value
        }),
        Just(json!({
            "schema_version": 1,
            "rule_label_prefix": "x".repeat(MAX_WINDOWS_FIREWALL_SETTINGS_JSON_BYTES)
        })),
        "[a-z]{1,12}".prop_map(|suffix| {
            let mut map = Map::new();
            let _ = map.insert("schema_version".to_owned(), json!(1));
            let _ = map.insert(format!("extra_{suffix}"), json!(1));
            Value::Object(map)
        }),
        Just(json!({})),
        (2_u16..=50_u16).prop_map(|version| json!({ "schema_version": version })),
        Just(json!({ "schema_version": "1" })),
        (65_536_u64..=100_000_u64).prop_map(|overflow| json!({ "schema_version": overflow })),
        Just(json!({ "schema_version": 1, "port_envelope_start": 0 })),
        Just(
            json!({ "schema_version": 1, "port_envelope_start": 5000, "port_envelope_end": 4000 })
        ),
        (1_u16..MIN_UNPRIVILEGED_FIREWALL_PORT).prop_map(|start| {
            json!({
                "schema_version": 1,
                "port_envelope_start": start,
                "port_envelope_end": 2_000
            })
        }),
        (65_usize..=96_usize).prop_map(|len| {
            json!({
                "schema_version": 1,
                "rule_label_prefix": "a".repeat(len)
            })
        }),
        Just(json!({ "schema_version": 1, "max_explicit_range_ports": 0 })),
        Just(json!({ "schema_version": 1, "max_explicit_range_ports": 65 })),
        Just(json!({ "schema_version": 1, "call_deadline_millis": 100 })),
        Just(json!({ "schema_version": 1, "call_deadline_millis": 60_001 })),
        Just(json!({ "schema_version": 1, "profile_scope": "public_only" })),
        Just(json!({ "schema_version": 1, "consent_policy": "auto" })),
    ]
    .boxed()
}
