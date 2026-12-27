//! Reusable `test-support` builders, valid JSON document builders, shrinking malformed-settings `proptest` strategies, and regression fixtures for [`super`].

use firewall_port::declaration::{
    FirewallConsentPolicy, FirewallInterfaceScope, FirewallPortMappingPolicy, FirewallPortRange,
    FirewallPortRangeConstructorParamsOverrides, FirewallPortSelectionMode, FirewallPrivilegeScope,
    FirewallRuleLabel, FirewallRuleLabelConstructorParamsOverrides, build_firewall_port_range,
    build_firewall_rule_label,
};
use proptest::prelude::{BoxedStrategy, Just, Strategy, prop_oneof};
use serde_json::{Map, Value, json};

use super::interface::{
    AdmitMacosFirewallSettingsDeps, AdmitMacosFirewallSettingsParams,
    DEFAULT_MACOS_CALL_DEADLINE_MILLIS, DEFAULT_MACOS_CONSENT_POLICY,
    DEFAULT_MACOS_ENVELOPE_END_PORT, DEFAULT_MACOS_ENVELOPE_START_PORT,
    DEFAULT_MACOS_INTERFACE_SCOPE, DEFAULT_MACOS_MAX_EXPLICIT_PORT_SPAN,
    DEFAULT_MACOS_PF_ANCHOR_NAMESPACE, DEFAULT_MACOS_PORT_MAPPING_POLICY,
    DEFAULT_MACOS_PORT_SELECTION_MODE, DEFAULT_MACOS_PRIVILEGE_SCOPE, DEFAULT_MACOS_RETRY_ATTEMPTS,
    DEFAULT_MACOS_RETRY_BACKOFF_MILLIS, DEFAULT_MACOS_RULE_LABEL_PREFIX,
    MACOS_SETTINGS_SCHEMA_VERSION, MAX_MACOS_CALL_DEADLINE_MILLIS, MAX_MACOS_EXPLICIT_PORT_SPAN,
    MAX_MACOS_RETRY_ATTEMPTS, MAX_MACOS_RETRY_BACKOFF_MILLIS, MAX_MACOS_SETTINGS_DOCUMENT_BYTES,
    MAX_MACOS_SETTINGS_OBJECT_KEYS, MIN_MACOS_CALL_DEADLINE_MILLIS, MIN_MACOS_ENVELOPE_PORT,
    MIN_MACOS_RETRY_BACKOFF_MILLIS, MacosFirewallBackendMode, MacosFirewallSettings,
    MacosFirewallSettingsConstructorParams,
};

/// Fieldless overrides struct for [`build_admit_macos_firewall_settings_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitMacosFirewallSettingsDepsOverrides {}

/// Builds [`AdmitMacosFirewallSettingsDeps`] for unit tests and fuzz harnesses.
#[must_use]
pub fn build_admit_macos_firewall_settings_deps(
    _overrides: AdmitMacosFirewallSettingsDepsOverrides,
) -> AdmitMacosFirewallSettingsDeps {
    AdmitMacosFirewallSettingsDeps {}
}

/// Fieldless overrides struct for [`build_admit_macos_firewall_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitMacosFirewallSettingsParamsOverrides {}

/// Builds [`AdmitMacosFirewallSettingsParams`] for unit tests and fuzz harnesses.
#[must_use]
pub fn build_admit_macos_firewall_settings_params(
    _overrides: AdmitMacosFirewallSettingsParamsOverrides,
) -> AdmitMacosFirewallSettingsParams {
    AdmitMacosFirewallSettingsParams {}
}

/// Optional field overrides for [`build_macos_firewall_settings_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MacosFirewallSettingsConstructorParamsOverrides {
    /// Optional schema version override.
    pub schema_version: Option<u16>,
    /// Optional `pf` anchor name override.
    pub pf_anchor_name: Option<FirewallRuleLabel>,
    /// Optional rule-label prefix override.
    pub rule_label_prefix: Option<FirewallRuleLabel>,
    /// Optional backend mode override.
    pub backend_mode: Option<MacosFirewallBackendMode>,
    /// Optional listening-port envelope override.
    pub admitted_port_envelope: Option<FirewallPortRange>,
    /// Optional explicit port span ceiling override.
    pub max_explicit_port_span: Option<u16>,
    /// Optional default port-selection mode override.
    pub default_port_selection_mode: Option<FirewallPortSelectionMode>,
    /// Optional default interface scope override.
    pub default_interface_scope: Option<FirewallInterfaceScope>,
    /// Optional default port-mapping policy override.
    pub default_port_mapping_policy: Option<FirewallPortMappingPolicy>,
    /// Optional default consent policy override.
    pub default_consent_policy: Option<FirewallConsentPolicy>,
    /// Optional default privilege scope override.
    pub default_privilege_scope: Option<FirewallPrivilegeScope>,
    /// Optional call deadline override in milliseconds.
    pub call_deadline_millis: Option<u64>,
    /// Optional maximum retry attempts override.
    pub max_retry_attempts: Option<u8>,
    /// Optional retry backoff override in milliseconds.
    pub retry_backoff_millis: Option<u64>,
}

/// Builds a valid [`MacosFirewallSettingsConstructorParams`] from fail-closed defaults and caller overrides.
#[must_use]
pub fn build_macos_firewall_settings_constructor_params(
    overrides: MacosFirewallSettingsConstructorParamsOverrides,
) -> MacosFirewallSettingsConstructorParams {
    let pf_anchor_name = overrides.pf_anchor_name.unwrap_or_else(|| {
        build_firewall_rule_label(FirewallRuleLabelConstructorParamsOverrides {
            label: Some(DEFAULT_MACOS_PF_ANCHOR_NAMESPACE.to_owned()),
        })
    });
    let rule_label_prefix = overrides.rule_label_prefix.unwrap_or_else(|| {
        build_firewall_rule_label(FirewallRuleLabelConstructorParamsOverrides {
            label: Some(DEFAULT_MACOS_RULE_LABEL_PREFIX.to_owned()),
        })
    });
    let admitted_port_envelope = overrides.admitted_port_envelope.unwrap_or_else(|| {
        build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
            start_port: Some(DEFAULT_MACOS_ENVELOPE_START_PORT),
            end_port: Some(DEFAULT_MACOS_ENVELOPE_END_PORT),
        })
    });
    MacosFirewallSettingsConstructorParams {
        schema_version: overrides
            .schema_version
            .unwrap_or(MACOS_SETTINGS_SCHEMA_VERSION),
        pf_anchor_name,
        rule_label_prefix,
        backend_mode: overrides
            .backend_mode
            .unwrap_or(MacosFirewallBackendMode::ApplicationFirewallOnly),
        admitted_port_envelope,
        max_explicit_port_span: overrides
            .max_explicit_port_span
            .unwrap_or(DEFAULT_MACOS_MAX_EXPLICIT_PORT_SPAN),
        default_port_selection_mode: overrides
            .default_port_selection_mode
            .unwrap_or(DEFAULT_MACOS_PORT_SELECTION_MODE),
        default_interface_scope: overrides
            .default_interface_scope
            .unwrap_or(DEFAULT_MACOS_INTERFACE_SCOPE),
        default_port_mapping_policy: overrides
            .default_port_mapping_policy
            .unwrap_or(DEFAULT_MACOS_PORT_MAPPING_POLICY),
        default_consent_policy: overrides
            .default_consent_policy
            .unwrap_or(DEFAULT_MACOS_CONSENT_POLICY),
        default_privilege_scope: overrides
            .default_privilege_scope
            .unwrap_or(DEFAULT_MACOS_PRIVILEGE_SCOPE),
        call_deadline_millis: overrides
            .call_deadline_millis
            .unwrap_or(DEFAULT_MACOS_CALL_DEADLINE_MILLIS),
        max_retry_attempts: overrides
            .max_retry_attempts
            .unwrap_or(DEFAULT_MACOS_RETRY_ATTEMPTS),
        retry_backoff_millis: overrides
            .retry_backoff_millis
            .unwrap_or(DEFAULT_MACOS_RETRY_BACKOFF_MILLIS),
    }
}

/// Optional field overrides for [`build_macos_firewall_settings`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MacosFirewallSettingsOverrides {
    /// Optional `pf` anchor name override.
    pub pf_anchor_name: Option<FirewallRuleLabel>,
    /// Optional rule-label prefix override.
    pub rule_label_prefix: Option<FirewallRuleLabel>,
    /// Optional backend mode override.
    pub backend_mode: Option<MacosFirewallBackendMode>,
    /// Optional listening-port envelope override.
    pub admitted_port_envelope: Option<FirewallPortRange>,
    /// Optional explicit port span ceiling override.
    pub max_explicit_port_span: Option<u16>,
    /// Optional default port-selection mode override.
    pub default_port_selection_mode: Option<FirewallPortSelectionMode>,
    /// Optional default interface scope override.
    pub default_interface_scope: Option<FirewallInterfaceScope>,
    /// Optional default port-mapping policy override.
    pub default_port_mapping_policy: Option<FirewallPortMappingPolicy>,
    /// Optional default consent policy override.
    pub default_consent_policy: Option<FirewallConsentPolicy>,
    /// Optional default privilege scope override.
    pub default_privilege_scope: Option<FirewallPrivilegeScope>,
    /// Optional call deadline override in milliseconds.
    pub call_deadline_millis: Option<u64>,
    /// Optional maximum retry attempts override.
    pub max_retry_attempts: Option<u8>,
    /// Optional retry backoff override in milliseconds.
    pub retry_backoff_millis: Option<u64>,
}

/// Builds a validated [`MacosFirewallSettings`] from fail-closed defaults and caller overrides.
#[must_use]
pub fn build_macos_firewall_settings(
    overrides: MacosFirewallSettingsOverrides,
) -> MacosFirewallSettings {
    let backend_mode = overrides
        .backend_mode
        .unwrap_or(MacosFirewallBackendMode::ApplicationFirewallOnly);
    let default_privilege_scope = overrides
        .default_privilege_scope
        .unwrap_or(match backend_mode {
            MacosFirewallBackendMode::ApplicationFirewallOnly => {
                FirewallPrivilegeScope::UnprivilegedApplicationPrompt
            }
            MacosFirewallBackendMode::PfAnchorWithAppFallback => DEFAULT_MACOS_PRIVILEGE_SCOPE,
            MacosFirewallBackendMode::PfAnchorOnly => FirewallPrivilegeScope::ElevatedSystemRule,
        });
    let params = build_macos_firewall_settings_constructor_params(
        MacosFirewallSettingsConstructorParamsOverrides {
            schema_version: Some(MACOS_SETTINGS_SCHEMA_VERSION),
            pf_anchor_name: overrides.pf_anchor_name,
            rule_label_prefix: overrides.rule_label_prefix,
            backend_mode: Some(backend_mode),
            admitted_port_envelope: overrides.admitted_port_envelope,
            max_explicit_port_span: overrides.max_explicit_port_span,
            default_port_selection_mode: overrides.default_port_selection_mode,
            default_interface_scope: overrides.default_interface_scope,
            default_port_mapping_policy: overrides.default_port_mapping_policy,
            default_consent_policy: overrides.default_consent_policy,
            default_privilege_scope: Some(default_privilege_scope),
            call_deadline_millis: overrides.call_deadline_millis,
            max_retry_attempts: overrides.max_retry_attempts,
            retry_backoff_millis: overrides.retry_backoff_millis,
        },
    );
    MacosFirewallSettings::from_validated_params(params)
}

/// Optional field overrides for [`build_macos_firewall_settings_json`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MacosFirewallSettingsJsonOverrides {
    /// Optional schema version override.
    pub schema_version: Option<u16>,
    /// Optional `pf` anchor name override.
    pub pf_anchor_name: Option<String>,
    /// Optional rule-label prefix override.
    pub rule_label_prefix: Option<String>,
    /// Optional backend mode override.
    pub backend_mode: Option<String>,
    /// Optional listening-port envelope lower bound override.
    pub admitted_port_range_start: Option<u16>,
    /// Optional listening-port envelope upper bound override.
    pub admitted_port_range_end: Option<u16>,
    /// Optional explicit port span ceiling override.
    pub max_explicit_port_span: Option<u16>,
    /// Optional default port-selection mode override.
    pub default_port_selection_mode: Option<String>,
    /// Optional default interface scope override.
    pub default_interface_scope: Option<String>,
    /// Optional default port-mapping policy override.
    pub default_port_mapping_policy: Option<String>,
    /// Optional default consent policy override.
    pub default_consent_policy: Option<String>,
    /// Optional default privilege scope override.
    pub default_privilege_scope: Option<String>,
    /// Optional call deadline override in milliseconds.
    pub call_deadline_millis: Option<u64>,
    /// Optional maximum retry attempts override.
    pub max_retry_attempts: Option<u8>,
    /// Optional retry backoff override in milliseconds.
    pub retry_backoff_millis: Option<u64>,
}

/// Builds a valid macOS firewall settings JSON object document from fail-closed defaults and caller overrides.
#[must_use]
pub fn build_macos_firewall_settings_json(overrides: MacosFirewallSettingsJsonOverrides) -> Value {
    json!({
        "schema_version": overrides.schema_version.unwrap_or(MACOS_SETTINGS_SCHEMA_VERSION),
        "pf_anchor_name": overrides
            .pf_anchor_name
            .unwrap_or_else(|| DEFAULT_MACOS_PF_ANCHOR_NAMESPACE.to_owned()),
        "rule_label_prefix": overrides
            .rule_label_prefix
            .unwrap_or_else(|| DEFAULT_MACOS_RULE_LABEL_PREFIX.to_owned()),
        "backend_mode": overrides
            .backend_mode
            .unwrap_or_else(|| MacosFirewallBackendMode::ApplicationFirewallOnly.name().to_owned()),
        "admitted_port_range_start": overrides
            .admitted_port_range_start
            .unwrap_or(DEFAULT_MACOS_ENVELOPE_START_PORT),
        "admitted_port_range_end": overrides
            .admitted_port_range_end
            .unwrap_or(DEFAULT_MACOS_ENVELOPE_END_PORT),
        "max_explicit_port_span": overrides
            .max_explicit_port_span
            .unwrap_or(DEFAULT_MACOS_MAX_EXPLICIT_PORT_SPAN),
        "default_port_selection_mode": overrides
            .default_port_selection_mode
            .unwrap_or_else(|| DEFAULT_MACOS_PORT_SELECTION_MODE.name().to_owned()),
        "default_interface_scope": overrides
            .default_interface_scope
            .unwrap_or_else(|| DEFAULT_MACOS_INTERFACE_SCOPE.name().to_owned()),
        "default_port_mapping_policy": overrides
            .default_port_mapping_policy
            .unwrap_or_else(|| DEFAULT_MACOS_PORT_MAPPING_POLICY.name().to_owned()),
        "default_consent_policy": overrides
            .default_consent_policy
            .unwrap_or_else(|| DEFAULT_MACOS_CONSENT_POLICY.name().to_owned()),
        "default_privilege_scope": overrides
            .default_privilege_scope
            .unwrap_or_else(|| DEFAULT_MACOS_PRIVILEGE_SCOPE.name().to_owned()),
        "call_deadline_millis": overrides
            .call_deadline_millis
            .unwrap_or(DEFAULT_MACOS_CALL_DEADLINE_MILLIS),
        "max_retry_attempts": overrides
            .max_retry_attempts
            .unwrap_or(DEFAULT_MACOS_RETRY_ATTEMPTS),
        "retry_backoff_millis": overrides
            .retry_backoff_millis
            .unwrap_or(DEFAULT_MACOS_RETRY_BACKOFF_MILLIS),
    })
}

/// Persisted minimized regression fixture replayed by unit tests and fuzz startup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MacosFirewallSettingsRegressionCase {
    /// Human-readable regression case label.
    pub name: &'static str,
    /// Minimized raw JSON bytes expected to be refused cleanly.
    pub raw_bytes: &'static [u8],
}

/// Persisted minimized regression fixtures replayed by both unit tests and `fuzz/fuzz_targets/settings.rs`.
pub const MACOS_FIREWALL_SETTINGS_REGRESSION_CASES: &[MacosFirewallSettingsRegressionCase] = &[
    MacosFirewallSettingsRegressionCase {
        name: "non_object_array_root",
        raw_bytes: br#"[1, 2, 3]"#,
    },
    MacosFirewallSettingsRegressionCase {
        name: "missing_schema_version",
        raw_bytes: br#"{"pf_anchor_name": "com.chaintorrent.pf"}"#,
    },
    MacosFirewallSettingsRegressionCase {
        name: "unknown_top_level_key",
        raw_bytes: br#"{"schema_version": 1, "unexpected": true}"#,
    },
    MacosFirewallSettingsRegressionCase {
        name: "deep_nested_object",
        raw_bytes: br#"{"schema_version": {"a": {"b": {"c": {"d": 1}}}}}"#,
    },
    MacosFirewallSettingsRegressionCase {
        name: "privileged_port_envelope",
        raw_bytes: br#"{"schema_version": 1, "admitted_port_range_start": 443, "admitted_port_range_end": 8080}"#,
    },
    MacosFirewallSettingsRegressionCase {
        name: "incompatible_backend_and_privilege",
        raw_bytes: br#"{"schema_version": 1, "backend_mode": "pf_anchor_only", "default_privilege_scope": "unprivileged_application_prompt"}"#,
    },
    MacosFirewallSettingsRegressionCase {
        name: "leading_dash_rule_label",
        raw_bytes: br#"{"schema_version": 1, "pf_anchor_name": "-flag-injection"}"#,
    },
];

/// Shrinking `proptest` strategy producing malformed macOS firewall settings JSON values.
pub fn arb_malformed_macos_firewall_settings_json_value() -> BoxedStrategy<Value> {
    let non_object = prop_oneof![
        Just(Value::Null),
        Just(Value::Bool(true)),
        Just(json!(42)),
        Just(json!("settings")),
        Just(json!([1, 2])),
    ];
    let oversized_keys = (1_usize..=4_usize).prop_map(|extra| {
        let mut map = Map::new();
        map.insert("schema_version".to_owned(), json!(1));
        for index in 0..MAX_MACOS_SETTINGS_OBJECT_KEYS.saturating_add(extra) {
            map.insert(format!("extra_key_{index}"), json!(index));
        }
        Value::Object(map)
    });
    let oversized_depth = Just(json!({
        "schema_version": { "l2": { "l3": { "l4": { "l5": 1 } } } }
    }));
    let oversized_bytes = (1_usize..=64_usize).prop_map(|extra| {
        let padding = "a".repeat(MAX_MACOS_SETTINGS_DOCUMENT_BYTES.saturating_add(extra));
        json!({ "schema_version": 1, "pf_anchor_name": padding })
    });
    let unknown_key = "[a-z]{1,12}_unknown".prop_map(|key| {
        let mut map = Map::new();
        map.insert("schema_version".to_owned(), json!(1));
        map.insert(key, json!(1));
        Value::Object(map)
    });
    let missing_schema = Just(json!({ "pf_anchor_name": DEFAULT_MACOS_PF_ANCHOR_NAMESPACE }));
    let wrong_schema_version = prop_oneof![Just(0_u16), 2_u16..=10_u16].prop_map(|version| {
        build_macos_firewall_settings_json(MacosFirewallSettingsJsonOverrides {
            schema_version: Some(version),
            ..MacosFirewallSettingsJsonOverrides::default()
        })
    });
    let wrong_field_types = prop_oneof![
        Just(json!({ "schema_version": "1" })),
        Just(json!({ "schema_version": -1 })),
        Just(json!({ "schema_version": 1, "pf_anchor_name": Value::Null })),
        Just(json!({ "schema_version": 1, "max_retry_attempts": 300 })),
        Just(json!({ "schema_version": 1, "call_deadline_millis": -5 })),
    ];
    let privileged_port = (1_u16..MIN_MACOS_ENVELOPE_PORT).prop_map(|port| {
        build_macos_firewall_settings_json(MacosFirewallSettingsJsonOverrides {
            admitted_port_range_start: Some(port),
            admitted_port_range_end: Some(DEFAULT_MACOS_ENVELOPE_END_PORT),
            ..MacosFirewallSettingsJsonOverrides::default()
        })
    });
    let out_of_bounds_span = prop_oneof![
        Just(0_u16),
        MAX_MACOS_EXPLICIT_PORT_SPAN.saturating_add(1)..=128_u16,
    ]
    .prop_map(|span| {
        build_macos_firewall_settings_json(MacosFirewallSettingsJsonOverrides {
            max_explicit_port_span: Some(span),
            ..MacosFirewallSettingsJsonOverrides::default()
        })
    });
    let incompatible_posture = prop_oneof![
        Just(build_macos_firewall_settings_json(
            MacosFirewallSettingsJsonOverrides {
                backend_mode: Some(
                    MacosFirewallBackendMode::ApplicationFirewallOnly
                        .name()
                        .to_owned()
                ),
                default_privilege_scope: Some(
                    FirewallPrivilegeScope::ElevatedSystemRule.name().to_owned()
                ),
                ..MacosFirewallSettingsJsonOverrides::default()
            }
        )),
        Just(build_macos_firewall_settings_json(
            MacosFirewallSettingsJsonOverrides {
                backend_mode: Some(MacosFirewallBackendMode::PfAnchorOnly.name().to_owned()),
                default_privilege_scope: Some(
                    FirewallPrivilegeScope::UnprivilegedApplicationPrompt
                        .name()
                        .to_owned()
                ),
                ..MacosFirewallSettingsJsonOverrides::default()
            }
        )),
    ];
    let out_of_bounds_timing = prop_oneof![
        (0_u64..MIN_MACOS_CALL_DEADLINE_MILLIS).prop_map(|deadline| {
            build_macos_firewall_settings_json(MacosFirewallSettingsJsonOverrides {
                call_deadline_millis: Some(deadline),
                ..MacosFirewallSettingsJsonOverrides::default()
            })
        }),
        (MAX_MACOS_CALL_DEADLINE_MILLIS.saturating_add(1)
            ..=MAX_MACOS_CALL_DEADLINE_MILLIS.saturating_add(1_000))
            .prop_map(|deadline| {
                build_macos_firewall_settings_json(MacosFirewallSettingsJsonOverrides {
                    call_deadline_millis: Some(deadline),
                    ..MacosFirewallSettingsJsonOverrides::default()
                })
            }),
        (MAX_MACOS_RETRY_ATTEMPTS.saturating_add(1)..=20_u8).prop_map(|attempts| {
            build_macos_firewall_settings_json(MacosFirewallSettingsJsonOverrides {
                max_retry_attempts: Some(attempts),
                ..MacosFirewallSettingsJsonOverrides::default()
            })
        }),
        (0_u64..MIN_MACOS_RETRY_BACKOFF_MILLIS).prop_map(|backoff| {
            build_macos_firewall_settings_json(MacosFirewallSettingsJsonOverrides {
                retry_backoff_millis: Some(backoff),
                ..MacosFirewallSettingsJsonOverrides::default()
            })
        }),
        (MAX_MACOS_RETRY_BACKOFF_MILLIS.saturating_add(1)
            ..=MAX_MACOS_RETRY_BACKOFF_MILLIS.saturating_add(500))
            .prop_map(|backoff| {
                build_macos_firewall_settings_json(MacosFirewallSettingsJsonOverrides {
                    retry_backoff_millis: Some(backoff),
                    ..MacosFirewallSettingsJsonOverrides::default()
                })
            }),
    ];

    prop_oneof![
        non_object,
        oversized_keys,
        oversized_depth,
        oversized_bytes,
        unknown_key,
        missing_schema,
        wrong_schema_version,
        wrong_field_types,
        privileged_port,
        out_of_bounds_span,
        incompatible_posture,
        out_of_bounds_timing,
    ]
    .boxed()
}

/// Shrinking `proptest` strategy producing serialized malformed macOS firewall settings JSON byte vectors.
pub fn arb_malformed_macos_firewall_settings_json_bytes() -> BoxedStrategy<Vec<u8>> {
    arb_malformed_macos_firewall_settings_json_value()
        .prop_map(|value| serde_json::to_vec(&value).unwrap_or_default())
        .boxed()
}
