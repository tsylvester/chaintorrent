//! Test-support `Option`-override builders, valid JSON document builder, persisted regression fixtures, and shrinking malformed-settings generators for [`super`].

use firewall_port::declaration::{
    FirewallConsentPolicy, FirewallDeclarationError, FirewallDomain, FirewallPortMappingPolicy,
    FirewallPortRange, FirewallPortRangeConstructorParamsOverrides, FirewallPrivilegeScope,
    FirewallRuleLabelConstructorParamsOverrides, MIN_UNPRIVILEGED_FIREWALL_PORT,
    build_firewall_port_range, build_firewall_rule_label,
};
use proptest::prelude::{BoxedStrategy, Just, Strategy, prop_oneof};
use serde_json::{Map, Value, json};

use super::interface::{
    DEFAULT_ALLOW_PRIVILEGED_PORTS, DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_CONSENT_POLICY,
    DEFAULT_ENVELOPE_END_PORT, DEFAULT_ENVELOPE_START_PORT, DEFAULT_LINUX_CHAIN_NAME,
    DEFAULT_MAX_EXPLICIT_RANGE_PORTS, DEFAULT_PORT_MAPPING_POLICY, DEFAULT_PRIVILEGE_SCOPE,
    DEFAULT_RULE_LABEL_PREFIX, LinuxFirewallBackend, LinuxFirewallCallDeadline,
    LinuxFirewallCallDeadlineConstructorParams, LinuxFirewallChainName,
    LinuxFirewallChainNameConstructorParams, LinuxFirewallPortEnvelopeField,
    LinuxFirewallRulePrefix, LinuxFirewallRulePrefixConstructorParams, LinuxFirewallSettings,
    LinuxFirewallSettingsConstructorParams, LinuxFirewallSettingsError, LinuxFirewallSettingsField,
    MAX_CALL_DEADLINE_MILLIS, MAX_LINUX_CHAIN_NAME_BYTES, MAX_RULE_LABEL_PREFIX_BYTES,
    MAX_SETTINGS_DOCUMENT_BYTES, MAX_SETTINGS_JSON_DEPTH, MAX_SETTINGS_OBJECT_KEYS,
    MIN_CALL_DEADLINE_MILLIS,
};

/// Optional field overrides for [`build_linux_firewall_chain_name_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinuxFirewallChainNameConstructorParamsOverrides {
    /// Optional override for `name`.
    pub name: Option<String>,
}

/// Builds valid [`LinuxFirewallChainNameConstructorParams`] from defaults and overrides.
#[must_use]
pub fn build_linux_firewall_chain_name_constructor_params(
    overrides: LinuxFirewallChainNameConstructorParamsOverrides,
) -> LinuxFirewallChainNameConstructorParams {
    LinuxFirewallChainNameConstructorParams {
        name: overrides
            .name
            .unwrap_or_else(|| DEFAULT_LINUX_CHAIN_NAME.to_owned()),
    }
}

/// Optional field overrides for [`build_linux_firewall_chain_name`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinuxFirewallChainNameOverrides {
    /// Optional override for `name`.
    pub name: Option<String>,
}

/// Builds a valid [`LinuxFirewallChainName`] from defaults and overrides.
#[must_use]
pub fn build_linux_firewall_chain_name(
    overrides: LinuxFirewallChainNameOverrides,
) -> LinuxFirewallChainName {
    let params = build_linux_firewall_chain_name_constructor_params(
        LinuxFirewallChainNameConstructorParamsOverrides {
            name: overrides.name,
        },
    );
    LinuxFirewallChainName { name: params.name }
}

/// Optional field overrides for [`build_linux_firewall_rule_prefix_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinuxFirewallRulePrefixConstructorParamsOverrides {
    /// Optional override for `prefix`.
    pub prefix: Option<String>,
}

/// Builds valid [`LinuxFirewallRulePrefixConstructorParams`] from defaults and overrides.
#[must_use]
pub fn build_linux_firewall_rule_prefix_constructor_params(
    overrides: LinuxFirewallRulePrefixConstructorParamsOverrides,
) -> LinuxFirewallRulePrefixConstructorParams {
    LinuxFirewallRulePrefixConstructorParams {
        prefix: overrides
            .prefix
            .unwrap_or_else(|| DEFAULT_RULE_LABEL_PREFIX.to_owned()),
    }
}

/// Optional field overrides for [`build_linux_firewall_rule_prefix`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinuxFirewallRulePrefixOverrides {
    /// Optional override for `prefix`.
    pub prefix: Option<String>,
}

/// Builds a valid [`LinuxFirewallRulePrefix`] from defaults and overrides.
#[must_use]
pub fn build_linux_firewall_rule_prefix(
    overrides: LinuxFirewallRulePrefixOverrides,
) -> LinuxFirewallRulePrefix {
    let params = build_linux_firewall_rule_prefix_constructor_params(
        LinuxFirewallRulePrefixConstructorParamsOverrides {
            prefix: overrides.prefix,
        },
    );
    LinuxFirewallRulePrefix {
        label: build_firewall_rule_label(FirewallRuleLabelConstructorParamsOverrides {
            label: Some(params.prefix),
        }),
    }
}

/// Optional field overrides for [`build_linux_firewall_call_deadline_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinuxFirewallCallDeadlineConstructorParamsOverrides {
    /// Optional override for `millis`.
    pub millis: Option<u64>,
}

/// Builds valid [`LinuxFirewallCallDeadlineConstructorParams`] from defaults and overrides.
#[must_use]
pub fn build_linux_firewall_call_deadline_constructor_params(
    overrides: LinuxFirewallCallDeadlineConstructorParamsOverrides,
) -> LinuxFirewallCallDeadlineConstructorParams {
    LinuxFirewallCallDeadlineConstructorParams {
        millis: overrides.millis.unwrap_or(DEFAULT_CALL_DEADLINE_MILLIS),
    }
}

/// Optional field overrides for [`build_linux_firewall_call_deadline`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinuxFirewallCallDeadlineOverrides {
    /// Optional override for `millis`.
    pub millis: Option<u64>,
}

/// Builds a valid [`LinuxFirewallCallDeadline`] from defaults and overrides.
#[must_use]
pub fn build_linux_firewall_call_deadline(
    overrides: LinuxFirewallCallDeadlineOverrides,
) -> LinuxFirewallCallDeadline {
    let params = build_linux_firewall_call_deadline_constructor_params(
        LinuxFirewallCallDeadlineConstructorParamsOverrides {
            millis: overrides.millis,
        },
    );
    LinuxFirewallCallDeadline {
        millis: params.millis,
    }
}

/// Optional field overrides for [`build_linux_firewall_settings_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinuxFirewallSettingsConstructorParamsOverrides {
    pub backend: Option<LinuxFirewallBackend>,
    pub chain_name: Option<LinuxFirewallChainName>,
    pub rule_label_prefix: Option<LinuxFirewallRulePrefix>,
    pub admitted_port_envelope: Option<FirewallPortRange>,
    pub max_explicit_range_ports: Option<u16>,
    pub allow_privileged_ports: Option<bool>,
    pub consent_policy: Option<FirewallConsentPolicy>,
    pub privilege_scope: Option<FirewallPrivilegeScope>,
    pub port_mapping_policy: Option<FirewallPortMappingPolicy>,
    pub call_deadline: Option<LinuxFirewallCallDeadline>,
}

/// Builds valid [`LinuxFirewallSettingsConstructorParams`] from defaults and overrides.
#[must_use]
pub fn build_linux_firewall_settings_constructor_params(
    overrides: LinuxFirewallSettingsConstructorParamsOverrides,
) -> LinuxFirewallSettingsConstructorParams {
    LinuxFirewallSettingsConstructorParams {
        backend: overrides.backend.unwrap_or(LinuxFirewallBackend::Nftables),
        chain_name: overrides.chain_name.unwrap_or_else(|| {
            build_linux_firewall_chain_name(LinuxFirewallChainNameOverrides::default())
        }),
        rule_label_prefix: overrides.rule_label_prefix.unwrap_or_else(|| {
            build_linux_firewall_rule_prefix(LinuxFirewallRulePrefixOverrides::default())
        }),
        admitted_port_envelope: overrides.admitted_port_envelope.unwrap_or_else(|| {
            build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
                start_port: Some(DEFAULT_ENVELOPE_START_PORT),
                end_port: Some(DEFAULT_ENVELOPE_END_PORT),
            })
        }),
        max_explicit_range_ports: overrides
            .max_explicit_range_ports
            .unwrap_or(DEFAULT_MAX_EXPLICIT_RANGE_PORTS),
        allow_privileged_ports: overrides
            .allow_privileged_ports
            .unwrap_or(DEFAULT_ALLOW_PRIVILEGED_PORTS),
        consent_policy: overrides.consent_policy.unwrap_or(DEFAULT_CONSENT_POLICY),
        privilege_scope: overrides.privilege_scope.unwrap_or(DEFAULT_PRIVILEGE_SCOPE),
        port_mapping_policy: overrides
            .port_mapping_policy
            .unwrap_or(DEFAULT_PORT_MAPPING_POLICY),
        call_deadline: overrides.call_deadline.unwrap_or_else(|| {
            build_linux_firewall_call_deadline(LinuxFirewallCallDeadlineOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_linux_firewall_settings`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinuxFirewallSettingsOverrides {
    pub backend: Option<LinuxFirewallBackend>,
    pub chain_name: Option<LinuxFirewallChainName>,
    pub rule_label_prefix: Option<LinuxFirewallRulePrefix>,
    pub admitted_port_envelope: Option<FirewallPortRange>,
    pub max_explicit_range_ports: Option<u16>,
    pub allow_privileged_ports: Option<bool>,
    pub consent_policy: Option<FirewallConsentPolicy>,
    pub privilege_scope: Option<FirewallPrivilegeScope>,
    pub port_mapping_policy: Option<FirewallPortMappingPolicy>,
    pub call_deadline: Option<LinuxFirewallCallDeadline>,
}

/// Builds a valid [`LinuxFirewallSettings`] from defaults and overrides.
#[must_use]
pub fn build_linux_firewall_settings(
    overrides: LinuxFirewallSettingsOverrides,
) -> LinuxFirewallSettings {
    let params = build_linux_firewall_settings_constructor_params(
        LinuxFirewallSettingsConstructorParamsOverrides {
            backend: overrides.backend,
            chain_name: overrides.chain_name,
            rule_label_prefix: overrides.rule_label_prefix,
            admitted_port_envelope: overrides.admitted_port_envelope,
            max_explicit_range_ports: overrides.max_explicit_range_ports,
            allow_privileged_ports: overrides.allow_privileged_ports,
            consent_policy: overrides.consent_policy,
            privilege_scope: overrides.privilege_scope,
            port_mapping_policy: overrides.port_mapping_policy,
            call_deadline: overrides.call_deadline,
        },
    );
    LinuxFirewallSettings {
        backend: params.backend,
        chain_name: params.chain_name,
        rule_label_prefix: params.rule_label_prefix,
        admitted_port_envelope: params.admitted_port_envelope,
        max_explicit_range_ports: params.max_explicit_range_ports,
        allow_privileged_ports: params.allow_privileged_ports,
        consent_policy: params.consent_policy,
        privilege_scope: params.privilege_scope,
        port_mapping_policy: params.port_mapping_policy,
        call_deadline: params.call_deadline,
    }
}

/// Optional field overrides for [`build_linux_firewall_settings_json`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinuxFirewallSettingsJsonOverrides {
    pub backend: Option<LinuxFirewallBackend>,
    pub chain_name: Option<String>,
    pub rule_label_prefix: Option<String>,
    pub start_port: Option<u16>,
    pub end_port: Option<u16>,
    pub max_explicit_range_ports: Option<u16>,
    pub allow_privileged_ports: Option<bool>,
    pub consent_policy: Option<FirewallConsentPolicy>,
    pub privilege_scope: Option<FirewallPrivilegeScope>,
    pub port_mapping_policy: Option<FirewallPortMappingPolicy>,
    pub call_deadline_millis: Option<u64>,
}

/// Builds a valid [`serde_json::Value`] configuration document from defaults and overrides.
#[must_use]
pub fn build_linux_firewall_settings_json(overrides: LinuxFirewallSettingsJsonOverrides) -> Value {
    let mut envelope = Map::new();
    let _ = envelope.insert(
        LinuxFirewallPortEnvelopeField::StartPort.name().to_owned(),
        json!(overrides.start_port.unwrap_or(DEFAULT_ENVELOPE_START_PORT)),
    );
    let _ = envelope.insert(
        LinuxFirewallPortEnvelopeField::EndPort.name().to_owned(),
        json!(overrides.end_port.unwrap_or(DEFAULT_ENVELOPE_END_PORT)),
    );

    let mut object = Map::new();
    let _ = object.insert(
        LinuxFirewallSettingsField::Backend.name().to_owned(),
        json!(
            overrides
                .backend
                .unwrap_or(LinuxFirewallBackend::Nftables)
                .name()
        ),
    );
    let _ = object.insert(
        LinuxFirewallSettingsField::ChainName.name().to_owned(),
        json!(
            overrides
                .chain_name
                .unwrap_or_else(|| DEFAULT_LINUX_CHAIN_NAME.to_owned())
        ),
    );
    let _ = object.insert(
        LinuxFirewallSettingsField::RuleLabelPrefix
            .name()
            .to_owned(),
        json!(
            overrides
                .rule_label_prefix
                .unwrap_or_else(|| DEFAULT_RULE_LABEL_PREFIX.to_owned())
        ),
    );
    let _ = object.insert(
        LinuxFirewallSettingsField::AdmittedPortEnvelope
            .name()
            .to_owned(),
        Value::Object(envelope),
    );
    let _ = object.insert(
        LinuxFirewallSettingsField::MaxExplicitRangePorts
            .name()
            .to_owned(),
        json!(
            overrides
                .max_explicit_range_ports
                .unwrap_or(DEFAULT_MAX_EXPLICIT_RANGE_PORTS)
        ),
    );
    let _ = object.insert(
        LinuxFirewallSettingsField::AllowPrivilegedPorts
            .name()
            .to_owned(),
        json!(
            overrides
                .allow_privileged_ports
                .unwrap_or(DEFAULT_ALLOW_PRIVILEGED_PORTS)
        ),
    );
    let _ = object.insert(
        LinuxFirewallSettingsField::ConsentPolicy.name().to_owned(),
        json!(
            overrides
                .consent_policy
                .unwrap_or(DEFAULT_CONSENT_POLICY)
                .name()
        ),
    );
    let _ = object.insert(
        LinuxFirewallSettingsField::PrivilegeScope.name().to_owned(),
        json!(
            overrides
                .privilege_scope
                .unwrap_or(DEFAULT_PRIVILEGE_SCOPE)
                .name()
        ),
    );
    let _ = object.insert(
        LinuxFirewallSettingsField::PortMappingPolicy
            .name()
            .to_owned(),
        json!(
            overrides
                .port_mapping_policy
                .unwrap_or(DEFAULT_PORT_MAPPING_POLICY)
                .name()
        ),
    );
    let _ = object.insert(
        LinuxFirewallSettingsField::CallDeadlineMillis
            .name()
            .to_owned(),
        json!(
            overrides
                .call_deadline_millis
                .unwrap_or(DEFAULT_CALL_DEADLINE_MILLIS)
        ),
    );
    Value::Object(object)
}

/// Persisted malformed raw-bytes regression fixture replayed by unit tests and `fuzz/fuzz_targets/settings.rs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinuxFirewallSettingsBytesRegressionCase {
    pub label: &'static str,
    pub raw_bytes: Vec<u8>,
    pub expected_error: LinuxFirewallSettingsError,
}

/// Persisted malformed JSON-value regression fixture replayed by unit tests and `fuzz/fuzz_targets/settings.rs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinuxFirewallSettingsJsonRegressionCase {
    pub label: &'static str,
    pub document: Value,
    pub expected_error: LinuxFirewallSettingsError,
}

/// Returns persisted raw-bytes regression fixtures covering byte ceiling and malformed JSON/UTF-8 encodings.
#[must_use]
pub fn persisted_linux_firewall_settings_bytes_regression_cases()
-> Vec<LinuxFirewallSettingsBytesRegressionCase> {
    vec![
        LinuxFirewallSettingsBytesRegressionCase {
            label: "oversized-raw-bytes-4097",
            raw_bytes: vec![b' '; MAX_SETTINGS_DOCUMENT_BYTES + 1],
            expected_error: LinuxFirewallSettingsError::DocumentExceedsMaximumBytes {
                actual_bytes: MAX_SETTINGS_DOCUMENT_BYTES + 1,
                max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
            },
        },
        LinuxFirewallSettingsBytesRegressionCase {
            label: "truncated-json-object",
            raw_bytes: b"{\"backend\":\"nftables\"".to_vec(),
            expected_error: LinuxFirewallSettingsError::InvalidJsonEncoding,
        },
        LinuxFirewallSettingsBytesRegressionCase {
            label: "invalid-utf8-bytes",
            raw_bytes: vec![0xFF_u8, 0xFE_u8, 0xFD_u8],
            expected_error: LinuxFirewallSettingsError::InvalidJsonEncoding,
        },
    ]
}

/// Returns persisted JSON-value regression fixtures covering depth, size, keys, schema, and domain bounds.
#[must_use]
pub fn persisted_linux_firewall_settings_json_regression_cases()
-> Vec<LinuxFirewallSettingsJsonRegressionCase> {
    let mut wide_map = Map::new();
    for idx in 0..=MAX_SETTINGS_OBJECT_KEYS {
        let _ = wide_map.insert(format!("k{idx}"), json!(idx));
    }
    vec![
        LinuxFirewallSettingsJsonRegressionCase {
            label: "root-array-not-object",
            document: json!([1, 2, 3]),
            expected_error: LinuxFirewallSettingsError::DocumentNotJsonObject,
        },
        LinuxFirewallSettingsJsonRegressionCase {
            label: "depth-exceeds-2",
            document: json!({ "admitted_port_envelope": { "start_port": { "nested": 1 } } }),
            expected_error: LinuxFirewallSettingsError::DocumentExceedsMaximumDepth {
                max_depth: MAX_SETTINGS_JSON_DEPTH,
            },
        },
        LinuxFirewallSettingsJsonRegressionCase {
            label: "too-many-root-keys",
            document: Value::Object(wide_map),
            expected_error: LinuxFirewallSettingsError::TooManyObjectKeys {
                actual_keys: MAX_SETTINGS_OBJECT_KEYS + 1,
                max_keys: MAX_SETTINGS_OBJECT_KEYS,
            },
        },
        LinuxFirewallSettingsJsonRegressionCase {
            label: "unknown-top-level-key",
            document: json!({ "iptables_table": "filter" }),
            expected_error: LinuxFirewallSettingsError::UnknownSettingKey {
                key: "iptables_table".to_owned(),
            },
        },
        LinuxFirewallSettingsJsonRegressionCase {
            label: "unknown-envelope-key",
            document: json!({
                "admitted_port_envelope": {
                    "start_port": 49_152,
                    "end_port": 65_535,
                    "protocol": "tcp"
                }
            }),
            expected_error: LinuxFirewallSettingsError::UnknownPortEnvelopeKey {
                key: "protocol".to_owned(),
            },
        },
        LinuxFirewallSettingsJsonRegressionCase {
            label: "unknown-backend-name",
            document: json!({ "backend": "iptables" }),
            expected_error: LinuxFirewallSettingsError::UnknownBackendName {
                unrecognized_name: "iptables".to_owned(),
            },
        },
        LinuxFirewallSettingsJsonRegressionCase {
            label: "chain-name-leading-hyphen",
            document: json!({ "chain_name": "-A" }),
            expected_error: LinuxFirewallSettingsError::InvalidChainNameSyntax {
                offending_byte: b'-',
                byte_offset: 0,
            },
        },
        LinuxFirewallSettingsJsonRegressionCase {
            label: "rule-prefix-65-bytes",
            document: json!({ "rule_label_prefix": "a".repeat(MAX_RULE_LABEL_PREFIX_BYTES + 1) }),
            expected_error: LinuxFirewallSettingsError::RulePrefixExceedsMaximum {
                actual_bytes: MAX_RULE_LABEL_PREFIX_BYTES + 1,
                max_bytes: MAX_RULE_LABEL_PREFIX_BYTES,
            },
        },
        LinuxFirewallSettingsJsonRegressionCase {
            label: "privileged-envelope-refused",
            document: json!({
                "admitted_port_envelope": { "start_port": 443, "end_port": 2_000 }
            }),
            expected_error: LinuxFirewallSettingsError::PrivilegedPortEnvelopeRefused {
                start_port: 443_u16,
                min_unprivileged_port: MIN_UNPRIVILEGED_FIREWALL_PORT,
            },
        },
        LinuxFirewallSettingsJsonRegressionCase {
            label: "unknown-consent-policy",
            document: json!({ "consent_policy": "allow_all" }),
            expected_error: LinuxFirewallSettingsError::FirewallDeclaration(
                FirewallDeclarationError::UnknownIdentifierName {
                    domain: FirewallDomain::ConsentPolicy,
                    unrecognized_name: "allow_all".to_owned(),
                },
            ),
        },
        LinuxFirewallSettingsJsonRegressionCase {
            label: "call-deadline-below-minimum",
            document: json!({ "call_deadline_millis": MIN_CALL_DEADLINE_MILLIS - 1 }),
            expected_error: LinuxFirewallSettingsError::CallDeadlineOutOfBounds {
                actual_millis: MIN_CALL_DEADLINE_MILLIS - 1,
                min_millis: MIN_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
            },
        },
    ]
}

/// Shrinking `proptest` generator producing malformed raw-byte settings inputs covering size limits and invalid JSON/UTF-8.
pub fn malformed_linux_firewall_settings_bytes_strategy() -> BoxedStrategy<Vec<u8>> {
    prop_oneof![
        (MAX_SETTINGS_DOCUMENT_BYTES + 1..=MAX_SETTINGS_DOCUMENT_BYTES + 128)
            .prop_map(|len| vec![b' '; len]),
        Just(b"{".to_vec()),
        Just(b"{\"backend\":".to_vec()),
        Just(vec![0xFF_u8, 0xFE_u8]),
        malformed_linux_firewall_settings_json_strategy()
            .prop_map(|value| serde_json::to_vec(&value).unwrap_or_else(|_| b"{".to_vec())),
    ]
    .boxed()
}

/// Shrinking `proptest` generator producing malformed `serde_json::Value` documents covering every Linux settings refusal class.
pub fn malformed_linux_firewall_settings_json_strategy() -> BoxedStrategy<Value> {
    prop_oneof![
        Just(Value::Null),
        Just(json!(false)),
        Just(json!(42)),
        Just(json!("not-an-object")),
        Just(json!([1, 2])),
        (3_usize..=6_usize).prop_map(|depth| {
            let mut value = json!(1);
            for _ in 0..depth {
                value = json!({ "n": value });
            }
            value
        }),
        Just(json!({
            "chain_name": "a".repeat(MAX_SETTINGS_DOCUMENT_BYTES)
        })),
        (MAX_SETTINGS_OBJECT_KEYS + 1..=MAX_SETTINGS_OBJECT_KEYS + 6).prop_map(|count| {
            let mut map = Map::new();
            for idx in 0..count {
                let _ = map.insert(format!("k{idx}"), json!(idx));
            }
            Value::Object(map)
        }),
        "[a-z]{1,10}".prop_map(|suffix| json!({ format!("extra_{suffix}"): 1 })),
        Just(json!({ "backend": 123 })),
        Just(json!({ "backend": "iptables" })),
        Just(json!({ "chain_name": "" })),
        (MAX_LINUX_CHAIN_NAME_BYTES + 1..=MAX_LINUX_CHAIN_NAME_BYTES + 16)
            .prop_map(|len| json!({ "chain_name": "a".repeat(len) })),
        Just(json!({ "chain_name": "-flag" })),
        (MAX_RULE_LABEL_PREFIX_BYTES + 1..=MAX_RULE_LABEL_PREFIX_BYTES + 16)
            .prop_map(|len| json!({ "rule_label_prefix": "a".repeat(len) })),
        Just(json!({ "admitted_port_envelope": { "start_port": 49_152 } })),
        Just(json!({ "admitted_port_envelope": { "start_port": "49152", "end_port": 65_535 } })),
        Just(json!({ "admitted_port_envelope": { "start_port": 70_000_u64, "end_port": 65_535 } })),
        Just(json!({ "admitted_port_envelope": { "start_port": 0, "end_port": 65_535 } })),
        Just(json!({ "admitted_port_envelope": { "start_port": 5_000, "end_port": 4_000 } })),
        (1_u16..MIN_UNPRIVILEGED_FIREWALL_PORT).prop_map(|start| {
            json!({
                "admitted_port_envelope": { "start_port": start, "end_port": 2_000 }
            })
        }),
        Just(json!({
            "allow_privileged_ports": true,
            "privilege_scope": "unprivileged_application_prompt"
        })),
        Just(json!({ "max_explicit_range_ports": 0 })),
        Just(json!({ "max_explicit_range_ports": 65 })),
        Just(json!({ "max_explicit_range_ports": 70_000_u64 })),
        Just(json!({ "consent_policy": "auto" })),
        Just(json!({ "call_deadline_millis": MIN_CALL_DEADLINE_MILLIS - 1 })),
        Just(json!({ "call_deadline_millis": MAX_CALL_DEADLINE_MILLIS + 1 })),
    ]
    .boxed()
}
