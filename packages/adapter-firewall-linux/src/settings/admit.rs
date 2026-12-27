//! Boundary JSON bytes and `serde_json::Value` settings admission for [`super`].

use firewall_port::declaration::{
    FirewallConsentPolicy, FirewallPortMappingPolicy, FirewallPortRange,
    FirewallPortRangeConstructorParams, FirewallPrivilegeScope,
};
use serde_json::{Map, Value};

use super::interface::{
    DEFAULT_ALLOW_PRIVILEGED_PORTS, DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_CONSENT_POLICY,
    DEFAULT_ENVELOPE_END_PORT, DEFAULT_ENVELOPE_START_PORT, DEFAULT_LINUX_CHAIN_NAME,
    DEFAULT_MAX_EXPLICIT_RANGE_PORTS, DEFAULT_PORT_MAPPING_POLICY, DEFAULT_PRIVILEGE_SCOPE,
    DEFAULT_RULE_LABEL_PREFIX, LinuxFirewallBackend, LinuxFirewallCallDeadline,
    LinuxFirewallCallDeadlineConstructorParams, LinuxFirewallChainName,
    LinuxFirewallChainNameConstructorParams, LinuxFirewallPortEnvelopeField,
    LinuxFirewallRulePrefix, LinuxFirewallRulePrefixConstructorParams, LinuxFirewallSettings,
    LinuxFirewallSettingsConstructorParams, LinuxFirewallSettingsError, LinuxFirewallSettingsField,
    LinuxFirewallSettingsReturn, MAX_SETTINGS_DOCUMENT_BYTES, MAX_SETTINGS_JSON_DEPTH,
    MAX_SETTINGS_OBJECT_KEYS,
};

/// Admits untrusted raw UTF-8 JSON bytes into validated [`LinuxFirewallSettings`] under [`MAX_SETTINGS_DOCUMENT_BYTES`] (`XA-01`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-ADMIT-BYTES-INVALID-JSON, BRANCH-ADMIT-VALUE-VALID
/// // Contract: admit_linux_firewall_settings_bytes admits valid JSON bytes and refuses invalid JSON syntax with InvalidJsonEncoding.
/// // Arrange: valid UTF-8 JSON object bytes and truncated JSON bytes.
/// // Act: invoke admit_linux_firewall_settings_bytes on both buffers.
/// // Assert: valid JSON admits Ufw backend and truncated JSON returns InvalidJsonEncoding.
/// use adapter_firewall_linux::settings::{
///     LinuxFirewallBackend, LinuxFirewallSettingsError, admit_linux_firewall_settings_bytes,
/// };
///
/// // Arrange
/// let valid = br#"{"backend":"ufw"}"#;
/// let invalid = b"{\"backend\":";
///
/// // Act
/// let admitted = admit_linux_firewall_settings_bytes(valid)?;
/// let rejected = admit_linux_firewall_settings_bytes(invalid);
///
/// // Assert
/// assert_eq!(admitted.backend(), LinuxFirewallBackend::Ufw);
/// assert_eq!(
///     rejected,
///     Err(LinuxFirewallSettingsError::InvalidJsonEncoding)
/// );
/// # Ok::<(), LinuxFirewallSettingsError>(())
/// ```
pub fn admit_linux_firewall_settings_bytes(raw_bytes: &[u8]) -> LinuxFirewallSettingsReturn {
    if raw_bytes.len() > MAX_SETTINGS_DOCUMENT_BYTES {
        return Err(LinuxFirewallSettingsError::DocumentExceedsMaximumBytes {
            actual_bytes: raw_bytes.len(),
            max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
        });
    }
    let document: Value = serde_json::from_slice(raw_bytes)
        .map_err(|_| LinuxFirewallSettingsError::InvalidJsonEncoding)?;
    admit_linux_firewall_settings(&document)
}

/// Admits an untrusted [`serde_json::Value`] configuration document into validated [`LinuxFirewallSettings`] (`XA-01`, `SI-19`, `ST-06`).
pub fn admit_linux_firewall_settings(document: &Value) -> LinuxFirewallSettingsReturn {
    let Some(root_map) = document.as_object() else {
        return Err(LinuxFirewallSettingsError::DocumentNotJsonObject);
    };
    verify_json_depth(document)?;
    let serialized = serde_json::to_vec(document)
        .map_err(|_| LinuxFirewallSettingsError::InvalidJsonEncoding)?;
    if serialized.len() > MAX_SETTINGS_DOCUMENT_BYTES {
        return Err(LinuxFirewallSettingsError::DocumentExceedsMaximumBytes {
            actual_bytes: serialized.len(),
            max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
        });
    }
    if root_map.len() > MAX_SETTINGS_OBJECT_KEYS {
        return Err(LinuxFirewallSettingsError::TooManyObjectKeys {
            actual_keys: root_map.len(),
            max_keys: MAX_SETTINGS_OBJECT_KEYS,
        });
    }
    for key in root_map.keys() {
        let _ = LinuxFirewallSettingsField::try_from_name(key)?;
    }

    let backend = extract_backend(root_map)?;
    let chain_name = extract_chain_name(root_map)?;
    let rule_label_prefix = extract_rule_label_prefix(root_map)?;
    let admitted_port_envelope = extract_port_envelope(root_map)?;
    let max_explicit_range_ports = extract_max_explicit_range_ports(root_map)?;
    let allow_privileged_ports = extract_allow_privileged_ports(root_map)?;
    let consent_policy = extract_consent_policy(root_map)?;
    let privilege_scope = extract_privilege_scope(root_map)?;
    let port_mapping_policy = extract_port_mapping_policy(root_map)?;
    let call_deadline = extract_call_deadline(root_map)?;

    LinuxFirewallSettings::try_new(LinuxFirewallSettingsConstructorParams {
        backend,
        chain_name,
        rule_label_prefix,
        admitted_port_envelope,
        max_explicit_range_ports,
        allow_privileged_ports,
        consent_policy,
        privilege_scope,
        port_mapping_policy,
        call_deadline,
    })
}

fn verify_json_depth(root: &Value) -> Result<(), LinuxFirewallSettingsError> {
    let mut stack: Vec<(&Value, usize)> = vec![(root, 1_usize)];
    while let Some((current, depth)) = stack.pop() {
        if depth > MAX_SETTINGS_JSON_DEPTH {
            return Err(LinuxFirewallSettingsError::DocumentExceedsMaximumDepth {
                max_depth: MAX_SETTINGS_JSON_DEPTH,
            });
        }
        match current {
            Value::Object(map) => {
                for child in map.values() {
                    push_container_child(&mut stack, child, depth)?;
                }
            }
            Value::Array(items) => {
                for child in items {
                    push_container_child(&mut stack, child, depth)?;
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }
    Ok(())
}

fn push_container_child<'a>(
    stack: &mut Vec<(&'a Value, usize)>,
    child: &'a Value,
    parent_depth: usize,
) -> Result<(), LinuxFirewallSettingsError> {
    match child {
        Value::Object(_) | Value::Array(_) => {
            let next_depth = parent_depth.saturating_add(1);
            if next_depth > MAX_SETTINGS_JSON_DEPTH {
                return Err(LinuxFirewallSettingsError::DocumentExceedsMaximumDepth {
                    max_depth: MAX_SETTINGS_JSON_DEPTH,
                });
            }
            stack.push((child, next_depth));
            Ok(())
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => Ok(()),
    }
}

fn extract_backend(
    root_map: &Map<String, Value>,
) -> Result<LinuxFirewallBackend, LinuxFirewallSettingsError> {
    let field = LinuxFirewallSettingsField::Backend;
    let Some(value) = root_map.get(field.name()) else {
        return Ok(LinuxFirewallBackend::Nftables);
    };
    let Some(raw) = value.as_str() else {
        return Err(LinuxFirewallSettingsError::InvalidFieldType { field });
    };
    LinuxFirewallBackend::try_from_name(raw)
}

fn extract_chain_name(
    root_map: &Map<String, Value>,
) -> Result<LinuxFirewallChainName, LinuxFirewallSettingsError> {
    let field = LinuxFirewallSettingsField::ChainName;
    let raw = match root_map.get(field.name()) {
        None => DEFAULT_LINUX_CHAIN_NAME,
        Some(value) => match value.as_str() {
            Some(text) => text,
            None => return Err(LinuxFirewallSettingsError::InvalidFieldType { field }),
        },
    };
    LinuxFirewallChainName::try_new(LinuxFirewallChainNameConstructorParams {
        name: raw.to_owned(),
    })
}

fn extract_rule_label_prefix(
    root_map: &Map<String, Value>,
) -> Result<LinuxFirewallRulePrefix, LinuxFirewallSettingsError> {
    let field = LinuxFirewallSettingsField::RuleLabelPrefix;
    let raw = match root_map.get(field.name()) {
        None => DEFAULT_RULE_LABEL_PREFIX,
        Some(value) => match value.as_str() {
            Some(text) => text,
            None => return Err(LinuxFirewallSettingsError::InvalidFieldType { field }),
        },
    };
    LinuxFirewallRulePrefix::try_new(LinuxFirewallRulePrefixConstructorParams {
        prefix: raw.to_owned(),
    })
}

fn extract_port_envelope(
    root_map: &Map<String, Value>,
) -> Result<FirewallPortRange, LinuxFirewallSettingsError> {
    let field = LinuxFirewallSettingsField::AdmittedPortEnvelope;
    let Some(value) = root_map.get(field.name()) else {
        return FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
            start_port: DEFAULT_ENVELOPE_START_PORT,
            end_port: DEFAULT_ENVELOPE_END_PORT,
        })
        .map_err(LinuxFirewallSettingsError::FirewallDeclaration);
    };
    let Some(env_map) = value.as_object() else {
        return Err(LinuxFirewallSettingsError::InvalidFieldType { field });
    };
    if env_map.len() > MAX_SETTINGS_OBJECT_KEYS {
        return Err(LinuxFirewallSettingsError::TooManyObjectKeys {
            actual_keys: env_map.len(),
            max_keys: MAX_SETTINGS_OBJECT_KEYS,
        });
    }
    for key in env_map.keys() {
        let _ = LinuxFirewallPortEnvelopeField::try_from_name(key)?;
    }
    let start_port = extract_envelope_port(env_map, LinuxFirewallPortEnvelopeField::StartPort)?;
    let end_port = extract_envelope_port(env_map, LinuxFirewallPortEnvelopeField::EndPort)?;
    FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
        start_port,
        end_port,
    })
    .map_err(LinuxFirewallSettingsError::FirewallDeclaration)
}

fn extract_envelope_port(
    env_map: &Map<String, Value>,
    field: LinuxFirewallPortEnvelopeField,
) -> Result<u16, LinuxFirewallSettingsError> {
    let Some(value) = env_map.get(field.name()) else {
        return Err(LinuxFirewallSettingsError::MissingPortEnvelopeField { field });
    };
    let Some(raw) = value.as_u64() else {
        return Err(LinuxFirewallSettingsError::InvalidPortEnvelopeFieldType { field });
    };
    u16::try_from(raw).map_err(|_| LinuxFirewallSettingsError::PortOutOfU16Range { field })
}

fn extract_max_explicit_range_ports(
    root_map: &Map<String, Value>,
) -> Result<u16, LinuxFirewallSettingsError> {
    let field = LinuxFirewallSettingsField::MaxExplicitRangePorts;
    let Some(value) = root_map.get(field.name()) else {
        return Ok(DEFAULT_MAX_EXPLICIT_RANGE_PORTS);
    };
    let Some(raw) = value.as_u64() else {
        return Err(LinuxFirewallSettingsError::InvalidFieldType { field });
    };
    u16::try_from(raw).map_err(|_| LinuxFirewallSettingsError::IntegerOutOfU16Range { field })
}

fn extract_allow_privileged_ports(
    root_map: &Map<String, Value>,
) -> Result<bool, LinuxFirewallSettingsError> {
    let field = LinuxFirewallSettingsField::AllowPrivilegedPorts;
    let Some(value) = root_map.get(field.name()) else {
        return Ok(DEFAULT_ALLOW_PRIVILEGED_PORTS);
    };
    value
        .as_bool()
        .ok_or(LinuxFirewallSettingsError::InvalidFieldType { field })
}

fn extract_consent_policy(
    root_map: &Map<String, Value>,
) -> Result<FirewallConsentPolicy, LinuxFirewallSettingsError> {
    let field = LinuxFirewallSettingsField::ConsentPolicy;
    let Some(value) = root_map.get(field.name()) else {
        return Ok(DEFAULT_CONSENT_POLICY);
    };
    let Some(raw) = value.as_str() else {
        return Err(LinuxFirewallSettingsError::InvalidFieldType { field });
    };
    FirewallConsentPolicy::try_from_name(raw)
        .map_err(LinuxFirewallSettingsError::FirewallDeclaration)
}

fn extract_privilege_scope(
    root_map: &Map<String, Value>,
) -> Result<FirewallPrivilegeScope, LinuxFirewallSettingsError> {
    let field = LinuxFirewallSettingsField::PrivilegeScope;
    let Some(value) = root_map.get(field.name()) else {
        return Ok(DEFAULT_PRIVILEGE_SCOPE);
    };
    let Some(raw) = value.as_str() else {
        return Err(LinuxFirewallSettingsError::InvalidFieldType { field });
    };
    FirewallPrivilegeScope::try_from_name(raw)
        .map_err(LinuxFirewallSettingsError::FirewallDeclaration)
}

fn extract_port_mapping_policy(
    root_map: &Map<String, Value>,
) -> Result<FirewallPortMappingPolicy, LinuxFirewallSettingsError> {
    let field = LinuxFirewallSettingsField::PortMappingPolicy;
    let Some(value) = root_map.get(field.name()) else {
        return Ok(DEFAULT_PORT_MAPPING_POLICY);
    };
    let Some(raw) = value.as_str() else {
        return Err(LinuxFirewallSettingsError::InvalidFieldType { field });
    };
    FirewallPortMappingPolicy::try_from_name(raw)
        .map_err(LinuxFirewallSettingsError::FirewallDeclaration)
}

fn extract_call_deadline(
    root_map: &Map<String, Value>,
) -> Result<LinuxFirewallCallDeadline, LinuxFirewallSettingsError> {
    let field = LinuxFirewallSettingsField::CallDeadlineMillis;
    let millis = match root_map.get(field.name()) {
        None => DEFAULT_CALL_DEADLINE_MILLIS,
        Some(value) => match value.as_u64() {
            Some(raw) => raw,
            None => return Err(LinuxFirewallSettingsError::InvalidFieldType { field }),
        },
    };
    LinuxFirewallCallDeadline::try_new(LinuxFirewallCallDeadlineConstructorParams { millis })
}
