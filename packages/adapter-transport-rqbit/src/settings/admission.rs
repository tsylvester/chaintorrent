//! Untrusted raw JSON byte buffer and `serde_json::Value` pre-admission structural ceiling
//! checks, holder-scope capability narrowing, and operational field admission for [`super`].

use std::collections::BTreeSet;

use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmLocatorKind};
use serde_json::{Map, Value};
use transport_port::declaration::{
    AdmittedTransportHolderScopeParams, TransportDialingOperationKind,
    TransportHolderOperationScope, TransportHolderScope, TransportHolderScopeConstructorParams,
    TransportObjectKind, TransportOperationKind, TransportPeerDialPolicy,
};

use super::interface::{
    AdmitRqbitTransportSettingsReturn, DEFAULT_CALL_DEADLINE_MILLIS,
    DEFAULT_ENABLE_UPNP_PORT_MAPPING, DEFAULT_PEER_CONNECTIONS_PER_OBJECT,
    DEFAULT_PEER_ENCRYPTION_POLICY, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF_CEILING_MILLIS,
    DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS, DEFAULT_SETTINGS_SCHEMA_VERSION,
    DEFAULT_TOTAL_PEER_CONNECTIONS, InternalBoolReturn, InternalHolderScopeReturn,
    InternalListenPortReturn, InternalU8Return, InternalU16Return, InternalU64Return,
    InternalUnitReturn, ListenInterfaceScope, ListenPortPolicy, MAX_FIXED_LISTEN_PORT,
    MAX_PEER_CONNECTIONS_PER_OBJECT, MAX_RETRY_ATTEMPTS, MAX_SETTINGS_JSON_ARRAY_LEN,
    MAX_SETTINGS_JSON_DEPTH, MAX_SETTINGS_JSON_NODE_COUNT, MAX_SETTINGS_JSON_STRING_BYTES,
    MAX_SETTINGS_RAW_JSON_BYTES, MAX_TOTAL_PEER_CONNECTIONS, MIN_FIXED_LISTEN_PORT,
    MIN_PEER_CONNECTIONS_PER_OBJECT, MIN_RETRY_ATTEMPTS, MIN_TOTAL_PEER_CONNECTIONS,
    PeerEncryptionPolicy, RqbitSettingField, RqbitSettingsSchemaVersion, RqbitTransportSettings,
    RqbitTransportSettingsConstructorParams, RqbitTransportSettingsError,
};

fn default_holder_scope() -> TransportHolderScope {
    let mut additional_operations = BTreeSet::new();
    additional_operations.insert(TransportOperationKind::TranslateRootToLocator);
    additional_operations.insert(TransportOperationKind::StageVerifiedObjectForSeeding);
    let mut additional_object_kinds = BTreeSet::new();
    additional_object_kinds.insert(TransportObjectKind::HeaderSidecar);
    additional_object_kinds.insert(TransportObjectKind::RootScopedCiphertext);
    TransportHolderScope::from_admitted(AdmittedTransportHolderScopeParams {
        operation_scope: TransportHolderOperationScope::Dialing {
            first_dialing_operation: TransportDialingOperationKind::AcquireVerifiedPieces,
            additional_operations,
            first_peer_dial_policy: TransportPeerDialPolicy::GlobalUnicastAdmitted,
            additional_peer_dial_policies: BTreeSet::new(),
        },
        first_object_kind: TransportObjectKind::DeploymentCiphertext,
        additional_object_kinds,
        first_locator_kind: SwarmLocatorKind::BitTorrentV1,
        additional_locator_kinds: BTreeSet::new(),
    })
}

fn compute_syntax_byte_offset(raw_json: &[u8], line: usize, column: usize) -> usize {
    let mut current_line = 1_usize;
    let mut line_start = 0_usize;
    for (index, &byte) in raw_json.iter().enumerate() {
        if current_line >= line {
            break;
        }
        if byte == b'\n' {
            current_line = current_line.saturating_add(1);
            line_start = index.saturating_add(1);
        }
    }
    line_start.saturating_add(column).min(raw_json.len())
}

fn validate_json_structure(document: &Value) -> InternalUnitReturn {
    let mut stack = vec![(document, 0_usize)];
    let mut visited_nodes = 0_usize;

    while let Some((value, container_depth)) = stack.pop() {
        visited_nodes = visited_nodes
            .checked_add(1)
            .ok_or(RqbitTransportSettingsError::CheckedArithmeticOverflow)?;
        if visited_nodes > MAX_SETTINGS_JSON_NODE_COUNT {
            return Err(RqbitTransportSettingsError::JsonNodeCountExceedsMaximum {
                max_nodes: MAX_SETTINGS_JSON_NODE_COUNT,
            });
        }
        match value {
            Value::Object(map) => {
                let next_depth = container_depth
                    .checked_add(1)
                    .ok_or(RqbitTransportSettingsError::CheckedArithmeticOverflow)?;
                if next_depth > MAX_SETTINGS_JSON_DEPTH {
                    return Err(RqbitTransportSettingsError::JsonDepthExceedsMaximum {
                        max_depth: MAX_SETTINGS_JSON_DEPTH,
                    });
                }
                for (key, child) in map {
                    if key.len() > MAX_SETTINGS_JSON_STRING_BYTES {
                        return Err(RqbitTransportSettingsError::JsonStringExceedsMaximum {
                            actual_bytes: key.len(),
                            max_bytes: MAX_SETTINGS_JSON_STRING_BYTES,
                        });
                    }
                    stack.push((child, next_depth));
                }
            }
            Value::Array(items) => {
                let next_depth = container_depth
                    .checked_add(1)
                    .ok_or(RqbitTransportSettingsError::CheckedArithmeticOverflow)?;
                if next_depth > MAX_SETTINGS_JSON_DEPTH {
                    return Err(RqbitTransportSettingsError::JsonDepthExceedsMaximum {
                        max_depth: MAX_SETTINGS_JSON_DEPTH,
                    });
                }
                if items.len() > MAX_SETTINGS_JSON_ARRAY_LEN {
                    return Err(RqbitTransportSettingsError::JsonArrayExceedsMaximum {
                        actual_len: items.len(),
                        max_len: MAX_SETTINGS_JSON_ARRAY_LEN,
                    });
                }
                for item in items {
                    stack.push((item, next_depth));
                }
            }
            Value::String(text) => {
                if text.len() > MAX_SETTINGS_JSON_STRING_BYTES {
                    return Err(RqbitTransportSettingsError::JsonStringExceedsMaximum {
                        actual_bytes: text.len(),
                        max_bytes: MAX_SETTINGS_JSON_STRING_BYTES,
                    });
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }
    Ok(())
}

fn is_root_setting_field(field: RqbitSettingField) -> bool {
    match field {
        RqbitSettingField::SchemaVersion
        | RqbitSettingField::HolderScope
        | RqbitSettingField::ListenInterface
        | RqbitSettingField::ListenPort
        | RqbitSettingField::EnableUpnpPortMapping
        | RqbitSettingField::MaxPeerConnectionsPerObject
        | RqbitSettingField::MaxTotalPeerConnections
        | RqbitSettingField::PeerEncryptionPolicy
        | RqbitSettingField::CallDeadlineMillis
        | RqbitSettingField::RetryInitialBackoffMillis
        | RqbitSettingField::RetryBackoffCeilingMillis
        | RqbitSettingField::MaxRetryAttempts => true,
        RqbitSettingField::AllowedOperations
        | RqbitSettingField::AllowedObjectKinds
        | RqbitSettingField::AllowedLocatorKinds
        | RqbitSettingField::AllowedPeerDialPolicies => false,
    }
}

fn parse_capability_set<T: Ord>(
    scope_map: &Map<String, Value>,
    field: RqbitSettingField,
    admit_item: impl Fn(&str) -> Result<T, RqbitTransportSettingsError>,
) -> Result<BTreeSet<T>, RqbitTransportSettingsError> {
    let Some(raw_value) = scope_map.get(field.name()) else {
        return Ok(BTreeSet::new());
    };
    let Some(items) = raw_value.as_array() else {
        return Err(RqbitTransportSettingsError::InvalidFieldType { field });
    };
    let mut set = BTreeSet::new();
    for item in items {
        let Some(spelling) = item.as_str() else {
            return Err(RqbitTransportSettingsError::InvalidFieldType { field });
        };
        let parsed = admit_item(spelling)?;
        if !set.insert(parsed) {
            return Err(RqbitTransportSettingsError::DuplicateCapabilityEntry { field });
        }
    }
    Ok(set)
}

fn parse_holder_scope(value: &Value) -> InternalHolderScopeReturn {
    let Some(scope_map) = value.as_object() else {
        return Err(RqbitTransportSettingsError::ExpectedJsonObject {
            field: Some(RqbitSettingField::HolderScope),
        });
    };
    for key in scope_map.keys() {
        let valid_key = RqbitSettingField::try_from_name(key)
            .map(|field| !is_root_setting_field(field))
            .unwrap_or(false);
        if !valid_key {
            return Err(RqbitTransportSettingsError::UnknownSettingKey {
                parent_field: Some(RqbitSettingField::HolderScope),
                key_byte_length: key.len(),
            });
        }
    }
    let allowed_operations =
        parse_capability_set(scope_map, RqbitSettingField::AllowedOperations, |s| {
            TransportOperationKind::try_from_name(s)
                .map_err(RqbitTransportSettingsError::TransportDeclaration)
        })?;
    let allowed_object_kinds =
        parse_capability_set(scope_map, RqbitSettingField::AllowedObjectKinds, |s| {
            TransportObjectKind::try_from_name(s)
                .map_err(RqbitTransportSettingsError::TransportDeclaration)
        })?;
    let allowed_locator_kinds =
        parse_capability_set(scope_map, RqbitSettingField::AllowedLocatorKinds, |s| {
            SwarmLocatorKind::try_from_name(s).map_err(RqbitTransportSettingsError::SwarmLocators)
        })?;
    let allowed_peer_dial_policies: BTreeSet<CandidatePeerPolicy> =
        parse_capability_set(scope_map, RqbitSettingField::AllowedPeerDialPolicies, |s| {
            TransportPeerDialPolicy::try_from_name(s)
                .map(TransportPeerDialPolicy::into_candidate_peer_policy)
                .map_err(RqbitTransportSettingsError::TransportDeclaration)
        })?;

    TransportHolderScope::try_new(TransportHolderScopeConstructorParams {
        allowed_operations,
        allowed_object_kinds,
        allowed_locator_kinds,
        allowed_peer_dial_policies,
    })
    .map_err(RqbitTransportSettingsError::TransportDeclaration)
}

fn parse_optional_bool(
    root: &Map<String, Value>,
    field: RqbitSettingField,
    default_value: bool,
) -> InternalBoolReturn {
    match root.get(field.name()) {
        None => Ok(default_value),
        Some(Value::Bool(flag)) => Ok(*flag),
        Some(
            Value::Null | Value::Number(_) | Value::String(_) | Value::Array(_) | Value::Object(_),
        ) => Err(RqbitTransportSettingsError::InvalidFieldType { field }),
    }
}

fn parse_optional_u64(
    root: &Map<String, Value>,
    field: RqbitSettingField,
    default_value: u64,
) -> InternalU64Return {
    match root.get(field.name()) {
        None => Ok(default_value),
        Some(value) => value
            .as_u64()
            .ok_or(RqbitTransportSettingsError::InvalidFieldType { field }),
    }
}

fn parse_optional_u16(
    root: &Map<String, Value>,
    field: RqbitSettingField,
    default_value: u16,
    overflow_error: impl FnOnce(u64) -> RqbitTransportSettingsError,
) -> InternalU16Return {
    match root.get(field.name()) {
        None => Ok(default_value),
        Some(value) => {
            let raw = value
                .as_u64()
                .ok_or(RqbitTransportSettingsError::InvalidFieldType { field })?;
            u16::try_from(raw).map_err(|_| overflow_error(raw))
        }
    }
}

fn parse_optional_u8(
    root: &Map<String, Value>,
    field: RqbitSettingField,
    default_value: u8,
    overflow_error: impl FnOnce(u64) -> RqbitTransportSettingsError,
) -> InternalU8Return {
    match root.get(field.name()) {
        None => Ok(default_value),
        Some(value) => {
            let raw = value
                .as_u64()
                .ok_or(RqbitTransportSettingsError::InvalidFieldType { field })?;
            u8::try_from(raw).map_err(|_| overflow_error(raw))
        }
    }
}

fn parse_listen_port(root: &Map<String, Value>) -> InternalListenPortReturn {
    match root.get(RqbitSettingField::ListenPort.name()) {
        None | Some(Value::Null) => Ok(ListenPortPolicy::RandomEphemeral),
        Some(value) => {
            let raw = value
                .as_u64()
                .ok_or(RqbitTransportSettingsError::InvalidFieldType {
                    field: RqbitSettingField::ListenPort,
                })?;
            let port = u16::try_from(raw).map_err(|_| {
                RqbitTransportSettingsError::FixedListenPortOutOfRange {
                    actual_port: raw,
                    min_port: MIN_FIXED_LISTEN_PORT,
                    max_port: MAX_FIXED_LISTEN_PORT,
                }
            })?;
            Ok(ListenPortPolicy::FixedPort { port })
        }
    }
}

/// Admits an untrusted raw UTF-8 JSON byte buffer into [`RqbitTransportSettings`] under pre-parse size ceilings.
pub fn admit_rqbit_transport_settings_json_bytes(
    raw_json: &[u8],
) -> AdmitRqbitTransportSettingsReturn {
    if raw_json.len() > MAX_SETTINGS_RAW_JSON_BYTES {
        return Err(RqbitTransportSettingsError::RawJsonExceedsMaximum {
            actual_bytes: raw_json.len(),
            max_bytes: MAX_SETTINGS_RAW_JSON_BYTES,
        });
    }
    let document = serde_json::from_slice::<Value>(raw_json).map_err(|error| {
        RqbitTransportSettingsError::InvalidJsonSyntax {
            byte_offset: compute_syntax_byte_offset(raw_json, error.line(), error.column()),
        }
    })?;
    admit_rqbit_transport_settings(&document)
}

/// Admits an untrusted `serde_json::Value` document into [`RqbitTransportSettings`] under pre-admission structural ceilings.
pub fn admit_rqbit_transport_settings(document: &Value) -> AdmitRqbitTransportSettingsReturn {
    validate_json_structure(document)?;
    let Some(root) = document.as_object() else {
        return Err(RqbitTransportSettingsError::ExpectedJsonObject { field: None });
    };
    for key in root.keys() {
        let valid_key = RqbitSettingField::try_from_name(key)
            .map(is_root_setting_field)
            .unwrap_or(false);
        if !valid_key {
            return Err(RqbitTransportSettingsError::UnknownSettingKey {
                parent_field: None,
                key_byte_length: key.len(),
            });
        }
    }

    let schema_version = match root.get(RqbitSettingField::SchemaVersion.name()) {
        None => DEFAULT_SETTINGS_SCHEMA_VERSION,
        Some(value) => {
            let Some(raw) = value.as_str() else {
                return Err(RqbitTransportSettingsError::InvalidFieldType {
                    field: RqbitSettingField::SchemaVersion,
                });
            };
            RqbitSettingsSchemaVersion::try_from_name(raw).map_err(|_| {
                RqbitTransportSettingsError::UnsupportedSchemaVersion {
                    version: raw.to_owned(),
                }
            })?
        }
    };
    let holder_scope = match root.get(RqbitSettingField::HolderScope.name()) {
        None => default_holder_scope(),
        Some(value) => parse_holder_scope(value)?,
    };
    let listen_interface = match root.get(RqbitSettingField::ListenInterface.name()) {
        None => ListenInterfaceScope::AllInterfaces,
        Some(value) => {
            let Some(raw) = value.as_str() else {
                return Err(RqbitTransportSettingsError::InvalidFieldType {
                    field: RqbitSettingField::ListenInterface,
                });
            };
            ListenInterfaceScope::try_from_name(raw)?
        }
    };
    let listen_port = parse_listen_port(root)?;
    let enable_upnp_port_mapping = parse_optional_bool(
        root,
        RqbitSettingField::EnableUpnpPortMapping,
        DEFAULT_ENABLE_UPNP_PORT_MAPPING,
    )?;
    let max_peer_connections_per_object = parse_optional_u16(
        root,
        RqbitSettingField::MaxPeerConnectionsPerObject,
        DEFAULT_PEER_CONNECTIONS_PER_OBJECT,
        |actual| RqbitTransportSettingsError::PeerConnectionsPerObjectOutOfRange {
            actual,
            min: MIN_PEER_CONNECTIONS_PER_OBJECT,
            max: MAX_PEER_CONNECTIONS_PER_OBJECT,
        },
    )?;
    let max_total_peer_connections = parse_optional_u16(
        root,
        RqbitSettingField::MaxTotalPeerConnections,
        DEFAULT_TOTAL_PEER_CONNECTIONS,
        |actual| RqbitTransportSettingsError::TotalPeerConnectionsOutOfRange {
            actual,
            min: MIN_TOTAL_PEER_CONNECTIONS,
            max: MAX_TOTAL_PEER_CONNECTIONS,
        },
    )?;
    let peer_encryption_policy = match root.get(RqbitSettingField::PeerEncryptionPolicy.name()) {
        None => DEFAULT_PEER_ENCRYPTION_POLICY,
        Some(value) => {
            let Some(raw) = value.as_str() else {
                return Err(RqbitTransportSettingsError::InvalidFieldType {
                    field: RqbitSettingField::PeerEncryptionPolicy,
                });
            };
            PeerEncryptionPolicy::try_from_name(raw)?
        }
    };
    let call_deadline_millis = parse_optional_u64(
        root,
        RqbitSettingField::CallDeadlineMillis,
        DEFAULT_CALL_DEADLINE_MILLIS,
    )?;
    let retry_initial_backoff_millis = parse_optional_u64(
        root,
        RqbitSettingField::RetryInitialBackoffMillis,
        DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS,
    )?;
    let retry_backoff_ceiling_millis = parse_optional_u64(
        root,
        RqbitSettingField::RetryBackoffCeilingMillis,
        DEFAULT_RETRY_BACKOFF_CEILING_MILLIS,
    )?;
    let max_retry_attempts = parse_optional_u8(
        root,
        RqbitSettingField::MaxRetryAttempts,
        DEFAULT_RETRY_ATTEMPTS,
        |actual| RqbitTransportSettingsError::RetryAttemptsOutOfRange {
            actual,
            min: MIN_RETRY_ATTEMPTS,
            max: MAX_RETRY_ATTEMPTS,
        },
    )?;

    RqbitTransportSettings::try_new(RqbitTransportSettingsConstructorParams {
        schema_version,
        holder_scope,
        listen_interface,
        listen_port,
        enable_upnp_port_mapping,
        max_peer_connections_per_object,
        max_total_peer_connections,
        peer_encryption_policy,
        call_deadline_millis,
        retry_initial_backoff_millis,
        retry_backoff_ceiling_millis,
        max_retry_attempts,
    })
}
