//! JSON and raw-byte untrusted settings admission narrowing for [`super`].

use std::collections::BTreeSet;

use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcDeclarationError, IpcOperationIdentifier,
    IpcPresenceConfirmationSurface, IpcPrincipalAuthMechanism,
};
use serde_json::{Map, Value};

use super::interface::{
    AdmitUnixSocketIpcSettingsBytesDeps, AdmitUnixSocketIpcSettingsBytesParams,
    AdmitUnixSocketIpcSettingsDeps, AdmitUnixSocketIpcSettingsParams,
    DEFAULT_CONTROL_AUTH_TOKEN_BYTES, DEFAULT_MAX_INBOUND_FRAME_BYTES,
    DEFAULT_MAX_INBOUND_QUEUE_DEPTH, DEFAULT_MAX_OUTBOUND_FRAME_BYTES,
    DEFAULT_PRESENCE_CONFIRMATION_TTL_MILLIS, DEFAULT_PRESENCE_NONCE_BYTES,
    DEFAULT_REQUEST_DEADLINE_MILLIS, DEFAULT_UNIX_SOCKET_CONCURRENT_CONNECTIONS,
    DEFAULT_UNIX_SOCKET_ENDPOINT_LABEL, DEFAULT_UNIX_SOCKET_PENDING_PRESENCE_NONCES,
    MAX_UNIX_SOCKET_SETTINGS_JSON_BYTES, UnixSocketIpcSettings,
    UnixSocketIpcSettingsConstructorParams, UnixSocketIpcSettingsError,
    UnixSocketIpcSettingsReturn, UnixSocketSettingsField, UnixSocketSettingsSchemaVersion,
    UnixSocketSettingsValueKind,
};

fn optional_string(
    map: &Map<String, Value>,
    field: UnixSocketSettingsField,
) -> Result<Option<&str>, UnixSocketIpcSettingsError> {
    match map.get(field.name()) {
        None => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.as_str())),
        Some(_) => Err(UnixSocketIpcSettingsError::InvalidFieldType {
            field,
            expected: UnixSocketSettingsValueKind::String,
        }),
    }
}

fn optional_u64(
    map: &Map<String, Value>,
    field: UnixSocketSettingsField,
) -> Result<Option<u64>, UnixSocketIpcSettingsError> {
    match map.get(field.name()) {
        None => Ok(None),
        Some(Value::Number(num)) => num
            .as_u64()
            .map(Some)
            .ok_or(UnixSocketIpcSettingsError::IntegerOutOfTypeRange { field }),
        Some(_) => Err(UnixSocketIpcSettingsError::InvalidFieldType {
            field,
            expected: UnixSocketSettingsValueKind::UnsignedInteger,
        }),
    }
}

fn optional_u32(
    map: &Map<String, Value>,
    field: UnixSocketSettingsField,
) -> Result<Option<u32>, UnixSocketIpcSettingsError> {
    let Some(raw) = optional_u64(map, field)? else {
        return Ok(None);
    };
    u32::try_from(raw)
        .map(Some)
        .map_err(|_| UnixSocketIpcSettingsError::IntegerOutOfTypeRange { field })
}

fn optional_u16(
    map: &Map<String, Value>,
    field: UnixSocketSettingsField,
) -> Result<Option<u16>, UnixSocketIpcSettingsError> {
    let Some(raw) = optional_u64(map, field)? else {
        return Ok(None);
    };
    u16::try_from(raw)
        .map(Some)
        .map_err(|_| UnixSocketIpcSettingsError::IntegerOutOfTypeRange { field })
}

fn optional_usize(
    map: &Map<String, Value>,
    field: UnixSocketSettingsField,
) -> Result<Option<usize>, UnixSocketIpcSettingsError> {
    let Some(raw) = optional_u64(map, field)? else {
        return Ok(None);
    };
    usize::try_from(raw)
        .map(Some)
        .map_err(|_| UnixSocketIpcSettingsError::IntegerOutOfTypeRange { field })
}

fn optional_closed_set<T, F>(
    map: &Map<String, Value>,
    field: UnixSocketSettingsField,
    parse: F,
) -> Result<Option<BTreeSet<T>>, UnixSocketIpcSettingsError>
where
    T: Ord,
    F: Fn(&str) -> Result<T, IpcDeclarationError>,
{
    let Some(raw) = map.get(field.name()) else {
        return Ok(None);
    };
    let Some(items) = raw.as_array() else {
        return Err(UnixSocketIpcSettingsError::InvalidFieldType {
            field,
            expected: UnixSocketSettingsValueKind::StringArray,
        });
    };
    let mut set = BTreeSet::new();
    for item in items {
        let Some(text) = item.as_str() else {
            return Err(UnixSocketIpcSettingsError::InvalidFieldType {
                field,
                expected: UnixSocketSettingsValueKind::StringArray,
            });
        };
        let parsed = parse(text).map_err(UnixSocketIpcSettingsError::Declaration)?;
        if !set.insert(parsed) {
            return Err(UnixSocketIpcSettingsError::DuplicateListEntry { field });
        }
    }
    Ok(Some(set))
}

/// Narrows an untrusted [`serde_json::Value`] configuration document into validated [`UnixSocketIpcSettings`].
pub fn admit_unix_socket_ipc_settings(
    deps: &AdmitUnixSocketIpcSettingsDeps,
    params: AdmitUnixSocketIpcSettingsParams,
    payload: &Value,
) -> UnixSocketIpcSettingsReturn {
    let AdmitUnixSocketIpcSettingsDeps {} = *deps;
    let AdmitUnixSocketIpcSettingsParams {} = params;

    let Some(map) = payload.as_object() else {
        return Err(UnixSocketIpcSettingsError::RootMustBeJsonObject);
    };

    for key in map.keys() {
        let _ = UnixSocketSettingsField::try_from_name(key)?;
    }

    let schema_str = optional_string(map, UnixSocketSettingsField::SchemaVersion)?.ok_or(
        UnixSocketIpcSettingsError::MissingRequiredField {
            field: UnixSocketSettingsField::SchemaVersion,
        },
    )?;
    let schema_version = UnixSocketSettingsSchemaVersion::try_from_name(schema_str)?;

    let endpoint_label = optional_string(map, UnixSocketSettingsField::EndpointLabel)?
        .unwrap_or(DEFAULT_UNIX_SOCKET_ENDPOINT_LABEL)
        .to_owned();
    let max_inbound_frame_bytes = optional_u32(map, UnixSocketSettingsField::MaxInboundFrameBytes)?
        .unwrap_or(DEFAULT_MAX_INBOUND_FRAME_BYTES);
    let max_outbound_frame_bytes =
        optional_u32(map, UnixSocketSettingsField::MaxOutboundFrameBytes)?
            .unwrap_or(DEFAULT_MAX_OUTBOUND_FRAME_BYTES);
    let max_inbound_queue_depth = optional_u16(map, UnixSocketSettingsField::MaxInboundQueueDepth)?
        .unwrap_or(DEFAULT_MAX_INBOUND_QUEUE_DEPTH);

    let max_caller_authority_tier =
        match optional_string(map, UnixSocketSettingsField::MaxCallerAuthorityTier)? {
            Some(text) => IpcCallerAuthorityTier::try_from_name(text)
                .map_err(UnixSocketIpcSettingsError::Declaration)?,
            None => IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
        };

    let control_auth_mechanism =
        match optional_string(map, UnixSocketSettingsField::ControlAuthMechanism)? {
            Some(text) => IpcPrincipalAuthMechanism::try_from_name(text)
                .map_err(UnixSocketIpcSettingsError::Declaration)?,
            None => match max_caller_authority_tier {
                IpcCallerAuthorityTier::AnyLocalCaller => {
                    IpcPrincipalAuthMechanism::UnauthenticatedLocal
                }
                IpcCallerAuthorityTier::ControlPrincipal
                | IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence => {
                    IpcPrincipalAuthMechanism::OsPeerCredentials
                }
            },
        };

    let control_auth_token_bytes =
        match optional_usize(map, UnixSocketSettingsField::ControlAuthTokenBytes)? {
            Some(bytes) => Some(bytes),
            None if control_auth_mechanism.requires_secret_token() => {
                Some(DEFAULT_CONTROL_AUTH_TOKEN_BYTES)
            }
            None => None,
        };

    let allowed_operations = optional_closed_set(
        map,
        UnixSocketSettingsField::AllowedOperations,
        IpcOperationIdentifier::try_from_name,
    )?
    .unwrap_or_else(|| {
        IpcOperationIdentifier::ALL
            .into_iter()
            .filter(|op| {
                max_caller_authority_tier.satisfies_required_tier(op.required_authority_tier())
            })
            .collect()
    });

    let escalation =
        max_caller_authority_tier == IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence;

    let required_presence_surfaces = optional_closed_set(
        map,
        UnixSocketSettingsField::RequiredPresenceSurfaces,
        IpcPresenceConfirmationSurface::try_from_name,
    )?
    .unwrap_or_else(|| {
        if escalation {
            IpcPresenceConfirmationSurface::ALL.into_iter().collect()
        } else {
            BTreeSet::new()
        }
    });

    let presence_nonce_bytes =
        match optional_usize(map, UnixSocketSettingsField::PresenceNonceBytes)? {
            Some(bytes) => Some(bytes),
            None if escalation => Some(DEFAULT_PRESENCE_NONCE_BYTES),
            None => None,
        };

    let presence_ttl_millis = match optional_u64(map, UnixSocketSettingsField::PresenceTtlMillis)? {
        Some(millis) => Some(millis),
        None if escalation => Some(DEFAULT_PRESENCE_CONFIRMATION_TTL_MILLIS),
        None => None,
    };

    let max_pending_presence_nonces =
        match optional_u16(map, UnixSocketSettingsField::MaxPendingPresenceNonces)? {
            Some(count) => Some(count),
            None if escalation => Some(DEFAULT_UNIX_SOCKET_PENDING_PRESENCE_NONCES),
            None => None,
        };

    let request_deadline_millis =
        optional_u64(map, UnixSocketSettingsField::RequestDeadlineMillis)?
            .unwrap_or(DEFAULT_REQUEST_DEADLINE_MILLIS);
    let max_concurrent_connections =
        optional_u16(map, UnixSocketSettingsField::MaxConcurrentConnections)?
            .unwrap_or(DEFAULT_UNIX_SOCKET_CONCURRENT_CONNECTIONS);

    UnixSocketIpcSettings::try_new(UnixSocketIpcSettingsConstructorParams {
        schema_version,
        endpoint_label,
        max_inbound_frame_bytes,
        max_outbound_frame_bytes,
        max_inbound_queue_depth,
        max_caller_authority_tier,
        control_auth_mechanism,
        control_auth_token_bytes,
        allowed_operations,
        required_presence_surfaces,
        presence_nonce_bytes,
        presence_ttl_millis,
        max_pending_presence_nonces,
        request_deadline_millis,
        max_concurrent_connections,
    })
}

/// Enforces the `16 KiB` pre-parse byte ceiling, parses untrusted UTF-8 JSON bytes, and delegates to [`admit_unix_socket_ipc_settings`].
pub fn admit_unix_socket_ipc_settings_bytes(
    deps: &AdmitUnixSocketIpcSettingsBytesDeps,
    params: AdmitUnixSocketIpcSettingsBytesParams,
    payload: &[u8],
) -> UnixSocketIpcSettingsReturn {
    let AdmitUnixSocketIpcSettingsBytesDeps {} = *deps;
    let AdmitUnixSocketIpcSettingsBytesParams {} = params;

    if payload.is_empty() {
        return Err(UnixSocketIpcSettingsError::EmptySettingsDocument);
    }
    if payload.len() > MAX_UNIX_SOCKET_SETTINGS_JSON_BYTES {
        return Err(UnixSocketIpcSettingsError::SettingsDocumentExceedsMaximum {
            actual_bytes: payload.len(),
            max_bytes: MAX_UNIX_SOCKET_SETTINGS_JSON_BYTES,
        });
    }

    let value = serde_json::from_slice::<Value>(payload)
        .map_err(|_| UnixSocketIpcSettingsError::MalformedJsonDocument)?;

    admit_unix_socket_ipc_settings(
        &AdmitUnixSocketIpcSettingsDeps {},
        AdmitUnixSocketIpcSettingsParams {},
        &value,
    )
}
