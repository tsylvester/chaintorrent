//! [`super::NamedPipeIpcSettings::try_new`], read-only accessors, and untrusted JSON/byte admission functions for [`super`].

use std::collections::BTreeSet;

use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcEndpointLabel, IpcEndpointLabelConstructorParams,
    IpcFrameBoundFormDescriptor, IpcIdentifier, IpcOperationIdentifier, IpcPlanParameters,
    IpcPlanParametersConstructorParams, IpcPresenceConfirmationSurface, IpcPrincipalAuthMechanism,
    MAX_CONTROL_AUTH_TOKEN_BYTES, MAX_PRESENCE_NONCE_BYTES, MIN_CONTROL_AUTH_TOKEN_BYTES,
    MIN_PRESENCE_NONCE_BYTES,
};

use super::interface::{
    AdmitNamedPipeIpcSettingsBytesDeps, AdmitNamedPipeIpcSettingsBytesParams,
    AdmitNamedPipeIpcSettingsDeps, AdmitNamedPipeIpcSettingsParams,
    DEFAULT_CONTROL_AUTH_TOKEN_BYTES, DEFAULT_MAX_INBOUND_FRAME_BYTES,
    DEFAULT_MAX_INBOUND_QUEUE_DEPTH, DEFAULT_MAX_OUTBOUND_FRAME_BYTES,
    DEFAULT_NAMED_PIPE_CONCURRENT_CONNECTIONS, DEFAULT_NAMED_PIPE_ENDPOINT_LABEL,
    DEFAULT_NAMED_PIPE_PENDING_PRESENCE_NONCES, DEFAULT_PRESENCE_CONFIRMATION_TTL_MILLIS,
    DEFAULT_PRESENCE_NONCE_BYTES, DEFAULT_REQUEST_DEADLINE_MILLIS,
    MAX_NAMED_PIPE_CONCURRENT_CONNECTIONS, MAX_NAMED_PIPE_PENDING_PRESENCE_NONCES,
    MAX_NAMED_PIPE_SETTINGS_JSON_BYTES, MIN_NAMED_PIPE_CONCURRENT_CONNECTIONS,
    MIN_NAMED_PIPE_PENDING_PRESENCE_NONCES, NAMED_PIPE_FIRST_INSTANCE_EXCLUSIVE,
    NAMED_PIPE_IPC_MEMBER_IDENTIFIER, NAMED_PIPE_OWNER_ONLY_SDDL, NAMED_PIPE_PATH_PREFIX,
    NAMED_PIPE_REJECT_REMOTE_CLIENTS, NamedPipeIpcSettings, NamedPipeIpcSettingsConstructorParams,
    NamedPipeIpcSettingsError, NamedPipeIpcSettingsReturn, NamedPipeSettingsField,
    NamedPipeSettingsSchemaVersion, NamedPipeSettingsValueKind,
};

impl NamedPipeIpcSettings {
    /// Validates adapter-owned authority/token/presence/connection bounds and delegates endpoint and plan-parameter validation to [`ipc_port::declaration`].
    pub fn try_new(params: NamedPipeIpcSettingsConstructorParams) -> NamedPipeIpcSettingsReturn {
        if !params
            .control_auth_mechanism
            .admits_authority_tier(params.max_caller_authority_tier)
        {
            return Err(
                NamedPipeIpcSettingsError::AuthMechanismRefusesAuthorityTier {
                    mechanism: params.control_auth_mechanism,
                    tier: params.max_caller_authority_tier,
                },
            );
        }

        if params.control_auth_mechanism.requires_secret_token() {
            let Some(token_bytes) = params.control_auth_token_bytes else {
                return Err(NamedPipeIpcSettingsError::MissingControlAuthTokenLengthForTokenFile);
            };
            if !(MIN_CONTROL_AUTH_TOKEN_BYTES..=MAX_CONTROL_AUTH_TOKEN_BYTES).contains(&token_bytes)
            {
                return Err(
                    NamedPipeIpcSettingsError::ControlAuthTokenLengthOutOfRange {
                        declared_bytes: token_bytes,
                        min_bytes: MIN_CONTROL_AUTH_TOKEN_BYTES,
                        max_bytes: MAX_CONTROL_AUTH_TOKEN_BYTES,
                    },
                );
            }
        } else if params.control_auth_token_bytes.is_some() {
            return Err(
                NamedPipeIpcSettingsError::UnexpectedControlAuthTokenLengthForMechanism {
                    mechanism: params.control_auth_mechanism,
                },
            );
        }

        match params.max_caller_authority_tier {
            IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence => {
                let Some(nonce_bytes) = params.presence_nonce_bytes else {
                    return Err(NamedPipeIpcSettingsError::MissingPresenceNonceLengthForEscalation);
                };
                if !(MIN_PRESENCE_NONCE_BYTES..=MAX_PRESENCE_NONCE_BYTES).contains(&nonce_bytes) {
                    return Err(NamedPipeIpcSettingsError::PresenceNonceLengthOutOfRange {
                        declared_bytes: nonce_bytes,
                        min_bytes: MIN_PRESENCE_NONCE_BYTES,
                        max_bytes: MAX_PRESENCE_NONCE_BYTES,
                    });
                }
                let Some(pending_count) = params.max_pending_presence_nonces else {
                    return Err(
                        NamedPipeIpcSettingsError::MissingPendingPresenceNoncesForEscalation,
                    );
                };
                if !(MIN_NAMED_PIPE_PENDING_PRESENCE_NONCES
                    ..=MAX_NAMED_PIPE_PENDING_PRESENCE_NONCES)
                    .contains(&pending_count)
                {
                    return Err(NamedPipeIpcSettingsError::PendingPresenceNoncesOutOfRange {
                        count: pending_count,
                        min_count: MIN_NAMED_PIPE_PENDING_PRESENCE_NONCES,
                        max_count: MAX_NAMED_PIPE_PENDING_PRESENCE_NONCES,
                    });
                }
            }
            IpcCallerAuthorityTier::AnyLocalCaller | IpcCallerAuthorityTier::ControlPrincipal => {
                if params.presence_nonce_bytes.is_some() {
                    return Err(
                        NamedPipeIpcSettingsError::UnexpectedPresenceNonceLengthWithoutEscalation,
                    );
                }
                if params.max_pending_presence_nonces.is_some() {
                    return Err(
                        NamedPipeIpcSettingsError::UnexpectedPendingPresenceNoncesWithoutEscalation,
                    );
                }
            }
        }

        if !(MIN_NAMED_PIPE_CONCURRENT_CONNECTIONS..=MAX_NAMED_PIPE_CONCURRENT_CONNECTIONS)
            .contains(&params.max_concurrent_connections)
        {
            return Err(NamedPipeIpcSettingsError::ConcurrentConnectionsOutOfRange {
                count: params.max_concurrent_connections,
                min_count: MIN_NAMED_PIPE_CONCURRENT_CONNECTIONS,
                max_count: MAX_NAMED_PIPE_CONCURRENT_CONNECTIONS,
            });
        }

        let endpoint_label = IpcEndpointLabel::try_new(IpcEndpointLabelConstructorParams {
            label: params.endpoint_label,
        })
        .map_err(NamedPipeIpcSettingsError::Declaration)?;

        let frame_bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
            max_inbound_frame_bytes: params.max_inbound_frame_bytes,
            max_outbound_frame_bytes: params.max_outbound_frame_bytes,
            max_inbound_queue_depth: params.max_inbound_queue_depth,
        };

        let plan_parameters = IpcPlanParameters::try_new(IpcPlanParametersConstructorParams {
            endpoint_label,
            frame_bound,
            allowed_operations: params.allowed_operations,
            max_caller_authority_tier: params.max_caller_authority_tier,
            required_presence_surfaces: params.required_presence_surfaces,
            presence_ttl_millis: params.presence_ttl_millis,
            request_deadline_millis: params.request_deadline_millis,
        })
        .map_err(NamedPipeIpcSettingsError::Declaration)?;

        Ok(Self {
            schema_version: params.schema_version,
            plan_parameters,
            control_auth_mechanism: params.control_auth_mechanism,
            control_auth_token_bytes: params.control_auth_token_bytes,
            presence_nonce_bytes: params.presence_nonce_bytes,
            max_pending_presence_nonces: params.max_pending_presence_nonces,
            max_concurrent_connections: params.max_concurrent_connections,
        })
    }

    /// Returns the fixed `ipc-port` family member identifier (`IpcIdentifier::NamedPipe`).
    #[must_use]
    pub const fn member_id(&self) -> IpcIdentifier {
        NAMED_PIPE_IPC_MEMBER_IDENTIFIER
    }

    /// Returns the admitted settings schema version.
    #[must_use]
    pub const fn schema_version(&self) -> NamedPipeSettingsSchemaVersion {
        self.schema_version
    }

    /// Borrows the validated [`IpcPlanParameters`] derived from these settings.
    #[must_use]
    pub const fn plan_parameters(&self) -> &IpcPlanParameters {
        &self.plan_parameters
    }

    /// Borrows the validated logical [`IpcEndpointLabel`].
    #[must_use]
    pub const fn endpoint_label(&self) -> &IpcEndpointLabel {
        self.plan_parameters.endpoint_label()
    }

    /// Returns the validated pre-parse [`IpcFrameBoundFormDescriptor`].
    #[must_use]
    pub const fn frame_bound(&self) -> IpcFrameBoundFormDescriptor {
        self.plan_parameters.frame_bound()
    }

    /// Returns the maximum caller authority tier granted to this handle.
    #[must_use]
    pub const fn max_caller_authority_tier(&self) -> IpcCallerAuthorityTier {
        self.plan_parameters.max_caller_authority_tier()
    }

    /// Returns the admitted control-principal authentication mechanism.
    #[must_use]
    pub const fn control_auth_mechanism(&self) -> IpcPrincipalAuthMechanism {
        self.control_auth_mechanism
    }

    /// Returns the admitted `VerificationSecret` control token byte length when `UserOnlyTokenFile` is selected.
    #[must_use]
    pub const fn control_auth_token_bytes(&self) -> Option<usize> {
        self.control_auth_token_bytes
    }

    /// Borrows the set of local IPC operations allowed on this handle.
    #[must_use]
    pub const fn allowed_operations(&self) -> &BTreeSet<IpcOperationIdentifier> {
        self.plan_parameters.allowed_operations()
    }

    /// Borrows the required daemon-owned `XA-02` presence confirmation surfaces.
    #[must_use]
    pub const fn required_presence_surfaces(&self) -> &BTreeSet<IpcPresenceConfirmationSurface> {
        self.plan_parameters.required_presence_surfaces()
    }

    /// Returns the admitted single-use `XA-02` presence nonce byte width when escalation is enabled.
    #[must_use]
    pub const fn presence_nonce_bytes(&self) -> Option<usize> {
        self.presence_nonce_bytes
    }

    /// Returns the admitted interactive `XA-02` presence confirmation TTL in milliseconds when escalation is enabled.
    #[must_use]
    pub const fn presence_ttl_millis(&self) -> Option<u64> {
        self.plan_parameters.presence_ttl_millis()
    }

    /// Returns the admitted maximum simultaneously pending `XA-02` presence nonces when escalation is enabled.
    #[must_use]
    pub const fn max_pending_presence_nonces(&self) -> Option<u16> {
        self.max_pending_presence_nonces
    }

    /// Returns the admitted per-call process-boundary deadline in milliseconds.
    #[must_use]
    pub const fn request_deadline_millis(&self) -> u64 {
        self.plan_parameters.request_deadline_millis()
    }

    /// Returns the admitted maximum concurrent named-pipe server instances cap.
    #[must_use]
    pub const fn max_concurrent_connections(&self) -> u16 {
        self.max_concurrent_connections
    }

    /// Returns the fixed non-widening Windows local named-pipe namespace prefix (`\\.\pipe\`).
    #[must_use]
    pub const fn pipe_path_prefix(&self) -> &'static str {
        NAMED_PIPE_PATH_PREFIX
    }

    /// Returns the fixed non-widening protected owner-only SDDL string (`D:P(A;;GA;;;OW)`).
    #[must_use]
    pub const fn owner_only_sddl(&self) -> &'static str {
        NAMED_PIPE_OWNER_ONLY_SDDL
    }

    /// Returns whether remote SMB named-pipe clients are rejected (always `true`).
    #[must_use]
    pub const fn reject_remote_clients(&self) -> bool {
        NAMED_PIPE_REJECT_REMOTE_CLIENTS
    }

    /// Returns whether `FILE_FLAG_FIRST_PIPE_INSTANCE` anti-squatting is enforced (always `true`).
    #[must_use]
    pub const fn first_instance_exclusive(&self) -> bool {
        NAMED_PIPE_FIRST_INSTANCE_EXCLUSIVE
    }
}

fn read_optional_string(
    map: &serde_json::Map<String, serde_json::Value>,
    field: NamedPipeSettingsField,
) -> Result<Option<&str>, NamedPipeIpcSettingsError> {
    let Some(value) = map.get(field.name()) else {
        return Ok(None);
    };
    let Some(text) = value.as_str() else {
        return Err(NamedPipeIpcSettingsError::InvalidFieldType {
            field,
            expected: NamedPipeSettingsValueKind::String,
        });
    };
    Ok(Some(text))
}

fn read_optional_u64(
    map: &serde_json::Map<String, serde_json::Value>,
    field: NamedPipeSettingsField,
) -> Result<Option<u64>, NamedPipeIpcSettingsError> {
    let Some(value) = map.get(field.name()) else {
        return Ok(None);
    };
    let serde_json::Value::Number(num) = value else {
        return Err(NamedPipeIpcSettingsError::InvalidFieldType {
            field,
            expected: NamedPipeSettingsValueKind::UnsignedInteger,
        });
    };
    let Some(raw) = num.as_u64() else {
        return Err(NamedPipeIpcSettingsError::IntegerOutOfTypeRange { field });
    };
    Ok(Some(raw))
}

fn read_optional_u32(
    map: &serde_json::Map<String, serde_json::Value>,
    field: NamedPipeSettingsField,
) -> Result<Option<u32>, NamedPipeIpcSettingsError> {
    let Some(raw) = read_optional_u64(map, field)? else {
        return Ok(None);
    };
    let narrowed = u32::try_from(raw)
        .map_err(|_| NamedPipeIpcSettingsError::IntegerOutOfTypeRange { field })?;
    Ok(Some(narrowed))
}

fn read_optional_u16(
    map: &serde_json::Map<String, serde_json::Value>,
    field: NamedPipeSettingsField,
) -> Result<Option<u16>, NamedPipeIpcSettingsError> {
    let Some(raw) = read_optional_u64(map, field)? else {
        return Ok(None);
    };
    let narrowed = u16::try_from(raw)
        .map_err(|_| NamedPipeIpcSettingsError::IntegerOutOfTypeRange { field })?;
    Ok(Some(narrowed))
}

fn read_optional_usize(
    map: &serde_json::Map<String, serde_json::Value>,
    field: NamedPipeSettingsField,
) -> Result<Option<usize>, NamedPipeIpcSettingsError> {
    let Some(raw) = read_optional_u64(map, field)? else {
        return Ok(None);
    };
    let narrowed = usize::try_from(raw)
        .map_err(|_| NamedPipeIpcSettingsError::IntegerOutOfTypeRange { field })?;
    Ok(Some(narrowed))
}

fn read_optional_string_array(
    map: &serde_json::Map<String, serde_json::Value>,
    field: NamedPipeSettingsField,
) -> Result<Option<Vec<&str>>, NamedPipeIpcSettingsError> {
    let Some(value) = map.get(field.name()) else {
        return Ok(None);
    };
    let Some(items) = value.as_array() else {
        return Err(NamedPipeIpcSettingsError::InvalidFieldType {
            field,
            expected: NamedPipeSettingsValueKind::StringArray,
        });
    };
    let mut strings = Vec::with_capacity(items.len());
    for item in items {
        let Some(text) = item.as_str() else {
            return Err(NamedPipeIpcSettingsError::InvalidFieldType {
                field,
                expected: NamedPipeSettingsValueKind::StringArray,
            });
        };
        strings.push(text);
    }
    Ok(Some(strings))
}

/// Narrows an untrusted [`serde_json::Value`] settings document into validated [`NamedPipeIpcSettings`] (`XA-01@v2`, `XA-02@v2`, `XA-09@v2`).
pub fn admit_named_pipe_ipc_settings(
    deps: &AdmitNamedPipeIpcSettingsDeps,
    params: AdmitNamedPipeIpcSettingsParams,
    payload: &serde_json::Value,
) -> NamedPipeIpcSettingsReturn {
    let AdmitNamedPipeIpcSettingsDeps {} = *deps;
    let AdmitNamedPipeIpcSettingsParams {} = params;

    let Some(map) = payload.as_object() else {
        return Err(NamedPipeIpcSettingsError::RootMustBeJsonObject);
    };

    for key in map.keys() {
        let _field = NamedPipeSettingsField::try_from_name(key)?;
    }

    let Some(schema_text) = read_optional_string(map, NamedPipeSettingsField::SchemaVersion)?
    else {
        return Err(NamedPipeIpcSettingsError::MissingRequiredField {
            field: NamedPipeSettingsField::SchemaVersion,
        });
    };
    let schema_version = NamedPipeSettingsSchemaVersion::try_from_name(schema_text)?;

    let endpoint_label = read_optional_string(map, NamedPipeSettingsField::EndpointLabel)?
        .unwrap_or(DEFAULT_NAMED_PIPE_ENDPOINT_LABEL)
        .to_owned();
    let max_inbound_frame_bytes =
        read_optional_u32(map, NamedPipeSettingsField::MaxInboundFrameBytes)?
            .unwrap_or(DEFAULT_MAX_INBOUND_FRAME_BYTES);
    let max_outbound_frame_bytes =
        read_optional_u32(map, NamedPipeSettingsField::MaxOutboundFrameBytes)?
            .unwrap_or(DEFAULT_MAX_OUTBOUND_FRAME_BYTES);
    let max_inbound_queue_depth =
        read_optional_u16(map, NamedPipeSettingsField::MaxInboundQueueDepth)?
            .unwrap_or(DEFAULT_MAX_INBOUND_QUEUE_DEPTH);

    let max_caller_authority_tier =
        match read_optional_string(map, NamedPipeSettingsField::MaxCallerAuthorityTier)? {
            Some(text) => IpcCallerAuthorityTier::try_from_name(text)
                .map_err(NamedPipeIpcSettingsError::Declaration)?,
            None => IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
        };

    let control_auth_mechanism =
        match read_optional_string(map, NamedPipeSettingsField::ControlAuthMechanism)? {
            Some(text) => IpcPrincipalAuthMechanism::try_from_name(text)
                .map_err(NamedPipeIpcSettingsError::Declaration)?,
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
        match read_optional_usize(map, NamedPipeSettingsField::ControlAuthTokenBytes)? {
            Some(declared) => Some(declared),
            None if control_auth_mechanism.requires_secret_token() => {
                Some(DEFAULT_CONTROL_AUTH_TOKEN_BYTES)
            }
            None => None,
        };

    let allowed_operations =
        match read_optional_string_array(map, NamedPipeSettingsField::AllowedOperations)? {
            Some(entries) => {
                let mut set = BTreeSet::new();
                for entry in entries {
                    let op = IpcOperationIdentifier::try_from_name(entry)
                        .map_err(NamedPipeIpcSettingsError::Declaration)?;
                    if !set.insert(op) {
                        return Err(NamedPipeIpcSettingsError::DuplicateListEntry {
                            field: NamedPipeSettingsField::AllowedOperations,
                        });
                    }
                }
                set
            }
            None => IpcOperationIdentifier::ALL
                .into_iter()
                .filter(|op| {
                    max_caller_authority_tier.satisfies_required_tier(op.required_authority_tier())
                })
                .collect(),
        };

    let escalation_enabled =
        max_caller_authority_tier == IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence;

    let required_presence_surfaces =
        match read_optional_string_array(map, NamedPipeSettingsField::RequiredPresenceSurfaces)? {
            Some(entries) => {
                let mut set = BTreeSet::new();
                for entry in entries {
                    let surface = IpcPresenceConfirmationSurface::try_from_name(entry)
                        .map_err(NamedPipeIpcSettingsError::Declaration)?;
                    if !set.insert(surface) {
                        return Err(NamedPipeIpcSettingsError::DuplicateListEntry {
                            field: NamedPipeSettingsField::RequiredPresenceSurfaces,
                        });
                    }
                }
                set
            }
            None if escalation_enabled => IpcPresenceConfirmationSurface::ALL.into_iter().collect(),
            None => BTreeSet::new(),
        };

    let presence_nonce_bytes =
        match read_optional_usize(map, NamedPipeSettingsField::PresenceNonceBytes)? {
            Some(declared) => Some(declared),
            None if escalation_enabled => Some(DEFAULT_PRESENCE_NONCE_BYTES),
            None => None,
        };

    let presence_ttl_millis =
        match read_optional_u64(map, NamedPipeSettingsField::PresenceTtlMillis)? {
            Some(declared) => Some(declared),
            None if escalation_enabled => Some(DEFAULT_PRESENCE_CONFIRMATION_TTL_MILLIS),
            None => None,
        };

    let max_pending_presence_nonces =
        match read_optional_u16(map, NamedPipeSettingsField::MaxPendingPresenceNonces)? {
            Some(declared) => Some(declared),
            None if escalation_enabled => Some(DEFAULT_NAMED_PIPE_PENDING_PRESENCE_NONCES),
            None => None,
        };

    let request_deadline_millis =
        read_optional_u64(map, NamedPipeSettingsField::RequestDeadlineMillis)?
            .unwrap_or(DEFAULT_REQUEST_DEADLINE_MILLIS);
    let max_concurrent_connections =
        read_optional_u16(map, NamedPipeSettingsField::MaxConcurrentConnections)?
            .unwrap_or(DEFAULT_NAMED_PIPE_CONCURRENT_CONNECTIONS);

    NamedPipeIpcSettings::try_new(NamedPipeIpcSettingsConstructorParams {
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

/// Enforces the `16 KiB` pre-parse byte ceiling, parses bounded JSON bytes, and delegates validation to [`admit_named_pipe_ipc_settings`] (`XA-01@v2`).
pub fn admit_named_pipe_ipc_settings_bytes(
    deps: &AdmitNamedPipeIpcSettingsBytesDeps,
    params: AdmitNamedPipeIpcSettingsBytesParams,
    payload: &[u8],
) -> NamedPipeIpcSettingsReturn {
    let AdmitNamedPipeIpcSettingsBytesDeps {} = *deps;
    let AdmitNamedPipeIpcSettingsBytesParams {} = params;

    if payload.is_empty() {
        return Err(NamedPipeIpcSettingsError::EmptySettingsDocument);
    }
    if payload.len() > MAX_NAMED_PIPE_SETTINGS_JSON_BYTES {
        return Err(NamedPipeIpcSettingsError::SettingsDocumentExceedsMaximum {
            actual_bytes: payload.len(),
            max_bytes: MAX_NAMED_PIPE_SETTINGS_JSON_BYTES,
        });
    }
    let value: serde_json::Value = serde_json::from_slice(payload)
        .map_err(|_| NamedPipeIpcSettingsError::MalformedJsonDocument)?;
    admit_named_pipe_ipc_settings(
        &AdmitNamedPipeIpcSettingsDeps {},
        AdmitNamedPipeIpcSettingsParams {},
        &value,
    )
}
