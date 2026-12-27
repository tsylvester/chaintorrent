//! Reusable `test-support` builders, untrusted JSON invalidators, standalone function mocks, and shrinking `proptest` malformed-settings generators for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcOperationIdentifier, IpcPresenceConfirmationSurface,
    IpcPrincipalAuthMechanism,
};

use super::interface::{
    AdmitNamedPipeIpcSettingsBytesDeps, AdmitNamedPipeIpcSettingsBytesParams,
    AdmitNamedPipeIpcSettingsDeps, AdmitNamedPipeIpcSettingsParams,
    DEFAULT_CONTROL_AUTH_TOKEN_BYTES, DEFAULT_MAX_INBOUND_FRAME_BYTES,
    DEFAULT_MAX_INBOUND_QUEUE_DEPTH, DEFAULT_MAX_OUTBOUND_FRAME_BYTES,
    DEFAULT_NAMED_PIPE_CONCURRENT_CONNECTIONS, DEFAULT_NAMED_PIPE_ENDPOINT_LABEL,
    DEFAULT_NAMED_PIPE_PENDING_PRESENCE_NONCES, DEFAULT_PRESENCE_CONFIRMATION_TTL_MILLIS,
    DEFAULT_PRESENCE_NONCE_BYTES, DEFAULT_REQUEST_DEADLINE_MILLIS, NamedPipeIpcSettings,
    NamedPipeIpcSettingsConstructorParams, NamedPipeIpcSettingsReturn, NamedPipeSettingsField,
    NamedPipeSettingsSchemaVersion,
};
pub use super::mock_generators::{
    MalformedBytesSettingsCase, MalformedJsonSettingsCase, ValidNamedPipeSettingsSample,
    arb_malformed_named_pipe_settings_bytes, arb_malformed_named_pipe_settings_json,
    generate_malformed_named_pipe_settings_bytes, generate_malformed_named_pipe_settings_json,
    generate_valid_named_pipe_settings_documents, persisted_malformed_settings_bytes_fixtures,
    persisted_malformed_settings_json_fixtures,
};

/// Returns all [`IpcOperationIdentifier`] variants permitted under `tier`.
#[must_use]
pub fn default_operations_for_tier(
    tier: IpcCallerAuthorityTier,
) -> BTreeSet<IpcOperationIdentifier> {
    IpcOperationIdentifier::ALL
        .into_iter()
        .filter(|op| tier.satisfies_required_tier(op.required_authority_tier()))
        .collect()
}

/// Returns the default [`IpcPrincipalAuthMechanism`] for `tier`.
#[must_use]
pub const fn default_auth_mechanism_for_tier(
    tier: IpcCallerAuthorityTier,
) -> IpcPrincipalAuthMechanism {
    match tier {
        IpcCallerAuthorityTier::AnyLocalCaller => IpcPrincipalAuthMechanism::UnauthenticatedLocal,
        IpcCallerAuthorityTier::ControlPrincipal
        | IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence => {
            IpcPrincipalAuthMechanism::OsPeerCredentials
        }
    }
}

/// Optional field overrides for [`build_admit_named_pipe_ipc_settings_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitNamedPipeIpcSettingsDepsOverrides {}

/// Builds a valid fieldless [`AdmitNamedPipeIpcSettingsDeps`] instance.
#[must_use]
pub const fn build_admit_named_pipe_ipc_settings_deps(
    overrides: AdmitNamedPipeIpcSettingsDepsOverrides,
) -> AdmitNamedPipeIpcSettingsDeps {
    let AdmitNamedPipeIpcSettingsDepsOverrides {} = overrides;
    AdmitNamedPipeIpcSettingsDeps {}
}

/// Optional field overrides for [`build_admit_named_pipe_ipc_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitNamedPipeIpcSettingsParamsOverrides {}

/// Builds a valid fieldless [`AdmitNamedPipeIpcSettingsParams`] instance.
#[must_use]
pub const fn build_admit_named_pipe_ipc_settings_params(
    overrides: AdmitNamedPipeIpcSettingsParamsOverrides,
) -> AdmitNamedPipeIpcSettingsParams {
    let AdmitNamedPipeIpcSettingsParamsOverrides {} = overrides;
    AdmitNamedPipeIpcSettingsParams {}
}

/// Optional field overrides for [`build_admit_named_pipe_ipc_settings_bytes_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitNamedPipeIpcSettingsBytesDepsOverrides {}

/// Builds a valid fieldless [`AdmitNamedPipeIpcSettingsBytesDeps`] instance.
#[must_use]
pub const fn build_admit_named_pipe_ipc_settings_bytes_deps(
    overrides: AdmitNamedPipeIpcSettingsBytesDepsOverrides,
) -> AdmitNamedPipeIpcSettingsBytesDeps {
    let AdmitNamedPipeIpcSettingsBytesDepsOverrides {} = overrides;
    AdmitNamedPipeIpcSettingsBytesDeps {}
}

/// Optional field overrides for [`build_admit_named_pipe_ipc_settings_bytes_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitNamedPipeIpcSettingsBytesParamsOverrides {}

/// Builds a valid fieldless [`AdmitNamedPipeIpcSettingsBytesParams`] instance.
#[must_use]
pub const fn build_admit_named_pipe_ipc_settings_bytes_params(
    overrides: AdmitNamedPipeIpcSettingsBytesParamsOverrides,
) -> AdmitNamedPipeIpcSettingsBytesParams {
    let AdmitNamedPipeIpcSettingsBytesParamsOverrides {} = overrides;
    AdmitNamedPipeIpcSettingsBytesParams {}
}

/// Optional field overrides for [`build_named_pipe_ipc_settings_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NamedPipeIpcSettingsConstructorParamsOverrides {
    /// Optional replacement schema version (defaults to `V1`).
    pub schema_version: Option<NamedPipeSettingsSchemaVersion>,
    /// Optional replacement endpoint label (defaults to [`DEFAULT_NAMED_PIPE_ENDPOINT_LABEL`]).
    pub endpoint_label: Option<String>,
    /// Optional replacement inbound frame ceiling (defaults to [`DEFAULT_MAX_INBOUND_FRAME_BYTES`]).
    pub max_inbound_frame_bytes: Option<u32>,
    /// Optional replacement outbound frame ceiling (defaults to [`DEFAULT_MAX_OUTBOUND_FRAME_BYTES`]).
    pub max_outbound_frame_bytes: Option<u32>,
    /// Optional replacement inbound queue depth (defaults to [`DEFAULT_MAX_INBOUND_QUEUE_DEPTH`]).
    pub max_inbound_queue_depth: Option<u16>,
    /// Optional replacement maximum caller authority tier (defaults to `ControlPrincipalWithLocalPresence`).
    pub max_caller_authority_tier: Option<IpcCallerAuthorityTier>,
    /// Optional replacement control auth mechanism (defaults from `max_caller_authority_tier`).
    pub control_auth_mechanism: Option<IpcPrincipalAuthMechanism>,
    /// Optional replacement `Option<usize>` control auth token width (defaults from `control_auth_mechanism`).
    pub control_auth_token_bytes: Option<Option<usize>>,
    /// Optional replacement allowed operations set (defaults to all operations permitted by `max_caller_authority_tier`).
    pub allowed_operations: Option<BTreeSet<IpcOperationIdentifier>>,
    /// Optional replacement required presence surfaces (defaults from `max_caller_authority_tier`).
    pub required_presence_surfaces: Option<BTreeSet<IpcPresenceConfirmationSurface>>,
    /// Optional replacement `Option<usize>` presence nonce byte width (defaults from `max_caller_authority_tier`).
    pub presence_nonce_bytes: Option<Option<usize>>,
    /// Optional replacement `Option<u64>` presence confirmation TTL in ms (defaults from `max_caller_authority_tier`).
    pub presence_ttl_millis: Option<Option<u64>>,
    /// Optional replacement `Option<u16>` max pending presence nonces (defaults from `max_caller_authority_tier`).
    pub max_pending_presence_nonces: Option<Option<u16>>,
    /// Optional replacement per-call deadline in ms (defaults to [`DEFAULT_REQUEST_DEADLINE_MILLIS`]).
    pub request_deadline_millis: Option<u64>,
    /// Optional replacement concurrent connections cap (defaults to [`DEFAULT_NAMED_PIPE_CONCURRENT_CONNECTIONS`]).
    pub max_concurrent_connections: Option<u16>,
}

/// Builds a valid [`NamedPipeIpcSettingsConstructorParams`] instance with consistent defaults for the chosen tier and auth mechanism.
#[must_use]
pub fn build_named_pipe_ipc_settings_constructor_params(
    overrides: NamedPipeIpcSettingsConstructorParamsOverrides,
) -> NamedPipeIpcSettingsConstructorParams {
    let tier = overrides
        .max_caller_authority_tier
        .unwrap_or(IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence);
    let mechanism = overrides
        .control_auth_mechanism
        .unwrap_or_else(|| default_auth_mechanism_for_tier(tier));
    let escalation = tier == IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence;

    NamedPipeIpcSettingsConstructorParams {
        schema_version: overrides
            .schema_version
            .unwrap_or(NamedPipeSettingsSchemaVersion::V1),
        endpoint_label: overrides
            .endpoint_label
            .unwrap_or_else(|| String::from(DEFAULT_NAMED_PIPE_ENDPOINT_LABEL)),
        max_inbound_frame_bytes: overrides
            .max_inbound_frame_bytes
            .unwrap_or(DEFAULT_MAX_INBOUND_FRAME_BYTES),
        max_outbound_frame_bytes: overrides
            .max_outbound_frame_bytes
            .unwrap_or(DEFAULT_MAX_OUTBOUND_FRAME_BYTES),
        max_inbound_queue_depth: overrides
            .max_inbound_queue_depth
            .unwrap_or(DEFAULT_MAX_INBOUND_QUEUE_DEPTH),
        max_caller_authority_tier: tier,
        control_auth_mechanism: mechanism,
        control_auth_token_bytes: overrides.control_auth_token_bytes.unwrap_or_else(|| {
            if mechanism.requires_secret_token() {
                Some(DEFAULT_CONTROL_AUTH_TOKEN_BYTES)
            } else {
                None
            }
        }),
        allowed_operations: overrides
            .allowed_operations
            .unwrap_or_else(|| default_operations_for_tier(tier)),
        required_presence_surfaces: overrides.required_presence_surfaces.unwrap_or_else(|| {
            if escalation {
                IpcPresenceConfirmationSurface::ALL.into_iter().collect()
            } else {
                BTreeSet::new()
            }
        }),
        presence_nonce_bytes: overrides.presence_nonce_bytes.unwrap_or(if escalation {
            Some(DEFAULT_PRESENCE_NONCE_BYTES)
        } else {
            None
        }),
        presence_ttl_millis: overrides.presence_ttl_millis.unwrap_or(if escalation {
            Some(DEFAULT_PRESENCE_CONFIRMATION_TTL_MILLIS)
        } else {
            None
        }),
        max_pending_presence_nonces: overrides.max_pending_presence_nonces.unwrap_or(
            if escalation {
                Some(DEFAULT_NAMED_PIPE_PENDING_PRESENCE_NONCES)
            } else {
                None
            },
        ),
        request_deadline_millis: overrides
            .request_deadline_millis
            .unwrap_or(DEFAULT_REQUEST_DEADLINE_MILLIS),
        max_concurrent_connections: overrides
            .max_concurrent_connections
            .unwrap_or(DEFAULT_NAMED_PIPE_CONCURRENT_CONNECTIONS),
    }
}

/// Optional field overrides for [`build_named_pipe_ipc_settings`].
pub type NamedPipeIpcSettingsOverrides = NamedPipeIpcSettingsConstructorParamsOverrides;

/// Builds a validated [`NamedPipeIpcSettings`] instance by routing through [`NamedPipeIpcSettings::try_new`].
#[must_use]
pub fn build_named_pipe_ipc_settings(
    overrides: NamedPipeIpcSettingsOverrides,
) -> NamedPipeIpcSettings {
    let params = build_named_pipe_ipc_settings_constructor_params(overrides);
    NamedPipeIpcSettings::try_new(params)
        .expect("built NamedPipeIpcSettingsOverrides satisfy NamedPipeIpcSettings::try_new")
}

/// Builds a valid [`serde_json::Value`] settings document from [`NamedPipeIpcSettingsConstructorParamsOverrides`].
#[must_use]
pub fn build_named_pipe_ipc_settings_json(
    overrides: NamedPipeIpcSettingsConstructorParamsOverrides,
) -> serde_json::Value {
    let params = build_named_pipe_ipc_settings_constructor_params(overrides);
    let mut map = serde_json::Map::new();
    map.insert(
        String::from(NamedPipeSettingsField::SchemaVersion.name()),
        serde_json::Value::String(String::from(params.schema_version.name())),
    );
    map.insert(
        String::from(NamedPipeSettingsField::EndpointLabel.name()),
        serde_json::Value::String(params.endpoint_label),
    );
    map.insert(
        String::from(NamedPipeSettingsField::MaxInboundFrameBytes.name()),
        serde_json::Value::Number(params.max_inbound_frame_bytes.into()),
    );
    map.insert(
        String::from(NamedPipeSettingsField::MaxOutboundFrameBytes.name()),
        serde_json::Value::Number(params.max_outbound_frame_bytes.into()),
    );
    map.insert(
        String::from(NamedPipeSettingsField::MaxInboundQueueDepth.name()),
        serde_json::Value::Number(params.max_inbound_queue_depth.into()),
    );
    map.insert(
        String::from(NamedPipeSettingsField::MaxCallerAuthorityTier.name()),
        serde_json::Value::String(String::from(params.max_caller_authority_tier.name())),
    );
    map.insert(
        String::from(NamedPipeSettingsField::ControlAuthMechanism.name()),
        serde_json::Value::String(String::from(params.control_auth_mechanism.name())),
    );
    if let Some(token_bytes) = params.control_auth_token_bytes {
        map.insert(
            String::from(NamedPipeSettingsField::ControlAuthTokenBytes.name()),
            serde_json::Value::Number(token_bytes.into()),
        );
    }
    map.insert(
        String::from(NamedPipeSettingsField::AllowedOperations.name()),
        serde_json::Value::Array(
            params
                .allowed_operations
                .into_iter()
                .map(|op| serde_json::Value::String(String::from(op.name())))
                .collect(),
        ),
    );
    if !params.required_presence_surfaces.is_empty() {
        map.insert(
            String::from(NamedPipeSettingsField::RequiredPresenceSurfaces.name()),
            serde_json::Value::Array(
                params
                    .required_presence_surfaces
                    .into_iter()
                    .map(|surface| serde_json::Value::String(String::from(surface.name())))
                    .collect(),
            ),
        );
    }
    if let Some(nonce_bytes) = params.presence_nonce_bytes {
        map.insert(
            String::from(NamedPipeSettingsField::PresenceNonceBytes.name()),
            serde_json::Value::Number(nonce_bytes.into()),
        );
    }
    if let Some(ttl_millis) = params.presence_ttl_millis {
        map.insert(
            String::from(NamedPipeSettingsField::PresenceTtlMillis.name()),
            serde_json::Value::Number(ttl_millis.into()),
        );
    }
    if let Some(max_pending) = params.max_pending_presence_nonces {
        map.insert(
            String::from(NamedPipeSettingsField::MaxPendingPresenceNonces.name()),
            serde_json::Value::Number(max_pending.into()),
        );
    }
    map.insert(
        String::from(NamedPipeSettingsField::RequestDeadlineMillis.name()),
        serde_json::Value::Number(params.request_deadline_millis.into()),
    );
    map.insert(
        String::from(NamedPipeSettingsField::MaxConcurrentConnections.name()),
        serde_json::Value::Number(params.max_concurrent_connections.into()),
    );
    serde_json::Value::Object(map)
}

/// Targeted corruptions for [`invalidate_named_pipe_ipc_settings_json`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NamedPipeIpcSettingsJsonCorruptions {
    /// Optional replacement root JSON value (for non-object document corruption).
    pub replacement_document: Option<serde_json::Value>,
    /// Canonical keys to remove from the built JSON object.
    pub remove_fields: BTreeSet<NamedPipeSettingsField>,
    /// Canonical keys whose JSON values are replaced with arbitrary raw JSON values.
    pub replace_fields: BTreeMap<NamedPipeSettingsField, serde_json::Value>,
    /// Additional unrecognized raw key-value entries inserted into the JSON object.
    pub extra_entries: BTreeMap<String, serde_json::Value>,
}

/// Produces a corrupt untrusted [`serde_json::Value`] settings document from [`build_named_pipe_ipc_settings_json`], defaulting to inserting an unrecognized key when no corruption is specified.
#[must_use]
pub fn invalidate_named_pipe_ipc_settings_json(
    corruptions: NamedPipeIpcSettingsJsonCorruptions,
) -> serde_json::Value {
    if let Some(replacement) = corruptions.replacement_document {
        return replacement;
    }
    let mut document = build_named_pipe_ipc_settings_json(
        NamedPipeIpcSettingsConstructorParamsOverrides::default(),
    );
    let fields = document
        .as_object_mut()
        .expect("build_named_pipe_ipc_settings_json returns a JSON object");

    let mut mutated = false;
    for field in corruptions.remove_fields {
        fields.remove(field.name());
        mutated = true;
    }
    for (field, value) in corruptions.replace_fields {
        fields.insert(String::from(field.name()), value);
        mutated = true;
    }
    for (key, value) in corruptions.extra_entries {
        fields.insert(key, value);
        mutated = true;
    }
    if !mutated {
        fields.insert(
            String::from("unexpected_named_pipe_field"),
            serde_json::Value::Bool(true),
        );
    }
    document
}

/// Production-typed function mock implementing [`super::AdmitNamedPipeIpcSettingsFn`] and returning built default [`NamedPipeIpcSettings`].
pub fn mock_admit_named_pipe_ipc_settings(
    _deps: &AdmitNamedPipeIpcSettingsDeps,
    _params: AdmitNamedPipeIpcSettingsParams,
    _payload: &serde_json::Value,
) -> NamedPipeIpcSettingsReturn {
    Ok(build_named_pipe_ipc_settings(
        NamedPipeIpcSettingsOverrides::default(),
    ))
}

/// Production-typed function mock implementing [`super::AdmitNamedPipeIpcSettingsBytesFn`] and returning built default [`NamedPipeIpcSettings`].
pub fn mock_admit_named_pipe_ipc_settings_bytes(
    _deps: &AdmitNamedPipeIpcSettingsBytesDeps,
    _params: AdmitNamedPipeIpcSettingsBytesParams,
    _payload: &[u8],
) -> NamedPipeIpcSettingsReturn {
    Ok(build_named_pipe_ipc_settings(
        NamedPipeIpcSettingsOverrides::default(),
    ))
}
