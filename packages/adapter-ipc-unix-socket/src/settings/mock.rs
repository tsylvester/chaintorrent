//! Reusable `test-support` owned-object `Overrides` and `build_*` builders, valid JSON document builders across authority tiers and auth mechanisms, and re-exported `proptest` generators and regression fixtures for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcOperationIdentifier, IpcPresenceConfirmationSurface,
    IpcPrincipalAuthMechanism,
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
    UNIX_SOCKET_IPC_SETTINGS_SCHEMA_VERSION, UnixSocketIpcSettings,
    UnixSocketIpcSettingsConstructorParams, UnixSocketSettingsSchemaVersion,
};
pub use super::mock_proptest::{
    UnixSocketIpcSettingsRegressionCase, arb_malformed_unix_socket_settings_bytes,
    arb_malformed_unix_socket_settings_json, arb_valid_unix_socket_settings_json,
    unix_socket_ipc_settings_regression_cases,
};

/// Optional overrides for [`build_admit_unix_socket_ipc_settings_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitUnixSocketIpcSettingsDepsOverrides {}

/// Builds [`AdmitUnixSocketIpcSettingsDeps`].
#[must_use]
pub const fn build_admit_unix_socket_ipc_settings_deps(
    overrides: AdmitUnixSocketIpcSettingsDepsOverrides,
) -> AdmitUnixSocketIpcSettingsDeps {
    let AdmitUnixSocketIpcSettingsDepsOverrides {} = overrides;
    AdmitUnixSocketIpcSettingsDeps {}
}

/// Optional overrides for [`build_admit_unix_socket_ipc_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitUnixSocketIpcSettingsParamsOverrides {}

/// Builds [`AdmitUnixSocketIpcSettingsParams`].
#[must_use]
pub const fn build_admit_unix_socket_ipc_settings_params(
    overrides: AdmitUnixSocketIpcSettingsParamsOverrides,
) -> AdmitUnixSocketIpcSettingsParams {
    let AdmitUnixSocketIpcSettingsParamsOverrides {} = overrides;
    AdmitUnixSocketIpcSettingsParams {}
}

/// Optional overrides for [`build_admit_unix_socket_ipc_settings_bytes_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitUnixSocketIpcSettingsBytesDepsOverrides {}

/// Builds [`AdmitUnixSocketIpcSettingsBytesDeps`].
#[must_use]
pub const fn build_admit_unix_socket_ipc_settings_bytes_deps(
    overrides: AdmitUnixSocketIpcSettingsBytesDepsOverrides,
) -> AdmitUnixSocketIpcSettingsBytesDeps {
    let AdmitUnixSocketIpcSettingsBytesDepsOverrides {} = overrides;
    AdmitUnixSocketIpcSettingsBytesDeps {}
}

/// Optional overrides for [`build_admit_unix_socket_ipc_settings_bytes_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitUnixSocketIpcSettingsBytesParamsOverrides {}

/// Builds [`AdmitUnixSocketIpcSettingsBytesParams`].
#[must_use]
pub const fn build_admit_unix_socket_ipc_settings_bytes_params(
    overrides: AdmitUnixSocketIpcSettingsBytesParamsOverrides,
) -> AdmitUnixSocketIpcSettingsBytesParams {
    let AdmitUnixSocketIpcSettingsBytesParamsOverrides {} = overrides;
    AdmitUnixSocketIpcSettingsBytesParams {}
}

/// Returns all operations admitted at or below `tier`.
#[must_use]
pub fn default_operations_for_tier(
    tier: IpcCallerAuthorityTier,
) -> BTreeSet<IpcOperationIdentifier> {
    IpcOperationIdentifier::ALL
        .into_iter()
        .filter(|op| tier.satisfies_required_tier(op.required_authority_tier()))
        .collect()
}

/// Optional field overrides for [`build_unix_socket_ipc_settings_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnixSocketIpcSettingsConstructorParamsOverrides {
    /// Optional schema version override (defaults to `V1`).
    pub schema_version: Option<UnixSocketSettingsSchemaVersion>,
    /// Optional logical endpoint label override (defaults to `DEFAULT_UNIX_SOCKET_ENDPOINT_LABEL`).
    pub endpoint_label: Option<String>,
    /// Optional inbound pre-parse frame ceiling override (defaults to `DEFAULT_MAX_INBOUND_FRAME_BYTES`).
    pub max_inbound_frame_bytes: Option<u32>,
    /// Optional outbound pre-parse frame ceiling override (defaults to `DEFAULT_MAX_OUTBOUND_FRAME_BYTES`).
    pub max_outbound_frame_bytes: Option<u32>,
    /// Optional inbound queue depth override (defaults to `DEFAULT_MAX_INBOUND_QUEUE_DEPTH`).
    pub max_inbound_queue_depth: Option<u16>,
    /// Optional caller authority tier override (defaults to `ControlPrincipalWithLocalPresence`).
    pub max_caller_authority_tier: Option<IpcCallerAuthorityTier>,
    /// Optional control auth mechanism override (defaults to `OsPeerCredentials` for control/presence, `UnauthenticatedLocal` for `AnyLocalCaller`).
    pub control_auth_mechanism: Option<IpcPrincipalAuthMechanism>,
    /// Optional control token length override (`Some(Some(n))` or `Some(None)`).
    pub control_auth_token_bytes: Option<Option<usize>>,
    /// Optional allowed operations override.
    pub allowed_operations: Option<BTreeSet<IpcOperationIdentifier>>,
    /// Optional required presence surfaces override.
    pub required_presence_surfaces: Option<BTreeSet<IpcPresenceConfirmationSurface>>,
    /// Optional presence nonce byte length override.
    pub presence_nonce_bytes: Option<Option<usize>>,
    /// Optional presence TTL override.
    pub presence_ttl_millis: Option<Option<u64>>,
    /// Optional pending presence nonce cap override.
    pub max_pending_presence_nonces: Option<Option<u16>>,
    /// Optional request deadline override (defaults to `DEFAULT_REQUEST_DEADLINE_MILLIS`).
    pub request_deadline_millis: Option<u64>,
    /// Optional concurrent connections cap override (defaults to `DEFAULT_UNIX_SOCKET_CONCURRENT_CONNECTIONS`).
    pub max_concurrent_connections: Option<u16>,
}

/// Builds [`UnixSocketIpcSettingsConstructorParams`] with consistent tier and auth-mechanism defaults.
#[must_use]
pub fn build_unix_socket_ipc_settings_constructor_params(
    overrides: UnixSocketIpcSettingsConstructorParamsOverrides,
) -> UnixSocketIpcSettingsConstructorParams {
    let tier = overrides
        .max_caller_authority_tier
        .unwrap_or(IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence);
    let mechanism = overrides.control_auth_mechanism.unwrap_or(match tier {
        IpcCallerAuthorityTier::AnyLocalCaller => IpcPrincipalAuthMechanism::UnauthenticatedLocal,
        IpcCallerAuthorityTier::ControlPrincipal
        | IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence => {
            IpcPrincipalAuthMechanism::OsPeerCredentials
        }
    });
    let control_auth_token_bytes = overrides.control_auth_token_bytes.unwrap_or_else(|| {
        if mechanism.requires_secret_token() {
            Some(DEFAULT_CONTROL_AUTH_TOKEN_BYTES)
        } else {
            None
        }
    });
    let escalation = tier == IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence;
    let required_presence_surfaces = overrides.required_presence_surfaces.unwrap_or_else(|| {
        if escalation {
            IpcPresenceConfirmationSurface::ALL.into_iter().collect()
        } else {
            BTreeSet::new()
        }
    });
    let presence_nonce_bytes = overrides.presence_nonce_bytes.unwrap_or(if escalation {
        Some(DEFAULT_PRESENCE_NONCE_BYTES)
    } else {
        None
    });
    let presence_ttl_millis = overrides.presence_ttl_millis.unwrap_or(if escalation {
        Some(DEFAULT_PRESENCE_CONFIRMATION_TTL_MILLIS)
    } else {
        None
    });
    let max_pending_presence_nonces =
        overrides
            .max_pending_presence_nonces
            .unwrap_or(if escalation {
                Some(DEFAULT_UNIX_SOCKET_PENDING_PRESENCE_NONCES)
            } else {
                None
            });

    UnixSocketIpcSettingsConstructorParams {
        schema_version: overrides
            .schema_version
            .unwrap_or(UnixSocketSettingsSchemaVersion::V1),
        endpoint_label: overrides
            .endpoint_label
            .unwrap_or_else(|| DEFAULT_UNIX_SOCKET_ENDPOINT_LABEL.to_owned()),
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
        control_auth_token_bytes,
        allowed_operations: overrides
            .allowed_operations
            .unwrap_or_else(|| default_operations_for_tier(tier)),
        required_presence_surfaces,
        presence_nonce_bytes,
        presence_ttl_millis,
        max_pending_presence_nonces,
        request_deadline_millis: overrides
            .request_deadline_millis
            .unwrap_or(DEFAULT_REQUEST_DEADLINE_MILLIS),
        max_concurrent_connections: overrides
            .max_concurrent_connections
            .unwrap_or(DEFAULT_UNIX_SOCKET_CONCURRENT_CONNECTIONS),
    }
}

/// Optional overrides for [`build_unix_socket_ipc_settings`].
pub type UnixSocketIpcSettingsOverrides = UnixSocketIpcSettingsConstructorParamsOverrides;

/// Builds a validated [`UnixSocketIpcSettings`] through [`UnixSocketIpcSettings::try_new`].
#[must_use]
pub fn build_unix_socket_ipc_settings(
    overrides: UnixSocketIpcSettingsOverrides,
) -> UnixSocketIpcSettings {
    let params = build_unix_socket_ipc_settings_constructor_params(overrides);
    UnixSocketIpcSettings::try_new(params)
        .expect("built UnixSocketIpcSettings overrides must satisfy settings admission")
}

/// Builds a complete valid JSON settings object for the given `tier` and `mechanism` pairing.
///
/// If `mechanism` does not admit `tier` (namely `UnauthenticatedLocal` with control/presence tiers),
/// `mechanism` is promoted to `OsPeerCredentials` so the returned JSON document is always valid.
#[must_use]
pub fn build_valid_unix_socket_settings_json(
    tier: IpcCallerAuthorityTier,
    mechanism: IpcPrincipalAuthMechanism,
) -> Value {
    let effective_mechanism = if mechanism.admits_authority_tier(tier) {
        mechanism
    } else {
        IpcPrincipalAuthMechanism::OsPeerCredentials
    };
    let mut map = Map::new();
    map.insert(
        "schema_version".to_owned(),
        Value::String(UNIX_SOCKET_IPC_SETTINGS_SCHEMA_VERSION.to_owned()),
    );
    map.insert(
        "endpoint_label".to_owned(),
        Value::String(DEFAULT_UNIX_SOCKET_ENDPOINT_LABEL.to_owned()),
    );
    map.insert(
        "max_inbound_frame_bytes".to_owned(),
        Value::from(DEFAULT_MAX_INBOUND_FRAME_BYTES),
    );
    map.insert(
        "max_outbound_frame_bytes".to_owned(),
        Value::from(DEFAULT_MAX_OUTBOUND_FRAME_BYTES),
    );
    map.insert(
        "max_inbound_queue_depth".to_owned(),
        Value::from(DEFAULT_MAX_INBOUND_QUEUE_DEPTH),
    );
    map.insert(
        "max_caller_authority_tier".to_owned(),
        Value::String(tier.name().to_owned()),
    );
    map.insert(
        "control_auth_mechanism".to_owned(),
        Value::String(effective_mechanism.name().to_owned()),
    );
    if effective_mechanism.requires_secret_token() {
        map.insert(
            "control_auth_token_bytes".to_owned(),
            Value::from(DEFAULT_CONTROL_AUTH_TOKEN_BYTES),
        );
    }
    let ops = default_operations_for_tier(tier)
        .into_iter()
        .map(|op| Value::String(op.name().to_owned()))
        .collect::<Vec<Value>>();
    map.insert("allowed_operations".to_owned(), Value::Array(ops));
    if tier == IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence {
        let surfaces = IpcPresenceConfirmationSurface::ALL
            .into_iter()
            .map(|surface| Value::String(surface.name().to_owned()))
            .collect::<Vec<Value>>();
        map.insert(
            "required_presence_surfaces".to_owned(),
            Value::Array(surfaces),
        );
        map.insert(
            "presence_nonce_bytes".to_owned(),
            Value::from(DEFAULT_PRESENCE_NONCE_BYTES),
        );
        map.insert(
            "presence_ttl_millis".to_owned(),
            Value::from(DEFAULT_PRESENCE_CONFIRMATION_TTL_MILLIS),
        );
        map.insert(
            "max_pending_presence_nonces".to_owned(),
            Value::from(DEFAULT_UNIX_SOCKET_PENDING_PRESENCE_NONCES),
        );
    }
    map.insert(
        "request_deadline_millis".to_owned(),
        Value::from(DEFAULT_REQUEST_DEADLINE_MILLIS),
    );
    map.insert(
        "max_concurrent_connections".to_owned(),
        Value::from(DEFAULT_UNIX_SOCKET_CONCURRENT_CONNECTIONS),
    );
    Value::Object(map)
}
