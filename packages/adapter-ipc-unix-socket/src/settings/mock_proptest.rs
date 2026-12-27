//! Shrinking `proptest` valid and malformed settings generators and persisted minimal regression fixtures for [`super`].

use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcOperationIdentifier, IpcPresenceConfirmationSurface,
    IpcPrincipalAuthMechanism, MAX_CONTROL_AUTH_TOKEN_BYTES, MAX_INBOUND_QUEUE_DEPTH,
    MAX_IPC_DEADLINE_MILLIS, MAX_PRE_PARSE_FRAME_BYTES, MAX_PRESENCE_CONFIRMATION_TTL_MILLIS,
    MAX_PRESENCE_NONCE_BYTES, MIN_CONTROL_AUTH_TOKEN_BYTES, MIN_INBOUND_QUEUE_DEPTH,
    MIN_IPC_DEADLINE_MILLIS, MIN_PRE_PARSE_FRAME_BYTES, MIN_PRESENCE_CONFIRMATION_TTL_MILLIS,
    MIN_PRESENCE_NONCE_BYTES,
};
use proptest::prelude::*;
use serde_json::{Map, Value, json};

use super::interface::{
    MAX_UNIX_SOCKET_CONCURRENT_CONNECTIONS, MAX_UNIX_SOCKET_PENDING_PRESENCE_NONCES,
    MAX_UNIX_SOCKET_SETTINGS_JSON_BYTES, MIN_UNIX_SOCKET_CONCURRENT_CONNECTIONS,
    MIN_UNIX_SOCKET_PENDING_PRESENCE_NONCES, UNIX_SOCKET_IPC_SETTINGS_SCHEMA_VERSION,
};
use super::mock::build_valid_unix_socket_settings_json;

/// Persisted minimal malformed-settings regression case replayed ahead of seeded property generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnixSocketIpcSettingsRegressionCase {
    /// Stable descriptive name of the regression fixture.
    pub name: &'static str,
    /// Raw UTF-8 or corrupt bytes submitted to `admit_unix_socket_ipc_settings_bytes`.
    pub raw_json_bytes: Vec<u8>,
}

/// Returns persisted minimal malformed-settings fixtures covering every refusal class.
#[must_use]
pub fn unix_socket_ipc_settings_regression_cases() -> Vec<UnixSocketIpcSettingsRegressionCase> {
    let oversized_len = MAX_UNIX_SOCKET_SETTINGS_JSON_BYTES.saturating_add(1);
    let mut oversized = Vec::with_capacity(oversized_len);
    oversized.resize(oversized_len, b' ');

    vec![
        UnixSocketIpcSettingsRegressionCase {
            name: "empty_document",
            raw_json_bytes: Vec::new(),
        },
        UnixSocketIpcSettingsRegressionCase {
            name: "oversized_document",
            raw_json_bytes: oversized,
        },
        UnixSocketIpcSettingsRegressionCase {
            name: "malformed_json_syntax",
            raw_json_bytes: b"{not-json".to_vec(),
        },
        UnixSocketIpcSettingsRegressionCase {
            name: "invalid_utf8_bytes",
            raw_json_bytes: vec![0xFF, 0xFE, 0xFD],
        },
        UnixSocketIpcSettingsRegressionCase {
            name: "non_object_root_array",
            raw_json_bytes: b"[]".to_vec(),
        },
        UnixSocketIpcSettingsRegressionCase {
            name: "unknown_field",
            raw_json_bytes: br#"{"schema_version":"v1","unknown_key":1}"#.to_vec(),
        },
        UnixSocketIpcSettingsRegressionCase {
            name: "missing_schema_version",
            raw_json_bytes: br#"{"endpoint_label":"daemon"}"#.to_vec(),
        },
        UnixSocketIpcSettingsRegressionCase {
            name: "unsupported_schema_version",
            raw_json_bytes: br#"{"schema_version":"v2"}"#.to_vec(),
        },
        UnixSocketIpcSettingsRegressionCase {
            name: "wrong_field_type_string_as_int",
            raw_json_bytes: br#"{"schema_version":"v1","max_inbound_frame_bytes":"256"}"#.to_vec(),
        },
        UnixSocketIpcSettingsRegressionCase {
            name: "negative_integer_out_of_range",
            raw_json_bytes: br#"{"schema_version":"v1","max_concurrent_connections":-1}"#.to_vec(),
        },
        UnixSocketIpcSettingsRegressionCase {
            name: "u16_overflow_integer_out_of_range",
            raw_json_bytes: br#"{"schema_version":"v1","max_concurrent_connections":70000}"#
                .to_vec(),
        },
        UnixSocketIpcSettingsRegressionCase {
            name: "duplicate_allowed_operation",
            raw_json_bytes:
                br#"{"schema_version":"v1","allowed_operations":["package.resolve","package.resolve"]}"#
                    .to_vec(),
        },
        UnixSocketIpcSettingsRegressionCase {
            name: "traversal_endpoint_label",
            raw_json_bytes: br#"{"schema_version":"v1","endpoint_label":"daemon..ipc"}"#.to_vec(),
        },
        UnixSocketIpcSettingsRegressionCase {
            name: "inbound_frame_below_min",
            raw_json_bytes: br#"{"schema_version":"v1","max_inbound_frame_bytes":100}"#.to_vec(),
        },
        UnixSocketIpcSettingsRegressionCase {
            name: "unauthenticated_control_tier",
            raw_json_bytes: br#"{"schema_version":"v1","max_caller_authority_tier":"control_principal","control_auth_mechanism":"unauthenticated_local"}"#.to_vec(),
        },
        UnixSocketIpcSettingsRegressionCase {
            name: "token_bytes_out_of_range",
            raw_json_bytes: br#"{"schema_version":"v1","control_auth_mechanism":"user_only_token_file","control_auth_token_bytes":16}"#.to_vec(),
        },
        UnixSocketIpcSettingsRegressionCase {
            name: "unexpected_token_bytes_for_peer_creds",
            raw_json_bytes: br#"{"schema_version":"v1","control_auth_mechanism":"os_peer_credentials","control_auth_token_bytes":32}"#.to_vec(),
        },
        UnixSocketIpcSettingsRegressionCase {
            name: "unexpected_presence_nonce_without_escalation",
            raw_json_bytes: br#"{"schema_version":"v1","max_caller_authority_tier":"control_principal","presence_nonce_bytes":32}"#.to_vec(),
        },
        UnixSocketIpcSettingsRegressionCase {
            name: "pending_presence_nonces_zero",
            raw_json_bytes: br#"{"schema_version":"v1","max_pending_presence_nonces":0}"#.to_vec(),
        },
        UnixSocketIpcSettingsRegressionCase {
            name: "request_deadline_below_min",
            raw_json_bytes: br#"{"schema_version":"v1","request_deadline_millis":10}"#.to_vec(),
        },
        UnixSocketIpcSettingsRegressionCase {
            name: "concurrent_connections_above_max",
            raw_json_bytes: br#"{"schema_version":"v1","max_concurrent_connections":65}"#.to_vec(),
        },
    ]
}

fn arb_valid_tier_and_mechanism()
-> BoxedStrategy<(IpcCallerAuthorityTier, IpcPrincipalAuthMechanism)> {
    prop_oneof![
        Just((
            IpcCallerAuthorityTier::AnyLocalCaller,
            IpcPrincipalAuthMechanism::UnauthenticatedLocal,
        )),
        Just((
            IpcCallerAuthorityTier::AnyLocalCaller,
            IpcPrincipalAuthMechanism::OsPeerCredentials,
        )),
        Just((
            IpcCallerAuthorityTier::AnyLocalCaller,
            IpcPrincipalAuthMechanism::UserOnlyTokenFile,
        )),
        Just((
            IpcCallerAuthorityTier::ControlPrincipal,
            IpcPrincipalAuthMechanism::OsPeerCredentials,
        )),
        Just((
            IpcCallerAuthorityTier::ControlPrincipal,
            IpcPrincipalAuthMechanism::UserOnlyTokenFile,
        )),
        Just((
            IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
            IpcPrincipalAuthMechanism::OsPeerCredentials,
        )),
        Just((
            IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
            IpcPrincipalAuthMechanism::UserOnlyTokenFile,
        )),
    ]
    .boxed()
}

/// Shrinking strategy emitting valid `serde_json::Value` settings documents across all tiers, mechanisms, and interior bounds.
pub fn arb_valid_unix_socket_settings_json() -> BoxedStrategy<Value> {
    (
        arb_valid_tier_and_mechanism(),
        MIN_PRE_PARSE_FRAME_BYTES..=MAX_PRE_PARSE_FRAME_BYTES,
        MIN_PRE_PARSE_FRAME_BYTES..=MAX_PRE_PARSE_FRAME_BYTES,
        MIN_INBOUND_QUEUE_DEPTH..=MAX_INBOUND_QUEUE_DEPTH,
        MIN_CONTROL_AUTH_TOKEN_BYTES..=MAX_CONTROL_AUTH_TOKEN_BYTES,
        MIN_PRESENCE_NONCE_BYTES..=MAX_PRESENCE_NONCE_BYTES,
        MIN_PRESENCE_CONFIRMATION_TTL_MILLIS..=MAX_PRESENCE_CONFIRMATION_TTL_MILLIS,
        MIN_UNIX_SOCKET_PENDING_PRESENCE_NONCES..=MAX_UNIX_SOCKET_PENDING_PRESENCE_NONCES,
        MIN_IPC_DEADLINE_MILLIS..=MAX_IPC_DEADLINE_MILLIS,
        MIN_UNIX_SOCKET_CONCURRENT_CONNECTIONS..=MAX_UNIX_SOCKET_CONCURRENT_CONNECTIONS,
    )
        .prop_map(
            |(
                (tier, mechanism),
                inbound,
                outbound,
                queue_depth,
                token_bytes,
                nonce_bytes,
                ttl_millis,
                pending_nonces,
                deadline_millis,
                connections,
            )| {
                let mut doc = build_valid_unix_socket_settings_json(tier, mechanism);
                if let Some(obj) = doc.as_object_mut() {
                    obj.insert("max_inbound_frame_bytes".to_owned(), Value::from(inbound));
                    obj.insert("max_outbound_frame_bytes".to_owned(), Value::from(outbound));
                    obj.insert(
                        "max_inbound_queue_depth".to_owned(),
                        Value::from(queue_depth),
                    );
                    if mechanism.requires_secret_token() {
                        obj.insert(
                            "control_auth_token_bytes".to_owned(),
                            Value::from(token_bytes),
                        );
                    }
                    if tier == IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence {
                        obj.insert("presence_nonce_bytes".to_owned(), Value::from(nonce_bytes));
                        obj.insert("presence_ttl_millis".to_owned(), Value::from(ttl_millis));
                        obj.insert(
                            "max_pending_presence_nonces".to_owned(),
                            Value::from(pending_nonces),
                        );
                    }
                    obj.insert(
                        "request_deadline_millis".to_owned(),
                        Value::from(deadline_millis),
                    );
                    obj.insert(
                        "max_concurrent_connections".to_owned(),
                        Value::from(connections),
                    );
                }
                doc
            },
        )
        .boxed()
}

/// Shrinking strategy emitting malformed `serde_json::Value` settings documents guaranteed to fail admission.
pub fn arb_malformed_unix_socket_settings_json() -> BoxedStrategy<Value> {
    let non_object = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(Value::from),
        "[a-z]{0,16}".prop_map(Value::String),
        Just(json!(["v1"])),
    ];

    let unknown_field = "[a-z]{1,12}_extra".prop_map(|key| {
        let mut map = Map::new();
        map.insert(
            "schema_version".to_owned(),
            Value::String(UNIX_SOCKET_IPC_SETTINGS_SCHEMA_VERSION.to_owned()),
        );
        map.insert(key, Value::from(1_u64));
        Value::Object(map)
    });

    let bad_schema = prop_oneof![
        Just(json!({})),
        Just(json!({"schema_version": 1})),
        Just(json!({"schema_version": ""})),
        Just(json!({"schema_version": "V1"})),
        "[a-z]{2,8}".prop_map(|ver| json!({"schema_version": ver})),
    ];

    let bad_types_and_ranges = prop_oneof![
        Just(json!({"schema_version": "v1", "endpoint_label": 42})),
        Just(json!({"schema_version": "v1", "max_inbound_frame_bytes": -1})),
        Just(json!({"schema_version": "v1", "max_outbound_frame_bytes": 1.5})),
        Just(json!({"schema_version": "v1", "max_inbound_queue_depth": 70_000_u64})),
        Just(json!({"schema_version": "v1", "allowed_operations": [123]})),
        Just(
            json!({"schema_version": "v1", "required_presence_surfaces": "daemon_desktop_dialog"})
        ),
        Just(json!({
            "schema_version": "v1",
            "allowed_operations": [
                IpcOperationIdentifier::PackageResolve.name(),
                IpcOperationIdentifier::PackageResolve.name()
            ]
        })),
        Just(json!({
            "schema_version": "v1",
            "required_presence_surfaces": [
                IpcPresenceConfirmationSurface::DaemonDesktopDialog.name(),
                IpcPresenceConfirmationSurface::DaemonDesktopDialog.name()
            ]
        })),
    ];

    let bad_policy_and_bounds = prop_oneof![
        Just(json!({"schema_version": "v1", "endpoint_label": ""})),
        Just(json!({"schema_version": "v1", "endpoint_label": "a..b"})),
        Just(json!({"schema_version": "v1", "endpoint_label": "bad/slash"})),
        (0_u32..MIN_PRE_PARSE_FRAME_BYTES)
            .prop_map(|n| json!({"schema_version": "v1", "max_inbound_frame_bytes": n})),
        ((MAX_PRE_PARSE_FRAME_BYTES.saturating_add(1))..=2_000_000_u32)
            .prop_map(|n| json!({"schema_version": "v1", "max_outbound_frame_bytes": n})),
        Just(json!({"schema_version": "v1", "max_inbound_queue_depth": 0})),
        Just(json!({
            "schema_version": "v1",
            "max_caller_authority_tier": "control_principal",
            "control_auth_mechanism": "unauthenticated_local"
        })),
        Just(json!({
            "schema_version": "v1",
            "control_auth_mechanism": "os_peer_credentials",
            "control_auth_token_bytes": 32
        })),
        (0_usize..MIN_CONTROL_AUTH_TOKEN_BYTES).prop_map(|n| json!({
            "schema_version": "v1",
            "control_auth_mechanism": "user_only_token_file",
            "control_auth_token_bytes": n
        })),
        Just(json!({
            "schema_version": "v1",
            "max_caller_authority_tier": "any_local_caller",
            "presence_nonce_bytes": 32
        })),
        (0_usize..MIN_PRESENCE_NONCE_BYTES)
            .prop_map(|n| json!({"schema_version": "v1", "presence_nonce_bytes": n})),
        Just(json!({"schema_version": "v1", "max_pending_presence_nonces": 0})),
        (0_u64..MIN_IPC_DEADLINE_MILLIS)
            .prop_map(|n| json!({"schema_version": "v1", "request_deadline_millis": n})),
        Just(json!({"schema_version": "v1", "max_concurrent_connections": 0})),
        ((MAX_UNIX_SOCKET_CONCURRENT_CONNECTIONS.saturating_add(1))..=256_u16)
            .prop_map(|n| json!({"schema_version": "v1", "max_concurrent_connections": n})),
    ];

    prop_oneof![
        non_object,
        unknown_field,
        bad_schema,
        bad_types_and_ranges,
        bad_policy_and_bounds,
    ]
    .boxed()
}

/// Shrinking strategy emitting corrupt raw byte slices guaranteed to fail `admit_unix_socket_ipc_settings_bytes`.
pub fn arb_malformed_unix_socket_settings_bytes() -> BoxedStrategy<Vec<u8>> {
    let oversized = (1_usize..=64_usize).prop_map(|extra| {
        let len = MAX_UNIX_SOCKET_SETTINGS_JSON_BYTES.saturating_add(extra);
        vec![b' '; len]
    });
    let invalid_syntax = prop_oneof![
        Just(Vec::new()),
        Just(b"{".to_vec()),
        Just(b"{\"schema_version\":".to_vec()),
        Just(vec![0xFF, 0xFE, 0x00]),
    ];
    let serialized_malformed = arb_malformed_unix_socket_settings_json()
        .prop_map(|value| serde_json::to_vec(&value).unwrap_or_else(|_| b"{".to_vec()));

    prop_oneof![invalid_syntax, oversized, serialized_malformed].boxed()
}
