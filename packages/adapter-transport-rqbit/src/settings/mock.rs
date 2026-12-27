//! `test-support` builders, deterministic seeded `proptest` valid and shrinking malformed settings
//! generators, and persisted minimal regression fixtures for [`super`].

use std::collections::BTreeSet;

use proptest::prelude::{BoxedStrategy, Strategy, prop_oneof};
use protocol_products::swarm_locators::SwarmLocatorKind;
use serde_json::{Map, Value, json};
use transport_port::declaration::{
    AdmittedTransportHolderScopeParams, TransportDialingOperationKind,
    TransportHolderOperationScope, TransportHolderScope, TransportObjectKind,
    TransportOperationKind, TransportPeerDialPolicy,
};

use super::interface::{
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_ENABLE_UPNP_PORT_MAPPING,
    DEFAULT_PEER_CONNECTIONS_PER_OBJECT, DEFAULT_PEER_ENCRYPTION_POLICY, DEFAULT_RETRY_ATTEMPTS,
    DEFAULT_RETRY_BACKOFF_CEILING_MILLIS, DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS,
    DEFAULT_SETTINGS_SCHEMA_VERSION, DEFAULT_TOTAL_PEER_CONNECTIONS, ListenInterfaceScope,
    ListenPortPolicy, MAX_CALL_DEADLINE_MILLIS, MAX_FIXED_LISTEN_PORT,
    MAX_PEER_CONNECTIONS_PER_OBJECT, MAX_RETRY_ATTEMPTS, MAX_RETRY_BACKOFF_CEILING_MILLIS,
    MAX_RETRY_INITIAL_BACKOFF_MILLIS, MAX_TOTAL_PEER_CONNECTIONS, MIN_CALL_DEADLINE_MILLIS,
    MIN_FIXED_LISTEN_PORT, MIN_PEER_CONNECTIONS_PER_OBJECT, MIN_RETRY_ATTEMPTS,
    MIN_RETRY_BACKOFF_CEILING_MILLIS, MIN_RETRY_INITIAL_BACKOFF_MILLIS, MIN_TOTAL_PEER_CONNECTIONS,
    PeerEncryptionPolicy, RqbitSettingField, RqbitSettingsSchemaVersion, RqbitTransportSettings,
    RqbitTransportSettingsConstructorParams,
};

/// Optional field overrides for [`build_rqbit_transport_settings_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RqbitTransportSettingsConstructorParamsOverrides {
    /// Override for `schema_version`.
    pub schema_version: Option<RqbitSettingsSchemaVersion>,
    /// Override for `holder_scope`.
    pub holder_scope: Option<TransportHolderScope>,
    /// Override for `listen_interface`.
    pub listen_interface: Option<ListenInterfaceScope>,
    /// Override for `listen_port`.
    pub listen_port: Option<ListenPortPolicy>,
    /// Override for `enable_upnp_port_mapping`.
    pub enable_upnp_port_mapping: Option<bool>,
    /// Override for `max_peer_connections_per_object`.
    pub max_peer_connections_per_object: Option<u16>,
    /// Override for `max_total_peer_connections`.
    pub max_total_peer_connections: Option<u16>,
    /// Override for `peer_encryption_policy`.
    pub peer_encryption_policy: Option<PeerEncryptionPolicy>,
    /// Override for `call_deadline_millis`.
    pub call_deadline_millis: Option<u64>,
    /// Override for `retry_initial_backoff_millis`.
    pub retry_initial_backoff_millis: Option<u64>,
    /// Override for `retry_backoff_ceiling_millis`.
    pub retry_backoff_ceiling_millis: Option<u64>,
    /// Override for `max_retry_attempts`.
    pub max_retry_attempts: Option<u8>,
}

/// Optional field overrides for [`build_rqbit_transport_settings`] and [`build_valid_rqbit_settings_json`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RqbitTransportSettingsOverrides {
    /// Override for `schema_version`.
    pub schema_version: Option<RqbitSettingsSchemaVersion>,
    /// Override for `holder_scope`.
    pub holder_scope: Option<TransportHolderScope>,
    /// Override for `listen_interface`.
    pub listen_interface: Option<ListenInterfaceScope>,
    /// Override for `listen_port`.
    pub listen_port: Option<ListenPortPolicy>,
    /// Override for `enable_upnp_port_mapping`.
    pub enable_upnp_port_mapping: Option<bool>,
    /// Override for `max_peer_connections_per_object`.
    pub max_peer_connections_per_object: Option<u16>,
    /// Override for `max_total_peer_connections`.
    pub max_total_peer_connections: Option<u16>,
    /// Override for `peer_encryption_policy`.
    pub peer_encryption_policy: Option<PeerEncryptionPolicy>,
    /// Override for `call_deadline_millis`.
    pub call_deadline_millis: Option<u64>,
    /// Override for `retry_initial_backoff_millis`.
    pub retry_initial_backoff_millis: Option<u64>,
    /// Override for `retry_backoff_ceiling_millis`.
    pub retry_backoff_ceiling_millis: Option<u64>,
    /// Override for `max_retry_attempts`.
    pub max_retry_attempts: Option<u8>,
}

fn default_rqbit_holder_scope() -> TransportHolderScope {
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

/// Builds a valid [`RqbitTransportSettingsConstructorParams`] applying declared defaults for omitted fields.
pub fn build_rqbit_transport_settings_constructor_params(
    overrides: RqbitTransportSettingsConstructorParamsOverrides,
) -> RqbitTransportSettingsConstructorParams {
    RqbitTransportSettingsConstructorParams {
        schema_version: overrides
            .schema_version
            .unwrap_or(DEFAULT_SETTINGS_SCHEMA_VERSION),
        holder_scope: overrides
            .holder_scope
            .unwrap_or_else(default_rqbit_holder_scope),
        listen_interface: overrides
            .listen_interface
            .unwrap_or(ListenInterfaceScope::AllInterfaces),
        listen_port: overrides
            .listen_port
            .unwrap_or(ListenPortPolicy::RandomEphemeral),
        enable_upnp_port_mapping: overrides
            .enable_upnp_port_mapping
            .unwrap_or(DEFAULT_ENABLE_UPNP_PORT_MAPPING),
        max_peer_connections_per_object: overrides
            .max_peer_connections_per_object
            .unwrap_or(DEFAULT_PEER_CONNECTIONS_PER_OBJECT),
        max_total_peer_connections: overrides
            .max_total_peer_connections
            .unwrap_or(DEFAULT_TOTAL_PEER_CONNECTIONS),
        peer_encryption_policy: overrides
            .peer_encryption_policy
            .unwrap_or(DEFAULT_PEER_ENCRYPTION_POLICY),
        call_deadline_millis: overrides
            .call_deadline_millis
            .unwrap_or(DEFAULT_CALL_DEADLINE_MILLIS),
        retry_initial_backoff_millis: overrides
            .retry_initial_backoff_millis
            .unwrap_or(DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS),
        retry_backoff_ceiling_millis: overrides
            .retry_backoff_ceiling_millis
            .unwrap_or(DEFAULT_RETRY_BACKOFF_CEILING_MILLIS),
        max_retry_attempts: overrides
            .max_retry_attempts
            .unwrap_or(DEFAULT_RETRY_ATTEMPTS),
    }
}

/// Builds a valid [`RqbitTransportSettings`] applying declared defaults for omitted fields.
pub fn build_rqbit_transport_settings(
    overrides: RqbitTransportSettingsOverrides,
) -> RqbitTransportSettings {
    RqbitTransportSettings {
        schema_version: overrides
            .schema_version
            .unwrap_or(DEFAULT_SETTINGS_SCHEMA_VERSION),
        holder_scope: overrides
            .holder_scope
            .unwrap_or_else(default_rqbit_holder_scope),
        listen_interface: overrides
            .listen_interface
            .unwrap_or(ListenInterfaceScope::AllInterfaces),
        listen_port: overrides
            .listen_port
            .unwrap_or(ListenPortPolicy::RandomEphemeral),
        enable_upnp_port_mapping: overrides
            .enable_upnp_port_mapping
            .unwrap_or(DEFAULT_ENABLE_UPNP_PORT_MAPPING),
        max_peer_connections_per_object: overrides
            .max_peer_connections_per_object
            .unwrap_or(DEFAULT_PEER_CONNECTIONS_PER_OBJECT),
        max_total_peer_connections: overrides
            .max_total_peer_connections
            .unwrap_or(DEFAULT_TOTAL_PEER_CONNECTIONS),
        peer_encryption_policy: overrides
            .peer_encryption_policy
            .unwrap_or(DEFAULT_PEER_ENCRYPTION_POLICY),
        call_deadline_millis: overrides
            .call_deadline_millis
            .unwrap_or(DEFAULT_CALL_DEADLINE_MILLIS),
        retry_initial_backoff_millis: overrides
            .retry_initial_backoff_millis
            .unwrap_or(DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS),
        retry_backoff_ceiling_millis: overrides
            .retry_backoff_ceiling_millis
            .unwrap_or(DEFAULT_RETRY_BACKOFF_CEILING_MILLIS),
        max_retry_attempts: overrides
            .max_retry_attempts
            .unwrap_or(DEFAULT_RETRY_ATTEMPTS),
    }
}

fn holder_scope_to_json(scope: &TransportHolderScope) -> Value {
    let operations: Vec<Value> = scope
        .allowed_operations()
        .iter()
        .map(|op| Value::String(op.name().to_owned()))
        .collect();
    let object_kinds: Vec<Value> = scope
        .allowed_object_kinds()
        .iter()
        .map(|kind| Value::String(kind.name().to_owned()))
        .collect();
    let locator_kinds: Vec<Value> = scope
        .allowed_locator_kinds()
        .iter()
        .map(|kind| Value::String(kind.name().to_owned()))
        .collect();
    let dial_policies: Vec<Value> = scope
        .allowed_peer_dial_policies()
        .iter()
        .map(|policy| Value::String(policy.name().to_owned()))
        .collect();

    let mut map = Map::new();
    map.insert(
        RqbitSettingField::AllowedOperations.name().to_owned(),
        Value::Array(operations),
    );
    map.insert(
        RqbitSettingField::AllowedObjectKinds.name().to_owned(),
        Value::Array(object_kinds),
    );
    map.insert(
        RqbitSettingField::AllowedLocatorKinds.name().to_owned(),
        Value::Array(locator_kinds),
    );
    map.insert(
        RqbitSettingField::AllowedPeerDialPolicies.name().to_owned(),
        Value::Array(dial_policies),
    );
    Value::Object(map)
}

/// Emits a valid `serde_json::Value` settings document matching [`build_rqbit_transport_settings`].
pub fn build_valid_rqbit_settings_json(overrides: RqbitTransportSettingsOverrides) -> Value {
    let settings = build_rqbit_transport_settings(overrides);
    let mut map = Map::new();
    map.insert(
        RqbitSettingField::SchemaVersion.name().to_owned(),
        Value::String(settings.schema_version.name().to_owned()),
    );
    map.insert(
        RqbitSettingField::HolderScope.name().to_owned(),
        holder_scope_to_json(&settings.holder_scope),
    );
    map.insert(
        RqbitSettingField::ListenInterface.name().to_owned(),
        Value::String(settings.listen_interface.name().to_owned()),
    );
    let listen_port_json = match settings.listen_port {
        ListenPortPolicy::RandomEphemeral => Value::Null,
        ListenPortPolicy::FixedPort { port } => json!(port),
    };
    map.insert(
        RqbitSettingField::ListenPort.name().to_owned(),
        listen_port_json,
    );
    map.insert(
        RqbitSettingField::EnableUpnpPortMapping.name().to_owned(),
        Value::Bool(settings.enable_upnp_port_mapping),
    );
    map.insert(
        RqbitSettingField::MaxPeerConnectionsPerObject
            .name()
            .to_owned(),
        json!(settings.max_peer_connections_per_object),
    );
    map.insert(
        RqbitSettingField::MaxTotalPeerConnections.name().to_owned(),
        json!(settings.max_total_peer_connections),
    );
    map.insert(
        RqbitSettingField::PeerEncryptionPolicy.name().to_owned(),
        Value::String(settings.peer_encryption_policy.name().to_owned()),
    );
    map.insert(
        RqbitSettingField::CallDeadlineMillis.name().to_owned(),
        json!(settings.call_deadline_millis),
    );
    map.insert(
        RqbitSettingField::RetryInitialBackoffMillis
            .name()
            .to_owned(),
        json!(settings.retry_initial_backoff_millis),
    );
    map.insert(
        RqbitSettingField::RetryBackoffCeilingMillis
            .name()
            .to_owned(),
        json!(settings.retry_backoff_ceiling_millis),
    );
    map.insert(
        RqbitSettingField::MaxRetryAttempts.name().to_owned(),
        json!(settings.max_retry_attempts),
    );
    Value::Object(map)
}

fn arb_listen_interface_and_upnp() -> BoxedStrategy<(ListenInterfaceScope, bool)> {
    prop_oneof![
        proptest::strategy::Just((ListenInterfaceScope::LoopbackOnly, false)),
        (
            prop_oneof![
                proptest::strategy::Just(ListenInterfaceScope::AllInterfaces),
                proptest::strategy::Just(ListenInterfaceScope::UnspecifiedV4),
                proptest::strategy::Just(ListenInterfaceScope::UnspecifiedV6),
            ],
            proptest::bool::ANY,
        ),
    ]
    .boxed()
}

fn arb_listen_port_policy() -> BoxedStrategy<ListenPortPolicy> {
    prop_oneof![
        proptest::strategy::Just(ListenPortPolicy::RandomEphemeral),
        proptest::strategy::Just(ListenPortPolicy::FixedPort {
            port: MIN_FIXED_LISTEN_PORT
        }),
        proptest::strategy::Just(ListenPortPolicy::FixedPort {
            port: MAX_FIXED_LISTEN_PORT
        }),
        (MIN_FIXED_LISTEN_PORT..=MAX_FIXED_LISTEN_PORT)
            .prop_map(|port| ListenPortPolicy::FixedPort { port }),
    ]
    .boxed()
}

fn arb_valid_holder_scope_json() -> BoxedStrategy<Option<Value>> {
    prop_oneof![
        proptest::strategy::Just(None),
        proptest::strategy::Just(Some(json!({
            "allowed_operations": ["translate_root_to_locator"],
            "allowed_object_kinds": ["deployment_ciphertext"],
            "allowed_locator_kinds": ["bittorrent_v1"],
            "allowed_peer_dial_policies": [],
        }))),
        proptest::strategy::Just(Some(json!({
            "allowed_operations": ["acquire_verified_pieces", "stage_verified_object_for_seeding"],
            "allowed_object_kinds": ["deployment_ciphertext", "header_sidecar"],
            "allowed_locator_kinds": ["bittorrent_v1"],
            "allowed_peer_dial_policies": ["global_unicast_admitted"],
        }))),
        proptest::strategy::Just(Some(json!({
            "allowed_operations": [
                "translate_root_to_locator",
                "acquire_verified_pieces",
                "stage_verified_object_for_seeding",
            ],
            "allowed_object_kinds": [
                "deployment_ciphertext",
                "header_sidecar",
                "root_scoped_ciphertext",
            ],
            "allowed_locator_kinds": ["bittorrent_v1"],
            "allowed_peer_dial_policies": [
                "local_network_admitted",
                "global_unicast_admitted",
            ],
        }))),
    ]
    .boxed()
}

/// Deterministic seeded `proptest` valid settings generator covering boundary extremes and interior ranges.
pub fn arb_valid_rqbit_settings_json() -> BoxedStrategy<Value> {
    let peer_limits = (MIN_PEER_CONNECTIONS_PER_OBJECT..=MAX_PEER_CONNECTIONS_PER_OBJECT)
        .prop_flat_map(|per_object| {
            (
                proptest::strategy::Just(per_object),
                per_object.max(MIN_TOTAL_PEER_CONNECTIONS)..=MAX_TOTAL_PEER_CONNECTIONS,
            )
        });
    let timing_bounds =
        (MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS).prop_flat_map(|deadline| {
            let max_ceiling = deadline.min(MAX_RETRY_BACKOFF_CEILING_MILLIS);
            (MIN_RETRY_BACKOFF_CEILING_MILLIS..=max_ceiling).prop_flat_map(move |ceiling| {
                let max_initial = ceiling.min(MAX_RETRY_INITIAL_BACKOFF_MILLIS);
                (
                    proptest::strategy::Just(deadline),
                    MIN_RETRY_INITIAL_BACKOFF_MILLIS..=max_initial,
                    proptest::strategy::Just(ceiling),
                )
            })
        });
    let encryption = prop_oneof![
        proptest::strategy::Just(PeerEncryptionPolicy::Required),
        proptest::strategy::Just(PeerEncryptionPolicy::Preferred),
    ];

    (
        arb_valid_holder_scope_json(),
        arb_listen_interface_and_upnp(),
        arb_listen_port_policy(),
        peer_limits,
        encryption,
        timing_bounds,
        MIN_RETRY_ATTEMPTS..=MAX_RETRY_ATTEMPTS,
        proptest::bool::ANY,
    )
        .prop_map(
            |(
                holder_scope,
                (listen_interface, enable_upnp),
                listen_port,
                (per_object, total_peers),
                peer_encryption,
                (deadline, initial_backoff, ceiling_backoff),
                retry_attempts,
                include_schema_version,
            )| {
                let mut map = Map::new();
                if include_schema_version {
                    map.insert(
                        RqbitSettingField::SchemaVersion.name().to_owned(),
                        Value::String(RqbitSettingsSchemaVersion::V1.name().to_owned()),
                    );
                }
                if let Some(scope_json) = holder_scope {
                    map.insert(RqbitSettingField::HolderScope.name().to_owned(), scope_json);
                }
                map.insert(
                    RqbitSettingField::ListenInterface.name().to_owned(),
                    Value::String(listen_interface.name().to_owned()),
                );
                let port_value = match listen_port {
                    ListenPortPolicy::RandomEphemeral => Value::Null,
                    ListenPortPolicy::FixedPort { port } => json!(port),
                };
                map.insert(RqbitSettingField::ListenPort.name().to_owned(), port_value);
                map.insert(
                    RqbitSettingField::EnableUpnpPortMapping.name().to_owned(),
                    Value::Bool(enable_upnp),
                );
                map.insert(
                    RqbitSettingField::MaxPeerConnectionsPerObject
                        .name()
                        .to_owned(),
                    json!(per_object),
                );
                map.insert(
                    RqbitSettingField::MaxTotalPeerConnections.name().to_owned(),
                    json!(total_peers),
                );
                map.insert(
                    RqbitSettingField::PeerEncryptionPolicy.name().to_owned(),
                    Value::String(peer_encryption.name().to_owned()),
                );
                map.insert(
                    RqbitSettingField::CallDeadlineMillis.name().to_owned(),
                    json!(deadline),
                );
                map.insert(
                    RqbitSettingField::RetryInitialBackoffMillis
                        .name()
                        .to_owned(),
                    json!(initial_backoff),
                );
                map.insert(
                    RqbitSettingField::RetryBackoffCeilingMillis
                        .name()
                        .to_owned(),
                    json!(ceiling_backoff),
                );
                map.insert(
                    RqbitSettingField::MaxRetryAttempts.name().to_owned(),
                    json!(retry_attempts),
                );
                Value::Object(map)
            },
        )
        .boxed()
}
