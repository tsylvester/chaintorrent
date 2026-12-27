//! `test-support` builders, mock declaration producer, and deterministic seeded `proptest`
//! strategy for [`super`].

use std::collections::BTreeSet;

use proptest::prelude::{BoxedStrategy, Strategy, prop_oneof};
use protocol_products::swarm_locators::SwarmLocatorKind;
use transport_port::declaration::{
    AdmittedTransportHolderScopeParams, TransportDeclaration, TransportDialingOperationKind,
    TransportHolderOperationScope, TransportHolderScope, TransportObjectKind,
    TransportOperationKind, TransportPeerDialPolicy,
};

use crate::settings::{
    ListenInterfaceScope, ListenPortPolicy, MAX_CALL_DEADLINE_MILLIS,
    MAX_PEER_CONNECTIONS_PER_OBJECT, MAX_RETRY_ATTEMPTS, MAX_RETRY_BACKOFF_CEILING_MILLIS,
    MAX_TOTAL_PEER_CONNECTIONS, MIN_CALL_DEADLINE_MILLIS, MIN_PEER_CONNECTIONS_PER_OBJECT,
    MIN_RETRY_ATTEMPTS, MIN_RETRY_BACKOFF_CEILING_MILLIS, MIN_RETRY_INITIAL_BACKOFF_MILLIS,
    MIN_TOTAL_PEER_CONNECTIONS, PeerEncryptionPolicy, RqbitSettingsSchemaVersion,
    RqbitTransportSettingsOverrides, build_rqbit_transport_settings,
};

use super::declare_rqbit_transport;
use super::interface::{
    DeclareRqbitTransportDeps, DeclareRqbitTransportParams, DeclareRqbitTransportPayload,
    DeclareRqbitTransportReturn, RqbitInnerHashingSelection, RqbitTransportDeclaration,
    RqbitTransportDeclarationConstructorParams, RqbitTransportDeclarationScopeKind,
};

/// Optional overrides for [`build_declare_rqbit_transport_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeclareRqbitTransportDepsOverrides {}

/// Builds a [`DeclareRqbitTransportDeps`] instance.
#[must_use]
pub const fn build_declare_rqbit_transport_deps(
    _overrides: DeclareRqbitTransportDepsOverrides,
) -> DeclareRqbitTransportDeps {
    DeclareRqbitTransportDeps {}
}

/// Optional overrides for [`build_declare_rqbit_transport_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeclareRqbitTransportParamsOverrides {}

/// Builds a [`DeclareRqbitTransportParams`] instance.
#[must_use]
pub const fn build_declare_rqbit_transport_params(
    _overrides: DeclareRqbitTransportParamsOverrides,
) -> DeclareRqbitTransportParams {
    DeclareRqbitTransportParams {}
}

/// Optional field overrides for [`build_rqbit_transport_declaration_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RqbitTransportDeclarationConstructorParamsOverrides {
    /// Override for `scope_kind`.
    pub scope_kind: Option<RqbitTransportDeclarationScopeKind>,
    /// Override for `member_declaration`.
    pub member_declaration: Option<TransportDeclaration>,
    /// Override for `holder_scope`.
    pub holder_scope: Option<TransportHolderScope>,
    /// Override for `max_peer_connections_per_object`.
    pub max_peer_connections_per_object: Option<u16>,
    /// Override for `max_total_peer_connections`.
    pub max_total_peer_connections: Option<u16>,
    /// Override for `call_deadline_millis`.
    pub call_deadline_millis: Option<u64>,
    /// Override for `retry_backoff_ceiling_millis`.
    pub retry_backoff_ceiling_millis: Option<u64>,
    /// Override for `max_retry_attempts`.
    pub max_retry_attempts: Option<u8>,
}

/// Optional field overrides for [`build_rqbit_transport_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RqbitTransportDeclarationOverrides {
    /// Override for `scope_kind`.
    pub scope_kind: Option<RqbitTransportDeclarationScopeKind>,
    /// Override for `member_declaration`.
    pub member_declaration: Option<TransportDeclaration>,
    /// Override for `holder_scope`.
    pub holder_scope: Option<TransportHolderScope>,
    /// Override for `inner_hashing_selection`.
    pub inner_hashing_selection: Option<RqbitInnerHashingSelection>,
    /// Override for `max_peer_connections_per_object`.
    pub max_peer_connections_per_object: Option<u16>,
    /// Override for `max_total_peer_connections`.
    pub max_total_peer_connections: Option<u16>,
    /// Override for `call_deadline_millis`.
    pub call_deadline_millis: Option<u64>,
    /// Override for `retry_backoff_ceiling_millis`.
    pub retry_backoff_ceiling_millis: Option<u64>,
    /// Override for `max_retry_attempts`.
    pub max_retry_attempts: Option<u8>,
}

/// Builds a valid [`RqbitTransportDeclarationConstructorParams`] defaulting to the unnarrowed
/// `StaticFullCapability` declaration ceiling.
#[must_use]
pub fn build_rqbit_transport_declaration_constructor_params(
    overrides: RqbitTransportDeclarationConstructorParamsOverrides,
) -> RqbitTransportDeclarationConstructorParams {
    let base = declare_rqbit_transport(
        &DeclareRqbitTransportDeps {},
        DeclareRqbitTransportParams {},
        DeclareRqbitTransportPayload::StaticFullCapability,
    );
    RqbitTransportDeclarationConstructorParams {
        scope_kind: overrides.scope_kind.unwrap_or_else(|| base.scope_kind()),
        member_declaration: overrides
            .member_declaration
            .unwrap_or_else(|| base.member_declaration().clone()),
        holder_scope: overrides
            .holder_scope
            .unwrap_or_else(|| base.holder_scope().clone()),
        max_peer_connections_per_object: overrides
            .max_peer_connections_per_object
            .unwrap_or_else(|| base.max_peer_connections_per_object()),
        max_total_peer_connections: overrides
            .max_total_peer_connections
            .unwrap_or_else(|| base.max_total_peer_connections()),
        call_deadline_millis: overrides
            .call_deadline_millis
            .unwrap_or_else(|| base.call_deadline_millis()),
        retry_backoff_ceiling_millis: overrides
            .retry_backoff_ceiling_millis
            .unwrap_or_else(|| base.retry_backoff_ceiling_millis()),
        max_retry_attempts: overrides
            .max_retry_attempts
            .unwrap_or_else(|| base.max_retry_attempts()),
    }
}

/// Builds a [`RqbitTransportDeclaration`] defaulting to `StaticFullCapability`.
#[must_use]
pub fn build_rqbit_transport_declaration(
    overrides: RqbitTransportDeclarationOverrides,
) -> RqbitTransportDeclaration {
    let base = declare_rqbit_transport(
        &DeclareRqbitTransportDeps {},
        DeclareRqbitTransportParams {},
        DeclareRqbitTransportPayload::StaticFullCapability,
    );
    RqbitTransportDeclaration {
        scope_kind: overrides.scope_kind.unwrap_or(base.scope_kind),
        member_declaration: overrides
            .member_declaration
            .unwrap_or(base.member_declaration),
        holder_scope: overrides.holder_scope.unwrap_or(base.holder_scope),
        inner_hashing_selection: overrides
            .inner_hashing_selection
            .unwrap_or(base.inner_hashing_selection),
        max_peer_connections_per_object: overrides
            .max_peer_connections_per_object
            .unwrap_or(base.max_peer_connections_per_object),
        max_total_peer_connections: overrides
            .max_total_peer_connections
            .unwrap_or(base.max_total_peer_connections),
        call_deadline_millis: overrides
            .call_deadline_millis
            .unwrap_or(base.call_deadline_millis),
        retry_backoff_ceiling_millis: overrides
            .retry_backoff_ceiling_millis
            .unwrap_or(base.retry_backoff_ceiling_millis),
        max_retry_attempts: overrides
            .max_retry_attempts
            .unwrap_or(base.max_retry_attempts),
    }
}

/// Mock declaration producer conforming to [`super::DeclareRqbitTransportFn`].
#[must_use]
pub fn mock_declare_rqbit_transport(
    deps: &DeclareRqbitTransportDeps,
    params: DeclareRqbitTransportParams,
    payload: DeclareRqbitTransportPayload,
) -> DeclareRqbitTransportReturn {
    declare_rqbit_transport(deps, params, payload)
}

fn arb_bittorrent_v1_holder_scope() -> BoxedStrategy<TransportHolderScope> {
    let object_kinds = prop_oneof![
        proptest::strategy::Just((TransportObjectKind::DeploymentCiphertext, BTreeSet::new())),
        proptest::strategy::Just((
            TransportObjectKind::HeaderSidecar,
            BTreeSet::from([TransportObjectKind::DeploymentCiphertext]),
        )),
        proptest::strategy::Just((
            TransportObjectKind::DeploymentCiphertext,
            BTreeSet::from([
                TransportObjectKind::HeaderSidecar,
                TransportObjectKind::RootScopedCiphertext,
            ]),
        )),
    ];
    let operation_scopes = prop_oneof![
        proptest::strategy::Just(TransportHolderOperationScope::TranslationOnly),
        proptest::strategy::Just(TransportHolderOperationScope::Dialing {
            first_dialing_operation: TransportDialingOperationKind::AcquireVerifiedPieces,
            additional_operations: BTreeSet::new(),
            first_peer_dial_policy: TransportPeerDialPolicy::GlobalUnicastAdmitted,
            additional_peer_dial_policies: BTreeSet::new(),
        }),
        proptest::strategy::Just(TransportHolderOperationScope::Dialing {
            first_dialing_operation: TransportDialingOperationKind::StageVerifiedObjectForSeeding,
            additional_operations: BTreeSet::from([
                TransportOperationKind::TranslateRootToLocator,
                TransportOperationKind::AcquireVerifiedPieces,
            ]),
            first_peer_dial_policy: TransportPeerDialPolicy::LocalNetworkAdmitted,
            additional_peer_dial_policies: BTreeSet::from([
                TransportPeerDialPolicy::GlobalUnicastAdmitted,
            ]),
        }),
    ];

    (operation_scopes, object_kinds)
        .prop_map(
            |(operation_scope, (first_object_kind, additional_object_kinds))| {
                TransportHolderScope::from_admitted(AdmittedTransportHolderScopeParams {
                    operation_scope,
                    first_object_kind,
                    additional_object_kinds,
                    first_locator_kind: SwarmLocatorKind::BitTorrentV1,
                    additional_locator_kinds: BTreeSet::new(),
                })
            },
        )
        .boxed()
}

/// Deterministic seeded `proptest` strategy generating both `StaticFullCapability` and
/// `HolderScoped` [`RqbitTransportDeclaration`] values across valid `BitTorrentV1`-only
/// `TranslationOnly` and `Dialing` holder scopes and admitted operational bounds.
pub fn arb_rqbit_transport_declaration() -> BoxedStrategy<RqbitTransportDeclaration> {
    let static_full = proptest::strategy::Just(declare_rqbit_transport(
        &DeclareRqbitTransportDeps {},
        DeclareRqbitTransportParams {},
        DeclareRqbitTransportPayload::StaticFullCapability,
    ));

    let peer_limits = (MIN_PEER_CONNECTIONS_PER_OBJECT..=MAX_PEER_CONNECTIONS_PER_OBJECT)
        .prop_flat_map(|per_object| {
            (
                proptest::strategy::Just(per_object),
                per_object.max(MIN_TOTAL_PEER_CONNECTIONS)..=MAX_TOTAL_PEER_CONNECTIONS,
            )
        });
    let timing = (MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS).prop_flat_map(|deadline| {
        let max_ceiling = deadline.min(MAX_RETRY_BACKOFF_CEILING_MILLIS);
        (
            proptest::strategy::Just(deadline),
            MIN_RETRY_BACKOFF_CEILING_MILLIS..=max_ceiling,
        )
    });

    let holder_scoped = (
        arb_bittorrent_v1_holder_scope(),
        peer_limits,
        timing,
        MIN_RETRY_ATTEMPTS..=MAX_RETRY_ATTEMPTS,
    )
        .prop_map(
            |(holder_scope, (per_object, total_peers), (deadline, ceiling), retry_attempts)| {
                let settings = build_rqbit_transport_settings(RqbitTransportSettingsOverrides {
                    schema_version: Some(RqbitSettingsSchemaVersion::V1),
                    holder_scope: Some(holder_scope),
                    listen_interface: Some(ListenInterfaceScope::AllInterfaces),
                    listen_port: Some(ListenPortPolicy::RandomEphemeral),
                    enable_upnp_port_mapping: Some(true),
                    max_peer_connections_per_object: Some(per_object),
                    max_total_peer_connections: Some(total_peers),
                    peer_encryption_policy: Some(PeerEncryptionPolicy::Required),
                    call_deadline_millis: Some(deadline),
                    retry_initial_backoff_millis: Some(MIN_RETRY_INITIAL_BACKOFF_MILLIS),
                    retry_backoff_ceiling_millis: Some(ceiling),
                    max_retry_attempts: Some(retry_attempts),
                });
                declare_rqbit_transport(
                    &DeclareRqbitTransportDeps {},
                    DeclareRqbitTransportParams {},
                    DeclareRqbitTransportPayload::HolderScoped(settings),
                )
            },
        );

    prop_oneof![static_full, holder_scoped].boxed()
}
