//! Reusable `test-support` builders, production-typed function mock, and deterministic seeded
//! `proptest` declaration generator for [`super`].

#![allow(clippy::expect_used)]

use discovery_port::declaration::{
    DiscoveryDeclaration, DiscoveryDeclarationOverrides, DiscoveryIdentifier,
    DiscoveryLocatorQueryForm, DiscoveryPerSourceCandidateLimit,
    DiscoveryPerSourceCandidateLimitOverrides, MAX_CANDIDATES_PER_SOURCE_LIMIT,
    MIN_CANDIDATES_PER_SOURCE_LIMIT, build_discovery_declaration,
    build_discovery_per_source_candidate_limit,
};
use proptest::prelude::{BoxedStrategy, Just, Strategy};
use proptest::prop_oneof;
use proptest::sample;
use protocol_products::swarm_locators::CandidatePeerPolicy;

use crate::settings::{
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_MAX_CANDIDATES_PER_QUERY, DEFAULT_MAX_CONCURRENT_LOOKUPS,
    DEFAULT_MAX_RETRY_ATTEMPTS, DEFAULT_MAX_UDP_DATAGRAM_BYTES, DEFAULT_QUERY_FAN_OUT,
    DEFAULT_RETRY_BACKOFF_CEILING_MILLIS, DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS,
    DhtDiscoverySettingsOverrides, DhtUdpBindScope, MAX_CALL_DEADLINE_MILLIS,
    MAX_MAX_CONCURRENT_LOOKUPS, MAX_MAX_RETRY_ATTEMPTS, MAX_QUERY_FAN_OUT,
    MAX_RETRY_BACKOFF_CEILING_MILLIS, MAX_RETRY_INITIAL_BACKOFF_MILLIS, MAX_UDP_DATAGRAM_BYTES,
    MIN_CALL_DEADLINE_MILLIS, MIN_MAX_CONCURRENT_LOOKUPS, MIN_MAX_RETRY_ATTEMPTS,
    MIN_QUERY_FAN_OUT, MIN_RETRY_BACKOFF_CEILING_MILLIS, MIN_RETRY_INITIAL_BACKOFF_MILLIS,
    MIN_UDP_DATAGRAM_BYTES, build_dht_discovery_settings,
};

use super::interface::{
    DHT_DISCOVERY_MAX_CANDIDATES_PER_QUERY_CEILING, DeclareDhtDiscoveryDeps,
    DeclareDhtDiscoveryParams, DeclareDhtDiscoveryPayload, DeclareDhtDiscoveryReturn,
    DeclareDhtDiscoverySuccessReturn, DhtDiscoveryDeclaration,
    DhtDiscoveryDeclarationConstructorParams, DhtDiscoveryDeclarationScopeKind,
};

/// Optional field overrides for [`build_declare_dht_discovery_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeclareDhtDiscoveryDepsOverrides {}

/// Builds a valid fieldless [`DeclareDhtDiscoveryDeps`] instance.
#[must_use]
pub const fn build_declare_dht_discovery_deps(
    overrides: DeclareDhtDiscoveryDepsOverrides,
) -> DeclareDhtDiscoveryDeps {
    let DeclareDhtDiscoveryDepsOverrides {} = overrides;
    DeclareDhtDiscoveryDeps {}
}

/// Optional field overrides for [`build_declare_dht_discovery_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeclareDhtDiscoveryParamsOverrides {}

/// Builds a valid fieldless [`DeclareDhtDiscoveryParams`] instance.
#[must_use]
pub const fn build_declare_dht_discovery_params(
    overrides: DeclareDhtDiscoveryParamsOverrides,
) -> DeclareDhtDiscoveryParams {
    let DeclareDhtDiscoveryParamsOverrides {} = overrides;
    DeclareDhtDiscoveryParams {}
}

/// Optional field overrides for [`build_dht_discovery_declaration_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DhtDiscoveryDeclarationConstructorParamsOverrides {
    /// Optional replacement scope kind.
    pub scope_kind: Option<DhtDiscoveryDeclarationScopeKind>,
    /// Optional replacement upstream [`DiscoveryDeclaration`].
    pub member_declaration: Option<DiscoveryDeclaration>,
    /// Optional replacement local UDP bind scope ceiling.
    pub udp_bind_scope: Option<DhtUdpBindScope>,
    /// Optional replacement Kademlia query fan-out ceiling.
    pub query_fan_out: Option<u8>,
    /// Optional replacement concurrent active lookup ceiling.
    pub max_concurrent_lookups: Option<u8>,
    /// Optional replacement KRPC UDP datagram ceiling in bytes.
    pub max_udp_datagram_bytes: Option<u16>,
    /// Optional replacement per-query call deadline in milliseconds.
    pub call_deadline_millis: Option<u64>,
    /// Optional replacement exponential retry initial backoff delay in milliseconds.
    pub retry_initial_backoff_millis: Option<u64>,
    /// Optional replacement exponential retry backoff ceiling in milliseconds.
    pub retry_backoff_ceiling_millis: Option<u64>,
    /// Optional replacement maximum retry attempt ceiling.
    pub max_retry_attempts: Option<u8>,
}

/// Builds valid [`DhtDiscoveryDeclarationConstructorParams`] defaulting to the unnarrowed `StaticFullCapability` catalog ceiling.
#[must_use]
pub fn build_dht_discovery_declaration_constructor_params(
    overrides: DhtDiscoveryDeclarationConstructorParamsOverrides,
) -> DhtDiscoveryDeclarationConstructorParams {
    DhtDiscoveryDeclarationConstructorParams {
        scope_kind: overrides
            .scope_kind
            .unwrap_or(DhtDiscoveryDeclarationScopeKind::StaticFullCapability),
        member_declaration: overrides.member_declaration.unwrap_or_else(|| {
            build_discovery_declaration(DiscoveryDeclarationOverrides {
                identifier: Some(DiscoveryIdentifier::Dht),
                accepted_query_forms: Some(DiscoveryLocatorQueryForm::ALL.into_iter().collect()),
                emission_policy: Some(CandidatePeerPolicy::ObservedUnfiltered),
                max_candidates_per_query: Some(DHT_DISCOVERY_MAX_CANDIDATES_PER_QUERY_CEILING),
                ..Default::default()
            })
        }),
        udp_bind_scope: overrides
            .udp_bind_scope
            .unwrap_or(DhtUdpBindScope::DualStackUnspecified),
        query_fan_out: overrides.query_fan_out.unwrap_or(MAX_QUERY_FAN_OUT),
        max_concurrent_lookups: overrides
            .max_concurrent_lookups
            .unwrap_or(MAX_MAX_CONCURRENT_LOOKUPS),
        max_udp_datagram_bytes: overrides
            .max_udp_datagram_bytes
            .unwrap_or(MAX_UDP_DATAGRAM_BYTES),
        call_deadline_millis: overrides
            .call_deadline_millis
            .unwrap_or(MAX_CALL_DEADLINE_MILLIS),
        retry_initial_backoff_millis: overrides
            .retry_initial_backoff_millis
            .unwrap_or(MAX_RETRY_INITIAL_BACKOFF_MILLIS),
        retry_backoff_ceiling_millis: overrides
            .retry_backoff_ceiling_millis
            .unwrap_or(MAX_RETRY_BACKOFF_CEILING_MILLIS),
        max_retry_attempts: overrides
            .max_retry_attempts
            .unwrap_or(MAX_MAX_RETRY_ATTEMPTS),
    }
}

/// Optional field overrides for [`build_dht_discovery_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DhtDiscoveryDeclarationOverrides {
    /// Optional replacement scope kind.
    pub scope_kind: Option<DhtDiscoveryDeclarationScopeKind>,
    /// Optional replacement upstream [`DiscoveryDeclaration`].
    pub member_declaration: Option<DiscoveryDeclaration>,
    /// Optional replacement local UDP bind scope ceiling.
    pub udp_bind_scope: Option<DhtUdpBindScope>,
    /// Optional replacement Kademlia query fan-out ceiling.
    pub query_fan_out: Option<u8>,
    /// Optional replacement concurrent active lookup ceiling.
    pub max_concurrent_lookups: Option<u8>,
    /// Optional replacement KRPC UDP datagram ceiling in bytes.
    pub max_udp_datagram_bytes: Option<u16>,
    /// Optional replacement per-query call deadline in milliseconds.
    pub call_deadline_millis: Option<u64>,
    /// Optional replacement exponential retry initial backoff delay in milliseconds.
    pub retry_initial_backoff_millis: Option<u64>,
    /// Optional replacement exponential retry backoff ceiling in milliseconds.
    pub retry_backoff_ceiling_millis: Option<u64>,
    /// Optional replacement maximum retry attempt ceiling.
    pub max_retry_attempts: Option<u8>,
}

/// Builds a validated [`DhtDiscoveryDeclaration`] through [`DhtDiscoveryDeclaration::try_new`].
#[must_use]
pub fn build_dht_discovery_declaration(
    overrides: DhtDiscoveryDeclarationOverrides,
) -> DhtDiscoveryDeclaration {
    let params = build_dht_discovery_declaration_constructor_params(
        DhtDiscoveryDeclarationConstructorParamsOverrides {
            scope_kind: overrides.scope_kind,
            member_declaration: overrides.member_declaration,
            udp_bind_scope: overrides.udp_bind_scope,
            query_fan_out: overrides.query_fan_out,
            max_concurrent_lookups: overrides.max_concurrent_lookups,
            max_udp_datagram_bytes: overrides.max_udp_datagram_bytes,
            call_deadline_millis: overrides.call_deadline_millis,
            retry_initial_backoff_millis: overrides.retry_initial_backoff_millis,
            retry_backoff_ceiling_millis: overrides.retry_backoff_ceiling_millis,
            max_retry_attempts: overrides.max_retry_attempts,
        },
    );
    DhtDiscoveryDeclaration::try_new(params)
        .expect("built DhtDiscoveryDeclarationOverrides satisfy all declaration invariants")
}

/// Optional field overrides for [`build_declare_dht_discovery_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeclareDhtDiscoverySuccessReturnOverrides {
    /// Optional replacement [`DhtDiscoveryDeclaration`].
    pub declaration: Option<DhtDiscoveryDeclaration>,
}

/// Builds a valid [`DeclareDhtDiscoverySuccessReturn`] instance.
#[must_use]
pub fn build_declare_dht_discovery_success_return(
    overrides: DeclareDhtDiscoverySuccessReturnOverrides,
) -> DeclareDhtDiscoverySuccessReturn {
    DeclareDhtDiscoverySuccessReturn {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_dht_discovery_declaration(Default::default())),
    }
}

/// Production-typed function mock implementing [`super::DeclareDhtDiscoveryFn`] and returning a built static full-capability declaration.
pub fn mock_declare_dht_discovery(
    _deps: &DeclareDhtDiscoveryDeps,
    _params: DeclareDhtDiscoveryParams,
    _payload: DeclareDhtDiscoveryPayload,
) -> DeclareDhtDiscoveryReturn {
    Ok(build_declare_dht_discovery_success_return(
        Default::default(),
    ))
}

fn arb_udp_bind_scope() -> BoxedStrategy<DhtUdpBindScope> {
    sample::select(DhtUdpBindScope::ALL.to_vec()).boxed()
}

fn arb_max_candidates_per_query() -> BoxedStrategy<DiscoveryPerSourceCandidateLimit> {
    prop_oneof![
        Just(MIN_CANDIDATES_PER_SOURCE_LIMIT),
        Just(DEFAULT_MAX_CANDIDATES_PER_QUERY),
        Just(MAX_CANDIDATES_PER_SOURCE_LIMIT),
        MIN_CANDIDATES_PER_SOURCE_LIMIT..=MAX_CANDIDATES_PER_SOURCE_LIMIT,
    ]
    .prop_map(|limit| {
        build_discovery_per_source_candidate_limit(DiscoveryPerSourceCandidateLimitOverrides {
            limit: Some(limit),
        })
    })
    .boxed()
}

fn arb_query_fan_out() -> BoxedStrategy<u8> {
    prop_oneof![
        Just(MIN_QUERY_FAN_OUT),
        Just(DEFAULT_QUERY_FAN_OUT),
        Just(MAX_QUERY_FAN_OUT),
        MIN_QUERY_FAN_OUT..=MAX_QUERY_FAN_OUT,
    ]
    .boxed()
}

fn arb_max_concurrent_lookups() -> BoxedStrategy<u8> {
    prop_oneof![
        Just(MIN_MAX_CONCURRENT_LOOKUPS),
        Just(DEFAULT_MAX_CONCURRENT_LOOKUPS),
        Just(MAX_MAX_CONCURRENT_LOOKUPS),
        MIN_MAX_CONCURRENT_LOOKUPS..=MAX_MAX_CONCURRENT_LOOKUPS,
    ]
    .boxed()
}

fn arb_max_udp_datagram_bytes() -> BoxedStrategy<u16> {
    prop_oneof![
        Just(MIN_UDP_DATAGRAM_BYTES),
        Just(DEFAULT_MAX_UDP_DATAGRAM_BYTES),
        Just(MAX_UDP_DATAGRAM_BYTES),
        MIN_UDP_DATAGRAM_BYTES..=MAX_UDP_DATAGRAM_BYTES,
    ]
    .boxed()
}

fn arb_call_deadline_millis() -> BoxedStrategy<u64> {
    prop_oneof![
        Just(MIN_CALL_DEADLINE_MILLIS),
        Just(DEFAULT_CALL_DEADLINE_MILLIS),
        Just(MAX_CALL_DEADLINE_MILLIS),
        MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS,
    ]
    .boxed()
}

fn arb_backoff_window_millis() -> BoxedStrategy<(u64, u64)> {
    let initial = prop_oneof![
        Just(MIN_RETRY_INITIAL_BACKOFF_MILLIS),
        Just(DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS),
        Just(MAX_RETRY_INITIAL_BACKOFF_MILLIS),
        MIN_RETRY_INITIAL_BACKOFF_MILLIS..=MAX_RETRY_INITIAL_BACKOFF_MILLIS,
    ];
    initial
        .prop_flat_map(|initial_millis| {
            let min_ceiling = initial_millis.max(MIN_RETRY_BACKOFF_CEILING_MILLIS);
            let default_ceiling = DEFAULT_RETRY_BACKOFF_CEILING_MILLIS.max(min_ceiling);
            prop_oneof![
                Just(min_ceiling),
                Just(default_ceiling),
                Just(MAX_RETRY_BACKOFF_CEILING_MILLIS),
                min_ceiling..=MAX_RETRY_BACKOFF_CEILING_MILLIS,
            ]
            .prop_map(move |ceiling_millis| (initial_millis, ceiling_millis))
        })
        .boxed()
}

fn arb_max_retry_attempts() -> BoxedStrategy<u8> {
    prop_oneof![
        Just(MIN_MAX_RETRY_ATTEMPTS),
        Just(DEFAULT_MAX_RETRY_ATTEMPTS),
        Just(MAX_MAX_RETRY_ATTEMPTS),
        MIN_MAX_RETRY_ATTEMPTS..=MAX_MAX_RETRY_ATTEMPTS,
    ]
    .boxed()
}

/// Deterministic seeded `proptest` strategy generating both `StaticFullCapability` and
/// `SettingsScoped` [`DhtDiscoveryDeclaration`] instances across all three [`DhtUdpBindScope`]
/// variants and valid operational bounds.
pub fn arb_dht_discovery_declaration() -> BoxedStrategy<DhtDiscoveryDeclaration> {
    let static_full = Just(()).prop_map(|()| {
        let deps = build_declare_dht_discovery_deps(Default::default());
        let params = build_declare_dht_discovery_params(Default::default());
        super::declare_dht_discovery(
            &deps,
            params,
            DeclareDhtDiscoveryPayload::StaticFullCapability,
        )
        .expect("static full-capability DHT discovery declaration always succeeds")
        .declaration
    });
    let settings_scoped = (
        arb_udp_bind_scope(),
        arb_max_candidates_per_query(),
        arb_query_fan_out(),
        arb_max_concurrent_lookups(),
        arb_max_udp_datagram_bytes(),
        arb_call_deadline_millis(),
        arb_backoff_window_millis(),
        arb_max_retry_attempts(),
    )
        .prop_map(
            |(
                udp_bind_scope,
                max_candidates_per_query,
                query_fan_out,
                max_concurrent_lookups,
                max_udp_datagram_bytes,
                call_deadline_millis,
                (retry_initial_backoff_millis, retry_backoff_ceiling_millis),
                max_retry_attempts,
            )| {
                let settings = build_dht_discovery_settings(DhtDiscoverySettingsOverrides {
                    udp_bind_scope: Some(udp_bind_scope),
                    max_candidates_per_query: Some(max_candidates_per_query),
                    query_fan_out: Some(query_fan_out),
                    max_concurrent_lookups: Some(max_concurrent_lookups),
                    max_udp_datagram_bytes: Some(max_udp_datagram_bytes),
                    call_deadline_millis: Some(call_deadline_millis),
                    retry_initial_backoff_millis: Some(retry_initial_backoff_millis),
                    retry_backoff_ceiling_millis: Some(retry_backoff_ceiling_millis),
                    max_retry_attempts: Some(max_retry_attempts),
                    ..Default::default()
                });
                let deps = build_declare_dht_discovery_deps(Default::default());
                let params = build_declare_dht_discovery_params(Default::default());
                super::declare_dht_discovery(
                    &deps,
                    params,
                    DeclareDhtDiscoveryPayload::SettingsScoped(settings),
                )
                .expect("settings-scoped DHT discovery declaration with valid settings succeeds")
                .declaration
            },
        );
    prop_oneof![static_full, settings_scoped].boxed()
}
