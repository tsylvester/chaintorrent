//! Reusable `test-support` builders, production-typed function mock, and deterministic seeded
//! `proptest` declaration generator for [`super`].

#![allow(clippy::expect_used)]

use std::num::NonZeroU8;

use discovery_port::declaration::{
    DiscoveryCrashRepetition, DiscoveryDeclaration, DiscoveryDeclarationConstructorParams,
    DiscoveryEffectPosture, DiscoveryIdentifier, DiscoveryInnerServiceExpectation,
    DiscoveryLocatorQueryForm, DiscoveryPerSourceCandidateLimit, MAX_CANDIDATES_PER_SOURCE_LIMIT,
    NonZeroU8PerSourceCandidateLimitParams,
};
use proptest::prelude::{BoxedStrategy, Just, Strategy};
use proptest::prop_oneof;
use proptest::sample;
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind};

use crate::settings::{
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_MAX_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF_CEILING_MILLIS,
    DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS, LocalDiscoverySettingsOverrides, LocalInterfaceScope,
    MAX_CALL_DEADLINE_MILLIS, MAX_MAX_RETRY_ATTEMPTS, MAX_RETRY_BACKOFF_CEILING_MILLIS,
    MAX_RETRY_INITIAL_BACKOFF_MILLIS, MIN_CALL_DEADLINE_MILLIS, MIN_MAX_RETRY_ATTEMPTS,
    MIN_RETRY_BACKOFF_CEILING_MILLIS, MIN_RETRY_INITIAL_BACKOFF_MILLIS,
    build_local_discovery_settings,
};

use super::interface::{
    DeclareLocalDiscoveryDeps, DeclareLocalDiscoveryParams, DeclareLocalDiscoveryPayload,
    DeclareLocalDiscoveryReturn, DeclareLocalDiscoverySuccessReturn, LocalDiscoveryDeclaration,
    LocalDiscoveryDeclarationConstructorParams, LocalDiscoveryDeclarationScopeKind,
};

fn build_full_catalog_member_declaration() -> DiscoveryDeclaration {
    DiscoveryDeclaration::try_new(DiscoveryDeclarationConstructorParams {
        identifier: DiscoveryIdentifier::Local,
        accepted_query_forms: DiscoveryLocatorQueryForm::ALL.into_iter().collect(),
        emission_policy: CandidatePeerPolicy::ObservedUnfiltered,
        supported_output_codecs: SwarmCodecKind::ALL.into_iter().collect(),
        max_candidates_per_query: MAX_CANDIDATES_PER_SOURCE_LIMIT,
        inner_service_expectation: DiscoveryInnerServiceExpectation::None,
        effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
        crash_repetition: DiscoveryCrashRepetition::SafeIdempotentRetry,
        can_raise_post_admission_failure: true,
    })
    .expect("full catalog DiscoveryDeclaration satisfies all discovery-port declaration invariants")
}

/// Optional field overrides for [`build_declare_local_discovery_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeclareLocalDiscoveryDepsOverrides {}

/// Builds a valid fieldless [`DeclareLocalDiscoveryDeps`] instance.
#[must_use]
pub const fn build_declare_local_discovery_deps(
    overrides: DeclareLocalDiscoveryDepsOverrides,
) -> DeclareLocalDiscoveryDeps {
    let DeclareLocalDiscoveryDepsOverrides {} = overrides;
    DeclareLocalDiscoveryDeps {}
}

/// Optional field overrides for [`build_declare_local_discovery_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeclareLocalDiscoveryParamsOverrides {}

/// Builds a valid fieldless [`DeclareLocalDiscoveryParams`] instance.
#[must_use]
pub const fn build_declare_local_discovery_params(
    overrides: DeclareLocalDiscoveryParamsOverrides,
) -> DeclareLocalDiscoveryParams {
    let DeclareLocalDiscoveryParamsOverrides {} = overrides;
    DeclareLocalDiscoveryParams {}
}

/// Optional field overrides for [`build_local_discovery_declaration_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalDiscoveryDeclarationConstructorParamsOverrides {
    /// Optional replacement scope kind.
    pub scope_kind: Option<LocalDiscoveryDeclarationScopeKind>,
    /// Optional replacement upstream [`DiscoveryDeclaration`].
    pub member_declaration: Option<DiscoveryDeclaration>,
    /// Optional replacement LAN interface scope.
    pub interface_scope: Option<LocalInterfaceScope>,
    /// Optional replacement per-query call deadline in milliseconds.
    pub call_deadline_millis: Option<u64>,
    /// Optional replacement initial retry backoff in milliseconds.
    pub retry_initial_backoff_millis: Option<u64>,
    /// Optional replacement retry backoff ceiling in milliseconds.
    pub retry_backoff_ceiling_millis: Option<u64>,
    /// Optional replacement maximum retry attempts.
    pub max_retry_attempts: Option<u8>,
}

/// Builds valid [`LocalDiscoveryDeclarationConstructorParams`] defaulting to the unnarrowed `StaticFullCapability` catalog ceiling.
#[must_use]
pub fn build_local_discovery_declaration_constructor_params(
    overrides: LocalDiscoveryDeclarationConstructorParamsOverrides,
) -> LocalDiscoveryDeclarationConstructorParams {
    LocalDiscoveryDeclarationConstructorParams {
        scope_kind: overrides
            .scope_kind
            .unwrap_or(LocalDiscoveryDeclarationScopeKind::StaticFullCapability),
        member_declaration: overrides
            .member_declaration
            .unwrap_or_else(build_full_catalog_member_declaration),
        interface_scope: overrides
            .interface_scope
            .unwrap_or(LocalInterfaceScope::AllLocalInterfaces),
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

/// Optional field overrides for [`build_local_discovery_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalDiscoveryDeclarationOverrides {
    /// Optional replacement scope kind.
    pub scope_kind: Option<LocalDiscoveryDeclarationScopeKind>,
    /// Optional replacement upstream [`DiscoveryDeclaration`].
    pub member_declaration: Option<DiscoveryDeclaration>,
    /// Optional replacement LAN interface scope.
    pub interface_scope: Option<LocalInterfaceScope>,
    /// Optional replacement per-query call deadline in milliseconds.
    pub call_deadline_millis: Option<u64>,
    /// Optional replacement initial retry backoff in milliseconds.
    pub retry_initial_backoff_millis: Option<u64>,
    /// Optional replacement retry backoff ceiling in milliseconds.
    pub retry_backoff_ceiling_millis: Option<u64>,
    /// Optional replacement maximum retry attempts.
    pub max_retry_attempts: Option<u8>,
}

/// Builds a validated [`LocalDiscoveryDeclaration`] through [`LocalDiscoveryDeclaration::try_new`].
#[must_use]
pub fn build_local_discovery_declaration(
    overrides: LocalDiscoveryDeclarationOverrides,
) -> LocalDiscoveryDeclaration {
    let params = build_local_discovery_declaration_constructor_params(
        LocalDiscoveryDeclarationConstructorParamsOverrides {
            scope_kind: overrides.scope_kind,
            member_declaration: overrides.member_declaration,
            interface_scope: overrides.interface_scope,
            call_deadline_millis: overrides.call_deadline_millis,
            retry_initial_backoff_millis: overrides.retry_initial_backoff_millis,
            retry_backoff_ceiling_millis: overrides.retry_backoff_ceiling_millis,
            max_retry_attempts: overrides.max_retry_attempts,
        },
    );
    LocalDiscoveryDeclaration::try_new(params)
        .expect("built LocalDiscoveryDeclarationOverrides satisfy all declaration invariants")
}

/// Optional field overrides for [`build_declare_local_discovery_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeclareLocalDiscoverySuccessReturnOverrides {
    /// Optional replacement [`LocalDiscoveryDeclaration`].
    pub declaration: Option<LocalDiscoveryDeclaration>,
}

/// Builds a valid [`DeclareLocalDiscoverySuccessReturn`] instance.
#[must_use]
pub fn build_declare_local_discovery_success_return(
    overrides: DeclareLocalDiscoverySuccessReturnOverrides,
) -> DeclareLocalDiscoverySuccessReturn {
    DeclareLocalDiscoverySuccessReturn {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_local_discovery_declaration(Default::default())),
    }
}

/// Production-typed function mock implementing [`super::DeclareLocalDiscoveryFn`] and returning a built static full-capability declaration.
pub fn mock_declare_local_discovery(
    _deps: &DeclareLocalDiscoveryDeps,
    _params: DeclareLocalDiscoveryParams,
    _payload: DeclareLocalDiscoveryPayload,
) -> DeclareLocalDiscoveryReturn {
    Ok(build_declare_local_discovery_success_return(
        Default::default(),
    ))
}

fn arb_interface_scope() -> BoxedStrategy<LocalInterfaceScope> {
    sample::select(LocalInterfaceScope::ALL.to_vec()).boxed()
}

fn arb_candidate_limit() -> BoxedStrategy<DiscoveryPerSourceCandidateLimit> {
    prop_oneof![
        Just(DiscoveryPerSourceCandidateLimit::MIN),
        Just(DiscoveryPerSourceCandidateLimit::MAX),
        (1_u8..=u8::MAX).prop_map(|raw| {
            let nz = NonZeroU8::new(raw).expect("range 1..=255 is non-zero");
            DiscoveryPerSourceCandidateLimit::from_non_zero_u8(
                NonZeroU8PerSourceCandidateLimitParams { limit: nz },
            )
        }),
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

fn arb_retry_backoff_window() -> BoxedStrategy<(u64, u64)> {
    let initial = prop_oneof![
        Just(MIN_RETRY_INITIAL_BACKOFF_MILLIS),
        Just(DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS),
        Just(MAX_RETRY_INITIAL_BACKOFF_MILLIS),
        MIN_RETRY_INITIAL_BACKOFF_MILLIS..=MAX_RETRY_INITIAL_BACKOFF_MILLIS,
    ];
    initial
        .prop_flat_map(|initial_millis| {
            let min_ceiling = initial_millis.max(MIN_RETRY_BACKOFF_CEILING_MILLIS);
            let ceiling = prop_oneof![
                Just(min_ceiling),
                Just(DEFAULT_RETRY_BACKOFF_CEILING_MILLIS.max(min_ceiling)),
                Just(MAX_RETRY_BACKOFF_CEILING_MILLIS),
                min_ceiling..=MAX_RETRY_BACKOFF_CEILING_MILLIS,
            ];
            (Just(initial_millis), ceiling)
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

/// Deterministic seeded `proptest` strategy generating both `StaticFullCapability` and `SettingsScoped` [`LocalDiscoveryDeclaration`] instances across all three `LocalInterfaceScope` variants and valid candidate-limit, deadline, and backoff bounds.
pub fn arb_local_discovery_declaration() -> BoxedStrategy<LocalDiscoveryDeclaration> {
    let static_full = Just(()).prop_map(|()| {
        let deps = build_declare_local_discovery_deps(Default::default());
        let params = build_declare_local_discovery_params(Default::default());
        super::declare_local_discovery(
            &deps,
            params,
            DeclareLocalDiscoveryPayload::StaticFullCapability,
        )
        .expect("static full-capability local discovery declaration always succeeds")
        .declaration
    });
    let settings_scoped = (
        arb_interface_scope(),
        arb_candidate_limit(),
        arb_call_deadline_millis(),
        arb_retry_backoff_window(),
        arb_max_retry_attempts(),
    )
        .prop_map(
            |(
                interface_scope,
                max_candidates_per_query,
                call_deadline_millis,
                (retry_initial_backoff_millis, retry_backoff_ceiling_millis),
                max_retry_attempts,
            )| {
                let settings = build_local_discovery_settings(LocalDiscoverySettingsOverrides {
                    schema_version: None,
                    interface_scope: Some(interface_scope),
                    max_candidates_per_query: Some(max_candidates_per_query),
                    call_deadline_millis: Some(call_deadline_millis),
                    retry_initial_backoff_millis: Some(retry_initial_backoff_millis),
                    retry_backoff_ceiling_millis: Some(retry_backoff_ceiling_millis),
                    max_retry_attempts: Some(max_retry_attempts),
                });
                let deps = build_declare_local_discovery_deps(Default::default());
                let params = build_declare_local_discovery_params(Default::default());
                super::declare_local_discovery(
                    &deps,
                    params,
                    DeclareLocalDiscoveryPayload::SettingsScoped(settings),
                )
                .expect("settings-scoped local discovery declaration always succeeds")
                .declaration
            },
        );
    prop_oneof![static_full, settings_scoped].boxed()
}
