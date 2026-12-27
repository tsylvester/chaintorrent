//! Reusable `test-support` collaborator-bundle and [`HedgedResolutionStage`] builders for [`super`].

use std::collections::BTreeMap;
use std::sync::Arc;

use cas_port::call::{CasCallDeps, CasCallDepsOverrides, build_cas_call_deps};
use cas_port::reconcile::CasReconcileDeps;
use chain_forms_port::call::{
    ChainFormsCallDeps, ChainFormsCallDepsOverrides, build_chain_forms_call_deps,
};
use chain_port::call::{
    ChainCallDeps, ChainCallDepsConstructorParams, ChainEndpointOrdinal,
    ChainEndpointOrdinalConstructorParamsOverrides, ChainRegisteredEndpoint,
    ChainRegisteredEndpointConstructorParams, build_chain_endpoint_ordinal,
};
use chain_port::declaration::{ChainMemberDeclarationOverrides, build_chain_member_declaration};
use chain_port::ledger_views::ChainIdentifier;
use chain_port::port_substitute::{ChainPortSubstituteOverrides, build_chain_port_substitute};
use chain_port::quorum_view::{
    ReadQuorumViewDeps, ReadQuorumViewDepsOverrides, build_read_quorum_view_deps,
};
use clock_port::call::{
    CallClockDeps, CallClockDepsOverrides, WiredClockMemberOverrides, build_call_clock_deps,
    build_wired_clock_member,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationOverrides, ClockIdentifier, build_clock_declaration,
};
use clock_port::port_substitute::{
    ClockPortSubstituteConstructorParamsOverrides, build_clock_port_substitute,
};
use consumption_stage_port::call::{
    ConsumptionStageCallDeps, ConsumptionStageCallDepsOverrides, build_consumption_stage_call_deps,
};
use custody_port::call::{CustodyCallDeps, CustodyCallDepsOverrides, build_custody_call_deps};
use custody_port::reconcile::CustodyReconcileDeps;
use discovery_port::call::{
    DiscoveryCallDeps, DiscoveryCallDepsOverrides, build_discovery_call_deps,
};
use hashing_port::call::{HashingCallDeps, HashingCallDepsOverrides, build_hashing_call_deps};
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallDepsOverrides,
    IdempotencyStoreRegisteredMemberOverrides, build_idempotency_store_call_deps,
    build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::IdempotencyStoreIdentifier;
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};
use ingest_port::call::{IngestCallDeps, IngestCallDepsOverrides, build_ingest_call_deps};
use resolution_stage_port::declaration::ResolutionOperatingMode;
use seed_host_port::call::{
    SeedHostCallDeps, SeedHostCallDepsOverrides, build_seed_host_call_deps,
};
use seed_host_port::reconcile::SeedHostReconcileDeps;
use storage_port::call::{
    StorageCallDeps, StorageCallDepsConstructorParamsOverrides, build_storage_call_deps,
};
use submission_port::reconcile::SubmissionReconcileDeps;
use transport_port::call::{
    TransportCallDeps, TransportCallDepsOverrides, build_transport_call_deps,
};

use crate::declaration::hedged_resolution_member_declaration;
use crate::settings::{Settings, SettingsConstructorParamsOverrides, build_settings};

use super::interface::{
    HedgedResolutionConstructorParams, HedgedResolutionDeps, HedgedResolutionLocalDeps,
    HedgedResolutionRemoteDeps, HedgedResolutionRuntimeConfig, HedgedResolutionStage,
    OwnedSubmissionMemberMap,
};
pub use super::mock_configs::{
    HedgedResolutionInnerReconcileConfigOverrides, HedgedResolutionLocalRuntimeConfigOverrides,
    HedgedResolutionRemoteRuntimeConfigOverrides, HedgedResolutionRuntimeConfigOverrides,
    build_hedged_resolution_inner_reconcile_config, build_hedged_resolution_local_runtime_config,
    build_hedged_resolution_remote_runtime_config, build_hedged_resolution_runtime_config,
};

fn default_clock_deps() -> CallClockDeps {
    let decl = build_clock_declaration(ClockDeclarationOverrides {
        identifier: Some(ClockIdentifier::OsClock),
        granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
        ..ClockDeclarationOverrides::default()
    });
    let sub = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        declaration: Some(decl.clone()),
        ..ClockPortSubstituteConstructorParamsOverrides::default()
    });
    let member = build_wired_clock_member(
        Box::new(sub),
        WiredClockMemberOverrides {
            declaration: Some(decl),
        },
    );
    build_call_clock_deps(
        BTreeMap::from([(ClockIdentifier::OsClock, member)]),
        CallClockDepsOverrides::default(),
    )
}

fn default_quorum_view_deps() -> ReadQuorumViewDeps {
    let ordinal: ChainEndpointOrdinal =
        build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides {
            ordinal: Some(0_u8),
        });
    let sub = build_chain_port_substitute(ChainPortSubstituteOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        ..ChainPortSubstituteOverrides::default()
    });
    let endpoint =
        match ChainRegisteredEndpoint::try_new(ChainRegisteredEndpointConstructorParams {
            endpoint_ordinal: ordinal,
            declaration: build_chain_member_declaration(ChainMemberDeclarationOverrides::default()),
            port: Arc::new(sub),
        }) {
            Ok(ep) => ep,
            Err(_) => unreachable!("default ChainRegisteredEndpoint with Base substitute is valid"),
        };
    let chain_deps = match ChainCallDeps::try_new(ChainCallDepsConstructorParams {
        endpoints: vec![endpoint],
    }) {
        Ok(deps) => deps,
        Err(_) => unreachable!("ChainCallDeps with one registered endpoint is valid"),
    };
    build_read_quorum_view_deps(
        chain_deps,
        default_clock_deps(),
        ReadQuorumViewDepsOverrides::default(),
    )
}

fn default_idempotency_store_deps() -> IdempotencyStoreCallDeps {
    let sub = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides::default(),
    );
    let member = build_idempotency_store_registered_member(
        Arc::new(sub),
        IdempotencyStoreRegisteredMemberOverrides::default(),
    );
    build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
        members: Some(BTreeMap::from([(IdempotencyStoreIdentifier::Redb, member)])),
    })
}

/// Field-level overrides for [`build_hedged_resolution_local_deps`].
#[derive(Default)]
pub struct HedgedResolutionLocalDepsOverrides {
    /// Override for [`HedgedResolutionLocalDeps::cas`].
    pub cas: Option<CasCallDeps>,
    /// Override for [`HedgedResolutionLocalDeps::ingest`].
    pub ingest: Option<IngestCallDeps>,
    /// Override for [`HedgedResolutionLocalDeps::hashing`].
    pub hashing: Option<HashingCallDeps>,
    /// Override for [`HedgedResolutionLocalDeps::storage`].
    pub storage: Option<StorageCallDeps>,
    /// Override for [`HedgedResolutionLocalDeps::clock`].
    pub clock: Option<CallClockDeps>,
}

/// Builds a valid [`HedgedResolutionLocalDeps`] using upstream `test-support` builders.
#[must_use]
pub fn build_hedged_resolution_local_deps(
    overrides: HedgedResolutionLocalDepsOverrides,
) -> HedgedResolutionLocalDeps {
    HedgedResolutionLocalDeps {
        cas: overrides
            .cas
            .unwrap_or_else(|| build_cas_call_deps(CasCallDepsOverrides::default())),
        ingest: overrides.ingest.unwrap_or_else(|| {
            build_ingest_call_deps(BTreeMap::new(), IngestCallDepsOverrides::default())
        }),
        hashing: overrides
            .hashing
            .unwrap_or_else(|| build_hashing_call_deps(HashingCallDepsOverrides::default())),
        storage: overrides.storage.unwrap_or_else(|| {
            build_storage_call_deps(StorageCallDepsConstructorParamsOverrides::default())
        }),
        clock: overrides.clock.unwrap_or_else(default_clock_deps),
    }
}

/// Field-level overrides for [`build_hedged_resolution_remote_deps`].
#[derive(Default)]
pub struct HedgedResolutionRemoteDepsOverrides {
    /// Override for [`HedgedResolutionRemoteDeps::idempotency_store`].
    pub idempotency_store: Option<IdempotencyStoreCallDeps>,
    /// Override for [`HedgedResolutionRemoteDeps::chain_forms`].
    pub chain_forms: Option<ChainFormsCallDeps>,
    /// Override for [`HedgedResolutionRemoteDeps::quorum_view`].
    pub quorum_view: Option<ReadQuorumViewDeps>,
    /// Override for [`HedgedResolutionRemoteDeps::consumption_stage`].
    pub consumption_stage: Option<ConsumptionStageCallDeps>,
    /// Override for [`HedgedResolutionRemoteDeps::transport`].
    pub transport: Option<TransportCallDeps>,
    /// Override for [`HedgedResolutionRemoteDeps::discovery`].
    pub discovery: Option<DiscoveryCallDeps>,
    /// Override for [`HedgedResolutionRemoteDeps::seed_host`].
    pub seed_host: Option<SeedHostCallDeps>,
    /// Override for [`HedgedResolutionRemoteDeps::custody`].
    pub custody: Option<CustodyCallDeps>,
    /// Override for [`HedgedResolutionRemoteDeps::submission_members`].
    pub submission_members: Option<OwnedSubmissionMemberMap>,
    /// Override for [`HedgedResolutionRemoteDeps::cas_reconcile`].
    pub cas_reconcile: Option<Option<CasReconcileDeps>>,
    /// Override for [`HedgedResolutionRemoteDeps::seed_host_reconcile`].
    pub seed_host_reconcile: Option<Option<SeedHostReconcileDeps>>,
    /// Override for [`HedgedResolutionRemoteDeps::custody_reconcile`].
    pub custody_reconcile: Option<Option<CustodyReconcileDeps>>,
    /// Override for [`HedgedResolutionRemoteDeps::submission_reconcile`].
    pub submission_reconcile: Option<Option<SubmissionReconcileDeps>>,
}

/// Builds a valid [`HedgedResolutionRemoteDeps`] registering `IdempotencyStoreIdentifier::Redb` and a `Base` chain endpoint.
#[must_use]
pub fn build_hedged_resolution_remote_deps(
    overrides: HedgedResolutionRemoteDepsOverrides,
) -> HedgedResolutionRemoteDeps {
    HedgedResolutionRemoteDeps {
        idempotency_store: overrides
            .idempotency_store
            .unwrap_or_else(default_idempotency_store_deps),
        chain_forms: overrides.chain_forms.unwrap_or_else(|| {
            build_chain_forms_call_deps(BTreeMap::new(), ChainFormsCallDepsOverrides::default())
        }),
        quorum_view: overrides
            .quorum_view
            .unwrap_or_else(default_quorum_view_deps),
        consumption_stage: overrides.consumption_stage.unwrap_or_else(|| {
            build_consumption_stage_call_deps(ConsumptionStageCallDepsOverrides::default())
        }),
        transport: overrides.transport.unwrap_or_else(|| {
            build_transport_call_deps(BTreeMap::new(), TransportCallDepsOverrides)
        }),
        discovery: overrides.discovery.unwrap_or_else(|| {
            build_discovery_call_deps(BTreeMap::new(), DiscoveryCallDepsOverrides)
        }),
        seed_host: overrides.seed_host.unwrap_or_else(|| {
            build_seed_host_call_deps(BTreeMap::new(), SeedHostCallDepsOverrides)
        }),
        custody: overrides
            .custody
            .unwrap_or_else(|| build_custody_call_deps(CustodyCallDepsOverrides::default())),
        submission_members: overrides.submission_members.unwrap_or_default(),
        cas_reconcile: overrides.cas_reconcile.unwrap_or(None),
        seed_host_reconcile: overrides.seed_host_reconcile.unwrap_or(None),
        custody_reconcile: overrides.custody_reconcile.unwrap_or(None),
        submission_reconcile: overrides.submission_reconcile.unwrap_or(None),
    }
}

/// Field-level overrides for [`build_hedged_resolution_deps`].
#[derive(Default)]
pub struct HedgedResolutionDepsOverrides {
    /// Override for [`HedgedResolutionDeps::local`].
    pub local: Option<HedgedResolutionLocalDeps>,
    /// Override for [`HedgedResolutionDeps::remote`].
    pub remote: Option<Option<HedgedResolutionRemoteDeps>>,
}

/// Builds a valid [`HedgedResolutionDeps`] defaulting to `DefaultHedged` (`remote: Some(...)`).
#[must_use]
pub fn build_hedged_resolution_deps(
    overrides: HedgedResolutionDepsOverrides,
) -> HedgedResolutionDeps {
    HedgedResolutionDeps {
        local: overrides.local.unwrap_or_else(|| {
            build_hedged_resolution_local_deps(HedgedResolutionLocalDepsOverrides::default())
        }),
        remote: overrides.remote.unwrap_or_else(|| {
            Some(build_hedged_resolution_remote_deps(
                HedgedResolutionRemoteDepsOverrides::default(),
            ))
        }),
    }
}

/// Field-level overrides for [`build_hedged_resolution_constructor_params`] and [`build_hedged_resolution_stage`].
#[derive(Default)]
pub struct HedgedResolutionConstructorParamsOverrides {
    /// Override for [`HedgedResolutionConstructorParams::settings`].
    pub settings: Option<Settings>,
    /// Override for [`HedgedResolutionConstructorParams::runtime_config`].
    pub runtime_config: Option<HedgedResolutionRuntimeConfig>,
    /// Override for [`HedgedResolutionConstructorParams::deps`].
    pub deps: Option<HedgedResolutionDeps>,
}

/// Builds valid [`HedgedResolutionConstructorParams`] matching `settings.operating_mode()` when `runtime_config` or `deps` is omitted.
#[must_use]
pub fn build_hedged_resolution_constructor_params(
    overrides: HedgedResolutionConstructorParamsOverrides,
) -> HedgedResolutionConstructorParams {
    let settings = overrides
        .settings
        .unwrap_or_else(|| build_settings(SettingsConstructorParamsOverrides::default()));
    let is_cache_only = settings.operating_mode() == ResolutionOperatingMode::CacheOnly;
    let runtime_config = overrides.runtime_config.unwrap_or_else(|| {
        build_hedged_resolution_runtime_config(HedgedResolutionRuntimeConfigOverrides {
            remote: if is_cache_only { Some(None) } else { None },
            ..HedgedResolutionRuntimeConfigOverrides::default()
        })
    });
    let deps = overrides.deps.unwrap_or_else(|| {
        build_hedged_resolution_deps(HedgedResolutionDepsOverrides {
            remote: if is_cache_only { Some(None) } else { None },
            ..HedgedResolutionDepsOverrides::default()
        })
    });
    HedgedResolutionConstructorParams {
        settings,
        runtime_config,
        deps,
    }
}

/// Builds a validated [`HedgedResolutionStage`] for tests and downstream `test-support` callers.
#[must_use]
pub fn build_hedged_resolution_stage(
    overrides: HedgedResolutionConstructorParamsOverrides,
) -> HedgedResolutionStage {
    let params = build_hedged_resolution_constructor_params(overrides);
    match HedgedResolutionStage::try_new(params) {
        Ok(stage) => stage,
        Err(_) => {
            let fallback = build_hedged_resolution_constructor_params(
                HedgedResolutionConstructorParamsOverrides::default(),
            );
            HedgedResolutionStage {
                settings: fallback.settings,
                declaration: hedged_resolution_member_declaration(),
                runtime_config: fallback.runtime_config,
                deps: fallback.deps,
            }
        }
    }
}
