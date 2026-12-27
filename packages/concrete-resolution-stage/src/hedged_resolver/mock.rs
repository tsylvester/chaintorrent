//! Test-only owned-object `<Type>Overrides`, `build_<type>` builders, and exact-signature function mocks for [`super`].

use std::future::ready;

use cas_port::call::{CasCallDeps, CasCallParams, CasCallParamsOverrides, build_cas_call_params};
use cas_port::declaration::{
    CasCiphertextIsolationForm, CasEvictionFormDescriptor, CasHitAccessBoundaryForm,
    CasOperationKind, CasQuotaFormDescriptor, CasStagePlanParams, CasSymlinkPolicyForm,
};
use chain_port::quorum_view::{
    ReadQuorumViewDeps, ReadQuorumViewParams, ReadQuorumViewParamsOverrides,
    build_read_quorum_view_params,
};
use clock_port::call::{
    CallClockDeps, CallClockParams, CallClockParamsOverrides, build_call_clock_params,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockRequestForm, ClockStagePlanParams, RetryBackoffBoundsOverrides,
    build_retry_backoff_bounds,
};
use consumption_stage_port::call::{
    ConsumptionStageCallDeps, ConsumptionStageCallParams, ConsumptionStageCallParamsOverrides,
    build_consumption_stage_call_params,
};
use consumption_stage_port::declaration::{
    ConsumptionOperationKind, ConsumptionStagePlanParamsConstructorParamsOverrides,
    build_consumption_stage_plan_params,
};
use custody_port::call::{
    CustodyCallDeps, CustodyCallParams, CustodyCallParamsOverrides, build_custody_call_params,
};
use custody_port::declaration::{
    CustodyOperationKind, CustodyStagePlanParamsOverrides, build_custody_stage_plan_params,
};
use discovery_port::call::{
    DiscoveryCallDeps, DiscoveryCallParams, DiscoveryCallParamsOverrides,
    build_discovery_call_params,
};
use hashing_port::call::{
    HashingCallDeps, HashingCallParams, HashingCallParamsOverrides, build_hashing_call_params,
};
use ingest_port::call::{
    IngestCallDeps, IngestCallParams, IngestCallParamsOverrides, build_ingest_call_params,
};
use resolution_stage_port::declaration::{
    ResolutionOperatingMode, ResolutionStageExecutionContext,
    ResolutionStageExecutionContextConstructorParamsOverrides, ResolutionStagePlanParameters,
    ResolvePackageInput, ResolvePackageInputOverrides,
    ResolvedPackageOutputConstructorParamsOverrides, SynthesizeOutagePackumentInput,
    SynthesizeOutagePackumentInputOverrides,
    SynthesizedOutagePackumentOutputConstructorParamsOverrides,
    build_resolution_stage_execution_context, build_resolve_package_input,
    build_resolved_package_output, build_synthesize_outage_packument_input,
    build_synthesized_outage_packument_output,
};
use storage_port::call::{
    StorageCallDeps, StorageCallParams, StorageCallParamsOverrides, build_storage_call_params,
};
use storage_port::declaration::{
    StoragePlanParams, StoragePlanParamsConstructorParams, StorageSchemaVersion,
    StorageStageOperationPlan, StorageTableSchemaForm, StorageTransactionMode,
};
use transport_port::call::{
    TransportCallDeps, TransportCallParams, TransportCallParamsOverrides,
    build_transport_call_params,
};

use crate::settings::Settings;

use super::interface::{
    CacheOnlyResolverDeps, HedgedResolverDeps, HedgedResolverRemoteDeps, LocalResolutionCallConfig,
    RemoteResolutionCallConfig, ResolvePackageFuture, ResolvePackageParams, ResolvePackagePayload,
    SynthesizeOutagePackumentFuture, SynthesizeOutagePackumentParams,
    SynthesizeOutagePackumentPayload,
};

/// Fieldless overrides struct for [`build_cache_only_resolver_deps`] (all port-deps borrows are handed).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CacheOnlyResolverDepsOverrides {}

/// Builds [`CacheOnlyResolverDeps`] taking handed local/ingest port-deps borrows ahead of `overrides`.
#[must_use]
pub(crate) fn build_cache_only_resolver_deps<'a>(
    cas_deps: &'a CasCallDeps,
    ingest_deps: &'a IngestCallDeps,
    hashing_deps: &'a HashingCallDeps,
    storage_deps: &'a StorageCallDeps,
    clock_deps: &'a CallClockDeps,
    overrides: CacheOnlyResolverDepsOverrides,
) -> CacheOnlyResolverDeps<'a> {
    let CacheOnlyResolverDepsOverrides {} = overrides;
    CacheOnlyResolverDeps {
        cas_deps,
        ingest_deps,
        hashing_deps,
        storage_deps,
        clock_deps,
    }
}

/// Fieldless overrides struct for [`build_hedged_resolver_remote_deps`] (all port-deps borrows are handed).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct HedgedResolverRemoteDepsOverrides {}

/// Builds [`HedgedResolverRemoteDeps`] taking handed remote port-deps borrows ahead of `overrides`.
#[must_use]
pub(crate) fn build_hedged_resolver_remote_deps<'a>(
    consumption_stage_deps: &'a ConsumptionStageCallDeps,
    quorum_view_deps: &'a ReadQuorumViewDeps,
    transport_deps: &'a TransportCallDeps,
    discovery_deps: &'a DiscoveryCallDeps,
    custody_deps: &'a CustodyCallDeps,
    overrides: HedgedResolverRemoteDepsOverrides,
) -> HedgedResolverRemoteDeps<'a> {
    let HedgedResolverRemoteDepsOverrides {} = overrides;
    HedgedResolverRemoteDeps {
        consumption_stage_deps,
        quorum_view_deps,
        transport_deps,
        discovery_deps,
        custody_deps,
    }
}

/// Field-level overrides for [`build_hedged_resolver_deps`].
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct HedgedResolverDepsOverrides<'a> {
    /// Override for [`HedgedResolverDeps::remote_deps`].
    pub remote_deps: Option<Option<HedgedResolverRemoteDeps<'a>>>,
}

/// Builds [`HedgedResolverDeps`] taking handed `local_deps` ahead of `overrides`.
#[must_use]
pub(crate) fn build_hedged_resolver_deps<'a>(
    local_deps: CacheOnlyResolverDeps<'a>,
    overrides: HedgedResolverDepsOverrides<'a>,
) -> HedgedResolverDeps<'a> {
    HedgedResolverDeps {
        local_deps,
        remote_deps: overrides.remote_deps.unwrap_or(None),
    }
}

/// Field-level overrides for [`build_local_resolution_call_config`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct LocalResolutionCallConfigOverrides {
    /// Override for [`LocalResolutionCallConfig::cas_serve_params`].
    pub cas_serve_params: Option<CasCallParams>,
    /// Override for [`LocalResolutionCallConfig::cas_commit_params`].
    pub cas_commit_params: Option<CasCallParams>,
    /// Override for [`LocalResolutionCallConfig::ingest_fetch_params`].
    pub ingest_fetch_params: Option<IngestCallParams>,
    /// Override for [`LocalResolutionCallConfig::hashing_commit_params`].
    pub hashing_commit_params: Option<HashingCallParams>,
    /// Override for [`LocalResolutionCallConfig::storage_dead_root_params`].
    pub storage_dead_root_params: Option<StorageCallParams>,
    /// Override for [`LocalResolutionCallConfig::clock_read_params`].
    pub clock_read_params: Option<CallClockParams>,
    /// Override for [`LocalResolutionCallConfig::clock_wait_params`].
    pub clock_wait_params: Option<CallClockParams>,
}

/// Builds a valid [`LocalResolutionCallConfig`] using upstream `test-support` call-param builders.
#[must_use]
pub(crate) fn build_local_resolution_call_config(
    overrides: LocalResolutionCallConfigOverrides,
) -> LocalResolutionCallConfig {
    let default_serve = build_cas_call_params(CasCallParamsOverrides {
        plan_params: Some(CasStagePlanParams {
            operation: CasOperationKind::ServeHit,
            requested_finality: None,
            finalizer_wired: false,
            compensation_wired: false,
            admit_crash_repetition: false,
            quota_form: CasQuotaFormDescriptor::UnboundedRetention,
            eviction_form: CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
            symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
            ciphertext_isolation: CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
            hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
            declared_tarball_byte_ceiling: None,
        }),
        ..CasCallParamsOverrides::default()
    });
    let default_wait = build_call_clock_params(CallClockParamsOverrides {
        plan_params: Some(ClockStagePlanParams {
            required_authority_scope: ClockAuthorityScope::MonotonicReadAndWait,
            requested_form: ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
                RetryBackoffBoundsOverrides::default(),
            )),
        }),
        ..CallClockParamsOverrides::default()
    });
    let default_storage_dead_root = build_storage_call_params(StorageCallParamsOverrides {
        plan_params: StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
            operation_plan: StorageStageOperationPlan::Transaction {
                expected_table_schema: StorageTableSchemaForm::Resolutions {
                    schema_version: StorageSchemaVersion::V1,
                },
                required_mode: StorageTransactionMode::ReadWriteAtomic,
                requires_fencing_token: false,
                max_batch_operations: 1_u16,
            },
        })
        .ok(),
        ..StorageCallParamsOverrides::default()
    });
    LocalResolutionCallConfig {
        cas_serve_params: overrides.cas_serve_params.unwrap_or(default_serve),
        cas_commit_params: overrides
            .cas_commit_params
            .unwrap_or_else(|| build_cas_call_params(CasCallParamsOverrides::default())),
        ingest_fetch_params: overrides
            .ingest_fetch_params
            .unwrap_or_else(|| build_ingest_call_params(IngestCallParamsOverrides::default())),
        hashing_commit_params: overrides
            .hashing_commit_params
            .unwrap_or_else(|| build_hashing_call_params(HashingCallParamsOverrides::default())),
        storage_dead_root_params: overrides
            .storage_dead_root_params
            .unwrap_or(default_storage_dead_root),
        clock_read_params: overrides
            .clock_read_params
            .unwrap_or_else(|| build_call_clock_params(CallClockParamsOverrides::default())),
        clock_wait_params: overrides.clock_wait_params.unwrap_or(default_wait),
    }
}

/// Field-level overrides for [`build_remote_resolution_call_config`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RemoteResolutionCallConfigOverrides {
    /// Override for [`RemoteResolutionCallConfig::chain_quorum_params`].
    pub chain_quorum_params: Option<ReadQuorumViewParams>,
    /// Override for [`RemoteResolutionCallConfig::discovery_params`].
    pub discovery_params: Option<DiscoveryCallParams>,
    /// Override for [`RemoteResolutionCallConfig::transport_acquire_params`].
    pub transport_acquire_params: Option<TransportCallParams>,
    /// Override for [`RemoteResolutionCallConfig::custody_read_params`].
    pub custody_read_params: Option<CustodyCallParams>,
    /// Override for [`RemoteResolutionCallConfig::consumption_authorize_params`].
    pub consumption_authorize_params: Option<ConsumptionStageCallParams>,
    /// Override for [`RemoteResolutionCallConfig::consumption_decrypt_params`].
    pub consumption_decrypt_params: Option<ConsumptionStageCallParams>,
}

/// Builds a valid [`RemoteResolutionCallConfig`] using upstream `test-support` call-param builders.
#[must_use]
pub(crate) fn build_remote_resolution_call_config(
    overrides: RemoteResolutionCallConfigOverrides,
) -> RemoteResolutionCallConfig {
    RemoteResolutionCallConfig {
        chain_quorum_params: overrides.chain_quorum_params.unwrap_or_else(|| {
            build_read_quorum_view_params(ReadQuorumViewParamsOverrides::default())
        }),
        discovery_params: overrides.discovery_params.unwrap_or_else(|| {
            build_discovery_call_params(DiscoveryCallParamsOverrides::default())
        }),
        transport_acquire_params: overrides.transport_acquire_params.unwrap_or_else(|| {
            build_transport_call_params(TransportCallParamsOverrides::default())
        }),
        custody_read_params: overrides.custody_read_params.unwrap_or_else(|| {
            build_custody_call_params(CustodyCallParamsOverrides {
                plan_params: Some(build_custody_stage_plan_params(
                    CustodyStagePlanParamsOverrides {
                        operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
                        ..CustodyStagePlanParamsOverrides::default()
                    },
                )),
                ..CustodyCallParamsOverrides::default()
            })
        }),
        consumption_authorize_params: overrides.consumption_authorize_params.unwrap_or_else(|| {
            build_consumption_stage_call_params(ConsumptionStageCallParamsOverrides {
                plan_params: Some(build_consumption_stage_plan_params(
                    ConsumptionStagePlanParamsConstructorParamsOverrides {
                        operation: Some(ConsumptionOperationKind::AuthorizeAttempt),
                        ..ConsumptionStagePlanParamsConstructorParamsOverrides::default()
                    },
                )),
                ..ConsumptionStageCallParamsOverrides::default()
            })
        }),
        consumption_decrypt_params: overrides.consumption_decrypt_params.unwrap_or_else(|| {
            build_consumption_stage_call_params(ConsumptionStageCallParamsOverrides {
                plan_params: Some(build_consumption_stage_plan_params(
                    ConsumptionStagePlanParamsConstructorParamsOverrides {
                        operation: Some(ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup),
                        ..ConsumptionStagePlanParamsConstructorParamsOverrides::default()
                    },
                )),
                ..ConsumptionStageCallParamsOverrides::default()
            })
        }),
    }
}

/// Field-level overrides for [`build_resolve_package_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ResolvePackageParamsOverrides {
    /// Override for [`ResolvePackageParams::local_config`].
    pub local_config: Option<LocalResolutionCallConfig>,
    /// Override for [`ResolvePackageParams::remote_config`].
    pub remote_config: Option<Option<RemoteResolutionCallConfig>>,
}

/// Builds [`ResolvePackageParams`] borrowing `settings` and `plan_parameters`.
#[must_use]
pub(crate) fn build_resolve_package_params<'a>(
    settings: &'a Settings,
    plan_parameters: &'a ResolutionStagePlanParameters,
    overrides: ResolvePackageParamsOverrides,
) -> ResolvePackageParams<'a> {
    let default_remote = match settings.operating_mode() {
        ResolutionOperatingMode::DefaultHedged => Some(build_remote_resolution_call_config(
            RemoteResolutionCallConfigOverrides::default(),
        )),
        ResolutionOperatingMode::CacheOnly => None,
    };
    ResolvePackageParams {
        settings,
        plan_parameters,
        local_config: overrides.local_config.unwrap_or_else(|| {
            build_local_resolution_call_config(LocalResolutionCallConfigOverrides::default())
        }),
        remote_config: overrides.remote_config.unwrap_or(default_remote),
    }
}

/// Field-level overrides for [`build_resolve_package_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ResolvePackagePayloadOverrides {
    /// Override for [`ResolvePackagePayload::execution_context`].
    pub execution_context: Option<ResolutionStageExecutionContext>,
    /// Override for [`ResolvePackagePayload::input`].
    pub input: Option<ResolvePackageInput>,
}

/// Builds a valid [`ResolvePackagePayload`] using upstream execution-context and input builders.
#[must_use]
pub(crate) fn build_resolve_package_payload(
    overrides: ResolvePackagePayloadOverrides,
) -> ResolvePackagePayload {
    ResolvePackagePayload {
        execution_context: overrides.execution_context.unwrap_or_else(|| {
            build_resolution_stage_execution_context(
                ResolutionStageExecutionContextConstructorParamsOverrides::default(),
            )
        }),
        input: overrides.input.unwrap_or_else(|| {
            build_resolve_package_input(ResolvePackageInputOverrides::default())
        }),
    }
}

/// Field-level overrides for [`build_synthesize_outage_packument_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SynthesizeOutagePackumentParamsOverrides {
    /// Override for [`SynthesizeOutagePackumentParams::local_config`].
    pub local_config: Option<LocalResolutionCallConfig>,
    /// Override for [`SynthesizeOutagePackumentParams::remote_config`].
    pub remote_config: Option<Option<RemoteResolutionCallConfig>>,
}

/// Builds [`SynthesizeOutagePackumentParams`] borrowing `settings` and `plan_parameters`.
#[must_use]
pub(crate) fn build_synthesize_outage_packument_params<'a>(
    settings: &'a Settings,
    plan_parameters: &'a ResolutionStagePlanParameters,
    overrides: SynthesizeOutagePackumentParamsOverrides,
) -> SynthesizeOutagePackumentParams<'a> {
    let default_remote = match settings.operating_mode() {
        ResolutionOperatingMode::DefaultHedged => Some(build_remote_resolution_call_config(
            RemoteResolutionCallConfigOverrides::default(),
        )),
        ResolutionOperatingMode::CacheOnly => None,
    };
    SynthesizeOutagePackumentParams {
        settings,
        plan_parameters,
        local_config: overrides.local_config.unwrap_or_else(|| {
            build_local_resolution_call_config(LocalResolutionCallConfigOverrides::default())
        }),
        remote_config: overrides.remote_config.unwrap_or(default_remote),
    }
}

/// Field-level overrides for [`build_synthesize_outage_packument_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SynthesizeOutagePackumentPayloadOverrides {
    /// Override for [`SynthesizeOutagePackumentPayload::execution_context`].
    pub execution_context: Option<ResolutionStageExecutionContext>,
    /// Override for [`SynthesizeOutagePackumentPayload::input`].
    pub input: Option<SynthesizeOutagePackumentInput>,
}

/// Builds a valid [`SynthesizeOutagePackumentPayload`] using upstream execution-context and input builders.
#[must_use]
pub(crate) fn build_synthesize_outage_packument_payload(
    overrides: SynthesizeOutagePackumentPayloadOverrides,
) -> SynthesizeOutagePackumentPayload {
    SynthesizeOutagePackumentPayload {
        execution_context: overrides.execution_context.unwrap_or_else(|| {
            build_resolution_stage_execution_context(
                ResolutionStageExecutionContextConstructorParamsOverrides::default(),
            )
        }),
        input: overrides.input.unwrap_or_else(|| {
            build_synthesize_outage_packument_input(
                SynthesizeOutagePackumentInputOverrides::default(),
            )
        }),
    }
}

/// Exact-signature standalone function mock matching [`super::ResolvePackageFn`].
pub(crate) fn mock_resolve_package<'a>(
    _deps: &'a HedgedResolverDeps<'a>,
    _params: ResolvePackageParams<'a>,
    _payload: ResolvePackagePayload,
) -> ResolvePackageFuture<'a> {
    Box::pin(ready(Ok(build_resolved_package_output(
        ResolvedPackageOutputConstructorParamsOverrides::default(),
    ))))
}

/// Exact-signature standalone function mock matching [`super::SynthesizeOutagePackumentFn`].
pub(crate) fn mock_synthesize_outage_packument<'a>(
    _deps: &'a HedgedResolverDeps<'a>,
    _params: SynthesizeOutagePackumentParams<'a>,
    _payload: SynthesizeOutagePackumentPayload,
) -> SynthesizeOutagePackumentFuture<'a> {
    Box::pin(ready(Ok(build_synthesized_outage_packument_output(
        SynthesizedOutagePackumentOutputConstructorParamsOverrides::default(),
    ))))
}
