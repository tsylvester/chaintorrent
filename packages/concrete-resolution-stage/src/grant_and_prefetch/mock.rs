//! Test-only owned-object `<Type>Overrides`, `build_<type>` builders, and exact-signature function mocks for [`super`].

use std::future::ready;

use cas_port::call::CasCallDeps;
use chain_forms_port::call::ChainFormsCallDeps;
use chain_port::quorum_view::ReadQuorumViewDeps;
use clock_port::call::CallClockDeps;
use custody_port::call::CustodyCallDeps;
use discovery_port::call::DiscoveryCallDeps;
use hashing_port::call::HashingCallDeps;
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use ingest_port::call::IngestCallDeps;
use resolution_stage_port::declaration::{
    EnqueueGrantRequestBatchInput, EnqueueGrantRequestBatchInputOverrides,
    EnqueuedGrantRequestBatchOutputConstructorParamsOverrides, EvaluateIndependenceHealthInput,
    EvaluateIndependenceHealthInputOverrides,
    EvaluatedIndependenceHealthOutputConstructorParamsOverrides, PrefetchSetMatchInput,
    PrefetchSetMatchInputOverrides, PrefetchedSetMatchOutputConstructorParamsOverrides,
    ResolutionOperatingMode, ResolutionStageExecutionContext,
    ResolutionStageExecutionContextConstructorParamsOverrides, ResolutionStageOperationKind,
    ResolutionStagePlanParameters, ResolutionStageUnconsumedSingleUseInputs,
    build_enqueue_grant_request_batch_input, build_enqueued_grant_request_batch_output,
    build_evaluate_independence_health_input, build_evaluated_independence_health_output,
    build_prefetch_set_match_input, build_prefetched_set_match_output,
    build_resolution_stage_execution_context,
};
use resolution_stage_port::error::DefaultHedgedOnlyOperation;
use seed_host_port::call::SeedHostCallDeps;
use storage_port::call::StorageCallDeps;
use submission_port::call::SubmissionCallDeps;
use transport_port::call::TransportCallDeps;

use crate::error::{HedgedResolutionError, HedgedResolutionProtocolRefusal};
use crate::settings::Settings;

use super::interface::{
    CacheOnlyHealthDeps, EnqueueGrantRequestBatchError, EnqueueGrantRequestBatchFuture,
    EnqueueGrantRequestBatchParams, EnqueueGrantRequestBatchPayload,
    EvaluateIndependenceHealthFuture, EvaluateIndependenceHealthParams,
    EvaluateIndependenceHealthPayload, GrantAndPrefetchDeps, GrantAndPrefetchRemoteDeps,
    LocalHealthCallConfig, PrefetchSetMatchFuture, PrefetchSetMatchParams, PrefetchSetMatchPayload,
    RemoteGrantAndPrefetchCallConfig,
};
pub(crate) use super::mock_configs::{
    LocalHealthCallConfigOverrides, RemoteGrantAndPrefetchCallConfigOverrides,
    build_local_health_call_config, build_remote_grant_and_prefetch_call_config,
};

/// Fieldless overrides struct for [`build_cache_only_health_deps`] (all port-deps borrows are handed).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CacheOnlyHealthDepsOverrides {}

/// Builds [`CacheOnlyHealthDeps`] taking handed local/ingest port-deps borrows ahead of `overrides`.
#[must_use]
pub(crate) fn build_cache_only_health_deps<'a>(
    cas_deps: &'a CasCallDeps,
    ingest_deps: &'a IngestCallDeps,
    storage_deps: &'a StorageCallDeps,
    clock_deps: &'a CallClockDeps,
    overrides: CacheOnlyHealthDepsOverrides,
) -> CacheOnlyHealthDeps<'a> {
    let CacheOnlyHealthDepsOverrides {} = overrides;
    CacheOnlyHealthDeps {
        cas_deps,
        ingest_deps,
        storage_deps,
        clock_deps,
    }
}

/// Fieldless overrides struct for [`build_grant_and_prefetch_remote_deps`] (all nine port-deps borrows are handed).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct GrantAndPrefetchRemoteDepsOverrides {}

/// Builds [`GrantAndPrefetchRemoteDeps`] taking handed remote port-deps borrows ahead of `overrides`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_grant_and_prefetch_remote_deps<'a>(
    idempotency_store_deps: &'a IdempotencyStoreCallDeps,
    hashing_deps: &'a HashingCallDeps,
    chain_forms_deps: &'a ChainFormsCallDeps,
    quorum_view_deps: &'a ReadQuorumViewDeps,
    transport_deps: &'a TransportCallDeps,
    discovery_deps: &'a DiscoveryCallDeps,
    seed_host_deps: &'a SeedHostCallDeps,
    custody_deps: &'a CustodyCallDeps,
    submission_deps: &'a SubmissionCallDeps<'a>,
    overrides: GrantAndPrefetchRemoteDepsOverrides,
) -> GrantAndPrefetchRemoteDeps<'a> {
    let GrantAndPrefetchRemoteDepsOverrides {} = overrides;
    GrantAndPrefetchRemoteDeps {
        idempotency_store_deps,
        hashing_deps,
        chain_forms_deps,
        quorum_view_deps,
        transport_deps,
        discovery_deps,
        seed_host_deps,
        custody_deps,
        submission_deps,
    }
}

/// Field-level overrides for [`build_grant_and_prefetch_deps`].
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct GrantAndPrefetchDepsOverrides<'a> {
    /// Override for [`GrantAndPrefetchDeps::remote_deps`].
    pub remote_deps: Option<Option<GrantAndPrefetchRemoteDeps<'a>>>,
}

/// Builds [`GrantAndPrefetchDeps`] taking handed `local_deps` ahead of `overrides`.
#[must_use]
pub(crate) fn build_grant_and_prefetch_deps<'a>(
    local_deps: CacheOnlyHealthDeps<'a>,
    overrides: GrantAndPrefetchDepsOverrides<'a>,
) -> GrantAndPrefetchDeps<'a> {
    GrantAndPrefetchDeps {
        local_deps,
        remote_deps: overrides.remote_deps.unwrap_or(None),
    }
}

/// Field-level overrides for [`build_enqueue_grant_request_batch_error`].
#[derive(Debug, Default)]
pub(crate) struct EnqueueGrantRequestBatchErrorOverrides {
    /// Override for [`EnqueueGrantRequestBatchError::error`].
    pub error: Option<HedgedResolutionError>,
    /// Override for [`EnqueueGrantRequestBatchError::unconsumed_single_use_inputs`].
    pub unconsumed_single_use_inputs: Option<ResolutionStageUnconsumedSingleUseInputs>,
}

/// Builds a valid [`EnqueueGrantRequestBatchError`] for unit tests.
#[must_use]
pub(crate) fn build_enqueue_grant_request_batch_error(
    overrides: EnqueueGrantRequestBatchErrorOverrides,
) -> EnqueueGrantRequestBatchError {
    EnqueueGrantRequestBatchError {
        error: overrides.error.unwrap_or_else(|| {
            HedgedResolutionError::ProtocolRefusal(Box::new(
                HedgedResolutionProtocolRefusal::CacheOnlyModeViolation {
                    forbidden_operation: DefaultHedgedOnlyOperation::EnqueueGrantRequestBatch,
                },
            ))
        }),
        unconsumed_single_use_inputs: overrides
            .unconsumed_single_use_inputs
            .unwrap_or_else(ResolutionStageUnconsumedSingleUseInputs::empty),
    }
}

/// Field-level overrides for [`build_enqueue_grant_request_batch_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct EnqueueGrantRequestBatchParamsOverrides {
    /// Override for [`EnqueueGrantRequestBatchParams::local_config`].
    pub local_config: Option<LocalHealthCallConfig>,
    /// Override for [`EnqueueGrantRequestBatchParams::remote_config`].
    pub remote_config: Option<Option<RemoteGrantAndPrefetchCallConfig>>,
}

/// Builds [`EnqueueGrantRequestBatchParams`] borrowing `settings` and `plan_parameters`.
#[must_use]
pub(crate) fn build_enqueue_grant_request_batch_params<'a>(
    settings: &'a Settings,
    plan_parameters: &'a ResolutionStagePlanParameters,
    overrides: EnqueueGrantRequestBatchParamsOverrides,
) -> EnqueueGrantRequestBatchParams<'a> {
    let default_remote = match settings.operating_mode() {
        ResolutionOperatingMode::DefaultHedged => {
            Some(build_remote_grant_and_prefetch_call_config(
                RemoteGrantAndPrefetchCallConfigOverrides::default(),
            ))
        }
        ResolutionOperatingMode::CacheOnly => None,
    };
    EnqueueGrantRequestBatchParams {
        settings,
        plan_parameters,
        local_config: overrides.local_config.unwrap_or_else(|| {
            build_local_health_call_config(LocalHealthCallConfigOverrides::default())
        }),
        remote_config: overrides.remote_config.unwrap_or(default_remote),
    }
}

/// Field-level overrides for [`build_enqueue_grant_request_batch_payload`].
#[derive(Debug, Default)]
pub(crate) struct EnqueueGrantRequestBatchPayloadOverrides {
    /// Override for [`EnqueueGrantRequestBatchPayload::execution_context`].
    pub execution_context: Option<ResolutionStageExecutionContext>,
    /// Override for [`EnqueueGrantRequestBatchPayload::input`].
    pub input: Option<EnqueueGrantRequestBatchInput>,
}

/// Builds a valid [`EnqueueGrantRequestBatchPayload`].
#[must_use]
pub(crate) fn build_enqueue_grant_request_batch_payload(
    overrides: EnqueueGrantRequestBatchPayloadOverrides,
) -> EnqueueGrantRequestBatchPayload {
    EnqueueGrantRequestBatchPayload {
        execution_context: overrides.execution_context.unwrap_or_else(|| {
            build_resolution_stage_execution_context(
                ResolutionStageExecutionContextConstructorParamsOverrides {
                    operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
                    ..ResolutionStageExecutionContextConstructorParamsOverrides::default()
                },
            )
        }),
        input: overrides.input.unwrap_or_else(|| {
            build_enqueue_grant_request_batch_input(
                EnqueueGrantRequestBatchInputOverrides::default(),
            )
        }),
    }
}

/// Field-level overrides for [`build_prefetch_set_match_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PrefetchSetMatchParamsOverrides {
    /// Override for [`PrefetchSetMatchParams::local_config`].
    pub local_config: Option<LocalHealthCallConfig>,
    /// Override for [`PrefetchSetMatchParams::remote_config`].
    pub remote_config: Option<Option<RemoteGrantAndPrefetchCallConfig>>,
}

/// Builds [`PrefetchSetMatchParams`] borrowing `settings` and `plan_parameters`.
#[must_use]
pub(crate) fn build_prefetch_set_match_params<'a>(
    settings: &'a Settings,
    plan_parameters: &'a ResolutionStagePlanParameters,
    overrides: PrefetchSetMatchParamsOverrides,
) -> PrefetchSetMatchParams<'a> {
    let default_remote = match settings.operating_mode() {
        ResolutionOperatingMode::DefaultHedged => {
            Some(build_remote_grant_and_prefetch_call_config(
                RemoteGrantAndPrefetchCallConfigOverrides::default(),
            ))
        }
        ResolutionOperatingMode::CacheOnly => None,
    };
    PrefetchSetMatchParams {
        settings,
        plan_parameters,
        local_config: overrides.local_config.unwrap_or_else(|| {
            build_local_health_call_config(LocalHealthCallConfigOverrides::default())
        }),
        remote_config: overrides.remote_config.unwrap_or(default_remote),
    }
}

/// Field-level overrides for [`build_prefetch_set_match_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PrefetchSetMatchPayloadOverrides {
    /// Override for [`PrefetchSetMatchPayload::execution_context`].
    pub execution_context: Option<ResolutionStageExecutionContext>,
    /// Override for [`PrefetchSetMatchPayload::input`].
    pub input: Option<PrefetchSetMatchInput>,
}

/// Builds a valid [`PrefetchSetMatchPayload`].
#[must_use]
pub(crate) fn build_prefetch_set_match_payload(
    overrides: PrefetchSetMatchPayloadOverrides,
) -> PrefetchSetMatchPayload {
    PrefetchSetMatchPayload {
        execution_context: overrides.execution_context.unwrap_or_else(|| {
            build_resolution_stage_execution_context(
                ResolutionStageExecutionContextConstructorParamsOverrides {
                    operation_kind: Some(ResolutionStageOperationKind::PrefetchSetMatch),
                    ..ResolutionStageExecutionContextConstructorParamsOverrides::default()
                },
            )
        }),
        input: overrides.input.unwrap_or_else(|| {
            build_prefetch_set_match_input(PrefetchSetMatchInputOverrides::default())
        }),
    }
}

/// Field-level overrides for [`build_evaluate_independence_health_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct EvaluateIndependenceHealthParamsOverrides {
    /// Override for [`EvaluateIndependenceHealthParams::local_config`].
    pub local_config: Option<LocalHealthCallConfig>,
    /// Override for [`EvaluateIndependenceHealthParams::remote_config`].
    pub remote_config: Option<Option<RemoteGrantAndPrefetchCallConfig>>,
}

/// Builds [`EvaluateIndependenceHealthParams`] borrowing `settings` and `plan_parameters`.
#[must_use]
pub(crate) fn build_evaluate_independence_health_params<'a>(
    settings: &'a Settings,
    plan_parameters: &'a ResolutionStagePlanParameters,
    overrides: EvaluateIndependenceHealthParamsOverrides,
) -> EvaluateIndependenceHealthParams<'a> {
    let default_remote = match settings.operating_mode() {
        ResolutionOperatingMode::DefaultHedged => {
            Some(build_remote_grant_and_prefetch_call_config(
                RemoteGrantAndPrefetchCallConfigOverrides::default(),
            ))
        }
        ResolutionOperatingMode::CacheOnly => None,
    };
    EvaluateIndependenceHealthParams {
        settings,
        plan_parameters,
        local_config: overrides.local_config.unwrap_or_else(|| {
            build_local_health_call_config(LocalHealthCallConfigOverrides::default())
        }),
        remote_config: overrides.remote_config.unwrap_or(default_remote),
    }
}

/// Field-level overrides for [`build_evaluate_independence_health_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct EvaluateIndependenceHealthPayloadOverrides {
    /// Override for [`EvaluateIndependenceHealthPayload::execution_context`].
    pub execution_context: Option<ResolutionStageExecutionContext>,
    /// Override for [`EvaluateIndependenceHealthPayload::input`].
    pub input: Option<EvaluateIndependenceHealthInput>,
}

/// Builds a valid [`EvaluateIndependenceHealthPayload`].
#[must_use]
pub(crate) fn build_evaluate_independence_health_payload(
    overrides: EvaluateIndependenceHealthPayloadOverrides,
) -> EvaluateIndependenceHealthPayload {
    EvaluateIndependenceHealthPayload {
        execution_context: overrides.execution_context.unwrap_or_else(|| {
            build_resolution_stage_execution_context(
                ResolutionStageExecutionContextConstructorParamsOverrides {
                    operation_kind: Some(ResolutionStageOperationKind::EvaluateIndependenceHealth),
                    ..ResolutionStageExecutionContextConstructorParamsOverrides::default()
                },
            )
        }),
        input: overrides.input.unwrap_or_else(|| {
            build_evaluate_independence_health_input(
                EvaluateIndependenceHealthInputOverrides::default(),
            )
        }),
    }
}

/// Exact-signature standalone function mock matching [`super::EnqueueGrantRequestBatchFn`].
pub(crate) fn mock_enqueue_grant_request_batch<'a>(
    _deps: &'a GrantAndPrefetchDeps<'a>,
    _params: EnqueueGrantRequestBatchParams<'a>,
    _payload: EnqueueGrantRequestBatchPayload,
) -> EnqueueGrantRequestBatchFuture<'a> {
    Box::pin(ready(Ok(build_enqueued_grant_request_batch_output(
        EnqueuedGrantRequestBatchOutputConstructorParamsOverrides::default(),
    ))))
}

/// Exact-signature standalone function mock matching [`super::PrefetchSetMatchFn`].
pub(crate) fn mock_prefetch_set_match<'a>(
    _deps: &'a GrantAndPrefetchDeps<'a>,
    _params: PrefetchSetMatchParams<'a>,
    _payload: PrefetchSetMatchPayload,
) -> PrefetchSetMatchFuture<'a> {
    Box::pin(ready(Ok(build_prefetched_set_match_output(
        PrefetchedSetMatchOutputConstructorParamsOverrides::default(),
    ))))
}

/// Exact-signature standalone function mock matching [`super::EvaluateIndependenceHealthFn`].
pub(crate) fn mock_evaluate_independence_health<'a>(
    _deps: &'a GrantAndPrefetchDeps<'a>,
    _params: EvaluateIndependenceHealthParams<'a>,
    _payload: EvaluateIndependenceHealthPayload,
) -> EvaluateIndependenceHealthFuture<'a> {
    Box::pin(ready(Ok(build_evaluated_independence_health_output(
        EvaluatedIndependenceHealthOutputConstructorParamsOverrides::default(),
    ))))
}
