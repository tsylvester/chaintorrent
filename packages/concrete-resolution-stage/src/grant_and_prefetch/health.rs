//! Per-asset/project independence (`PR-12`) and active end-to-end readiness probing (`SI-13`, `SI-20`) helper (`evaluate_independence_health`).

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{InputFingerprint, StageIdempotencyKey};
use protocol_products::merkle_commitment::{CtMerkle512Root, CtMerkle512RootConstructorParams};
use resolution_stage_port::declaration::{
    ActiveHealthProbeStatus, AssetIndependenceReport, AssetIndependenceReportConstructorParams,
    AssetIndependenceState, EvaluatedIndependenceHealthOutput,
    EvaluatedIndependenceHealthOutputConstructorParams, HealthProbeComponent,
    IndependencePendingReason, MAX_PROJECT_INDEPENDENCE_ASSETS, ResolutionOperatingMode,
    ResolutionStageDeclarationError, ResolutionStageOperationKind, ResolutionStageOutputForm,
};

use crate::declaration::{DeriveOutputFormParams, derive_output_form_for_input};
use crate::error::HedgedResolutionError;

use super::health_independence::{
    check_cas_plaintext_held, check_custody_credential_held, fetch_seed_host_archive_roots,
    persist_health_and_independence, read_storage_independence_and_requests,
};
use super::health_probes::{
    probe_idempotency_store, probe_ingest_endpoint, probe_key_custody, probe_ledger_quorum,
    probe_plaintext_cas, probe_seed_host, probe_swarm_transport, read_now_unix_millis,
    run_bounded_probe,
};
use super::interface::{
    CacheOnlyHealthDeps, EvaluateIndependenceHealthFuture, EvaluateIndependenceHealthParams,
    EvaluateIndependenceHealthPayload, EvaluateIndependenceHealthReturn, GrantAndPrefetchDeps,
    GrantAndPrefetchRemoteDeps, LocalHealthCallConfig, RemoteGrantAndPrefetchCallConfig,
};
use super::payloads_local::mode_mismatch_err;

/// Primary package-private (`pub(crate)`) `EvaluateIndependenceHealth` entrypoint enforcing `PR-12`, `SI-13`, and `SI-20`.
pub(crate) fn evaluate_independence_health<'a>(
    deps: &'a GrantAndPrefetchDeps<'a>,
    params: EvaluateIndependenceHealthParams<'a>,
    payload: EvaluateIndependenceHealthPayload,
) -> EvaluateIndependenceHealthFuture<'a> {
    Box::pin(execute_evaluate_independence_health(deps, params, payload))
}

async fn execute_evaluate_independence_health<'a>(
    deps: &'a GrantAndPrefetchDeps<'a>,
    params: EvaluateIndependenceHealthParams<'a>,
    payload: EvaluateIndependenceHealthPayload,
) -> EvaluateIndependenceHealthReturn {
    let settings_mode = params.settings.operating_mode();
    let EvaluateIndependenceHealthPayload {
        execution_context,
        input,
    } = payload;

    // BRANCH-HEALTH-PLAN-FORM-OR-BOUNDS-INVALID
    if params.plan_parameters.operating_mode() != settings_mode
        || params.plan_parameters.operation_kind()
            != ResolutionStageOperationKind::EvaluateIndependenceHealth
    {
        return Err(HedgedResolutionError::StageDeclaration(Box::new(
            ResolutionStageDeclarationError::OperationDisallowedInOperatingMode {
                operating_mode: settings_mode,
                operation_kind: params.plan_parameters.operation_kind(),
            },
        )));
    }
    let output_form = derive_output_form_for_input(DeriveOutputFormParams {
        settings: params.settings,
        input_form: input.input_form,
    })
    .map_err(|err| HedgedResolutionError::Declaration(Box::new(err)))?;
    if input.probe_components.is_empty() {
        return Err(HedgedResolutionError::StageDeclaration(Box::new(
            ResolutionStageDeclarationError::EmptyHealthProbeComponents,
        )));
    }
    let max_assets = usize::from(MAX_PROJECT_INDEPENDENCE_ASSETS);
    if input.asset_roots.len() > max_assets {
        return Err(HedgedResolutionError::StageDeclaration(Box::new(
            ResolutionStageDeclarationError::ProjectAssetCountExceedsMaximum {
                actual_count: input.asset_roots.len(),
                max_count: max_assets,
            },
        )));
    }

    let stage_key = execution_context
        .idempotency_key()
        .into_stage_idempotency_key();
    let input_fingerprint = execution_context.input_fingerprint();

    match settings_mode {
        ResolutionOperatingMode::CacheOnly => {
            execute_cache_only_health(
                &deps.local_deps,
                &params.local_config,
                output_form,
                &input.asset_roots,
                &input.probe_components,
                stage_key,
            )
            .await
        }
        ResolutionOperatingMode::DefaultHedged => {
            let (Some(remote_deps), Some(remote_config)) = (deps.remote_deps, params.remote_config)
            else {
                return Err(mode_mismatch_err(ResolutionOperatingMode::DefaultHedged));
            };
            execute_default_hedged_health(DefaultHedgedHealthSpec {
                local_deps: &deps.local_deps,
                remote_deps,
                local_config: &params.local_config,
                remote_config: &remote_config,
                output_form,
                asset_roots: &input.asset_roots,
                probe_components: &input.probe_components,
                stage_key,
                input_fingerprint,
            })
            .await
        }
    }
}

/// Strictly `SI-20` `CacheOnly` health evaluation taking `&CacheOnlyHealthDeps` with zero compile-time access to remote collaborators.
async fn execute_cache_only_health(
    local_deps: &CacheOnlyHealthDeps<'_>,
    local_config: &LocalHealthCallConfig,
    output_form: ResolutionStageOutputForm,
    asset_roots: &BTreeSet<CtMerkle512Root>,
    probe_components: &BTreeSet<HealthProbeComponent>,
    stage_key: StageIdempotencyKey,
) -> EvaluateIndependenceHealthReturn {
    let _now_ms = read_now_unix_millis(
        local_deps.clock_deps,
        &local_config.clock_read_params,
        stage_key,
        ResolutionOperatingMode::CacheOnly,
    )
    .await?;

    let mut component_probes = BTreeMap::new();
    for &component in probe_components {
        match component {
            HealthProbeComponent::PlaintextCas => {
                run_bounded_probe(
                    local_deps.clock_deps,
                    &local_config.clock_wait_params,
                    component,
                    stage_key,
                    ResolutionOperatingMode::CacheOnly,
                    probe_plaintext_cas(local_deps, local_config, stage_key),
                )
                .await?;
                let _ = component_probes
                    .insert(component, ActiveHealthProbeStatus::ReadyActiveProbePassed);
            }
            HealthProbeComponent::IngestEndpoint => {
                run_bounded_probe(
                    local_deps.clock_deps,
                    &local_config.clock_wait_params,
                    component,
                    stage_key,
                    ResolutionOperatingMode::CacheOnly,
                    probe_ingest_endpoint(
                        local_deps,
                        local_config,
                        stage_key,
                        ResolutionOperatingMode::CacheOnly,
                    ),
                )
                .await?;
                let _ = component_probes
                    .insert(component, ActiveHealthProbeStatus::ReadyActiveProbePassed);
            }
            HealthProbeComponent::LedgerQuorum
            | HealthProbeComponent::SwarmTransport
            | HealthProbeComponent::SeedHost
            | HealthProbeComponent::KeyCustody
            | HealthProbeComponent::IdempotencyStore => {
                let _ = component_probes
                    .insert(component, ActiveHealthProbeStatus::SkippedCacheOnlyBypass);
            }
        }
    }

    let mut asset_reports = Vec::with_capacity(asset_roots.len());
    for &asset_root in asset_roots {
        let report = AssetIndependenceReport::try_new(AssetIndependenceReportConstructorParams {
            asset_root,
            plaintext_held: false,
            ciphertext_and_sidecar_held: false,
            credential_held: false,
            set_matched: false,
            state: AssetIndependenceState::CacheOnlyNotApplicable,
            pending_reasons: BTreeSet::new(),
        })
        .map_err(|err| HedgedResolutionError::StageDeclaration(Box::new(err)))?;
        asset_reports.push(report);
    }

    // BRANCH-HEALTH-CACHE-ONLY-READY-SUCCESS
    EvaluatedIndependenceHealthOutput::try_new(EvaluatedIndependenceHealthOutputConstructorParams {
        output_form,
        operating_mode: ResolutionOperatingMode::CacheOnly,
        asset_reports,
        project_independent: false,
        component_probes,
        overall_ready: true,
    })
    .map_err(|err| HedgedResolutionError::StageDeclaration(Box::new(err)))
}

struct DefaultHedgedHealthSpec<'a> {
    local_deps: &'a CacheOnlyHealthDeps<'a>,
    remote_deps: GrantAndPrefetchRemoteDeps<'a>,
    local_config: &'a LocalHealthCallConfig,
    remote_config: &'a RemoteGrantAndPrefetchCallConfig,
    output_form: ResolutionStageOutputForm,
    asset_roots: &'a BTreeSet<CtMerkle512Root>,
    probe_components: &'a BTreeSet<HealthProbeComponent>,
    stage_key: StageIdempotencyKey,
    input_fingerprint: InputFingerprint,
}

async fn execute_default_hedged_health(
    spec: DefaultHedgedHealthSpec<'_>,
) -> EvaluateIndependenceHealthReturn {
    let now_ms = read_now_unix_millis(
        spec.local_deps.clock_deps,
        &spec.local_config.clock_read_params,
        spec.stage_key,
        ResolutionOperatingMode::DefaultHedged,
    )
    .await?;

    let probe_root = match spec.asset_roots.iter().next().copied() {
        Some(root) => root,
        None => CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
            bytes: [0x11_u8; 64],
        })
        .map_err(|_| mode_mismatch_err(ResolutionOperatingMode::DefaultHedged))?,
    };

    let mut component_probes = BTreeMap::new();
    for &component in spec.probe_components {
        match component {
            HealthProbeComponent::PlaintextCas => {
                run_bounded_probe(
                    spec.local_deps.clock_deps,
                    &spec.local_config.clock_wait_params,
                    component,
                    spec.stage_key,
                    ResolutionOperatingMode::DefaultHedged,
                    probe_plaintext_cas(spec.local_deps, spec.local_config, spec.stage_key),
                )
                .await?;
            }
            HealthProbeComponent::IngestEndpoint => {
                run_bounded_probe(
                    spec.local_deps.clock_deps,
                    &spec.local_config.clock_wait_params,
                    component,
                    spec.stage_key,
                    ResolutionOperatingMode::DefaultHedged,
                    probe_ingest_endpoint(
                        spec.local_deps,
                        spec.local_config,
                        spec.stage_key,
                        ResolutionOperatingMode::DefaultHedged,
                    ),
                )
                .await?;
            }
            HealthProbeComponent::LedgerQuorum => {
                run_bounded_probe(
                    spec.local_deps.clock_deps,
                    &spec.local_config.clock_wait_params,
                    component,
                    spec.stage_key,
                    ResolutionOperatingMode::DefaultHedged,
                    probe_ledger_quorum(
                        spec.remote_deps,
                        spec.remote_config,
                        spec.stage_key,
                        spec.input_fingerprint,
                    ),
                )
                .await?;
            }
            HealthProbeComponent::SwarmTransport => {
                run_bounded_probe(
                    spec.local_deps.clock_deps,
                    &spec.local_config.clock_wait_params,
                    component,
                    spec.stage_key,
                    ResolutionOperatingMode::DefaultHedged,
                    probe_swarm_transport(
                        spec.remote_deps,
                        spec.remote_config,
                        probe_root,
                        spec.stage_key,
                    ),
                )
                .await?;
            }
            HealthProbeComponent::SeedHost => {
                run_bounded_probe(
                    spec.local_deps.clock_deps,
                    &spec.local_config.clock_wait_params,
                    component,
                    spec.stage_key,
                    ResolutionOperatingMode::DefaultHedged,
                    probe_seed_host(spec.remote_deps, spec.remote_config, spec.stage_key),
                )
                .await?;
            }
            HealthProbeComponent::KeyCustody => {
                run_bounded_probe(
                    spec.local_deps.clock_deps,
                    &spec.local_config.clock_wait_params,
                    component,
                    spec.stage_key,
                    ResolutionOperatingMode::DefaultHedged,
                    probe_key_custody(spec.remote_deps, spec.remote_config, spec.stage_key),
                )
                .await?;
            }
            HealthProbeComponent::IdempotencyStore => {
                run_bounded_probe(
                    spec.local_deps.clock_deps,
                    &spec.local_config.clock_wait_params,
                    component,
                    spec.stage_key,
                    ResolutionOperatingMode::DefaultHedged,
                    probe_idempotency_store(
                        spec.remote_deps,
                        spec.remote_config,
                        spec.stage_key,
                        now_ms,
                    ),
                )
                .await?;
            }
        }
        let _ = component_probes.insert(component, ActiveHealthProbeStatus::ReadyActiveProbePassed);
    }

    let archive_roots =
        fetch_seed_host_archive_roots(spec.remote_deps, spec.remote_config, spec.stage_key).await?;
    let credential_held =
        check_custody_credential_held(spec.remote_deps, spec.remote_config, spec.stage_key).await?;

    let mut asset_reports = Vec::with_capacity(spec.asset_roots.len());
    for &asset_root in spec.asset_roots {
        let plaintext_held = check_cas_plaintext_held(
            spec.local_deps,
            spec.local_config,
            asset_root,
            spec.stage_key,
        )
        .await?;
        let ciphertext_and_sidecar_held = archive_roots.contains(&asset_root);
        let (set_matched, mut pending_reasons) = read_storage_independence_and_requests(
            spec.local_deps,
            spec.local_config,
            asset_root,
            spec.stage_key,
        )
        .await?;

        if !plaintext_held {
            let _ = pending_reasons.insert(IndependencePendingReason::PlaintextNotCached);
        }
        if !ciphertext_and_sidecar_held {
            let _ = pending_reasons.insert(IndependencePendingReason::CiphertextNotPrefetched);
        }
        if !credential_held {
            let _ = pending_reasons.insert(IndependencePendingReason::CredentialNotLoaded);
        }
        if !set_matched {
            let _ = pending_reasons.insert(IndependencePendingReason::SetMatchRefetchPending);
        }

        let state = if plaintext_held
            && ciphertext_and_sidecar_held
            && credential_held
            && set_matched
            && pending_reasons.is_empty()
        {
            AssetIndependenceState::Independent
        } else {
            AssetIndependenceState::Pending
        };

        let report = AssetIndependenceReport::try_new(AssetIndependenceReportConstructorParams {
            asset_root,
            plaintext_held,
            ciphertext_and_sidecar_held,
            credential_held,
            set_matched,
            state,
            pending_reasons,
        })
        .map_err(|err| HedgedResolutionError::StageDeclaration(Box::new(err)))?;
        asset_reports.push(report);
    }

    let project_independent = !asset_reports.is_empty()
        && asset_reports
            .iter()
            .all(|r| r.state() == AssetIndependenceState::Independent);

    persist_health_and_independence(
        spec.local_deps,
        spec.local_config,
        probe_root,
        now_ms,
        spec.stage_key,
        spec.input_fingerprint,
        project_independent,
    )
    .await?;

    // BRANCH-HEALTH-DEFAULT-HEDGED-READY-AND-INDEPENDENCE-EVALUATED
    EvaluatedIndependenceHealthOutput::try_new(EvaluatedIndependenceHealthOutputConstructorParams {
        output_form: spec.output_form,
        operating_mode: ResolutionOperatingMode::DefaultHedged,
        asset_reports,
        project_independent,
        component_probes,
        overall_ready: true,
    })
    .map_err(|err| HedgedResolutionError::StageDeclaration(Box::new(err)))
}
