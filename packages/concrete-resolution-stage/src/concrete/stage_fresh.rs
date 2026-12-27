//! `Fresh` operation dispatch across all `5` `ResolutionStageOperationKind`s for [`super::stage`].

use resolution_stage_port::declaration::{
    ResolutionOperatingMode, ResolutionStageExecutionContext, ResolutionStageFreshInput,
    ResolutionStageInputForm, ResolutionStageOutput, ResolutionStagePortParams,
};

use crate::grant_and_prefetch::{
    EnqueueGrantRequestBatchParams, EnqueueGrantRequestBatchPayload,
    EvaluateIndependenceHealthParams, EvaluateIndependenceHealthPayload, GrantAndPrefetchDeps,
    GrantAndPrefetchRemoteDeps, PrefetchSetMatchParams, PrefetchSetMatchPayload,
    enqueue_grant_request_batch, evaluate_independence_health, prefetch_set_match,
};
use crate::hedged_resolver::{
    HedgedResolverDeps, HedgedResolverRemoteDeps, ResolvePackageParams, ResolvePackagePayload,
    SynthesizeOutagePackumentParams, SynthesizeOutagePackumentPayload, resolve_package,
    synthesize_outage_packument,
};

use super::interface::HedgedResolutionStage;
use super::resume_helpers::{BoxedStageResult, project_member_err};
use super::stage_helpers::{
    align_grant_batch_remote_config, align_prefetch_remote_config, effective_settings_for_plan,
    health_local_deps, local_health_config, local_resolution_config, materialize_submission_deps,
    project_grant_batch_err, remote_grant_prefetch_config, remote_resolution_config,
    resolver_local_deps, verify_emitted_output_form,
};

pub(super) async fn execute_fresh(
    stage: &HedgedResolutionStage,
    params: ResolutionStagePortParams,
    execution_context: ResolutionStageExecutionContext,
    fresh: ResolutionStageFreshInput,
) -> BoxedStageResult<ResolutionStageOutput> {
    let plan_operating_mode = params.plan_parameters.operating_mode();
    let plan_operation_kind = params.plan_parameters.operation_kind();
    let effective_settings = effective_settings_for_plan(
        &stage.settings,
        &params.plan_parameters,
        params.accepted_input_form.input_slot(),
    )?;
    let use_remote = plan_operating_mode == ResolutionOperatingMode::DefaultHedged;

    match fresh {
        // BRANCH-INVOKE-FRESH-RESOLVE-PACKAGE
        ResolutionStageFreshInput::ResolvePackage(input) => {
            let remote_deps = if use_remote {
                stage
                    .deps
                    .remote
                    .as_ref()
                    .map(|r| HedgedResolverRemoteDeps {
                        consumption_stage_deps: &r.consumption_stage,
                        quorum_view_deps: &r.quorum_view,
                        transport_deps: &r.transport,
                        discovery_deps: &r.discovery,
                        custody_deps: &r.custody,
                    })
            } else {
                None
            };
            let remote_config = if use_remote {
                stage
                    .runtime_config
                    .remote
                    .as_ref()
                    .map(remote_resolution_config)
            } else {
                None
            };
            let resolver_deps = HedgedResolverDeps {
                local_deps: resolver_local_deps(&stage.deps.local),
                remote_deps,
            };
            let output = resolve_package(
                &resolver_deps,
                ResolvePackageParams {
                    settings: &effective_settings,
                    plan_parameters: &params.plan_parameters,
                    local_config: local_resolution_config(&stage.runtime_config.local),
                    remote_config,
                },
                ResolvePackagePayload {
                    execution_context,
                    input,
                },
            )
            .await
            .map_err(|err| project_member_err(err, plan_operating_mode, plan_operation_kind))?;
            verify_emitted_output_form(
                ResolutionStageOutput::ResolvedPackage(output),
                params.expected_output_form,
                plan_operating_mode,
                plan_operation_kind,
            )
        }
        // BRANCH-INVOKE-FRESH-SYNTHESIZE-OUTAGE-PACKUMENT
        ResolutionStageFreshInput::SynthesizeOutagePackument(input) => {
            let remote_deps = stage
                .deps
                .remote
                .as_ref()
                .map(|r| HedgedResolverRemoteDeps {
                    consumption_stage_deps: &r.consumption_stage,
                    quorum_view_deps: &r.quorum_view,
                    transport_deps: &r.transport,
                    discovery_deps: &r.discovery,
                    custody_deps: &r.custody,
                });
            let remote_config = stage
                .runtime_config
                .remote
                .as_ref()
                .map(remote_resolution_config);
            let resolver_deps = HedgedResolverDeps {
                local_deps: resolver_local_deps(&stage.deps.local),
                remote_deps,
            };
            let output = synthesize_outage_packument(
                &resolver_deps,
                SynthesizeOutagePackumentParams {
                    settings: &effective_settings,
                    plan_parameters: &params.plan_parameters,
                    local_config: local_resolution_config(&stage.runtime_config.local),
                    remote_config,
                },
                SynthesizeOutagePackumentPayload {
                    execution_context,
                    input,
                },
            )
            .await
            .map_err(|err| project_member_err(err, plan_operating_mode, plan_operation_kind))?;
            verify_emitted_output_form(
                ResolutionStageOutput::SynthesizedOutagePackument(output),
                params.expected_output_form,
                plan_operating_mode,
                plan_operation_kind,
            )
        }
        // BRANCH-INVOKE-FRESH-ENQUEUE-GRANT-REQUEST-BATCH
        ResolutionStageFreshInput::EnqueueGrantRequestBatch(input) => {
            let submission_deps = stage.deps.remote.as_ref().map(materialize_submission_deps);
            let remote_deps = match (stage.deps.remote.as_ref(), submission_deps.as_ref()) {
                (Some(r), Some(sub_deps)) => Some(GrantAndPrefetchRemoteDeps {
                    idempotency_store_deps: &r.idempotency_store,
                    hashing_deps: &stage.deps.local.hashing,
                    chain_forms_deps: &r.chain_forms,
                    quorum_view_deps: &r.quorum_view,
                    transport_deps: &r.transport,
                    discovery_deps: &r.discovery,
                    seed_host_deps: &r.seed_host,
                    custody_deps: &r.custody,
                    submission_deps: sub_deps,
                }),
                _ => None,
            };
            let remote_config = match (
                stage.deps.remote.as_ref(),
                stage.runtime_config.remote.as_ref(),
            ) {
                (Some(r_deps), Some(r_cfg)) => {
                    let base_cfg = remote_grant_prefetch_config(&stage.runtime_config.local, r_cfg);
                    let aligned = match input.input_form {
                        ResolutionStageInputForm::EnqueueGrantRequestBatch {
                            signed_intent_form,
                            ..
                        } => align_grant_batch_remote_config(
                            base_cfg,
                            r_deps,
                            signed_intent_form,
                            &input.caip2_chain_id,
                        ),
                        ResolutionStageInputForm::ResolvePackageCacheOnly { .. }
                        | ResolutionStageInputForm::ResolvePackageHedged { .. }
                        | ResolutionStageInputForm::SynthesizeOutagePackument { .. }
                        | ResolutionStageInputForm::PrefetchSetMatch { .. }
                        | ResolutionStageInputForm::EvaluateIndependenceHealth { .. } => base_cfg,
                    };
                    Some(aligned)
                }
                _ => None,
            };
            let gp_deps = GrantAndPrefetchDeps {
                local_deps: health_local_deps(&stage.deps.local),
                remote_deps,
            };
            let output = enqueue_grant_request_batch(
                &gp_deps,
                EnqueueGrantRequestBatchParams {
                    settings: &effective_settings,
                    plan_parameters: &params.plan_parameters,
                    local_config: local_health_config(&stage.runtime_config.local),
                    remote_config,
                },
                EnqueueGrantRequestBatchPayload {
                    execution_context,
                    input,
                },
            )
            .await
            .map_err(|err| {
                project_grant_batch_err(
                    err,
                    plan_operating_mode,
                    plan_operation_kind,
                    params.accepted_input_form.input_slot(),
                )
            })?;
            verify_emitted_output_form(
                ResolutionStageOutput::EnqueuedGrantRequestBatch(output),
                params.expected_output_form,
                plan_operating_mode,
                plan_operation_kind,
            )
        }
        // BRANCH-INVOKE-FRESH-PREFETCH-SET-MATCH
        ResolutionStageFreshInput::PrefetchSetMatch(input) => {
            let submission_deps = stage.deps.remote.as_ref().map(materialize_submission_deps);
            let remote_deps = match (stage.deps.remote.as_ref(), submission_deps.as_ref()) {
                (Some(r), Some(sub_deps)) => Some(GrantAndPrefetchRemoteDeps {
                    idempotency_store_deps: &r.idempotency_store,
                    hashing_deps: &stage.deps.local.hashing,
                    chain_forms_deps: &r.chain_forms,
                    quorum_view_deps: &r.quorum_view,
                    transport_deps: &r.transport,
                    discovery_deps: &r.discovery,
                    seed_host_deps: &r.seed_host,
                    custody_deps: &r.custody,
                    submission_deps: sub_deps,
                }),
                _ => None,
            };
            let remote_config = stage.runtime_config.remote.as_ref().map(|r_cfg| {
                let base_cfg = remote_grant_prefetch_config(&stage.runtime_config.local, r_cfg);
                match input.input_form {
                    ResolutionStageInputForm::PrefetchSetMatch {
                        commitment_scheme,
                        locator_kind,
                        ..
                    } => align_prefetch_remote_config(base_cfg, commitment_scheme, locator_kind),
                    ResolutionStageInputForm::ResolvePackageCacheOnly { .. }
                    | ResolutionStageInputForm::ResolvePackageHedged { .. }
                    | ResolutionStageInputForm::SynthesizeOutagePackument { .. }
                    | ResolutionStageInputForm::EnqueueGrantRequestBatch { .. }
                    | ResolutionStageInputForm::EvaluateIndependenceHealth { .. } => base_cfg,
                }
            });
            let gp_deps = GrantAndPrefetchDeps {
                local_deps: health_local_deps(&stage.deps.local),
                remote_deps,
            };
            let output = prefetch_set_match(
                &gp_deps,
                PrefetchSetMatchParams {
                    settings: &effective_settings,
                    plan_parameters: &params.plan_parameters,
                    local_config: local_health_config(&stage.runtime_config.local),
                    remote_config,
                },
                PrefetchSetMatchPayload {
                    execution_context,
                    input,
                },
            )
            .await
            .map_err(|err| project_member_err(err, plan_operating_mode, plan_operation_kind))?;
            verify_emitted_output_form(
                ResolutionStageOutput::PrefetchedSetMatch(output),
                params.expected_output_form,
                plan_operating_mode,
                plan_operation_kind,
            )
        }
        // BRANCH-INVOKE-FRESH-EVALUATE-INDEPENDENCE-HEALTH
        ResolutionStageFreshInput::EvaluateIndependenceHealth(mut input) => {
            if let ResolutionStageInputForm::EvaluateIndependenceHealth {
                operating_mode,
                tls_profile_form,
                secret_custody_class: _,
            } = input.input_form
            {
                input.input_form = ResolutionStageInputForm::EvaluateIndependenceHealth {
                    operating_mode,
                    tls_profile_form,
                    secret_custody_class: effective_settings.health_probe_secret_custody_class(),
                };
            }
            let submission_deps = if use_remote {
                stage.deps.remote.as_ref().map(materialize_submission_deps)
            } else {
                None
            };
            let remote_deps = if use_remote {
                match (stage.deps.remote.as_ref(), submission_deps.as_ref()) {
                    (Some(r), Some(sub_deps)) => Some(GrantAndPrefetchRemoteDeps {
                        idempotency_store_deps: &r.idempotency_store,
                        hashing_deps: &stage.deps.local.hashing,
                        chain_forms_deps: &r.chain_forms,
                        quorum_view_deps: &r.quorum_view,
                        transport_deps: &r.transport,
                        discovery_deps: &r.discovery,
                        seed_host_deps: &r.seed_host,
                        custody_deps: &r.custody,
                        submission_deps: sub_deps,
                    }),
                    _ => None,
                }
            } else {
                None
            };
            let remote_config = if use_remote {
                stage
                    .runtime_config
                    .remote
                    .as_ref()
                    .map(|r| remote_grant_prefetch_config(&stage.runtime_config.local, r))
            } else {
                None
            };
            let gp_deps = GrantAndPrefetchDeps {
                local_deps: health_local_deps(&stage.deps.local),
                remote_deps,
            };
            let output = evaluate_independence_health(
                &gp_deps,
                EvaluateIndependenceHealthParams {
                    settings: &effective_settings,
                    plan_parameters: &params.plan_parameters,
                    local_config: local_health_config(&stage.runtime_config.local),
                    remote_config,
                },
                EvaluateIndependenceHealthPayload {
                    execution_context,
                    input,
                },
            )
            .await
            .map_err(|err| project_member_err(err, plan_operating_mode, plan_operation_kind))?;
            verify_emitted_output_form(
                ResolutionStageOutput::EvaluatedIndependenceHealth(output),
                params.expected_output_form,
                plan_operating_mode,
                plan_operation_kind,
            )
        }
    }
}
