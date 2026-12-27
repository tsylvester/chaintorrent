//! Unit tests for `ResumeByKey` inner reconciler error confinement (`reconcile_submission_lapsed_lease`, `reconcile_custody`, `reconcile_seed_host`, `reconcile_cas`).

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::FencingToken;
use cas_port::reconcile::{
    CasReconcileDepsOverrides, CasReconcileParamsOverrides, CasReconcilePayloadOverrides,
    build_cas_reconcile_deps, build_cas_reconcile_params, build_cas_reconcile_payload,
};
use custody_port::reconcile::{
    CustodyReconcileDepsOverrides, CustodyReconcileParamsOverrides,
    CustodyReconcilePayloadOverrides, build_custody_reconcile_deps, build_custody_reconcile_params,
    build_custody_reconcile_payload,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDepsOverrides, build_idempotency_store_call_deps,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload,
};
use resolution_stage_port::declaration::{
    ResolutionStageExecutionContextConstructorParamsOverrides, ResolutionStageInvocationEnvelope,
    ResolutionStageOperationKind, ResolutionStagePayloadOverrides,
    ResolutionStageResumeInputOverrides, build_resolution_stage_execution_context,
    build_resolution_stage_payload, build_resolution_stage_resume_input,
};
use resolution_stage_port::error::ResolutionStageRefusalDetail;
use resolution_stage_port::port::IResolutionStagePort;
use seed_host_port::reconcile::{
    SeedHostReconcileDepsOverrides, SeedHostReconcileParamsOverrides,
    SeedHostReconcilePayloadOverrides, build_seed_host_reconcile_deps,
    build_seed_host_reconcile_params, build_seed_host_reconcile_payload,
};
use submission_port::reconcile::{
    SubmissionReconcileDepsOverrides, SubmissionReconcileParamsOverrides,
    SubmissionReconcilePayloadOverrides, build_submission_reconcile_deps,
    build_submission_reconcile_params, build_submission_reconcile_payload,
};

use crate::settings::{SettingsConstructorParamsOverrides, build_settings};

use super::interface::{
    HedgedResolutionConstructorParams, HedgedResolutionDeps, HedgedResolutionInnerReconcileConfig,
    HedgedResolutionStage,
};
use super::mock::{
    HedgedResolutionInnerReconcileConfigOverrides, HedgedResolutionRemoteRuntimeConfigOverrides,
    HedgedResolutionRuntimeConfigOverrides, build_hedged_resolution_inner_reconcile_config,
    build_hedged_resolution_remote_runtime_config, build_hedged_resolution_runtime_config,
};
use super::test_harness_local::{make_local_deps, run_future};
use super::test_harness_store::{make_stateful_store_deps, make_wired_remote_deps};
use super::test_resume::{grant_batch_resume_params, prefetch_resume_params, seed_in_flight_lease};

/// Covers: PR-10, PR-11, LC-12, XA-03@v3, XA-04, BRANCH-INVOKE-RESUME-INNER-RECONCILE-ERROR, BRANCH-INVOKE-RESUME-SETTLE-OR-COMPLETE
/// Contract: ResumeByKey invokes configured inner reconcilers (reconcile_submission_lapsed_lease, reconcile_custody, reconcile_seed_host, reconcile_cas) and confines failures without dropping opaque sources.
/// Arrange: two stateful stages with lapsed leases: one configuring submission+custody reconcilers on EnqueueGrantRequestBatch, and one configuring seed_host+cas reconcilers on PrefetchSetMatch.
/// Act: advance each virtual clock past lease expiry and invoke ResumeByKey with the reclaimed FencingToken.
/// Assert: both invocations surface Err(ResolutionStageError) with LiveLeaseConflict and empty single-use inputs.
#[test]
fn resume_inner_reconcilers_confine_errors_across_grant_and_prefetch() -> Result<(), String> {
    // Arrange
    let (grant_store_deps, grant_sub) = make_stateful_store_deps();
    let (prefetch_store_deps, prefetch_sub) = make_stateful_store_deps();
    let grant_inner = build_hedged_resolution_inner_reconcile_config(
        HedgedResolutionInnerReconcileConfigOverrides {
            submission_reconcile: Some(Some((
                build_submission_reconcile_params(SubmissionReconcileParamsOverrides::default()),
                build_submission_reconcile_payload(SubmissionReconcilePayloadOverrides::default()),
            ))),
            custody_reconcile: Some(Some((
                build_custody_reconcile_params(CustodyReconcileParamsOverrides::default()),
                build_custody_reconcile_payload(CustodyReconcilePayloadOverrides::default()),
            ))),
            ..HedgedResolutionInnerReconcileConfigOverrides::default()
        },
    );
    let prefetch_inner: HedgedResolutionInnerReconcileConfig =
        build_hedged_resolution_inner_reconcile_config(
            HedgedResolutionInnerReconcileConfigOverrides {
                seed_host_reconcile: Some(Some((
                    build_seed_host_reconcile_params(SeedHostReconcileParamsOverrides::default()),
                    build_seed_host_reconcile_payload(SeedHostReconcilePayloadOverrides::default()),
                ))),
                cas_reconcile: Some(Some((
                    build_cas_reconcile_params(CasReconcileParamsOverrides::default()),
                    build_cas_reconcile_payload(CasReconcilePayloadOverrides::default()),
                ))),
                ..HedgedResolutionInnerReconcileConfigOverrides::default()
            },
        );
    let grant_remote_cfg = build_hedged_resolution_remote_runtime_config(
        HedgedResolutionRemoteRuntimeConfigOverrides {
            inner_reconcile: Some(grant_inner),
            ..HedgedResolutionRemoteRuntimeConfigOverrides::default()
        },
    );
    let prefetch_remote_cfg = build_hedged_resolution_remote_runtime_config(
        HedgedResolutionRemoteRuntimeConfigOverrides {
            inner_reconcile: Some(prefetch_inner),
            ..HedgedResolutionRemoteRuntimeConfigOverrides::default()
        },
    );
    let mut grant_remote_deps = make_wired_remote_deps(grant_store_deps.clone())?;
    grant_remote_deps.submission_reconcile = Some(build_submission_reconcile_deps(
        SubmissionReconcileDepsOverrides {
            submission_members: Some(BTreeMap::new()),
            idempotency_store_deps: Some(build_idempotency_store_call_deps(
                IdempotencyStoreCallDepsOverrides::default(),
            )),
        },
    ));
    grant_remote_deps.custody_reconcile = Some(build_custody_reconcile_deps(
        CustodyReconcileDepsOverrides {
            custody_members: Some(BTreeMap::new()),
            idempotency_store: Some(build_idempotency_store_call_deps(
                IdempotencyStoreCallDepsOverrides::default(),
            )),
        },
    ));
    let mut prefetch_remote_deps = make_wired_remote_deps(prefetch_store_deps.clone())?;
    prefetch_remote_deps.seed_host_reconcile = Some(build_seed_host_reconcile_deps(
        SeedHostReconcileDepsOverrides {
            seed_hosts: Some(BTreeMap::new()),
            idempotency_store: Some(build_idempotency_store_call_deps(
                IdempotencyStoreCallDepsOverrides::default(),
            )),
        },
    ));
    prefetch_remote_deps.cas_reconcile =
        Some(build_cas_reconcile_deps(CasReconcileDepsOverrides {
            cas_members: Some(BTreeMap::new()),
            store_call_deps: Some(build_idempotency_store_call_deps(
                IdempotencyStoreCallDepsOverrides::default(),
            )),
        }));
    let token_2 = FencingToken::initial()
        .advance()
        .map_err(|err| format!("advance 2: {err}"))?;
    let grant_ctx = build_resolution_stage_execution_context(
        ResolutionStageExecutionContextConstructorParamsOverrides {
            operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
            fencing_token: Some(Some(token_2)),
            ..ResolutionStageExecutionContextConstructorParamsOverrides::default()
        },
    );
    let prefetch_ctx = build_resolution_stage_execution_context(
        ResolutionStageExecutionContextConstructorParamsOverrides {
            operation_kind: Some(ResolutionStageOperationKind::PrefetchSetMatch),
            fencing_token: Some(Some(token_2)),
            ..ResolutionStageExecutionContextConstructorParamsOverrides::default()
        },
    );
    seed_in_flight_lease(
        &grant_store_deps,
        &grant_remote_cfg.idempotency_store_params,
        grant_remote_cfg.run_key,
        grant_ctx.idempotency_key().into_stage_idempotency_key(),
        grant_ctx.input_fingerprint(),
    )?;
    seed_in_flight_lease(
        &prefetch_store_deps,
        &prefetch_remote_cfg.idempotency_store_params,
        prefetch_remote_cfg.run_key,
        prefetch_ctx.idempotency_key().into_stage_idempotency_key(),
        prefetch_ctx.input_fingerprint(),
    )?;
    let lease_ms = grant_remote_cfg
        .idempotency_store_params
        .plan_params
        .timing_policy()
        .lease_duration_millis()
        .saturating_add(1_000_u64);
    let _ = grant_sub
        .advance_virtual_clock(
            AdvanceSubstituteClockParams {
                delta_millis: lease_ms,
            },
            AdvanceSubstituteClockPayload {},
        )
        .map_err(|err| format!("advance grant clock: {err}"))?;
    let _ = prefetch_sub
        .advance_virtual_clock(
            AdvanceSubstituteClockParams {
                delta_millis: lease_ms,
            },
            AdvanceSubstituteClockPayload {},
        )
        .map_err(|err| format!("advance prefetch clock: {err}"))?;
    let grant_stage = HedgedResolutionStage::try_new(HedgedResolutionConstructorParams {
        settings: build_settings(SettingsConstructorParamsOverrides::default()),
        runtime_config: build_hedged_resolution_runtime_config(
            HedgedResolutionRuntimeConfigOverrides {
                remote: Some(Some(grant_remote_cfg)),
                ..HedgedResolutionRuntimeConfigOverrides::default()
            },
        ),
        deps: HedgedResolutionDeps {
            local: make_local_deps()?,
            remote: Some(grant_remote_deps),
        },
    })
    .map_err(|err| format!("grant stage try_new: {err}"))?;
    let prefetch_stage = HedgedResolutionStage::try_new(HedgedResolutionConstructorParams {
        settings: build_settings(SettingsConstructorParamsOverrides::default()),
        runtime_config: build_hedged_resolution_runtime_config(
            HedgedResolutionRuntimeConfigOverrides {
                remote: Some(Some(prefetch_remote_cfg)),
                ..HedgedResolutionRuntimeConfigOverrides::default()
            },
        ),
        deps: HedgedResolutionDeps {
            local: make_local_deps()?,
            remote: Some(prefetch_remote_deps),
        },
    })
    .map_err(|err| format!("prefetch stage try_new: {err}"))?;
    let grant_params = grant_batch_resume_params();
    let prefetch_params = prefetch_resume_params();
    let grant_payload = build_resolution_stage_payload(ResolutionStagePayloadOverrides {
        execution_context: Some(grant_ctx),
        envelope: Some(ResolutionStageInvocationEnvelope::ResumeByKey(
            build_resolution_stage_resume_input(ResolutionStageResumeInputOverrides {
                operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
                input_form: Some(grant_params.accepted_input_form),
                expected_fencing_token: Some(token_2),
                recorded_settlement: Some(None),
            }),
        )),
    });
    let prefetch_payload = build_resolution_stage_payload(ResolutionStagePayloadOverrides {
        execution_context: Some(prefetch_ctx),
        envelope: Some(ResolutionStageInvocationEnvelope::ResumeByKey(
            build_resolution_stage_resume_input(ResolutionStageResumeInputOverrides {
                operation_kind: Some(ResolutionStageOperationKind::PrefetchSetMatch),
                input_form: Some(prefetch_params.accepted_input_form),
                expected_fencing_token: Some(token_2),
                recorded_settlement: Some(None),
            }),
        )),
    });

    // Act
    let grant_res = run_future(grant_stage.invoke(grant_params, grant_payload))?;
    let prefetch_res = run_future(prefetch_stage.invoke(prefetch_params, prefetch_payload))?;

    // Assert
    let grant_err = grant_res
        .err()
        .ok_or_else(|| String::from("expected grant inner reconcile Err"))?;
    let prefetch_err = prefetch_res
        .err()
        .ok_or_else(|| String::from("expected prefetch inner reconcile Err"))?;
    assert!(matches!(
        grant_err.refusal_detail(),
        Some(ResolutionStageRefusalDetail::LiveLeaseConflict)
    ));
    assert!(matches!(
        prefetch_err.refusal_detail(),
        Some(ResolutionStageRefusalDetail::LiveLeaseConflict)
    ));
    assert!(grant_err.into_unconsumed_single_use_inputs().is_empty());
    assert!(prefetch_err.into_unconsumed_single_use_inputs().is_empty());
    Ok(())
} // resume_inner_reconcilers_confine_errors_across_grant_and_prefetch
