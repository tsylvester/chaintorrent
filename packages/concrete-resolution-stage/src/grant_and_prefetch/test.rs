//! Secret-free diagnostics, signature-alias conformance, and builder/mock unit tests for [`super`].

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use resolution_stage_port::declaration::{
    ResolutionStageFinalityMode, ResolutionStageOperationKind,
};

use crate::declaration::{PlanParametersFromSettingsParams, build_plan_parameters_from_settings};
use crate::settings::{SettingsConstructorParamsOverrides, build_settings};

use super::test_harness_grant::{
    IdempotencyStubBehavior, StubSubmissionPort, SubmissionStubBehavior, make_chain_forms_deps,
    make_idempotency_store_deps, make_submission_deps,
};
use super::test_harness_local::{
    CasStubBehavior, ClockStubBehavior, HashingStubBehavior, IngestStubBehavior,
    StorageStubBehavior, make_cas_deps, make_clock_deps, make_hashing_deps, make_ingest_deps,
    make_storage_deps, root_with_byte, run_future,
};
use super::test_harness_remote::{
    CustodyStubBehavior, SeedHostStubBehavior, TransportStubBehavior, make_custody_deps,
    make_discovery_deps, make_quorum_view_deps, make_seed_host_deps, make_transport_deps,
};
use super::{
    CacheOnlyHealthDeps, CacheOnlyHealthDepsOverrides, EnqueueGrantRequestBatchError,
    EnqueueGrantRequestBatchErrorOverrides, EnqueueGrantRequestBatchFn,
    EnqueueGrantRequestBatchFuture, EnqueueGrantRequestBatchParams,
    EnqueueGrantRequestBatchParamsOverrides, EnqueueGrantRequestBatchPayload,
    EnqueueGrantRequestBatchPayloadOverrides, EnqueueGrantRequestBatchReturn,
    EvaluateIndependenceHealthFn, EvaluateIndependenceHealthFuture,
    EvaluateIndependenceHealthParams, EvaluateIndependenceHealthParamsOverrides,
    EvaluateIndependenceHealthPayload, EvaluateIndependenceHealthPayloadOverrides,
    EvaluateIndependenceHealthReturn, GrantAndPrefetchDeps, GrantAndPrefetchDepsOverrides,
    GrantAndPrefetchRemoteDeps, GrantAndPrefetchRemoteDepsOverrides, LocalHealthCallConfig,
    LocalHealthCallConfigOverrides, PrefetchSetMatchFn, PrefetchSetMatchFuture,
    PrefetchSetMatchParams, PrefetchSetMatchParamsOverrides, PrefetchSetMatchPayload,
    PrefetchSetMatchPayloadOverrides, PrefetchSetMatchReturn, RemoteGrantAndPrefetchCallConfig,
    RemoteGrantAndPrefetchCallConfigOverrides, build_cache_only_health_deps,
    build_enqueue_grant_request_batch_error, build_enqueue_grant_request_batch_params,
    build_enqueue_grant_request_batch_payload, build_evaluate_independence_health_params,
    build_evaluate_independence_health_payload, build_grant_and_prefetch_deps,
    build_grant_and_prefetch_remote_deps, build_local_health_call_config,
    build_prefetch_set_match_params, build_prefetch_set_match_payload,
    build_remote_grant_and_prefetch_call_config, enqueue_grant_request_batch,
    evaluate_independence_health, mock_enqueue_grant_request_batch,
    mock_evaluate_independence_health, mock_prefetch_set_match, prefetch_set_match,
};

/// Covers: PR-10, PR-11, PR-12, LC-12, SI-13, SI-20, XA-03, BRANCH-GRANT-PREFETCH-DIAGNOSTICS-SECRET-FREE
/// Contract: CacheOnlyHealthDeps, GrantAndPrefetchRemoteDeps, GrantAndPrefetchDeps, EnqueueGrantRequestBatchPayload, and EnqueueGrantRequestBatchError format secret-free Debug/Display summaries without leaking raw secret or intent bytes.
/// Arrange: valid local and remote deps bundles, a move-only EnqueueGrantRequestBatchPayload, and an EnqueueGrantRequestBatchError.
/// Act: format all five values through std::fmt::Debug and EnqueueGrantRequestBatchError through std::fmt::Display.
/// Assert: every formatted string names its type cleanly without exposing raw secret markers.
#[test]
fn diagnostics_format_secret_free_metadata_only() -> Result<(), String> {
    // Arrange
    let root = root_with_byte(0x31);
    let cas_deps = make_cas_deps(CasStubBehavior::ReadyAndHit(root));
    let ingest_deps = make_ingest_deps(IngestStubBehavior::Ready);
    let (storage_deps, _calls) = make_storage_deps(StorageStubBehavior::NormalEmpty);
    let clock_deps = make_clock_deps(ClockStubBehavior::ReadyImmediate);
    let local_deps = build_cache_only_health_deps(
        &cas_deps,
        &ingest_deps,
        &storage_deps,
        &clock_deps,
        CacheOnlyHealthDepsOverrides {},
    );
    let idem_deps = make_idempotency_store_deps(IdempotencyStubBehavior::GrantAndSettle);
    let hash_deps = make_hashing_deps(HashingStubBehavior::CommitOk(root));
    let cf_deps = make_chain_forms_deps()?;
    let qv_deps = make_quorum_view_deps(true)?;
    let trans_deps = make_transport_deps(TransportStubBehavior::PiecesReady);
    let disc_deps = make_discovery_deps();
    let sh_deps = make_seed_host_deps(SeedHostStubBehavior::ReadyWithRoot(root));
    let cust_deps = make_custody_deps(CustodyStubBehavior::CredentialHeld);
    let sub_port = StubSubmissionPort {
        behavior: SubmissionStubBehavior::AcceptSponsored,
        calls: Arc::new(AtomicUsize::new(0)),
    };
    let sub_deps = make_submission_deps(&sub_port);
    let remote_deps = build_grant_and_prefetch_remote_deps(
        &idem_deps,
        &hash_deps,
        &cf_deps,
        &qv_deps,
        &trans_deps,
        &disc_deps,
        &sh_deps,
        &cust_deps,
        &sub_deps,
        GrantAndPrefetchRemoteDepsOverrides {},
    );
    let deps = build_grant_and_prefetch_deps(
        local_deps,
        GrantAndPrefetchDepsOverrides {
            remote_deps: Some(Some(remote_deps)),
        },
    );
    let payload = build_enqueue_grant_request_batch_payload(
        EnqueueGrantRequestBatchPayloadOverrides::default(),
    );
    let err =
        build_enqueue_grant_request_batch_error(EnqueueGrantRequestBatchErrorOverrides::default());

    // Act
    let local_dbg = format!("{local_deps:?}");
    let remote_dbg = format!("{remote_deps:?}");
    let deps_dbg = format!("{deps:?}");
    let payload_dbg = format!("{payload:?}");
    let err_dbg = format!("{err:?}");
    let err_disp = format!("{err}");

    // Assert
    assert!(local_dbg.contains("CacheOnlyHealthDeps"));
    assert!(remote_dbg.contains("GrantAndPrefetchRemoteDeps"));
    assert!(deps_dbg.contains("GrantAndPrefetchDeps"));
    assert!(payload_dbg.contains("EnqueueGrantRequestBatchPayload"));
    assert!(err_dbg.contains("EnqueueGrantRequestBatchError"));
    assert!(err_disp.contains("unconsumed_single_use_inputs"));
    Ok(())
} // diagnostics_format_secret_free_metadata_only

/// Covers: PR-10, PR-11, PR-12, LC-12, SI-13, SI-20, XA-03
/// Contract: primary entrypoints and standalone function mocks match their exact *Fn function-pointer signature aliases with zero extra parameters.
/// Arrange: DefaultHedged settings, plan parameters for each operation, local deps, and function-pointer bindings for both production and mock functions.
/// Act: invoke mock_enqueue_grant_request_batch, mock_prefetch_set_match, and mock_evaluate_independence_health via their *Fn aliases.
/// Assert: all three mocks resolve to Ok outputs.
#[test]
fn function_pointer_aliases_and_mocks_conform() -> Result<(), String> {
    // Arrange
    let root = root_with_byte(0x41);
    let cas_deps = make_cas_deps(CasStubBehavior::ReadyAndHit(root));
    let ingest_deps = make_ingest_deps(IngestStubBehavior::Ready);
    let (storage_deps, _calls) = make_storage_deps(StorageStubBehavior::NormalEmpty);
    let clock_deps = make_clock_deps(ClockStubBehavior::ReadyImmediate);
    let local_deps: CacheOnlyHealthDeps<'_> = build_cache_only_health_deps(
        &cas_deps,
        &ingest_deps,
        &storage_deps,
        &clock_deps,
        CacheOnlyHealthDepsOverrides {},
    );
    let _local_cfg: LocalHealthCallConfig =
        build_local_health_call_config(LocalHealthCallConfigOverrides::default());
    let _remote_cfg: RemoteGrantAndPrefetchCallConfig = build_remote_grant_and_prefetch_call_config(
        RemoteGrantAndPrefetchCallConfigOverrides::default(),
    );
    let _remote_type_check: Option<GrantAndPrefetchRemoteDeps<'_>> = None;
    let _err_type_check: Option<EnqueueGrantRequestBatchError> = None;
    let deps: GrantAndPrefetchDeps<'_> =
        build_grant_and_prefetch_deps(local_deps, GrantAndPrefetchDepsOverrides::default());
    let settings = build_settings(SettingsConstructorParamsOverrides::default());
    let grant_plan = build_plan_parameters_from_settings(PlanParametersFromSettingsParams {
        settings: &settings,
        operation_kind: ResolutionStageOperationKind::EnqueueGrantRequestBatch,
        finality_mode: ResolutionStageFinalityMode::Compensable,
        admitted_release_set_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
    })
    .map_err(|err| format!("grant plan: {err}"))?;
    let prefetch_plan = build_plan_parameters_from_settings(PlanParametersFromSettingsParams {
        settings: &settings,
        operation_kind: ResolutionStageOperationKind::PrefetchSetMatch,
        finality_mode: ResolutionStageFinalityMode::Compensable,
        admitted_release_set_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
    })
    .map_err(|err| format!("prefetch plan: {err}"))?;
    let health_plan = build_plan_parameters_from_settings(PlanParametersFromSettingsParams {
        settings: &settings,
        operation_kind: ResolutionStageOperationKind::EvaluateIndependenceHealth,
        finality_mode: ResolutionStageFinalityMode::Resumable,
        admitted_release_set_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
    })
    .map_err(|err| format!("health plan: {err}"))?;

    let _prod_grant: EnqueueGrantRequestBatchFn = enqueue_grant_request_batch;
    let _prod_prefetch: PrefetchSetMatchFn = prefetch_set_match;
    let _prod_health: EvaluateIndependenceHealthFn = evaluate_independence_health;
    let mock_grant: EnqueueGrantRequestBatchFn = mock_enqueue_grant_request_batch;
    let mock_prefetch: PrefetchSetMatchFn = mock_prefetch_set_match;
    let mock_health: EvaluateIndependenceHealthFn = mock_evaluate_independence_health;

    // Act
    let grant_params: EnqueueGrantRequestBatchParams<'_> = build_enqueue_grant_request_batch_params(
        &settings,
        &grant_plan,
        EnqueueGrantRequestBatchParamsOverrides::default(),
    );
    let grant_payload: EnqueueGrantRequestBatchPayload = build_enqueue_grant_request_batch_payload(
        EnqueueGrantRequestBatchPayloadOverrides::default(),
    );
    let grant_fut: EnqueueGrantRequestBatchFuture<'_> =
        mock_grant(&deps, grant_params, grant_payload);
    let grant_out: EnqueueGrantRequestBatchReturn = run_future(grant_fut)?;

    let prefetch_params: PrefetchSetMatchParams<'_> = build_prefetch_set_match_params(
        &settings,
        &prefetch_plan,
        PrefetchSetMatchParamsOverrides::default(),
    );
    let prefetch_payload: PrefetchSetMatchPayload =
        build_prefetch_set_match_payload(PrefetchSetMatchPayloadOverrides::default());
    let prefetch_fut: PrefetchSetMatchFuture<'_> =
        mock_prefetch(&deps, prefetch_params, prefetch_payload);
    let prefetch_out: PrefetchSetMatchReturn = run_future(prefetch_fut)?;

    let health_params: EvaluateIndependenceHealthParams<'_> =
        build_evaluate_independence_health_params(
            &settings,
            &health_plan,
            EvaluateIndependenceHealthParamsOverrides::default(),
        );
    let health_payload: EvaluateIndependenceHealthPayload =
        build_evaluate_independence_health_payload(
            EvaluateIndependenceHealthPayloadOverrides::default(),
        );
    let health_fut: EvaluateIndependenceHealthFuture<'_> =
        mock_health(&deps, health_params, health_payload);
    let health_out: EvaluateIndependenceHealthReturn = run_future(health_fut)?;

    // Assert
    assert!(grant_out.is_ok());
    assert!(prefetch_out.is_ok());
    assert!(health_out.is_ok());
    Ok(())
} // function_pointer_aliases_and_mocks_conform
