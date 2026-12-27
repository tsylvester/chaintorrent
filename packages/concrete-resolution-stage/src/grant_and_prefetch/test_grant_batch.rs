//! Pre-custody validation and `CacheOnly` / `$0.00` `Base` guard unit tests for [`super::enqueue_grant_request_batch`] (`PR-10`, `LC-12`, `SI-20`, `XA-03`).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace,
    SignedIntentConstructorParamsOverrides, build_signed_intent_product,
};
use resolution_stage_port::declaration::{
    EnqueueGrantRequestBatchInputOverrides, GrantRequestAssetDisposition,
    GrantRequestBatchEntryOverrides, HealthProbeComponent, ResolutionOperatingMode,
    ResolutionStageDeclarationError, ResolutionStageFinalityMode, ResolutionStageOperationKind,
    build_enqueue_grant_request_batch_input, build_grant_request_batch_entry,
};
use resolution_stage_port::error::DefaultHedgedOnlyOperation;

use crate::declaration::{PlanParametersFromSettingsParams, build_plan_parameters_from_settings};
use crate::error::{HedgedResolutionError, HedgedResolutionProtocolRefusal};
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
    CacheOnlyHealthDepsOverrides, EnqueueGrantRequestBatchParamsOverrides,
    EnqueueGrantRequestBatchPayloadOverrides, GrantAndPrefetchDepsOverrides,
    GrantAndPrefetchRemoteDepsOverrides, build_cache_only_health_deps,
    build_enqueue_grant_request_batch_params, build_enqueue_grant_request_batch_payload,
    build_grant_and_prefetch_deps, build_grant_and_prefetch_remote_deps,
    enqueue_grant_request_batch,
};

fn build_default_hedged_grant_plan(
    settings: &crate::settings::Settings,
) -> Result<resolution_stage_port::declaration::ResolutionStagePlanParameters, String> {
    build_plan_parameters_from_settings(PlanParametersFromSettingsParams {
        settings,
        operation_kind: ResolutionStageOperationKind::EnqueueGrantRequestBatch,
        finality_mode: ResolutionStageFinalityMode::Compensable,
        admitted_release_set_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
    })
    .map_err(|err| format!("grant plan: {err}"))
}

/// Covers: SI-20, PR-10, LC-12, BRANCH-GRANT-CACHE-ONLY-FORBIDDEN
/// Contract: CacheOnly mode refuses EnqueueGrantRequestBatch ahead of any inner call while recovering all SignedIntentProduct values intact by move.
/// Arrange: CacheOnly settings, local-only deps, and a payload carrying one move-only SignedIntentProduct.
/// Act: invoke enqueue_grant_request_batch.
/// Assert: resolves to CacheOnlyModeViolation(EnqueueGrantRequestBatch) with unconsumed_single_use_inputs holding 1 SignedIntentProduct.
#[test]
fn grant_batch_cache_only_forbidden_recovers_signed_intents() -> Result<(), String> {
    // Arrange
    let root = root_with_byte(0x11);
    let cas_deps = make_cas_deps(CasStubBehavior::ReadyAndHit(root));
    let ingest_deps = make_ingest_deps(IngestStubBehavior::Ready);
    let (storage_deps, _st_calls) = make_storage_deps(StorageStubBehavior::NormalEmpty);
    let clock_deps = make_clock_deps(ClockStubBehavior::ReadyImmediate);
    let local_deps = build_cache_only_health_deps(
        &cas_deps,
        &ingest_deps,
        &storage_deps,
        &clock_deps,
        CacheOnlyHealthDepsOverrides {},
    );
    let deps = build_grant_and_prefetch_deps(local_deps, GrantAndPrefetchDepsOverrides::default());
    let cache_settings = build_settings(SettingsConstructorParamsOverrides {
        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
        automatic_grant_requests_consented: Some(false),
        ciphertext_prefetch_consented: Some(false),
        first_run_doubling_disclosed: Some(false),
        required_health_probe_components: Some(BTreeSet::from([
            HealthProbeComponent::PlaintextCas,
            HealthProbeComponent::IngestEndpoint,
        ])),
        grant_batch: Some(None),
        prefetch: Some(None),
        ..SettingsConstructorParamsOverrides::default()
    });
    let plan = build_plan_parameters_from_settings(PlanParametersFromSettingsParams {
        settings: &cache_settings,
        operation_kind: ResolutionStageOperationKind::ResolvePackage,
        finality_mode: ResolutionStageFinalityMode::Resumable,
        admitted_release_set_form: None,
    })
    .map_err(|err| format!("plan: {err}"))?;
    let payload =
        build_enqueue_grant_request_batch_payload(EnqueueGrantRequestBatchPayloadOverrides {
            input: Some(build_enqueue_grant_request_batch_input(
                EnqueueGrantRequestBatchInputOverrides {
                    signed_intents: Some(vec![build_signed_intent_product(
                        SignedIntentConstructorParamsOverrides::default(),
                    )]),
                    ..EnqueueGrantRequestBatchInputOverrides::default()
                },
            )),
            ..EnqueueGrantRequestBatchPayloadOverrides::default()
        });

    // Act
    let res = run_future(enqueue_grant_request_batch(
        &deps,
        build_enqueue_grant_request_batch_params(
            &cache_settings,
            &plan,
            EnqueueGrantRequestBatchParamsOverrides::default(),
        ),
        payload,
    ))?;

    // Assert
    let Err(err) = res else {
        return Err("expected CacheOnly refusal".to_owned());
    };
    assert!(matches!(
        err.error,
        HedgedResolutionError::ProtocolRefusal(ref r)
            if matches!(
                r.as_ref(),
                HedgedResolutionProtocolRefusal::CacheOnlyModeViolation {
                    forbidden_operation: DefaultHedgedOnlyOperation::EnqueueGrantRequestBatch
                }
            )
    ));
    assert_eq!(err.unconsumed_single_use_inputs.signed_intent_count(), 1);
    Ok(())
} // grant_batch_cache_only_forbidden_recovers_signed_intents

/// Covers: PR-10, LC-12, XA-03, BRANCH-GRANT-PLAN-FORM-LEASE-OR-DEPS-INVALID, BRANCH-GRANT-BATCH-BOUNDS-NAMESPACE-OR-RECEIPT-REFUSED, BRANCH-GRANT-BASE-NONZERO-PRICE-GUARD-REFUSED
/// Contract: missing remote deps, empty batch, CAIP-2 namespace drift, and priced EligibleBatchedFree entries fail closed ahead of custody while preserving all SignedIntentProduct values.
/// Arrange: DefaultHedged settings/plan and payloads violating remote-deps presence, empty entries, ChainPq namespace drift, and priced Base entry.
/// Act: invoke enqueue_grant_request_batch on each invalid case.
/// Assert: each returns its exact StageDeclaration refusal and preserves the single SignedIntentProduct.
#[test]
fn grant_batch_pre_custody_validation_and_base_price_guard_refuse_and_recover() -> Result<(), String>
{
    // Arrange
    let root = root_with_byte(0x12);
    let cas_deps = make_cas_deps(CasStubBehavior::ReadyAndHit(root));
    let ingest_deps = make_ingest_deps(IngestStubBehavior::Ready);
    let (storage_deps, _st_calls) = make_storage_deps(StorageStubBehavior::NormalEmpty);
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
    let deps_no_remote =
        build_grant_and_prefetch_deps(local_deps, GrantAndPrefetchDepsOverrides::default());
    let deps_full = build_grant_and_prefetch_deps(
        local_deps,
        GrantAndPrefetchDepsOverrides {
            remote_deps: Some(Some(remote_deps)),
        },
    );
    let settings = build_settings(SettingsConstructorParamsOverrides::default());
    let plan = build_default_hedged_grant_plan(&settings)?;
    let make_intent = || {
        vec![build_signed_intent_product(
            SignedIntentConstructorParamsOverrides::default(),
        )]
    };

    // Act
    let missing_remote_res = run_future(enqueue_grant_request_batch(
        &deps_no_remote,
        build_enqueue_grant_request_batch_params(
            &settings,
            &plan,
            EnqueueGrantRequestBatchParamsOverrides::default(),
        ),
        build_enqueue_grant_request_batch_payload(EnqueueGrantRequestBatchPayloadOverrides {
            input: Some(build_enqueue_grant_request_batch_input(
                EnqueueGrantRequestBatchInputOverrides {
                    signed_intents: Some(make_intent()),
                    ..EnqueueGrantRequestBatchInputOverrides::default()
                },
            )),
            ..EnqueueGrantRequestBatchPayloadOverrides::default()
        }),
    ))?;
    let empty_batch_res = run_future(enqueue_grant_request_batch(
        &deps_full,
        build_enqueue_grant_request_batch_params(
            &settings,
            &plan,
            EnqueueGrantRequestBatchParamsOverrides::default(),
        ),
        build_enqueue_grant_request_batch_payload(EnqueueGrantRequestBatchPayloadOverrides {
            input: Some(build_enqueue_grant_request_batch_input(
                EnqueueGrantRequestBatchInputOverrides {
                    asset_entries: Some(Vec::new()),
                    signed_intents: Some(make_intent()),
                    ..EnqueueGrantRequestBatchInputOverrides::default()
                },
            )),
            ..EnqueueGrantRequestBatchPayloadOverrides::default()
        }),
    ))?;
    let pq_chain = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
        namespace: Caip2ChainNamespace::ChainPq,
        chain_id: 512_001,
    })
    .map_err(|err| format!("chain id: {err}"))?;
    let ns_drift_res = run_future(enqueue_grant_request_batch(
        &deps_full,
        build_enqueue_grant_request_batch_params(
            &settings,
            &plan,
            EnqueueGrantRequestBatchParamsOverrides::default(),
        ),
        build_enqueue_grant_request_batch_payload(EnqueueGrantRequestBatchPayloadOverrides {
            input: Some(build_enqueue_grant_request_batch_input(
                EnqueueGrantRequestBatchInputOverrides {
                    caip2_chain_id: Some(pq_chain),
                    signed_intents: Some(make_intent()),
                    ..EnqueueGrantRequestBatchInputOverrides::default()
                },
            )),
            ..EnqueueGrantRequestBatchPayloadOverrides::default()
        }),
    ))?;
    let priced_entry = build_grant_request_batch_entry(GrantRequestBatchEntryOverrides {
        asset_root: Some(root),
        is_priced: Some(true),
        disposition: Some(GrantRequestAssetDisposition::EligibleBatchedFree),
        ..GrantRequestBatchEntryOverrides::default()
    });
    let priced_guard_res = run_future(enqueue_grant_request_batch(
        &deps_full,
        build_enqueue_grant_request_batch_params(
            &settings,
            &plan,
            EnqueueGrantRequestBatchParamsOverrides::default(),
        ),
        build_enqueue_grant_request_batch_payload(EnqueueGrantRequestBatchPayloadOverrides {
            input: Some(build_enqueue_grant_request_batch_input(
                EnqueueGrantRequestBatchInputOverrides {
                    asset_entries: Some(vec![priced_entry]),
                    signed_intents: Some(make_intent()),
                    ..EnqueueGrantRequestBatchInputOverrides::default()
                },
            )),
            ..EnqueueGrantRequestBatchPayloadOverrides::default()
        }),
    ))?;

    // Assert
    let Err(err_missing) = missing_remote_res else {
        return Err("expected missing remote deps refusal".to_owned());
    };
    assert_eq!(
        err_missing
            .unconsumed_single_use_inputs
            .signed_intent_count(),
        1
    );
    let Err(err_empty) = empty_batch_res else {
        return Err("expected empty batch refusal".to_owned());
    };
    assert!(matches!(
        err_empty.error,
        HedgedResolutionError::StageDeclaration(ref d)
            if matches!(d.as_ref(), ResolutionStageDeclarationError::GrantRequestBatchSizeOutOfBounds { .. })
    ));
    assert_eq!(
        err_empty.unconsumed_single_use_inputs.signed_intent_count(),
        1
    );
    let Err(err_ns) = ns_drift_res else {
        return Err("expected namespace drift refusal".to_owned());
    };
    assert_eq!(err_ns.unconsumed_single_use_inputs.signed_intent_count(), 1);
    let Err(err_priced) = priced_guard_res else {
        return Err("expected base zero-price guard refusal".to_owned());
    };
    assert!(matches!(
        err_priced.error,
        HedgedResolutionError::StageDeclaration(ref d)
            if matches!(d.as_ref(), ResolutionStageDeclarationError::BaseZeroPriceGuardRequired)
    ));
    assert_eq!(
        err_priced
            .unconsumed_single_use_inputs
            .signed_intent_count(),
        1
    );
    assert_eq!(sub_port.calls.load(Ordering::SeqCst), 0);
    Ok(())
} // grant_batch_pre_custody_validation_and_base_price_guard_refuse_and_recover
