//! Unit tests covering submission, lease conflict, non-submitting dispositions, and post-effect errors of [`super::enqueue_grant_request_batch`] (`PR-10`, `LC-12`, `XA-03`).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, build_signed_intent_product,
};
use resolution_stage_port::declaration::{
    DurableGrantRequestState, EnqueueGrantRequestBatchInputOverrides, GrantRequestAssetDisposition,
    GrantRequestBatchEntryOverrides, ResolutionStageFinalityMode, ResolutionStageOperationKind,
    build_enqueue_grant_request_batch_input, build_grant_request_batch_entry,
};
use resolution_stage_port::error::GrantRequestRefusalReason;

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

/// Covers: PR-10, LC-12, BRANCH-GRANT-NON-SUBMITTING-DISPOSITIONS-ONLY
/// Contract: non-submitting dispositions emit zero call_submission calls (persisting queued requests when signed_intents is empty, and refusing with GrantRequestAssetRefused + move recovery when signed_intents is non-empty).
/// Arrange: DefaultHedged deps with a QueuedBehindKeyRegistration + PricedNoticeOnlyNoTransaction batch, once with empty signed_intents and once with one SignedIntentProduct.
/// Act: invoke enqueue_grant_request_batch for both payloads.
/// Assert: empty signed_intents returns Ok(Queued) with zero submission calls and confers_authorization_without_entitlement_view() == false; non-empty signed_intents returns GrantRequestAssetRefused recovering the intent.
#[test]
fn grant_batch_non_submitting_dispositions_never_submit_and_recover_intents() -> Result<(), String>
{
    // Arrange
    let root_q = root_with_byte(0x21);
    let root_p = root_with_byte(0x22);
    let cas_deps = make_cas_deps(CasStubBehavior::ReadyAndHit(root_q));
    let ingest_deps = make_ingest_deps(IngestStubBehavior::Ready);
    let (storage_deps, st_calls) = make_storage_deps(StorageStubBehavior::NormalEmpty);
    let clock_deps = make_clock_deps(ClockStubBehavior::ReadyImmediate);
    let local_deps = build_cache_only_health_deps(
        &cas_deps,
        &ingest_deps,
        &storage_deps,
        &clock_deps,
        CacheOnlyHealthDepsOverrides {},
    );
    let idem_deps = make_idempotency_store_deps(IdempotencyStubBehavior::GrantAndSettle);
    let hash_deps = make_hashing_deps(HashingStubBehavior::CommitOk(root_q));
    let cf_deps = make_chain_forms_deps()?;
    let qv_deps = make_quorum_view_deps(true)?;
    let trans_deps = make_transport_deps(TransportStubBehavior::PiecesReady);
    let disc_deps = make_discovery_deps();
    let sh_deps = make_seed_host_deps(SeedHostStubBehavior::ReadyWithRoot(root_q));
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
    let settings = build_settings(SettingsConstructorParamsOverrides::default());
    let plan = build_default_hedged_grant_plan(&settings)?;
    let entries = vec![
        build_grant_request_batch_entry(GrantRequestBatchEntryOverrides {
            asset_root: Some(root_q),
            is_priced: Some(false),
            disposition: Some(GrantRequestAssetDisposition::QueuedBehindKeyRegistration),
            ..GrantRequestBatchEntryOverrides::default()
        }),
        build_grant_request_batch_entry(GrantRequestBatchEntryOverrides {
            asset_root: Some(root_p),
            is_priced: Some(true),
            disposition: Some(GrantRequestAssetDisposition::PricedNoticeOnlyNoTransaction),
            ..GrantRequestBatchEntryOverrides::default()
        }),
    ];

    // Act
    let ok_res = run_future(enqueue_grant_request_batch(
        &deps,
        build_enqueue_grant_request_batch_params(
            &settings,
            &plan,
            EnqueueGrantRequestBatchParamsOverrides::default(),
        ),
        build_enqueue_grant_request_batch_payload(EnqueueGrantRequestBatchPayloadOverrides {
            input: Some(build_enqueue_grant_request_batch_input(
                EnqueueGrantRequestBatchInputOverrides {
                    asset_entries: Some(entries.clone()),
                    signed_intents: Some(Vec::new()),
                    ..EnqueueGrantRequestBatchInputOverrides::default()
                },
            )),
            ..EnqueueGrantRequestBatchPayloadOverrides::default()
        }),
    ))?;
    let refused_res = run_future(enqueue_grant_request_batch(
        &deps,
        build_enqueue_grant_request_batch_params(
            &settings,
            &plan,
            EnqueueGrantRequestBatchParamsOverrides::default(),
        ),
        build_enqueue_grant_request_batch_payload(EnqueueGrantRequestBatchPayloadOverrides {
            input: Some(build_enqueue_grant_request_batch_input(
                EnqueueGrantRequestBatchInputOverrides {
                    asset_entries: Some(entries),
                    signed_intents: Some(vec![build_signed_intent_product(
                        SignedIntentConstructorParamsOverrides::default(),
                    )]),
                    ..EnqueueGrantRequestBatchInputOverrides::default()
                },
            )),
            ..EnqueueGrantRequestBatchPayloadOverrides::default()
        }),
    ))?;

    // Assert
    let out = ok_res.map_err(|err| format!("unexpected err: {err}"))?;
    assert_eq!(out.request_state(), DurableGrantRequestState::Queued);
    assert!(
        !out.request_state()
            .confers_authorization_without_entitlement_view()
    );
    assert!(out.submitted_asset_roots().is_empty());
    assert!(out.priced_notice_asset_roots().contains(&root_p));
    assert!(st_calls.load(Ordering::SeqCst) >= 1);
    assert_eq!(sub_port.calls.load(Ordering::SeqCst), 0);

    let Err(refused_err) = refused_res else {
        return Err("expected GrantRequestAssetRefused".to_owned());
    };
    assert!(matches!(
        refused_err.error,
        HedgedResolutionError::ProtocolRefusal(ref r)
            if matches!(
                r.as_ref(),
                HedgedResolutionProtocolRefusal::GrantRequestAssetRefused {
                    asset_root,
                    reason: GrantRequestRefusalReason::QueuedBehindKeyRegistration
                } if *asset_root == root_q
            )
    ));
    assert_eq!(
        refused_err
            .unconsumed_single_use_inputs
            .signed_intent_count(),
        1
    );
    Ok(())
} // grant_batch_non_submitting_dispositions_never_submit_and_recover_intents

/// Covers: PR-10, LC-12, XA-03, BRANCH-GRANT-LEASE-FENCING-CONFLICT, BRANCH-GRANT-BATCH-SUBMITTED-OPEN-ZERO-AUTHORIZATION, BRANCH-GRANT-INNER-PORT-ERROR
/// Contract: eligible free batches surface LeaseFencingConflict with recovered intents on live lease conflict, submit sponsored free batches into Open zero-authorization state on grant, and return empty single-use inputs on SettledPostEffectFailure.
/// Arrange: DefaultHedged deps configured for (1) LiveLeaseConflict, (2) GrantAndSettle + AcceptSponsored, and (3) GrantAndSettle + SettledPostEffectFailure.
/// Act: invoke enqueue_grant_request_batch across all three configurations.
/// Assert: (1) returns LeaseFencingConflict recovering 1 intent; (2) returns Ok(Open) with 1 commit_receipt and zero authorization; (3) returns Submission error with 0 unconsumed single-use inputs.
#[test]
fn grant_batch_lease_conflict_open_submission_and_post_effect_error() -> Result<(), String> {
    // Arrange
    let root = root_with_byte(0x33);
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
    let idem_conflict = make_idempotency_store_deps(IdempotencyStubBehavior::LiveLeaseConflict);
    let idem_ok = make_idempotency_store_deps(IdempotencyStubBehavior::GrantAndSettle);
    let hash_deps = make_hashing_deps(HashingStubBehavior::CommitOk(root));
    let cf_deps = make_chain_forms_deps()?;
    let qv_deps = make_quorum_view_deps(true)?;
    let trans_deps = make_transport_deps(TransportStubBehavior::PiecesReady);
    let disc_deps = make_discovery_deps();
    let sh_deps = make_seed_host_deps(SeedHostStubBehavior::ReadyWithRoot(root));
    let cust_deps = make_custody_deps(CustodyStubBehavior::CredentialHeld);
    let sub_ok_port = StubSubmissionPort {
        behavior: SubmissionStubBehavior::AcceptSponsored,
        calls: Arc::new(AtomicUsize::new(0)),
    };
    let sub_post_err_port = StubSubmissionPort {
        behavior: SubmissionStubBehavior::SettledPostEffectFailure,
        calls: Arc::new(AtomicUsize::new(0)),
    };
    let sub_ok_deps = make_submission_deps(&sub_ok_port);
    let sub_post_err_deps = make_submission_deps(&sub_post_err_port);

    let deps_conflict = build_grant_and_prefetch_deps(
        local_deps,
        GrantAndPrefetchDepsOverrides {
            remote_deps: Some(Some(build_grant_and_prefetch_remote_deps(
                &idem_conflict,
                &hash_deps,
                &cf_deps,
                &qv_deps,
                &trans_deps,
                &disc_deps,
                &sh_deps,
                &cust_deps,
                &sub_ok_deps,
                GrantAndPrefetchRemoteDepsOverrides {},
            ))),
        },
    );
    let deps_open = build_grant_and_prefetch_deps(
        local_deps,
        GrantAndPrefetchDepsOverrides {
            remote_deps: Some(Some(build_grant_and_prefetch_remote_deps(
                &idem_ok,
                &hash_deps,
                &cf_deps,
                &qv_deps,
                &trans_deps,
                &disc_deps,
                &sh_deps,
                &cust_deps,
                &sub_ok_deps,
                GrantAndPrefetchRemoteDepsOverrides {},
            ))),
        },
    );
    let cust_err_deps = make_custody_deps(CustodyStubBehavior::ValueRefusal);
    let deps_custody_err = build_grant_and_prefetch_deps(
        local_deps,
        GrantAndPrefetchDepsOverrides {
            remote_deps: Some(Some(build_grant_and_prefetch_remote_deps(
                &idem_ok,
                &hash_deps,
                &cf_deps,
                &qv_deps,
                &trans_deps,
                &disc_deps,
                &sh_deps,
                &cust_err_deps,
                &sub_ok_deps,
                GrantAndPrefetchRemoteDepsOverrides {},
            ))),
        },
    );
    let deps_post_err = build_grant_and_prefetch_deps(
        local_deps,
        GrantAndPrefetchDepsOverrides {
            remote_deps: Some(Some(build_grant_and_prefetch_remote_deps(
                &idem_ok,
                &hash_deps,
                &cf_deps,
                &qv_deps,
                &trans_deps,
                &disc_deps,
                &sh_deps,
                &cust_deps,
                &sub_post_err_deps,
                GrantAndPrefetchRemoteDepsOverrides {},
            ))),
        },
    );

    let settings = build_settings(SettingsConstructorParamsOverrides::default());
    let plan = build_default_hedged_grant_plan(&settings)?;
    let make_payload = || {
        build_enqueue_grant_request_batch_payload(EnqueueGrantRequestBatchPayloadOverrides {
            input: Some(build_enqueue_grant_request_batch_input(
                EnqueueGrantRequestBatchInputOverrides {
                    asset_entries: Some(vec![build_grant_request_batch_entry(
                        GrantRequestBatchEntryOverrides {
                            asset_root: Some(root),
                            is_priced: Some(false),
                            disposition: Some(GrantRequestAssetDisposition::EligibleBatchedFree),
                            ..GrantRequestBatchEntryOverrides::default()
                        },
                    )]),
                    signed_intents: Some(vec![build_signed_intent_product(
                        SignedIntentConstructorParamsOverrides::default(),
                    )]),
                    ..EnqueueGrantRequestBatchInputOverrides::default()
                },
            )),
            ..EnqueueGrantRequestBatchPayloadOverrides::default()
        })
    };

    // Act
    let conflict_res = run_future(enqueue_grant_request_batch(
        &deps_conflict,
        build_enqueue_grant_request_batch_params(
            &settings,
            &plan,
            EnqueueGrantRequestBatchParamsOverrides::default(),
        ),
        make_payload(),
    ))?;
    let open_res = run_future(enqueue_grant_request_batch(
        &deps_open,
        build_enqueue_grant_request_batch_params(
            &settings,
            &plan,
            EnqueueGrantRequestBatchParamsOverrides::default(),
        ),
        make_payload(),
    ))?;
    let custody_err_res = run_future(enqueue_grant_request_batch(
        &deps_custody_err,
        build_enqueue_grant_request_batch_params(
            &settings,
            &plan,
            EnqueueGrantRequestBatchParamsOverrides::default(),
        ),
        make_payload(),
    ))?;
    let post_err_res = run_future(enqueue_grant_request_batch(
        &deps_post_err,
        build_enqueue_grant_request_batch_params(
            &settings,
            &plan,
            EnqueueGrantRequestBatchParamsOverrides::default(),
        ),
        make_payload(),
    ))?;

    // Assert
    let Err(conflict_err) = conflict_res else {
        return Err("expected LeaseFencingConflict".to_owned());
    };
    assert!(matches!(
        conflict_err.error,
        HedgedResolutionError::ProtocolRefusal(ref r)
            if matches!(
                r.as_ref(),
                HedgedResolutionProtocolRefusal::LeaseFencingConflict {
                    active_fencing_token: Some(_),
                    ..
                }
            )
    ));
    assert_eq!(
        conflict_err
            .unconsumed_single_use_inputs
            .signed_intent_count(),
        1
    );

    let open_out = open_res.map_err(|err| format!("expected Open output, got: {err}"))?;
    assert_eq!(open_out.request_state(), DurableGrantRequestState::Open);
    assert!(
        !open_out
            .request_state()
            .confers_authorization_without_entitlement_view()
    );
    assert!(open_out.submitted_asset_roots().contains(&root));
    assert_eq!(open_out.commit_receipts().len(), 1);
    assert_eq!(sub_ok_port.calls.load(Ordering::SeqCst), 1);

    let Err(custody_err) = custody_err_res else {
        return Err("expected unrecoverable Custody error".to_owned());
    };
    assert!(matches!(
        custody_err.error,
        HedgedResolutionError::Custody(_)
    ));
    assert_eq!(
        custody_err
            .unconsumed_single_use_inputs
            .signed_intent_count(),
        1
    );

    let Err(post_err) = post_err_res else {
        return Err("expected Submission post-effect error".to_owned());
    };
    assert!(matches!(
        post_err.error,
        HedgedResolutionError::Submission(_)
    ));
    assert!(post_err.unconsumed_single_use_inputs.is_empty());
    Ok(())
} // grant_batch_lease_conflict_open_submission_and_post_effect_error
