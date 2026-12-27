//! Unit tests for `ResumeByKey` continuation, fencing-token checks, inner reconciler error confinement, and `install-stage-port/call` producer/consumer contract runners.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use boundary_wrappers::idempotency_primitives::FencingToken;
use custody_port::reconcile::{CustodyReconcileDeps, CustodyReconcileMemberMap};
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::error::IdempotencyStoreError;
use install_stage_port::call::{
    InstallStageCallDepsOverrides, build_install_stage_call_deps,
    build_install_stage_consumer_contract_params, build_install_stage_consumer_contract_payload,
    build_install_stage_producer_contract_params, build_install_stage_producer_contract_payload,
    run_install_stage_consumer_contract, run_install_stage_producer_contract,
};
use install_stage_port::declaration::{
    IdentityOnboardingMode, InstallOperatingMode, InstallOperationKind,
    InstallStagePlanParamsOverrides,
};
use install_stage_port::error::{InstallStageDisposition, InstallStageRefusalDetail};
use install_stage_port::port::IInstallStagePort;
use payment_port::reconcile::{PaymentReconcileDeps, PaymentReconcileMemberMap};
use seed_host_port::reconcile::{SeedHostReconcileDeps, SeedHostReconcileMemberMap};
use submission_port::reconcile::{SubmissionReconcileDeps, SubmissionReconcileMemberMap};

use crate::error::{InstallCoordinatorError, InstallCoordinatorRefusal};

use super::mock::{
    InstallCoordinatorConstructorParamsOverrides, InstallCoordinatorDepsOverrides,
    build_install_coordinator_deps, build_install_stage_coordinator,
};
use super::test_harness::{
    ConfigurableStorePort, StoreAcquireBehavior, StoreResumeBehavior, StoreSettleBehavior,
    store_deps_with,
};
use super::test_harness_helpers::{
    build_populated_custody_reconcile_deps, build_populated_payment_reconcile_deps,
    build_populated_seed_host_reconcile_deps, build_populated_submission_reconcile_deps,
    clean_install_port_params, resume_payload, run_stage_future,
};

/// Covers: SI-14@v3, SI-15@v4, IC-07@v4, XA-03@v4, BRANCH-INVOKE-RESUME-STORE-REFUSED-OR-REPLAYED
/// Contract: ResumeByKey maps LiveLeaseConflict to live_lease_conflict_in_flight, KeyPayloadMismatch to key_payload_mismatch, ReplayedFailure and SettledReplay(ObservedSettlement) to replayed_failure, and SettledReplay(OutputProducts) to idempotent Ok(InstallStageOutput) without re-settling.
/// Arrange: five coordinators backed by ConfigurableStorePort across ResumeStageByKey refusal and replay modes.
/// Act: invoke ResumeByKey on each coordinator.
/// Assert: each refusal maps to its exact InstallStageRefusalDetail with zero unconsumed inputs, and SettledOutputReplay returns Ok with zero SettleStageOutcome calls.
#[test]
fn invoke_resume_by_key_store_refusals_and_replays() {
    // Arrange
    let params = clean_install_port_params(Default::default());
    let mk = |resume: StoreResumeBehavior| {
        let store = Arc::new(ConfigurableStorePort::new(
            StoreAcquireBehavior::GrantLease,
            StoreSettleBehavior::Succeed,
            resume,
        ));
        let settle_calls = Arc::clone(&store.settle_calls);
        let coord = build_install_stage_coordinator(InstallCoordinatorConstructorParamsOverrides {
            deps: Some(build_install_coordinator_deps(
                InstallCoordinatorDepsOverrides {
                    idempotency_store: Some(store_deps_with(store)),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
        (coord, settle_calls)
    };

    let (c_llc, _) = mk(StoreResumeBehavior::LiveLeaseConflict);
    let (c_kpm, _) = mk(StoreResumeBehavior::KeyPayloadMismatch);
    let (c_rf, _) = mk(StoreResumeBehavior::ReplayedFailureError);
    let (c_obs, _) = mk(StoreResumeBehavior::SettledObservedFailureReplay);
    let (c_ok, ok_settle_calls) = mk(StoreResumeBehavior::SettledOutputReplay);

    // Act
    let r_llc = run_stage_future(c_llc.invoke(params, resume_payload(None)));
    let r_kpm = run_stage_future(c_kpm.invoke(params, resume_payload(None)));
    let r_rf = run_stage_future(c_rf.invoke(params, resume_payload(None)));
    let r_obs = run_stage_future(c_obs.invoke(params, resume_payload(None)));
    let r_ok = run_stage_future(c_ok.invoke(params, resume_payload(None)));

    // Assert
    assert!(matches!(r_llc, Ok(Err(_))), "expected LiveLeaseConflict");
    if let Ok(Err(e_llc)) = r_llc {
        assert_eq!(
            e_llc.disposition(),
            InstallStageDisposition::AmbiguousInFlightFailure
        );
        assert_eq!(
            e_llc.refusal_detail(),
            Some(&InstallStageRefusalDetail::LiveLeaseConflict)
        );
        assert!(e_llc.into_unconsumed_inputs().is_empty());
    }

    assert!(matches!(r_kpm, Ok(Err(_))), "expected KeyPayloadMismatch");
    if let Ok(Err(e_kpm)) = r_kpm {
        assert_eq!(
            e_kpm.refusal_detail(),
            Some(&InstallStageRefusalDetail::KeyPayloadMismatch)
        );
        assert!(e_kpm.into_unconsumed_inputs().is_empty());
    }

    for res in [r_rf, r_obs] {
        assert!(matches!(res, Ok(Err(_))), "expected ReplayedFailure");
        if let Ok(Err(err)) = res {
            assert!(matches!(
                err.refusal_detail(),
                Some(InstallStageRefusalDetail::ReplayedFailure { .. })
            ));
            assert!(err.into_unconsumed_inputs().is_empty());
        }
    }

    assert!(matches!(r_ok, Ok(Ok(_))), "expected SettledReplay Ok");
    if let Ok(Ok(out)) = r_ok {
        assert_eq!(
            out.install_receipt.operation,
            InstallOperationKind::CleanInstall
        );
        assert_eq!(ok_settle_calls.load(Ordering::SeqCst), 0);
    }
} // invoke_resume_by_key_store_refusals_and_replays

/// Covers: SI-15@v4, IC-07@v4, XA-03@v4, XA-04, BRANCH-INVOKE-RESUME-FENCING-TOKEN-MISMATCH
/// Contract: ResumeByKey fails closed with PreEffectFailure CheckpointSequenceViolation when active_fencing_token <= previous_lapsed_token or disagrees with payload.reclaimed_fencing_token.
/// Arrange: one coordinator whose store returns non-monotonic active_fencing_token == previous_lapsed_token and one valid coordinator invoked with a mismatched expected reclaimed_fencing_token.
/// Act: invoke ResumeByKey on both coordinators.
/// Assert: both return PreEffectFailure confining InstallCoordinatorRefusal::CheckpointSequenceViolation with zero unconsumed inputs.
#[test]
fn invoke_resume_by_key_refuses_fencing_token_mismatch() {
    // Arrange
    let params = clean_install_port_params(Default::default());
    let store_non_mono = Arc::new(ConfigurableStorePort::new(
        StoreAcquireBehavior::GrantLease,
        StoreSettleBehavior::Succeed,
        StoreResumeBehavior::ReclaimNonMonotonicToken,
    ));
    let coord_non_mono =
        build_install_stage_coordinator(InstallCoordinatorConstructorParamsOverrides {
            deps: Some(build_install_coordinator_deps(
                InstallCoordinatorDepsOverrides {
                    idempotency_store: Some(store_deps_with(store_non_mono)),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let coord_valid = build_install_stage_coordinator(Default::default());
    let wrong_expected_token = FencingToken::initial();

    // Act
    let r_non_mono = run_stage_future(coord_non_mono.invoke(params, resume_payload(None)));
    let r_mismatch =
        run_stage_future(coord_valid.invoke(params, resume_payload(Some(wrong_expected_token))));

    // Assert
    for res in [r_non_mono, r_mismatch] {
        assert!(
            matches!(res, Ok(Err(_))),
            "expected fencing token mismatch refusal"
        );
        if let Ok(Err(err)) = res {
            assert_eq!(err.disposition(), InstallStageDisposition::PreEffectFailure);
            let coord_err = err.downcast_member_source_ref::<InstallCoordinatorError>();
            assert!(coord_err.is_some(), "expected InstallCoordinatorError");
            if let Some(coord_err) = coord_err {
                assert!(matches!(
                    coord_err.refusal(),
                    Some(InstallCoordinatorRefusal::CheckpointSequenceViolation { .. })
                ));
            }
            assert!(err.into_unconsumed_inputs().is_empty());
        }
    }
} // invoke_resume_by_key_refuses_fencing_token_mismatch

/// Covers: SI-15@v4, IC-07@v4, XA-03@v4, XA-04, BRANCH-INVOKE-RESUME-INNER-RECONCILE-ERROR
/// Contract: ResumeByKey dispatches real inner-port reconcilers (reconcile_custody, reconcile_payment_lease, reconcile_submission_lapsed_lease, reconcile_seed_host), maps unselected-member conflicts to CheckpointSequenceViolation, and confines real IdempotencyStoreError unchanged when populated members hit a store conflict.
/// Arrange: four coordinators with empty member maps plus four coordinators with populated members backed by a failing LiveLeaseConflict store.
/// Act: invoke FullNetworked ResumeByKey on all eight coordinators.
/// Assert: empty-map coordinators fail with CheckpointSequenceViolation, populated-member coordinators confine downcastable IdempotencyStoreError unchanged, and all eight recover empty unconsumed inputs.
#[test]
fn invoke_resume_by_key_handles_inner_reconcile_errors() {
    // Arrange
    let params = clean_install_port_params(Default::default());
    let empty_store = IdempotencyStoreCallDeps {
        members: Default::default(),
    };
    let failing_store = store_deps_with(Arc::new(ConfigurableStorePort::new(
        StoreAcquireBehavior::GrantLease,
        StoreSettleBehavior::Succeed,
        StoreResumeBehavior::LiveLeaseConflict,
    )));

    let c_custody = build_install_stage_coordinator(InstallCoordinatorConstructorParamsOverrides {
        deps: Some(build_install_coordinator_deps(
            InstallCoordinatorDepsOverrides {
                custody_reconcile: Some(Some(CustodyReconcileDeps {
                    custody_members: CustodyReconcileMemberMap::new(),
                    idempotency_store: empty_store.clone(),
                })),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let c_payment = build_install_stage_coordinator(InstallCoordinatorConstructorParamsOverrides {
        deps: Some(build_install_coordinator_deps(
            InstallCoordinatorDepsOverrides {
                payment_reconcile: Some(Some(PaymentReconcileDeps {
                    payment_members: PaymentReconcileMemberMap::new(),
                    idempotency_store: empty_store.clone(),
                })),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let c_submission =
        build_install_stage_coordinator(InstallCoordinatorConstructorParamsOverrides {
            deps: Some(build_install_coordinator_deps(
                InstallCoordinatorDepsOverrides {
                    submission_reconcile: Some(Some(SubmissionReconcileDeps {
                        submission_members: SubmissionReconcileMemberMap::new(),
                        idempotency_store_deps: empty_store.clone(),
                    })),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let c_seed = build_install_stage_coordinator(InstallCoordinatorConstructorParamsOverrides {
        deps: Some(build_install_coordinator_deps(
            InstallCoordinatorDepsOverrides {
                seed_host_reconcile: Some(Some(SeedHostReconcileDeps {
                    idempotency_store: empty_store,
                    seed_hosts: SeedHostReconcileMemberMap::new(),
                })),
                ..Default::default()
            },
        )),
        ..Default::default()
    });

    let c_custody_real =
        build_install_stage_coordinator(InstallCoordinatorConstructorParamsOverrides {
            deps: Some(build_install_coordinator_deps(
                InstallCoordinatorDepsOverrides {
                    custody_reconcile: Some(Some(build_populated_custody_reconcile_deps(
                        failing_store.clone(),
                    ))),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let c_payment_real =
        build_install_stage_coordinator(InstallCoordinatorConstructorParamsOverrides {
            deps: Some(build_install_coordinator_deps(
                InstallCoordinatorDepsOverrides {
                    payment_reconcile: Some(Some(build_populated_payment_reconcile_deps(
                        failing_store.clone(),
                    ))),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let c_submission_real =
        build_install_stage_coordinator(InstallCoordinatorConstructorParamsOverrides {
            deps: Some(build_install_coordinator_deps(
                InstallCoordinatorDepsOverrides {
                    submission_reconcile: Some(Some(build_populated_submission_reconcile_deps(
                        failing_store.clone(),
                    ))),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let c_seed_real =
        build_install_stage_coordinator(InstallCoordinatorConstructorParamsOverrides {
            deps: Some(build_install_coordinator_deps(
                InstallCoordinatorDepsOverrides {
                    seed_host_reconcile: Some(Some(build_populated_seed_host_reconcile_deps(
                        failing_store,
                    ))),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });

    // Act
    let r_custody = run_stage_future(c_custody.invoke(params, resume_payload(None)));
    let r_payment = run_stage_future(c_payment.invoke(params, resume_payload(None)));
    let r_submission = run_stage_future(c_submission.invoke(params, resume_payload(None)));
    let r_seed = run_stage_future(c_seed.invoke(params, resume_payload(None)));
    let r_custody_real = run_stage_future(c_custody_real.invoke(params, resume_payload(None)));
    let r_payment_real = run_stage_future(c_payment_real.invoke(params, resume_payload(None)));
    let r_submission_real =
        run_stage_future(c_submission_real.invoke(params, resume_payload(None)));
    let r_seed_real = run_stage_future(c_seed_real.invoke(params, resume_payload(None)));

    // Assert
    for res in [r_custody, r_payment, r_submission, r_seed] {
        assert!(matches!(res, Ok(Err(_))), "expected inner reconcile error");
        if let Ok(Err(err)) = res {
            let coord_err = err.downcast_member_source_ref::<InstallCoordinatorError>();
            assert!(coord_err.is_some(), "expected InstallCoordinatorError");
            if let Some(coord_err) = coord_err {
                assert!(matches!(
                    coord_err.refusal(),
                    Some(InstallCoordinatorRefusal::CheckpointSequenceViolation { .. })
                ));
            }
            assert!(err.into_unconsumed_inputs().is_empty());
        }
    }
    for (idx, res) in [
        r_custody_real,
        r_payment_real,
        r_submission_real,
        r_seed_real,
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            matches!(res, Ok(Err(_))),
            "expected real inner reconcile store error for case {idx}"
        );
        if let Ok(Err(err)) = res {
            let coord_err = err.downcast_member_source_ref::<InstallCoordinatorError>();
            assert!(
                coord_err.is_some(),
                "expected InstallCoordinatorError for case {idx}"
            );
            if let Some(coord_err) = coord_err {
                assert!(
                    coord_err
                        .downcast_inner_error_ref::<IdempotencyStoreError>()
                        .is_some(),
                    "expected downcastable IdempotencyStoreError for case {idx}, got {coord_err:?}"
                );
            }
            assert!(err.into_unconsumed_inputs().is_empty());
        }
    }
} // invoke_resume_by_key_handles_inner_reconcile_errors

/// Covers: SI-20@v3, SI-15@v4, IC-07@v4, BRANCH-INVOKE-CACHE-ONLY-ISOLATION-ENFORCED, BRANCH-INVOKE-RESUME-COMPLETED-SUCCESS
/// Contract: CacheOnly ResumeByKey never dispatches excluded identity/networked inner reconcilers (custody, payment, submission, seed_host) even when configured on deps.
/// Arrange: a coordinator wiring all four inner reconcilers to fail, invoked with a CacheOnly ResumeByKey plan.
/// Act: invoke InstallStageCoordinator::invoke with CacheOnly plan parameters and ResumeByKey payload.
/// Assert: returns Ok(InstallStageOutput) without touching any excluded inner reconciler.
#[test]
fn invoke_resume_by_key_cache_only_skips_excluded_reconcilers() {
    // Arrange
    let failing_store = store_deps_with(Arc::new(ConfigurableStorePort::new(
        StoreAcquireBehavior::GrantLease,
        StoreSettleBehavior::Succeed,
        StoreResumeBehavior::LiveLeaseConflict,
    )));
    let coordinator =
        build_install_stage_coordinator(InstallCoordinatorConstructorParamsOverrides {
            deps: Some(build_install_coordinator_deps(
                InstallCoordinatorDepsOverrides {
                    custody_reconcile: Some(Some(build_populated_custody_reconcile_deps(
                        failing_store.clone(),
                    ))),
                    payment_reconcile: Some(Some(build_populated_payment_reconcile_deps(
                        failing_store.clone(),
                    ))),
                    submission_reconcile: Some(Some(build_populated_submission_reconcile_deps(
                        failing_store.clone(),
                    ))),
                    seed_host_reconcile: Some(Some(build_populated_seed_host_reconcile_deps(
                        failing_store,
                    ))),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let params = clean_install_port_params(InstallStagePlanParamsOverrides {
        operating_mode: Some(InstallOperatingMode::CacheOnly),
        identity_onboarding: Some(IdentityOnboardingMode::DisabledCacheOnly),
        ..Default::default()
    });

    // Act
    let outcome = run_stage_future(coordinator.invoke(params, resume_payload(None)));

    // Assert
    assert!(
        matches!(outcome, Ok(Ok(_))),
        "expected CacheOnly ResumeByKey to succeed without invoking excluded reconcilers"
    );
    if let Ok(Ok(output)) = outcome {
        assert_eq!(
            output.install_receipt.operating_mode,
            InstallOperatingMode::CacheOnly
        );
        assert!(output.install_receipt.identity_anchor_commitment.is_none());
        assert!(output.install_receipt.did_document_anchor.is_none());
    }
} // invoke_resume_by_key_cache_only_skips_excluded_reconcilers

/// Covers: SI-15@v4, IC-07@v4, XA-03@v4, BRANCH-INVOKE-RESUME-COMPLETED-SUCCESS
/// Contract: ResumeByKey reclaims a lapsed lease under the advanced FencingToken, completes remaining checkpoints, settles OutputProducts, and returns a conformant InstallStageOutput carrying the authoritative reclaimed fencing token.
/// Arrange: default coordinator and a ResumeByKey payload carrying the expected advanced FencingToken (initial + 1).
/// Act: invoke InstallStageCoordinator::invoke.
/// Assert: returns Ok(InstallStageOutput) whose authoritative_fencing_token and settlement_outcome_envelope.fencing_token() equal the advanced token.
#[test]
fn invoke_resume_by_key_completes_and_settles_with_reclaimed_token() {
    // Arrange
    let coordinator = build_install_stage_coordinator(Default::default());
    let params = clean_install_port_params(Default::default());
    let expected_token = FencingToken::initial()
        .advance()
        .unwrap_or(FencingToken::initial());

    // Act
    let outcome =
        run_stage_future(coordinator.invoke(params, resume_payload(Some(expected_token))));

    // Assert
    assert!(
        matches!(outcome, Ok(Ok(_))),
        "expected ResumeByKey to complete and settle"
    );
    if let Ok(Ok(output)) = outcome {
        assert_eq!(
            output.checkpoint_ledger_receipt.authoritative_fencing_token,
            expected_token
        );
        assert_eq!(
            output
                .checkpoint_ledger_receipt
                .settlement_outcome_envelope
                .fencing_token(),
            expected_token
        );
        assert!(output.admits_protected_operations());
    }
} // invoke_resume_by_key_completes_and_settles_with_reclaimed_token

/// Covers: SI-01@v3, SI-02@v3, SI-03@v3, SI-04@v3, SI-05@v3, SI-06@v3, SI-07@v3, SI-08@v3, SI-09@v3, SI-10@v3, SI-11@v3, SI-12@v3, SI-13@v3, SI-14@v3, SI-15@v4, SI-16@v3, SI-17@v3, SI-18@v3, SI-19@v3, SI-20@v3, IC-01@v3, IC-02@v3, IC-03@v3, IC-04@v3, IC-05@v3, IC-06@v3, IC-07@v4, IC-08@v3, XA-03@v4, XA-04, BRANCH-INVOKE-FRESH-SUCCESS
/// Contract: InstallStageCoordinator passes both run_install_stage_producer_contract and run_install_stage_consumer_contract from install_stage_port::call across all 7 InstallOperationKinds, both entry surfaces, all 4 control surfaces, FullNetworked and CacheOnly, boundary extremes, and refusal cases.
/// Arrange: default InstallStageCoordinator registered in InstallStageCallDeps alongside canonical producer and consumer contract runner payloads.
/// Act: execute run_install_stage_producer_contract and run_install_stage_consumer_contract on a single-threaded Tokio runtime.
/// Assert: both contract runners resolve to Ok(InstallStageContractReport) with all canonical accepted and refusal cases verified.
#[test]
fn coordinator_passes_install_stage_producer_and_consumer_contracts() {
    // Arrange
    let coordinator = build_install_stage_coordinator(Default::default());
    let declaration = coordinator.declaration().clone();
    let call_deps = build_install_stage_call_deps(
        &declaration,
        &coordinator,
        InstallStageCallDepsOverrides::default(),
    );
    let producer_params = build_install_stage_producer_contract_params(Default::default());
    let producer_payload = build_install_stage_producer_contract_payload(Default::default());
    let consumer_params = build_install_stage_consumer_contract_params(Default::default());
    let consumer_payload = build_install_stage_consumer_contract_payload(Default::default());

    // Act
    let runtime = tokio::runtime::Builder::new_current_thread().build();
    assert!(runtime.is_ok(), "expected tokio runtime");
    let Ok(runtime) = runtime else {
        return;
    };
    let producer_res = runtime.block_on(run_install_stage_producer_contract(
        &call_deps,
        producer_params,
        producer_payload,
    ));
    let consumer_res = runtime.block_on(run_install_stage_consumer_contract(
        &call_deps,
        consumer_params,
        consumer_payload,
    ));

    // Assert
    assert!(
        producer_res.is_ok(),
        "producer contract failed: {producer_res:?}"
    );
    assert!(
        consumer_res.is_ok(),
        "consumer contract failed: {consumer_res:?}"
    );
    if let (Ok(producer_report), Ok(consumer_report)) = (producer_res, consumer_res) {
        assert!(producer_report.accepted_cases_verified >= 8);
        assert_eq!(producer_report.refusal_cases_verified, 0);
        assert!(consumer_report.accepted_cases_verified >= 2);
        assert!(consumer_report.refusal_cases_verified >= 4);
    }
} // coordinator_passes_install_stage_producer_and_consumer_contracts
