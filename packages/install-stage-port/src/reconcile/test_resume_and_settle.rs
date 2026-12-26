//! Unit tests covering stateful `IdempotencyStorePortSubstitute` resume/settle/replay short-circuits, `ObservedServiceSettlement` settlement, and single-use `NoEffectObserved` release for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingToken, InputFingerprintConstructorParamsOverrides,
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    ObservedSettlementOutcomeConstructorParamsOverrides, SettlementOutcomePayload,
    build_input_fingerprint, build_observed_service_settlement, build_observed_settlement_outcome,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, build_keyed_digest,
};
use idempotency_store_port::call::{
    IdempotencyCallExecutionContextOverrides, build_idempotency_call_execution_context,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordConstructorParamsOverrides, IdempotencyStoreOutputForm,
    ObservedSettlementOutcomeRecordOverrides, SingleUseCustodySlotForm,
    build_idempotency_outcome_record, build_idempotency_outcome_record_form,
    build_idempotency_store_declaration, build_observed_settlement_outcome_record,
};
use idempotency_store_port::error::RecoveredSingleUseInputs;
use idempotency_store_port::port::{
    IdempotencyStoreOutput, SettledOutputSlotClaimEntryOverrides, SettledStageReplayOverrides,
    StageResumeDecision, StageResumedOrReplayResponseOverrides,
    build_settled_output_slot_claim_entry, build_settled_stage_replay,
    build_stage_resumed_or_replay_response,
};

use crate::acceptance::build_install_stage_input_forms;
use crate::declaration::InstallOperationKind;
use crate::error::{
    InstallStageError, InstallStageReplayedFailureParamsOverrides,
    build_install_stage_replayed_failure_params,
};

use super::dispatch::reconcile_install_stage;
use super::interface::{
    InstallStageEscalationReason, InstallStageReconcileEntryOutcome, InstallStageReconcileTarget,
};
use super::mock::{
    AlreadySettledFailureEntryOverrides, AlreadySettledOutputEntryOverrides,
    EscalationNeededEntryOverrides, InstallStageReconcilePayloadOverrides,
    LiveLeaseSkippedEntryOverrides, ReconciledFailureEntryOverrides,
    ReconciledOutputEntryOverrides, RecordAbsentEntryOverrides,
    build_already_settled_failure_entry, build_already_settled_output_entry,
    build_escalation_needed_entry, build_install_stage_reconcile_params,
    build_install_stage_reconcile_payload, build_live_lease_skipped_entry,
    build_reconciled_failure_entry, build_reconciled_output_entry, build_record_absent_entry,
};
use super::test_harness::{
    INITIAL_TEST_UNIX_MILLIS, ScriptedInstallStagePort, ScriptedStorePort,
    advance_substitute_clock, extract_onboarding_single_use_form, make_conformant_output,
    make_execution_key, make_onboarding_custody_slot, make_reconcile_deps, make_store_deps,
    make_substitute_store, poll_ready, seed_in_flight_stage,
};

/// Covers: XA-03@v4, SI-14@v3, SI-15@v4, IC-07@v4, BRANCH-RECONCILE-RESUME-LIVE-LEASE-SKIPPED@v3, BRANCH-RECONCILE-RESUME-RECORD-ABSENT@v3, BRANCH-RECONCILE-RESUME-KEY-PAYLOAD-MISMATCH@v3, BRANCH-RECONCILE-RESUME-ALREADY-SETTLED-OUTPUT@v3, BRANCH-RECONCILE-STAGE-OK-SETTLED-OUTPUT@v3
/// Contract: against IdempotencyStorePortSubstitute, reconcile_install_stage reports RecordAbsent for unknown keys, LiveLeaseSkipped while a lease is live, KeyPayloadMismatch on divergent fingerprint, ReconciledOutput after virtual-clock lease lapse, and AlreadySettledOutput on subsequent replay with zero extra stage port invocations.
/// Arrange: IdempotencyStorePortSubstitute seeded with one in-flight CleanInstall lease carrying encrypted OnboardingSecret custody, plus an absent key and a divergent fingerprint.
/// Act: invoke reconcile_install_stage on (1) absent key, (2) live lease, (3) divergent fingerprint, (4) after virtual clock advances past checkpoint_lease_ttl_millis, and (5) replay after settlement.
/// Assert: single-entry vectors equal RecordAbsent, LiveLeaseSkipped (with active token 1 and expiry), EscalationNeeded(KeyPayloadMismatch), ReconciledOutput (token 1 -> 2, already_settled_by_port=false), and AlreadySettledOutput; stage port runs exactly once with reclaimed token 2.
#[test]
fn stateful_substitute_covers_absent_live_mismatch_reclaim_settle_and_replay() {
    // Arrange
    let params = build_install_stage_reconcile_params(Default::default());
    let input_forms = build_install_stage_input_forms(Default::default());
    let (substitute, store_deps) = make_substitute_store(INITIAL_TEST_UNIX_MILLIS);
    let absent_key = make_execution_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        0x01_u8,
        INITIAL_TEST_UNIX_MILLIS,
    );
    let stage_key = make_execution_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        0x02_u8,
        INITIAL_TEST_UNIX_MILLIS,
    );
    let custody_slot = make_onboarding_custody_slot(0x77_u8, &input_forms);
    let (initial_token, recorded_fp) = seed_in_flight_stage(
        &store_deps,
        &params.store_call_params,
        stage_key,
        INITIAL_TEST_UNIX_MILLIS,
        vec![custody_slot],
    );
    let divergent_fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([0xEE_u8; KEYED_DIGEST_BYTE_LENGTH]),
        })),
    });
    let lease_ttl = params
        .stage_acceptance_params
        .stage_params
        .checkpoint_lease_ttl_millis();
    let token2 = initial_token.advance().expect("token 1 advances to 2");
    let after_lapse = INITIAL_TEST_UNIX_MILLIS
        .saturating_add(lease_ttl)
        .saturating_add(500_u64);
    let conformant_output =
        make_conformant_output(&params, &input_forms, stage_key, token2, after_lapse, None);
    let stage_port = ScriptedInstallStagePort::new(vec![Ok(conformant_output.clone())]);
    let deps = make_reconcile_deps(store_deps, stage_port.clone());

    // Act
    // 1. absent
    let res_absent = poll_ready(reconcile_install_stage(
        &deps,
        params.clone(),
        build_install_stage_reconcile_payload(InstallStageReconcilePayloadOverrides {
            execution_context: Some(build_idempotency_call_execution_context(
                IdempotencyCallExecutionContextOverrides {
                    call_started_at_unix_millis: Some(INITIAL_TEST_UNIX_MILLIS),
                    ..Default::default()
                },
            )),
            stage_input_forms: Some(input_forms.clone()),
            target: Some(InstallStageReconcileTarget::SingleKey {
                execution_key: absent_key,
                expected_fingerprint: None,
            }),
        }),
    ))
    .expect("absent key must succeed with RecordAbsent");

    // 2. live lease
    let res_live = poll_ready(reconcile_install_stage(
        &deps,
        params.clone(),
        build_install_stage_reconcile_payload(InstallStageReconcilePayloadOverrides {
            execution_context: Some(build_idempotency_call_execution_context(
                IdempotencyCallExecutionContextOverrides {
                    call_started_at_unix_millis: Some(INITIAL_TEST_UNIX_MILLIS),
                    ..Default::default()
                },
            )),
            stage_input_forms: Some(input_forms.clone()),
            target: Some(InstallStageReconcileTarget::SingleKey {
                execution_key: stage_key,
                expected_fingerprint: Some(recorded_fp),
            }),
        }),
    ))
    .expect("live lease must succeed with LiveLeaseSkipped");

    // 3. divergent fingerprint
    let res_mismatch = poll_ready(reconcile_install_stage(
        &deps,
        params.clone(),
        build_install_stage_reconcile_payload(InstallStageReconcilePayloadOverrides {
            execution_context: Some(build_idempotency_call_execution_context(
                IdempotencyCallExecutionContextOverrides {
                    call_started_at_unix_millis: Some(INITIAL_TEST_UNIX_MILLIS),
                    ..Default::default()
                },
            )),
            stage_input_forms: Some(input_forms.clone()),
            target: Some(InstallStageReconcileTarget::SingleKey {
                execution_key: stage_key,
                expected_fingerprint: Some(divergent_fp),
            }),
        }),
    ))
    .expect("fingerprint mismatch must surface EscalationNeeded");

    // 4. advance virtual clock past lease TTL and reconcile
    let now = advance_substitute_clock(&substitute, lease_ttl.saturating_add(500_u64));
    let res_reconciled = poll_ready(reconcile_install_stage(
        &deps,
        params.clone(),
        build_install_stage_reconcile_payload(InstallStageReconcilePayloadOverrides {
            execution_context: Some(build_idempotency_call_execution_context(
                IdempotencyCallExecutionContextOverrides {
                    call_started_at_unix_millis: Some(now),
                    ..Default::default()
                },
            )),
            stage_input_forms: Some(input_forms.clone()),
            target: Some(InstallStageReconcileTarget::SingleKey {
                execution_key: stage_key,
                expected_fingerprint: Some(recorded_fp),
            }),
        }),
    ))
    .expect("lapsed lease reconciliation must settle");

    // 5. replay already-settled output
    let expected_retention = params
        .store_call_params
        .plan_params
        .timing_policy()
        .retention_expires_at_unix_millis(after_lapse)
        .expect("retention deadline must not overflow");
    let expected_outcome_record =
        build_idempotency_outcome_record(IdempotencyOutcomeRecordConstructorParamsOverrides {
            namespace: Some(params.store_call_params.plan_params.namespace().clone()),
            stage_key: Some(stage_key.into_stage_idempotency_key()),
            input_fingerprint: Some(recorded_fp),
            deduplication_identity: Some(None),
            envelope: Some(
                conformant_output
                    .checkpoint_ledger_receipt
                    .settlement_outcome_envelope
                    .clone(),
            ),
            output_slot_declarations: None,
        });
    let expected_slot_statuses: Vec<_> = expected_outcome_record
        .output_slot_declarations()
        .iter()
        .copied()
        .map(|declaration| {
            build_settled_output_slot_claim_entry(SettledOutputSlotClaimEntryOverrides {
                declaration: Some(declaration),
                status: None,
            })
        })
        .collect();
    let res_replay = poll_ready(reconcile_install_stage(
        &deps,
        params,
        build_install_stage_reconcile_payload(InstallStageReconcilePayloadOverrides {
            execution_context: Some(build_idempotency_call_execution_context(
                IdempotencyCallExecutionContextOverrides {
                    call_started_at_unix_millis: Some(now.saturating_add(100_u64)),
                    ..Default::default()
                },
            )),
            stage_input_forms: Some(input_forms),
            target: Some(InstallStageReconcileTarget::SingleKey {
                execution_key: stage_key,
                expected_fingerprint: Some(recorded_fp),
            }),
        }),
    ))
    .expect("settled replay must succeed");

    // Assert
    assert_eq!(
        res_absent.entries,
        vec![InstallStageReconcileEntryOutcome::RecordAbsent(
            build_record_absent_entry(RecordAbsentEntryOverrides {
                stage_key: Some(absent_key),
            })
        )]
    );
    assert_eq!(
        res_live.entries,
        vec![InstallStageReconcileEntryOutcome::LiveLeaseSkipped(
            build_live_lease_skipped_entry(LiveLeaseSkippedEntryOverrides {
                stage_key: Some(stage_key),
                active_fencing_token: Some(Some(initial_token)),
                lease_expires_at_unix_millis: Some(Some(
                    INITIAL_TEST_UNIX_MILLIS.saturating_add(lease_ttl),
                )),
            })
        )]
    );
    assert_eq!(
        res_mismatch.entries,
        vec![InstallStageReconcileEntryOutcome::EscalationNeeded(
            Box::new(build_escalation_needed_entry(
                EscalationNeededEntryOverrides {
                    stage_key: Some(stage_key.into_stage_idempotency_key()),
                    reclaimed_fencing_token: Some(None),
                    reason: Some(InstallStageEscalationReason::KeyPayloadMismatch {
                        stage_key: stage_key.into_stage_idempotency_key(),
                    }),
                }
            ))
        )]
    );
    assert_eq!(
        res_reconciled.entries,
        vec![InstallStageReconcileEntryOutcome::ReconciledOutput(
            Box::new(build_reconciled_output_entry(
                ReconciledOutputEntryOverrides {
                    stage_key: Some(stage_key),
                    previous_lapsed_token: Some(initial_token),
                    authoritative_fencing_token: Some(token2),
                    output: Some(conformant_output),
                    settled_at_unix_millis: Some(after_lapse),
                    retention_expires_at_unix_millis: Some(Some(expected_retention)),
                    already_settled_by_port: Some(false),
                }
            ))
        )]
    );
    assert_eq!(
        res_replay.entries,
        vec![InstallStageReconcileEntryOutcome::AlreadySettledOutput(
            Box::new(build_already_settled_output_entry(
                AlreadySettledOutputEntryOverrides {
                    stage_key: Some(stage_key),
                    outcome_record: Some(expected_outcome_record),
                    retention_expires_at_unix_millis: Some(expected_retention),
                    output_slot_statuses: Some(expected_slot_statuses),
                }
            ))
        )]
    );
    assert_eq!(stage_port.invocation_count(), 1_usize);
    assert_eq!(stage_port.observed_tokens(), vec![Some(token2)]);
} // stateful_substitute_covers_absent_live_mismatch_reclaim_settle_and_replay

/// Covers: XA-03@v4, SI-08@v3, SI-14@v3, SI-15@v4, IC-07@v4, BRANCH-RECONCILE-STAGE-SETTLED-OBSERVED-FAILURE@v3, BRANCH-RECONCILE-RESUME-ALREADY-SETTLED-FAILURE@v3
/// Contract: settling an ObservedSettlementFactKind::NoEffectObserved outcome (both via Ok(output) and via Err(ReplayedFailure)) releases the custodied single-use OnboardingSecret wrapper intact once by move, and subsequent ResumeStageByKey replays AlreadySettledFailure with zero single-use wrappers and zero stage port calls.
/// Arrange: IdempotencyStorePortSubstitute seeded with two lapsed CleanInstall leases holding distinct encrypted OnboardingSecret wrappers (0x4A and 0x4B); port returns Ok(ObservedSettlement(NoEffectObserved)) for key 1 and Err(ReplayedFailure(NoEffectObserved)) for key 2.
/// Act: reconcile key 1, replay key 1, reconcile key 2, and also verify SettledReplay carrying ObservedSettlement directly from a scripted store.
/// Assert: both key 1 and key 2 return ReconciledFailure releasing exact constant-time-equal raw_wrappers, replay of key 1 returns AlreadySettledFailure, and scripted SettledReplay(ObservedSettlement) returns AlreadySettledFailure with retention expiry.
#[test]
fn observed_failure_settlement_releases_single_use_onboarding_secret_and_replays_data_only() {
    // Arrange
    let params = build_install_stage_reconcile_params(Default::default());
    let input_forms = build_install_stage_input_forms(Default::default());
    let (substitute, store_deps) = make_substitute_store(INITIAL_TEST_UNIX_MILLIS);
    let key1 = make_execution_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        0x61_u8,
        INITIAL_TEST_UNIX_MILLIS,
    );
    let key2 = make_execution_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        0x62_u8,
        INITIAL_TEST_UNIX_MILLIS,
    );
    let slot1 = make_onboarding_custody_slot(0x4A_u8, &input_forms);
    let slot2 = make_onboarding_custody_slot(0x4B_u8, &input_forms);
    let expected_form = extract_onboarding_single_use_form(&input_forms);
    let expected_released1 =
        RecoveredSingleUseInputs::from_custody_slots(vec![make_onboarding_custody_slot(
            0x4A_u8,
            &input_forms,
        )]);
    let expected_released2 =
        RecoveredSingleUseInputs::from_custody_slots(vec![make_onboarding_custody_slot(
            0x4B_u8,
            &input_forms,
        )]);
    let (_initial_token1, fp1) = seed_in_flight_stage(
        &store_deps,
        &params.store_call_params,
        key1,
        INITIAL_TEST_UNIX_MILLIS,
        vec![slot1],
    );
    let _ = seed_in_flight_stage(
        &store_deps,
        &params.store_call_params,
        key2,
        INITIAL_TEST_UNIX_MILLIS,
        vec![slot2],
    );
    let lease_ttl = params
        .stage_acceptance_params
        .stage_params
        .checkpoint_lease_ttl_millis();
    let now = advance_substitute_clock(&substitute, lease_ttl.saturating_add(1_000_u64));
    let expected_retention = params
        .store_call_params
        .plan_params
        .timing_policy()
        .retention_expires_at_unix_millis(now)
        .expect("retention deadline must not overflow");
    let token2 = FencingToken::initial().advance().expect("token 2");
    let obs1 =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
            observed_at_unix_millis: Some(now),
            observed_fact_bytes: Some(vec![0x01_u8]),
        });
    let out1 = make_conformant_output(
        &params,
        &input_forms,
        key1,
        token2,
        now,
        Some(SettlementOutcomePayload::ObservedSettlement(obs1.clone())),
    );
    let obs_outcome2 =
        build_observed_settlement_outcome(ObservedSettlementOutcomeConstructorParamsOverrides {
            fencing_token: Some(token2),
            settled_at_unix_millis: Some(now),
            observation: Some(obs1.clone()),
            ..Default::default()
        });
    let stage_err2 = InstallStageError::replayed_failure(
        build_install_stage_replayed_failure_params(InstallStageReplayedFailureParamsOverrides {
            outcome: Some(obs_outcome2.clone()),
            operation: Some(Some(InstallOperationKind::CleanInstall)),
            checkpoint: Some(None),
        }),
    );
    let stage_port = ScriptedInstallStagePort::new(vec![Ok(out1), Err(stage_err2)]);
    let deps = make_reconcile_deps(store_deps, stage_port);

    // Act
    let res1 = poll_ready(reconcile_install_stage(
        &deps,
        params.clone(),
        build_install_stage_reconcile_payload(InstallStageReconcilePayloadOverrides {
            execution_context: Some(build_idempotency_call_execution_context(
                IdempotencyCallExecutionContextOverrides {
                    call_started_at_unix_millis: Some(now),
                    ..Default::default()
                },
            )),
            stage_input_forms: Some(input_forms.clone()),
            target: Some(InstallStageReconcileTarget::SingleKey {
                execution_key: key1,
                expected_fingerprint: None,
            }),
        }),
    ))
    .expect("key 1 observed failure settlement must succeed");
    let replay1 = poll_ready(reconcile_install_stage(
        &deps,
        params.clone(),
        build_install_stage_reconcile_payload(InstallStageReconcilePayloadOverrides {
            execution_context: Some(build_idempotency_call_execution_context(
                IdempotencyCallExecutionContextOverrides {
                    call_started_at_unix_millis: Some(now.saturating_add(50_u64)),
                    ..Default::default()
                },
            )),
            stage_input_forms: Some(input_forms.clone()),
            target: Some(InstallStageReconcileTarget::SingleKey {
                execution_key: key1,
                expected_fingerprint: None,
            }),
        }),
    ))
    .expect("key 1 already-settled failure replay must succeed");
    let res2 = poll_ready(reconcile_install_stage(
        &deps,
        params.clone(),
        build_install_stage_reconcile_payload(InstallStageReconcilePayloadOverrides {
            execution_context: Some(build_idempotency_call_execution_context(
                IdempotencyCallExecutionContextOverrides {
                    call_started_at_unix_millis: Some(now),
                    ..Default::default()
                },
            )),
            stage_input_forms: Some(input_forms.clone()),
            target: Some(InstallStageReconcileTarget::SingleKey {
                execution_key: key2,
                expected_fingerprint: None,
            }),
        }),
    ))
    .expect("key 2 replayed-failure error settlement must succeed");

    // Also test SettledReplay carrying ObservedSettlement directly from store
    let obs_record =
        build_observed_settlement_outcome_record(ObservedSettlementOutcomeRecordOverrides {
            namespace: Some(params.store_call_params.plan_params.namespace().clone()),
            stage_key: Some(key1.into_stage_idempotency_key()),
            input_fingerprint: Some(fp1),
            deduplication_identity: Some(None),
            fencing_token: Some(token2),
            settled_at_unix_millis: Some(now),
            observed_settlement: Some(obs1),
            ..Default::default()
        });
    let scripted_replay_store = ScriptedStorePort::new(vec![Ok(
        IdempotencyStoreOutput::StageResumedOrReplay(Box::new(
            build_stage_resumed_or_replay_response(StageResumedOrReplayResponseOverrides {
                output_form: Some(IdempotencyStoreOutputForm::StageResumedOrReplay {
                    namespace: params.store_call_params.plan_params.namespace().clone(),
                    scope_kind: key1.into_stage_idempotency_key().scope_kind(),
                    custodied_input_slots: vec![SingleUseCustodySlotForm::RawWrapper(
                        expected_form,
                    )],
                    expected_outcome_form: build_idempotency_outcome_record_form(Default::default()),
                }),
                decision: Some(StageResumeDecision::SettledReplay(Box::new(
                    build_settled_stage_replay(SettledStageReplayOverrides {
                        outcome_record: Some(obs_record.clone().into_record()),
                        retention_expires_at_unix_millis: Some(now.saturating_add(60_000_u64)),
                        output_slot_statuses: Some(Vec::new()),
                    }),
                ))),
            }),
        )),
    )]);
    let scripted_deps = make_reconcile_deps(
        make_store_deps(
            build_idempotency_store_declaration(Default::default()),
            scripted_replay_store,
        ),
        ScriptedInstallStagePort::new(Vec::new()),
    );
    let direct_obs_replay = poll_ready(reconcile_install_stage(
        &scripted_deps,
        params,
        build_install_stage_reconcile_payload(InstallStageReconcilePayloadOverrides {
            execution_context: Some(build_idempotency_call_execution_context(
                IdempotencyCallExecutionContextOverrides {
                    call_started_at_unix_millis: Some(now),
                    ..Default::default()
                },
            )),
            stage_input_forms: Some(input_forms),
            target: Some(InstallStageReconcileTarget::SingleKey {
                execution_key: key1,
                expected_fingerprint: None,
            }),
        }),
    ))
    .expect("direct SettledReplay(ObservedSettlement) must succeed");

    // Assert
    assert_eq!(
        res1.entries,
        vec![InstallStageReconcileEntryOutcome::ReconciledFailure(
            Box::new(build_reconciled_failure_entry(
                ReconciledFailureEntryOverrides {
                    stage_key: Some(key1),
                    previous_lapsed_token: Some(FencingToken::initial()),
                    authoritative_fencing_token: Some(token2),
                    observed_outcome: Some(obs_outcome2.clone()),
                    retention_expires_at_unix_millis: Some(Some(expected_retention)),
                    already_settled_by_port: Some(false),
                    released_unconsumed_inputs: Some(expected_released1),
                }
            ))
        )]
    );
    assert_eq!(
        replay1.entries,
        vec![InstallStageReconcileEntryOutcome::AlreadySettledFailure(
            Box::new(build_already_settled_failure_entry(
                AlreadySettledFailureEntryOverrides {
                    stage_key: Some(key1),
                    observed_outcome_record: Some(obs_record.clone()),
                    retention_expires_at_unix_millis: Some(None),
                }
            ))
        )]
    );
    assert_eq!(
        res2.entries,
        vec![InstallStageReconcileEntryOutcome::ReconciledFailure(
            Box::new(build_reconciled_failure_entry(
                ReconciledFailureEntryOverrides {
                    stage_key: Some(key2),
                    previous_lapsed_token: Some(FencingToken::initial()),
                    authoritative_fencing_token: Some(token2),
                    observed_outcome: Some(obs_outcome2),
                    retention_expires_at_unix_millis: Some(Some(expected_retention)),
                    already_settled_by_port: Some(false),
                    released_unconsumed_inputs: Some(expected_released2),
                }
            ))
        )]
    );
    assert_eq!(
        direct_obs_replay.entries,
        vec![InstallStageReconcileEntryOutcome::AlreadySettledFailure(
            Box::new(build_already_settled_failure_entry(
                AlreadySettledFailureEntryOverrides {
                    stage_key: Some(key1),
                    observed_outcome_record: Some(obs_record),
                    retention_expires_at_unix_millis: Some(Some(now.saturating_add(60_000_u64))),
                }
            ))
        )]
    );
} // observed_failure_settlement_releases_single_use_onboarding_secret_and_replays_data_only
