//! Unit tests for `ResumeStageByKey` settlement, skip, and store-error escalation branches in [`super::reconcile_first_finder_stage`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingTokenConstructorParamsOverrides, ObservedSettlementOutcomeConstructorParamsOverrides,
    build_execution_stage_idempotency_key, build_fencing_token, build_observed_settlement_outcome,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDepsOverrides, IdempotencyStoreRegisteredMemberOverrides,
    build_idempotency_store_call_deps, build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStoreOutputForm,
    ObservedSettlementOutcomeRecordOverrides, build_observed_settlement_outcome_record,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, IdempotencyStoreRefusalKind,
    LiveLeaseConflictContextOverrides, PreCustodyRefusalErrorParams, ReplayedFailureErrorParams,
    build_already_claimed_output_context, build_key_payload_mismatch_context,
    build_live_lease_conflict_context, build_record_not_found_context,
    build_superseded_fencing_token_context,
};
use idempotency_store_port::port::{
    IdempotencyStoreOutput, SettledStageReplayOverrides, StageResumeDecision,
    StageResumedOrReplayResponseOverrides, build_settled_stage_replay,
    build_stage_lease_renewed_response, build_stage_resumed_or_replay_response,
};

use crate::declaration::FirstFinderStageIdentifier;
use crate::error::FirstFinderRecoveryAction;

use super::dispatch_classify::classify_resume_output;
use super::interface::{
    FirstFinderReconcileEscalationCause, FirstFinderReconcileEscalationReason,
    FirstFinderReconcileRecordOutcome, FirstFinderReconcileTarget, ResumeOutputClassification,
};
use super::mock::{
    FirstFinderReconcileTargetKeyOverrides, FirstFinderStageReconcileDepsOverrides,
    FirstFinderStageReconcileMemberOverrides, FirstFinderStageReconcilePayloadOverrides,
    build_first_finder_reconcile_target_key, build_first_finder_stage_reconcile_deps,
    build_first_finder_stage_reconcile_member, build_first_finder_stage_reconcile_params,
    build_first_finder_stage_reconcile_payload,
};
use super::reconcile_first_finder_stage;
use super::test::{
    QueueStagePort, QueueStorePort, block_on_future, expect_settled_failure,
    expect_settled_outputs, expect_unresolvable,
};

/// Covers: XA-03@v3, FF-03, FF-07, BRANCH-RECONCILE-RESUME-ALREADY-SETTLED-OUTPUTS@v3
/// Contract: When ResumeStageByKey returns StageResumeDecision::SettledReplay, reconcile records AlreadySettledOutputs without invoking IFirstFinderStagePort::invoke.
/// Arrange: store port returning StageResumedOrReplay(SettledReplay) with default built settled_fencing_token, settled_at_unix_millis, retention_expires_at_unix_millis, and output_slot_statuses.
/// Act: invoke reconcile_first_finder_stage with TargetKey.
/// Assert: returns Ok report with AlreadySettledOutputs matching settled metadata and zero stage port calls.
#[test]
fn reconcile_resume_settled_outputs_replays_without_invoking_stage_port() -> Result<(), String> {
    // Arrange
    let params = build_first_finder_stage_reconcile_params(Default::default());
    let stage_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            correlation_id: Some([0x11; 32]),
            stage_identity_digest: Some([0x11; 64]),
            ..Default::default()
        },
    );
    let settled = build_settled_stage_replay(SettledStageReplayOverrides::default());
    let expected_token = settled.outcome_record.fencing_token();
    let expected_settled_at = settled.outcome_record.settled_at_unix_millis();
    let expected_retention = settled.retention_expires_at_unix_millis;
    let expected_statuses = settled.output_slot_statuses.clone();

    let resp = build_stage_resumed_or_replay_response(StageResumedOrReplayResponseOverrides {
        output_form: Some(IdempotencyStoreOutputForm::StageResumedOrReplay {
            namespace: params.store_call_params().plan_params.namespace().clone(),
            scope_kind: stage_key.scope_kind(),
            custodied_input_slots: Vec::new(),
            expected_outcome_form: params.expected_outcome_form().clone(),
        }),
        decision: Some(StageResumeDecision::SettledReplay(Box::new(settled))),
    });
    let stage_port = QueueStagePort::new(Vec::new());
    let store_port = QueueStorePort::new(vec![Ok(IdempotencyStoreOutput::StageResumedOrReplay(
        Box::new(resp),
    ))]);
    let deps = build_first_finder_stage_reconcile_deps(FirstFinderStageReconcileDepsOverrides {
        stage_members: Some(BTreeMap::from([(
            FirstFinderStageIdentifier::Bootstrap,
            build_first_finder_stage_reconcile_member(
                stage_port.clone(),
                FirstFinderStageReconcileMemberOverrides::default(),
            ),
        )])),
        idempotency_store: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(
                        store_port,
                        IdempotencyStoreRegisteredMemberOverrides::default(),
                    ),
                )])),
            },
        )),
    });
    let payload =
        build_first_finder_stage_reconcile_payload(FirstFinderStageReconcilePayloadOverrides {
            target: Some(FirstFinderReconcileTarget::TargetKey(Box::new(
                build_first_finder_reconcile_target_key(FirstFinderReconcileTargetKeyOverrides {
                    stage_key: Some(stage_key),
                    ..Default::default()
                }),
            ))),
            ..Default::default()
        });

    // Act
    let report = block_on_future(reconcile_first_finder_stage(&deps, params, payload))
        .map_err(|e| format!("expected AlreadySettledOutputs report: {e}"))?;

    // Assert
    assert_eq!(report.already_settled_count(), 1);
    assert_eq!(stage_port.call_count(), 0);
    let summary = expect_settled_outputs(&report.records[0])?;
    assert_eq!(summary.stage_key, stage_key);
    assert_eq!(summary.settled_fencing_token, expected_token);
    assert_eq!(summary.settled_at_unix_millis, expected_settled_at);
    assert_eq!(summary.retention_expires_at_unix_millis, expected_retention);
    assert_eq!(summary.output_slot_statuses, expected_statuses);
    Ok(())
} // reconcile_resume_settled_outputs_replays_without_invoking_stage_port

/// Covers: XA-03@v3, FF-05, FF-07, BRANCH-RECONCILE-RESUME-ALREADY-SETTLED-FAILURE@v3
/// Contract: When ResumeStageByKey returns ReplayedFailure(ObservedSettlementOutcomeRecord), reconcile narrows to data-only ObservedSettlementOutcome and records AlreadySettledObservedFailure without invoking IFirstFinderStagePort.
/// Arrange: store port returning IdempotencyStoreError::from_replayed_failure carrying an ObservedSettlementOutcomeRecord.
/// Act: invoke reconcile_first_finder_stage with TargetKey.
/// Assert: returns Ok report with AlreadySettledObservedFailure carrying the exact ObservedSettlementOutcome and zero stage port calls.
#[test]
fn reconcile_resume_replayed_failure_records_data_only_settled_failure() -> Result<(), String> {
    // Arrange
    let params = build_first_finder_stage_reconcile_params(Default::default());
    let stage_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            correlation_id: Some([0x12; 32]),
            stage_identity_digest: Some([0x12; 64]),
            ..Default::default()
        },
    );
    let observed_outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let observed_record =
        build_observed_settlement_outcome_record(ObservedSettlementOutcomeRecordOverrides {
            stage_key: Some(stage_key.into_stage_idempotency_key()),
            fencing_token: Some(observed_outcome.fencing_token()),
            settled_at_unix_millis: Some(observed_outcome.settled_at_unix_millis()),
            observed_settlement: Some(observed_outcome.observation().clone()),
            ..Default::default()
        });
    let replayed_err = IdempotencyStoreError::from_replayed_failure(ReplayedFailureErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
        operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
        observed_outcome: observed_record,
    });
    let stage_port = QueueStagePort::new(Vec::new());
    let store_port = QueueStorePort::new(vec![Err(replayed_err)]);
    let deps = build_first_finder_stage_reconcile_deps(FirstFinderStageReconcileDepsOverrides {
        stage_members: Some(BTreeMap::from([(
            FirstFinderStageIdentifier::Bootstrap,
            build_first_finder_stage_reconcile_member(
                stage_port.clone(),
                FirstFinderStageReconcileMemberOverrides::default(),
            ),
        )])),
        idempotency_store: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(
                        store_port,
                        IdempotencyStoreRegisteredMemberOverrides::default(),
                    ),
                )])),
            },
        )),
    });
    let payload =
        build_first_finder_stage_reconcile_payload(FirstFinderStageReconcilePayloadOverrides {
            target: Some(FirstFinderReconcileTarget::TargetKey(Box::new(
                build_first_finder_reconcile_target_key(FirstFinderReconcileTargetKeyOverrides {
                    stage_key: Some(stage_key),
                    ..Default::default()
                }),
            ))),
            ..Default::default()
        });

    // Act
    let report = block_on_future(reconcile_first_finder_stage(&deps, params, payload))
        .map_err(|e| format!("expected AlreadySettledObservedFailure report: {e}"))?;

    // Assert
    assert_eq!(report.already_settled_count(), 1);
    assert_eq!(stage_port.call_count(), 0);
    let summary = expect_settled_failure(&report.records[0])?;
    assert_eq!(summary.stage_key, stage_key);
    assert_eq!(summary.observed_outcome, observed_outcome);
    Ok(())
} // reconcile_resume_replayed_failure_records_data_only_settled_failure

/// Covers: XA-03@v3, FF-03, BRANCH-RECONCILE-RESUME-SKIP-LIVE-LEASE-OR-ABSENT@v3
/// Contract: When ResumeStageByKey returns LiveLeaseConflict or RecordNotFound, reconcile skips without invoking IFirstFinderStagePort and without escalating.
/// Arrange: store port returning LiveLeaseConflict (active token 5) then RecordNotFound on consecutive calls.
/// Act: invoke reconcile_first_finder_stage twice with TargetKey.
/// Assert: first pass records SkippedLiveLeaseConflict(token 5), second pass records SkippedRecordAbsent, zero escalations, and zero stage port calls.
#[test]
fn reconcile_resume_skips_live_lease_conflict_and_absent_record() -> Result<(), String> {
    // Arrange
    let stage_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            correlation_id: Some([0x13; 32]),
            stage_identity_digest: Some([0x13; 64]),
            ..Default::default()
        },
    );
    let token_5 = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(5_u64),
    });
    let live_ctx = build_live_lease_conflict_context(LiveLeaseConflictContextOverrides {
        stage_key: Some(stage_key.into_stage_idempotency_key()),
        active_fencing_token: Some(token_5),
        ..Default::default()
    });
    let live_err = IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
        operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
        refusal: IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(Box::new(live_ctx)),
        unconsumed_single_use_slots: Vec::new(),
    });
    let absent_err =
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::RecordNotFound(Box::new(
                build_record_not_found_context(Default::default()),
            )),
            unconsumed_single_use_slots: Vec::new(),
        });
    let stage_port = QueueStagePort::new(Vec::new());
    let store_port = QueueStorePort::new(vec![Err(live_err), Err(absent_err)]);
    let deps = build_first_finder_stage_reconcile_deps(FirstFinderStageReconcileDepsOverrides {
        stage_members: Some(BTreeMap::from([(
            FirstFinderStageIdentifier::Bootstrap,
            build_first_finder_stage_reconcile_member(
                stage_port.clone(),
                FirstFinderStageReconcileMemberOverrides::default(),
            ),
        )])),
        idempotency_store: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(
                        store_port,
                        IdempotencyStoreRegisteredMemberOverrides::default(),
                    ),
                )])),
            },
        )),
    });
    let payload1 =
        build_first_finder_stage_reconcile_payload(FirstFinderStageReconcilePayloadOverrides {
            target: Some(FirstFinderReconcileTarget::TargetKey(Box::new(
                build_first_finder_reconcile_target_key(FirstFinderReconcileTargetKeyOverrides {
                    stage_key: Some(stage_key),
                    ..Default::default()
                }),
            ))),
            ..Default::default()
        });
    let payload2 =
        build_first_finder_stage_reconcile_payload(FirstFinderStageReconcilePayloadOverrides {
            target: Some(FirstFinderReconcileTarget::TargetKey(Box::new(
                build_first_finder_reconcile_target_key(FirstFinderReconcileTargetKeyOverrides {
                    stage_key: Some(stage_key),
                    ..Default::default()
                }),
            ))),
            ..Default::default()
        });

    // Act
    let report1 = block_on_future(reconcile_first_finder_stage(
        &deps,
        build_first_finder_stage_reconcile_params(Default::default()),
        payload1,
    ))
    .map_err(|e| format!("expected SkippedLiveLeaseConflict report: {e}"))?;
    let report2 = block_on_future(reconcile_first_finder_stage(
        &deps,
        build_first_finder_stage_reconcile_params(Default::default()),
        payload2,
    ))
    .map_err(|e| format!("expected SkippedRecordAbsent report: {e}"))?;

    // Assert
    assert_eq!(
        report1.records,
        vec![
            FirstFinderReconcileRecordOutcome::SkippedLiveLeaseConflict {
                stage_key,
                active_fencing_token: token_5,
            }
        ]
    );
    assert_eq!(
        report2.records,
        vec![FirstFinderReconcileRecordOutcome::SkippedRecordAbsent { stage_key }]
    );
    assert!(!report1.has_unresolvable_records());
    assert!(!report2.has_unresolvable_records());
    assert_eq!(stage_port.call_count(), 0);
    Ok(())
} // reconcile_resume_skips_live_lease_conflict_and_absent_record

/// Covers: XA-03@v3, FF-03, BRANCH-RECONCILE-RESUME-STORE-UNRESOLVABLE@v3
/// Contract: Other store errors on ResumeStageByKey map onto typed escalation reasons preserving whole IdempotencyStoreError intact, and unexpected store output arms map to ProtocolInvariant(UnexpectedStoreOutputArm).
/// Arrange: store errors for KeyPayloadMismatch, SupersededFencingToken, and AlreadyClaimedSingleUseOutput, plus a StageLeaseRenewed arm passed to classify_resume_output.
/// Act: invoke reconcile_first_finder_stage for each store error and classify_resume_output for the unexpected arm.
/// Assert: each produces UnresolvableForEscalation with matching escalation_reason, observed_store_refusal_kind, safe recovery_action, and whole equal StoreError or ProtocolInvariant cause.
#[test]
fn reconcile_resume_store_unresolvable_errors_and_unexpected_arm_escalate() -> Result<(), String> {
    // Arrange
    let stage_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            correlation_id: Some([0x14; 32]),
            stage_identity_digest: Some([0x14; 64]),
            ..Default::default()
        },
    );
    let kpm_err = IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
        operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
        refusal: IdempotencyStorePreCustodyRefusal::KeyPayloadMismatch(Box::new(
            build_key_payload_mismatch_context(Default::default()),
        )),
        unconsumed_single_use_slots: Vec::new(),
    });
    let expected_kpm =
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::KeyPayloadMismatch(Box::new(
                build_key_payload_mismatch_context(Default::default()),
            )),
            unconsumed_single_use_slots: Vec::new(),
        });
    let sup_err = IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
        operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
        refusal: IdempotencyStorePreCustodyRefusal::SupersededFencingToken(Box::new(
            build_superseded_fencing_token_context(Default::default()),
        )),
        unconsumed_single_use_slots: Vec::new(),
    });
    let expected_sup =
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::SupersededFencingToken(Box::new(
                build_superseded_fencing_token_context(Default::default()),
            )),
            unconsumed_single_use_slots: Vec::new(),
        });
    let claimed_err =
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::AlreadyClaimedSingleUseOutput(Box::new(
                build_already_claimed_output_context(Default::default()),
            )),
            unconsumed_single_use_slots: Vec::new(),
        });
    let expected_claimed =
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::AlreadyClaimedSingleUseOutput(Box::new(
                build_already_claimed_output_context(Default::default()),
            )),
            unconsumed_single_use_slots: Vec::new(),
        });
    let stage_port = QueueStagePort::new(Vec::new());
    let store_port = QueueStorePort::new(vec![Err(kpm_err), Err(sup_err), Err(claimed_err)]);
    let deps = build_first_finder_stage_reconcile_deps(FirstFinderStageReconcileDepsOverrides {
        stage_members: Some(BTreeMap::from([(
            FirstFinderStageIdentifier::Bootstrap,
            build_first_finder_stage_reconcile_member(
                stage_port.clone(),
                FirstFinderStageReconcileMemberOverrides::default(),
            ),
        )])),
        idempotency_store: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(
                        store_port,
                        IdempotencyStoreRegisteredMemberOverrides::default(),
                    ),
                )])),
            },
        )),
    });

    // Act & Assert
    let cases = [
        (
            "key_payload_mismatch",
            FirstFinderReconcileEscalationReason::KeyPayloadMismatch,
            IdempotencyStoreRefusalKind::KeyPayloadMismatch,
            FirstFinderRecoveryAction::CorrectPlanOrFormDeclaration,
            expected_kpm,
        ),
        (
            "superseded_fencing_token",
            FirstFinderReconcileEscalationReason::SupersededFencingToken,
            IdempotencyStoreRefusalKind::SupersededFencingToken,
            FirstFinderRecoveryAction::ReconcileUnderExistingKey,
            expected_sup,
        ),
        (
            "already_claimed_single_use_output",
            FirstFinderReconcileEscalationReason::AlreadyClaimedSingleUseOutput,
            IdempotencyStoreRefusalKind::AlreadyClaimedSingleUseOutput,
            FirstFinderRecoveryAction::DoNotReclaimConsumedOutput,
            expected_claimed,
        ),
    ];

    for (case_name, expected_reason, expected_refusal_kind, expected_action, expected_store_err) in
        cases
    {
        let payload =
            build_first_finder_stage_reconcile_payload(FirstFinderStageReconcilePayloadOverrides {
                target: Some(FirstFinderReconcileTarget::TargetKey(Box::new(
                    build_first_finder_reconcile_target_key(
                        FirstFinderReconcileTargetKeyOverrides {
                            stage_key: Some(stage_key),
                            ..Default::default()
                        },
                    ),
                ))),
                ..Default::default()
            });
        let report = block_on_future(reconcile_first_finder_stage(
            &deps,
            build_first_finder_stage_reconcile_params(Default::default()),
            payload,
        ))
        .map_err(|e| format!("{case_name}: expected Ok escalation report: {e}"))?;
        let rec = expect_unresolvable(&report.records[0])?;
        assert_eq!(
            rec.summary.escalation_reason, expected_reason,
            "{case_name}"
        );
        assert_eq!(
            rec.summary.observed_store_refusal_kind,
            Some(expected_refusal_kind),
            "{case_name}"
        );
        assert_eq!(
            rec.summary.recommended_recovery_action, expected_action,
            "{case_name}"
        );
        assert_eq!(rec.store_error(), Some(&expected_store_err), "{case_name}");
    }

    let unexpected_arm = classify_resume_output(
        stage_key,
        Some(build_fencing_token(
            FencingTokenConstructorParamsOverrides {
                sequence: Some(1_u64),
            },
        )),
        IdempotencyStoreOutput::StageLeaseRenewed(Box::new(build_stage_lease_renewed_response(
            Default::default(),
        ))),
    );
    let arm_outcome = match unexpected_arm {
        ResumeOutputClassification::Unresolvable(outcome) => outcome,
        ResumeOutputClassification::Resumed(resp) => {
            return Err(format!("expected UnexpectedStoreOutputArm, got {resp:?}"));
        }
    };
    let rec = expect_unresolvable(&arm_outcome)?;
    assert_eq!(
        rec.summary.escalation_reason,
        FirstFinderReconcileEscalationReason::UnexpectedStoreOutputArm
    );
    assert_eq!(
        rec.cause,
        FirstFinderReconcileEscalationCause::ProtocolInvariant(
            FirstFinderReconcileEscalationReason::UnexpectedStoreOutputArm
        )
    );
    assert_eq!(stage_port.call_count(), 0);
    Ok(())
} // reconcile_resume_store_unresolvable_errors_and_unexpected_arm_escalate
