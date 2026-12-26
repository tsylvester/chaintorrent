//! Unit tests for `IFirstFinderStagePort::invoke` concurrent conflict/replay and unresolvable stage error escalation branches in [`super::reconcile_first_finder_stage`].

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
use idempotency_store_port::declaration::{IdempotencyStoreIdentifier, IdempotencyStoreOutputForm};
use idempotency_store_port::port::{
    IdempotencyStoreOutput, ResumedInFlightStageOverrides, StageResumeDecision,
    StageResumedOrReplayResponseOverrides, build_resumed_in_flight_stage,
    build_stage_resumed_or_replay_response,
};

use crate::declaration::{
    FirstFinderBootstrapPhase, FirstFinderCheckpointKind, FirstFinderStageIdentifier,
};
use crate::error::{
    FirstFinderFailedCapability, FirstFinderPreEffectDisposition, FirstFinderRecoveryAction,
    FirstFinderSettledRefusalDetail, FirstFinderSettledRefusalDisposition,
    FirstFinderStageDisposition, FirstFinderStageError, FirstFinderValidatedErrorParams,
    FirstFinderValidatedErrorPayload, FirstFinderValueRefusalDetail,
    build_first_finder_key_payload_mismatch,
};
use crate::port::FirstFinderStageInvocationEnvelope;

use super::interface::{
    FirstFinderReconcileEscalationReason, FirstFinderReconcileRecordOutcome,
    FirstFinderReconcileTarget,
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
    QueueStagePort, QueueStorePort, SyntheticMemberError, block_on_future, expect_settled_failure,
    expect_unresolvable,
};

/// Covers: XA-03@v3, FF-03, FF-05, FF-07, BRANCH-RECONCILE-STAGE-CONCURRENT-LIVE-LEASE-OR-REPLAYED-FAILURE@v3
/// Contract: After reclaiming a lapsed lease, when IFirstFinderStagePort::invoke returns LiveLeaseConflict or ReplayedFailure, reconcile records SkippedLiveLeaseConflict or AlreadySettledObservedFailure without escalation and passes strictly key-only ResumeByKey payload.
/// Arrange: store port returning ReclaimedInFlight twice and stage port returning LiveLeaseConflict (token 7) then ReplayedFailure(observed_outcome).
/// Act: invoke reconcile_first_finder_stage twice with TargetKey and inspect recorded stage port payloads.
/// Assert: first pass records SkippedLiveLeaseConflict(7), second records AlreadySettledObservedFailure(observed_outcome), and both stage port calls carried ResumeByKey with reclaimed fencing token and recorded fingerprint.
#[test]
fn reconcile_stage_concurrent_live_lease_and_replayed_failure_do_not_escalate() -> Result<(), String>
{
    // Arrange
    let params = build_first_finder_stage_reconcile_params(Default::default());
    let stage_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            correlation_id: Some([0x15; 32]),
            stage_identity_digest: Some([0x15; 64]),
            ..Default::default()
        },
    );
    let token_1 = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(1_u64),
    });
    let token_2 = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(2_u64),
    });
    let token_7 = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(7_u64),
    });
    let resume_form = IdempotencyStoreOutputForm::StageResumedOrReplay {
        namespace: params.store_call_params().plan_params.namespace().clone(),
        scope_kind: stage_key.scope_kind(),
        custodied_input_slots: Vec::new(),
        expected_outcome_form: params.expected_outcome_form().clone(),
    };
    let reclaimed1 = build_resumed_in_flight_stage(ResumedInFlightStageOverrides {
        stage_key: Some(stage_key.into_stage_idempotency_key()),
        previous_lapsed_token: Some(token_1),
        active_fencing_token: Some(token_2),
        ..Default::default()
    });
    let expected_fp = reclaimed1.recorded_fingerprint.composite_fingerprint();
    let reclaimed2 = build_resumed_in_flight_stage(ResumedInFlightStageOverrides {
        stage_key: Some(stage_key.into_stage_idempotency_key()),
        previous_lapsed_token: Some(token_1),
        active_fencing_token: Some(token_2),
        ..Default::default()
    });
    let resp1 = build_stage_resumed_or_replay_response(StageResumedOrReplayResponseOverrides {
        output_form: Some(resume_form.clone()),
        decision: Some(StageResumeDecision::ReclaimedInFlight(Box::new(reclaimed1))),
    });
    let resp2 = build_stage_resumed_or_replay_response(StageResumedOrReplayResponseOverrides {
        output_form: Some(resume_form),
        decision: Some(StageResumeDecision::ReclaimedInFlight(Box::new(reclaimed2))),
    });
    let observed_outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let stage_live_err = FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
        phase: FirstFinderBootstrapPhase::RegistryDeploymentAllocation,
        failed_capability: FirstFinderFailedCapability::DurableJobCustody,
        recovery_action: FirstFinderRecoveryAction::WaitForActiveLeaseOrInspectStore,
        payload: FirstFinderValidatedErrorPayload::LiveLeaseConflict {
            idempotency_key: stage_key,
            active_fencing_token: token_7,
            unconsumed_inputs: None,
        },
    });
    let stage_replay_err = FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
        phase: FirstFinderBootstrapPhase::RegistryDeploymentAllocation,
        failed_capability: FirstFinderFailedCapability::EscrowRaceRegistration,
        recovery_action: FirstFinderRecoveryAction::InspectSettledOutcomeRecord,
        payload: FirstFinderValidatedErrorPayload::SettledRefusalDetail {
            disposition: FirstFinderSettledRefusalDisposition::SettledPostEffectFailure,
            detail: FirstFinderSettledRefusalDetail::ReplayedFailure {
                outcome: observed_outcome.clone(),
            },
        },
    });
    let stage_port = QueueStagePort::new(vec![Err(stage_live_err), Err(stage_replay_err)]);
    let store_port = QueueStorePort::new(vec![
        Ok(IdempotencyStoreOutput::StageResumedOrReplay(Box::new(
            resp1,
        ))),
        Ok(IdempotencyStoreOutput::StageResumedOrReplay(Box::new(
            resp2,
        ))),
    ]);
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
                    last_observed_checkpoint: Some(Some(
                        FirstFinderCheckpointKind::DeploymentIdAllocated,
                    )),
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
        params.clone(),
        payload1,
    ))
    .map_err(|e| format!("expected SkippedLiveLeaseConflict report: {e}"))?;
    let report2 = block_on_future(reconcile_first_finder_stage(&deps, params, payload2))
        .map_err(|e| format!("expected AlreadySettledObservedFailure report: {e}"))?;

    // Assert
    assert_eq!(
        report1.records,
        vec![
            FirstFinderReconcileRecordOutcome::SkippedLiveLeaseConflict {
                stage_key,
                active_fencing_token: token_7,
            }
        ]
    );
    let summary = expect_settled_failure(&report2.records[0])?;
    assert_eq!(summary.stage_key, stage_key);
    assert_eq!(summary.observed_outcome, observed_outcome);
    let calls = stage_port.take_recorded_calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(
        calls[0].params.target_phase(),
        FirstFinderBootstrapPhase::RegistryDeploymentAllocation
    );
    match calls[0].payload.envelope() {
        FirstFinderStageInvocationEnvelope::ResumeByKey(resume) => {
            assert_eq!(resume.fencing_token(), Some(token_2));
            assert_eq!(resume.expected_input_fingerprint(), Some(expected_fp));
            assert_eq!(
                resume.last_observed_checkpoint(),
                Some(FirstFinderCheckpointKind::DeploymentIdAllocated)
            );
        }
        FirstFinderStageInvocationEnvelope::Fresh(_) => {
            return Err("reconcile must never pass Fresh payload to stage port".to_owned());
        }
    }
    Ok(())
} // reconcile_stage_concurrent_live_lease_and_replayed_failure_do_not_escalate

/// Covers: XA-03@v3, FF-03, FF-04, FF-05, FF-06, FF-07, BRANCH-RECONCILE-STAGE-PORT-UNRESOLVABLE@v3
/// Contract: Other stage port errors map onto KeyPayloadMismatch, AlreadyClaimedSingleUseOutput, or StagePortFailure while preserving whole FirstFinderStageError and opaque member source unchanged for downcasting.
/// Arrange: store port returning ReclaimedInFlight three times and stage port returning KeyPayloadMismatch, AlreadyClaimedSingleUseOutput, and opaque PreEffectMemberSource(SyntheticMemberError(303)).
/// Act: invoke reconcile_first_finder_stage for all three stage errors.
/// Assert: each records UnresolvableForEscalation with matching escalation_reason, stage disposition/capability/recovery_action, whole equal StageError, and downcast SyntheticMemberError(303) on the opaque source case.
#[test]
fn reconcile_stage_port_errors_escalate_preserving_stage_error_source() -> Result<(), String> {
    // Arrange
    let params = build_first_finder_stage_reconcile_params(Default::default());
    let stage_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            correlation_id: Some([0x16; 32]),
            stage_identity_digest: Some([0x16; 64]),
            ..Default::default()
        },
    );
    let token_1 = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(1_u64),
    });
    let token_2 = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(2_u64),
    });
    let resume_form = IdempotencyStoreOutputForm::StageResumedOrReplay {
        namespace: params.store_call_params().plan_params.namespace().clone(),
        scope_kind: stage_key.scope_kind(),
        custodied_input_slots: Vec::new(),
        expected_outcome_form: params.expected_outcome_form().clone(),
    };
    let cases = [
        (
            "key_payload_mismatch",
            FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
                phase: FirstFinderBootstrapPhase::RegistryDeploymentAllocation,
                failed_capability: FirstFinderFailedCapability::DurableJobCustody,
                recovery_action: FirstFinderRecoveryAction::CorrectPlanOrFormDeclaration,
                payload: FirstFinderValidatedErrorPayload::ValueRefusalDetail {
                    detail: FirstFinderValueRefusalDetail::KeyPayloadMismatch(Box::new(
                        build_first_finder_key_payload_mismatch(Default::default()),
                    )),
                    unconsumed_inputs: None,
                },
            }),
            FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
                phase: FirstFinderBootstrapPhase::RegistryDeploymentAllocation,
                failed_capability: FirstFinderFailedCapability::DurableJobCustody,
                recovery_action: FirstFinderRecoveryAction::CorrectPlanOrFormDeclaration,
                payload: FirstFinderValidatedErrorPayload::ValueRefusalDetail {
                    detail: FirstFinderValueRefusalDetail::KeyPayloadMismatch(Box::new(
                        build_first_finder_key_payload_mismatch(Default::default()),
                    )),
                    unconsumed_inputs: None,
                },
            }),
            FirstFinderReconcileEscalationReason::KeyPayloadMismatch,
            FirstFinderStageDisposition::ValueRefusal,
            FirstFinderRecoveryAction::CorrectPlanOrFormDeclaration,
            None,
        ),
        (
            "already_claimed_single_use_output",
            FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
                phase: FirstFinderBootstrapPhase::PersistentSeedAndSelfGrant,
                failed_capability: FirstFinderFailedCapability::SeedingAndSelfGrant,
                recovery_action: FirstFinderRecoveryAction::DoNotReclaimConsumedOutput,
                payload: FirstFinderValidatedErrorPayload::SettledRefusalDetail {
                    disposition: FirstFinderSettledRefusalDisposition::ValueRefusal,
                    detail: FirstFinderSettledRefusalDetail::AlreadyClaimedSingleUseOutput {
                        idempotency_key: stage_key,
                        output_slot_index: 0,
                    },
                },
            }),
            FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
                phase: FirstFinderBootstrapPhase::PersistentSeedAndSelfGrant,
                failed_capability: FirstFinderFailedCapability::SeedingAndSelfGrant,
                recovery_action: FirstFinderRecoveryAction::DoNotReclaimConsumedOutput,
                payload: FirstFinderValidatedErrorPayload::SettledRefusalDetail {
                    disposition: FirstFinderSettledRefusalDisposition::ValueRefusal,
                    detail: FirstFinderSettledRefusalDetail::AlreadyClaimedSingleUseOutput {
                        idempotency_key: stage_key,
                        output_slot_index: 0,
                    },
                },
            }),
            FirstFinderReconcileEscalationReason::AlreadyClaimedSingleUseOutput,
            FirstFinderStageDisposition::ValueRefusal,
            FirstFinderRecoveryAction::DoNotReclaimConsumedOutput,
            None,
        ),
        (
            "opaque_member_source",
            FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
                phase: FirstFinderBootstrapPhase::EscrowCustodyHandover,
                failed_capability: FirstFinderFailedCapability::EscrowKeyCustody,
                recovery_action: FirstFinderRecoveryAction::RestoreCustodyOrVerifyAuthorizedGrant,
                payload: FirstFinderValidatedErrorPayload::PreEffectMemberSource {
                    disposition: FirstFinderPreEffectDisposition::PreEffectFailure,
                    source: Box::new(SyntheticMemberError { code: 303 }),
                    unconsumed_inputs: None,
                },
            }),
            FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
                phase: FirstFinderBootstrapPhase::EscrowCustodyHandover,
                failed_capability: FirstFinderFailedCapability::EscrowKeyCustody,
                recovery_action: FirstFinderRecoveryAction::RestoreCustodyOrVerifyAuthorizedGrant,
                payload: FirstFinderValidatedErrorPayload::PreEffectMemberSource {
                    disposition: FirstFinderPreEffectDisposition::PreEffectFailure,
                    source: Box::new(SyntheticMemberError { code: 303 }),
                    unconsumed_inputs: None,
                },
            }),
            FirstFinderReconcileEscalationReason::StagePortFailure,
            FirstFinderStageDisposition::PreEffectFailure,
            FirstFinderRecoveryAction::RestoreCustodyOrVerifyAuthorizedGrant,
            Some(SyntheticMemberError { code: 303 }),
        ),
    ];

    // Act & Assert
    for (
        case_name,
        stage_err,
        expected_stage_err,
        expected_reason,
        expected_disp,
        expected_action,
        expected_member_src,
    ) in cases
    {
        let reclaimed = build_resumed_in_flight_stage(ResumedInFlightStageOverrides {
            stage_key: Some(stage_key.into_stage_idempotency_key()),
            previous_lapsed_token: Some(token_1),
            active_fencing_token: Some(token_2),
            ..Default::default()
        });
        let store_resp =
            build_stage_resumed_or_replay_response(StageResumedOrReplayResponseOverrides {
                output_form: Some(resume_form.clone()),
                decision: Some(StageResumeDecision::ReclaimedInFlight(Box::new(reclaimed))),
            });
        let stage_port = QueueStagePort::new(vec![Err(stage_err)]);
        let store_port = QueueStorePort::new(vec![Ok(
            IdempotencyStoreOutput::StageResumedOrReplay(Box::new(store_resp)),
        )]);
        let deps =
            build_first_finder_stage_reconcile_deps(FirstFinderStageReconcileDepsOverrides {
                stage_members: Some(BTreeMap::from([(
                    FirstFinderStageIdentifier::Bootstrap,
                    build_first_finder_stage_reconcile_member(
                        stage_port,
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
                    build_first_finder_reconcile_target_key(
                        FirstFinderReconcileTargetKeyOverrides {
                            stage_key: Some(stage_key),
                            ..Default::default()
                        },
                    ),
                ))),
                ..Default::default()
            });
        let report = block_on_future(reconcile_first_finder_stage(&deps, params.clone(), payload))
            .map_err(|e| format!("{case_name}: expected Ok escalation report: {e}"))?;
        let rec = expect_unresolvable(&report.records[0])?;
        assert_eq!(
            rec.summary.escalation_reason, expected_reason,
            "{case_name}"
        );
        assert_eq!(
            rec.summary.observed_stage_disposition,
            Some(expected_disp),
            "{case_name}"
        );
        assert_eq!(
            rec.summary.recommended_recovery_action, expected_action,
            "{case_name}"
        );
        assert_eq!(
            rec.summary.previous_lapsed_token,
            Some(token_1),
            "{case_name}"
        );
        assert_eq!(
            rec.summary.reclaimed_fencing_token,
            Some(token_2),
            "{case_name}"
        );
        assert_eq!(rec.stage_error(), Some(&expected_stage_err), "{case_name}");
        if let Some(expected_src) = expected_member_src {
            assert_eq!(
                rec.stage_error()
                    .and_then(|e| e.downcast_member_source_ref::<SyntheticMemberError>()),
                Some(&expected_src),
                "{case_name}"
            );
        }
    }
    Ok(())
} // reconcile_stage_port_errors_escalate_preserving_stage_error_source
