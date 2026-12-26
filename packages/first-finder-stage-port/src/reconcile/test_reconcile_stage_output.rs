//! Unit tests for post-invoke output conformance verification and reconciled completion branches in [`super::reconcile_first_finder_stage`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingTokenConstructorParamsOverrides, SettlementOutcomeEnvelopeConstructorParamsOverrides,
    build_execution_stage_idempotency_key, build_fencing_token, build_settlement_outcome_envelope,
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
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorProductConstructorParamsOverrides,
    build_swarm_locator_product,
};

use crate::declaration::FirstFinderStageIdentifier;
use crate::port::{
    BootstrapCheckpointRecordedOutputOverrides, BootstrapCompletedOutputOverrides,
    FirstFinderStageOutput, build_bootstrap_checkpoint_recorded_output,
    build_bootstrap_completed_output, build_foreground_cas_served_output,
};

use super::interface::{
    FirstFinderReconcileEscalationCause, FirstFinderReconcileEscalationReason,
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
    QueueStagePort, QueueStorePort, block_on_future, expect_reconciled, expect_unresolvable,
};

/// Covers: XA-03@v3, FF-03, FF-04, FF-05, FF-06, FF-07, BRANCH-RECONCILE-STAGE-OUTPUT-CONFORMANCE-VIOLATION@v3, BRANCH-RECONCILE-STAGE-COMPLETED-OR-CHECKPOINTED@v3
/// Contract: Post-invoke output conformance rejects ForegroundCasServed, mismatched-token BootstrapCheckpointRecorded, and non-conformant BootstrapCompleted with PostInvokeOutputConformance while admitting conformant BootstrapCompleted and BootstrapCheckpointRecorded outputs as Reconciled.
/// Arrange: five ReclaimedInFlight cases paired with ForegroundCasServed, mismatched-token BootstrapCheckpointRecorded, mismatched-form BootstrapCompleted, conformant BootstrapCompleted, and conformant BootstrapCheckpointRecorded.
/// Act: invoke reconcile_first_finder_stage across all five cases.
/// Assert: first three escalate with PostInvokeOutputConformance and last two return Reconciled carrying exact reclaimed tokens, lease timestamps, and outputs.
#[test]
fn reconcile_stage_verifies_post_invoke_output_conformance_and_records_reconciled()
-> Result<(), String> {
    // Arrange
    let params = build_first_finder_stage_reconcile_params(Default::default());
    let stage_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            correlation_id: Some([0x17; 32]),
            stage_identity_digest: Some([0x17; 64]),
            ..Default::default()
        },
    );
    let token_1 = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(1_u64),
    });
    let reclaimed_token = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(2_u64),
    });
    let token_9 = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(9_u64),
    });
    let resume_form = IdempotencyStoreOutputForm::StageResumedOrReplay {
        namespace: params.store_call_params().plan_params.namespace().clone(),
        scope_kind: stage_key.scope_kind(),
        custodied_input_slots: Vec::new(),
        expected_outcome_form: params.expected_outcome_form().clone(),
    };

    let bad_foreground = FirstFinderStageOutput::ForegroundCasServed(Box::new(
        build_foreground_cas_served_output(Default::default()),
    ));
    let bad_checkpoint_envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            fencing_token: Some(token_9),
            ..Default::default()
        });
    let bad_checkpoint = FirstFinderStageOutput::BootstrapCheckpointRecorded(Box::new(
        build_bootstrap_checkpoint_recorded_output(BootstrapCheckpointRecordedOutputOverrides {
            idempotency_key: Some(stage_key),
            fencing_token: Some(token_9),
            settlement_envelope: Some(bad_checkpoint_envelope),
            ..Default::default()
        }),
    ));
    let bad_completed_form = FirstFinderStageOutput::BootstrapCompleted(Box::new(
        build_bootstrap_completed_output(Default::default()),
    ));
    let good_completed = FirstFinderStageOutput::BootstrapCompleted(Box::new(
        build_bootstrap_completed_output(BootstrapCompletedOutputOverrides {
            ciphertext_locators: Some(vec![build_swarm_locator_product(
                SwarmLocatorProductConstructorParamsOverrides {
                    form: Some(SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: SwarmCodecKind::EvmAbi,
                    }),
                    ..Default::default()
                },
            )]),
            sidecar_locators: Some(vec![build_swarm_locator_product(
                SwarmLocatorProductConstructorParamsOverrides {
                    form: Some(SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: SwarmCodecKind::EvmAbi,
                    }),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        }),
    ));
    let good_checkpoint_envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            fencing_token: Some(reclaimed_token),
            ..Default::default()
        });
    let good_checkpoint = FirstFinderStageOutput::BootstrapCheckpointRecorded(Box::new(
        build_bootstrap_checkpoint_recorded_output(BootstrapCheckpointRecordedOutputOverrides {
            idempotency_key: Some(stage_key),
            fencing_token: Some(reclaimed_token),
            settlement_envelope: Some(good_checkpoint_envelope),
            ..Default::default()
        }),
    ));

    let bad_cases = [
        ("foreground_cas_served", bad_foreground),
        ("mismatched_checkpoint_token", bad_checkpoint),
        ("mismatched_completed_form", bad_completed_form),
    ];
    let good_cases = [
        ("conformant_completed", good_completed),
        ("conformant_checkpoint", good_checkpoint),
    ];

    // Act & Assert
    for (case_name, output) in bad_cases {
        let reclaimed = build_resumed_in_flight_stage(ResumedInFlightStageOverrides {
            stage_key: Some(stage_key.into_stage_idempotency_key()),
            previous_lapsed_token: Some(token_1),
            active_fencing_token: Some(reclaimed_token),
            granted_at_unix_millis: Some(1_700_000_005_000_u64),
            lease_expires_at_unix_millis: Some(1_700_000_010_000_u64),
            ..Default::default()
        });
        let store_resp =
            build_stage_resumed_or_replay_response(StageResumedOrReplayResponseOverrides {
                output_form: Some(resume_form.clone()),
                decision: Some(StageResumeDecision::ReclaimedInFlight(Box::new(reclaimed))),
            });
        let stage_port = QueueStagePort::new(vec![Ok(output)]);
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
            .map_err(|e| format!("{case_name}: expected escalation report: {e}"))?;
        let rec = expect_unresolvable(&report.records[0])?;
        assert_eq!(
            rec.summary.escalation_reason,
            FirstFinderReconcileEscalationReason::PostInvokeOutputConformance,
            "{case_name}"
        );
        assert_eq!(
            rec.cause,
            FirstFinderReconcileEscalationCause::ProtocolInvariant(
                FirstFinderReconcileEscalationReason::PostInvokeOutputConformance
            ),
            "{case_name}"
        );
    }

    for (case_name, expected_output) in good_cases {
        let reclaimed = build_resumed_in_flight_stage(ResumedInFlightStageOverrides {
            stage_key: Some(stage_key.into_stage_idempotency_key()),
            previous_lapsed_token: Some(token_1),
            active_fencing_token: Some(reclaimed_token),
            granted_at_unix_millis: Some(1_700_000_005_000_u64),
            lease_expires_at_unix_millis: Some(1_700_000_010_000_u64),
            ..Default::default()
        });
        let store_resp =
            build_stage_resumed_or_replay_response(StageResumedOrReplayResponseOverrides {
                output_form: Some(resume_form.clone()),
                decision: Some(StageResumeDecision::ReclaimedInFlight(Box::new(reclaimed))),
            });
        let stage_port = QueueStagePort::new(vec![Ok(expected_output.clone())]);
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
            .map_err(|e| format!("{case_name}: expected Reconciled report: {e}"))?;
        assert_eq!(report.reconciled_count(), 1, "{case_name}");
        assert!(!report.has_unresolvable_records(), "{case_name}");
        let rec = expect_reconciled(&report.records[0])?;
        assert_eq!(rec.stage_key, stage_key, "{case_name}");
        assert_eq!(rec.previous_lapsed_token, token_1, "{case_name}");
        assert_eq!(rec.reclaimed_fencing_token, reclaimed_token, "{case_name}");
        assert_eq!(
            rec.granted_at_unix_millis, 1_700_000_005_000_u64,
            "{case_name}"
        );
        assert_eq!(
            rec.lease_expires_at_unix_millis, 1_700_000_010_000_u64,
            "{case_name}"
        );
        assert_eq!(rec.stage_output, expected_output, "{case_name}");
    }
    Ok(())
} // reconcile_stage_verifies_post_invoke_output_conformance_and_records_reconciled
