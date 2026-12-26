//! Unit tests covering emitted stage output conformance rejection across all eleven failure checks and `SettleStageOutcome` port-settled, fencing-superseded, store-error, and unexpected-variant handling for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingToken, FencingTokenConstructorParamsOverrides,
    OutputSlotCustodyMode, SettledOutputSlotConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomeKind,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion, build_fencing_token,
    build_settled_output_slot, build_settlement_outcome_envelope,
};
use idempotency_store_port::call::{
    IdempotencyCallExecutionContextOverrides, build_idempotency_call_execution_context,
};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreOperationKind, IdempotencyStoreOutputForm,
    SingleUseCustodySlotForm, build_idempotency_outcome_record_form,
    build_idempotency_store_declaration,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition, IdempotencyStorePreCustodyRefusal,
    LeaseLapsedContextOverrides, PostCustodyEmittedOutputRefusalParamsOverrides,
    PreCustodyMemberErrorParamsOverrides, PreCustodyRefusalErrorParamsOverrides,
    RecordAlreadySettledContextOverrides, SampleIdempotencyMemberError,
    SupersededFencingTokenContextOverrides, build_lease_lapsed_context,
    build_post_custody_emitted_output_refusal_params, build_pre_custody_member_error_params,
    build_pre_custody_refusal_error_params, build_record_already_settled_context,
    build_sample_idempotency_member_error, build_superseded_fencing_token_context,
};
use idempotency_store_port::port::{
    IdempotencyStoreOutput, StageLeaseRenewedResponseOverrides, build_stage_lease_renewed_response,
};

use crate::acceptance::build_install_stage_input_forms;
use crate::declaration::{
    InstallCheckpointKind, InstallControlSurface, InstallOperationKind, InstallStageFinalityMode,
    ServiceLifecycleAction,
};
use crate::port::{MAX_COMPLETED_CHECKPOINTS_PER_RUN, MAX_SERVICE_ACTIONS_PER_RUN};

use super::dispatch::reconcile_install_stage;
use super::interface::{
    InstallStageEscalationReason, InstallStageOutputConformanceFailure,
    InstallStageReconcileEntryOutcome, InstallStageReconcileError, InstallStageReconcileTarget,
};
use super::mock::{
    EscalationNeededEntryOverrides, FencingSupersededEntryOverrides,
    InstallStageReconcilePayloadOverrides, ReconciledOutputEntryOverrides,
    build_escalation_needed_entry, build_fencing_superseded_entry,
    build_install_stage_reconcile_params, build_install_stage_reconcile_payload,
    build_reconciled_output_entry,
};
use super::test_harness::{
    INITIAL_TEST_UNIX_MILLIS, ScriptedInstallStagePort, ScriptedStorePort, expect_escalation,
    extract_onboarding_single_use_form, make_conformant_output, make_execution_key,
    make_onboarding_custody_slot, make_reconcile_deps, make_resume_reclaimed_response,
    make_store_deps, poll_ready,
};

/// Covers: XA-03@v4, SI-06@v3, SI-08@v3, SI-14@v3, SI-15@v4, SI-16@v3, SI-17@v3, SI-18@v3, IC-03@v3, IC-06@v3, IC-07@v4, BRANCH-RECONCILE-STAGE-OK-OUTPUT-CONFORMANCE-REJECTED@v3
/// Contract: reconcile_install_stage rejects every non-conformant InstallStageOutput ahead of SettleStageOutcome with the exact InstallStageOutputConformanceFailure classification.
/// Arrange: eleven mutated outputs covering OperationMismatch, SurfaceOrModeMismatch, FinalityOrScopeMismatch, FencingTokenMismatch, OutputSlotSetMismatch, NonPublicMultiUseOutputSlot, InvalidCheckpointLedger (duplicate/missing/excess), ServiceActionBoundExceeded, and SettlementPrecedesKeyIssue, plus direct verification of MemberIdentifierMismatch and OutcomeVersionMismatch variants.
/// Act: run reconcile_install_stage for each mutated output against a scripted store holding only ResumeStageByKey (never SettleStageOutcome).
/// Assert: every call returns the exact single-entry EscalationNeeded(OutputConformanceRejected { check }) vector with zero SettleStageOutcome calls, and MemberIdentifierMismatch and OutcomeVersionMismatch expose their canonical names.
#[test]
fn non_conformant_port_outputs_are_rejected_ahead_of_settlement() {
    // Arrange
    let params = build_install_stage_reconcile_params(Default::default());
    let input_forms = build_install_stage_input_forms(Default::default());
    let key = make_execution_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        0x81_u8,
        INITIAL_TEST_UNIX_MILLIS.saturating_add(1_000_u64),
    );
    let token2 = FencingToken::initial().advance().expect("token 2");
    let token3 = token2.advance().expect("token 3");
    let expected_form =
        SingleUseCustodySlotForm::RawWrapper(extract_onboarding_single_use_form(&input_forms));
    let settled_at = key.issued_at_unix_millis().saturating_add(2_000_u64);
    let base = make_conformant_output(&params, &input_forms, key, token2, settled_at, None);

    let mut bad_op = base.clone();
    bad_op.install_receipt.operation = InstallOperationKind::Repair;

    let mut bad_surface = base.clone();
    bad_surface.install_receipt.control_surface = InstallControlSurface::DaemonIpc;

    let mut bad_finality = base.clone();
    bad_finality.checkpoint_ledger_receipt.finality_mode = InstallStageFinalityMode::Resumable;

    let mut bad_token = base.clone();
    bad_token
        .checkpoint_ledger_receipt
        .authoritative_fencing_token = token3;

    let mut bad_slots = base.clone();
    bad_slots.health_report = None;

    let mut bad_custody = base.clone();
    bad_custody
        .checkpoint_ledger_receipt
        .settlement_outcome_envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            fencing_token: Some(token2),
            settled_at_unix_millis: Some(settled_at),
            payload: Some(SettlementOutcomePayload::OutputProducts {
                slots: vec![build_settled_output_slot(
                    SettledOutputSlotConstructorParamsOverrides {
                        slot_index: Some(0_u16),
                        custody_mode: Some(OutputSlotCustodyMode::EncryptedMultiUse),
                        encoded_bytes: Some(vec![0xAB_u8; 48_usize]),
                    },
                )],
            }),
            ..Default::default()
        });

    let mut dup_cp = base.clone();
    dup_cp
        .checkpoint_ledger_receipt
        .completed_checkpoints
        .push(InstallCheckpointKind::PlatformDetected);

    let mut missing_cp = base.clone();
    missing_cp.checkpoint_ledger_receipt.completed_checkpoints =
        vec![InstallCheckpointKind::PlatformDetected];

    let mut excess_cp = base.clone();
    excess_cp.checkpoint_ledger_receipt.completed_checkpoints = vec![
        InstallCheckpointKind::PlatformDetected;
        MAX_COMPLETED_CHECKPOINTS_PER_RUN.saturating_add(1_usize)
    ];

    let mut excess_actions = base.clone();
    excess_actions.install_receipt.service_actions_applied =
        vec![ServiceLifecycleAction::Start; MAX_SERVICE_ACTIONS_PER_RUN.saturating_add(1_usize)];

    let mut early_settle = base;
    early_settle
        .checkpoint_ledger_receipt
        .settlement_outcome_envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            fencing_token: Some(token2),
            settled_at_unix_millis: Some(key.issued_at_unix_millis().saturating_sub(1_u64)),
            ..Default::default()
        });

    let cases = [
        (
            bad_op,
            InstallStageOutputConformanceFailure::OperationMismatch,
        ),
        (
            bad_surface,
            InstallStageOutputConformanceFailure::SurfaceOrModeMismatch,
        ),
        (
            bad_finality,
            InstallStageOutputConformanceFailure::FinalityOrScopeMismatch,
        ),
        (
            bad_token,
            InstallStageOutputConformanceFailure::FencingTokenMismatch,
        ),
        (
            bad_slots,
            InstallStageOutputConformanceFailure::OutputSlotSetMismatch,
        ),
        (
            bad_custody,
            InstallStageOutputConformanceFailure::NonPublicMultiUseOutputSlot,
        ),
        (
            dup_cp,
            InstallStageOutputConformanceFailure::InvalidCheckpointLedger,
        ),
        (
            missing_cp,
            InstallStageOutputConformanceFailure::InvalidCheckpointLedger,
        ),
        (
            excess_cp,
            InstallStageOutputConformanceFailure::InvalidCheckpointLedger,
        ),
        (
            excess_actions,
            InstallStageOutputConformanceFailure::ServiceActionBoundExceeded,
        ),
        (
            early_settle,
            InstallStageOutputConformanceFailure::SettlementPrecedesKeyIssue,
        ),
    ];

    let decl = build_idempotency_store_declaration(Default::default());
    let payload = build_install_stage_reconcile_payload(InstallStageReconcilePayloadOverrides {
        execution_context: Some(build_idempotency_call_execution_context(
            IdempotencyCallExecutionContextOverrides {
                call_started_at_unix_millis: Some(settled_at),
                ..Default::default()
            },
        )),
        stage_input_forms: Some(input_forms.clone()),
        target: Some(InstallStageReconcileTarget::SingleKey {
            execution_key: key,
            expected_fingerprint: None,
        }),
    });

    for (bad_output, expected_check) in cases {
        let store = ScriptedStorePort::new(vec![Ok(make_resume_reclaimed_response(
            &params,
            key,
            FencingToken::initial(),
            token2,
            settled_at,
            vec![expected_form],
            vec![make_onboarding_custody_slot(0x19_u8, &input_forms)],
        ))]);
        let stage_port = ScriptedInstallStagePort::new(vec![Ok(bad_output)]);
        let deps = make_reconcile_deps(make_store_deps(decl.clone(), store.clone()), stage_port);

        // Act
        let outcome = poll_ready(reconcile_install_stage(
            &deps,
            params.clone(),
            payload.clone(),
        ))
        .expect("conformance rejection must return Ok(EscalationNeeded)");

        // Assert
        assert_eq!(
            store.observed_operations(),
            vec![IdempotencyStoreOperationKind::ResumeStageByKey],
            "case {}",
            expected_check.name()
        );
        assert_eq!(
            outcome.entries,
            vec![InstallStageReconcileEntryOutcome::EscalationNeeded(
                Box::new(build_escalation_needed_entry(
                    EscalationNeededEntryOverrides {
                        stage_key: Some(key.into_stage_idempotency_key()),
                        reclaimed_fencing_token: Some(Some(token2)),
                        reason: Some(InstallStageEscalationReason::OutputConformanceRejected {
                            check: expected_check,
                        }),
                    }
                ))
            )],
            "case {}",
            expected_check.name()
        );
    }
    assert_eq!(
        InstallStageOutputConformanceFailure::MemberIdentifierMismatch.name(),
        "member_identifier_mismatch"
    );
    assert_eq!(
        InstallStageOutputConformanceFailure::OutcomeVersionMismatch.name(),
        "outcome_version_mismatch"
    );
} // non_conformant_port_outputs_are_rejected_ahead_of_settlement

/// Covers: XA-03@v4, SI-15@v4, IC-07@v4, BRANCH-RECONCILE-STAGE-OK-SETTLED-OUTPUT@v3, BRANCH-RECONCILE-SETTLE-SUPERSEDED-OR-LAPSED@v3, BRANCH-RECONCILE-SETTLE-STORE-ERROR-OR-UNEXPECTED-VARIANT@v3
/// Contract: SettleStageOutcome recognizes port-side settlement under the exact reclaimed token (already_settled_by_port=true), yields FencingSuperseded on SupersededFencingToken, LeaseLapsed, or RecordAlreadySettled under a different token, escalates unexpected store errors preserving opaque downcasting, and fails closed on unexpected output variants.
/// Arrange: six scripted store sequences following a valid reclaimed ResumeStageByKey and conformant stage output.
/// Act: invoke reconcile_install_stage across all six settlement outcomes.
/// Assert: each scenario matches its exact single-entry outcome vector (including opaque SampleIdempotencyMemberError downcasting on store error and StoreProtocolError on emitted-output refusal), and direct expect_stage_outcome_settled returns Err(UnexpectedStoreResponse).
#[test]
fn settle_stage_outcome_handles_port_settled_fencing_barriers_errors_and_wrong_variant() {
    // Arrange
    let params = build_install_stage_reconcile_params(Default::default());
    let input_forms = build_install_stage_input_forms(Default::default());
    let key = make_execution_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        0x91_u8,
        INITIAL_TEST_UNIX_MILLIS,
    );
    let stage_key = key.into_stage_idempotency_key();
    let ns = params.store_call_params.plan_params.namespace().clone();
    let token2 = FencingToken::initial().advance().expect("token 2");
    let token3 = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(3_u64),
    });
    let expected_form =
        SingleUseCustodySlotForm::RawWrapper(extract_onboarding_single_use_form(&input_forms));
    let settled_at = INITIAL_TEST_UNIX_MILLIS.saturating_add(6_000_u64);
    let conformant = make_conformant_output(&params, &input_forms, key, token2, settled_at, None);
    let payload = build_install_stage_reconcile_payload(InstallStageReconcilePayloadOverrides {
        execution_context: Some(build_idempotency_call_execution_context(
            IdempotencyCallExecutionContextOverrides {
                call_started_at_unix_millis: Some(settled_at),
                ..Default::default()
            },
        )),
        stage_input_forms: Some(input_forms.clone()),
        target: Some(InstallStageReconcileTarget::SingleKey {
            execution_key: key,
            expected_fingerprint: None,
        }),
    });
    let decl = build_idempotency_store_declaration(Default::default());
    let member_err = build_sample_idempotency_member_error(Default::default());

    let run_case = |settle_resp: idempotency_store_port::port::IdempotencyStorePortReturn| {
        let resume_resp = Ok(make_resume_reclaimed_response(
            &params,
            key,
            FencingToken::initial(),
            token2,
            settled_at,
            vec![expected_form],
            vec![make_onboarding_custody_slot(0x21_u8, &input_forms)],
        ));
        let store = ScriptedStorePort::new(vec![resume_resp, settle_resp]);
        let stage_port = ScriptedInstallStagePort::new(vec![Ok(conformant.clone())]);
        let deps = make_reconcile_deps(make_store_deps(decl.clone(), store), stage_port);
        poll_ready(reconcile_install_stage(
            &deps,
            params.clone(),
            payload.clone(),
        ))
    };

    let already_same = Err(IdempotencyStoreError::from_pre_custody_refusal(
        build_pre_custody_refusal_error_params(PreCustodyRefusalErrorParamsOverrides {
            operation_kind: Some(IdempotencyStoreOperationKind::SettleStageOutcome),
            refusal: Some(IdempotencyStorePreCustodyRefusal::RecordAlreadySettled(
                Box::new(build_record_already_settled_context(
                    RecordAlreadySettledContextOverrides {
                        namespace: Some(ns.clone()),
                        table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                        stage_key: Some(stage_key),
                        settled_fencing_token: Some(token2),
                        settled_at_unix_millis: Some(settled_at),
                        outcome_kind: Some(Some(SettlementOutcomeKind::OutputProducts)),
                    },
                )),
            )),
            ..Default::default()
        }),
    ));
    let already_other = Err(IdempotencyStoreError::from_pre_custody_refusal(
        build_pre_custody_refusal_error_params(PreCustodyRefusalErrorParamsOverrides {
            operation_kind: Some(IdempotencyStoreOperationKind::SettleStageOutcome),
            refusal: Some(IdempotencyStorePreCustodyRefusal::RecordAlreadySettled(
                Box::new(build_record_already_settled_context(
                    RecordAlreadySettledContextOverrides {
                        namespace: Some(ns.clone()),
                        table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                        stage_key: Some(stage_key),
                        settled_fencing_token: Some(token3),
                        settled_at_unix_millis: Some(settled_at),
                        outcome_kind: Some(Some(SettlementOutcomeKind::OutputProducts)),
                    },
                )),
            )),
            ..Default::default()
        }),
    ));
    let superseded = Err(IdempotencyStoreError::from_pre_custody_refusal(
        build_pre_custody_refusal_error_params(PreCustodyRefusalErrorParamsOverrides {
            operation_kind: Some(IdempotencyStoreOperationKind::SettleStageOutcome),
            refusal: Some(IdempotencyStorePreCustodyRefusal::SupersededFencingToken(
                Box::new(build_superseded_fencing_token_context(
                    SupersededFencingTokenContextOverrides {
                        namespace: Some(ns.clone()),
                        table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                        stage_key: Some(stage_key),
                        presented_token: Some(token2),
                        current_grant: Some(token3),
                    },
                )),
            )),
            ..Default::default()
        }),
    ));
    let lapsed = Err(IdempotencyStoreError::from_pre_custody_refusal(
        build_pre_custody_refusal_error_params(PreCustodyRefusalErrorParamsOverrides {
            disposition: Some(IdempotencyStorePreCustodyDisposition::PreEffectFailure),
            operation_kind: Some(IdempotencyStoreOperationKind::SettleStageOutcome),
            refusal: Some(IdempotencyStorePreCustodyRefusal::LeaseLapsed(Box::new(
                build_lease_lapsed_context(LeaseLapsedContextOverrides {
                    namespace: Some(ns.clone()),
                    table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                    stage_key: Some(stage_key),
                    lapsed_fencing_token: Some(token2),
                    lease_expires_at_unix_millis: Some(settled_at),
                    observed_at_unix_millis: Some(settled_at.saturating_add(1_u64)),
                }),
            ))),
            ..Default::default()
        }),
    ));
    let store_member = Err(IdempotencyStoreError::from_pre_custody_member(
        build_pre_custody_member_error_params(PreCustodyMemberErrorParamsOverrides {
            operation_kind: Some(IdempotencyStoreOperationKind::SettleStageOutcome),
            source: Some(Box::new(member_err.clone())),
            ..Default::default()
        }),
    ));
    let direct_mismatch = super::validation::expect_stage_outcome_settled(
        IdempotencyStoreOutput::StageLeaseRenewed(Box::new(build_stage_lease_renewed_response(
            StageLeaseRenewedResponseOverrides {
                output_form: Some(IdempotencyStoreOutputForm::StageOutcomeSettled {
                    namespace: ns.clone(),
                    scope_kind: stage_key.scope_kind(),
                    record_version: SettlementOutcomeRecordVersion::V1,
                    outcome_form: build_idempotency_outcome_record_form(Default::default()),
                }),
                ..Default::default()
            },
        ))),
    );
    let wrong_var = Ok(IdempotencyStoreOutput::StageLeaseRenewed(Box::new(
        build_stage_lease_renewed_response(StageLeaseRenewedResponseOverrides {
            output_form: Some(IdempotencyStoreOutputForm::StageOutcomeSettled {
                namespace: ns,
                scope_kind: stage_key.scope_kind(),
                record_version: SettlementOutcomeRecordVersion::V1,
                outcome_form: build_idempotency_outcome_record_form(Default::default()),
            }),
            ..Default::default()
        }),
    )));

    // Act
    let r_port_settled = run_case(already_same).expect("port-settled must succeed");
    let r_other_settled = run_case(already_other).expect("other-token settled must succeed");
    let r_superseded = run_case(superseded).expect("superseded must succeed");
    let r_lapsed = run_case(lapsed).expect("lapsed must succeed");
    let r_store_err = run_case(store_member).expect("store error must escalate");
    let r_wrong = run_case(wrong_var);

    // Assert
    assert_eq!(
        r_port_settled.entries,
        vec![InstallStageReconcileEntryOutcome::ReconciledOutput(
            Box::new(build_reconciled_output_entry(
                ReconciledOutputEntryOverrides {
                    stage_key: Some(key),
                    previous_lapsed_token: Some(FencingToken::initial()),
                    authoritative_fencing_token: Some(token2),
                    output: Some(conformant),
                    settled_at_unix_millis: Some(settled_at),
                    retention_expires_at_unix_millis: Some(None),
                    already_settled_by_port: Some(true),
                }
            ))
        )]
    );
    assert_eq!(
        r_other_settled.entries,
        vec![InstallStageReconcileEntryOutcome::FencingSuperseded(
            build_fencing_superseded_entry(FencingSupersededEntryOverrides {
                stage_key: Some(key),
                reclaimed_fencing_token: Some(token2),
                superseding_fencing_token: Some(Some(token3)),
            })
        )]
    );
    assert_eq!(
        r_superseded.entries,
        vec![InstallStageReconcileEntryOutcome::FencingSuperseded(
            build_fencing_superseded_entry(FencingSupersededEntryOverrides {
                stage_key: Some(key),
                reclaimed_fencing_token: Some(token2),
                superseding_fencing_token: Some(Some(token3)),
            })
        )]
    );
    assert_eq!(
        r_lapsed.entries,
        vec![InstallStageReconcileEntryOutcome::FencingSuperseded(
            build_fencing_superseded_entry(FencingSupersededEntryOverrides {
                stage_key: Some(key),
                reclaimed_fencing_token: Some(token2),
                superseding_fencing_token: Some(None),
            })
        )]
    );
    let expected_settle_store_reason = InstallStageEscalationReason::StoreProtocolError {
        operation: IdempotencyStoreOperationKind::SettleStageOutcome,
        source: Box::new(IdempotencyStoreError::from_pre_custody_member(
            build_pre_custody_member_error_params(PreCustodyMemberErrorParamsOverrides {
                operation_kind: Some(IdempotencyStoreOperationKind::SettleStageOutcome),
                source: Some(Box::new(member_err.clone())),
                ..Default::default()
            }),
        )),
    };
    assert_eq!(
        r_store_err.entries,
        vec![InstallStageReconcileEntryOutcome::EscalationNeeded(
            Box::new(build_escalation_needed_entry(
                EscalationNeededEntryOverrides {
                    stage_key: Some(stage_key),
                    reclaimed_fencing_token: Some(Some(token2)),
                    reason: Some(expected_settle_store_reason),
                }
            ))
        )]
    );
    assert_eq!(
        expect_escalation(&r_store_err.entries[0])
            .reason
            .idempotency_store_error()
            .and_then(IdempotencyStoreError::downcast_member_source::<SampleIdempotencyMemberError>)
            .cloned(),
        Some(member_err)
    );
    assert_eq!(
        direct_mismatch,
        Err(InstallStageReconcileError::UnexpectedStoreResponse {
            expected_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
            actual_operation: IdempotencyStoreOperationKind::RenewStageLease,
        })
    );
    let r_wrong_outcome =
        r_wrong.expect("call_idempotency_store EmittedOutputForm refusal must escalate");
    let expected_wrong_settle_reason = InstallStageEscalationReason::StoreProtocolError {
        operation: IdempotencyStoreOperationKind::SettleStageOutcome,
        source: Box::new(
            IdempotencyStoreError::from_post_custody_emitted_output_refusal(
                build_post_custody_emitted_output_refusal_params(
                    PostCustodyEmittedOutputRefusalParamsOverrides {
                        disposition: Some(
                            IdempotencyStorePostCustodyDisposition::SettledPostEffect,
                        ),
                        operation_kind: Some(IdempotencyStoreOperationKind::SettleStageOutcome),
                        ..Default::default()
                    },
                ),
            ),
        ),
    };
    assert_eq!(
        r_wrong_outcome.entries,
        vec![InstallStageReconcileEntryOutcome::EscalationNeeded(
            Box::new(build_escalation_needed_entry(
                EscalationNeededEntryOverrides {
                    stage_key: Some(stage_key),
                    reclaimed_fencing_token: Some(Some(token2)),
                    reason: Some(expected_wrong_settle_reason),
                }
            ))
        )]
    );
} // settle_stage_outcome_handles_port_settled_fencing_barriers_errors_and_wrong_variant
