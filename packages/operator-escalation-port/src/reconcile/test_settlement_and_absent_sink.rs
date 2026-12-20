//! Unit tests covering settlement store errors, receipt commit & replay, missing receipt after retry, `AwaitRetry`, crash-repeating no-effect refusal, and `SettleNoEffect` for [`super::reconcile_operator_escalation`].

use std::collections::BTreeSet;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, ObservedSettlementFactKind, SettlementOutcomeRecordVersion,
    build_input_fingerprint, build_stage_idempotency_key,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStoreOutputForm, InputFingerprintRecordOverrides,
    ObservedSettlementOutcomeFormParams, build_input_fingerprint_record,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    PostCustodyEmittedOutputRefusalParams, RecoveredSingleUseInputs, build_idempotency_store_error,
};
use idempotency_store_port::port::{
    IdempotencyStoreOutput, ResumedInFlightStageOverrides, StageLeaseRenewedResponseOverrides,
    StageOutcomeSettledResponse, StageResumeDecision, StageResumedOrReplayResponse,
    build_resumed_in_flight_stage, build_stage_lease_renewed_response,
};

use crate::acceptance::EscalationStageRepetitionPolicy;
use crate::declaration::{
    EscalationCrashRepetition, EscalationDiagnosticContextOverrides, EscalationRecordDisposition,
    HostUnresolvableLeaseAlertViewOverrides, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationAlertProductConstructorParamsOverrides, OperatorEscalationAlertView,
    OperatorEscalationIdentifier, OperatorEscalationMemberDeclaration,
    OperatorEscalationReceiptFormDescriptor,
    OperatorEscalationReceiptProductConstructorParamsOverrides,
    OperatorEscalationReceiptViewOverrides, OperatorEscalationTypedDeclarationParams,
    build_escalation_diagnostic_context, build_host_unresolvable_lease_alert_view,
    build_operator_escalation_alert_product, build_operator_escalation_receipt_product,
    build_operator_escalation_receipt_view,
};
use crate::port::{ReconcileIncidentOutputOverrides, build_reconcile_incident_output};

use super::interface::{
    EscalationRecordReconcileOutcome, OperatorEscalationAbsentSinkPolicy,
    OperatorEscalationReconcileErrorReturn, OperatorEscalationReconcilePayload,
    OperatorEscalationReconcileProtocolError, OperatorEscalationReconcileRequest,
    OperatorEscalationReconcileSuccessReturn,
};
use super::interface_outcomes::{PolledWithTelemetry, SubstituteStoreAndDeps};
use super::mock::{
    OperatorEscalationReconcileParamsOverrides, OperatorEscalationReconcilePayloadOverrides,
    SingleEscalationReconcileRequestOverrides, build_escalation_reconcile_execution_context,
    build_operator_escalation_reconcile_params, build_operator_escalation_reconcile_payload,
    build_single_escalation_reconcile_request,
};
use super::reconcile_operator_escalation;
use super::test_harness::{ScriptedEscalationPort, ScriptedStorePort, poll_future_with_telemetry};
use super::test_seed::{
    SeedStageLeaseParams, advance_substitute_past_lease, make_deps, make_store_call_deps_for_port,
    new_substitute_and_deps, output_products_slot0_form, seed_stage_lease,
};

fn single_key_payload(
    stage_key: boundary_wrappers::idempotency_primitives::StageIdempotencyKey,
    retry_alert: Option<crate::declaration::OperatorEscalationAlertProduct>,
) -> OperatorEscalationReconcilePayload {
    build_operator_escalation_reconcile_payload(OperatorEscalationReconcilePayloadOverrides {
        request: Some(OperatorEscalationReconcileRequest::SingleKey(
            build_single_escalation_reconcile_request(SingleEscalationReconcileRequestOverrides {
                stage_key: Some(stage_key),
                retry_alert: Some(retry_alert),
                ..Default::default()
            }),
        )),
        ..Default::default()
    })
}

/// Covers: XA-03, XA-04@v2, BRANCH-RECONCILE-RECEIPT-SETTLE-STORE-ERROR
/// Contract: SettleStageOutcome errors propagate verbatim inside IdempotencyStore and non-StageOutcomeSettled outputs fail closed with UnexpectedStoreOutput.
/// Arrange: ScriptedStorePort returning ReclaimedInFlight followed by (1) Err(IdempotencyStoreError) and (2) mismatched StageLeaseRenewed on SettleStageOutcome, paired with a conformant DeduplicatedReplay receipt.
/// Act: invoke reconcile_operator_escalation on both scripted stores and check expect_stage_outcome_settled on a mismatched output.
/// Assert: store error propagates whole-equal IdempotencyStoreError, mismatched store output propagates whole-equal SettledPostEffect EmittedOutputForm IdempotencyStoreError, and expect_stage_outcome_settled returns Err(Protocol(UnexpectedStoreOutput { SettleStageOutcome, RenewStageLease })).
#[test]
fn receipt_settlement_store_error_and_unexpected_output_propagate_fail_closed() {
    // Arrange
    let params = build_operator_escalation_reconcile_params(Default::default());
    let stage_key = build_stage_idempotency_key(Default::default());
    let fp = build_input_fingerprint(Default::default());
    let resumed_stage = build_resumed_in_flight_stage(ResumedInFlightStageOverrides {
        stage_key: Some(stage_key),
        recorded_fingerprint: Some(build_input_fingerprint_record(
            InputFingerprintRecordOverrides {
                composite_fingerprint: Some(fp),
                ..Default::default()
            },
        )),
        in_flight_custody_slots: Some(Vec::new()),
        ..Default::default()
    });
    let valid_receipt = build_operator_escalation_receipt_product(
        OperatorEscalationReceiptProductConstructorParamsOverrides {
            form_descriptor: Some(
                OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
            ),
            view: Some(build_operator_escalation_receipt_view(
                OperatorEscalationReceiptViewOverrides {
                    idempotency_key: Some(stage_key),
                    fencing_token: Some(resumed_stage.active_fencing_token),
                    alert_fingerprint: Some(fp),
                    record_disposition: Some(EscalationRecordDisposition::DeduplicatedReplay),
                    ..Default::default()
                },
            )),
        },
    );
    let make_resume_resp = || {
        let rs = build_resumed_in_flight_stage(ResumedInFlightStageOverrides {
            stage_key: Some(stage_key),
            recorded_fingerprint: Some(build_input_fingerprint_record(
                InputFingerprintRecordOverrides {
                    composite_fingerprint: Some(fp),
                    ..Default::default()
                },
            )),
            in_flight_custody_slots: Some(Vec::new()),
            ..Default::default()
        });
        Ok(IdempotencyStoreOutput::StageResumedOrReplay(Box::new(
            StageResumedOrReplayResponse {
                output_form: IdempotencyStoreOutputForm::StageResumedOrReplay {
                    namespace: params.store_plan_params.namespace().clone(),
                    scope_kind: IdempotencyScopeKind::StageExecution,
                    custodied_input_slots: Vec::new(),
                    expected_outcome_form: output_products_slot0_form(),
                },
                decision: StageResumeDecision::ReclaimedInFlight(Box::new(rs)),
            },
        )))
    };

    let store_err_val: IdempotencyStoreError = build_idempotency_store_error(Default::default());
    let store_err_port = Arc::new(ScriptedStorePort::new(vec![
        make_resume_resp(),
        Err(store_err_val),
    ]));
    let store_mismatch_port = Arc::new(ScriptedStorePort::new(vec![
        make_resume_resp(),
        Ok(IdempotencyStoreOutput::StageLeaseRenewed(Box::new(
            build_stage_lease_renewed_response(StageLeaseRenewedResponseOverrides {
                output_form: Some(IdempotencyStoreOutputForm::StageOutcomeSettled {
                    namespace: params.store_plan_params.namespace().clone(),
                    scope_kind: IdempotencyScopeKind::StageExecution,
                    record_version: SettlementOutcomeRecordVersion::V1,
                    outcome_form: output_products_slot0_form(),
                }),
                ..Default::default()
            }),
        ))),
    ]));

    let port1 = Arc::new(ScriptedEscalationPort::new(vec![Ok(
        build_reconcile_incident_output(ReconcileIncidentOutputOverrides {
            recorded_receipt: Some(Some(valid_receipt.clone())),
        }),
    )]));
    let port2 = Arc::new(ScriptedEscalationPort::new(vec![Ok(
        build_reconcile_incident_output(ReconcileIncidentOutputOverrides {
            recorded_receipt: Some(Some(valid_receipt)),
        }),
    )]));
    let deps_err = make_deps(
        make_store_call_deps_for_port(store_err_port),
        port1.handle(),
        None,
    );
    let deps_mismatch = make_deps(
        make_store_call_deps_for_port(store_mismatch_port),
        port2.handle(),
        None,
    );
    let payload = single_key_payload(stage_key, None);
    let expected_store_err: IdempotencyStoreError =
        build_idempotency_store_error(Default::default());
    let expected_mismatch_store_err =
        IdempotencyStoreError::from_post_custody_emitted_output_refusal(
            PostCustodyEmittedOutputRefusalParams {
                disposition: IdempotencyStorePostCustodyDisposition::SettledPostEffect,
                operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                declaration_error: None,
            },
        );

    // Act
    let err_res = poll_future_with_telemetry(reconcile_operator_escalation(
        &deps_err,
        params.clone(),
        payload.clone(),
    ))
    .output;
    let mismatch_res = poll_future_with_telemetry(reconcile_operator_escalation(
        &deps_mismatch,
        params,
        payload,
    ))
    .output;
    let direct_mismatch = super::descriptor_projection::expect_stage_outcome_settled(
        IdempotencyStoreOutput::StageLeaseRenewed(Box::new(build_stage_lease_renewed_response(
            Default::default(),
        ))),
    );

    // Assert
    assert_eq!(
        err_res,
        Err(OperatorEscalationReconcileErrorReturn::IdempotencyStore(
            Box::new(expected_store_err)
        ))
    );
    assert_eq!(
        mismatch_res,
        Err(OperatorEscalationReconcileErrorReturn::IdempotencyStore(
            Box::new(expected_mismatch_store_err)
        ))
    );
    assert_eq!(
        direct_mismatch,
        Err(Box::new(OperatorEscalationReconcileErrorReturn::Protocol(
            OperatorEscalationReconcileProtocolError::UnexpectedStoreOutput {
                expected_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
                actual_operation: IdempotencyStoreOperationKind::RenewStageLease,
            }
        )))
    );
} // receipt_settlement_store_error_and_unexpected_output_propagate_fail_closed

/// Covers: XA-03, XA-04@v2, BRANCH-RECONCILE-RECEIPT-COMMITTED-SUCCESS
/// Contract: conformant receipt returned by reconcile_incident commits a 193-byte V1 OutputProducts slot 0 via SettleStageOutcome under active_fencing_token, returning ReceiptCommitted and enabling subsequent SettledReplay without re-invoking the port.
/// Arrange: lapsed stage lease in substitute store, retry_alert, and ScriptedEscalationPort returning a NewlyRecorded receipt carrying active_fencing_token (sequence 2).
/// Act: invoke reconcile_operator_escalation to commit the receipt, then invoke SingleKey a second time to verify durable replay.
/// Assert: first call returns ReceiptCommitted with token 2 > token 1 and emits timing_policy.lease_duration_millis + repetition_policy; second call returns SettledReplay with DeduplicatedReplay without invoking the port again.
#[test]
fn receipt_committed_success_settles_durably_and_replays_as_settled_replay() {
    // Arrange
    let SubstituteStoreAndDeps {
        substitute,
        store_deps,
    } = new_substitute_and_deps(1_700_000_000_000);
    let params = build_operator_escalation_reconcile_params(Default::default());
    let stage_key = build_stage_idempotency_key(Default::default());
    let run_key = build_escalation_reconcile_execution_context(Default::default()).run_key;
    let fp = build_input_fingerprint(Default::default());
    let initial_token = seed_stage_lease(SeedStageLeaseParams {
        store_deps: &store_deps,
        store_plan_params: &params.store_plan_params,
        run_key,
        stage_key,
        fingerprint: fp,
        expected_outcome_form: output_products_slot0_form(),
        deduplication_identity: None,
        single_use_custody_inputs: Vec::new(),
    });
    advance_substitute_past_lease(&substitute, &params.store_plan_params);
    let advanced_token = initial_token.advance().expect("token 2");
    let committed_receipt = build_operator_escalation_receipt_product(
        OperatorEscalationReceiptProductConstructorParamsOverrides {
            form_descriptor: Some(
                OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
            ),
            view: Some(build_operator_escalation_receipt_view(
                OperatorEscalationReceiptViewOverrides {
                    idempotency_key: Some(stage_key),
                    fencing_token: Some(advanced_token),
                    alert_fingerprint: Some(fp),
                    record_disposition: Some(EscalationRecordDisposition::NewlyRecorded),
                    recorded_at_unix_millis: Some(1_700_000_007_000),
                    ..Default::default()
                },
            )),
        },
    );
    let retry_alert = build_operator_escalation_alert_product(
        OperatorEscalationAlertProductConstructorParamsOverrides {
            view: Some(OperatorEscalationAlertView::HostProcessUnresolvableLease(
                build_host_unresolvable_lease_alert_view(HostUnresolvableLeaseAlertViewOverrides {
                    diagnostic: Some(build_escalation_diagnostic_context(
                        EscalationDiagnosticContextOverrides {
                            idempotency_key: Some(stage_key),
                            ..Default::default()
                        },
                    )),
                }),
            )),
            ..Default::default()
        },
    );
    let port = Arc::new(ScriptedEscalationPort::new(vec![Ok(
        build_reconcile_incident_output(ReconcileIncidentOutputOverrides {
            recorded_receipt: Some(Some(committed_receipt.clone())),
        }),
    )]));
    let deps = make_deps(store_deps, port.handle(), None);

    // Act
    let PolledWithTelemetry {
        output: commit_res,
        telemetry: commit_tel,
    } = poll_future_with_telemetry(reconcile_operator_escalation(
        &deps,
        params.clone(),
        single_key_payload(stage_key, Some(retry_alert)),
    ));
    let replay_res = poll_future_with_telemetry(reconcile_operator_escalation(
        &deps,
        params,
        single_key_payload(stage_key, None),
    ))
    .output;

    // Assert
    match commit_res {
        Ok(OperatorEscalationReconcileSuccessReturn::SingleKey(outcome)) => match *outcome {
            EscalationRecordReconcileOutcome::ReceiptCommitted(rec) => {
                assert_eq!(rec.stage_key, stage_key);
                assert_eq!(rec.active_fencing_token, advanced_token);
                assert_eq!(rec.previous_lapsed_token, initial_token);
                assert_eq!(rec.acknowledgement_receipt, committed_receipt);
                assert_eq!(
                    rec.receipt_view.record_disposition,
                    EscalationRecordDisposition::NewlyRecorded
                );
            }
            other @ (EscalationRecordReconcileOutcome::SettledReplay(_)
            | EscalationRecordReconcileOutcome::NoEffectSettled(_)
            | EscalationRecordReconcileOutcome::RetryPending(_)) => {
                panic!("expected ReceiptCommitted, got {other:?}")
            }
        },
        other => panic!("expected Ok(ReceiptCommitted), got {other:?}"),
    }
    assert!(commit_tel.has_setting_event("timing_policy.lease_duration_millis"));
    assert!(commit_tel.has_setting_event("repetition_policy"));
    assert_eq!(port.reconcile_call_count(), 1);
    assert!(matches!(
        replay_res,
        Ok(OperatorEscalationReconcileSuccessReturn::SingleKey(ref o))
            if matches!(
                **o,
                EscalationRecordReconcileOutcome::SettledReplay(ref r)
                    if r.receipt_view.record_disposition
                        == EscalationRecordDisposition::DeduplicatedReplay
                        && r.settled_fencing_token == advanced_token
            )
    ));
} // receipt_committed_success_settles_durably_and_replays_as_settled_replay

/// Covers: XA-03, XA-04@v2, BRANCH-RECONCILE-MISSING-RECEIPT-AFTER-RETRY-REFUSAL, BRANCH-RECONCILE-AWAIT-RETRY-PENDING-SUCCESS, BRANCH-RECONCILE-CRASH-REPEATING-NO-EFFECT-REFUSAL, BRANCH-RECONCILE-NO-EFFECT-SETTLED-SUCCESS
/// Contract: recorded_receipt: None refuses retry_alert: Some(_) with MissingReceiptAfterRetry, returns RetryPending under AwaitRetry, refuses SettleNoEffect on MayRepeatAfterCrash with CrashRepeatingNoEffectUnprovable, and settles data-only NoEffectObserved under SettleNoEffect on KeyDeduplicated.
/// Arrange: four lapsed stage leases paired with scripted recorded_receipt: None across (1) retry_alert=Some, (2) probe + AwaitRetry, (3) probe + SettleNoEffect + MayRepeatAfterCrash, and (4) probe + SettleNoEffect + KeyDeduplicated.
/// Act: invoke reconcile_operator_escalation across all four fixtures.
/// Assert: returns MissingReceiptAfterRetry, RetryPending, CrashRepeatingNoEffectUnprovable, and NoEffectSettled(ObservedSettlementFactKind::NoEffectObserved) with resolution_kind="no_effect_settled" telemetry respectively.
#[test]
fn absent_sink_receipt_handles_retry_refusal_await_retry_crash_repeating_and_no_effect_settlement()
{
    // Arrange
    let stage_key = build_stage_idempotency_key(Default::default());
    let run_key = build_escalation_reconcile_execution_context(Default::default()).run_key;
    let fp = build_input_fingerprint(Default::default());
    let retry_alert = build_operator_escalation_alert_product(
        OperatorEscalationAlertProductConstructorParamsOverrides {
            view: Some(OperatorEscalationAlertView::HostProcessUnresolvableLease(
                build_host_unresolvable_lease_alert_view(HostUnresolvableLeaseAlertViewOverrides {
                    diagnostic: Some(build_escalation_diagnostic_context(
                        EscalationDiagnosticContextOverrides {
                            idempotency_key: Some(stage_key),
                            ..Default::default()
                        },
                    )),
                }),
            )),
            ..Default::default()
        },
    );
    let make_absent_deps = |expected_form, declaration| {
        let SubstituteStoreAndDeps {
            substitute: sub,
            store_deps: sdeps,
        } = new_substitute_and_deps(1_700_000_000_000);
        let default_params = build_operator_escalation_reconcile_params(Default::default());
        let tok = seed_stage_lease(SeedStageLeaseParams {
            store_deps: &sdeps,
            store_plan_params: &default_params.store_plan_params,
            run_key,
            stage_key,
            fingerprint: fp,
            expected_outcome_form: expected_form,
            deduplication_identity: None,
            single_use_custody_inputs: Vec::new(),
        });
        advance_substitute_past_lease(&sub, &default_params.store_plan_params);
        let port = Arc::new(ScriptedEscalationPort::new(vec![Ok(
            build_reconcile_incident_output(ReconcileIncidentOutputOverrides {
                recorded_receipt: Some(None),
            }),
        )]));
        (make_deps(sdeps, port.handle(), declaration), tok)
    };

    let (deps_missing_after_retry, tok1) = make_absent_deps(output_products_slot0_form(), None);
    let (deps_await, tok2) = make_absent_deps(output_products_slot0_form(), None);
    let repeating_decl =
        OperatorEscalationMemberDeclaration::new(OperatorEscalationTypedDeclarationParams {
            identifier: OperatorEscalationIdentifier::Ipc,
            primary_accepted_alert_form:
                OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            additional_accepted_alert_forms: BTreeSet::new(),
            declared_inner_dependencies: BTreeSet::new(),
            crash_repetition: EscalationCrashRepetition::MayRepeatAfterCrash,
            can_fail_after_plan_admission: true,
        });
    let (deps_repeating, tok3) =
        make_absent_deps(output_products_slot0_form(), Some(repeating_decl));

    let no_effect_params =
        build_operator_escalation_reconcile_params(OperatorEscalationReconcileParamsOverrides {
            absent_sink_policy: Some(OperatorEscalationAbsentSinkPolicy::SettleNoEffect),
            ..Default::default()
        });
    let tok4 = boundary_wrappers::idempotency_primitives::FencingToken::initial();
    let tok4_advanced = tok4.advance().expect("tok2");
    let no_effect_resumed = build_resumed_in_flight_stage(ResumedInFlightStageOverrides {
        stage_key: Some(stage_key),
        active_fencing_token: Some(tok4_advanced),
        previous_lapsed_token: Some(tok4),
        recorded_fingerprint: Some(build_input_fingerprint_record(
            InputFingerprintRecordOverrides {
                composite_fingerprint: Some(fp),
                ..Default::default()
            },
        )),
        in_flight_custody_slots: Some(Vec::new()),
        ..Default::default()
    });
    let no_effect_store = Arc::new(ScriptedStorePort::new(vec![
        Ok(IdempotencyStoreOutput::StageResumedOrReplay(Box::new(
            StageResumedOrReplayResponse {
                output_form: IdempotencyStoreOutputForm::StageResumedOrReplay {
                    namespace: no_effect_params.store_plan_params.namespace().clone(),
                    scope_kind: IdempotencyScopeKind::StageExecution,
                    custodied_input_slots: Vec::new(),
                    expected_outcome_form: output_products_slot0_form(),
                },
                decision: StageResumeDecision::ReclaimedInFlight(Box::new(no_effect_resumed)),
            },
        ))),
        Ok(IdempotencyStoreOutput::StageOutcomeSettled(Box::new(
            StageOutcomeSettledResponse {
                output_form: IdempotencyStoreOutputForm::StageOutcomeSettled {
                    namespace: no_effect_params.store_plan_params.namespace().clone(),
                    scope_kind: IdempotencyScopeKind::StageExecution,
                    record_version: SettlementOutcomeRecordVersion::V1,
                    outcome_form: IdempotencyOutcomeRecordForm::from_observed_settlement_form(
                        ObservedSettlementOutcomeFormParams {
                            minimum_record_version: SettlementOutcomeRecordVersion::V1,
                            allowed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
                        },
                    ),
                },
                stage_key,
                settled_fencing_token: tok4_advanced,
                outcome_kind: boundary_wrappers::idempotency_primitives::SettlementOutcomeKind::ObservedServiceSettlement,
                observed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
                settled_at_unix_millis: 1_700_000_012_000,
                retention_expires_at_unix_millis: 1_700_000_072_000,
                output_custody_confirmations: Vec::new(),
                released_unconsumed_inputs: RecoveredSingleUseInputs::from_custody_slots(Vec::new()),
            },
        ))),
    ]));
    let no_effect_port = Arc::new(ScriptedEscalationPort::new(vec![Ok(
        build_reconcile_incident_output(ReconcileIncidentOutputOverrides {
            recorded_receipt: Some(None),
        }),
    )]));
    let deps_no_effect = make_deps(
        make_store_call_deps_for_port(no_effect_store),
        no_effect_port.handle(),
        None,
    );

    let probe_payload = single_key_payload(stage_key, None);

    // Act
    let missing_res = poll_future_with_telemetry(reconcile_operator_escalation(
        &deps_missing_after_retry,
        build_operator_escalation_reconcile_params(Default::default()),
        single_key_payload(stage_key, Some(retry_alert)),
    ))
    .output;
    let await_res = poll_future_with_telemetry(reconcile_operator_escalation(
        &deps_await,
        build_operator_escalation_reconcile_params(OperatorEscalationReconcileParamsOverrides {
            absent_sink_policy: Some(OperatorEscalationAbsentSinkPolicy::AwaitRetry),
            ..Default::default()
        }),
        probe_payload.clone(),
    ))
    .output;
    let repeating_res = poll_future_with_telemetry(reconcile_operator_escalation(
        &deps_repeating,
        build_operator_escalation_reconcile_params(OperatorEscalationReconcileParamsOverrides {
            repetition_policy: Some(EscalationStageRepetitionPolicy::CrashRepetitionAdmitted),
            absent_sink_policy: Some(OperatorEscalationAbsentSinkPolicy::SettleNoEffect),
            ..Default::default()
        }),
        probe_payload.clone(),
    ))
    .output;
    let PolledWithTelemetry {
        output: no_effect_res,
        telemetry: no_effect_tel,
    } = poll_future_with_telemetry(reconcile_operator_escalation(
        &deps_no_effect,
        build_operator_escalation_reconcile_params(OperatorEscalationReconcileParamsOverrides {
            absent_sink_policy: Some(OperatorEscalationAbsentSinkPolicy::SettleNoEffect),
            ..Default::default()
        }),
        probe_payload,
    ));

    // Assert
    assert_eq!(
        missing_res,
        Err(OperatorEscalationReconcileErrorReturn::Protocol(
            OperatorEscalationReconcileProtocolError::MissingReceiptAfterRetry {
                identifier: OperatorEscalationIdentifier::Ipc,
                stage_key,
                fencing_token: tok1.advance().expect("tok2"),
            }
        ))
    );
    assert!(matches!(
        await_res,
        Ok(OperatorEscalationReconcileSuccessReturn::SingleKey(ref o))
            if matches!(
                **o,
                EscalationRecordReconcileOutcome::RetryPending(ref r)
                    if r.stage_key == stage_key
                        && r.previous_lapsed_token == tok2
                        && r.active_fencing_token == tok2.advance().expect("tok2")
                        && r.expected_alert_fingerprint == fp
                        && r.crash_repetition == EscalationCrashRepetition::KeyDeduplicated
            )
    ));
    assert_eq!(
        repeating_res,
        Err(OperatorEscalationReconcileErrorReturn::Protocol(
            OperatorEscalationReconcileProtocolError::CrashRepeatingNoEffectUnprovable {
                identifier: OperatorEscalationIdentifier::Ipc,
                stage_key,
                fencing_token: tok3.advance().expect("tok2"),
            }
        ))
    );
    assert!(matches!(
        no_effect_res,
        Ok(OperatorEscalationReconcileSuccessReturn::SingleKey(ref o))
            if matches!(
                **o,
                EscalationRecordReconcileOutcome::NoEffectSettled(ref r)
                    if r.stage_key == stage_key
                        && r.previous_lapsed_token == tok4
                        && r.active_fencing_token == tok4.advance().expect("tok2")
                        && r.observed_fact == ObservedSettlementFactKind::NoEffectObserved
            )
    ));
    assert_eq!(
        no_effect_tel
            .last_event()
            .and_then(|e| e.get("resolution_kind"))
            .map(String::as_str),
        Some("no_effect_settled")
    );
} // absent_sink_receipt_handles_retry_refusal_await_retry_crash_repeating_and_no_effect_settlement
