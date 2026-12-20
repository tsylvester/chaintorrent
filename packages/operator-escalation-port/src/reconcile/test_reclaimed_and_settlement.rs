//! Unit tests covering reclaimed-stage unexpected custody, port error propagation, and post-reconcile receipt conformance refusals for [`super::reconcile_operator_escalation`].

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, IdempotencyScopeKind,
    InputFingerprintConstructorParamsOverrides, StageIdempotencyKeyConstructorParamsOverrides,
    build_fencing_token, build_input_fingerprint, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::KeyedDigest;
use idempotency_store_port::declaration::{
    IdempotencyStoreOutputForm, build_single_use_custody_slot,
};
use idempotency_store_port::port::{
    IdempotencyStoreOutput, ResumedInFlightStageOverrides, StageResumeDecision,
    StageResumedOrReplayResponse, build_resumed_in_flight_stage,
};

use crate::declaration::{
    DegradedDependencyKind, EscalationDiagnosticContextOverrides, EscalationRecordDisposition,
    HostUnresolvableLeaseAlertViewOverrides,
    OperatorEscalationAlertProductConstructorParamsOverrides, OperatorEscalationAlertView,
    OperatorEscalationDeclarationError, OperatorEscalationIdentifier,
    OperatorEscalationReceiptFormDescriptor,
    OperatorEscalationReceiptProductConstructorParamsOverrides,
    OperatorEscalationReceiptViewOverrides, OperatorRecoveryAction,
    build_escalation_diagnostic_context, build_host_unresolvable_lease_alert_view,
    build_operator_escalation_alert_product, build_operator_escalation_receipt_product,
    build_operator_escalation_receipt_view, build_raw_operator_escalation_receipt_product,
};
use crate::error::{
    OperatorEscalationDisposition, OperatorEscalationError, OperatorEscalationErrorParams,
    OperatorEscalationTypedFailure,
};
use crate::port::{ReconcileIncidentOutputOverrides, build_reconcile_incident_output};

use super::interface::{
    OperatorEscalationReconcileErrorReturn, OperatorEscalationReconcileProtocolError,
    OperatorEscalationReconcileRequest, ReconciledReceiptViolationKind,
};
use super::interface_outcomes::{PolledWithTelemetry, SubstituteStoreAndDeps};
use super::mock::{
    OperatorEscalationReconcilePayloadOverrides, SingleEscalationReconcileRequestOverrides,
    build_escalation_reconcile_execution_context, build_operator_escalation_reconcile_params,
    build_operator_escalation_reconcile_payload, build_single_escalation_reconcile_request,
};
use super::reconcile_operator_escalation;
use super::test_harness::{ScriptedEscalationPort, ScriptedStorePort, poll_future_with_telemetry};
use super::test_seed::{
    SeedStageLeaseParams, advance_substitute_past_lease, make_deps, make_store_call_deps_for_port,
    new_substitute_and_deps, output_products_slot0_form, seed_stage_lease,
};

/// Covers: XA-03, XA-04@v2, BRANCH-RECONCILE-RECLAIMED-UNEXPECTED-CUSTODY
/// Contract: reclaimed in-flight stages carrying single-use custody slots emit timing_policy.lease_duration_millis and fail closed with UnexpectedSingleUseCustody before calling reconcile_incident or SettleStageOutcome.
/// Arrange: ScriptedStorePort returning StageResumeDecision::ReclaimedInFlight carrying one SingleUseCustodySlot despite empty custodied_input_slots.
/// Act: invoke reconcile_operator_escalation on SingleKey with telemetry capture.
/// Assert: returns Err(Protocol(UnexpectedSingleUseCustody { stage_key, slot_count: 1 })), emits timing_policy.lease_duration_millis, and invokes port 0 times.
#[test]
fn reclaimed_stage_with_single_use_custody_refuses_before_port_io() {
    // Arrange
    let params = build_operator_escalation_reconcile_params(Default::default());
    let stage_key = build_stage_idempotency_key(Default::default());
    let resumed_with_custody = build_resumed_in_flight_stage(ResumedInFlightStageOverrides {
        stage_key: Some(stage_key),
        in_flight_custody_slots: Some(vec![build_single_use_custody_slot(Default::default())]),
        ..Default::default()
    });
    let store = Arc::new(ScriptedStorePort::new(vec![Ok(
        IdempotencyStoreOutput::StageResumedOrReplay(Box::new(StageResumedOrReplayResponse {
            output_form: IdempotencyStoreOutputForm::StageResumedOrReplay {
                namespace: params.store_plan_params.namespace().clone(),
                scope_kind: IdempotencyScopeKind::StageExecution,
                custodied_input_slots: Vec::new(),
                expected_outcome_form: output_products_slot0_form(),
            },
            decision: StageResumeDecision::ReclaimedInFlight(Box::new(resumed_with_custody)),
        })),
    )]));
    let port = Arc::new(ScriptedEscalationPort::new(Vec::new()));
    let deps = make_deps(make_store_call_deps_for_port(store), port.handle(), None);
    let payload =
        build_operator_escalation_reconcile_payload(OperatorEscalationReconcilePayloadOverrides {
            request: Some(OperatorEscalationReconcileRequest::SingleKey(
                build_single_escalation_reconcile_request(
                    SingleEscalationReconcileRequestOverrides {
                        stage_key: Some(stage_key),
                        ..Default::default()
                    },
                ),
            )),
            ..Default::default()
        });

    // Act
    let PolledWithTelemetry {
        output: result,
        telemetry,
    } = poll_future_with_telemetry(reconcile_operator_escalation(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(OperatorEscalationReconcileErrorReturn::Protocol(
            OperatorEscalationReconcileProtocolError::UnexpectedSingleUseCustody {
                stage_key,
                slot_count: 1,
            }
        ))
    );
    assert!(telemetry.has_setting_event("timing_policy.lease_duration_millis"));
    assert_eq!(port.reconcile_call_count(), 0);
} // reclaimed_stage_with_single_use_custody_refuses_before_port_io

/// Covers: XA-03, XA-04@v2, BRANCH-RECONCILE-PORT-INCIDENT-ERROR-PROPAGATED
/// Contract: port errors from reconcile_incident propagate verbatim inside OperatorEscalation without writing a store outcome, emitting timing_policy.lease_duration_millis and repetition_policy when retry_alert is Some.
/// Arrange: lapsed stage lease in substitute store, valid retry_alert, and ScriptedEscalationPort returning an AmbiguousInFlightFailure MemberSource error.
/// Act: invoke reconcile_operator_escalation with telemetry capture.
/// Assert: returns Err(OperatorEscalation(AmbiguousInFlightFailure)) downcastable to io::Error after 1 port call, and emits both timing_policy.lease_duration_millis and repetition_policy setting events.
#[test]
fn port_reconcile_incident_error_propagates_verbatim_with_setting_telemetry() {
    // Arrange
    let SubstituteStoreAndDeps {
        substitute,
        store_deps,
    } = new_substitute_and_deps(1_700_000_000_000);
    let params = build_operator_escalation_reconcile_params(Default::default());
    let stage_key = build_stage_idempotency_key(Default::default());
    let run_key = build_escalation_reconcile_execution_context(Default::default()).run_key;
    let fp = build_input_fingerprint(Default::default());
    let _ = seed_stage_lease(SeedStageLeaseParams {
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
    let port_error = OperatorEscalationError::new(OperatorEscalationErrorParams {
        failure: OperatorEscalationTypedFailure::MemberSource {
            disposition: OperatorEscalationDisposition::AmbiguousInFlightFailure,
            source: Box::new(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "ipc_pipe_broken",
            )),
            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
        },
        degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
        recovery_action: OperatorRecoveryAction::RunGuidedRepair,
        idempotency_key: Some(stage_key),
        escalated_capability: None,
    });
    let port = Arc::new(ScriptedEscalationPort::new(vec![Err(port_error)]));
    let deps = make_deps(store_deps, port.handle(), None);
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
    let payload =
        build_operator_escalation_reconcile_payload(OperatorEscalationReconcilePayloadOverrides {
            request: Some(OperatorEscalationReconcileRequest::SingleKey(
                build_single_escalation_reconcile_request(
                    SingleEscalationReconcileRequestOverrides {
                        stage_key: Some(stage_key),
                        retry_alert: Some(Some(retry_alert)),
                        ..Default::default()
                    },
                ),
            )),
            ..Default::default()
        });

    let expected_outer = OperatorEscalationError::new(OperatorEscalationErrorParams {
        failure: OperatorEscalationTypedFailure::MemberSource {
            disposition: OperatorEscalationDisposition::AmbiguousInFlightFailure,
            source: Box::new(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "ipc_pipe_broken",
            )),
            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
        },
        degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
        recovery_action: OperatorRecoveryAction::RunGuidedRepair,
        idempotency_key: Some(stage_key),
        escalated_capability: None,
    });

    // Act
    let PolledWithTelemetry {
        output: result,
        telemetry,
    } = poll_future_with_telemetry(reconcile_operator_escalation(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(OperatorEscalationReconcileErrorReturn::OperatorEscalation(
            Box::new(expected_outer)
        ))
    );
    match result {
        Err(OperatorEscalationReconcileErrorReturn::OperatorEscalation(err)) => {
            assert_eq!(
                err.downcast_member_source_ref::<std::io::Error>()
                    .map(std::io::Error::kind),
                Some(std::io::ErrorKind::BrokenPipe)
            );
        }
        other => panic!("expected verbatim port error, got {other:?}"),
    }
    assert!(telemetry.has_setting_event("timing_policy.lease_duration_millis"));
    assert!(telemetry.has_setting_event("repetition_policy"));
    assert_eq!(port.reconcile_call_count(), 1);
} // port_reconcile_incident_error_propagates_verbatim_with_setting_telemetry

/// Covers: XA-03, XA-04@v2, BRANCH-RECONCILE-PORT-RECEIPT-CONFORMANCE-REFUSAL
/// Contract: non-conformant acknowledgement receipts returned by reconcile_incident fail closed ahead of SettleStageOutcome across all five ReconciledReceiptViolationKind variants and corrupt bytes (SettledReceiptDecode).
/// Arrange: six lapsed-lease fixtures returning (1) wrong form descriptor, (2) corrupt empty bytes, (3) wrong idempotency_key, (4) wrong alert_fingerprint, (5) NewlyRecorded without retry_alert, and (6) NewlyRecorded with stale fencing_token on retry_alert.
/// Act: invoke reconcile_operator_escalation on all six fixtures.
/// Assert: returns exact ReconciledReceiptInvariantViolation / SettledReceiptDecode error for each case.
#[test]
fn port_receipt_conformance_refuses_all_six_invalid_receipt_cases_before_settlement() {
    // Arrange
    let params = build_operator_escalation_reconcile_params(Default::default());
    let stage_key = build_stage_idempotency_key(Default::default());
    let other_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        issued_at_unix_millis: Some(1_700_000_001_000),
        ..Default::default()
    });
    let run_key = build_escalation_reconcile_execution_context(Default::default()).run_key;
    let fp = build_input_fingerprint(Default::default());
    let other_fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(KeyedDigest {
            bytes: [0x77_u8; 64],
        }),
    });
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
    let make_lapsed_deps = |receipt| {
        let SubstituteStoreAndDeps {
            substitute: sub,
            store_deps: sdeps,
        } = new_substitute_and_deps(1_700_000_000_000);
        let _ = seed_stage_lease(SeedStageLeaseParams {
            store_deps: &sdeps,
            store_plan_params: &params.store_plan_params,
            run_key,
            stage_key,
            fingerprint: fp,
            expected_outcome_form: output_products_slot0_form(),
            deduplication_identity: None,
            single_use_custody_inputs: Vec::new(),
        });
        advance_substitute_past_lease(&sub, &params.store_plan_params);
        let port = Arc::new(ScriptedEscalationPort::new(vec![Ok(
            build_reconcile_incident_output(ReconcileIncidentOutputOverrides {
                recorded_receipt: Some(Some(receipt)),
            }),
        )]));
        make_deps(sdeps, port.handle(), None)
    };
    let wrong_form_receipt = build_operator_escalation_receipt_product(
        OperatorEscalationReceiptProductConstructorParamsOverrides {
            form_descriptor: Some(
                OperatorEscalationReceiptFormDescriptor::EvmUnresolvableLeaseRecorded,
            ),
            view: None,
        },
    );
    let corrupt_receipt = build_raw_operator_escalation_receipt_product(
        OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
        Vec::new(),
    );
    let wrong_key_receipt = build_operator_escalation_receipt_product(
        OperatorEscalationReceiptProductConstructorParamsOverrides {
            form_descriptor: Some(
                OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
            ),
            view: Some(build_operator_escalation_receipt_view(
                OperatorEscalationReceiptViewOverrides {
                    idempotency_key: Some(other_key),
                    alert_fingerprint: Some(fp),
                    record_disposition: Some(EscalationRecordDisposition::DeduplicatedReplay),
                    ..Default::default()
                },
            )),
        },
    );
    let wrong_fp_receipt = build_operator_escalation_receipt_product(
        OperatorEscalationReceiptProductConstructorParamsOverrides {
            form_descriptor: Some(
                OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
            ),
            view: Some(build_operator_escalation_receipt_view(
                OperatorEscalationReceiptViewOverrides {
                    idempotency_key: Some(stage_key),
                    alert_fingerprint: Some(other_fp),
                    record_disposition: Some(EscalationRecordDisposition::DeduplicatedReplay),
                    ..Default::default()
                },
            )),
        },
    );
    let unexpected_new_receipt = build_operator_escalation_receipt_product(
        OperatorEscalationReceiptProductConstructorParamsOverrides {
            form_descriptor: Some(
                OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
            ),
            view: Some(build_operator_escalation_receipt_view(
                OperatorEscalationReceiptViewOverrides {
                    idempotency_key: Some(stage_key),
                    fencing_token: Some(build_fencing_token(
                        FencingTokenConstructorParamsOverrides {
                            sequence: Some(2_u64),
                        },
                    )),
                    alert_fingerprint: Some(fp),
                    record_disposition: Some(EscalationRecordDisposition::NewlyRecorded),
                    ..Default::default()
                },
            )),
        },
    );
    let stale_token_new_receipt = build_operator_escalation_receipt_product(
        OperatorEscalationReceiptProductConstructorParamsOverrides {
            form_descriptor: Some(
                OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
            ),
            view: Some(build_operator_escalation_receipt_view(
                OperatorEscalationReceiptViewOverrides {
                    idempotency_key: Some(stage_key),
                    fencing_token: Some(FencingToken::initial()),
                    alert_fingerprint: Some(fp),
                    record_disposition: Some(EscalationRecordDisposition::NewlyRecorded),
                    ..Default::default()
                },
            )),
        },
    );

    let probe_payload =
        build_operator_escalation_reconcile_payload(OperatorEscalationReconcilePayloadOverrides {
            request: Some(OperatorEscalationReconcileRequest::SingleKey(
                build_single_escalation_reconcile_request(
                    SingleEscalationReconcileRequestOverrides {
                        stage_key: Some(stage_key),
                        retry_alert: Some(None),
                        ..Default::default()
                    },
                ),
            )),
            ..Default::default()
        });
    let retry_payload =
        build_operator_escalation_reconcile_payload(OperatorEscalationReconcilePayloadOverrides {
            request: Some(OperatorEscalationReconcileRequest::SingleKey(
                build_single_escalation_reconcile_request(
                    SingleEscalationReconcileRequestOverrides {
                        stage_key: Some(stage_key),
                        retry_alert: Some(Some(retry_alert)),
                        ..Default::default()
                    },
                ),
            )),
            ..Default::default()
        });

    // Act
    let res_form = poll_future_with_telemetry(reconcile_operator_escalation(
        &make_lapsed_deps(wrong_form_receipt),
        params.clone(),
        probe_payload.clone(),
    ))
    .output;
    let res_corrupt = poll_future_with_telemetry(reconcile_operator_escalation(
        &make_lapsed_deps(corrupt_receipt),
        params.clone(),
        probe_payload.clone(),
    ))
    .output;
    let res_key = poll_future_with_telemetry(reconcile_operator_escalation(
        &make_lapsed_deps(wrong_key_receipt),
        params.clone(),
        probe_payload.clone(),
    ))
    .output;
    let res_fp = poll_future_with_telemetry(reconcile_operator_escalation(
        &make_lapsed_deps(wrong_fp_receipt),
        params.clone(),
        probe_payload.clone(),
    ))
    .output;
    let res_unexpected_new = poll_future_with_telemetry(reconcile_operator_escalation(
        &make_lapsed_deps(unexpected_new_receipt),
        params.clone(),
        probe_payload,
    ))
    .output;
    let res_stale_tok = poll_future_with_telemetry(reconcile_operator_escalation(
        &make_lapsed_deps(stale_token_new_receipt),
        params,
        retry_payload,
    ))
    .output;

    // Assert
    assert_eq!(
        res_form,
        Err(OperatorEscalationReconcileErrorReturn::Protocol(
            OperatorEscalationReconcileProtocolError::ReconciledReceiptInvariantViolation {
                stage_key,
                reason: ReconciledReceiptViolationKind::FormDescriptorMismatch,
            }
        ))
    );
    assert_eq!(
        res_corrupt,
        Err(OperatorEscalationReconcileErrorReturn::Protocol(
            OperatorEscalationReconcileProtocolError::SettledReceiptDecode(
                OperatorEscalationDeclarationError::EmptyProductEncoding
            )
        ))
    );
    assert_eq!(
        res_key,
        Err(OperatorEscalationReconcileErrorReturn::Protocol(
            OperatorEscalationReconcileProtocolError::ReconciledReceiptInvariantViolation {
                stage_key,
                reason: ReconciledReceiptViolationKind::IdempotencyKeyMismatch,
            }
        ))
    );
    assert_eq!(
        res_fp,
        Err(OperatorEscalationReconcileErrorReturn::Protocol(
            OperatorEscalationReconcileProtocolError::ReconciledReceiptInvariantViolation {
                stage_key,
                reason: ReconciledReceiptViolationKind::AlertFingerprintMismatch,
            }
        ))
    );
    assert_eq!(
        res_unexpected_new,
        Err(OperatorEscalationReconcileErrorReturn::Protocol(
            OperatorEscalationReconcileProtocolError::ReconciledReceiptInvariantViolation {
                stage_key,
                reason: ReconciledReceiptViolationKind::UnexpectedNewRecordWithoutRetryAlert,
            }
        ))
    );
    assert_eq!(
        res_stale_tok,
        Err(OperatorEscalationReconcileErrorReturn::Protocol(
            OperatorEscalationReconcileProtocolError::ReconciledReceiptInvariantViolation {
                stage_key,
                reason: ReconciledReceiptViolationKind::FencingTokenMismatchOnNewRecord,
            }
        ))
    );
} // port_receipt_conformance_refuses_all_six_invalid_receipt_cases_before_settlement
