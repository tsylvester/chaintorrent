//! Unit tests proving [`super::run_operator_escalation_consumer_contract`] across full and narrowed declarations and faulty ports.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::declaration::{
    DegradedDependencyKind, EscalationRecordDisposition, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationAlertProductReceiptParams, OperatorEscalationIdentifier,
    OperatorEscalationInputSlot, OperatorEscalationMemberDeclarationParamsOverrides,
    OperatorEscalationReceiptProduct, OperatorEscalationReceiptProductConstructorParams,
    OperatorEscalationReceiptViewOverrides, OperatorRecoveryAction,
    build_operator_escalation_member_declaration, build_operator_escalation_receipt_view,
};
use crate::error::{
    OperatorEscalationDisposition, OperatorEscalationError, OperatorEscalationErrorParams,
    OperatorEscalationTypedFailure,
};
use crate::port::{
    EscalateIncidentFuture, EscalateIncidentParams, EscalateIncidentPayload,
    IOperatorEscalationPort, OperatorEscalationInvocationEnvelope, OperatorEscalationOutput,
    ReconcileIncidentFuture, ReconcileIncidentOutputOverrides, ReconcileIncidentParams,
    ReconcileIncidentPayload, build_reconcile_incident_output,
};

use super::test_harness::{FaultyPort, FaultyPortMode, poll_ready_future};
use super::{
    ContractCaseKind, OperatorEscalationCallDepsOverrides, OperatorEscalationConsumerContractFn,
    OperatorEscalationConsumerContractPayloadOverrides, OperatorEscalationContractError,
    OperatorEscalationContractRunnerParamsOverrides, OperatorEscalationPortHandle,
    build_operator_escalation_call_deps, build_operator_escalation_consumer_contract_payload,
    build_operator_escalation_contract_runner_params, run_operator_escalation_consumer_contract,
};

struct NarrowedHostOnlyPort;

impl IOperatorEscalationPort for NarrowedHostOnlyPort {
    fn escalate_incident<'a>(
        &'a self,
        params: EscalateIncidentParams,
        payload: EscalateIncidentPayload,
    ) -> EscalateIncidentFuture<'a> {
        Box::pin(async move {
            let accepted_set = BTreeSet::from([
                OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
                OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert,
            ]);
            match payload.envelope {
                OperatorEscalationInvocationEnvelope::Fresh(input) => {
                    let received_form = input.incident_alert.form_descriptor();
                    let expected_form = params.plan_params.expected_alert_form();
                    if !accepted_set.contains(&received_form) || received_form != expected_form {
                        return Err(OperatorEscalationError::new(
                            OperatorEscalationErrorParams {
                                failure: OperatorEscalationTypedFailure::ReceiptFormRefusal {
                                    expected_slot: OperatorEscalationInputSlot::IncidentAlert,
                                    received_form,
                                    member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                                },
                                degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
                                recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                                idempotency_key: Some(payload.idempotency_key),
                                escalated_capability: None,
                            },
                        ));
                    }
                    let decoded = match input.incident_alert.decode_receipt(
                        OperatorEscalationAlertProductReceiptParams {
                            accepted_form: expected_form,
                        },
                    ) {
                        Ok(view) => view,
                        Err(err) => {
                            return Err(OperatorEscalationError::new(
                                OperatorEscalationErrorParams {
                                    failure: OperatorEscalationTypedFailure::MemberSource {
                                        disposition: OperatorEscalationDisposition::ValueRefusal,
                                        source: Box::new(err),
                                        member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                                    },
                                    degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
                                    recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                                    idempotency_key: Some(payload.idempotency_key),
                                    escalated_capability: None,
                                },
                            ));
                        }
                    };
                    let diag = decoded.diagnostic();
                    match OperatorEscalationReceiptProduct::try_new(
                        OperatorEscalationReceiptProductConstructorParams {
                            form_descriptor: params.plan_params.expected_receipt_form(),
                            view: build_operator_escalation_receipt_view(
                                OperatorEscalationReceiptViewOverrides {
                                    idempotency_key: Some(diag.idempotency_key),
                                    fencing_token: Some(diag.fencing_token),
                                    alert_fingerprint: Some(diag.input_fingerprint),
                                    failed_capability: Some(diag.failed_capability),
                                    degraded_dependency: Some(diag.degraded_dependency),
                                    compatibility_status: Some(diag.compatibility_status),
                                    durable_job_state: Some(diag.durable_job_state),
                                    recovery_action: Some(diag.recovery_action),
                                    record_disposition: Some(
                                        EscalationRecordDisposition::NewlyRecorded,
                                    ),
                                    recorded_at_unix_millis: Some(diag.escalated_at_unix_millis),
                                },
                            ),
                        },
                    ) {
                        Ok(acknowledgement_receipt) => Ok(OperatorEscalationOutput {
                            acknowledgement_receipt,
                        }),
                        Err(err) => Err(OperatorEscalationError::new(
                            OperatorEscalationErrorParams {
                                failure: OperatorEscalationTypedFailure::MemberSource {
                                    disposition: OperatorEscalationDisposition::ValueRefusal,
                                    source: Box::new(err),
                                    member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                                },
                                degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
                                recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                                idempotency_key: Some(payload.idempotency_key),
                                escalated_capability: None,
                            },
                        )),
                    }
                }
                OperatorEscalationInvocationEnvelope::ResumeByKey => Err(
                    OperatorEscalationError::new(OperatorEscalationErrorParams {
                        failure: OperatorEscalationTypedFailure::LiveLeaseConflict {
                            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                        },
                        degraded_dependency: DegradedDependencyKind::DurableStore,
                        recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                        idempotency_key: Some(payload.idempotency_key),
                        escalated_capability: None,
                    }),
                ),
            }
        })
    }

    fn reconcile_incident<'a>(
        &'a self,
        _params: ReconcileIncidentParams,
        _payload: ReconcileIncidentPayload,
    ) -> ReconcileIncidentFuture<'a> {
        let output = build_reconcile_incident_output(ReconcileIncidentOutputOverrides {
            recorded_receipt: Some(None),
        });
        Box::pin(async move { Ok(output) })
    }
}

/// Covers: XA-04@v2, RO-05@v2, BRANCH-CALL-FRESH-SUCCESS@v2, BRANCH-CALL-FRESH-UNACCEPTED-ALERT-FORM@v2, BRANCH-CALL-FRESH-PORT-ERROR@v2
/// Contract: run_operator_escalation_consumer_contract verifies accepted forms, unaccepted member forms, plan-disagreeing slot forms, at-bound acceptance, out-of-bounds/MemoryOnly/oversized refusals, and malformed-encoding refusals while flagging permissive or misclassified ports.
/// Arrange: full 6-form default deps, narrowed 2-form HostOnly declaration + NarrowedHostOnlyPort, and two faulty consumer ports (AcceptEverythingWithoutDecode and WrongDispositionOnDecodeFailure).
/// Act: execute run_operator_escalation_consumer_contract across all four configurations.
/// Assert: full declaration verifies all 6 accepted forms, 0 refused forms, 12 accepted samples, >0 boundary cases, and 12 malformed cases; narrowed declaration verifies 2 accepted forms and 4 refused forms; permissive port fails with UnexpectedCallAcceptance; and misclassified port fails with UnexpectedErrorDisposition.
#[test]
fn consumer_contract_runner_verifies_accepted_forms_bounds_refusals_and_malformed_encodings() {
    // Arrange
    let runner_fn: OperatorEscalationConsumerContractFn = run_operator_escalation_consumer_contract;
    let payload = build_operator_escalation_consumer_contract_payload(
        OperatorEscalationConsumerContractPayloadOverrides,
    );
    let full_deps =
        build_operator_escalation_call_deps(OperatorEscalationCallDepsOverrides::default());
    let full_params = build_operator_escalation_contract_runner_params(
        OperatorEscalationContractRunnerParamsOverrides {
            sample_count_per_form: Some(2),
            ..OperatorEscalationContractRunnerParamsOverrides::default()
        },
    );
    let host_only_forms = BTreeSet::from([
        OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
        OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert,
    ]);
    let narrow_declaration = build_operator_escalation_member_declaration(
        OperatorEscalationMemberDeclarationParamsOverrides {
            accepted_incident_alert_forms: Some(host_only_forms.clone()),
            ..OperatorEscalationMemberDeclarationParamsOverrides::default()
        },
    );
    let narrow_handle: OperatorEscalationPortHandle = Arc::new(NarrowedHostOnlyPort);
    let narrow_deps = build_operator_escalation_call_deps(OperatorEscalationCallDepsOverrides {
        members: Some(BTreeMap::from([(
            OperatorEscalationIdentifier::Ipc,
            narrow_handle,
        )])),
    });
    let narrow_params = build_operator_escalation_contract_runner_params(
        OperatorEscalationContractRunnerParamsOverrides {
            declaration: Some(narrow_declaration),
            sample_count_per_form: Some(2),
            ..OperatorEscalationContractRunnerParamsOverrides::default()
        },
    );
    let permissive_handle: OperatorEscalationPortHandle = Arc::new(FaultyPort {
        mode: FaultyPortMode::AcceptEverythingWithoutDecode,
    });
    let permissive_deps =
        build_operator_escalation_call_deps(OperatorEscalationCallDepsOverrides {
            members: Some(BTreeMap::from([(
                OperatorEscalationIdentifier::Ipc,
                permissive_handle,
            )])),
        });
    let wrong_disp_handle: OperatorEscalationPortHandle = Arc::new(FaultyPort {
        mode: FaultyPortMode::WrongDispositionOnDecodeFailure,
    });
    let wrong_disp_deps =
        build_operator_escalation_call_deps(OperatorEscalationCallDepsOverrides {
            members: Some(BTreeMap::from([(
                OperatorEscalationIdentifier::Ipc,
                wrong_disp_handle,
            )])),
        });

    // Act
    let full_summary = poll_ready_future(runner_fn(&full_deps, full_params.clone(), payload))
        .expect("full consumer contract succeeds");
    let narrow_summary = poll_ready_future(runner_fn(&narrow_deps, narrow_params, payload))
        .expect("narrowed consumer contract succeeds");
    let permissive_err =
        poll_ready_future(runner_fn(&permissive_deps, full_params.clone(), payload))
            .expect_err("permissive port must fail consumer contract");
    let wrong_disp_err = poll_ready_future(runner_fn(&wrong_disp_deps, full_params, payload))
        .expect_err("wrong-disposition port must fail consumer contract");

    // Assert
    assert_eq!(
        full_summary.verified_accepted_forms,
        BTreeSet::from(OperatorEscalationAlertFormDescriptor::ALL)
    );
    assert!(full_summary.verified_refused_forms.is_empty());
    assert_eq!(full_summary.accepted_samples_verified, 12);
    assert!(full_summary.boundary_cases_verified > 0);
    assert_eq!(full_summary.malformed_cases_verified, 12);
    assert_eq!(narrow_summary.verified_accepted_forms, host_only_forms);
    assert_eq!(narrow_summary.verified_refused_forms.len(), 4);
    assert_eq!(
        permissive_err,
        OperatorEscalationContractError::UnexpectedCallAcceptance {
            alert_form: OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            case_kind: ContractCaseKind::OutOfBoundsSecretLength,
        }
    );
    assert_eq!(
        wrong_disp_err,
        OperatorEscalationContractError::UnexpectedErrorDisposition {
            alert_form: OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            expected_disposition: OperatorEscalationDisposition::ValueRefusal,
            actual_disposition: OperatorEscalationDisposition::PreEffectFailure,
        }
    );
} // consumer_contract_runner_verifies_accepted_forms_bounds_refusals_and_malformed_encodings
