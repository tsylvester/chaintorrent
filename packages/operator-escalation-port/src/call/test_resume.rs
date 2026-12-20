//! Unit tests proving `ResumeByKey` branches of [`super::call_operator_escalation`] and owned `test-support` builders and function mocks.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, ObservedServiceSettlementConstructorParamsOverrides,
    ObservedSettlementFactKind, ObservedSettlementOutcomeConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_observed_service_settlement,
    build_observed_settlement_outcome, build_stage_idempotency_key,
};

use crate::declaration::{
    DegradedDependencyKind, EscalatedCapabilityKind, EscalationProtocolProfile,
    OperatorEscalationDeclarationError, OperatorEscalationIdentifier,
    OperatorEscalationIncidentKind, OperatorEscalationInnerDependencyKind,
    OperatorEscalationPlanParams, OperatorEscalationPlanParamsOverrides,
    OperatorEscalationReceiptFormDescriptor,
    OperatorEscalationReceiptProductConstructorParamsOverrides, OperatorRecoveryAction,
    build_operator_escalation_plan_params, build_operator_escalation_receipt_product,
};
use crate::error::{
    OperatorEscalationDisposition, OperatorEscalationError, OperatorEscalationErrorParamsOverrides,
    OperatorEscalationReplayDisposition, OperatorEscalationTypedFailure,
    build_operator_escalation_error_params,
};
use crate::port::{
    EscalateIncidentParams, EscalateIncidentPayload, OperatorEscalationInvocationEnvelope,
    OperatorEscalationOutputOverrides, build_operator_escalation_output,
};

use super::test_harness::{SingleResponsePort, poll_future_with_telemetry, poll_ready_future};
use super::{
    OperatorEscalationCallDepsOverrides, OperatorEscalationCallFn,
    OperatorEscalationCallParamsOverrides, OperatorEscalationCallPayloadOverrides,
    OperatorEscalationConsumerContractFn, OperatorEscalationConsumerContractPayloadOverrides,
    OperatorEscalationContractRunnerParamsOverrides, OperatorEscalationProducerContractFn,
    OperatorEscalationProducerContractPayloadOverrides, ProducerContractEnvelopeCoverage,
    build_operator_escalation_call_deps, build_operator_escalation_call_params,
    build_operator_escalation_call_payload, build_operator_escalation_consumer_contract_payload,
    build_operator_escalation_contract_runner_params,
    build_operator_escalation_producer_contract_payload, call_operator_escalation,
    mock_call_operator_escalation, mock_run_operator_escalation_consumer_contract,
    mock_run_operator_escalation_producer_contract,
};

/// Covers: XA-04@v2, RO-05, BRANCH-CALL-RESUME-BY-KEY-PORT-ERROR
/// Contract: on ResumeByKey, call_operator_escalation delegates directly to the selected member and propagates LiveLeaseConflict, ReplayedFailure, and live MemberSource errors intact.
/// Arrange: three ResumeByKey cases returning LiveLeaseConflict, ReplayedFailure (with ObservedSettlementOutcome), and AmbiguousInFlightFailure MemberSource wrapping EmptyCompensationTrail.
/// Act: invoke call_operator_escalation under ResumeByKey for each case.
/// Assert: port receives ResumeByKey envelope, each returned error equals the whole expected outer OperatorEscalationError, and MemberSource downcasts to EmptyCompensationTrail.
#[test]
fn call_operator_escalation_surfaces_resume_by_key_port_errors_intact() {
    // Arrange
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let observed_outcome =
        build_observed_settlement_outcome(ObservedSettlementOutcomeConstructorParamsOverrides {
            observation: Some(build_observed_service_settlement(
                ObservedServiceSettlementConstructorParamsOverrides {
                    fact_kind: Some(ObservedSettlementFactKind::DeadlineElapsedUnfulfilled),
                    ..ObservedServiceSettlementConstructorParamsOverrides::default()
                },
            )),
            ..ObservedSettlementOutcomeConstructorParamsOverrides::default()
        });
    let cases = [
        (
            "live_lease_conflict",
            OperatorEscalationError::new(build_operator_escalation_error_params(
                OperatorEscalationErrorParamsOverrides {
                    failure: Some(OperatorEscalationTypedFailure::LiveLeaseConflict {
                        member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                    }),
                    degraded_dependency: Some(DegradedDependencyKind::DurableStore),
                    recovery_action: Some(OperatorRecoveryAction::RunGuidedRepair),
                    idempotency_key: Some(Some(key)),
                    escalated_capability: Some(None),
                },
            )),
            OperatorEscalationError::new(build_operator_escalation_error_params(
                OperatorEscalationErrorParamsOverrides {
                    failure: Some(OperatorEscalationTypedFailure::LiveLeaseConflict {
                        member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                    }),
                    degraded_dependency: Some(DegradedDependencyKind::DurableStore),
                    recovery_action: Some(OperatorRecoveryAction::RunGuidedRepair),
                    idempotency_key: Some(Some(key)),
                    escalated_capability: Some(None),
                },
            )),
            None,
        ),
        (
            "replayed_failure",
            OperatorEscalationError::new(build_operator_escalation_error_params(
                OperatorEscalationErrorParamsOverrides {
                    failure: Some(OperatorEscalationTypedFailure::ReplayedFailure {
                        disposition: OperatorEscalationReplayDisposition::SettledPostEffectFailure,
                        outcome: observed_outcome.clone(),
                        member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                    }),
                    degraded_dependency: Some(DegradedDependencyKind::DurableStore),
                    recovery_action: Some(OperatorRecoveryAction::InspectStoreRootPermissions),
                    idempotency_key: Some(Some(key)),
                    escalated_capability: Some(Some(EscalatedCapabilityKind::IdempotencyCustody)),
                },
            )),
            OperatorEscalationError::new(build_operator_escalation_error_params(
                OperatorEscalationErrorParamsOverrides {
                    failure: Some(OperatorEscalationTypedFailure::ReplayedFailure {
                        disposition: OperatorEscalationReplayDisposition::SettledPostEffectFailure,
                        outcome: observed_outcome,
                        member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                    }),
                    degraded_dependency: Some(DegradedDependencyKind::DurableStore),
                    recovery_action: Some(OperatorRecoveryAction::InspectStoreRootPermissions),
                    idempotency_key: Some(Some(key)),
                    escalated_capability: Some(Some(EscalatedCapabilityKind::IdempotencyCustody)),
                },
            )),
            None,
        ),
        (
            "member_source",
            OperatorEscalationError::new(build_operator_escalation_error_params(
                OperatorEscalationErrorParamsOverrides {
                    failure: Some(OperatorEscalationTypedFailure::MemberSource {
                        disposition: OperatorEscalationDisposition::AmbiguousInFlightFailure,
                        source: Box::new(
                            OperatorEscalationDeclarationError::EmptyCompensationTrail,
                        ),
                        member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                    }),
                    degraded_dependency: Some(DegradedDependencyKind::LocalIpcChannel),
                    recovery_action: Some(OperatorRecoveryAction::RunGuidedRepair),
                    idempotency_key: Some(Some(key)),
                    escalated_capability: Some(Some(EscalatedCapabilityKind::ServiceLifecycle)),
                },
            )),
            OperatorEscalationError::new(build_operator_escalation_error_params(
                OperatorEscalationErrorParamsOverrides {
                    failure: Some(OperatorEscalationTypedFailure::MemberSource {
                        disposition: OperatorEscalationDisposition::AmbiguousInFlightFailure,
                        source: Box::new(
                            OperatorEscalationDeclarationError::EmptyAcceptedAlertForms,
                        ),
                        member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                    }),
                    degraded_dependency: Some(DegradedDependencyKind::LocalIpcChannel),
                    recovery_action: Some(OperatorRecoveryAction::RunGuidedRepair),
                    idempotency_key: Some(Some(key)),
                    escalated_capability: Some(Some(EscalatedCapabilityKind::ServiceLifecycle)),
                },
            )),
            Some(OperatorEscalationDeclarationError::EmptyCompensationTrail),
        ),
    ];

    for (label, port_err, expected_err, expected_downcast) in cases {
        let port = Arc::new(SingleResponsePort::new(Err(port_err)));
        let port_handle = port.port_handle();
        let deps = build_operator_escalation_call_deps(OperatorEscalationCallDepsOverrides {
            members: Some(BTreeMap::from([(
                OperatorEscalationIdentifier::Ipc,
                port_handle,
            )])),
        });
        let params =
            build_operator_escalation_call_params(OperatorEscalationCallParamsOverrides::default());
        let payload =
            build_operator_escalation_call_payload(OperatorEscalationCallPayloadOverrides {
                idempotency_key: Some(key),
                envelope: Some(OperatorEscalationInvocationEnvelope::ResumeByKey),
            });

        // Act
        let actual_err = poll_ready_future(call_operator_escalation(&deps, params, payload))
            .expect_err("ResumeByKey error must propagate");
        let received = port.take_received();

        // Assert
        assert_eq!(
            received,
            Some((
                EscalateIncidentParams {
                    plan_params: params.plan_params,
                },
                EscalateIncidentPayload {
                    idempotency_key: key,
                    envelope: OperatorEscalationInvocationEnvelope::ResumeByKey,
                }
            )),
            "case {label}"
        );
        assert_eq!(actual_err, expected_err, "case {label}");
        assert_eq!(
            actual_err
                .downcast_member_source_ref::<OperatorEscalationDeclarationError>()
                .cloned(),
            expected_downcast,
            "case {label}"
        );
    }
} // call_operator_escalation_surfaces_resume_by_key_port_errors_intact

/// Covers: XA-04@v2, RO-05, BRANCH-CALL-RESUME-BY-KEY-SUCCESS
/// Contract: on ResumeByKey, call_operator_escalation dispatches key-only resumption directly to the selected member, emits the receipt_form completion event, and forwards Ok(output).
/// Arrange: SingleResponsePort returning a ChainPqCompensationAlertDispatched DeduplicatedReplay receipt under ChainPq CompensationFailure plan_params and a SagaCompensation idempotency key.
/// Act: invoke call_operator_escalation under ResumeByKey inside the telemetry-capture subscriber.
/// Assert: port receives ResumeByKey envelope, outcome equals Ok(expected_output), and captured event carries parseable duration_us and receipt_form == "receipt_chain_pq_compensation_alert_dispatched" with no alert_form field.
#[test]
fn call_operator_escalation_forwards_resume_by_key_output_and_emits_completion_event() {
    // Arrange
    let plan_params: OperatorEscalationPlanParams =
        build_operator_escalation_plan_params(OperatorEscalationPlanParamsOverrides {
            expected_incident_kind: Some(OperatorEscalationIncidentKind::CompensationFailure),
            expected_protocol_profile: Some(EscalationProtocolProfile::ChainPq),
        });
    let comp_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let receipt = build_operator_escalation_receipt_product(
        OperatorEscalationReceiptProductConstructorParamsOverrides {
            form_descriptor: Some(
                OperatorEscalationReceiptFormDescriptor::ChainPqCompensationAlertDispatched,
            ),
            view: None,
        },
    );
    let expected_output = build_operator_escalation_output(OperatorEscalationOutputOverrides {
        acknowledgement_receipt: Some(receipt),
    });
    let port = Arc::new(SingleResponsePort::new(Ok(expected_output.clone())));
    let port_handle = port.port_handle();
    let deps = build_operator_escalation_call_deps(OperatorEscalationCallDepsOverrides {
        members: Some(BTreeMap::from([(
            OperatorEscalationIdentifier::Ipc,
            port_handle,
        )])),
    });
    let params = build_operator_escalation_call_params(OperatorEscalationCallParamsOverrides {
        identifier: Some(OperatorEscalationIdentifier::Ipc),
        plan_params: Some(plan_params),
    });
    let payload = build_operator_escalation_call_payload(OperatorEscalationCallPayloadOverrides {
        idempotency_key: Some(comp_key),
        envelope: Some(OperatorEscalationInvocationEnvelope::ResumeByKey),
    });
    // Act
    let (actual, captured) =
        poll_future_with_telemetry(call_operator_escalation(&deps, params, payload));
    let received = port.take_received();

    // Assert
    assert_eq!(actual, Ok(expected_output));
    assert_eq!(
        received,
        Some((
            EscalateIncidentParams { plan_params },
            EscalateIncidentPayload {
                idempotency_key: comp_key,
                envelope: OperatorEscalationInvocationEnvelope::ResumeByKey,
            }
        ))
    );
    assert!(
        captured
            .event_fields
            .get("duration_us")
            .and_then(|value| value.parse::<u64>().ok())
            .is_some()
    );
    assert_eq!(
        captured
            .event_fields
            .get("receipt_form")
            .map(String::as_str),
        Some("receipt_chain_pq_compensation_alert_dispatched")
    );
    assert!(!captured.event_fields.contains_key("alert_form"));
} // call_operator_escalation_forwards_resume_by_key_output_and_emits_completion_event

/// Covers: XA-04@v2, RO-05, BRANCH-CALL-FRESH-SUCCESS
/// Contract: call builders construct valid composable defaults, honor explicit field overrides, and mock functions conform to OperatorEscalationCallFn, OperatorEscalationProducerContractFn, and OperatorEscalationConsumerContractFn.
/// Arrange: default built deps, params, and payload, overridden ChainPq CompensationFailure call params, overridden contract-runner params (sample_count_per_form == 4) and producer payload (SingleFreshPass), and function-pointer bindings for real and mock functions.
/// Act: invoke call_operator_escalation on built defaults and invoke mock_call_operator_escalation (on overridden params), mock_run_operator_escalation_producer_contract, and mock_run_operator_escalation_consumer_contract.
/// Assert: default runner declaration carries all OperatorEscalationInnerDependencyKind::ALL dependencies, built overrides equal 4 and SingleFreshPass, real default call emits HostUnresolvableLeaseRecorded, mock call emits ChainPqCompensationAlertDispatched, and mock contract runners return Ipc summaries.
#[test]
fn call_builders_and_function_mocks_produce_valid_defaults_and_honor_overrides() {
    // Arrange
    let real_fn: OperatorEscalationCallFn = call_operator_escalation;
    let mock_fn: OperatorEscalationCallFn = mock_call_operator_escalation;
    let mock_producer_fn: OperatorEscalationProducerContractFn =
        mock_run_operator_escalation_producer_contract;
    let mock_consumer_fn: OperatorEscalationConsumerContractFn =
        mock_run_operator_escalation_consumer_contract;
    let deps = build_operator_escalation_call_deps(OperatorEscalationCallDepsOverrides::default());
    let params =
        build_operator_escalation_call_params(OperatorEscalationCallParamsOverrides::default());
    let overridden_params =
        build_operator_escalation_call_params(OperatorEscalationCallParamsOverrides {
            identifier: None,
            plan_params: Some(build_operator_escalation_plan_params(
                OperatorEscalationPlanParamsOverrides {
                    expected_incident_kind: Some(
                        OperatorEscalationIncidentKind::CompensationFailure,
                    ),
                    expected_protocol_profile: Some(EscalationProtocolProfile::ChainPq),
                },
            )),
        });
    let payload =
        build_operator_escalation_call_payload(OperatorEscalationCallPayloadOverrides::default());
    let runner_params = build_operator_escalation_contract_runner_params(
        OperatorEscalationContractRunnerParamsOverrides {
            sample_count_per_form: Some(4),
            ..OperatorEscalationContractRunnerParamsOverrides::default()
        },
    );
    let producer_payload = build_operator_escalation_producer_contract_payload(
        OperatorEscalationProducerContractPayloadOverrides {
            envelope_coverage: Some(ProducerContractEnvelopeCoverage::SingleFreshPass),
        },
    );
    let consumer_payload = build_operator_escalation_consumer_contract_payload(
        OperatorEscalationConsumerContractPayloadOverrides,
    );

    // Act
    let real_output = poll_ready_future(real_fn(&deps, params, payload.clone()))
        .expect("default built call succeeds");
    let mock_output =
        poll_ready_future(mock_fn(&deps, overridden_params, payload)).expect("mock call succeeds");
    let mock_prod = poll_ready_future(mock_producer_fn(
        &deps,
        runner_params.clone(),
        producer_payload,
    ))
    .expect("mock producer contract succeeds");
    let mock_cons = poll_ready_future(mock_consumer_fn(
        &deps,
        runner_params.clone(),
        consumer_payload,
    ))
    .expect("mock consumer contract succeeds");

    // Assert
    assert_eq!(
        runner_params.declaration.declared_inner_dependencies(),
        &BTreeSet::from(OperatorEscalationInnerDependencyKind::ALL)
    );
    assert_eq!(runner_params.sample_count_per_form, 4);
    assert_eq!(
        producer_payload.envelope_coverage,
        ProducerContractEnvelopeCoverage::SingleFreshPass
    );
    assert_eq!(
        real_output.acknowledgement_receipt.form_descriptor(),
        OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded
    );
    assert_eq!(
        mock_output.acknowledgement_receipt.form_descriptor(),
        OperatorEscalationReceiptFormDescriptor::ChainPqCompensationAlertDispatched
    );
    assert_eq!(mock_prod.identifier, OperatorEscalationIdentifier::Ipc);
    assert_eq!(mock_cons.identifier, OperatorEscalationIdentifier::Ipc);
} // call_builders_and_function_mocks_produce_valid_defaults_and_honor_overrides
