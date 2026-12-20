//! Unit tests proving [`super::call_operator_escalation`] unselected-identifier and `Fresh` branch contracts, deterministic [`super::OperatorEscalationCallParams`] closed-set ordering, and secret-free workspace instrumentation.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};

use crate::declaration::{
    DegradedDependencyKind, EscalatedCapabilityKind, EscalationProtocolProfile,
    EscalationRecordDisposition, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationAlertProductConstructorParamsOverrides, OperatorEscalationDeclarationError,
    OperatorEscalationIdentifier, OperatorEscalationIncidentKind, OperatorEscalationInputSlot,
    OperatorEscalationPlanParamsOverrides, OperatorEscalationReceiptFormDescriptor,
    OperatorEscalationReceiptProductConstructorParamsOverrides,
    OperatorEscalationReceiptViewOverrides, OperatorRecoveryAction,
    build_operator_escalation_alert_product, build_operator_escalation_plan_params,
    build_operator_escalation_receipt_product, build_operator_escalation_receipt_view,
};
use crate::error::{
    OperatorEscalationDisposition, OperatorEscalationError, OperatorEscalationErrorParamsOverrides,
    OperatorEscalationTypedFailure, build_operator_escalation_error_params,
};
use crate::port::{
    EscalateIncidentParams, EscalateIncidentPayload, OperatorEscalationInputOverrides,
    OperatorEscalationInvocationEnvelope, OperatorEscalationOutputOverrides,
    build_operator_escalation_input, build_operator_escalation_output,
};

use super::test_harness::{SingleResponsePort, poll_future_with_telemetry};
use super::{
    OperatorEscalationCallDepsOverrides, OperatorEscalationCallParams,
    OperatorEscalationCallParamsOverrides, OperatorEscalationCallPayloadOverrides,
    OperatorEscalationMemberMap, build_operator_escalation_call_deps,
    build_operator_escalation_call_params, build_operator_escalation_call_payload,
    call_operator_escalation,
};

/// Covers: XA-04@v2, RO-05, BRANCH-CLOSED-SET-ORDER
/// Contract: OperatorEscalationCallParams orders deterministically by identifier, expected_incident_kind, and expected_protocol_profile matching BTreeSet iteration order.
/// Arrange: six OperatorEscalationCallParams instances across all (OperatorEscalationIncidentKind, EscalationProtocolProfile) pairs inserted in reverse order into a BTreeSet.
/// Act: collect the BTreeSet into a Vec and compare adjacent pairs under Ord.
/// Assert: collected order matches (UnresolvableLease, HostOnly..ChainPq) followed by (CompensationFailure, HostOnly..ChainPq), and every adjacent pair is strictly ascending.
#[test]
fn call_params_ord_orders_by_identifier_then_incident_kind_then_protocol_profile() {
    // Arrange
    let expected = [
        (
            OperatorEscalationIncidentKind::UnresolvableLease,
            EscalationProtocolProfile::HostOnly,
        ),
        (
            OperatorEscalationIncidentKind::UnresolvableLease,
            EscalationProtocolProfile::BaseEvm,
        ),
        (
            OperatorEscalationIncidentKind::UnresolvableLease,
            EscalationProtocolProfile::ChainPq,
        ),
        (
            OperatorEscalationIncidentKind::CompensationFailure,
            EscalationProtocolProfile::HostOnly,
        ),
        (
            OperatorEscalationIncidentKind::CompensationFailure,
            EscalationProtocolProfile::BaseEvm,
        ),
        (
            OperatorEscalationIncidentKind::CompensationFailure,
            EscalationProtocolProfile::ChainPq,
        ),
    ]
    .map(|(incident_kind, protocol_profile)| {
        build_operator_escalation_call_params(OperatorEscalationCallParamsOverrides {
            identifier: Some(OperatorEscalationIdentifier::Ipc),
            plan_params: Some(build_operator_escalation_plan_params(
                OperatorEscalationPlanParamsOverrides {
                    expected_incident_kind: Some(incident_kind),
                    expected_protocol_profile: Some(protocol_profile),
                },
            )),
        })
    });

    // Act
    let mut reversed_set = BTreeSet::new();
    for item in expected.iter().rev().copied() {
        let _ = reversed_set.insert(item);
    }
    let collected: Vec<OperatorEscalationCallParams> = reversed_set.into_iter().collect();

    // Assert
    assert_eq!(collected, expected);
    assert!(collected.windows(2).all(|pair| pair[0] < pair[1]));
} // call_params_ord_orders_by_identifier_then_incident_kind_then_protocol_profile

/// Covers: XA-04@v2, RO-05, BRANCH-CALL-UNSELECTED-IDENTIFIER
/// Contract: when deps.members has no entry for params.identifier, call_operator_escalation refuses dispatch with PreEffectFailure and UnselectedIdentifier before inspecting payload.envelope and emits canonical telemetry spellings.
/// Arrange: empty OperatorEscalationCallDeps, default (Ipc, UnresolvableLease/HostOnly) call params, a Fresh payload carrying a plan-disagreeing HostProcessCompensationAlert product, and a telemetry-capture subscriber.
/// Act: invoke call_operator_escalation inside the telemetry-capture subscriber.
/// Assert: returns Err equal to the whole expected UnselectedIdentifier OperatorEscalationError (with member_identifier == None), and captured span and event fields carry elapsed duration_us, canonical snake-case spellings, and hex identity digests with zero Debug variant text.
#[test]
fn call_operator_escalation_refuses_unselected_identifier_before_inspecting_envelope() {
    // Arrange
    let deps = build_operator_escalation_call_deps(OperatorEscalationCallDepsOverrides {
        members: Some(OperatorEscalationMemberMap::new()),
    });
    let params =
        build_operator_escalation_call_params(OperatorEscalationCallParamsOverrides::default());
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        correlation_id: Some([0xAB_u8; 32]),
        stage_identity_digest: Some([0xCD_u8; 64]),
        issued_at_unix_millis: None,
    });
    let mismatched_alert = build_operator_escalation_alert_product(
        OperatorEscalationAlertProductConstructorParamsOverrides {
            form_descriptor: Some(
                OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert,
            ),
            view: None,
        },
    );
    let payload = build_operator_escalation_call_payload(OperatorEscalationCallPayloadOverrides {
        idempotency_key: Some(key),
        envelope: Some(OperatorEscalationInvocationEnvelope::Fresh(
            build_operator_escalation_input(OperatorEscalationInputOverrides {
                incident_alert: Some(mismatched_alert),
            }),
        )),
    });
    let expected_error = OperatorEscalationError::new(build_operator_escalation_error_params(
        OperatorEscalationErrorParamsOverrides {
            failure: Some(OperatorEscalationTypedFailure::UnselectedIdentifier {
                identifier: OperatorEscalationIdentifier::Ipc,
            }),
            degraded_dependency: Some(DegradedDependencyKind::LocalIpcChannel),
            recovery_action: Some(OperatorRecoveryAction::RunGuidedRepair),
            idempotency_key: Some(Some(key)),
            escalated_capability: Some(None),
        },
    ));
    // Act
    let (result, captured) =
        poll_future_with_telemetry(call_operator_escalation(&deps, params, payload));

    // Assert
    assert_eq!(result, Err(expected_error));
    assert_eq!(
        captured.span_fields.get("run_key").map(String::as_str),
        Some("ab".repeat(32).as_str())
    );
    assert_eq!(
        captured
            .span_fields
            .get("stage_identity_digest")
            .map(String::as_str),
        Some("cd".repeat(64).as_str())
    );
    assert_eq!(
        captured
            .span_fields
            .get("idempotency_scope")
            .map(String::as_str),
        Some("stage_execution")
    );
    assert_eq!(
        captured
            .span_fields
            .get("member_identifier")
            .map(String::as_str),
        Some("operator_escalation_ipc")
    );
    assert_eq!(
        captured.event_fields.get("disposition").map(String::as_str),
        Some("pre_effect_failure")
    );
    assert_eq!(
        captured
            .event_fields
            .get("refusal_kind")
            .map(String::as_str),
        Some("unselected_identifier")
    );
    assert_eq!(
        captured
            .event_fields
            .get("degraded_dependency")
            .map(String::as_str),
        Some("local_ipc_channel")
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
            .get("recovery_action")
            .map(String::as_str),
        Some("run_guided_repair")
    );
} // call_operator_escalation_refuses_unselected_identifier_before_inspecting_envelope

/// Covers: XA-04@v2, RO-05, BRANCH-CALL-FRESH-UNACCEPTED-ALERT-FORM
/// Contract: on Fresh(input) whose alert form disagrees with params.plan_params, call_operator_escalation fails closed with ValueRefusal and ReceiptFormRefusal ahead of port invocation.
/// Arrange: SingleResponsePort registered under Ipc, plan_params expecting BaseEvm UnresolvableLease, and a Fresh payload carrying ChainPqProtocolUnresolvableLease.
/// Act: invoke call_operator_escalation inside the telemetry-capture subscriber.
/// Assert: port call_count equals 0, outcome equals the whole expected ReceiptFormRefusal OperatorEscalationError, and captured event fields carry parseable duration_us, "value_refusal", "receipt_form_refusal", and "alert_chain_pq_protocol_unresolvable_lease".
#[test]
fn call_operator_escalation_refuses_plan_disagreeing_fresh_alert_form_before_port_invocation() {
    // Arrange
    let port = Arc::new(SingleResponsePort::new(Ok(
        build_operator_escalation_output(OperatorEscalationOutputOverrides::default()),
    )));
    let port_handle = port.port_handle();
    let deps = build_operator_escalation_call_deps(OperatorEscalationCallDepsOverrides {
        members: Some(BTreeMap::from([(
            OperatorEscalationIdentifier::Ipc,
            port_handle,
        )])),
    });
    let params = build_operator_escalation_call_params(OperatorEscalationCallParamsOverrides {
        identifier: Some(OperatorEscalationIdentifier::Ipc),
        plan_params: Some(build_operator_escalation_plan_params(
            OperatorEscalationPlanParamsOverrides {
                expected_incident_kind: Some(OperatorEscalationIncidentKind::UnresolvableLease),
                expected_protocol_profile: Some(EscalationProtocolProfile::BaseEvm),
            },
        )),
    });
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let wrong_profile_alert = build_operator_escalation_alert_product(
        OperatorEscalationAlertProductConstructorParamsOverrides {
            form_descriptor: Some(
                OperatorEscalationAlertFormDescriptor::ChainPqProtocolUnresolvableLease,
            ),
            view: None,
        },
    );
    let payload = build_operator_escalation_call_payload(OperatorEscalationCallPayloadOverrides {
        idempotency_key: Some(key),
        envelope: Some(OperatorEscalationInvocationEnvelope::Fresh(
            build_operator_escalation_input(OperatorEscalationInputOverrides {
                incident_alert: Some(wrong_profile_alert),
            }),
        )),
    });
    let expected_error = OperatorEscalationError::new(build_operator_escalation_error_params(
        OperatorEscalationErrorParamsOverrides {
            failure: Some(OperatorEscalationTypedFailure::ReceiptFormRefusal {
                expected_slot: OperatorEscalationInputSlot::IncidentAlert,
                received_form:
                    OperatorEscalationAlertFormDescriptor::ChainPqProtocolUnresolvableLease,
                member_identifier: Some(OperatorEscalationIdentifier::Ipc),
            }),
            degraded_dependency: Some(DegradedDependencyKind::LocalIpcChannel),
            recovery_action: Some(OperatorRecoveryAction::RunGuidedRepair),
            idempotency_key: Some(Some(key)),
            escalated_capability: Some(None),
        },
    ));
    // Act
    let (result, captured) =
        poll_future_with_telemetry(call_operator_escalation(&deps, params, payload));

    // Assert
    assert_eq!(port.call_count(), 0);
    assert_eq!(result, Err(expected_error));
    assert_eq!(
        captured.event_fields.get("disposition").map(String::as_str),
        Some("value_refusal")
    );
    assert_eq!(
        captured
            .event_fields
            .get("refusal_kind")
            .map(String::as_str),
        Some("receipt_form_refusal")
    );
    assert!(
        captured
            .event_fields
            .get("duration_us")
            .and_then(|value| value.parse::<u64>().ok())
            .is_some()
    );
    assert_eq!(
        captured.event_fields.get("alert_form").map(String::as_str),
        Some("alert_chain_pq_protocol_unresolvable_lease")
    );
} // call_operator_escalation_refuses_plan_disagreeing_fresh_alert_form_before_port_invocation

/// Covers: XA-04@v2, RO-05, BRANCH-CALL-FRESH-PORT-ERROR
/// Contract: when Fresh(input) passes pre-dispatch acceptance and member.escalate_incident returns Err(error), call_operator_escalation surfaces the member's OperatorEscalationError and opaque MemberSource intact across all four dispositions.
/// Arrange: table of all four OperatorEscalationDisposition::ALL variants wrapping AttemptCountOutOfBounds inside MemberSource on a SingleResponsePort under matching HostOnly UnresolvableLease plan_params.
/// Act: invoke call_operator_escalation for each disposition row.
/// Assert: port call_count equals 1, returned error equals the whole expected OperatorEscalationError, downcast_member_source_ref recovers the exact OperatorEscalationDeclarationError, and telemetry records parseable duration_us and each canonical disposition spelling.
#[test]
fn call_operator_escalation_surfaces_fresh_port_errors_and_opaque_member_sources_intact() {
    // Arrange
    let inner_member_error = OperatorEscalationDeclarationError::AttemptCountOutOfBounds {
        attempt_count: 0,
        min_attempts: 1,
        max_attempts: 65_535,
    };

    for disposition in OperatorEscalationDisposition::ALL {
        let key =
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
        let port_error = OperatorEscalationError::new(build_operator_escalation_error_params(
            OperatorEscalationErrorParamsOverrides {
                failure: Some(OperatorEscalationTypedFailure::MemberSource {
                    disposition,
                    source: Box::new(inner_member_error.clone()),
                    member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                }),
                degraded_dependency: Some(DegradedDependencyKind::LocalIpcChannel),
                recovery_action: Some(OperatorRecoveryAction::InspectStoreRootPermissions),
                idempotency_key: Some(Some(key)),
                escalated_capability: Some(Some(EscalatedCapabilityKind::FilesystemCommit)),
            },
        ));
        let expected_error = OperatorEscalationError::new(build_operator_escalation_error_params(
            OperatorEscalationErrorParamsOverrides {
                failure: Some(OperatorEscalationTypedFailure::MemberSource {
                    disposition,
                    source: Box::new(OperatorEscalationDeclarationError::EmptyAcceptedAlertForms),
                    member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                }),
                degraded_dependency: Some(DegradedDependencyKind::LocalIpcChannel),
                recovery_action: Some(OperatorRecoveryAction::InspectStoreRootPermissions),
                idempotency_key: Some(Some(key)),
                escalated_capability: Some(Some(EscalatedCapabilityKind::FilesystemCommit)),
            },
        ));
        let port = Arc::new(SingleResponsePort::new(Err(port_error)));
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
                envelope: None,
            });
        // Act
        let (call_outcome, captured) =
            poll_future_with_telemetry(call_operator_escalation(&deps, params, payload));
        let actual_err = call_outcome.expect_err("port error must propagate");

        // Assert
        assert_eq!(port.call_count(), 1, "case {}", disposition.name());
        assert_eq!(actual_err, expected_error, "case {}", disposition.name());
        assert_eq!(
            actual_err.downcast_member_source_ref::<OperatorEscalationDeclarationError>(),
            Some(&inner_member_error),
            "case {}",
            disposition.name()
        );
        assert!(
            captured
                .event_fields
                .get("duration_us")
                .and_then(|value| value.parse::<u64>().ok())
                .is_some(),
            "case {}",
            disposition.name()
        );
        assert_eq!(
            captured.event_fields.get("disposition").map(String::as_str),
            Some(disposition.name()),
            "case {}",
            disposition.name()
        );
    }
} // call_operator_escalation_surfaces_fresh_port_errors_and_opaque_member_sources_intact

/// Covers: XA-04@v2, RO-05, BRANCH-CALL-FRESH-SUCCESS
/// Contract: when Fresh(input) passes pre-dispatch acceptance and member.escalate_incident returns Ok(output), call_operator_escalation forwards OperatorEscalationOutput unchanged and emits canonical alert and receipt form spellings.
/// Arrange: SingleResponsePort returning an EvmUnresolvableLeaseRecorded receipt under BaseEvm UnresolvableLease plan_params and a matching EvmProtocolUnresolvableLease Fresh input.
/// Act: invoke call_operator_escalation inside the telemetry-capture subscriber.
/// Assert: port receives exact EscalateIncidentParams and EscalateIncidentPayload, outcome equals Ok(expected_output), and captured event carries parseable duration_us and canonical alert_form and receipt_form spellings.
#[test]
fn call_operator_escalation_forwards_fresh_port_output_and_emits_completion_event() {
    // Arrange
    let plan_params =
        build_operator_escalation_plan_params(OperatorEscalationPlanParamsOverrides {
            expected_incident_kind: Some(OperatorEscalationIncidentKind::UnresolvableLease),
            expected_protocol_profile: Some(EscalationProtocolProfile::BaseEvm),
        });
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let alert = build_operator_escalation_alert_product(
        OperatorEscalationAlertProductConstructorParamsOverrides {
            form_descriptor: Some(
                OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
            ),
            view: None,
        },
    );
    let receipt = build_operator_escalation_receipt_product(
        OperatorEscalationReceiptProductConstructorParamsOverrides {
            form_descriptor: Some(
                OperatorEscalationReceiptFormDescriptor::EvmUnresolvableLeaseRecorded,
            ),
            view: Some(build_operator_escalation_receipt_view(
                OperatorEscalationReceiptViewOverrides {
                    idempotency_key: Some(key),
                    record_disposition: Some(EscalationRecordDisposition::NewlyRecorded),
                    ..OperatorEscalationReceiptViewOverrides::default()
                },
            )),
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
    let input = build_operator_escalation_input(OperatorEscalationInputOverrides {
        incident_alert: Some(alert),
    });
    let payload = build_operator_escalation_call_payload(OperatorEscalationCallPayloadOverrides {
        idempotency_key: Some(key),
        envelope: Some(OperatorEscalationInvocationEnvelope::Fresh(input.clone())),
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
                idempotency_key: key,
                envelope: OperatorEscalationInvocationEnvelope::Fresh(input),
            }
        ))
    );
    assert_eq!(
        captured.event_fields.get("alert_form").map(String::as_str),
        Some("alert_evm_protocol_unresolvable_lease")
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
        Some("receipt_evm_unresolvable_lease_recorded")
    );
} // call_operator_escalation_forwards_fresh_port_output_and_emits_completion_event
