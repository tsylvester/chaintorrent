//! Unit tests covering pre-store member selection, start-timestamp validation, stage composition refusal, and retry-alert slot-form refusal for [`super::reconcile_operator_escalation`].

use std::collections::BTreeSet;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, build_stage_idempotency_key,
};

use crate::acceptance::{
    EscalationFinalityOrderContext, EscalationStageRepetitionPolicy,
    EscalationUpstreamDescriptorBindingsOverrides, OperatorEscalationCompositionRefusal,
    build_escalation_upstream_descriptor_bindings,
};
use crate::declaration::{
    DegradedDependencyKind, EscalationCrashRepetition, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationIdentifier, OperatorEscalationInputSlot, OperatorEscalationMemberDeclaration,
    OperatorEscalationTypedDeclarationParams, OperatorRecoveryAction,
    build_raw_operator_escalation_alert_product,
};
use crate::error::{
    OperatorEscalationError, OperatorEscalationErrorParams, OperatorEscalationTypedFailure,
};

use super::interface::{
    EscalationDescriptorConflictField, OperatorEscalationReconcileErrorReturn,
    OperatorEscalationReconcileProtocolError, OperatorEscalationReconcileRequest,
};
use super::interface_outcomes::SubstituteStoreAndDeps;
use super::mock::{
    EscalationReconcileExecutionContextOverrides, OperatorEscalationReconcileParamsOverrides,
    OperatorEscalationReconcilePayloadOverrides, SingleEscalationReconcileRequestOverrides,
    build_escalation_reconcile_execution_context, build_operator_escalation_reconcile_deps,
    build_operator_escalation_reconcile_params, build_operator_escalation_reconcile_payload,
    build_single_escalation_reconcile_request,
};
use super::reconcile_operator_escalation;
use super::test_harness::{ScriptedEscalationPort, poll_ready_future};
use super::test_seed::{make_deps, new_substitute_and_deps};

/// Covers: XA-03@v3, XA-04@v4, BRANCH-RECONCILE-UNSELECTED-ESCALATION-MEMBER@v3
/// Contract: reconcile_operator_escalation refuses dispatch when escalation_members lacks escalation_identifier, returning whole-equal PreEffectFailure UnselectedIdentifier with explicit degraded_dependency and recovery_action.
/// Arrange: deps with empty escalation_members, explicit LocalIpcChannel and RunGuidedRepair params, and a SingleKey payload.
/// Act: invoke reconcile_operator_escalation and poll the returned ready future.
/// Assert: returns Err(OperatorEscalation(UnselectedIdentifier)).
#[test]
fn unselected_escalation_member_refuses_ahead_of_store_and_port_io() {
    // Arrange
    let deps = build_operator_escalation_reconcile_deps(Default::default());
    let params =
        build_operator_escalation_reconcile_params(OperatorEscalationReconcileParamsOverrides {
            degraded_dependency: Some(DegradedDependencyKind::LocalIpcChannel),
            recovery_action: Some(OperatorRecoveryAction::RunGuidedRepair),
            ..Default::default()
        });
    let payload = build_operator_escalation_reconcile_payload(Default::default());
    let expected_error = OperatorEscalationError::new(OperatorEscalationErrorParams {
        failure: OperatorEscalationTypedFailure::UnselectedIdentifier {
            identifier: OperatorEscalationIdentifier::Ipc,
        },
        degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
        recovery_action: OperatorRecoveryAction::RunGuidedRepair,
        idempotency_key: Some(payload.execution_context.run_key),
        escalated_capability: None,
    });

    // Act
    let result = poll_ready_future(reconcile_operator_escalation(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(OperatorEscalationReconcileErrorReturn::OperatorEscalation(
            Box::new(expected_error)
        ))
    );
} // unselected_escalation_member_refuses_ahead_of_store_and_port_io

/// Covers: XA-03@v3, XA-04@v4, BRANCH-RECONCILE-ZERO-START-TIMESTAMP@v3
/// Contract: reconcile_operator_escalation rejects zero reconcile_started_at_unix_millis ahead of acceptance or store I/O with Protocol(ZeroStartTimestamp).
/// Arrange: wired escalation member, zero reconcile_started_at_unix_millis in execution_context, and scripted escalation port.
/// Act: invoke reconcile_operator_escalation and poll the returned ready future.
/// Assert: returns Err(Protocol(ZeroStartTimestamp)) and port call count is 0.
#[test]
fn zero_start_timestamp_refuses_ahead_of_acceptance_and_store_io() {
    // Arrange
    let SubstituteStoreAndDeps {
        substitute: _sub,
        store_deps,
    } = new_substitute_and_deps(1_700_000_000_000);
    let port = Arc::new(ScriptedEscalationPort::new(Vec::new()));
    let deps = make_deps(store_deps, port.handle(), None);
    let params = build_operator_escalation_reconcile_params(Default::default());
    let payload =
        build_operator_escalation_reconcile_payload(OperatorEscalationReconcilePayloadOverrides {
            execution_context: Some(build_escalation_reconcile_execution_context(
                EscalationReconcileExecutionContextOverrides {
                    reconcile_started_at_unix_millis: Some(0_u64),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });

    // Act
    let result = poll_ready_future(reconcile_operator_escalation(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(OperatorEscalationReconcileErrorReturn::Protocol(
            OperatorEscalationReconcileProtocolError::ZeroStartTimestamp
        ))
    );
    assert_eq!(port.reconcile_call_count(), 0);
} // zero_start_timestamp_refuses_ahead_of_acceptance_and_store_io

/// Covers: XA-03@v3, XA-04@v4, BRANCH-RECONCILE-STAGE-COMPOSITION-REFUSAL@v3
/// Contract: reconcile_operator_escalation fails closed on conflicting SingleKey KeyScope bindings and on baseline accept_operator_escalation refusals (ResumableOrderingViolation and UnadmittedCrashRepetition) ahead of store I/O.
/// Arrange: (1) SingleKey StageExecution key paired with upstream_descriptors key_scope_kind=Some(SagaCompensation), (2) ConcurrentOrLaterRefusalPresent ordering context, and (3) MayRepeatAfterCrash member under KeyDeduplicatedOnly policy.
/// Act: invoke reconcile_operator_escalation on each of the three invalid stage configurations.
/// Assert: returns ConflictingUpstreamDescriptors(KeyScope), Composition(ResumableOrderingViolation), and Composition(UnadmittedCrashRepetition { identifier: Ipc }) respectively with zero port calls.
#[test]
fn stage_composition_refusal_rejects_key_scope_conflict_and_acceptance_violations() {
    // Arrange
    let SubstituteStoreAndDeps {
        substitute: _sub,
        store_deps,
    } = new_substitute_and_deps(1_700_000_000_000);
    let port = Arc::new(ScriptedEscalationPort::new(Vec::new()));
    let deps_canonical = make_deps(store_deps.clone(), port.handle(), None);

    let key_conflict_payload =
        build_operator_escalation_reconcile_payload(OperatorEscalationReconcilePayloadOverrides {
            upstream_descriptors: Some(Some(build_escalation_upstream_descriptor_bindings(
                EscalationUpstreamDescriptorBindingsOverrides {
                    key_scope_kind: Some(Some(IdempotencyScopeKind::SagaCompensation)),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        });
    let ordering_params =
        build_operator_escalation_reconcile_params(OperatorEscalationReconcileParamsOverrides {
            finality_order_context: Some(
                EscalationFinalityOrderContext::ConcurrentOrLaterRefusalPresent,
            ),
            ..Default::default()
        });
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
    let deps_repeating = make_deps(store_deps, port.handle(), Some(repeating_decl));

    // Act
    let conflict_res = poll_ready_future(reconcile_operator_escalation(
        &deps_canonical,
        build_operator_escalation_reconcile_params(Default::default()),
        key_conflict_payload,
    ));
    let ordering_res = poll_ready_future(reconcile_operator_escalation(
        &deps_canonical,
        ordering_params,
        build_operator_escalation_reconcile_payload(Default::default()),
    ));
    let rep_res = poll_ready_future(reconcile_operator_escalation(
        &deps_repeating,
        build_operator_escalation_reconcile_params(OperatorEscalationReconcileParamsOverrides {
            repetition_policy: Some(EscalationStageRepetitionPolicy::KeyDeduplicatedOnly),
            ..Default::default()
        }),
        build_operator_escalation_reconcile_payload(Default::default()),
    ));

    // Assert
    assert_eq!(
        conflict_res,
        Err(OperatorEscalationReconcileErrorReturn::Protocol(
            OperatorEscalationReconcileProtocolError::ConflictingUpstreamDescriptors {
                field_name: EscalationDescriptorConflictField::KeyScope,
            }
        ))
    );
    assert_eq!(
        ordering_res,
        Err(OperatorEscalationReconcileErrorReturn::Composition(
            OperatorEscalationCompositionRefusal::ResumableOrderingViolation
        ))
    );
    assert_eq!(
        rep_res,
        Err(OperatorEscalationReconcileErrorReturn::Composition(
            OperatorEscalationCompositionRefusal::UnadmittedCrashRepetition {
                identifier: OperatorEscalationIdentifier::Ipc,
            }
        ))
    );
    assert_eq!(port.reconcile_call_count(), 0);
} // stage_composition_refusal_rejects_key_scope_conflict_and_acceptance_violations

/// Covers: XA-03@v3, XA-04@v4, BRANCH-RECONCILE-RETRY-ALERT-SLOT-FORM-REFUSAL@v3
/// Contract: reconcile_operator_escalation refuses a plan-disagreeing retry_alert form descriptor before decoding bytes or touching the store, returning ValueRefusal ReceiptFormRefusal.
/// Arrange: HostProcessUnresolvableLease plan paired with a HostProcessCompensationAlert retry_alert on SingleKey.
/// Act: invoke reconcile_operator_escalation.
/// Assert: returns Err(OperatorEscalation(ReceiptFormRefusal { IncidentAlert, HostProcessCompensationAlert, Some(Ipc) })) with zero port calls.
#[test]
fn retry_alert_slot_form_refusal_rejects_plan_mismatched_alert_before_decode() {
    // Arrange
    let SubstituteStoreAndDeps {
        substitute: _sub,
        store_deps,
    } = new_substitute_and_deps(1_700_000_000_000);
    let port = Arc::new(ScriptedEscalationPort::new(Vec::new()));
    let deps = make_deps(store_deps, port.handle(), None);
    let params = build_operator_escalation_reconcile_params(Default::default());
    let wrong_alert = build_raw_operator_escalation_alert_product(
        OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert,
        vec![0xFF_u8],
    );
    let stage_key = build_stage_idempotency_key(Default::default());
    let payload =
        build_operator_escalation_reconcile_payload(OperatorEscalationReconcilePayloadOverrides {
            request: Some(OperatorEscalationReconcileRequest::SingleKey(
                build_single_escalation_reconcile_request(
                    SingleEscalationReconcileRequestOverrides {
                        stage_key: Some(stage_key),
                        retry_alert: Some(Some(wrong_alert)),
                        ..Default::default()
                    },
                ),
            )),
            ..Default::default()
        });
    let expected = OperatorEscalationError::new(OperatorEscalationErrorParams {
        failure: OperatorEscalationTypedFailure::ReceiptFormRefusal {
            expected_slot: OperatorEscalationInputSlot::IncidentAlert,
            received_form: OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert,
            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
        },
        degraded_dependency: params.degraded_dependency,
        recovery_action: params.recovery_action,
        idempotency_key: Some(stage_key),
        escalated_capability: None,
    });

    // Act
    let result = poll_ready_future(reconcile_operator_escalation(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(OperatorEscalationReconcileErrorReturn::OperatorEscalation(
            Box::new(expected)
        ))
    );
    assert_eq!(port.reconcile_call_count(), 0);
} // retry_alert_slot_form_refusal_rejects_plan_mismatched_alert_before_decode
