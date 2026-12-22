//! Unit tests covering post-dispatch success, cancel safety, output-operation mismatch, opaque member errors, and pending-settlement retry-exhaustion telemetry in [`super::call_consumption_stage`].

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::arithmetic_side_effects
)]

use std::sync::atomic::Ordering;
use std::task::{Context, Poll, Waker};

use crate::declaration::{
    AuthorizeAttemptInputOverrides, ConsumptionDecryptSingleUseInputs, ConsumptionInputSlot,
    ConsumptionOperationKind, ConsumptionStageInput, ConsumptionStageOutput,
    ConsumptionStagePayloadOverrides, ConsumptionStagePlanParamsConstructorParamsOverrides,
    MAX_DECRYPT_PIECE_RANGE_COUNT, UnwrapAndDecryptGroupInputOverrides,
    build_authorize_attempt_input, build_consumption_stage_member_declaration,
    build_consumption_stage_payload, build_consumption_stage_plan_params,
    build_memory_only_single_use_decrypt_secret, build_unwrap_and_decrypt_group_input,
};
use crate::error::{
    ConsumptionFailedCapability, ConsumptionRecoveryAction, ConsumptionStageDisposition,
    ConsumptionStageError, ConsumptionStageMemberErrorParams, ConsumptionStageRefusalDetail,
    ConsumptionStageRefusalErrorParams, PendingSettlementCeilingReport,
    PendingSettlementCeilingReportParams,
};

use super::call_consumption_stage;
use super::mock::{ConsumptionStageCallParamsOverrides, build_consumption_stage_call_params};
use super::test_call_dispatch::canary_single_use_secret;
use super::test_support_port::{
    OpaqueMemberDiagnosticError, PortFaultMode, ReferenceConsumptionStagePort,
    capture_call_telemetry, make_deps_with_port, plan_aligned_attempt_context,
};

/// Covers: EC-03, EC-04, EC-05, EC-06, EC-07, EC-08, CR-01, CR-04, CR-07, CR-08, XA-06, XA-10, BRANCH-CALL-MEMBER-SUCCESS
/// Contract: call_consumption_stage polls the member future per poll inside consumption_stage_call without holding a span guard across await, supports cancel safety on drop, returns Ok(output) directly on matching arm, and emits duration_micros outcome telemetry.
/// Arrange: YieldOnceBeforeReady ReferenceConsumptionStagePort and valid AuthorizeAttempt call.
/// Act: first drop an in-flight Pending future to verify cancel safety, then poll a second call to Ready under telemetry capture.
/// Assert: dropped Pending future records dropped_pending=true, completed call returns Ok(AttemptAuthorization), and telemetry records consumption_stage_call span and ok outcome with duration_micros.
#[test]
fn call_member_success_supports_multi_poll_cancel_safety_and_telemetry() {
    // Arrange
    let port = ReferenceConsumptionStagePort::new_with_fault(
        build_consumption_stage_member_declaration(Default::default()),
        PortFaultMode::YieldOnceBeforeReady,
    );
    let dropped_pending = std::sync::Arc::clone(&port.dropped_pending);
    let deps = make_deps_with_port(port);
    let params = build_consumption_stage_call_params(ConsumptionStageCallParamsOverrides {
        plan_params: Some(build_consumption_stage_plan_params(
            ConsumptionStagePlanParamsConstructorParamsOverrides {
                operation: Some(ConsumptionOperationKind::AuthorizeAttempt),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let make_payload = || {
        build_consumption_stage_payload(ConsumptionStagePayloadOverrides {
            input: Some(ConsumptionStageInput::AuthorizeAttempt(
                build_authorize_attempt_input(AuthorizeAttemptInputOverrides {
                    attempt_contexts: Some(vec![plan_aligned_attempt_context()]),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        })
    };

    // Act — cancel safety check on Pending drop
    {
        let mut fut = call_consumption_stage(&deps, params.clone(), make_payload());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
    }
    let captured = capture_call_telemetry(&deps, params, make_payload());

    // Assert
    assert!(dropped_pending.load(Ordering::SeqCst));
    assert!(matches!(
        captured.value,
        Ok(ConsumptionStageOutput::AttemptAuthorization(_))
    ));
    assert!(
        captured
            .telemetry
            .spans
            .iter()
            .any(|s| s.name == "consumption_stage_call")
    );
    assert!(captured.telemetry.events.iter().any(|e| {
        e.fields.get("outcome").map(String::as_str) == Some("ok")
            && e.fields.contains_key("duration_micros")
    }));
} // call_member_success_supports_multi_poll_cancel_safety_and_telemetry

/// Covers: EC-03, CR-07, BRANCH-CALL-MEMBER-OUTPUT-OPERATION-MISMATCH
/// Contract: call_consumption_stage refuses wrong-operation member outputs fail-closed with FamilyDispatch + InspectMemberDiagnosticsAndEscalate, extracting any retained single-use inputs from mismatched IntervalZeroization outputs bounded to MAX_DECRYPT_PIECE_RANGE_COUNT.
/// Arrange: one port returning wrong operation output and one port returning IntervalZeroization::Continued carrying 1026 retained single-use inputs for an AuthorizeAttempt call.
/// Act: invoke call_consumption_stage against both faulty ports.
/// Assert: both return ValueRefusal + FamilyDispatch + InspectMemberDiagnosticsAndEscalate + ReceiptFormRefusal(AttemptContext), and the overflow case bounds recovery to 1024 and emits MAX_DECRYPT_PIECE_RANGE_COUNT.
#[test]
fn call_refuses_member_output_operation_mismatch_and_bounds_retained_single_use() {
    // Arrange
    let deps_wrong = make_deps_with_port(ReferenceConsumptionStagePort::new_with_fault(
        build_consumption_stage_member_declaration(Default::default()),
        PortFaultMode::ReturnWrongOperationOutput,
    ));
    let deps_overflow = make_deps_with_port(ReferenceConsumptionStagePort::new_with_fault(
        build_consumption_stage_member_declaration(Default::default()),
        PortFaultMode::ReturnWrongIntervalOutputWithOverflowSingleUse,
    ));
    let params = build_consumption_stage_call_params(ConsumptionStageCallParamsOverrides {
        plan_params: Some(build_consumption_stage_plan_params(
            ConsumptionStagePlanParamsConstructorParamsOverrides {
                operation: Some(ConsumptionOperationKind::AuthorizeAttempt),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let make_payload = || {
        build_consumption_stage_payload(ConsumptionStagePayloadOverrides {
            input: Some(ConsumptionStageInput::AuthorizeAttempt(
                build_authorize_attempt_input(AuthorizeAttemptInputOverrides {
                    attempt_contexts: Some(vec![plan_aligned_attempt_context()]),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        })
    };

    // Act
    let r_wrong = capture_call_telemetry(&deps_wrong, params.clone(), make_payload());
    let r_overflow = capture_call_telemetry(&deps_overflow, params, make_payload());

    // Assert
    let max_count = usize::try_from(MAX_DECRYPT_PIECE_RANGE_COUNT).expect("fits");
    let expected_wrong =
        ConsumptionStageError::try_from_refusal(ConsumptionStageRefusalErrorParams {
            disposition: ConsumptionStageDisposition::ValueRefusal,
            operation: ConsumptionOperationKind::AuthorizeAttempt,
            failed_capability: ConsumptionFailedCapability::FamilyDispatch,
            recovery_action: ConsumptionRecoveryAction::InspectMemberDiagnosticsAndEscalate,
            detail: ConsumptionStageRefusalDetail::ReceiptFormRefusal {
                expected_slot: ConsumptionInputSlot::AttemptContext,
            },
            unconsumed_single_use_inputs: Vec::new(),
        })
        .expect("valid expected wrong-output error");
    let err_wrong = r_wrong.value.expect_err("wrong output arm must refuse");
    assert_eq!(err_wrong, expected_wrong);

    let expected_overflow_inputs = (0..max_count)
        .map(|_| {
            ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                build_memory_only_single_use_decrypt_secret(Default::default()),
            )
        })
        .collect();
    let expected_overflow =
        ConsumptionStageError::try_from_refusal(ConsumptionStageRefusalErrorParams {
            disposition: ConsumptionStageDisposition::ValueRefusal,
            operation: ConsumptionOperationKind::AuthorizeAttempt,
            failed_capability: ConsumptionFailedCapability::FamilyDispatch,
            recovery_action: ConsumptionRecoveryAction::InspectMemberDiagnosticsAndEscalate,
            detail: ConsumptionStageRefusalDetail::ReceiptFormRefusal {
                expected_slot: ConsumptionInputSlot::AttemptContext,
            },
            unconsumed_single_use_inputs: expected_overflow_inputs,
        })
        .expect("valid expected overflow wrong-output error");
    let err_overflow = r_overflow
        .value
        .expect_err("overflow wrong output arm must refuse");
    assert_eq!(err_overflow, expected_overflow);
    assert_eq!(
        err_overflow.into_unconsumed_single_use_inputs().len(),
        max_count
    );
    assert!(r_overflow.telemetry.events.iter().any(|e| {
        e.fields.get("governing_setting").map(String::as_str)
            == Some("MAX_DECRYPT_PIECE_RANGE_COUNT")
    }));
} // call_refuses_member_output_operation_mismatch_and_bounds_retained_single_use

/// Covers: EC-03, EC-06, EC-08, CR-07, XA-06, BRANCH-CALL-MEMBER-ERROR
/// Contract: call_consumption_stage forwards non-retry-exhausted member errors unchanged preserving opaque member-source downcasting and moved single-use inputs while emitting secret-free outcome telemetry.
/// Arrange: ReturnOpaqueMemberError port and UnwrapCredentialAndDecryptGroup payload carrying a secret canary.
/// Act: invoke call_consumption_stage under telemetry capture.
/// Assert: error downcasts to OpaqueMemberDiagnosticError, recovers canary by move, and emits err telemetry with has_member_source=true and unconsumed_single_use_count=1.
#[test]
fn call_forwards_member_error_preserving_opaque_source_and_single_use_recovery() {
    // Arrange
    let deps = make_deps_with_port(ReferenceConsumptionStagePort::new_with_fault(
        build_consumption_stage_member_declaration(Default::default()),
        PortFaultMode::ReturnOpaqueMemberError,
    ));
    let canary_bytes = *b"SECRET_MEMBER_ERR_CANARY_32BYTES";
    let params = build_consumption_stage_call_params(ConsumptionStageCallParamsOverrides {
        plan_params: Some(build_consumption_stage_plan_params(
            ConsumptionStagePlanParamsConstructorParamsOverrides {
                operation: Some(ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let payload = build_consumption_stage_payload(ConsumptionStagePayloadOverrides {
        input: Some(ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(
            Box::new(build_unwrap_and_decrypt_group_input(
                UnwrapAndDecryptGroupInputOverrides {
                    attempt_context: Some(plan_aligned_attempt_context()),
                    single_use_decrypt_inputs: Some(vec![canary_single_use_secret(canary_bytes)]),
                    ..Default::default()
                },
            )),
        )),
        ..Default::default()
    });

    // Act
    let captured = capture_call_telemetry(&deps, params, payload);

    // Assert
    let err = captured.value.expect_err("member error must propagate");
    let expected_source = OpaqueMemberDiagnosticError {
        message: "opaque member failure".to_owned(),
    };
    let expected_err =
        ConsumptionStageError::try_from_member_source(ConsumptionStageMemberErrorParams {
            disposition: ConsumptionStageDisposition::PreEffectFailure,
            operation: ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup,
            failed_capability: ConsumptionFailedCapability::CustodyAccess,
            recovery_action: ConsumptionRecoveryAction::InspectMemberDiagnosticsAndEscalate,
            source: Box::new(expected_source.clone()),
            unconsumed_single_use_inputs: vec![canary_single_use_secret(canary_bytes)],
        })
        .expect("valid expected member error");
    assert_eq!(err, expected_err);
    assert!(err.has_member_source());
    let downcast = err
        .downcast_member_source::<OpaqueMemberDiagnosticError>()
        .expect("opaque member source must downcast unchanged");
    assert_eq!(downcast, &expected_source);
    assert_eq!(
        err.into_unconsumed_single_use_inputs(),
        vec![canary_single_use_secret(canary_bytes)]
    );
    assert!(captured.telemetry.events.iter().any(|e| {
        e.fields.get("outcome").map(String::as_str) == Some("err")
            && e.fields.get("has_member_source").map(String::as_str) == Some("true")
            && e.fields
                .get("unconsumed_single_use_count")
                .map(String::as_str)
                == Some("1")
    }));
} // call_forwards_member_error_preserving_opaque_source_and_single_use_recovery

/// Covers: EC-05, XA-10, BRANCH-CALL-MEMBER-RETRY-EXHAUSTED
/// Contract: call_consumption_stage emits a structured bound event naming pending_settlement_backoff (attempts_made, max_attempts, max_delay_millis, total_deadline_millis) alongside the outcome event and forwards PendingSettlementRetryExhausted unchanged.
/// Arrange: ReturnPendingSettlementRetryExhausted port and valid AuthorizeAttempt call.
/// Act: invoke call_consumption_stage under telemetry capture.
/// Assert: returned error carries PendingSettlementRetryExhausted unchanged and telemetry includes pending_settlement_backoff bound event with all four ceiling fields plus outcome event with duration_micros.
#[test]
fn call_emits_pending_settlement_backoff_bound_event_and_forwards_retry_exhausted() {
    // Arrange
    let deps = make_deps_with_port(ReferenceConsumptionStagePort::new_with_fault(
        build_consumption_stage_member_declaration(Default::default()),
        PortFaultMode::ReturnPendingSettlementRetryExhausted,
    ));
    let plan_params =
        build_consumption_stage_plan_params(ConsumptionStagePlanParamsConstructorParamsOverrides {
            operation: Some(ConsumptionOperationKind::AuthorizeAttempt),
            ..Default::default()
        });
    let backoff = plan_params.pending_settlement_backoff();
    let params = build_consumption_stage_call_params(ConsumptionStageCallParamsOverrides {
        plan_params: Some(plan_params),
        ..Default::default()
    });
    let payload = build_consumption_stage_payload(ConsumptionStagePayloadOverrides {
        input: Some(ConsumptionStageInput::AuthorizeAttempt(
            build_authorize_attempt_input(AuthorizeAttemptInputOverrides {
                attempt_contexts: Some(vec![plan_aligned_attempt_context()]),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });

    // Act
    let captured = capture_call_telemetry(&deps, params, payload);

    // Assert
    let expected_ceiling =
        PendingSettlementCeilingReport::try_new(PendingSettlementCeilingReportParams {
            attempts_made: backoff.max_attempts(),
            max_attempts: backoff.max_attempts(),
            max_delay_millis: backoff.max_delay_millis(),
            total_deadline_millis: backoff.total_deadline_millis(),
        })
        .expect("valid expected ceiling report");
    let expected_err =
        ConsumptionStageError::try_from_refusal(ConsumptionStageRefusalErrorParams {
            disposition: ConsumptionStageDisposition::PreEffectFailure,
            operation: ConsumptionOperationKind::AuthorizeAttempt,
            failed_capability: ConsumptionFailedCapability::QuorumAuthorization,
            recovery_action: ConsumptionRecoveryAction::RetryWithBoundedBackoff,
            detail: ConsumptionStageRefusalDetail::PendingSettlementRetryExhausted {
                ceiling_report: expected_ceiling,
            },
            unconsumed_single_use_inputs: Vec::new(),
        })
        .expect("valid expected retry-exhausted error");
    let err = captured.value.expect_err("retry exhausted must propagate");
    assert_eq!(err, expected_err);
    assert!(captured.telemetry.events.iter().any(|e| {
        e.fields.get("governing_setting").map(String::as_str) == Some("pending_settlement_backoff")
            && e.fields.get("attempts_made").map(String::as_str)
                == Some(backoff.max_attempts().to_string().as_str())
            && e.fields.get("max_attempts").map(String::as_str)
                == Some(backoff.max_attempts().to_string().as_str())
            && e.fields.get("max_delay_millis").map(String::as_str)
                == Some(backoff.max_delay_millis().to_string().as_str())
            && e.fields.get("total_deadline_millis").map(String::as_str)
                == Some(backoff.total_deadline_millis().to_string().as_str())
    }));
    assert!(captured.telemetry.events.iter().any(|e| {
        e.fields.get("refusal_detail_kind").map(String::as_str)
            == Some("pending_settlement_retry_exhausted")
            && e.fields.contains_key("duration_micros")
    }));
} // call_emits_pending_settlement_backoff_bound_event_and_forwards_retry_exhausted
