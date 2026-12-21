//! Unit tests for `call_cas` `ResumeByKey` dispatch across all six mutating operations, post-custody opaque member-source error preservation, and poll-scoped `tracing` instrumentation.

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};

use crate::declaration::{
    CasFinalityMode, CasIdentifier, CasOperationKind, CasPrimaryIrreversibleOperationKind,
    CasStagePlanParamsOverrides, build_cas_stage_plan_params,
};
use crate::error::{
    CasError, CasIrreversibleOperationTarget, CasPostCustodyDisposition,
    CasPostCustodyMemberErrorParams,
};
use crate::port::{
    CasCallPayload, CasCallPayloadOverrides, CasCallReturn, CasInvocationEnvelope,
    build_cas_call_payload,
};

use super::interface::CasCallParams;
use super::mock::{
    CasCallDepsOverrides, CasCallParamsOverrides, build_cas_call_deps, build_cas_call_params,
    build_cas_registered_member,
};
use super::test_harness::{
    InMemoryTestPort, PortFaultMode, SharedTestPort, TestAdapterMemberError,
};
use super::test_telemetry::{TelemetryCapture, capture_call_telemetry};

struct ResumeDispatchStep {
    expected_operation: CasOperationKind,
    params: CasCallParams,
    payload: CasCallPayload,
}

struct CapturedDispatchStep {
    expected_operation: CasOperationKind,
    capture: TelemetryCapture<CasCallReturn>,
}

/// Covers: PR-04, PR-05, BRANCH-CALL-RESUME-BY-KEY-DISPATCH
/// Contract: call_cas dispatches valid ResumeByKey invocations across all six mutating CasOperationKind variants forwarding recovery_fencing_token intact, emitting info/warn telemetry, and surfacing settled replay and post-custody member failures with zero residual SingleUseWrapper.
/// Arrange: healthy InMemoryTestPort and post-custody failing port registered under Filesystem, plus ResumeByKey payloads for all six mutating operations with a recovery FencingToken.
/// Act: invoke call_cas for all six mutating operations on the healthy port and one on the post-custody failing port inside capture_call_telemetry.
/// Assert: all six mutating ResumeByKey calls reach the port with recovery_fencing_token preserved and envelope = "resume_by_key", and post-custody failure preserves TestAdapterMemberError { code: 99 } with None unconsumed ticket.
#[test]
fn call_cas_dispatches_resume_by_key_across_six_mutating_operations() {
    // Arrange
    let SharedTestPort {
        spy,
        port: boxed_port,
    } = InMemoryTestPort::shared(PortFaultMode::Normal);
    let deps = build_cas_call_deps(CasCallDepsOverrides {
        members: Some(BTreeMap::from([(
            CasIdentifier::Filesystem,
            build_cas_registered_member(boxed_port, Default::default()),
        )])),
    });
    let token = FencingToken::initial()
        .advance()
        .expect("next fencing token");
    let resume_steps: [ResumeDispatchStep; 6] = [
        ResumeDispatchStep {
            expected_operation: CasOperationKind::CommitArtifact,
            params: build_cas_call_params(Default::default()),
            payload: build_cas_call_payload(CasCallPayloadOverrides {
                idempotency_key: Some(build_stage_idempotency_key(
                    StageIdempotencyKeyConstructorParamsOverrides {
                        scope_kind: Some(IdempotencyScopeKind::StageExecution),
                        ..Default::default()
                    },
                )),
                recovery_fencing_token: Some(Some(token)),
                envelope: Some(CasInvocationEnvelope::ResumeByKey),
            }),
        },
        ResumeDispatchStep {
            expected_operation: CasOperationKind::FinalizeCommit,
            params: build_cas_call_params(CasCallParamsOverrides {
                plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                    operation: Some(CasOperationKind::FinalizeCommit),
                    requested_finality: Some(Some(CasFinalityMode::Resumable)),
                    finalizer_wired: Some(false),
                    compensation_wired: Some(false),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            payload: build_cas_call_payload(CasCallPayloadOverrides {
                idempotency_key: Some(build_stage_idempotency_key(
                    StageIdempotencyKeyConstructorParamsOverrides {
                        scope_kind: Some(IdempotencyScopeKind::SagaFinalizer),
                        ..Default::default()
                    },
                )),
                recovery_fencing_token: Some(Some(token)),
                envelope: Some(CasInvocationEnvelope::ResumeByKey),
            }),
        },
        ResumeDispatchStep {
            expected_operation: CasOperationKind::CompensateCommit,
            params: build_cas_call_params(CasCallParamsOverrides {
                plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                    operation: Some(CasOperationKind::CompensateCommit),
                    requested_finality: Some(Some(CasFinalityMode::Resumable)),
                    finalizer_wired: Some(false),
                    compensation_wired: Some(false),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            payload: build_cas_call_payload(CasCallPayloadOverrides {
                idempotency_key: Some(build_stage_idempotency_key(
                    StageIdempotencyKeyConstructorParamsOverrides {
                        scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
                        ..Default::default()
                    },
                )),
                recovery_fencing_token: Some(Some(token)),
                envelope: Some(CasInvocationEnvelope::ResumeByKey),
            }),
        },
        ResumeDispatchStep {
            expected_operation: CasOperationKind::PinProject,
            params: build_cas_call_params(CasCallParamsOverrides {
                plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                    operation: Some(CasOperationKind::PinProject),
                    requested_finality: Some(Some(CasFinalityMode::Resumable)),
                    finalizer_wired: Some(false),
                    compensation_wired: Some(false),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            payload: build_cas_call_payload(CasCallPayloadOverrides {
                idempotency_key: Some(build_stage_idempotency_key(
                    StageIdempotencyKeyConstructorParamsOverrides {
                        scope_kind: Some(IdempotencyScopeKind::StageExecution),
                        ..Default::default()
                    },
                )),
                recovery_fencing_token: Some(Some(token)),
                envelope: Some(CasInvocationEnvelope::ResumeByKey),
            }),
        },
        ResumeDispatchStep {
            expected_operation: CasOperationKind::UnpinProject,
            params: build_cas_call_params(CasCallParamsOverrides {
                plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                    operation: Some(CasOperationKind::UnpinProject),
                    requested_finality: Some(Some(CasFinalityMode::Resumable)),
                    finalizer_wired: Some(false),
                    compensation_wired: Some(false),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            payload: build_cas_call_payload(CasCallPayloadOverrides {
                idempotency_key: Some(build_stage_idempotency_key(
                    StageIdempotencyKeyConstructorParamsOverrides {
                        scope_kind: Some(IdempotencyScopeKind::StageExecution),
                        ..Default::default()
                    },
                )),
                recovery_fencing_token: Some(Some(token)),
                envelope: Some(CasInvocationEnvelope::ResumeByKey),
            }),
        },
        ResumeDispatchStep {
            expected_operation: CasOperationKind::EnforceQuotaEviction,
            params: build_cas_call_params(CasCallParamsOverrides {
                plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                    operation: Some(CasOperationKind::EnforceQuotaEviction),
                    requested_finality: Some(Some(CasFinalityMode::Resumable)),
                    finalizer_wired: Some(false),
                    compensation_wired: Some(false),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            payload: build_cas_call_payload(CasCallPayloadOverrides {
                idempotency_key: Some(build_stage_idempotency_key(
                    StageIdempotencyKeyConstructorParamsOverrides {
                        scope_kind: Some(IdempotencyScopeKind::StageExecution),
                        ..Default::default()
                    },
                )),
                recovery_fencing_token: Some(Some(token)),
                envelope: Some(CasInvocationEnvelope::ResumeByKey),
            }),
        },
    ];
    let post_fail_deps = build_cas_call_deps(CasCallDepsOverrides {
        members: Some(BTreeMap::from([(
            CasIdentifier::Filesystem,
            build_cas_registered_member(
                Box::new(InMemoryTestPort::new(
                    PortFaultMode::FailPostCustodyMember { code: 99 },
                )),
                Default::default(),
            ),
        )])),
    });
    let post_fail_params = build_cas_call_params(Default::default());
    let post_fail_payload = build_cas_call_payload(CasCallPayloadOverrides {
        recovery_fencing_token: Some(Some(token)),
        envelope: Some(CasInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });
    let expected_post_err = CasError::from_post_custody_member(CasPostCustodyMemberErrorParams {
        disposition: CasPostCustodyDisposition::SettledPostEffectFailure,
        operation: CasIrreversibleOperationTarget::Primary(
            CasPrimaryIrreversibleOperationKind::CommitArtifact,
        ),
        member: CasIdentifier::Filesystem,
        source: Box::new(TestAdapterMemberError { code: 99 }),
    });

    // Act
    let mut resume_captures = Vec::with_capacity(resume_steps.len());
    for step in resume_steps {
        let capture = capture_call_telemetry(&deps, step.params, step.payload);
        resume_captures.push(CapturedDispatchStep {
            expected_operation: step.expected_operation,
            capture,
        });
    }
    let post_fail_cap =
        capture_call_telemetry(&post_fail_deps, post_fail_params, post_fail_payload);

    // Assert
    for recorded in resume_captures {
        let output = recorded
            .capture
            .value
            .expect("ResumeByKey mutating dispatch must succeed");
        assert_eq!(output.operation_kind(), recorded.expected_operation);
        assert!(output.settled_fencing_token().is_some());
        assert_eq!(
            recorded.capture.telemetry.spans[0]
                .fields
                .get("envelope")
                .map(String::as_str),
            Some("resume_by_key")
        );
        assert_eq!(
            recorded.capture.telemetry.events[0].level,
            tracing::Level::INFO
        );
    }
    assert_eq!(spy.resume_invocation_count(), 6);
    assert_eq!(spy.last_fencing_token_seen(), Some(token));
    let post_err = post_fail_cap
        .value
        .expect_err("post-custody member failure must surface");
    assert_eq!(post_err, expected_post_err);
    assert_eq!(
        post_err.downcast_member_source::<TestAdapterMemberError>(),
        Some(&TestAdapterMemberError { code: 99 })
    );
    assert!(post_err.into_unconsumed_single_use_ticket().is_none());
    assert_eq!(
        post_fail_cap.telemetry.events[0].level,
        tracing::Level::WARN
    );
} // call_cas_dispatches_resume_by_key_across_six_mutating_operations
