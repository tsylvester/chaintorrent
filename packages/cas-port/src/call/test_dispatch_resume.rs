//! Unit tests for `call_cas` `ResumeByKey` dispatch across all six mutating operations and post-custody opaque member-source error preservation.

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

use super::call_cas;
use super::interface::CasCallParams;
use super::mock::{
    CasCallDepsOverrides, CasCallParamsOverrides, build_cas_call_deps, build_cas_call_params,
    build_cas_registered_member,
};
use super::mock_fixtures::block_on_future;
use super::test_harness::{
    InMemoryTestPort, PortFaultMode, SharedTestPort, TestAdapterMemberError,
};

struct ResumeDispatchStep {
    expected_operation: CasOperationKind,
    params: CasCallParams,
    payload: CasCallPayload,
}

struct RecordedDispatchStep {
    expected_operation: CasOperationKind,
    result: CasCallReturn,
}

/// Covers: PR-04@v3, PR-05@v3, BRANCH-CALL-RESUME-BY-KEY-DISPATCH@v3
/// Contract: call_cas dispatches valid ResumeByKey invocations across all six mutating CasOperationKind variants forwarding recovery_fencing_token intact and surfacing settled replay and post-custody member failures with zero residual SingleUseWrapper.
/// Arrange: healthy InMemoryTestPort and post-custody failing port registered under Filesystem, plus ResumeByKey payloads for all six mutating operations with a recovery FencingToken.
/// Act: invoke call_cas for all six mutating operations on the healthy port and one on the post-custody failing port.
/// Assert: all six mutating ResumeByKey calls reach the port with recovery_fencing_token preserved, and post-custody failure preserves TestAdapterMemberError { code: 99 } with None unconsumed ticket.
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
    let mut resume_results = Vec::with_capacity(resume_steps.len());
    for step in resume_steps {
        let result = block_on_future(call_cas(&deps, step.params, step.payload));
        resume_results.push(RecordedDispatchStep {
            expected_operation: step.expected_operation,
            result,
        });
    }
    let post_fail_res = block_on_future(call_cas(
        &post_fail_deps,
        post_fail_params,
        post_fail_payload,
    ));

    // Assert
    for recorded in resume_results {
        let output = recorded
            .result
            .expect("ResumeByKey mutating dispatch must succeed");
        assert_eq!(output.operation_kind(), recorded.expected_operation);
        assert!(output.settled_fencing_token().is_some());
    }
    assert_eq!(spy.resume_invocation_count(), 6);
    assert_eq!(spy.last_fencing_token_seen(), Some(token));
    let post_err = post_fail_res.expect_err("post-custody member failure must surface");
    assert_eq!(post_err, expected_post_err);
    assert_eq!(
        post_err.downcast_member_source::<TestAdapterMemberError>(),
        Some(&TestAdapterMemberError { code: 99 })
    );
    assert!(post_err.into_unconsumed_single_use_ticket().is_none());
} // call_cas_dispatches_resume_by_key_across_six_mutating_operations
