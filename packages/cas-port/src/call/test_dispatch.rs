//! Unit tests for `call_cas` `Fresh` dispatch across all eight operations, opaque member-source error preservation, single-use ticket recovery, and poll-scoped `tracing` instrumentation.

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};

use crate::declaration::{
    CasFinalityMode, CasIdentifier, CasOperationKind, CasPinFormDescriptor,
    CasStagePlanParamsOverrides, build_cas_project_pin_id, build_cas_stage_plan_params,
};
use crate::error::{CasError, CasPreEffectDisposition, CasPreEffectMemberErrorParams};
use crate::port::{
    CasCallPayload, CasCallPayloadOverrides, CasCallReturn, CasCommitArtifactInputOverrides,
    CasCompensateCommitInputOverrides, CasFinalizeCommitInputOverrides, CasInputOverrides,
    CasInvocationEnvelope, CasOperationInput, CasPinProjectInputOverrides,
    CasProjectPinSlotOverrides, CasServeHitInputOverrides, CasUnpinProjectInputOverrides,
    build_cas_call_payload, build_cas_commit_artifact_input, build_cas_compensate_commit_input,
    build_cas_enforce_quota_eviction_input, build_cas_finalize_commit_input, build_cas_input,
    build_cas_inspect_cache_policy_input, build_cas_pin_project_input, build_cas_project_pin_slot,
    build_cas_serve_hit_input, build_cas_unpin_project_input,
};

use super::interface::CasCallParams;
use super::mock::{
    CasCallDepsOverrides, CasCallParamsOverrides, build_cas_call_deps, build_cas_call_params,
    build_cas_registered_member, build_cas_verified_tarball_fixture,
};
use super::test_harness::{
    InMemoryTestPort, PortFaultMode, SharedTestPort, TestAdapterMemberError,
};
use super::test_telemetry::{TelemetryCapture, capture_call_telemetry};

struct FreshDispatchStep {
    expected_operation: CasOperationKind,
    params: CasCallParams,
    payload: CasCallPayload,
}

struct CapturedDispatchStep {
    expected_operation: CasOperationKind,
    capture: TelemetryCapture<CasCallReturn>,
}

/// Covers: PR-04, PR-05, PR-06, BRANCH-CALL-FRESH-DISPATCH
/// Contract: call_cas dispatches valid Fresh invocations across all eight CasOperationKind variants inside a poll-entered cas_port.call span, emits tracing::info! on Ok(CasOutput), and surfaces opaque member Err(CasError) unchanged with downcasting and moved ticket recovery.
/// Arrange: stateful InMemoryTestPort registered under Filesystem plus a failing pre-effect member port emitting TestAdapterMemberError { code: 42 }.
/// Act: run CommitArtifact (Compensable) -> FinalizeCommit -> ServeHit -> PinProject -> UnpinProject -> EnforceQuotaEviction -> InspectCachePolicy -> CompensateCommit on the healthy port, and CommitArtifact with a ticket on the failing port, inside capture_call_telemetry.
/// Assert: all eight operations succeed with valid receipts and cas_port.call info telemetry, and the failing member surfaces TestAdapterMemberError { code: 42 } via downcast_member_source alongside exact ticket recovery and warn telemetry.
#[test]
fn call_cas_dispatches_all_eight_fresh_operations_and_preserves_member_errors() {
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
    let fixture = build_cas_verified_tarball_fixture(Default::default());
    let pin_id = build_cas_project_pin_id(Default::default());
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        correlation_id: Some([0xAB_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0xCD_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: Some(1_700_000_001_234),
    });
    let fin_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaFinalizer),
        ..Default::default()
    });
    let comp_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
        ..Default::default()
    });

    let steps: Vec<FreshDispatchStep> = vec![
        FreshDispatchStep {
            expected_operation: CasOperationKind::CommitArtifact,
            params: build_cas_call_params(Default::default()),
            payload: build_cas_call_payload(CasCallPayloadOverrides {
                idempotency_key: Some(stage_key),
                envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
                    CasInputOverrides {
                        operation_input: Some(CasOperationInput::CommitArtifact(
                            build_cas_commit_artifact_input(CasCommitArtifactInputOverrides {
                                target_root: Some(fixture.target_root.clone()),
                                tarball_outboard: Some(fixture.tarball_outboard.clone()),
                                tarball_slices: Some(fixture.tarball_slices.clone()),
                                ..Default::default()
                            }),
                        )),
                        single_use_ticket: Some(Some(build_public_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                material: Some(SingleUseMaterial::Public(b"FRESH_COMMIT".to_vec())),
                                ..Default::default()
                            },
                        ))),
                    },
                )))),
                ..Default::default()
            }),
        },
        FreshDispatchStep {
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
                idempotency_key: Some(fin_key),
                envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
                    CasInputOverrides {
                        operation_input: Some(CasOperationInput::FinalizeCommit(
                            build_cas_finalize_commit_input(CasFinalizeCommitInputOverrides {
                                target_root: Some(fixture.target_root.clone()),
                            }),
                        )),
                        single_use_ticket: None,
                    },
                )))),
                ..Default::default()
            }),
        },
        FreshDispatchStep {
            expected_operation: CasOperationKind::ServeHit,
            params: build_cas_call_params(CasCallParamsOverrides {
                plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                    operation: Some(CasOperationKind::ServeHit),
                    requested_finality: Some(None),
                    finalizer_wired: Some(false),
                    compensation_wired: Some(false),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            payload: build_cas_call_payload(CasCallPayloadOverrides {
                idempotency_key: Some(stage_key),
                envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
                    CasInputOverrides {
                        operation_input: Some(CasOperationInput::ServeHit(
                            build_cas_serve_hit_input(CasServeHitInputOverrides {
                                target_root: Some(fixture.target_root.clone()),
                            }),
                        )),
                        single_use_ticket: None,
                    },
                )))),
                ..Default::default()
            }),
        },
        FreshDispatchStep {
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
                idempotency_key: Some(stage_key),
                envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
                    CasInputOverrides {
                        operation_input: Some(CasOperationInput::PinProject(
                            build_cas_pin_project_input(CasPinProjectInputOverrides {
                                target_root: Some(fixture.target_root.clone()),
                                pin_slot: Some(build_cas_project_pin_slot(
                                    CasProjectPinSlotOverrides {
                                        pin_form: Some(CasPinFormDescriptor::LiveProjectPinned),
                                        project_pin_id: Some(Some(pin_id)),
                                    },
                                )),
                            }),
                        )),
                        single_use_ticket: None,
                    },
                )))),
                ..Default::default()
            }),
        },
        FreshDispatchStep {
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
                idempotency_key: Some(stage_key),
                envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
                    CasInputOverrides {
                        operation_input: Some(CasOperationInput::UnpinProject(
                            build_cas_unpin_project_input(CasUnpinProjectInputOverrides {
                                target_root: Some(fixture.target_root.clone()),
                                pin_slot: Some(build_cas_project_pin_slot(
                                    CasProjectPinSlotOverrides {
                                        pin_form: Some(CasPinFormDescriptor::LiveProjectUnpin),
                                        project_pin_id: Some(Some(pin_id)),
                                    },
                                )),
                            }),
                        )),
                        single_use_ticket: None,
                    },
                )))),
                ..Default::default()
            }),
        },
        FreshDispatchStep {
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
                idempotency_key: Some(stage_key),
                envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
                    CasInputOverrides {
                        operation_input: Some(CasOperationInput::EnforceQuotaEviction(
                            build_cas_enforce_quota_eviction_input(Default::default()),
                        )),
                        single_use_ticket: None,
                    },
                )))),
                ..Default::default()
            }),
        },
        FreshDispatchStep {
            expected_operation: CasOperationKind::InspectCachePolicy,
            params: build_cas_call_params(CasCallParamsOverrides {
                plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                    operation: Some(CasOperationKind::InspectCachePolicy),
                    requested_finality: Some(None),
                    finalizer_wired: Some(false),
                    compensation_wired: Some(false),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            payload: build_cas_call_payload(CasCallPayloadOverrides {
                idempotency_key: Some(stage_key),
                envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
                    CasInputOverrides {
                        operation_input: Some(CasOperationInput::InspectCachePolicy(
                            build_cas_inspect_cache_policy_input(Default::default()),
                        )),
                        single_use_ticket: None,
                    },
                )))),
                ..Default::default()
            }),
        },
        FreshDispatchStep {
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
                idempotency_key: Some(comp_key),
                envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
                    CasInputOverrides {
                        operation_input: Some(CasOperationInput::CompensateCommit(
                            build_cas_compensate_commit_input(CasCompensateCommitInputOverrides {
                                target_root: Some(fixture.target_root),
                            }),
                        )),
                        single_use_ticket: None,
                    },
                )))),
                ..Default::default()
            }),
        },
    ];
    let fail_deps = build_cas_call_deps(CasCallDepsOverrides {
        members: Some(BTreeMap::from([(
            CasIdentifier::Filesystem,
            build_cas_registered_member(
                Box::new(InMemoryTestPort::new(PortFaultMode::FailPreEffectMember {
                    code: 42,
                })),
                Default::default(),
            ),
        )])),
    });
    let fail_params = build_cas_call_params(Default::default());
    let fail_payload = build_cas_call_payload(CasCallPayloadOverrides {
        envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
            CasInputOverrides {
                single_use_ticket: Some(Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        material: Some(SingleUseMaterial::Public(b"MEMBER_FAIL_TICKET".to_vec())),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            },
        )))),
        ..Default::default()
    });
    let expected_fail_err = CasError::from_pre_effect_member(CasPreEffectMemberErrorParams {
        disposition: CasPreEffectDisposition::PreEffectFailure,
        operation: CasOperationKind::CommitArtifact,
        member: CasIdentifier::Filesystem,
        source: Box::new(TestAdapterMemberError { code: 42 }),
        unconsumed_single_use_ticket: Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"MEMBER_FAIL_TICKET".to_vec())),
                ..Default::default()
            },
        )),
    });

    // Act
    let mut step_captures = Vec::with_capacity(steps.len());
    for step in steps {
        let capture = capture_call_telemetry(&deps, step.params, step.payload);
        step_captures.push(CapturedDispatchStep {
            expected_operation: step.expected_operation,
            capture,
        });
    }
    let fail_cap = capture_call_telemetry(&fail_deps, fail_params, fail_payload);

    // Assert
    let mut first_span_fields = None;
    for recorded in step_captures {
        let output = recorded
            .capture
            .value
            .expect("healthy Fresh dispatch must succeed");
        assert_eq!(output.operation_kind(), recorded.expected_operation);
        assert_eq!(output.validate_receipt(), Ok(()));
        assert_eq!(recorded.capture.telemetry.spans.len(), 1);
        assert_eq!(recorded.capture.telemetry.spans[0].name, "cas_port.call");
        assert_eq!(recorded.capture.telemetry.events.len(), 1);
        assert_eq!(
            recorded.capture.telemetry.events[0].level,
            tracing::Level::INFO
        );
        if first_span_fields.is_none() {
            first_span_fields = Some(recorded.capture.telemetry.spans[0].fields.clone());
        }
    }
    assert_eq!(spy.invocation_count(), 8);
    let span_fields = first_span_fields.expect("first span captured");
    assert_eq!(
        span_fields.get("run_key").map(String::as_str),
        Some("abababababababababababababababababababababababababababababababab")
    );
    assert_eq!(
        span_fields.get("member_id").map(String::as_str),
        Some("filesystem")
    );
    assert_eq!(
        span_fields.get("scope").map(String::as_str),
        Some("stage_execution")
    );
    assert_eq!(
        span_fields.get("issued_at_unix_millis").map(String::as_str),
        Some("1700000001234")
    );
    assert_eq!(
        span_fields.get("operation").map(String::as_str),
        Some("commit_artifact")
    );
    assert_eq!(
        span_fields.get("envelope").map(String::as_str),
        Some("fresh")
    );

    let fail_err = fail_cap.value.expect_err("failing member must return Err");
    assert_eq!(fail_err, expected_fail_err);
    assert_eq!(
        fail_err.downcast_member_source::<TestAdapterMemberError>(),
        Some(&TestAdapterMemberError { code: 42 })
    );
    let split = fail_err.into_recovery_split();
    assert_eq!(
        split.unconsumed_single_use_ticket,
        Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Public(b"MEMBER_FAIL_TICKET".to_vec())),
                ..Default::default()
            }
        ))
    );
    assert_eq!(
        split
            .error
            .downcast_member_source::<TestAdapterMemberError>(),
        Some(&TestAdapterMemberError { code: 42 })
    );
    assert_eq!(fail_cap.telemetry.events.len(), 1);
    assert_eq!(fail_cap.telemetry.events[0].level, tracing::Level::WARN);
} // call_cas_dispatches_all_eight_fresh_operations_and_preserves_member_errors
