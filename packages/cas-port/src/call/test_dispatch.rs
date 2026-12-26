//! Unit tests for `call_cas` `Fresh` dispatch across all eight operations, opaque member-source error preservation, and single-use ticket recovery.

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

use super::call_cas;
use super::interface::CasCallParams;
use super::mock::{
    CasCallDepsOverrides, CasCallParamsOverrides, build_cas_call_deps, build_cas_call_params,
    build_cas_registered_member, build_cas_verified_tarball_fixture,
};
use super::mock_fixtures::block_on_future;
use super::test_harness::{
    InMemoryTestPort, PortFaultMode, SharedTestPort, TestAdapterMemberError,
};

struct FreshDispatchStep {
    expected_operation: CasOperationKind,
    params: CasCallParams,
    payload: CasCallPayload,
}

struct RecordedDispatchStep {
    expected_operation: CasOperationKind,
    result: CasCallReturn,
}

/// Covers: PR-04@v3, PR-05@v3, PR-06@v3, BRANCH-CALL-FRESH-DISPATCH@v3
/// Contract: call_cas dispatches valid Fresh invocations across all eight CasOperationKind variants and surfaces opaque member Err(CasError) unchanged with downcasting and moved ticket recovery.
/// Arrange: stateful InMemoryTestPort registered under Filesystem plus a failing pre-effect member port emitting TestAdapterMemberError { code: 42 }.
/// Act: run CommitArtifact (Compensable) -> FinalizeCommit -> ServeHit -> PinProject -> UnpinProject -> EnforceQuotaEviction -> InspectCachePolicy -> CompensateCommit on the healthy port, and CommitArtifact with a ticket on the failing port.
/// Assert: all eight operations succeed with valid receipts, and the failing member surfaces TestAdapterMemberError { code: 42 } via downcast_member_source alongside exact ticket recovery.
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
    let mut step_results = Vec::with_capacity(steps.len());
    for step in steps {
        let result = block_on_future(call_cas(&deps, step.params, step.payload));
        step_results.push(RecordedDispatchStep {
            expected_operation: step.expected_operation,
            result,
        });
    }
    let fail_res = block_on_future(call_cas(&fail_deps, fail_params, fail_payload));

    // Assert
    for recorded in step_results {
        let output = recorded
            .result
            .expect("healthy Fresh dispatch must succeed");
        assert_eq!(output.operation_kind(), recorded.expected_operation);
        assert_eq!(output.validate_receipt(), Ok(()));
    }
    assert_eq!(spy.invocation_count(), 8);

    let fail_err = fail_res.expect_err("failing member must return Err");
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
} // call_cas_dispatches_all_eight_fresh_operations_and_preserves_member_errors
