//! Unit tests covering outer-edge pre-custody refusals, acceptance refusals, and execution-scope/receipt refusals on `ILifecyclePort::invoke` for [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};

use crate::declaration::{
    LifecycleAuthorizationViewOverrides, LifecycleDeclarationError, LifecycleFamilyInput,
    LifecycleHostPlatform, LifecycleInspectionOperation, LifecycleInvocationEnvelope,
    LifecycleOperationKind, LifecyclePrivilegeScope, LifecycleStageEffectSpec,
    LifecycleStagePlanParams, LifecycleStagePlanVerifiedParamsOverrides,
    LifecycleUnitNameConstructorParamsOverrides,
    SingleUseLifecycleAuthorizationConstructorParamsOverrides,
    SingleUseLifecycleAuthorizationProduct, build_lifecycle_authorization_view,
    build_lifecycle_command_product, build_lifecycle_stage_plan_params, build_lifecycle_unit_name,
    build_memory_only_single_use_lifecycle_authorization_product,
    build_single_use_lifecycle_authorization_product, wrap_untrusted_lifecycle_command_bytes,
};
use crate::error::{
    LifecycleError, LifecycleErrorSpec, LifecycleErrorVerifiedParams,
    LifecyclePreCustodyDisposition, LifecycleReceiptSlot, LifecycleVerifiedPreCustodyRefusalDetail,
};
use crate::port::{ILifecyclePort, LifecyclePayload, LifecyclePortParams};

use super::test::poll_ready;
use crate::port_substitute::{
    LifecycleSubstituteMemberError, LifecycleSubstituteState,
    TransitionLifecycleSubstituteStateParams, TransitionLifecycleSubstituteStatePayload,
    build_lifecycle_port_substitute,
};

fn build_install_plan_and_fresh_payload() -> (
    LifecycleStagePlanParams,
    LifecyclePayload,
    SingleUseLifecycleAuthorizationProduct,
) {
    let plan = build_lifecycle_stage_plan_params(Default::default());
    let cmd = build_lifecycle_command_product(Default::default());
    let auth = build_single_use_lifecycle_authorization_product(Default::default());
    let expected_auth = build_single_use_lifecycle_authorization_product(Default::default());
    let key = build_execution_stage_idempotency_key(Default::default());
    let payload = LifecyclePayload {
        idempotency_key: key,
        envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
            command: cmd,
            authorization: Some(auth),
        }),
    };
    (plan, payload, expected_auth)
}

fn expected_pre_custody_member_err(
    disposition: LifecyclePreCustodyDisposition,
    member_error: LifecycleSubstituteMemberError,
    unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
) -> LifecycleError {
    LifecycleError::new(LifecycleErrorVerifiedParams {
        spec: LifecycleErrorSpec::PreCustodyMemberSource {
            disposition,
            member_source: Box::new(member_error),
            unconsumed_authorization,
        },
    })
}

fn expected_receipt_refusal_err(
    expected_slot: LifecycleReceiptSlot,
    unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
) -> LifecycleError {
    LifecycleError::new(LifecycleErrorVerifiedParams {
        spec: LifecycleErrorSpec::PreCustodyRefusal {
            disposition: LifecyclePreCustodyDisposition::ValueRefusal,
            detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal { expected_slot },
            unconsumed_authorization,
        },
    })
}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-INVOKE-OUTER-PRE-CUSTODY-UNAVAILABLE-OR-DEADLINE@v2, BRANCH-INVOKE-OUTER-PRE-CUSTODY-PRIVILEGE-REFUSED@v2
/// Contract: outer-edge pre-custody states refuse ahead of store calls with exact member errors and return any Fresh SingleUseLifecycleAuthorizationProduct unconsumed by move.
/// Arrange: a LifecyclePortSubstitute transitioned across PreCustodySupervisorUnavailable, PreCustodyDeadlineExceeded, and PreCustodyPrivilegeRefused.
/// Act: invoke InstallService with a Fresh payload carrying a single-use authorization in each state.
/// Assert: SupervisorUnavailable and OperationDeadlineExceeded yield PreEffectFailure, PrivilegeElevationRefused yields ValueRefusal, and all three match whole LifecycleError, downcast LifecycleSubstituteMemberError, and value-extracted constant-time equality on the returned authorization.
#[test]
fn invoke_outer_pre_custody_states_return_unconsumed_authorization() -> Result<(), Box<dyn Error>> {
    // Arrange
    let sub = build_lifecycle_port_substitute(Default::default());

    // Act — SupervisorUnavailable
    let _ = sub.transition_service_state(
        TransitionLifecycleSubstituteStateParams {
            target_state: LifecycleSubstituteState::PreCustodySupervisorUnavailable,
        },
        TransitionLifecycleSubstituteStatePayload,
    );
    let (plan1, payload1, expected_auth1) = build_install_plan_and_fresh_payload();
    let err_unavail = poll_ready(sub.invoke(LifecyclePortParams { plan_params: plan1 }, payload1))?
        .err()
        .ok_or("unavailable must refuse")?;

    // Act — DeadlineExceeded
    let _ = sub.transition_service_state(
        TransitionLifecycleSubstituteStateParams {
            target_state: LifecycleSubstituteState::PreCustodyDeadlineExceeded,
        },
        TransitionLifecycleSubstituteStatePayload,
    );
    let (plan2, payload2, expected_auth2) = build_install_plan_and_fresh_payload();
    let err_deadline =
        poll_ready(sub.invoke(LifecyclePortParams { plan_params: plan2 }, payload2))?
            .err()
            .ok_or("deadline exceeded must refuse")?;

    // Act — PrivilegeRefused
    let _ = sub.transition_service_state(
        TransitionLifecycleSubstituteStateParams {
            target_state: LifecycleSubstituteState::PreCustodyPrivilegeRefused,
        },
        TransitionLifecycleSubstituteStatePayload,
    );
    let (plan3, payload3, expected_auth3) = build_install_plan_and_fresh_payload();
    let err_priv = poll_ready(sub.invoke(LifecyclePortParams { plan_params: plan3 }, payload3))?
        .err()
        .ok_or("privilege refused must refuse")?;

    // Assert
    assert_eq!(
        err_unavail,
        expected_pre_custody_member_err(
            LifecyclePreCustodyDisposition::PreEffectFailure,
            LifecycleSubstituteMemberError::SupervisorUnavailable {
                operation: LifecycleOperationKind::InstallService,
            },
            Some(build_single_use_lifecycle_authorization_product(
                Default::default()
            )),
        )
    );
    assert_eq!(
        err_unavail.downcast_member_source::<LifecycleSubstituteMemberError>(),
        Some(&LifecycleSubstituteMemberError::SupervisorUnavailable {
            operation: LifecycleOperationKind::InstallService,
        })
    );
    assert_eq!(
        err_unavail.into_unconsumed_authorization(),
        Some(expected_auth1)
    );

    assert_eq!(
        err_deadline,
        expected_pre_custody_member_err(
            LifecyclePreCustodyDisposition::PreEffectFailure,
            LifecycleSubstituteMemberError::OperationDeadlineExceeded {
                operation: LifecycleOperationKind::InstallService,
                effective_deadline_millis: sub.configured_deadline_millis(),
            },
            Some(build_single_use_lifecycle_authorization_product(
                Default::default()
            )),
        )
    );
    assert_eq!(
        err_deadline.downcast_member_source::<LifecycleSubstituteMemberError>(),
        Some(&LifecycleSubstituteMemberError::OperationDeadlineExceeded {
            operation: LifecycleOperationKind::InstallService,
            effective_deadline_millis: sub.configured_deadline_millis(),
        })
    );
    assert_eq!(
        err_deadline.into_unconsumed_authorization(),
        Some(expected_auth2)
    );

    assert_eq!(
        err_priv,
        expected_pre_custody_member_err(
            LifecyclePreCustodyDisposition::ValueRefusal,
            LifecycleSubstituteMemberError::PrivilegeElevationRefused {
                operation: LifecycleOperationKind::InstallService,
                privilege_scope: LifecyclePrivilegeScope::UserPersistent,
            },
            Some(build_single_use_lifecycle_authorization_product(
                Default::default()
            )),
        )
    );
    assert_eq!(
        err_priv.downcast_member_source::<LifecycleSubstituteMemberError>(),
        Some(&LifecycleSubstituteMemberError::PrivilegeElevationRefused {
            operation: LifecycleOperationKind::InstallService,
            privilege_scope: LifecyclePrivilegeScope::UserPersistent,
        })
    );
    assert_eq!(
        err_priv.into_unconsumed_authorization(),
        Some(expected_auth3)
    );
    Ok(())
} // invoke_outer_pre_custody_states_return_unconsumed_authorization

/// Covers: SI-06@v2, IC-03@v2, BRANCH-INVOKE-ACCEPTANCE-FORM-REFUSAL
/// Contract: unaccepted host platform or MemoryOnly single-use authorization fails ahead of decode with (ValueRefusal, ReceiptFormRefusal) and preserves unconsumed authorization by move.
/// Arrange: Linux LifecyclePortSubstitute with a MacOs stage plan and a Linux stage plan carrying a MemoryOnly single-use authorization.
/// Act: invoke both payloads via ILifecyclePort::invoke.
/// Assert: platform mismatch yields exact ReceiptFormRefusal(Command) with recovered auth; MemoryOnly yields exact ReceiptFormRefusal(Authorization) with recovered auth.
#[test]
fn invoke_acceptance_refusals_preserve_slot_attribution_and_single_use_recovery()
-> Result<(), Box<dyn Error>> {
    // Arrange
    let sub = build_lifecycle_port_substitute(Default::default());
    let macos_plan = build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
        host_platform: Some(LifecycleHostPlatform::MacOs),
        ..Default::default()
    });
    let (_, macos_payload, expected_platform_auth) = build_install_plan_and_fresh_payload();

    let linux_plan = build_lifecycle_stage_plan_params(Default::default());
    let cmd = build_lifecycle_command_product(Default::default());
    let mem_auth_view =
        build_lifecycle_authorization_view(LifecycleAuthorizationViewOverrides::default());
    let mem_auth = build_memory_only_single_use_lifecycle_authorization_product(&mem_auth_view);
    let expected_mem_auth =
        build_memory_only_single_use_lifecycle_authorization_product(&mem_auth_view);
    let mem_payload = LifecyclePayload {
        idempotency_key: build_execution_stage_idempotency_key(Default::default()),
        envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
            command: cmd,
            authorization: Some(mem_auth),
        }),
    };

    // Act
    let err_platform = poll_ready(sub.invoke(
        LifecyclePortParams {
            plan_params: macos_plan,
        },
        macos_payload,
    ))?
    .err()
    .ok_or("MacOs plan refused on Linux substitute")?;
    let err_mem = poll_ready(sub.invoke(
        LifecyclePortParams {
            plan_params: linux_plan,
        },
        mem_payload,
    ))?
    .err()
    .ok_or("MemoryOnly single-use authorization refused")?;

    // Assert
    assert_eq!(
        err_platform,
        expected_receipt_refusal_err(
            LifecycleReceiptSlot::Command,
            Some(build_single_use_lifecycle_authorization_product(
                Default::default()
            )),
        )
    );
    assert_eq!(
        err_platform.into_unconsumed_authorization(),
        Some(expected_platform_auth)
    );

    assert_eq!(
        err_mem,
        expected_receipt_refusal_err(
            LifecycleReceiptSlot::Authorization,
            Some(build_memory_only_single_use_lifecycle_authorization_product(&mem_auth_view)),
        )
    );
    assert_eq!(
        err_mem.into_unconsumed_authorization(),
        Some(expected_mem_auth)
    );
    Ok(())
} // invoke_acceptance_refusals_preserve_slot_attribution_and_single_use_recovery

/// Covers: SI-06@v2, IC-03@v2, BRANCH-INVOKE-EXECUTION-SCOPE-OR-RECEIPT-REFUSAL
/// Contract: invoke refuses unadmitted execution scopes, ResumeByKey on inspections, malformed command receipts, and relational authorization mismatches while preserving unconsumed authorization.
/// Arrange: Healthy substitute with (1) CompensationExecution key on InstallService, (2) ResumeByKey on InspectLock, (3) malformed command bytes, and (4) authorization bound to a different unit name.
/// Act: invoke each invalid request via ILifecyclePort::invoke.
/// Assert: each returns exact whole LifecycleError, exact LifecycleSubstituteMemberError (including ProductReceipt.source), and value-extracted constant-time equality on any supplied Fresh authorization.
#[test]
fn invoke_refuses_invalid_scope_inspection_resume_and_receipt_errors() -> Result<(), Box<dyn Error>>
{
    // Arrange
    let sub = build_lifecycle_port_substitute(Default::default());
    let plan = build_lifecycle_stage_plan_params(Default::default());

    let wrong_scope_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
            ..Default::default()
        },
    );
    let wrong_scope_payload = LifecyclePayload {
        idempotency_key: wrong_scope_key,
        envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
            command: build_lifecycle_command_product(Default::default()),
            authorization: Some(build_single_use_lifecycle_authorization_product(
                Default::default(),
            )),
        }),
    };

    let inspect_lock_plan =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            effect_spec: Some(LifecycleStageEffectSpec::Inspection {
                operation: LifecycleInspectionOperation::InspectLock,
            }),
            ..Default::default()
        });
    let inspect_resume_payload = LifecyclePayload {
        idempotency_key: build_execution_stage_idempotency_key(Default::default()),
        envelope: LifecycleInvocationEnvelope::ResumeByKey,
    };

    let bad_cmd =
        wrap_untrusted_lifecycle_command_bytes(plan.expected_command_form(), vec![0xFF_u8; 4]);
    let bad_cmd_payload = LifecyclePayload {
        idempotency_key: build_execution_stage_idempotency_key(Default::default()),
        envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
            command: bad_cmd,
            authorization: Some(build_single_use_lifecycle_authorization_product(
                Default::default(),
            )),
        }),
    };

    let build_mismatched_auth = || {
        build_single_use_lifecycle_authorization_product(
            SingleUseLifecycleAuthorizationConstructorParamsOverrides {
                view: Some(build_lifecycle_authorization_view(
                    LifecycleAuthorizationViewOverrides {
                        service_unit_id: Some(build_lifecycle_unit_name(
                            LifecycleUnitNameConstructorParamsOverrides {
                                name: Some("other.unit".to_owned()),
                            },
                        )),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        )
    };
    let mismatched_auth_payload = LifecyclePayload {
        idempotency_key: build_execution_stage_idempotency_key(Default::default()),
        envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
            command: build_lifecycle_command_product(Default::default()),
            authorization: Some(build_mismatched_auth()),
        }),
    };

    // Act
    let err_scope = poll_ready(sub.invoke(
        LifecyclePortParams { plan_params: plan },
        wrong_scope_payload,
    ))?
    .err()
    .ok_or("CompensationExecution refused on InstallService")?;
    let err_insp_resume = poll_ready(sub.invoke(
        LifecyclePortParams {
            plan_params: inspect_lock_plan,
        },
        inspect_resume_payload,
    ))?
    .err()
    .ok_or("ResumeByKey refused on InspectLock")?;
    let err_cmd =
        poll_ready(sub.invoke(LifecyclePortParams { plan_params: plan }, bad_cmd_payload))?
            .err()
            .ok_or("malformed command refused")?;
    let err_auth = poll_ready(sub.invoke(
        LifecyclePortParams { plan_params: plan },
        mismatched_auth_payload,
    ))?
    .err()
    .ok_or("mismatched auth relation refused")?;

    // Assert
    assert_eq!(
        err_scope,
        expected_pre_custody_member_err(
            LifecyclePreCustodyDisposition::ValueRefusal,
            LifecycleSubstituteMemberError::ExecutionScopeRejected {
                operation: LifecycleOperationKind::InstallService,
                actual_scope: ExecutionIdempotencyScopeKind::SagaCompensation,
            },
            Some(build_single_use_lifecycle_authorization_product(
                Default::default()
            )),
        )
    );
    assert_eq!(
        err_scope.downcast_member_source::<LifecycleSubstituteMemberError>(),
        Some(&LifecycleSubstituteMemberError::ExecutionScopeRejected {
            operation: LifecycleOperationKind::InstallService,
            actual_scope: ExecutionIdempotencyScopeKind::SagaCompensation,
        })
    );
    assert_eq!(
        err_scope.into_unconsumed_authorization(),
        Some(build_single_use_lifecycle_authorization_product(
            Default::default()
        ))
    );

    assert_eq!(
        err_insp_resume,
        expected_pre_custody_member_err(
            LifecyclePreCustodyDisposition::ValueRefusal,
            LifecycleSubstituteMemberError::InspectionForbidsResumeByKey {
                operation: LifecycleInspectionOperation::InspectLock,
            },
            None,
        )
    );
    assert_eq!(
        err_insp_resume.downcast_member_source::<LifecycleSubstituteMemberError>(),
        Some(
            &LifecycleSubstituteMemberError::InspectionForbidsResumeByKey {
                operation: LifecycleInspectionOperation::InspectLock,
            }
        )
    );
    assert_eq!(err_insp_resume.into_unconsumed_authorization(), None);

    let expected_cmd_member = LifecycleSubstituteMemberError::ProductReceipt {
        slot: LifecycleReceiptSlot::Command,
        source: LifecycleDeclarationError::UnsupportedEncodingVersion { wire_code: 0xFF_u8 },
    };
    assert_eq!(
        err_cmd,
        expected_pre_custody_member_err(
            LifecyclePreCustodyDisposition::ValueRefusal,
            LifecycleSubstituteMemberError::ProductReceipt {
                slot: LifecycleReceiptSlot::Command,
                source: LifecycleDeclarationError::UnsupportedEncodingVersion {
                    wire_code: 0xFF_u8
                },
            },
            Some(build_single_use_lifecycle_authorization_product(
                Default::default()
            )),
        )
    );
    assert_eq!(
        err_cmd.downcast_member_source::<LifecycleSubstituteMemberError>(),
        Some(&expected_cmd_member)
    );
    assert_eq!(
        err_cmd.into_unconsumed_authorization(),
        Some(build_single_use_lifecycle_authorization_product(
            Default::default()
        ))
    );

    let expected_auth_member = LifecycleSubstituteMemberError::ProductReceipt {
        slot: LifecycleReceiptSlot::Authorization,
        source: LifecycleDeclarationError::AuthorizationCommandRelationMismatch,
    };
    assert_eq!(
        err_auth,
        expected_pre_custody_member_err(
            LifecyclePreCustodyDisposition::ValueRefusal,
            LifecycleSubstituteMemberError::ProductReceipt {
                slot: LifecycleReceiptSlot::Authorization,
                source: LifecycleDeclarationError::AuthorizationCommandRelationMismatch,
            },
            Some(build_mismatched_auth()),
        )
    );
    assert_eq!(
        err_auth.downcast_member_source::<LifecycleSubstituteMemberError>(),
        Some(&expected_auth_member)
    );
    assert_eq!(
        err_auth.into_unconsumed_authorization(),
        Some(build_mismatched_auth())
    );
    Ok(())
} // invoke_refuses_invalid_scope_inspection_resume_and_receipt_errors
