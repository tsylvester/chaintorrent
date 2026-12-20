//! Unit tests proving [`super::ILifecyclePort`] object safety, `Send + Sync` thread transferability, unified `invoke` dispatch, and single-use authorization move custody and pre-effect recovery (`SI-06`, `IC-03`).

use std::thread;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingToken, build_execution_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};

use crate::declaration::{
    LifecycleCommandProductConstructorParamsOverrides, LifecycleCommandView,
    LifecycleFamilyInputOverrides, LifecycleFamilyOutput, LifecycleHostPlatform,
    LifecycleIdentifier, LifecycleInspectionOperation, LifecycleInvocationEnvelope,
    LifecycleLockCommandViewOverrides, LifecycleLockScope, LifecycleLockStatus,
    LifecycleOperationKind, LifecycleOutcomeProductReceiptParams, LifecycleOutcomeView,
    LifecyclePrimaryMutationOperation, LifecyclePrivilegeScope, LifecycleSagaCompletionOperation,
    LifecycleServiceRegistrationState, LifecycleServiceRuntimeState,
    LifecycleStageAuthorizationSpec, LifecycleStageEffectSpec,
    LifecycleStagePlanVerifiedParamsOverrides,
    SingleUseLifecycleAuthorizationConstructorParamsOverrides, build_lifecycle_command_product,
    build_lifecycle_family_input, build_lifecycle_lock_command_view,
    build_lifecycle_stage_plan_params, build_single_use_lifecycle_authorization_product,
};
use crate::error::{
    LifecycleDisposition, LifecycleError, LifecycleErrorCause, LifecycleErrorConstructorParams,
    LifecycleErrorSpec, LifecycleErrorVerifiedParams, LifecyclePreCustodyDisposition,
    LifecycleReceiptSlot, LifecycleRecoveryAction, LifecycleRefusalDetail,
    LifecycleVerifiedPreCustodyRefusalDetail, SampleLifecycleMemberError,
    SampleLifecycleMemberErrorOverrides, build_sample_lifecycle_member_error,
};

use super::test::{ProbeLifecyclePort, ProbePortMode, poll_ready};
use super::{
    ILifecyclePort, LifecycleCallFuture, LifecyclePayloadOverrides, LifecyclePortParamsOverrides,
    build_lifecycle_payload, build_lifecycle_port_params,
};

fn assert_send<T: Send + ?Sized>() {}
fn assert_send_sync<T: Send + Sync + ?Sized>() {}

/// Covers: SI-06, IC-03
/// Contract: Box<dyn ILifecyclePort> and LifecycleCallFuture transfer safely across threads, commit single-use authorizations under DurableStoreCustody on Compensable InstallService, and emit provisional outcomes conforming to computed_outcome_form.
/// Arrange: a Box<dyn ILifecyclePort> probe, default Compensable InstallService LifecyclePortParams, and a matching Fresh LifecyclePayload moved into a worker thread.
/// Act: spawn a worker thread owning Box<dyn ILifecyclePort>, invoke the port, poll the returned LifecycleCallFuture to completion, and receipt-decode the returned LifecycleFamilyOutput.
/// Assert: dyn ILifecyclePort and Box<dyn ILifecyclePort> are Send + Sync, LifecycleCallFuture is Send, the cross-thread call succeeds with computed_outcome_form (provisional == true), and the decoded service outcome reports ProvisionalPendingFinalize with Linux UserPersistent and UserPrincipalSingleInstance scopes.
#[test]
fn dyn_port_box_and_send_future_transfer_across_threads_for_compensable_install()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let port: Box<dyn ILifecyclePort> = Box::new(ProbeLifecyclePort::new(ProbePortMode::Execute));
    let params = build_lifecycle_port_params(LifecyclePortParamsOverrides::default());
    let payload = build_lifecycle_payload(LifecyclePayloadOverrides::default());

    // Act
    let worker = thread::spawn(move || -> Result<LifecycleFamilyOutput, String> {
        let future = port.invoke(params, payload);
        let outcome = poll_ready(future).map_err(str::to_owned)?;
        outcome.map_err(|err| err.to_string())
    });
    let family_output = match worker.join() {
        Ok(res) => res?,
        Err(_) => return Err("lifecycle port worker thread panicked".into()),
    };
    let decoded = family_output
        .outcome
        .decode_receipt(LifecycleOutcomeProductReceiptParams {
            accepted_form: params.plan_params.computed_outcome_form(),
        })?;

    // Assert
    assert_send_sync::<dyn ILifecyclePort>();
    assert_send_sync::<Box<dyn ILifecyclePort>>();
    assert_send::<LifecycleCallFuture<'_>>();
    assert_eq!(
        family_output.outcome.form_descriptor(),
        params.plan_params.computed_outcome_form()
    );
    assert!(matches!(
        decoded,
        LifecycleOutcomeView::ServiceOutcome(ref service)
            if service.provisional
                && service.host_platform == LifecycleHostPlatform::Linux
                && service.privilege_scope == LifecyclePrivilegeScope::UserPersistent
                && service.lock_scope == LifecycleLockScope::UserPrincipalSingleInstance
                && service.registration_state
                    == LifecycleServiceRegistrationState::ProvisionalPendingFinalize
    ));
    Ok(())
} // dyn_port_box_and_send_future_transfer_across_threads_for_compensable_install

/// Covers: SI-06, IC-03
/// Contract: a single shared &dyn ILifecyclePort handle dispatches single-instance lock mutations, read-only lock inspections, and ResumeByKey saga finalizers across the unified invoke entrypoint without cloning self.
/// Arrange: one ProbeLifecyclePort borrowed as &dyn ILifecyclePort plus AcquireLock, InspectLock, and FinalizeService (ResumeByKey with SagaFinalizer key) call inputs.
/// Act: invoke AcquireLock, InspectLock, and FinalizeService sequentially through the same &dyn ILifecyclePort reference and receipt-decode all three outcomes.
/// Assert: AcquireLock emits a non-provisional HeldByCaller LockOutcome at FencingToken::initial(), InspectLock emits a non-provisional HeldByCaller LockOutcome, FinalizeService emits a non-provisional InstalledEnabled Running ServiceOutcome, and zero authorizations are committed when authorization slots are absent.
#[test]
fn dyn_port_ref_dispatches_single_instance_lock_and_saga_completion_over_unified_invoke()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let concrete = ProbeLifecyclePort::new(ProbePortMode::Execute);
    let port: &dyn ILifecyclePort = &concrete;

    let acquire_params = build_lifecycle_port_params(LifecyclePortParamsOverrides {
        plan_params: Some(build_lifecycle_stage_plan_params(
            LifecycleStagePlanVerifiedParamsOverrides {
                effect_spec: Some(LifecycleStageEffectSpec::ResumableMutation {
                    operation: LifecyclePrimaryMutationOperation::AcquireLock,
                    authorization: LifecycleStageAuthorizationSpec::Absent,
                    crash_repetition_admitted: true,
                }),
                ..LifecycleStagePlanVerifiedParamsOverrides::default()
            },
        )),
    });
    let acquire_cmd =
        build_lifecycle_command_product(LifecycleCommandProductConstructorParamsOverrides {
            view: Some(LifecycleCommandView::SingleInstanceLock(
                build_lifecycle_lock_command_view(LifecycleLockCommandViewOverrides {
                    operation: Some(LifecycleOperationKind::AcquireLock),
                    ..LifecycleLockCommandViewOverrides::default()
                }),
            )),
            ..LifecycleCommandProductConstructorParamsOverrides::default()
        });
    let acquire_payload = build_lifecycle_payload(LifecyclePayloadOverrides {
        envelope: Some(LifecycleInvocationEnvelope::Fresh(
            build_lifecycle_family_input(LifecycleFamilyInputOverrides {
                command: Some(acquire_cmd),
                authorization: Some(None),
            }),
        )),
        ..LifecyclePayloadOverrides::default()
    });

    let inspect_params = build_lifecycle_port_params(LifecyclePortParamsOverrides {
        plan_params: Some(build_lifecycle_stage_plan_params(
            LifecycleStagePlanVerifiedParamsOverrides {
                effect_spec: Some(LifecycleStageEffectSpec::Inspection {
                    operation: LifecycleInspectionOperation::InspectLock,
                }),
                ..LifecycleStagePlanVerifiedParamsOverrides::default()
            },
        )),
    });
    let inspect_cmd =
        build_lifecycle_command_product(LifecycleCommandProductConstructorParamsOverrides {
            view: Some(LifecycleCommandView::SingleInstanceLock(
                build_lifecycle_lock_command_view(LifecycleLockCommandViewOverrides {
                    operation: Some(LifecycleOperationKind::InspectLock),
                    ..LifecycleLockCommandViewOverrides::default()
                }),
            )),
            ..LifecycleCommandProductConstructorParamsOverrides::default()
        });
    let inspect_payload = build_lifecycle_payload(LifecyclePayloadOverrides {
        envelope: Some(LifecycleInvocationEnvelope::Fresh(
            build_lifecycle_family_input(LifecycleFamilyInputOverrides {
                command: Some(inspect_cmd),
                authorization: Some(None),
            }),
        )),
        ..LifecyclePayloadOverrides::default()
    });

    let finalize_params = build_lifecycle_port_params(LifecyclePortParamsOverrides {
        plan_params: Some(build_lifecycle_stage_plan_params(
            LifecycleStagePlanVerifiedParamsOverrides {
                effect_spec: Some(LifecycleStageEffectSpec::SagaCompletion {
                    operation: LifecycleSagaCompletionOperation::FinalizeService,
                    authorization: LifecycleStageAuthorizationSpec::Absent,
                    crash_repetition_admitted: true,
                }),
                ..LifecycleStagePlanVerifiedParamsOverrides::default()
            },
        )),
    });
    let finalize_payload = build_lifecycle_payload(LifecyclePayloadOverrides {
        idempotency_key: Some(build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
                ..ExecutionStageIdempotencyKeyConstructorParamsOverrides::default()
            },
        )),
        envelope: Some(LifecycleInvocationEnvelope::ResumeByKey),
    });

    // Act
    let acquire_out = poll_ready(port.invoke(acquire_params, acquire_payload))??;
    let inspect_out = poll_ready(port.invoke(inspect_params, inspect_payload))??;
    let finalize_out = poll_ready(port.invoke(finalize_params, finalize_payload))??;

    let acquire_view =
        acquire_out
            .outcome
            .decode_receipt(LifecycleOutcomeProductReceiptParams {
                accepted_form: acquire_params.plan_params.computed_outcome_form(),
            })?;
    let inspect_view =
        inspect_out
            .outcome
            .decode_receipt(LifecycleOutcomeProductReceiptParams {
                accepted_form: inspect_params.plan_params.computed_outcome_form(),
            })?;
    let finalize_view =
        finalize_out
            .outcome
            .decode_receipt(LifecycleOutcomeProductReceiptParams {
                accepted_form: finalize_params.plan_params.computed_outcome_form(),
            })?;

    // Assert
    assert!(matches!(
        acquire_view,
        LifecycleOutcomeView::LockOutcome(ref lock)
            if !lock.provisional
                && lock.lock_status == LifecycleLockStatus::HeldByCaller
                && lock.fencing_token == FencingToken::initial()
    ));
    assert!(matches!(
        inspect_view,
        LifecycleOutcomeView::LockOutcome(ref lock)
            if !lock.provisional && lock.lock_status == LifecycleLockStatus::HeldByCaller
    ));
    assert!(matches!(
        finalize_view,
        LifecycleOutcomeView::ServiceOutcome(ref service)
            if !service.provisional
                && service.registration_state == LifecycleServiceRegistrationState::InstalledEnabled
                && service.runtime_state == LifecycleServiceRuntimeState::Running
    ));
    assert_eq!(concrete.committed_count(), 0);
    Ok(())
} // dyn_port_ref_dispatches_single_instance_lock_and_saga_completion_over_unified_invoke

/// Covers: SI-06, IC-03
/// Contract: a pre-effect receipt form refusal across &dyn ILifecyclePort leaves the single-use authorization unconsumed, returns whole-equal ValueRefusal LifecycleError, and lets the caller recover and commit the authorization afterward.
/// Arrange: a ProbeLifecyclePort expecting DaemonService InstallService params paired with a Fresh payload carrying a SingleInstanceLock command and a SingleUseLifecycleAuthorizationProduct.
/// Act: invoke &dyn ILifecyclePort, compare the returned LifecycleError against the expected whole error, extract the unconsumed authorization, and commit it under DurableStoreCustody.
/// Assert: the returned LifecycleError equals the expected Command ReceiptFormRefusal ValueRefusal error, zero port commits occurred, recovery yields the intact authorization, and subsequent commit succeeds under DurableStoreCustody preserving the authorization form descriptor.
#[test]
fn dyn_port_pre_effect_form_refusal_recovers_unconsumed_single_use_authorization()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let concrete = ProbeLifecyclePort::new(ProbePortMode::Execute);
    let port: &dyn ILifecyclePort = &concrete;
    let params = build_lifecycle_port_params(LifecyclePortParamsOverrides::default());
    let mismatched_cmd =
        build_lifecycle_command_product(LifecycleCommandProductConstructorParamsOverrides {
            view: Some(LifecycleCommandView::SingleInstanceLock(
                build_lifecycle_lock_command_view(LifecycleLockCommandViewOverrides::default()),
            )),
            ..LifecycleCommandProductConstructorParamsOverrides::default()
        });
    let authorization = build_single_use_lifecycle_authorization_product(
        SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
    );
    let expected_authorization = build_single_use_lifecycle_authorization_product(
        SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
    );
    let expected_auth_form = authorization.form_descriptor();
    let payload = build_lifecycle_payload(LifecyclePayloadOverrides {
        envelope: Some(LifecycleInvocationEnvelope::Fresh(
            build_lifecycle_family_input(LifecycleFamilyInputOverrides {
                command: Some(mismatched_cmd),
                authorization: Some(Some(authorization)),
            }),
        )),
        ..LifecyclePayloadOverrides::default()
    });
    let expected_error = LifecycleError::new(LifecycleErrorVerifiedParams {
        spec: LifecycleErrorSpec::PreCustodyRefusal {
            disposition: LifecyclePreCustodyDisposition::ValueRefusal,
            detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
                expected_slot: LifecycleReceiptSlot::Command,
            },
            unconsumed_authorization: Some(expected_authorization),
        },
    });

    // Act
    let Err(actual_error) = poll_ready(port.invoke(params, payload))? else {
        return Err("mismatched command form must be refused before custody".into());
    };
    let matches_expected = actual_error == expected_error;
    let disposition = actual_error.disposition();
    let refusal_detail = actual_error.refusal_detail().cloned();
    let Some(recovered_auth) = actual_error.into_unconsumed_authorization() else {
        return Err("pre-effect refusal must return unconsumed authorization".into());
    };
    let commit_outcome = recovered_auth
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::DurableStoreCustody,
        })
        .map_err(|err| err.to_string())?;

    // Assert
    assert!(matches_expected);
    assert_eq!(disposition, LifecycleDisposition::ValueRefusal);
    assert_eq!(
        refusal_detail,
        Some(LifecycleRefusalDetail::ReceiptFormRefusal {
            expected_slot: LifecycleReceiptSlot::Command,
        })
    );
    assert_eq!(concrete.committed_count(), 0);
    assert_eq!(
        commit_outcome.commit_receipt.commit_mode,
        SingleUseCommitMode::DurableStoreCustody
    );
    assert_eq!(
        commit_outcome.authorization_view.form_descriptor(),
        expected_auth_form
    );
    Ok(())
} // dyn_port_pre_effect_form_refusal_recovers_unconsumed_single_use_authorization

/// Covers: SI-06, IC-03
/// Contract: a pre-effect opaque member failure across &dyn ILifecyclePort preserves the concrete member error for reference downcasting, yields RetryPreEffectLifecycleCall, and returns any unconsumed single-use authorization intact.
/// Arrange: a ProbeLifecyclePort configured with PreEffectMemberFailure carrying SampleLifecycleMemberError (Systemd, InstallService), default params, and a Fresh payload carrying a single-use authorization.
/// Act: invoke &dyn ILifecyclePort, compare the returned LifecycleError against the expected whole error, downcast the opaque member source by reference, and extract the unconsumed authorization.
/// Assert: whole LifecycleError equals expected PreEffectFailure, downcast_member_source yields SampleLifecycleMemberError (Systemd, InstallService), recovery_action equals RetryPreEffectLifecycleCall, the extracted authorization equals the original authorization, and zero port commits occurred.
#[test]
fn dyn_port_pre_effect_member_source_failure_preserves_opaque_source_and_authorization()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let member_error = build_sample_lifecycle_member_error(SampleLifecycleMemberErrorOverrides {
        adapter: Some(LifecycleIdentifier::Systemd),
        operation: Some(LifecycleOperationKind::InstallService),
    });
    let concrete = ProbeLifecyclePort::new(ProbePortMode::PreEffectMemberFailure(member_error));
    let port: &dyn ILifecyclePort = &concrete;
    let params = build_lifecycle_port_params(LifecyclePortParamsOverrides::default());
    let payload = build_lifecycle_payload(LifecyclePayloadOverrides::default());
    let expected_authorization = build_single_use_lifecycle_authorization_product(
        SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
    );
    let expected_error = LifecycleError::try_new(LifecycleErrorConstructorParams {
        disposition: LifecycleDisposition::PreEffectFailure,
        cause: LifecycleErrorCause::MemberSource(Box::new(member_error)),
        unconsumed_authorization: Some(build_single_use_lifecycle_authorization_product(
            SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
        )),
    })?;

    // Act
    let Err(actual_error) = poll_ready(port.invoke(params, payload))? else {
        return Err("configured pre-effect member failure must return Err".into());
    };
    let matches_expected = actual_error == expected_error;
    let downcasted = actual_error
        .downcast_member_source::<SampleLifecycleMemberError>()
        .copied();
    let recovery_action = actual_error.recovery_action();
    let recovered_auth = actual_error.into_unconsumed_authorization();

    // Assert
    assert!(matches_expected);
    assert_eq!(downcasted, Some(member_error));
    assert_eq!(
        recovery_action,
        LifecycleRecoveryAction::RetryPreEffectLifecycleCall
    );
    assert_eq!(recovered_auth, Some(expected_authorization));
    assert_eq!(concrete.committed_count(), 0);
    Ok(())
} // dyn_port_pre_effect_member_source_failure_preserves_opaque_source_and_authorization
