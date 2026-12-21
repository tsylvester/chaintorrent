//! Port-contract checks 3–5 covering single-instance lock contention/TTL expiry, `Compensable` install+finalize, and `Compensable` install+compensate for [`super::run_lifecycle_port_contract`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;

use crate::declaration::{
    LifecycleFinalityMode, LifecycleInspectionOperation, LifecycleLockStatus,
    LifecycleOperationKind, LifecycleOutcomeView, LifecycleServiceRegistrationState,
    LifecycleServiceRuntimeState, LifecycleStageAuthorizationSpec,
};
use crate::error::LifecycleDisposition;
use crate::port::LifecyclePortParams;

use super::contract_helpers::{
    ExpectedRefusalSpec, ServiceCommandBuildInput, advance_clock, build_plan, decode_outcome,
    fresh_payload, inspection_plan, invoke_ok, make_call_deps, make_exec_key, make_lock_command,
    make_principal, make_service_command, make_unit_name, prepare_subject, select_scopes,
    verify_expected_refusal,
};
use super::interface_contract::LifecyclePortContractDeps;
use super::interface_errors::LifecyclePortContractError;
use super::interface_identifiers_and_errors::LifecyclePortContractCheck;

pub(super) async fn check_single_instance_lock_contention_and_ttl(
    deps: &LifecyclePortContractDeps,
    initial_unix_millis: u64,
) -> Result<usize, LifecyclePortContractError> {
    let check = LifecyclePortContractCheck::SingleInstanceLockContentionAndTtlExpiry;
    let subject = prepare_subject(deps, initial_unix_millis, check)?;
    let declaration = subject.declaration.clone();
    let member = declaration.identifier();
    let scopes = select_scopes(&declaration);
    let primary_mode = declaration
        .accepted_finality_modes()
        .iter()
        .next()
        .copied()
        .unwrap_or(LifecycleFinalityMode::Compensable);
    let principal = make_principal(
        scopes.principal_id_form,
        0x21,
        check,
        LifecycleOperationKind::AcquireLock,
    )?;
    let lock_unit = make_unit_name(
        "ct.contract.lock",
        check,
        LifecycleOperationKind::AcquireLock,
    )?;

    let acquire_plan = build_plan(
        &declaration,
        &scopes,
        LifecycleOperationKind::AcquireLock,
        primary_mode,
        LifecycleStageAuthorizationSpec::Absent,
    );
    let release_plan = build_plan(
        &declaration,
        &scopes,
        LifecycleOperationKind::ReleaseLock,
        primary_mode,
        LifecycleStageAuthorizationSpec::Absent,
    );
    let inspect_plan = inspection_plan(
        &declaration,
        &scopes,
        LifecycleInspectionOperation::InspectLock,
    );
    let clock_driver = subject.clock_driver;
    let call_deps = make_call_deps(declaration, subject.call_port);
    let competing = subject.competing_port;

    // 1. Primary acquires lock with 2_000 ms TTL
    let acq_cmd = make_lock_command(
        &scopes,
        LifecycleOperationKind::AcquireLock,
        principal.clone(),
        lock_unit.clone(),
        2_000,
        check,
    )?;
    let k1 = make_exec_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        0x31,
        initial_unix_millis,
        check,
        LifecycleOperationKind::AcquireLock,
    )?;
    let acq_view = invoke_ok(
        &call_deps,
        member,
        acquire_plan,
        fresh_payload(k1, acq_cmd.clone(), None),
        check,
    )
    .await?;
    if !matches!(
        acq_view,
        LifecycleOutcomeView::LockOutcome(ref v) if v.lock_status == LifecycleLockStatus::HeldByCaller
    ) {
        return Err(LifecyclePortContractError::OutcomeOrStateMismatch {
            check,
            operation: LifecycleOperationKind::AcquireLock,
        });
    }

    // 2. Competing peer inspects lock -> HeldByOtherInstance, and AcquireLock refuses
    let insp_cmd = make_lock_command(
        &scopes,
        LifecycleOperationKind::InspectLock,
        principal.clone(),
        lock_unit.clone(),
        2_000,
        check,
    )?;
    let k_insp = make_exec_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        0x32,
        initial_unix_millis,
        check,
        LifecycleOperationKind::InspectLock,
    )?;
    let peer_insp = competing
        .invoke(
            LifecyclePortParams {
                plan_params: inspect_plan,
            },
            fresh_payload(k_insp, insp_cmd.clone(), None),
        )
        .await
        .map_err(|source| LifecyclePortContractError::LifecycleInvocation {
            check,
            operation: LifecycleOperationKind::InspectLock,
            source: Box::new(source),
        })?;
    let peer_insp_view = decode_outcome(&peer_insp, inspect_plan, check)?;
    if !matches!(
        peer_insp_view,
        LifecycleOutcomeView::LockOutcome(ref v) if v.lock_status == LifecycleLockStatus::HeldByOtherInstance
    ) {
        return Err(LifecyclePortContractError::OutcomeOrStateMismatch {
            check,
            operation: LifecycleOperationKind::InspectLock,
        });
    }

    let k_contend = make_exec_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        0x33,
        initial_unix_millis,
        check,
        LifecycleOperationKind::AcquireLock,
    )?;
    let contend_res = competing
        .invoke(
            LifecyclePortParams {
                plan_params: acquire_plan,
            },
            fresh_payload(k_contend, acq_cmd.clone(), None),
        )
        .await;
    verify_expected_refusal(
        contend_res,
        ExpectedRefusalSpec {
            check,
            operation: LifecycleOperationKind::AcquireLock,
            expected_disposition: LifecycleDisposition::ValueRefusal,
            expected_refusal: None,
            expected_single_use_present: false,
        },
    )?;

    // 3. Advance clock past 2_000 ms TTL -> competing peer takes over and releases
    let now_after = advance_clock(&clock_driver, 2_500, check)?;
    let k_takeover = make_exec_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        0x34,
        now_after,
        check,
        LifecycleOperationKind::AcquireLock,
    )?;
    let takeover_out = competing
        .invoke(
            LifecyclePortParams {
                plan_params: acquire_plan,
            },
            fresh_payload(k_takeover, acq_cmd, None),
        )
        .await
        .map_err(|source| LifecyclePortContractError::LifecycleInvocation {
            check,
            operation: LifecycleOperationKind::AcquireLock,
            source: Box::new(source),
        })?;
    let takeover_view = decode_outcome(&takeover_out, acquire_plan, check)?;
    if !matches!(
        takeover_view,
        LifecycleOutcomeView::LockOutcome(ref v) if v.lock_status == LifecycleLockStatus::HeldByCaller
    ) {
        return Err(LifecyclePortContractError::OutcomeOrStateMismatch {
            check,
            operation: LifecycleOperationKind::AcquireLock,
        });
    }

    let rel_cmd = make_lock_command(
        &scopes,
        LifecycleOperationKind::ReleaseLock,
        principal,
        lock_unit,
        2_000,
        check,
    )?;
    let k_rel = make_exec_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        0x35,
        now_after,
        check,
        LifecycleOperationKind::ReleaseLock,
    )?;
    let rel_out = competing
        .invoke(
            LifecyclePortParams {
                plan_params: release_plan,
            },
            fresh_payload(k_rel, rel_cmd, None),
        )
        .await
        .map_err(|source| LifecyclePortContractError::LifecycleInvocation {
            check,
            operation: LifecycleOperationKind::ReleaseLock,
            source: Box::new(source),
        })?;
    let rel_view = decode_outcome(&rel_out, release_plan, check)?;
    if !matches!(
        rel_view,
        LifecycleOutcomeView::LockOutcome(ref v) if v.lock_status == LifecycleLockStatus::Unlocked
    ) {
        return Err(LifecyclePortContractError::OutcomeOrStateMismatch {
            check,
            operation: LifecycleOperationKind::ReleaseLock,
        });
    }

    Ok(5)
}

struct ServiceStepParams<'a> {
    call_deps: &'a crate::call::LifecycleCallDeps,
    member: crate::declaration::LifecycleIdentifier,
    scopes: &'a super::contract_helpers::SelectedScopes,
    plan: crate::declaration::LifecycleStagePlanParams,
    scope_kind: ExecutionIdempotencyScopeKind,
    key_tag: u8,
    initial_unix_millis: u64,
    principal: protocol_products::deployment_identity::PrincipalId,
    unit_name: crate::declaration::LifecycleUnitName,
    enable_on_boot: bool,
    check: LifecyclePortContractCheck,
}

async fn run_service_step(
    step: ServiceStepParams<'_>,
) -> Result<LifecycleOutcomeView, LifecyclePortContractError> {
    let operation = step.plan.operation();
    let cmd = make_service_command(
        step.scopes,
        ServiceCommandBuildInput {
            operation,
            principal: step.principal,
            unit_name: step.unit_name,
            enable_on_boot: step.enable_on_boot,
            check: step.check,
        },
    )?;
    let key = make_exec_key(
        step.scope_kind,
        step.key_tag,
        step.initial_unix_millis,
        step.check,
        operation,
    )?;
    invoke_ok(
        step.call_deps,
        step.member,
        step.plan,
        fresh_payload(key, cmd, None),
        step.check,
    )
    .await
}

pub(super) async fn check_compensable_install_and_finalize(
    deps: &LifecyclePortContractDeps,
    initial_unix_millis: u64,
) -> Result<Option<usize>, LifecyclePortContractError> {
    let check = LifecyclePortContractCheck::CompensableServiceInstallAndFinalizeTransition;
    let subject = prepare_subject(deps, initial_unix_millis, check)?;
    let declaration = subject.declaration.clone();
    if !declaration
        .accepted_finality_modes()
        .contains(&LifecycleFinalityMode::Compensable)
        || !declaration
            .accepted_operations()
            .contains(&LifecycleOperationKind::FinalizeService)
    {
        return Ok(None);
    }
    let member = declaration.identifier();
    let scopes = select_scopes(&declaration);
    let principal = make_principal(
        scopes.principal_id_form,
        0x22,
        check,
        LifecycleOperationKind::InstallService,
    )?;
    let unit = make_unit_name(
        "ct.comp.finalize",
        check,
        LifecycleOperationKind::InstallService,
    )?;
    let install_plan = build_plan(
        &declaration,
        &scopes,
        LifecycleOperationKind::InstallService,
        LifecycleFinalityMode::Compensable,
        LifecycleStageAuthorizationSpec::Absent,
    );
    let finalize_plan = build_plan(
        &declaration,
        &scopes,
        LifecycleOperationKind::FinalizeService,
        LifecycleFinalityMode::Resumable,
        LifecycleStageAuthorizationSpec::Absent,
    );
    let inspect_plan = inspection_plan(
        &declaration,
        &scopes,
        LifecycleInspectionOperation::InspectService,
    );
    let call_deps = make_call_deps(declaration, subject.call_port);

    let inst_view = run_service_step(ServiceStepParams {
        call_deps: &call_deps,
        member,
        scopes: &scopes,
        plan: install_plan,
        scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
        key_tag: 0x41,
        initial_unix_millis,
        principal: principal.clone(),
        unit_name: unit.clone(),
        enable_on_boot: true,
        check,
    })
    .await?;
    if !matches!(
        inst_view,
        LifecycleOutcomeView::ServiceOutcome(ref v)
            if v.provisional
                && v.registration_state
                    == LifecycleServiceRegistrationState::ProvisionalPendingFinalize
    ) {
        return Err(LifecyclePortContractError::OutcomeOrStateMismatch {
            check,
            operation: LifecycleOperationKind::InstallService,
        });
    }

    let fin_view = run_service_step(ServiceStepParams {
        call_deps: &call_deps,
        member,
        scopes: &scopes,
        plan: finalize_plan,
        scope_kind: ExecutionIdempotencyScopeKind::SagaFinalizer,
        key_tag: 0x42,
        initial_unix_millis,
        principal: principal.clone(),
        unit_name: unit.clone(),
        enable_on_boot: true,
        check,
    })
    .await?;
    if !matches!(
        fin_view,
        LifecycleOutcomeView::ServiceOutcome(ref v)
            if !v.provisional
                && v.registration_state == LifecycleServiceRegistrationState::InstalledEnabled
    ) {
        return Err(LifecyclePortContractError::OutcomeOrStateMismatch {
            check,
            operation: LifecycleOperationKind::FinalizeService,
        });
    }

    let insp_view = run_service_step(ServiceStepParams {
        call_deps: &call_deps,
        member,
        scopes: &scopes,
        plan: inspect_plan,
        scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
        key_tag: 0x43,
        initial_unix_millis,
        principal,
        unit_name: unit,
        enable_on_boot: true,
        check,
    })
    .await?;
    if !matches!(
        insp_view,
        LifecycleOutcomeView::ServiceOutcome(ref v)
            if v.registration_state == LifecycleServiceRegistrationState::InstalledEnabled
    ) {
        return Err(LifecyclePortContractError::OutcomeOrStateMismatch {
            check,
            operation: LifecycleOperationKind::InspectService,
        });
    }

    Ok(Some(3))
}

pub(super) async fn check_compensable_install_and_compensate(
    deps: &LifecyclePortContractDeps,
    initial_unix_millis: u64,
) -> Result<Option<usize>, LifecyclePortContractError> {
    let check = LifecyclePortContractCheck::CompensableServiceInstallAndCompensateRollback;
    let subject = prepare_subject(deps, initial_unix_millis, check)?;
    let declaration = subject.declaration.clone();
    if !declaration
        .accepted_finality_modes()
        .contains(&LifecycleFinalityMode::Compensable)
        || !declaration
            .accepted_operations()
            .contains(&LifecycleOperationKind::CompensateService)
    {
        return Ok(None);
    }
    let member = declaration.identifier();
    let scopes = select_scopes(&declaration);
    let principal = make_principal(
        scopes.principal_id_form,
        0x23,
        check,
        LifecycleOperationKind::InstallService,
    )?;
    let unit = make_unit_name(
        "ct.comp.rollback",
        check,
        LifecycleOperationKind::InstallService,
    )?;
    let install_plan = build_plan(
        &declaration,
        &scopes,
        LifecycleOperationKind::InstallService,
        LifecycleFinalityMode::Compensable,
        LifecycleStageAuthorizationSpec::Absent,
    );
    let compensate_plan = build_plan(
        &declaration,
        &scopes,
        LifecycleOperationKind::CompensateService,
        LifecycleFinalityMode::Resumable,
        LifecycleStageAuthorizationSpec::Absent,
    );
    let inspect_plan = inspection_plan(
        &declaration,
        &scopes,
        LifecycleInspectionOperation::InspectService,
    );
    let call_deps = make_call_deps(declaration, subject.call_port);

    let inst_view = run_service_step(ServiceStepParams {
        call_deps: &call_deps,
        member,
        scopes: &scopes,
        plan: install_plan,
        scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
        key_tag: 0x51,
        initial_unix_millis,
        principal: principal.clone(),
        unit_name: unit.clone(),
        enable_on_boot: true,
        check,
    })
    .await?;
    if !matches!(
        inst_view,
        LifecycleOutcomeView::ServiceOutcome(ref v)
            if v.registration_state == LifecycleServiceRegistrationState::ProvisionalPendingFinalize
    ) {
        return Err(LifecyclePortContractError::OutcomeOrStateMismatch {
            check,
            operation: LifecycleOperationKind::InstallService,
        });
    }

    let comp_view = run_service_step(ServiceStepParams {
        call_deps: &call_deps,
        member,
        scopes: &scopes,
        plan: compensate_plan,
        scope_kind: ExecutionIdempotencyScopeKind::SagaCompensation,
        key_tag: 0x52,
        initial_unix_millis,
        principal: principal.clone(),
        unit_name: unit.clone(),
        enable_on_boot: false,
        check,
    })
    .await?;
    if !matches!(
        comp_view,
        LifecycleOutcomeView::ServiceOutcome(ref v)
            if v.registration_state == LifecycleServiceRegistrationState::NotInstalled
                && v.runtime_state == LifecycleServiceRuntimeState::Stopped
                && v.active_binary_commitment.is_none()
    ) {
        return Err(LifecyclePortContractError::OutcomeOrStateMismatch {
            check,
            operation: LifecycleOperationKind::CompensateService,
        });
    }

    let insp_view = run_service_step(ServiceStepParams {
        call_deps: &call_deps,
        member,
        scopes: &scopes,
        plan: inspect_plan,
        scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
        key_tag: 0x53,
        initial_unix_millis,
        principal,
        unit_name: unit,
        enable_on_boot: false,
        check,
    })
    .await?;
    if !matches!(
        insp_view,
        LifecycleOutcomeView::ServiceOutcome(ref v)
            if v.registration_state == LifecycleServiceRegistrationState::NotInstalled
                && v.runtime_state == LifecycleServiceRuntimeState::Stopped
    ) {
        return Err(LifecyclePortContractError::OutcomeOrStateMismatch {
            check,
            operation: LifecycleOperationKind::InspectService,
        });
    }

    Ok(Some(3))
}
