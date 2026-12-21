//! Port-contract checks 9–10 covering all five `reconcile_lifecycle` resolution paths (`AlreadySettledReplay`, `SettledFromHostObservation`, `ResumedThroughPort`, `SettledObservedConflict`, and `OperatorEscalationRequired`) for [`super::run_lifecycle_port_contract`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;

use crate::call::{LifecycleCallParams, call_lifecycle};
use crate::declaration::{
    LifecycleFinalityMode, LifecycleOperationKind, LifecycleStageAuthorizationSpec,
};
use crate::error::LifecycleDisposition;
use crate::reconcile::{
    DEFAULT_RECONCILE_SCAN_BATCH_LIMIT, LifecycleInspectTarget, LifecycleReconcileDeps,
    LifecycleReconcileMember, LifecycleReconcileParams, LifecycleReconcilePayload,
    LifecycleReconcileResolutionKind, LifecycleReconcileTarget, reconcile_lifecycle,
};

use super::contract_helpers::{
    ExpectedRefusalSpec, ServiceCommandBuildInput, advance_clock, apply_fault, build_plan,
    fresh_payload, make_call_deps, make_exec_key, make_lock_command, make_principal,
    make_service_command, make_unit_name, prepare_subject, select_scopes, verify_expected_refusal,
};
use super::interface_contract::LifecyclePortContractDeps;
use super::interface_errors::LifecyclePortContractError;
use super::interface_identifiers_and_errors::{
    LifecycleHostUnitKey, LifecyclePortContractCheck, LifecyclePortContractFaultMode,
};

struct ReconcileStepSpec {
    check: LifecyclePortContractCheck,
    stage_plan_params: crate::declaration::LifecycleStagePlanParams,
    stage_key: boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey,
    observed_at_unix_millis: u64,
    target_command: crate::declaration::LifecycleCommandProduct,
    expected_resolution: LifecycleReconcileResolutionKind,
}

struct ReconcileContext {
    member: crate::declaration::LifecycleIdentifier,
    store_call_params: idempotency_store_port::call::IdempotencyStoreCallParams,
    fingerprint_check: crate::reconcile::LifecycleFingerprintCheck,
}

async fn run_reconcile_and_assert(
    ctx: &ReconcileContext,
    reconcile_deps: &LifecycleReconcileDeps,
    spec: ReconcileStepSpec,
) -> Result<(), LifecyclePortContractError> {
    let outcome = reconcile_lifecycle(
        reconcile_deps,
        LifecycleReconcileParams {
            store_call_params: ctx.store_call_params.clone(),
            lifecycle_member: ctx.member,
            stage_plan_params: spec.stage_plan_params,
        },
        LifecycleReconcilePayload {
            run_key: spec.stage_key.into_stage_idempotency_key(),
            stage_key: spec.stage_key,
            observed_at_unix_millis: spec.observed_at_unix_millis,
            scan_batch_limit: DEFAULT_RECONCILE_SCAN_BATCH_LIMIT,
            lapsed_filter: None,
            expected_fingerprint: None,
            target: LifecycleReconcileTarget::InspectWithCommand(Box::new(
                LifecycleInspectTarget {
                    target_command: spec.target_command,
                    fingerprint_check: Some(ctx.fingerprint_check.clone()),
                },
            )),
        },
    )
    .await
    .map_err(|source| LifecyclePortContractError::Reconciliation {
        check: spec.check,
        source: Box::new(source),
    })?;
    let actual_resolution = outcome.resolution_kind();
    if actual_resolution != spec.expected_resolution {
        return Err(
            LifecyclePortContractError::ReconciliationResolutionMismatch {
                check: spec.check,
                expected_resolution: spec.expected_resolution,
                actual_resolution,
            },
        );
    }
    Ok(())
}

pub(super) async fn check_reconcile_host_applied_and_resumed(
    deps: &LifecyclePortContractDeps,
    initial_unix_millis: u64,
) -> Result<Option<usize>, LifecyclePortContractError> {
    let check = LifecyclePortContractCheck::LapsedLeaseReconciliationHostAppliedAndResumed;
    let subject = prepare_subject(deps, initial_unix_millis, check)?;
    if subject.fault_injector.is_none() {
        return Ok(None);
    }
    let declaration = subject.declaration.clone();
    let member = declaration.identifier();
    let scopes = select_scopes(&declaration);
    let primary_mode = declaration
        .accepted_finality_modes()
        .iter()
        .next()
        .copied()
        .unwrap_or(LifecycleFinalityMode::Compensable);
    let lock_plan = build_plan(
        &declaration,
        &scopes,
        LifecycleOperationKind::AcquireLock,
        primary_mode,
        LifecycleStageAuthorizationSpec::Absent,
    );
    let lease_duration = subject
        .store_call_params
        .plan_params
        .timing_policy()
        .lease_duration_millis();
    let lapse_step = lease_duration.saturating_add(1_000);
    let lock_ttl = lapse_step.saturating_add(30_000);
    let principal = make_principal(
        scopes.principal_id_form,
        0x27,
        check,
        LifecycleOperationKind::AcquireLock,
    )?;

    let reconcile_deps = LifecycleReconcileDeps {
        idempotency_store: subject.idempotency_store,
        lifecycle_members: BTreeMap::from([(
            member,
            LifecycleReconcileMember {
                declaration: declaration.clone(),
                port: subject.shared_port,
            },
        )]),
    };
    let reconcile_ctx = ReconcileContext {
        member,
        store_call_params: subject.store_call_params,
        fingerprint_check: subject.fingerprint_check,
    };
    let clock_driver = subject.clock_driver;
    let fault_injector = subject.fault_injector;
    let call_deps = make_call_deps(declaration, subject.call_port);
    let mut now = initial_unix_millis;

    // 1. AlreadySettledReplay
    let u_settled = make_unit_name("ct.rec.settled", check, LifecycleOperationKind::AcquireLock)?;
    let cmd_settled = make_lock_command(
        &scopes,
        LifecycleOperationKind::AcquireLock,
        principal.clone(),
        u_settled,
        lock_ttl,
        check,
    )?;
    let k_settled = make_exec_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        0x91,
        now,
        check,
        LifecycleOperationKind::AcquireLock,
    )?;
    let _ = call_lifecycle(
        &call_deps,
        LifecycleCallParams {
            identifier: member,
            plan_params: lock_plan,
        },
        fresh_payload(k_settled, cmd_settled.clone(), None),
    )
    .await
    .map_err(|source| LifecyclePortContractError::LifecycleInvocation {
        check,
        operation: LifecycleOperationKind::AcquireLock,
        source: Box::new(source),
    })?;
    run_reconcile_and_assert(
        &reconcile_ctx,
        &reconcile_deps,
        ReconcileStepSpec {
            check,
            stage_plan_params: lock_plan,
            stage_key: k_settled,
            observed_at_unix_millis: now,
            target_command: cmd_settled,
            expected_resolution: LifecycleReconcileResolutionKind::AlreadySettledReplay,
        },
    )
    .await?;

    // 2. SettledFromHostObservation (CrashAfterEffectBeforeSettle -> advance clock -> reconcile)
    let u_applied = make_unit_name("ct.rec.applied", check, LifecycleOperationKind::AcquireLock)?;
    let cmd_applied = make_lock_command(
        &scopes,
        LifecycleOperationKind::AcquireLock,
        principal.clone(),
        u_applied,
        lock_ttl,
        check,
    )?;
    let k_applied = make_exec_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        0x92,
        now,
        check,
        LifecycleOperationKind::AcquireLock,
    )?;
    apply_fault(
        fault_injector.as_ref(),
        LifecyclePortContractFaultMode::CrashAfterEffectBeforeSettle,
        None,
        check,
    )?;
    let applied_crash = call_lifecycle(
        &call_deps,
        LifecycleCallParams {
            identifier: member,
            plan_params: lock_plan,
        },
        fresh_payload(k_applied, cmd_applied.clone(), None),
    )
    .await;
    verify_expected_refusal(
        applied_crash,
        ExpectedRefusalSpec {
            check,
            operation: LifecycleOperationKind::AcquireLock,
            expected_disposition: LifecycleDisposition::AmbiguousInFlightFailure,
            expected_refusal: None,
            expected_single_use_present: false,
        },
    )?;
    apply_fault(
        fault_injector.as_ref(),
        LifecyclePortContractFaultMode::Normal,
        None,
        check,
    )?;
    now = advance_clock(&clock_driver, lapse_step, check)?;
    run_reconcile_and_assert(
        &reconcile_ctx,
        &reconcile_deps,
        ReconcileStepSpec {
            check,
            stage_plan_params: lock_plan,
            stage_key: k_applied,
            observed_at_unix_millis: now,
            target_command: cmd_applied,
            expected_resolution: LifecycleReconcileResolutionKind::SettledFromHostObservation,
        },
    )
    .await?;

    // 3. ResumedThroughPort (CrashAfterCustodyBeforeEffect -> advance clock -> reconcile)
    let u_resume = make_unit_name("ct.rec.resume", check, LifecycleOperationKind::AcquireLock)?;
    let cmd_resume = make_lock_command(
        &scopes,
        LifecycleOperationKind::AcquireLock,
        principal,
        u_resume,
        lock_ttl,
        check,
    )?;
    let k_resume = make_exec_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        0x93,
        now,
        check,
        LifecycleOperationKind::AcquireLock,
    )?;
    apply_fault(
        fault_injector.as_ref(),
        LifecyclePortContractFaultMode::CrashAfterCustodyBeforeEffect,
        None,
        check,
    )?;
    let resume_crash = call_lifecycle(
        &call_deps,
        LifecycleCallParams {
            identifier: member,
            plan_params: lock_plan,
        },
        fresh_payload(k_resume, cmd_resume.clone(), None),
    )
    .await;
    verify_expected_refusal(
        resume_crash,
        ExpectedRefusalSpec {
            check,
            operation: LifecycleOperationKind::AcquireLock,
            expected_disposition: LifecycleDisposition::AmbiguousInFlightFailure,
            expected_refusal: None,
            expected_single_use_present: false,
        },
    )?;
    apply_fault(
        fault_injector.as_ref(),
        LifecyclePortContractFaultMode::Normal,
        None,
        check,
    )?;
    now = advance_clock(&clock_driver, lapse_step, check)?;
    run_reconcile_and_assert(
        &reconcile_ctx,
        &reconcile_deps,
        ReconcileStepSpec {
            check,
            stage_plan_params: lock_plan,
            stage_key: k_resume,
            observed_at_unix_millis: now,
            target_command: cmd_resume,
            expected_resolution: LifecycleReconcileResolutionKind::ResumedThroughPort,
        },
    )
    .await?;

    Ok(Some(3))
}

pub(super) async fn check_reconcile_conflict_and_escalation(
    deps: &LifecyclePortContractDeps,
    initial_unix_millis: u64,
) -> Result<Option<usize>, LifecyclePortContractError> {
    let check = LifecyclePortContractCheck::LapsedLeaseReconciliationConflictAndEscalation;
    let subject = prepare_subject(deps, initial_unix_millis, check)?;
    if subject.fault_injector.is_none() {
        return Ok(None);
    }
    let declaration = subject.declaration.clone();
    let member = declaration.identifier();
    let scopes = select_scopes(&declaration);
    let primary_mode = declaration
        .accepted_finality_modes()
        .iter()
        .next()
        .copied()
        .unwrap_or(LifecycleFinalityMode::Compensable);
    let start_plan = build_plan(
        &declaration,
        &scopes,
        LifecycleOperationKind::StartService,
        primary_mode,
        LifecycleStageAuthorizationSpec::Absent,
    );
    let lease_duration = subject
        .store_call_params
        .plan_params
        .timing_policy()
        .lease_duration_millis();
    let lapse_step = lease_duration.saturating_add(1_000);
    let principal = make_principal(
        scopes.principal_id_form,
        0x28,
        check,
        LifecycleOperationKind::StartService,
    )?;

    let reconcile_deps = LifecycleReconcileDeps {
        idempotency_store: subject.idempotency_store,
        lifecycle_members: BTreeMap::from([(
            member,
            LifecycleReconcileMember {
                declaration: declaration.clone(),
                port: subject.shared_port,
            },
        )]),
    };
    let reconcile_ctx = ReconcileContext {
        member,
        store_call_params: subject.store_call_params,
        fingerprint_check: subject.fingerprint_check,
    };
    let clock_driver = subject.clock_driver;
    let fault_injector = subject.fault_injector;
    let call_deps = make_call_deps(declaration, subject.call_port);
    let mut now = initial_unix_millis;

    // 1. SettledObservedConflict (StartService crashed before effect on NotInstalled unit -> reconcile sees NotInstalled -> ObservedConflict)
    let u_conflict = make_unit_name(
        "ct.rec.conflict",
        check,
        LifecycleOperationKind::StartService,
    )?;
    let cmd_conflict = make_service_command(
        &scopes,
        ServiceCommandBuildInput {
            operation: LifecycleOperationKind::StartService,
            principal: principal.clone(),
            unit_name: u_conflict,
            enable_on_boot: true,
            check,
        },
    )?;
    let k_conflict = make_exec_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        0xA1,
        now,
        check,
        LifecycleOperationKind::StartService,
    )?;
    apply_fault(
        fault_injector.as_ref(),
        LifecyclePortContractFaultMode::CrashAfterCustodyBeforeEffect,
        None,
        check,
    )?;
    let crash1 = call_lifecycle(
        &call_deps,
        LifecycleCallParams {
            identifier: member,
            plan_params: start_plan,
        },
        fresh_payload(k_conflict, cmd_conflict.clone(), None),
    )
    .await;
    verify_expected_refusal(
        crash1,
        ExpectedRefusalSpec {
            check,
            operation: LifecycleOperationKind::StartService,
            expected_disposition: LifecycleDisposition::AmbiguousInFlightFailure,
            expected_refusal: None,
            expected_single_use_present: false,
        },
    )?;
    apply_fault(
        fault_injector.as_ref(),
        LifecyclePortContractFaultMode::Normal,
        None,
        check,
    )?;
    now = advance_clock(&clock_driver, lapse_step, check)?;
    run_reconcile_and_assert(
        &reconcile_ctx,
        &reconcile_deps,
        ReconcileStepSpec {
            check,
            stage_plan_params: start_plan,
            stage_key: k_conflict,
            observed_at_unix_millis: now,
            target_command: cmd_conflict,
            expected_resolution: LifecycleReconcileResolutionKind::SettledObservedConflict,
        },
    )
    .await?;

    // 2. OperatorEscalationRequired (StartService crashed before effect, then WedgedFailedRuntimeForEscalation applied -> reconcile sees Failed -> EscalationRequired)
    let u_esc = make_unit_name("ct.rec.esc", check, LifecycleOperationKind::StartService)?;
    let esc_unit_key = LifecycleHostUnitKey {
        host_platform: scopes.host_platform,
        privilege_scope: scopes.privilege_scope,
        lock_scope: scopes.lock_scope,
        principal_id_form: scopes.principal_id_form,
        service_unit_id: u_esc.clone(),
    };
    let cmd_esc = make_service_command(
        &scopes,
        ServiceCommandBuildInput {
            operation: LifecycleOperationKind::StartService,
            principal,
            unit_name: u_esc,
            enable_on_boot: true,
            check,
        },
    )?;
    let k_esc = make_exec_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        0xA2,
        now,
        check,
        LifecycleOperationKind::StartService,
    )?;
    apply_fault(
        fault_injector.as_ref(),
        LifecyclePortContractFaultMode::CrashAfterCustodyBeforeEffect,
        None,
        check,
    )?;
    let crash2 = call_lifecycle(
        &call_deps,
        LifecycleCallParams {
            identifier: member,
            plan_params: start_plan,
        },
        fresh_payload(k_esc, cmd_esc.clone(), None),
    )
    .await;
    verify_expected_refusal(
        crash2,
        ExpectedRefusalSpec {
            check,
            operation: LifecycleOperationKind::StartService,
            expected_disposition: LifecycleDisposition::AmbiguousInFlightFailure,
            expected_refusal: None,
            expected_single_use_present: false,
        },
    )?;
    apply_fault(
        fault_injector.as_ref(),
        LifecyclePortContractFaultMode::WedgedFailedRuntimeForEscalation,
        Some(esc_unit_key),
        check,
    )?;
    now = advance_clock(&clock_driver, lapse_step, check)?;
    run_reconcile_and_assert(
        &reconcile_ctx,
        &reconcile_deps,
        ReconcileStepSpec {
            check,
            stage_plan_params: start_plan,
            stage_key: k_esc,
            observed_at_unix_millis: now,
            target_command: cmd_esc,
            expected_resolution: LifecycleReconcileResolutionKind::OperatorEscalationRequired,
        },
    )
    .await?;

    Ok(Some(2))
}
