//! Port-contract checks 7–8 covering idempotent replay/mismatch/live-lease conflicts and pre-custody/strict-prerequisite single-use recovery for [`super::run_lifecycle_port_contract`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;

use crate::call::{LifecycleCallParams, call_lifecycle};
use crate::declaration::{
    LifecycleFinalityMode, LifecycleInvocationEnvelope, LifecycleOperationKind,
    LifecycleStageAuthorizationSpec,
};
use crate::error::{LifecycleDisposition, LifecycleRefusalKind};
use crate::port::LifecyclePayload;

use super::contract_helpers::{
    ExpectedRefusalSpec, ServiceCommandBuildInput, apply_fault, build_plan, fresh_payload,
    make_call_deps, make_exec_key, make_lock_command, make_presence_auth, make_principal,
    make_service_command, make_unit_name, prepare_subject, presence_auth_spec_if_admitted,
    select_scopes, verify_expected_refusal,
};
use super::interface_contract::LifecyclePortContractDeps;
use super::interface_errors::LifecyclePortContractError;
use super::interface_identifiers_and_errors::{
    LifecyclePortContractCheck, LifecyclePortContractFaultMode,
};

pub(super) async fn check_idempotent_replay_mismatch_and_live_lease(
    deps: &LifecyclePortContractDeps,
    initial_unix_millis: u64,
) -> Result<usize, LifecyclePortContractError> {
    let check = LifecyclePortContractCheck::IdempotentReplayKeyMismatchAndLiveLeaseConflict;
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
    let has_fault_injector = subject.fault_injector.is_some();
    let fault_injector = subject.fault_injector;
    let principal = make_principal(
        scopes.principal_id_form,
        0x25,
        check,
        LifecycleOperationKind::AcquireLock,
    )?;
    let unit_a = make_unit_name("ct.replay.a", check, LifecycleOperationKind::AcquireLock)?;
    let unit_b = make_unit_name("ct.replay.b", check, LifecycleOperationKind::AcquireLock)?;
    let plan = build_plan(
        &declaration,
        &scopes,
        LifecycleOperationKind::AcquireLock,
        primary_mode,
        LifecycleStageAuthorizationSpec::Absent,
    );
    let call_deps = make_call_deps(declaration, subject.call_port);
    let key1 = make_exec_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        0x71,
        initial_unix_millis,
        check,
        LifecycleOperationKind::AcquireLock,
    )?;
    let cmd_a = make_lock_command(
        &scopes,
        LifecycleOperationKind::AcquireLock,
        principal.clone(),
        unit_a,
        10_000,
        check,
    )?;
    let cmd_b = make_lock_command(
        &scopes,
        LifecycleOperationKind::AcquireLock,
        principal.clone(),
        unit_b,
        10_000,
        check,
    )?;

    let out1 = call_lifecycle(
        &call_deps,
        LifecycleCallParams {
            identifier: member,
            plan_params: plan,
        },
        fresh_payload(key1, cmd_a.clone(), None),
    )
    .await
    .map_err(|source| LifecyclePortContractError::LifecycleInvocation {
        check,
        operation: LifecycleOperationKind::AcquireLock,
        source: Box::new(source),
    })?;
    let out2 = call_lifecycle(
        &call_deps,
        LifecycleCallParams {
            identifier: member,
            plan_params: plan,
        },
        fresh_payload(key1, cmd_a, None),
    )
    .await
    .map_err(|source| LifecyclePortContractError::LifecycleInvocation {
        check,
        operation: LifecycleOperationKind::AcquireLock,
        source: Box::new(source),
    })?;
    let out3 = call_lifecycle(
        &call_deps,
        LifecycleCallParams {
            identifier: member,
            plan_params: plan,
        },
        LifecyclePayload {
            idempotency_key: key1,
            envelope: LifecycleInvocationEnvelope::ResumeByKey,
        },
    )
    .await
    .map_err(|source| LifecyclePortContractError::LifecycleInvocation {
        check,
        operation: LifecycleOperationKind::AcquireLock,
        source: Box::new(source),
    })?;
    if out1 != out2 || out1 != out3 {
        return Err(LifecyclePortContractError::OutcomeOrStateMismatch {
            check,
            operation: LifecycleOperationKind::AcquireLock,
        });
    }

    let mismatch_res = call_lifecycle(
        &call_deps,
        LifecycleCallParams {
            identifier: member,
            plan_params: plan,
        },
        fresh_payload(key1, cmd_b, None),
    )
    .await;
    verify_expected_refusal(
        mismatch_res,
        ExpectedRefusalSpec {
            check,
            operation: LifecycleOperationKind::AcquireLock,
            expected_disposition: LifecycleDisposition::ValueRefusal,
            expected_refusal: Some(LifecycleRefusalKind::KeyPayloadMismatch),
            expected_single_use_present: false,
        },
    )?;

    let mut cases = 4_usize;
    if has_fault_injector {
        let key2 = make_exec_key(
            ExecutionIdempotencyScopeKind::StageExecution,
            0x72,
            initial_unix_millis,
            check,
            LifecycleOperationKind::AcquireLock,
        )?;
        let unit_c = make_unit_name("ct.live.lease", check, LifecycleOperationKind::AcquireLock)?;
        let cmd_c = make_lock_command(
            &scopes,
            LifecycleOperationKind::AcquireLock,
            principal,
            unit_c,
            10_000,
            check,
        )?;
        apply_fault(
            fault_injector.as_ref(),
            LifecyclePortContractFaultMode::CrashAfterCustodyBeforeEffect,
            None,
            check,
        )?;
        let crash_res = call_lifecycle(
            &call_deps,
            LifecycleCallParams {
                identifier: member,
                plan_params: plan,
            },
            fresh_payload(key2, cmd_c, None),
        )
        .await;
        verify_expected_refusal(
            crash_res,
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
        let live_res = call_lifecycle(
            &call_deps,
            LifecycleCallParams {
                identifier: member,
                plan_params: plan,
            },
            LifecyclePayload {
                idempotency_key: key2,
                envelope: LifecycleInvocationEnvelope::ResumeByKey,
            },
        )
        .await;
        verify_expected_refusal(
            live_res,
            ExpectedRefusalSpec {
                check,
                operation: LifecycleOperationKind::AcquireLock,
                expected_disposition: LifecycleDisposition::ValueRefusal,
                expected_refusal: Some(LifecycleRefusalKind::LiveLeaseConflict),
                expected_single_use_present: false,
            },
        )?;
        cases = cases.saturating_add(2);
    }

    Ok(cases)
}

pub(super) async fn check_pre_custody_and_strict_single_use_recovery(
    deps: &LifecyclePortContractDeps,
    initial_unix_millis: u64,
) -> Result<Option<usize>, LifecyclePortContractError> {
    let check = LifecyclePortContractCheck::PreCustodyAndStrictPrerequisiteSingleUseRecovery;
    let subject = prepare_subject(deps, initial_unix_millis, check)?;
    if subject.fault_injector.is_none() {
        return Ok(None);
    }
    let declaration = subject.declaration.clone();
    let member = declaration.identifier();
    let scopes = select_scopes(&declaration);
    let Some(auth_spec) = presence_auth_spec_if_admitted(&declaration, &scopes) else {
        return Ok(None);
    };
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
        auth_spec,
    );
    let principal = make_principal(
        scopes.principal_id_form,
        0x26,
        check,
        LifecycleOperationKind::StartService,
    )?;
    let unit = make_unit_name("ct.strict.svc", check, LifecycleOperationKind::StartService)?;
    let fault_injector = subject.fault_injector;
    let call_deps = make_call_deps(declaration, subject.call_port);

    // 1. SupervisorUnavailableBeforeCustody -> PreEffectFailure + unconsumed auth
    apply_fault(
        fault_injector.as_ref(),
        LifecyclePortContractFaultMode::SupervisorUnavailableBeforeCustody,
        None,
        check,
    )?;
    let cmd1 = make_service_command(
        &scopes,
        ServiceCommandBuildInput {
            operation: LifecycleOperationKind::StartService,
            principal: principal.clone(),
            unit_name: unit.clone(),
            enable_on_boot: true,
            check,
        },
    )?;
    let auth1 = make_presence_auth(
        &scopes,
        principal.clone(),
        unit.clone(),
        initial_unix_millis,
        0xA1,
        check,
        LifecycleOperationKind::StartService,
    )?;
    let res1 = call_lifecycle(
        &call_deps,
        LifecycleCallParams {
            identifier: member,
            plan_params: start_plan,
        },
        fresh_payload(
            make_exec_key(
                ExecutionIdempotencyScopeKind::StageExecution,
                0x81,
                initial_unix_millis,
                check,
                LifecycleOperationKind::StartService,
            )?,
            cmd1,
            Some(auth1),
        ),
    )
    .await;
    verify_expected_refusal(
        res1,
        ExpectedRefusalSpec {
            check,
            operation: LifecycleOperationKind::StartService,
            expected_disposition: LifecycleDisposition::PreEffectFailure,
            expected_refusal: None,
            expected_single_use_present: true,
        },
    )?;

    // 2. PrivilegeRefusedBeforeCustody -> ValueRefusal + unconsumed auth
    apply_fault(
        fault_injector.as_ref(),
        LifecyclePortContractFaultMode::PrivilegeRefusedBeforeCustody,
        None,
        check,
    )?;
    let cmd2 = make_service_command(
        &scopes,
        ServiceCommandBuildInput {
            operation: LifecycleOperationKind::StartService,
            principal: principal.clone(),
            unit_name: unit.clone(),
            enable_on_boot: true,
            check,
        },
    )?;
    let auth2 = make_presence_auth(
        &scopes,
        principal.clone(),
        unit.clone(),
        initial_unix_millis,
        0xA2,
        check,
        LifecycleOperationKind::StartService,
    )?;
    let res2 = call_lifecycle(
        &call_deps,
        LifecycleCallParams {
            identifier: member,
            plan_params: start_plan,
        },
        fresh_payload(
            make_exec_key(
                ExecutionIdempotencyScopeKind::StageExecution,
                0x82,
                initial_unix_millis,
                check,
                LifecycleOperationKind::StartService,
            )?,
            cmd2,
            Some(auth2),
        ),
    )
    .await;
    verify_expected_refusal(
        res2,
        ExpectedRefusalSpec {
            check,
            operation: LifecycleOperationKind::StartService,
            expected_disposition: LifecycleDisposition::ValueRefusal,
            expected_refusal: None,
            expected_single_use_present: true,
        },
    )?;

    // 3. StrictPrerequisiteBeforeEffect -> ValueRefusal + unconsumed auth, followed by ReplayedFailure zero-wrapper replay
    apply_fault(
        fault_injector.as_ref(),
        LifecyclePortContractFaultMode::StrictPrerequisiteBeforeEffect,
        None,
        check,
    )?;
    let k_strict = make_exec_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        0x83,
        initial_unix_millis,
        check,
        LifecycleOperationKind::StartService,
    )?;
    let cmd3 = make_service_command(
        &scopes,
        ServiceCommandBuildInput {
            operation: LifecycleOperationKind::StartService,
            principal: principal.clone(),
            unit_name: unit.clone(),
            enable_on_boot: true,
            check,
        },
    )?;
    let auth3 = make_presence_auth(
        &scopes,
        principal,
        unit,
        initial_unix_millis,
        0xA3,
        check,
        LifecycleOperationKind::StartService,
    )?;
    let res3 = call_lifecycle(
        &call_deps,
        LifecycleCallParams {
            identifier: member,
            plan_params: start_plan,
        },
        fresh_payload(k_strict, cmd3, Some(auth3)),
    )
    .await;
    verify_expected_refusal(
        res3,
        ExpectedRefusalSpec {
            check,
            operation: LifecycleOperationKind::StartService,
            expected_disposition: LifecycleDisposition::ValueRefusal,
            expected_refusal: None,
            expected_single_use_present: true,
        },
    )?;

    apply_fault(
        fault_injector.as_ref(),
        LifecyclePortContractFaultMode::Normal,
        None,
        check,
    )?;
    let res4 = call_lifecycle(
        &call_deps,
        LifecycleCallParams {
            identifier: member,
            plan_params: start_plan,
        },
        LifecyclePayload {
            idempotency_key: k_strict,
            envelope: LifecycleInvocationEnvelope::ResumeByKey,
        },
    )
    .await;
    verify_expected_refusal(
        res4,
        ExpectedRefusalSpec {
            check,
            operation: LifecycleOperationKind::StartService,
            expected_disposition: LifecycleDisposition::ValueRefusal,
            expected_refusal: Some(LifecycleRefusalKind::ReplayedFailure),
            expected_single_use_present: false,
        },
    )?;

    Ok(Some(4))
}
