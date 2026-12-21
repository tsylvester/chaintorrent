//! Port-contract check 6 covering `Resumable` daemon service lifecycle, reboot enablement, and removal for [`super::run_lifecycle_port_contract`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;

use crate::declaration::{
    LifecycleFinalityMode, LifecycleOperationKind, LifecycleOutcomeView,
    LifecycleServiceRegistrationState, LifecycleServiceRuntimeState,
    LifecycleStageAuthorizationSpec,
};

use super::contract_helpers::{
    ServiceCommandBuildInput, build_plan, fresh_payload, invoke_ok, make_call_deps, make_exec_key,
    make_principal, make_service_command, make_unit_name, prepare_subject, select_scopes,
};
use super::interface_contract::LifecyclePortContractDeps;
use super::interface_errors::LifecyclePortContractError;
use super::interface_identifiers_and_errors::LifecyclePortContractCheck;

pub(super) async fn check_resumable_service_lifecycle(
    deps: &LifecyclePortContractDeps,
    initial_unix_millis: u64,
) -> Result<Option<usize>, LifecyclePortContractError> {
    let check = LifecyclePortContractCheck::ResumableServiceLifecycleAndRebootEnablement;
    let subject = prepare_subject(deps, initial_unix_millis, check)?;
    let declaration = subject.declaration.clone();
    if !declaration
        .accepted_finality_modes()
        .contains(&LifecycleFinalityMode::Resumable)
        || declaration
            .finality_declaration()
            .refusal_can_follow_own_effect()
    {
        return Ok(None);
    }
    let member = declaration.identifier();
    let scopes = select_scopes(&declaration);
    let principal = make_principal(
        scopes.principal_id_form,
        0x24,
        check,
        LifecycleOperationKind::InstallService,
    )?;
    let unit = make_unit_name(
        "ct.resumable.svc",
        check,
        LifecycleOperationKind::InstallService,
    )?;
    let call_deps = make_call_deps(declaration.clone(), subject.call_port);

    let steps = [
        (
            LifecycleOperationKind::InstallService,
            false,
            0x61_u8,
            LifecycleServiceRegistrationState::InstalledDisabled,
            LifecycleServiceRuntimeState::Stopped,
        ),
        (
            LifecycleOperationKind::EnableService,
            true,
            0x62_u8,
            LifecycleServiceRegistrationState::InstalledEnabled,
            LifecycleServiceRuntimeState::Stopped,
        ),
        (
            LifecycleOperationKind::StartService,
            true,
            0x63_u8,
            LifecycleServiceRegistrationState::InstalledEnabled,
            LifecycleServiceRuntimeState::Running,
        ),
        (
            LifecycleOperationKind::RestartService,
            true,
            0x64_u8,
            LifecycleServiceRegistrationState::InstalledEnabled,
            LifecycleServiceRuntimeState::Running,
        ),
        (
            LifecycleOperationKind::StopService,
            true,
            0x65_u8,
            LifecycleServiceRegistrationState::InstalledEnabled,
            LifecycleServiceRuntimeState::Stopped,
        ),
        (
            LifecycleOperationKind::RemoveService,
            false,
            0x66_u8,
            LifecycleServiceRegistrationState::NotInstalled,
            LifecycleServiceRuntimeState::Stopped,
        ),
    ];

    for (operation, enable_on_boot, tag, expected_reg, expected_run) in steps {
        let plan = build_plan(
            &declaration,
            &scopes,
            operation,
            LifecycleFinalityMode::Resumable,
            LifecycleStageAuthorizationSpec::Absent,
        );
        let cmd = make_service_command(
            &scopes,
            ServiceCommandBuildInput {
                operation,
                principal: principal.clone(),
                unit_name: unit.clone(),
                enable_on_boot,
                check,
            },
        )?;
        let view = invoke_ok(
            &call_deps,
            member,
            plan,
            fresh_payload(
                make_exec_key(
                    ExecutionIdempotencyScopeKind::StageExecution,
                    tag,
                    initial_unix_millis,
                    check,
                    operation,
                )?,
                cmd,
                None,
            ),
            check,
        )
        .await?;
        if !matches!(
            view,
            LifecycleOutcomeView::ServiceOutcome(ref v)
                if v.registration_state == expected_reg && v.runtime_state == expected_run
        ) {
            return Err(LifecyclePortContractError::OutcomeOrStateMismatch { check, operation });
        }
    }

    Ok(Some(steps.len()))
}
