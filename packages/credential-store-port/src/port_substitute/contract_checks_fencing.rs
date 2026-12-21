//! Stateful port-contract check 5: non-secret `inspect_slot` observations and `CallerFencedLease` superseded-token enforcement.

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use proptest::test_runner::TestRunner;

use crate::declaration::{
    CredentialStoreCrashRepetitionPolicy, CredentialStoreOperationKind,
    CredentialStoreOperationPlanInput, WrappingKeySlotLifecycleState,
};
use crate::error::CredentialStoreDisposition;
use crate::port::{
    CredentialStoreInput, CredentialStoreInputParams, CredentialStoreInvocationEnvelope,
    CredentialStoreLeaseAuthority, CredentialStorePortParams, CredentialStorePortPayload,
    CredentialStoreSlotObservation,
};

use super::contract_helpers::{
    declaration_supports_all, inspect_slot_expect_ok, invoke_caller_fenced_expect_ok,
    make_fencing_token, make_single_use_wrapping_key, make_stage_key, make_stage_plan,
    next_slot_id, next_wrapping_key_bytes, prepare_subject,
};
use super::interface::{
    CredentialStorePortContractCheck, CredentialStorePortContractError,
    CredentialStorePortContractRunnerDeps, CredentialStorePortContractRunnerParams,
};
use super::interface_contract::InternalContractCheckReturn;

pub(super) async fn check_non_secret_slot_inspection_and_fencing_enforcement(
    deps: &CredentialStorePortContractRunnerDeps,
    params: CredentialStorePortContractRunnerParams,
    runner: &mut TestRunner,
) -> InternalContractCheckReturn {
    let check = CredentialStorePortContractCheck::NonSecretSlotInspectionAndFencingEnforcement;
    let subject = prepare_subject(deps, check, params.initial_unix_millis, None)?;
    let identifier = subject.declaration.identifier();
    let admits_crash = subject.declaration.crash_repetition_policy()
        == CredentialStoreCrashRepetitionPolicy::MayRepeatAfterCrash;
    let mut verified = 1_u32;

    if !declaration_supports_all(
        &subject.declaration,
        &[
            CredentialStoreOperationKind::StoreWrappingKey,
            CredentialStoreOperationKind::FinalizeWrappingKey,
            CredentialStoreOperationKind::CompensateWrappingKey,
        ],
    ) {
        return Ok(verified);
    }

    let Some(principal) = subject
        .declaration
        .holder_scope()
        .authorized_principals()
        .iter()
        .next()
        .cloned()
    else {
        return Ok(verified);
    };
    let Some(&width) = subject
        .declaration
        .accepted_wrapping_key_widths()
        .iter()
        .next()
    else {
        return Ok(verified);
    };

    let slot_id = next_slot_id(runner, check, identifier, 1_u32, 0x51_u8)?;
    let t1 = make_fencing_token(
        1_u64,
        check,
        identifier,
        CredentialStoreOperationKind::StoreWrappingKey,
    )?;
    let t3 = make_fencing_token(
        3_u64,
        check,
        identifier,
        CredentialStoreOperationKind::StoreWrappingKey,
    )?;
    let inspect_key = make_stage_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        params.initial_unix_millis,
        1_u32,
        0x51_u8,
        check,
        identifier,
        CredentialStoreOperationKind::LoadWrappingKey,
    )?;

    let obs_absent = inspect_slot_expect_ok(
        &subject,
        check,
        principal.clone(),
        slot_id,
        width,
        inspect_key,
        t1,
    )
    .await?;
    if obs_absent.observation() != CredentialStoreSlotObservation::Absent {
        return Err(
            CredentialStorePortContractError::SlotStateInvariantViolation {
                check,
                identifier,
                operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
            },
        );
    }

    let key_bytes = next_wrapping_key_bytes(runner, width, 1_u32, 0x51_u8);
    let _ = invoke_caller_fenced_expect_ok(
        &subject,
        check,
        make_stage_plan(
            principal.clone(),
            ExecutionIdempotencyScopeKind::StageExecution,
            CredentialStoreOperationPlanInput::StoreWrappingKey {
                target_slot_id: slot_id,
                expected_width: width,
                saga_wiring_present: true,
            },
            admits_crash,
            check,
            identifier,
            CredentialStoreOperationKind::StoreWrappingKey,
        )?,
        make_stage_key(
            ExecutionIdempotencyScopeKind::StageExecution,
            params.initial_unix_millis,
            2_u32,
            0x51_u8,
            check,
            identifier,
            CredentialStoreOperationKind::StoreWrappingKey,
        )?,
        t3,
        Some(make_single_use_wrapping_key(
            width,
            key_bytes,
            check,
            identifier,
            CredentialStoreOperationKind::StoreWrappingKey,
        )?),
    )
    .await?;
    let obs_prov = inspect_slot_expect_ok(
        &subject,
        check,
        principal.clone(),
        slot_id,
        width,
        inspect_key,
        t3,
    )
    .await?;
    if !matches!(
        obs_prov.observation(),
        CredentialStoreSlotObservation::Occupied(slot)
            if slot.lifecycle_state == WrappingKeySlotLifecycleState::Provisional
                && slot.recorded_fencing_token == Some(t3)
    ) {
        return Err(
            CredentialStorePortContractError::SlotStateInvariantViolation {
                check,
                identifier,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
            },
        );
    }

    let finalize_plan = make_stage_plan(
        principal.clone(),
        ExecutionIdempotencyScopeKind::SagaFinalizer,
        CredentialStoreOperationPlanInput::FinalizeWrappingKey {
            target_slot_id: slot_id,
            expected_width: width,
        },
        admits_crash,
        check,
        identifier,
        CredentialStoreOperationKind::FinalizeWrappingKey,
    )?;
    let stale_res = subject
        .port
        .invoke(
            CredentialStorePortParams {
                stage_plan_params: finalize_plan.clone(),
            },
            CredentialStorePortPayload {
                idempotency_key: make_stage_key(
                    ExecutionIdempotencyScopeKind::SagaFinalizer,
                    params.initial_unix_millis,
                    3_u32,
                    0x51_u8,
                    check,
                    identifier,
                    CredentialStoreOperationKind::FinalizeWrappingKey,
                )?,
                lease_authority: CredentialStoreLeaseAuthority::CallerFencedLease {
                    fencing_token: t1,
                },
                envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                    CredentialStoreInputParams {
                        holder_principal: principal.clone(),
                        single_use_wrapping_key: None,
                    },
                )),
            },
        )
        .await;
    match stale_res {
        Ok(_) => {
            return Err(CredentialStorePortContractError::ExpectedRefusalMissing {
                check,
                operation_kind: CredentialStoreOperationKind::FinalizeWrappingKey,
            });
        }
        Err(err) if err.disposition() != CredentialStoreDisposition::ValueRefusal => {
            return Err(CredentialStorePortContractError::ErrorDispositionMismatch {
                check,
                operation_kind: CredentialStoreOperationKind::FinalizeWrappingKey,
                expected_disposition: CredentialStoreDisposition::ValueRefusal,
                actual_disposition: err.disposition(),
            });
        }
        Err(_) => {}
    }

    let _ = invoke_caller_fenced_expect_ok(
        &subject,
        check,
        finalize_plan,
        make_stage_key(
            ExecutionIdempotencyScopeKind::SagaFinalizer,
            params.initial_unix_millis,
            4_u32,
            0x51_u8,
            check,
            identifier,
            CredentialStoreOperationKind::FinalizeWrappingKey,
        )?,
        t3,
        None,
    )
    .await?;
    let obs_active =
        inspect_slot_expect_ok(&subject, check, principal, slot_id, width, inspect_key, t3).await?;
    if !matches!(
        obs_active.observation(),
        CredentialStoreSlotObservation::Occupied(slot)
            if slot.lifecycle_state == WrappingKeySlotLifecycleState::Active
                && slot.recorded_fencing_token == Some(t3)
    ) {
        return Err(
            CredentialStorePortContractError::SlotStateInvariantViolation {
                check,
                identifier,
                operation_kind: CredentialStoreOperationKind::FinalizeWrappingKey,
            },
        );
    }

    verified = verified.saturating_add(4_u32);
    Ok(verified)
}
