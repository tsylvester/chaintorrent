//! Stateful port-contract check 4: distinct-slot rotation, rollback compensation, premature retirement refusal, and verified retirement erasure.

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
use proptest::test_runner::TestRunner;

use crate::call::{CredentialStoreCallParams, CredentialStoreCallPayload, call_credential_store};
use crate::declaration::{
    CredentialStoreCrashRepetitionPolicy, CredentialStoreOperationKind,
    CredentialStoreOperationPlanInput,
};
use crate::error::CredentialStoreDisposition;
use crate::port::{
    CredentialStoreInput, CredentialStoreInputParams, CredentialStoreInvocationEnvelope,
};

use super::contract_helpers::{
    call_deps_for_subject, declaration_supports_all, invoke_call_expect_ok,
    make_single_use_wrapping_key, make_stage_key, make_stage_plan, next_slot_id,
    next_wrapping_key_bytes, prepare_subject,
};
use super::interface::{
    CredentialStorePortContractCheck, CredentialStorePortContractError,
    CredentialStorePortContractRunnerDeps, CredentialStorePortContractRunnerParams,
};
use super::interface_contract::InternalContractCheckReturn;

pub(super) async fn check_distinct_slot_rotation_rollback_and_verified_retirement(
    deps: &CredentialStorePortContractRunnerDeps,
    params: CredentialStorePortContractRunnerParams,
    runner: &mut TestRunner,
) -> InternalContractCheckReturn {
    let check = CredentialStorePortContractCheck::DistinctSlotRotationRollbackAndVerifiedRetirement;
    let subject = prepare_subject(deps, check, params.initial_unix_millis, None)?;
    let identifier = subject.declaration.identifier();
    let call_deps = call_deps_for_subject(&subject);
    let admits_crash = subject.declaration.crash_repetition_policy()
        == CredentialStoreCrashRepetitionPolicy::MayRepeatAfterCrash;
    let mut verified = 1_u32;

    if !declaration_supports_all(
        &subject.declaration,
        &[
            CredentialStoreOperationKind::StoreWrappingKey,
            CredentialStoreOperationKind::FinalizeWrappingKey,
            CredentialStoreOperationKind::CompensateWrappingKey,
            CredentialStoreOperationKind::LoadWrappingKey,
            CredentialStoreOperationKind::RotateWrappingKey,
            CredentialStoreOperationKind::RetireWrappingKey,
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

    let s_origin = next_slot_id(runner, check, identifier, 1_u32, 0x41_u8)?;
    let s_rollback = next_slot_id(runner, check, identifier, 2_u32, 0x42_u8)?;
    let s_replace = next_slot_id(runner, check, identifier, 3_u32, 0x43_u8)?;
    let key_origin = next_wrapping_key_bytes(runner, width, 1_u32, 0x41_u8);
    let key_rollback = next_wrapping_key_bytes(runner, width, 2_u32, 0x42_u8);
    let key_replace = next_wrapping_key_bytes(runner, width, 3_u32, 0x43_u8);

    let _ = invoke_call_expect_ok(
        &call_deps,
        check,
        identifier,
        make_stage_plan(
            principal.clone(),
            ExecutionIdempotencyScopeKind::StageExecution,
            CredentialStoreOperationPlanInput::StoreWrappingKey {
                target_slot_id: s_origin,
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
            1_u32,
            0x41_u8,
            check,
            identifier,
            CredentialStoreOperationKind::StoreWrappingKey,
        )?,
        CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
            CredentialStoreInputParams {
                holder_principal: principal.clone(),
                single_use_wrapping_key: Some(make_single_use_wrapping_key(
                    width,
                    key_origin.clone(),
                    check,
                    identifier,
                    CredentialStoreOperationKind::StoreWrappingKey,
                )?),
            },
        )),
    )
    .await?;
    let _ = invoke_call_expect_ok(
        &call_deps,
        check,
        identifier,
        make_stage_plan(
            principal.clone(),
            ExecutionIdempotencyScopeKind::SagaFinalizer,
            CredentialStoreOperationPlanInput::FinalizeWrappingKey {
                target_slot_id: s_origin,
                expected_width: width,
            },
            admits_crash,
            check,
            identifier,
            CredentialStoreOperationKind::FinalizeWrappingKey,
        )?,
        make_stage_key(
            ExecutionIdempotencyScopeKind::SagaFinalizer,
            params.initial_unix_millis,
            2_u32,
            0x41_u8,
            check,
            identifier,
            CredentialStoreOperationKind::FinalizeWrappingKey,
        )?,
        CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
            CredentialStoreInputParams {
                holder_principal: principal.clone(),
                single_use_wrapping_key: None,
            },
        )),
    )
    .await?;

    let _ = invoke_call_expect_ok(
        &call_deps,
        check,
        identifier,
        make_stage_plan(
            principal.clone(),
            ExecutionIdempotencyScopeKind::StageExecution,
            CredentialStoreOperationPlanInput::RotateWrappingKey {
                prior_active_slot_id: s_origin,
                target_slot_id: s_rollback,
                expected_width: width,
                saga_wiring_present: true,
            },
            admits_crash,
            check,
            identifier,
            CredentialStoreOperationKind::RotateWrappingKey,
        )?,
        make_stage_key(
            ExecutionIdempotencyScopeKind::StageExecution,
            params.initial_unix_millis,
            3_u32,
            0x42_u8,
            check,
            identifier,
            CredentialStoreOperationKind::RotateWrappingKey,
        )?,
        CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
            CredentialStoreInputParams {
                holder_principal: principal.clone(),
                single_use_wrapping_key: Some(make_single_use_wrapping_key(
                    width,
                    key_rollback,
                    check,
                    identifier,
                    CredentialStoreOperationKind::RotateWrappingKey,
                )?),
            },
        )),
    )
    .await?;
    let _ = invoke_call_expect_ok(
        &call_deps,
        check,
        identifier,
        make_stage_plan(
            principal.clone(),
            ExecutionIdempotencyScopeKind::SagaCompensation,
            CredentialStoreOperationPlanInput::CompensateWrappingKey {
                target_slot_id: s_rollback,
                expected_width: width,
            },
            admits_crash,
            check,
            identifier,
            CredentialStoreOperationKind::CompensateWrappingKey,
        )?,
        make_stage_key(
            ExecutionIdempotencyScopeKind::SagaCompensation,
            params.initial_unix_millis,
            4_u32,
            0x42_u8,
            check,
            identifier,
            CredentialStoreOperationKind::CompensateWrappingKey,
        )?,
        CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
            CredentialStoreInputParams {
                holder_principal: principal.clone(),
                single_use_wrapping_key: None,
            },
        )),
    )
    .await?;
    let origin_still_loaded = invoke_call_expect_ok(
        &call_deps,
        check,
        identifier,
        make_stage_plan(
            principal.clone(),
            ExecutionIdempotencyScopeKind::StageExecution,
            CredentialStoreOperationPlanInput::LoadWrappingKey {
                target_slot_id: s_origin,
                expected_width: width,
            },
            false,
            check,
            identifier,
            CredentialStoreOperationKind::LoadWrappingKey,
        )?,
        make_stage_key(
            ExecutionIdempotencyScopeKind::StageExecution,
            params.initial_unix_millis,
            5_u32,
            0x42_u8,
            check,
            identifier,
            CredentialStoreOperationKind::LoadWrappingKey,
        )?,
        CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
            CredentialStoreInputParams {
                holder_principal: principal.clone(),
                single_use_wrapping_key: None,
            },
        )),
    )
    .await?;
    let expected_origin_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: width.secret_form_descriptor(),
        secret_bytes: key_origin,
    })
    .map_err(
        |_| CredentialStorePortContractError::SlotStateInvariantViolation {
            check,
            identifier,
            operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
        },
    )?;
    if origin_still_loaded.loaded_wrapping_key() != Some(&expected_origin_secret) {
        return Err(
            CredentialStorePortContractError::SlotStateInvariantViolation {
                check,
                identifier,
                operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
            },
        );
    }

    let _ = invoke_call_expect_ok(
        &call_deps,
        check,
        identifier,
        make_stage_plan(
            principal.clone(),
            ExecutionIdempotencyScopeKind::StageExecution,
            CredentialStoreOperationPlanInput::RotateWrappingKey {
                prior_active_slot_id: s_origin,
                target_slot_id: s_replace,
                expected_width: width,
                saga_wiring_present: true,
            },
            admits_crash,
            check,
            identifier,
            CredentialStoreOperationKind::RotateWrappingKey,
        )?,
        make_stage_key(
            ExecutionIdempotencyScopeKind::StageExecution,
            params.initial_unix_millis,
            6_u32,
            0x43_u8,
            check,
            identifier,
            CredentialStoreOperationKind::RotateWrappingKey,
        )?,
        CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
            CredentialStoreInputParams {
                holder_principal: principal.clone(),
                single_use_wrapping_key: Some(make_single_use_wrapping_key(
                    width,
                    key_replace,
                    check,
                    identifier,
                    CredentialStoreOperationKind::RotateWrappingKey,
                )?),
            },
        )),
    )
    .await?;
    let retire_plan = make_stage_plan(
        principal.clone(),
        ExecutionIdempotencyScopeKind::StageExecution,
        CredentialStoreOperationPlanInput::RetireWrappingKey {
            retired_slot_id: s_origin,
            active_replacement_slot_id: s_replace,
            expected_width: width,
        },
        admits_crash,
        check,
        identifier,
        CredentialStoreOperationKind::RetireWrappingKey,
    )?;
    let premature = call_credential_store(
        &call_deps,
        CredentialStoreCallParams {
            identifier,
            plan_params: retire_plan.clone(),
        },
        CredentialStoreCallPayload {
            idempotency_key: make_stage_key(
                ExecutionIdempotencyScopeKind::StageExecution,
                params.initial_unix_millis,
                7_u32,
                0x43_u8,
                check,
                identifier,
                CredentialStoreOperationKind::RetireWrappingKey,
            )?,
            envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                CredentialStoreInputParams {
                    holder_principal: principal.clone(),
                    single_use_wrapping_key: None,
                },
            )),
        },
    )
    .await;
    match premature {
        Ok(_) => {
            return Err(CredentialStorePortContractError::ExpectedRefusalMissing {
                check,
                operation_kind: CredentialStoreOperationKind::RetireWrappingKey,
            });
        }
        Err(err) if err.disposition() != CredentialStoreDisposition::ValueRefusal => {
            return Err(CredentialStorePortContractError::ErrorDispositionMismatch {
                check,
                operation_kind: CredentialStoreOperationKind::RetireWrappingKey,
                expected_disposition: CredentialStoreDisposition::ValueRefusal,
                actual_disposition: err.disposition(),
            });
        }
        Err(_) => {}
    }

    let _ = invoke_call_expect_ok(
        &call_deps,
        check,
        identifier,
        make_stage_plan(
            principal.clone(),
            ExecutionIdempotencyScopeKind::SagaFinalizer,
            CredentialStoreOperationPlanInput::FinalizeWrappingKey {
                target_slot_id: s_replace,
                expected_width: width,
            },
            admits_crash,
            check,
            identifier,
            CredentialStoreOperationKind::FinalizeWrappingKey,
        )?,
        make_stage_key(
            ExecutionIdempotencyScopeKind::SagaFinalizer,
            params.initial_unix_millis,
            8_u32,
            0x43_u8,
            check,
            identifier,
            CredentialStoreOperationKind::FinalizeWrappingKey,
        )?,
        CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
            CredentialStoreInputParams {
                holder_principal: principal.clone(),
                single_use_wrapping_key: None,
            },
        )),
    )
    .await?;
    let _ = invoke_call_expect_ok(
        &call_deps,
        check,
        identifier,
        retire_plan,
        make_stage_key(
            ExecutionIdempotencyScopeKind::StageExecution,
            params.initial_unix_millis,
            9_u32,
            0x43_u8,
            check,
            identifier,
            CredentialStoreOperationKind::RetireWrappingKey,
        )?,
        CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
            CredentialStoreInputParams {
                holder_principal: principal.clone(),
                single_use_wrapping_key: None,
            },
        )),
    )
    .await?;
    let retired_load = call_credential_store(
        &call_deps,
        CredentialStoreCallParams {
            identifier,
            plan_params: make_stage_plan(
                principal.clone(),
                ExecutionIdempotencyScopeKind::StageExecution,
                CredentialStoreOperationPlanInput::LoadWrappingKey {
                    target_slot_id: s_origin,
                    expected_width: width,
                },
                false,
                check,
                identifier,
                CredentialStoreOperationKind::LoadWrappingKey,
            )?,
        },
        CredentialStoreCallPayload {
            idempotency_key: make_stage_key(
                ExecutionIdempotencyScopeKind::StageExecution,
                params.initial_unix_millis,
                10_u32,
                0x43_u8,
                check,
                identifier,
                CredentialStoreOperationKind::LoadWrappingKey,
            )?,
            envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                CredentialStoreInputParams {
                    holder_principal: principal,
                    single_use_wrapping_key: None,
                },
            )),
        },
    )
    .await;
    if retired_load.is_ok() {
        return Err(CredentialStorePortContractError::ExpectedRefusalMissing {
            check,
            operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
        });
    }
    verified = verified.saturating_add(4_u32);
    Ok(verified)
}
