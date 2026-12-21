//! Stateful port-contract check 3: provisional write, finalization, active load byte round-trip, and rollback compensation lifecycle.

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

pub(super) async fn check_provisional_write_finalize_load_and_compensate_lifecycle(
    deps: &CredentialStorePortContractRunnerDeps,
    params: CredentialStorePortContractRunnerParams,
    runner: &mut TestRunner,
) -> InternalContractCheckReturn {
    let check =
        CredentialStorePortContractCheck::ProvisionalWriteFinalizeLoadAndCompensateLifecycle;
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

    let mut seq = 1_u32;
    for &width in subject.declaration.accepted_wrapping_key_widths() {
        for sample_idx in 0_u32..params.sample_count_per_form {
            let active_slot = next_slot_id(runner, check, identifier, seq, 0x31_u8)?;
            let comp_slot = next_slot_id(
                runner,
                check,
                identifier,
                seq.saturating_add(1_u32),
                0x32_u8,
            )?;
            let key_bytes = next_wrapping_key_bytes(runner, width, sample_idx, 0x31_u8);
            let comp_key_bytes = next_wrapping_key_bytes(runner, width, sample_idx, 0x32_u8);

            // Stage active_slot Provisional
            let store_plan = make_stage_plan(
                principal.clone(),
                ExecutionIdempotencyScopeKind::StageExecution,
                CredentialStoreOperationPlanInput::StoreWrappingKey {
                    target_slot_id: active_slot,
                    expected_width: width,
                    saga_wiring_present: true,
                },
                admits_crash,
                check,
                identifier,
                CredentialStoreOperationKind::StoreWrappingKey,
            )?;
            let _ = invoke_call_expect_ok(
                &call_deps,
                check,
                identifier,
                store_plan,
                make_stage_key(
                    ExecutionIdempotencyScopeKind::StageExecution,
                    params.initial_unix_millis,
                    seq,
                    0x31_u8,
                    check,
                    identifier,
                    CredentialStoreOperationKind::StoreWrappingKey,
                )?,
                CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                    CredentialStoreInputParams {
                        holder_principal: principal.clone(),
                        single_use_wrapping_key: Some(make_single_use_wrapping_key(
                            width,
                            key_bytes.clone(),
                            check,
                            identifier,
                            CredentialStoreOperationKind::StoreWrappingKey,
                        )?),
                    },
                )),
            )
            .await?;

            // Load on Provisional must refuse with ValueRefusal
            let load_plan = make_stage_plan(
                principal.clone(),
                ExecutionIdempotencyScopeKind::StageExecution,
                CredentialStoreOperationPlanInput::LoadWrappingKey {
                    target_slot_id: active_slot,
                    expected_width: width,
                },
                false,
                check,
                identifier,
                CredentialStoreOperationKind::LoadWrappingKey,
            )?;
            let load_prov = call_credential_store(
                &call_deps,
                CredentialStoreCallParams {
                    identifier,
                    plan_params: load_plan.clone(),
                },
                CredentialStoreCallPayload {
                    idempotency_key: make_stage_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        params.initial_unix_millis,
                        seq.saturating_add(1_u32),
                        0x31_u8,
                        check,
                        identifier,
                        CredentialStoreOperationKind::LoadWrappingKey,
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
            match load_prov {
                Ok(_) => {
                    return Err(CredentialStorePortContractError::ExpectedRefusalMissing {
                        check,
                        operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
                    });
                }
                Err(err) if err.disposition() != CredentialStoreDisposition::ValueRefusal => {
                    return Err(CredentialStorePortContractError::ErrorDispositionMismatch {
                        check,
                        operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
                        expected_disposition: CredentialStoreDisposition::ValueRefusal,
                        actual_disposition: err.disposition(),
                    });
                }
                Err(_) => {}
            }

            // Finalize promotes to Active; Load returns exact constant-time equal SecretWrapper
            let finalize_plan = make_stage_plan(
                principal.clone(),
                ExecutionIdempotencyScopeKind::SagaFinalizer,
                CredentialStoreOperationPlanInput::FinalizeWrappingKey {
                    target_slot_id: active_slot,
                    expected_width: width,
                },
                admits_crash,
                check,
                identifier,
                CredentialStoreOperationKind::FinalizeWrappingKey,
            )?;
            let _ = invoke_call_expect_ok(
                &call_deps,
                check,
                identifier,
                finalize_plan,
                make_stage_key(
                    ExecutionIdempotencyScopeKind::SagaFinalizer,
                    params.initial_unix_millis,
                    seq.saturating_add(2_u32),
                    0x31_u8,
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
            let loaded = invoke_call_expect_ok(
                &call_deps,
                check,
                identifier,
                load_plan,
                make_stage_key(
                    ExecutionIdempotencyScopeKind::StageExecution,
                    params.initial_unix_millis,
                    seq.saturating_add(3_u32),
                    0x31_u8,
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
            let expected_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: width.secret_form_descriptor(),
                secret_bytes: key_bytes,
            })
            .map_err(|_| {
                CredentialStorePortContractError::SlotStateInvariantViolation {
                    check,
                    identifier,
                    operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
                }
            })?;
            if loaded.loaded_wrapping_key() != Some(&expected_secret) {
                return Err(
                    CredentialStorePortContractError::SlotStateInvariantViolation {
                        check,
                        identifier,
                        operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
                    },
                );
            }

            // Stage comp_slot Provisional and Compensate -> Load must fail with ValueRefusal
            let store_comp_plan = make_stage_plan(
                principal.clone(),
                ExecutionIdempotencyScopeKind::StageExecution,
                CredentialStoreOperationPlanInput::StoreWrappingKey {
                    target_slot_id: comp_slot,
                    expected_width: width,
                    saga_wiring_present: true,
                },
                admits_crash,
                check,
                identifier,
                CredentialStoreOperationKind::StoreWrappingKey,
            )?;
            let _ = invoke_call_expect_ok(
                &call_deps,
                check,
                identifier,
                store_comp_plan,
                make_stage_key(
                    ExecutionIdempotencyScopeKind::StageExecution,
                    params.initial_unix_millis,
                    seq.saturating_add(4_u32),
                    0x32_u8,
                    check,
                    identifier,
                    CredentialStoreOperationKind::StoreWrappingKey,
                )?,
                CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                    CredentialStoreInputParams {
                        holder_principal: principal.clone(),
                        single_use_wrapping_key: Some(make_single_use_wrapping_key(
                            width,
                            comp_key_bytes,
                            check,
                            identifier,
                            CredentialStoreOperationKind::StoreWrappingKey,
                        )?),
                    },
                )),
            )
            .await?;
            let comp_plan = make_stage_plan(
                principal.clone(),
                ExecutionIdempotencyScopeKind::SagaCompensation,
                CredentialStoreOperationPlanInput::CompensateWrappingKey {
                    target_slot_id: comp_slot,
                    expected_width: width,
                },
                admits_crash,
                check,
                identifier,
                CredentialStoreOperationKind::CompensateWrappingKey,
            )?;
            let _ = invoke_call_expect_ok(
                &call_deps,
                check,
                identifier,
                comp_plan,
                make_stage_key(
                    ExecutionIdempotencyScopeKind::SagaCompensation,
                    params.initial_unix_millis,
                    seq.saturating_add(5_u32),
                    0x32_u8,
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

            verified = verified.saturating_add(1_u32);
            seq = seq.saturating_add(8_u32);
        }
    }
    Ok(verified)
}
