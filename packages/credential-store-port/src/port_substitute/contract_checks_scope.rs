//! Stateful port-contract check 2: confined holder-scope enforcement and cross-principal slot isolation.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
use proptest::test_runner::TestRunner;

use crate::call::{CredentialStoreCallParams, CredentialStoreCallPayload, call_credential_store};
use crate::declaration::{
    CredentialStoreCrashRepetitionPolicy, CredentialStoreHolderScope,
    CredentialStoreHolderScopeConstructorParams, CredentialStoreOperationKind,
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

pub(super) async fn check_holder_scope_confinement_and_principal_isolation(
    deps: &CredentialStorePortContractRunnerDeps,
    params: CredentialStorePortContractRunnerParams,
    runner: &mut TestRunner,
) -> InternalContractCheckReturn {
    let check = CredentialStorePortContractCheck::HolderScopeConfinementAndPrincipalIsolation;
    let base_subject = prepare_subject(deps, check, params.initial_unix_millis, None)?;
    let identifier = base_subject.declaration.identifier();
    let principals: Vec<_> = base_subject
        .declaration
        .holder_scope()
        .authorized_principals()
        .iter()
        .cloned()
        .collect();
    let mut verified = 1_u32;

    if principals.len() < 2_usize
        || !declaration_supports_all(
            &base_subject.declaration,
            &[
                CredentialStoreOperationKind::StoreWrappingKey,
                CredentialStoreOperationKind::FinalizeWrappingKey,
                CredentialStoreOperationKind::LoadWrappingKey,
            ],
        )
    {
        return Ok(verified);
    }

    let p0 = principals[0].clone();
    let p1 = principals[1].clone();
    let Some(&width) = base_subject
        .declaration
        .accepted_wrapping_key_widths()
        .iter()
        .next()
    else {
        return Ok(verified);
    };
    let admits_crash = base_subject.declaration.crash_repetition_policy()
        == CredentialStoreCrashRepetitionPolicy::MayRepeatAfterCrash;

    let confined_scope =
        CredentialStoreHolderScope::try_new(CredentialStoreHolderScopeConstructorParams {
            keystore_namespace: base_subject
                .declaration
                .holder_scope()
                .keystore_namespace()
                .to_owned(),
            authorized_principals: BTreeSet::from([p0.clone()]),
        })
        .map_err(
            |_| CredentialStorePortContractError::SlotStateInvariantViolation {
                check,
                identifier,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
            },
        )?;
    let confined_subject = prepare_subject(
        deps,
        check,
        params.initial_unix_millis,
        Some(confined_scope),
    )?;
    let confined_deps = call_deps_for_subject(&confined_subject);
    let shared_slot = next_slot_id(runner, check, identifier, 1_u32, 0x21_u8)?;
    let p1_key_bytes = next_wrapping_key_bytes(runner, width, 1_u32, 0x21_u8);
    let p1_plan = make_stage_plan(
        p1.clone(),
        ExecutionIdempotencyScopeKind::StageExecution,
        CredentialStoreOperationPlanInput::StoreWrappingKey {
            target_slot_id: shared_slot,
            expected_width: width,
            saga_wiring_present: true,
        },
        admits_crash,
        check,
        identifier,
        CredentialStoreOperationKind::StoreWrappingKey,
    )?;
    let p1_key = make_single_use_wrapping_key(
        width,
        p1_key_bytes.clone(),
        check,
        identifier,
        CredentialStoreOperationKind::StoreWrappingKey,
    )?;
    let p1_err = match call_credential_store(
        &confined_deps,
        CredentialStoreCallParams {
            identifier,
            plan_params: p1_plan,
        },
        CredentialStoreCallPayload {
            idempotency_key: make_stage_key(
                ExecutionIdempotencyScopeKind::StageExecution,
                params.initial_unix_millis,
                1_u32,
                0x21_u8,
                check,
                identifier,
                CredentialStoreOperationKind::StoreWrappingKey,
            )?,
            envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                CredentialStoreInputParams {
                    holder_principal: p1.clone(),
                    single_use_wrapping_key: Some(p1_key),
                },
            )),
        },
    )
    .await
    {
        Ok(_) => {
            return Err(CredentialStorePortContractError::ExpectedRefusalMissing {
                check,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
            });
        }
        Err(err) => err,
    };
    if p1_err.disposition() != CredentialStoreDisposition::ValueRefusal {
        return Err(CredentialStorePortContractError::ErrorDispositionMismatch {
            check,
            operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
            expected_disposition: CredentialStoreDisposition::ValueRefusal,
            actual_disposition: p1_err.disposition(),
        });
    }
    let recovered = p1_err.into_unconsumed_inputs();
    let expected_p1_key = make_single_use_wrapping_key(
        width,
        p1_key_bytes,
        check,
        identifier,
        CredentialStoreOperationKind::StoreWrappingKey,
    )?;
    if recovered.single_use_wrapping_key.as_ref() != Some(&expected_p1_key) {
        return Err(
            CredentialStorePortContractError::UnconsumedInputRecoveryMismatch {
                check,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
            },
        );
    }
    verified = verified.saturating_add(1_u32);

    let base_deps = call_deps_for_subject(&base_subject);
    let key_p0_bytes = next_wrapping_key_bytes(runner, width, 2_u32, 0x22_u8);
    let key_p1_bytes = next_wrapping_key_bytes(runner, width, 3_u32, 0x23_u8);
    for (idx, (principal, key_bytes)) in [(&p0, &key_p0_bytes), (&p1, &key_p1_bytes)]
        .into_iter()
        .enumerate()
    {
        let seq = u32::try_from(idx)
            .unwrap_or(0_u32)
            .saturating_mul(4_u32)
            .saturating_add(10_u32);
        let store_plan = make_stage_plan(
            principal.clone(),
            ExecutionIdempotencyScopeKind::StageExecution,
            CredentialStoreOperationPlanInput::StoreWrappingKey {
                target_slot_id: shared_slot,
                expected_width: width,
                saga_wiring_present: true,
            },
            admits_crash,
            check,
            identifier,
            CredentialStoreOperationKind::StoreWrappingKey,
        )?;
        let _ = invoke_call_expect_ok(
            &base_deps,
            check,
            identifier,
            store_plan,
            make_stage_key(
                ExecutionIdempotencyScopeKind::StageExecution,
                params.initial_unix_millis,
                seq,
                0x22_u8,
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
        let finalize_plan = make_stage_plan(
            principal.clone(),
            ExecutionIdempotencyScopeKind::SagaFinalizer,
            CredentialStoreOperationPlanInput::FinalizeWrappingKey {
                target_slot_id: shared_slot,
                expected_width: width,
            },
            admits_crash,
            check,
            identifier,
            CredentialStoreOperationKind::FinalizeWrappingKey,
        )?;
        let _ = invoke_call_expect_ok(
            &base_deps,
            check,
            identifier,
            finalize_plan,
            make_stage_key(
                ExecutionIdempotencyScopeKind::SagaFinalizer,
                params.initial_unix_millis,
                seq.saturating_add(1_u32),
                0x22_u8,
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
    }

    for (idx, (principal, expected_bytes)) in [(&p0, &key_p0_bytes), (&p1, &key_p1_bytes)]
        .into_iter()
        .enumerate()
    {
        let seq = u32::try_from(idx).unwrap_or(0_u32).saturating_add(30_u32);
        let load_plan = make_stage_plan(
            principal.clone(),
            ExecutionIdempotencyScopeKind::StageExecution,
            CredentialStoreOperationPlanInput::LoadWrappingKey {
                target_slot_id: shared_slot,
                expected_width: width,
            },
            false,
            check,
            identifier,
            CredentialStoreOperationKind::LoadWrappingKey,
        )?;
        let out = invoke_call_expect_ok(
            &base_deps,
            check,
            identifier,
            load_plan,
            make_stage_key(
                ExecutionIdempotencyScopeKind::StageExecution,
                params.initial_unix_millis,
                seq,
                0x23_u8,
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
            secret_bytes: expected_bytes.clone(),
        })
        .map_err(
            |_| CredentialStorePortContractError::SlotStateInvariantViolation {
                check,
                identifier,
                operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
            },
        )?;
        if out.loaded_wrapping_key() != Some(&expected_secret) {
            return Err(
                CredentialStorePortContractError::SlotStateInvariantViolation {
                    check,
                    identifier,
                    operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
                },
            );
        }
        verified = verified.saturating_add(1_u32);
    }

    Ok(verified)
}
