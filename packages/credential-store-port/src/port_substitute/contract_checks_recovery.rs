//! Stateful port-contract checks 6–7: live lease conflict & key-payload mismatch recovery and lapsed-lease reconciliation (`ReexecutedOnKeystore`, `ObservedAlreadyApplied`, `AlreadySettledReplay`).

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use proptest::test_runner::TestRunner;

use crate::call::{CredentialStoreCallParams, CredentialStoreCallPayload, call_credential_store};
use crate::declaration::{
    CredentialStoreCrashRepetitionPolicy, CredentialStoreOperationKind,
    CredentialStoreOperationPlanInput,
};
use crate::error::{CredentialStoreDisposition, CredentialStoreRefusalDetail};
use crate::port::{
    CredentialStoreInput, CredentialStoreInputParams, CredentialStoreInvocationEnvelope,
};
use crate::reconcile::CredentialStoreReconcileResolution;

use super::contract_helpers::{
    advance_clock, call_deps_for_subject, declaration_supports_all, invoke_call_expect_ok,
    invoke_caller_fenced_expect_ok, make_fencing_token, make_single_use_wrapping_key,
    make_stage_key, make_stage_plan, next_slot_id, next_wrapping_key_bytes, prepare_subject,
    reconcile_expect_ok, seed_backing_stage_lease,
};
use super::interface::{
    CredentialStorePortContractCheck, CredentialStorePortContractError,
    CredentialStorePortContractRunnerDeps, CredentialStorePortContractRunnerParams,
};
use super::interface_contract::InternalContractCheckReturn;

pub(super) async fn check_live_lease_conflict_key_payload_mismatch_and_pre_effect_recovery(
    deps: &CredentialStorePortContractRunnerDeps,
    params: CredentialStorePortContractRunnerParams,
    runner: &mut TestRunner,
) -> InternalContractCheckReturn {
    let check =
        CredentialStorePortContractCheck::LiveLeaseConflictKeyPayloadMismatchAndPreEffectRecovery;
    let subject = prepare_subject(deps, check, params.initial_unix_millis, None)?;
    let identifier = subject.declaration.identifier();
    let call_deps = call_deps_for_subject(&subject);
    let admits_crash = subject.declaration.crash_repetition_policy()
        == CredentialStoreCrashRepetitionPolicy::MayRepeatAfterCrash;
    let mut verified = 1_u32;

    if !declaration_supports_all(
        &subject.declaration,
        &[CredentialStoreOperationKind::StoreWrappingKey],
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

    // 1) Seed live lease in backing idempotency store with matching custody slot, then invoke call_credential_store ResumeByKey under same key -> LiveLeaseConflict (PreEffectFailure).
    let live_key = make_stage_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        params.initial_unix_millis,
        1_u32,
        0x61_u8,
        check,
        identifier,
        CredentialStoreOperationKind::StoreWrappingKey,
    )?;
    let live_key_bytes = next_wrapping_key_bytes(runner, width, 1_u32, 0x61_u8);
    let _grant = seed_backing_stage_lease(
        &subject,
        check,
        live_key,
        params.initial_unix_millis,
        0x61_u8,
        Some(make_single_use_wrapping_key(
            width,
            live_key_bytes,
            check,
            identifier,
            CredentialStoreOperationKind::StoreWrappingKey,
        )?),
    )
    .await?;
    let slot_live = next_slot_id(runner, check, identifier, 1_u32, 0x61_u8)?;
    let live_err = match call_credential_store(
        &call_deps,
        CredentialStoreCallParams {
            identifier,
            plan_params: make_stage_plan(
                principal.clone(),
                ExecutionIdempotencyScopeKind::StageExecution,
                CredentialStoreOperationPlanInput::StoreWrappingKey {
                    target_slot_id: slot_live,
                    expected_width: width,
                    saga_wiring_present: true,
                },
                admits_crash,
                check,
                identifier,
                CredentialStoreOperationKind::StoreWrappingKey,
            )?,
        },
        CredentialStoreCallPayload {
            idempotency_key: live_key,
            envelope: CredentialStoreInvocationEnvelope::ResumeByKey,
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
    if live_err.disposition() != CredentialStoreDisposition::PreEffectFailure {
        return Err(CredentialStorePortContractError::ErrorDispositionMismatch {
            check,
            operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
            expected_disposition: CredentialStoreDisposition::PreEffectFailure,
            actual_disposition: live_err.disposition(),
        });
    }
    if live_err.refusal_detail() != Some(&CredentialStoreRefusalDetail::LiveLeaseConflict) {
        return Err(
            CredentialStorePortContractError::SlotStateInvariantViolation {
                check,
                identifier,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
            },
        );
    }
    verified = verified.saturating_add(1_u32);

    // 2) Settle StoreWrappingKey under mismatch_key on slot_a, then retry Fresh under mismatch_key on distinct slot_b -> KeyPayloadMismatch + key recovery.
    let mismatch_key = make_stage_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        params.initial_unix_millis,
        2_u32,
        0x62_u8,
        check,
        identifier,
        CredentialStoreOperationKind::StoreWrappingKey,
    )?;
    let slot_a = next_slot_id(runner, check, identifier, 2_u32, 0x62_u8)?;
    let slot_b = next_slot_id(runner, check, identifier, 3_u32, 0x63_u8)?;
    let key_a_bytes = next_wrapping_key_bytes(runner, width, 2_u32, 0x62_u8);
    let key_b_bytes = next_wrapping_key_bytes(runner, width, 3_u32, 0x63_u8);
    let _ = invoke_call_expect_ok(
        &call_deps,
        check,
        identifier,
        make_stage_plan(
            principal.clone(),
            ExecutionIdempotencyScopeKind::StageExecution,
            CredentialStoreOperationPlanInput::StoreWrappingKey {
                target_slot_id: slot_a,
                expected_width: width,
                saga_wiring_present: true,
            },
            admits_crash,
            check,
            identifier,
            CredentialStoreOperationKind::StoreWrappingKey,
        )?,
        mismatch_key,
        CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
            CredentialStoreInputParams {
                holder_principal: principal.clone(),
                single_use_wrapping_key: Some(make_single_use_wrapping_key(
                    width,
                    key_a_bytes,
                    check,
                    identifier,
                    CredentialStoreOperationKind::StoreWrappingKey,
                )?),
            },
        )),
    )
    .await?;
    let mismatch_err = match call_credential_store(
        &call_deps,
        CredentialStoreCallParams {
            identifier,
            plan_params: make_stage_plan(
                principal.clone(),
                ExecutionIdempotencyScopeKind::StageExecution,
                CredentialStoreOperationPlanInput::StoreWrappingKey {
                    target_slot_id: slot_b,
                    expected_width: width,
                    saga_wiring_present: true,
                },
                admits_crash,
                check,
                identifier,
                CredentialStoreOperationKind::StoreWrappingKey,
            )?,
        },
        CredentialStoreCallPayload {
            idempotency_key: mismatch_key,
            envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                CredentialStoreInputParams {
                    holder_principal: principal,
                    single_use_wrapping_key: Some(make_single_use_wrapping_key(
                        width,
                        key_b_bytes.clone(),
                        check,
                        identifier,
                        CredentialStoreOperationKind::StoreWrappingKey,
                    )?),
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
    if mismatch_err.disposition() != CredentialStoreDisposition::ValueRefusal {
        return Err(CredentialStorePortContractError::ErrorDispositionMismatch {
            check,
            operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
            expected_disposition: CredentialStoreDisposition::ValueRefusal,
            actual_disposition: mismatch_err.disposition(),
        });
    }
    if mismatch_err.refusal_detail() != Some(&CredentialStoreRefusalDetail::KeyPayloadMismatch) {
        return Err(
            CredentialStorePortContractError::SlotStateInvariantViolation {
                check,
                identifier,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
            },
        );
    }
    let mismatch_recovered = mismatch_err.into_unconsumed_inputs();
    let expected_key_b = make_single_use_wrapping_key(
        width,
        key_b_bytes,
        check,
        identifier,
        CredentialStoreOperationKind::StoreWrappingKey,
    )?;
    if mismatch_recovered.single_use_wrapping_key.as_ref() != Some(&expected_key_b) {
        return Err(
            CredentialStorePortContractError::UnconsumedInputRecoveryMismatch {
                check,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
            },
        );
    }
    verified = verified.saturating_add(1_u32);
    Ok(verified)
}

pub(super) async fn check_lapsed_lease_reconcile_reexecute_and_observed_applied(
    deps: &CredentialStorePortContractRunnerDeps,
    params: CredentialStorePortContractRunnerParams,
    runner: &mut TestRunner,
) -> InternalContractCheckReturn {
    let check = CredentialStorePortContractCheck::LapsedLeaseReconcileReexecuteAndObservedApplied;
    let subject = prepare_subject(deps, check, params.initial_unix_millis, None)?;
    let identifier = subject.declaration.identifier();
    let call_deps = call_deps_for_subject(&subject);
    let admits_crash = subject.declaration.crash_repetition_policy()
        == CredentialStoreCrashRepetitionPolicy::MayRepeatAfterCrash;
    let lease_ms = subject
        .idempotency_store_params
        .plan_params
        .timing_policy()
        .lease_duration_millis();
    let mut verified = 1_u32;

    if !declaration_supports_all(
        &subject.declaration,
        &[CredentialStoreOperationKind::StoreWrappingKey],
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

    // Path A: ReexecutedOnKeystore -> AlreadySettledReplay -> idempotent ResumeByKey
    let slot_reexec = next_slot_id(runner, check, identifier, 1_u32, 0x71_u8)?;
    let key_reexec = make_stage_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        params.initial_unix_millis,
        1_u32,
        0x71_u8,
        check,
        identifier,
        CredentialStoreOperationKind::StoreWrappingKey,
    )?;
    let key_bytes_reexec = next_wrapping_key_bytes(runner, width, 1_u32, 0x71_u8);
    let _ = seed_backing_stage_lease(
        &subject,
        check,
        key_reexec,
        params.initial_unix_millis,
        0x71_u8,
        Some(make_single_use_wrapping_key(
            width,
            key_bytes_reexec,
            check,
            identifier,
            CredentialStoreOperationKind::StoreWrappingKey,
        )?),
    )
    .await?;
    let after_lapse_a = advance_clock(&subject, check, lease_ms.saturating_add(1_u64))?;
    let plan_reexec = make_stage_plan(
        principal.clone(),
        ExecutionIdempotencyScopeKind::StageExecution,
        CredentialStoreOperationPlanInput::StoreWrappingKey {
            target_slot_id: slot_reexec,
            expected_width: width,
            saga_wiring_present: true,
        },
        admits_crash,
        check,
        identifier,
        CredentialStoreOperationKind::StoreWrappingKey,
    )?;
    let outcome_reexec = reconcile_expect_ok(
        &subject,
        check,
        plan_reexec.clone(),
        key_reexec,
        after_lapse_a,
    )
    .await?;
    if outcome_reexec.resolution() != CredentialStoreReconcileResolution::ReexecutedOnKeystore {
        return Err(
            CredentialStorePortContractError::ReconcileResolutionMismatch {
                check,
                expected_resolution: CredentialStoreReconcileResolution::ReexecutedOnKeystore,
                actual_resolution: outcome_reexec.resolution(),
            },
        );
    }
    let outcome_replay = reconcile_expect_ok(
        &subject,
        check,
        plan_reexec.clone(),
        key_reexec,
        after_lapse_a,
    )
    .await?;
    if outcome_replay.resolution() != CredentialStoreReconcileResolution::AlreadySettledReplay {
        return Err(
            CredentialStorePortContractError::ReconcileResolutionMismatch {
                check,
                expected_resolution: CredentialStoreReconcileResolution::AlreadySettledReplay,
                actual_resolution: outcome_replay.resolution(),
            },
        );
    }
    let resumed_output = invoke_call_expect_ok(
        &call_deps,
        check,
        identifier,
        plan_reexec,
        key_reexec,
        CredentialStoreInvocationEnvelope::ResumeByKey,
    )
    .await?;
    if resumed_output.slot_receipt().settled_fencing_token()
        != Some(outcome_reexec.settled_fencing_token())
    {
        return Err(
            CredentialStorePortContractError::SlotStateInvariantViolation {
                check,
                identifier,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
            },
        );
    }
    verified = verified.saturating_add(3_u32);

    // Path B: ObservedAlreadyApplied (keystore slot already Provisional at token 1 while store lease lapsed)
    let slot_obs = next_slot_id(runner, check, identifier, 2_u32, 0x72_u8)?;
    let key_obs = make_stage_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        after_lapse_a,
        2_u32,
        0x72_u8,
        check,
        identifier,
        CredentialStoreOperationKind::StoreWrappingKey,
    )?;
    let key_bytes_obs = next_wrapping_key_bytes(runner, width, 2_u32, 0x72_u8);
    let plan_obs = make_stage_plan(
        principal,
        ExecutionIdempotencyScopeKind::StageExecution,
        CredentialStoreOperationPlanInput::StoreWrappingKey {
            target_slot_id: slot_obs,
            expected_width: width,
            saga_wiring_present: true,
        },
        admits_crash,
        check,
        identifier,
        CredentialStoreOperationKind::StoreWrappingKey,
    )?;
    let t1 = make_fencing_token(
        1_u64,
        check,
        identifier,
        CredentialStoreOperationKind::StoreWrappingKey,
    )?;
    let _ = invoke_caller_fenced_expect_ok(
        &subject,
        check,
        plan_obs.clone(),
        key_obs,
        t1,
        Some(make_single_use_wrapping_key(
            width,
            key_bytes_obs.clone(),
            check,
            identifier,
            CredentialStoreOperationKind::StoreWrappingKey,
        )?),
    )
    .await?;
    let _ = seed_backing_stage_lease(
        &subject,
        check,
        key_obs,
        after_lapse_a,
        0x72_u8,
        Some(make_single_use_wrapping_key(
            width,
            key_bytes_obs,
            check,
            identifier,
            CredentialStoreOperationKind::StoreWrappingKey,
        )?),
    )
    .await?;
    let after_lapse_b = advance_clock(&subject, check, lease_ms.saturating_add(1_u64))?;
    let outcome_obs =
        reconcile_expect_ok(&subject, check, plan_obs, key_obs, after_lapse_b).await?;
    if outcome_obs.resolution() != CredentialStoreReconcileResolution::ObservedAlreadyApplied {
        return Err(
            CredentialStorePortContractError::ReconcileResolutionMismatch {
                check,
                expected_resolution: CredentialStoreReconcileResolution::ObservedAlreadyApplied,
                actual_resolution: outcome_obs.resolution(),
            },
        );
    }
    verified = verified.saturating_add(1_u32);
    Ok(verified)
}
