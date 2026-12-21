//! Stateful port-contract check 8: observed conflict data-only `ObservedServiceSettlement` / `ReplayedFailure` replay and higher-token `ObservedSlotFencingConflict` `EscalateToOperator` classification.

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use proptest::test_runner::TestRunner;

use crate::call::{CredentialStoreCallParams, CredentialStoreCallPayload, call_credential_store};
use crate::declaration::{
    CredentialStoreCrashRepetitionPolicy, CredentialStoreOperationKind,
    CredentialStoreOperationPlanInput,
};
use crate::error::CredentialStoreRefusalDetail;
use crate::port::CredentialStoreInvocationEnvelope;
use crate::reconcile::{
    CredentialStoreReconcileError, CredentialStoreReconcileParams, CredentialStoreReconcilePayload,
    CredentialStoreReconcileRecoveryClassification, reconcile_credential_store,
};

use super::contract_helpers::{
    advance_clock, call_deps_for_subject, declaration_supports_all, invoke_caller_fenced_expect_ok,
    make_fencing_token, make_single_use_wrapping_key, make_stage_key, make_stage_plan,
    next_slot_id, next_wrapping_key_bytes, prepare_subject, reconcile_deps_for_subject,
    seed_backing_stage_lease,
};
use super::interface::{
    CredentialStorePortContractCheck, CredentialStorePortContractError,
    CredentialStorePortContractRunnerDeps, CredentialStorePortContractRunnerParams,
};
use super::interface_contract::InternalContractCheckReturn;

pub(super) async fn check_observed_conflict_data_only_settlement_and_fencing_escalation(
    deps: &CredentialStorePortContractRunnerDeps,
    params: CredentialStorePortContractRunnerParams,
    runner: &mut TestRunner,
) -> InternalContractCheckReturn {
    let check =
        CredentialStorePortContractCheck::ObservedConflictDataOnlySettlementAndFencingEscalation;
    let subject = prepare_subject(deps, check, params.initial_unix_millis, None)?;
    let identifier = subject.declaration.identifier();
    let call_deps = call_deps_for_subject(&subject);
    let reconcile_deps = reconcile_deps_for_subject(&subject);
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
        &[
            CredentialStoreOperationKind::StoreWrappingKey,
            CredentialStoreOperationKind::FinalizeWrappingKey,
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

    // Part A: Lapsed FinalizeWrappingKey on Absent slot -> SettledObservedConflict (DurablySettledObservedFailure) + ResumeByKey ReplayedFailure.
    let slot_missing = next_slot_id(runner, check, identifier, 1_u32, 0x81_u8)?;
    let key_missing = make_stage_key(
        ExecutionIdempotencyScopeKind::SagaFinalizer,
        params.initial_unix_millis,
        1_u32,
        0x81_u8,
        check,
        identifier,
        CredentialStoreOperationKind::FinalizeWrappingKey,
    )?;
    let _ = seed_backing_stage_lease(
        &subject,
        check,
        key_missing,
        params.initial_unix_millis,
        0x81_u8,
        None,
    )
    .await?;
    let after_lapse_a = advance_clock(&subject, check, lease_ms.saturating_add(1_u64))?;
    let finalize_missing_plan = make_stage_plan(
        principal.clone(),
        ExecutionIdempotencyScopeKind::SagaFinalizer,
        CredentialStoreOperationPlanInput::FinalizeWrappingKey {
            target_slot_id: slot_missing,
            expected_width: width,
        },
        admits_crash,
        check,
        identifier,
        CredentialStoreOperationKind::FinalizeWrappingKey,
    )?;
    let conflict_err = match reconcile_credential_store(
        &reconcile_deps,
        CredentialStoreReconcileParams {
            credential_store_identifier: identifier,
            stage_plan_params: finalize_missing_plan.clone(),
            idempotency_store_params: subject.idempotency_store_params.clone(),
            outcome_record_version: subject.outcome_record_version,
        },
        CredentialStoreReconcilePayload {
            stage_key: key_missing,
            call_started_at_unix_millis: after_lapse_a,
            expected_fingerprint: None,
        },
    )
    .await
    {
        Ok(_) => {
            return Err(CredentialStorePortContractError::ExpectedRefusalMissing {
                check,
                operation_kind: CredentialStoreOperationKind::FinalizeWrappingKey,
            });
        }
        Err(err) => err,
    };
    if conflict_err.recovery_classification()
        != CredentialStoreReconcileRecoveryClassification::DurablySettledObservedFailure
    {
        return Err(
            CredentialStorePortContractError::ReconcileRecoveryClassificationMismatch {
                check,
                expected_classification:
                    CredentialStoreReconcileRecoveryClassification::DurablySettledObservedFailure,
                actual_classification: conflict_err.recovery_classification(),
            },
        );
    }
    if !matches!(
        conflict_err,
        CredentialStoreReconcileError::SettledObservedConflict(_)
    ) {
        return Err(
            CredentialStorePortContractError::SlotStateInvariantViolation {
                check,
                identifier,
                operation_kind: CredentialStoreOperationKind::FinalizeWrappingKey,
            },
        );
    }
    let replay_err = match call_credential_store(
        &call_deps,
        CredentialStoreCallParams {
            identifier,
            plan_params: finalize_missing_plan,
        },
        CredentialStoreCallPayload {
            idempotency_key: key_missing,
            envelope: CredentialStoreInvocationEnvelope::ResumeByKey,
        },
    )
    .await
    {
        Ok(_) => {
            return Err(CredentialStorePortContractError::ExpectedRefusalMissing {
                check,
                operation_kind: CredentialStoreOperationKind::FinalizeWrappingKey,
            });
        }
        Err(err) => err,
    };
    if !matches!(
        replay_err.refusal_detail(),
        Some(CredentialStoreRefusalDetail::ReplayedFailure { .. })
    ) {
        return Err(
            CredentialStorePortContractError::SlotStateInvariantViolation {
                check,
                identifier,
                operation_kind: CredentialStoreOperationKind::FinalizeWrappingKey,
            },
        );
    }
    verified = verified.saturating_add(2_u32);

    // Part B: Higher-token slot triggers ObservedSlotFencingConflict -> EscalateToOperator.
    let slot_fenced = next_slot_id(runner, check, identifier, 2_u32, 0x82_u8)?;
    let key_fenced = make_stage_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        after_lapse_a,
        2_u32,
        0x82_u8,
        check,
        identifier,
        CredentialStoreOperationKind::StoreWrappingKey,
    )?;
    let key_bytes_fenced = next_wrapping_key_bytes(runner, width, 2_u32, 0x82_u8);
    let plan_fenced = make_stage_plan(
        principal,
        ExecutionIdempotencyScopeKind::StageExecution,
        CredentialStoreOperationPlanInput::StoreWrappingKey {
            target_slot_id: slot_fenced,
            expected_width: width,
            saga_wiring_present: true,
        },
        admits_crash,
        check,
        identifier,
        CredentialStoreOperationKind::StoreWrappingKey,
    )?;
    let high_token = make_fencing_token(
        5_u64,
        check,
        identifier,
        CredentialStoreOperationKind::StoreWrappingKey,
    )?;
    let _ = invoke_caller_fenced_expect_ok(
        &subject,
        check,
        plan_fenced.clone(),
        key_fenced,
        high_token,
        Some(make_single_use_wrapping_key(
            width,
            key_bytes_fenced.clone(),
            check,
            identifier,
            CredentialStoreOperationKind::StoreWrappingKey,
        )?),
    )
    .await?;
    let _ = seed_backing_stage_lease(
        &subject,
        check,
        key_fenced,
        after_lapse_a,
        0x82_u8,
        Some(make_single_use_wrapping_key(
            width,
            key_bytes_fenced,
            check,
            identifier,
            CredentialStoreOperationKind::StoreWrappingKey,
        )?),
    )
    .await?;
    let after_lapse_b = advance_clock(&subject, check, lease_ms.saturating_add(1_u64))?;
    let fence_err = match reconcile_credential_store(
        &reconcile_deps,
        CredentialStoreReconcileParams {
            credential_store_identifier: identifier,
            stage_plan_params: plan_fenced,
            idempotency_store_params: subject.idempotency_store_params.clone(),
            outcome_record_version: subject.outcome_record_version,
        },
        CredentialStoreReconcilePayload {
            stage_key: key_fenced,
            call_started_at_unix_millis: after_lapse_b,
            expected_fingerprint: None,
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
    if fence_err.recovery_classification()
        != CredentialStoreReconcileRecoveryClassification::EscalateToOperator
    {
        return Err(
            CredentialStorePortContractError::ReconcileRecoveryClassificationMismatch {
                check,
                expected_classification:
                    CredentialStoreReconcileRecoveryClassification::EscalateToOperator,
                actual_classification: fence_err.recovery_classification(),
            },
        );
    }
    if !matches!(
        fence_err,
        CredentialStoreReconcileError::ObservedSlotFencingConflict(_)
    ) {
        return Err(
            CredentialStorePortContractError::SlotStateInvariantViolation {
                check,
                identifier,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
            },
        );
    }
    verified = verified.saturating_add(1_u32);
    Ok(verified)
}
