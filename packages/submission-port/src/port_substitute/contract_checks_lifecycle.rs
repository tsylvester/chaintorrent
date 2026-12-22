//! Reconciliation port-contract check 8 (`LapsedLeaseStoreReconciliation`) for [`super::run_submission_port_contract`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    SettlementOutcomeRecordVersion, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use idempotency_store_port::call::IdempotencyCallExecutionContext;
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, SignedIntentReceiptParams,
};

use crate::call::{SubmissionCallDeps, SubmissionCallParams, call_submission};
use crate::declaration::{
    SubmissionDeclarationError, SubmissionDeduplicationKey, SubmissionOperationKind,
};
use crate::port::ISubmissionPort;
use crate::reconcile::{
    SubmissionReconcileAbsencePolicy, SubmissionReconcileDeps, SubmissionReconcileOutcome,
    SubmissionReconcileParams, SubmissionReconcilePayload, SubmissionReconcileRegisteredMember,
    reconcile_submission_lapsed_lease,
};

use super::contract_fixtures::{
    build_fresh_port_payload, build_intent_fixture, build_quota_for_plan,
    build_sponsorship_for_plan, build_stage_key, build_tls_descriptor,
};
use super::contract_helpers::{
    CONTRACT_DEFAULT_EXPIRY_SECS, CONTRACT_LEASE_LAPSE_STEP_MILLIS,
    build_submit_plan_for_declaration, pick_action_kind, pick_confirmation_tier,
    pick_payment_class, pick_primary_namespace_and_chain, pick_tls_form, prepare_subject,
};
use super::contract_store_fixture::setup_lapsed_store_custody;
use super::interface::{
    AdvancePortContractClockParams, AdvancePortContractClockPayload,
    AdvancePortContractConfirmationParams, AdvancePortContractConfirmationPayload,
    SubmissionConfirmationMode, SubmissionPortContractCheck, SubmissionPortContractRunnerDeps,
    SubmissionPortContractViolation,
};

pub(super) async fn check_lapsed_lease_store_reconciliation(
    deps: &SubmissionPortContractRunnerDeps,
    initial_unix_millis: u64,
    target_chain_ids: &BTreeMap<Caip2ChainNamespace, Caip2ChainId>,
) -> Result<u32, SubmissionPortContractViolation> {
    let check = SubmissionPortContractCheck::LapsedLeaseStoreReconciliation;
    // Scenario A: StillPendingOnChain -> driver.advance_confirmation -> SettledFromQueryReceipt
    let subj_a = prepare_subject(
        deps,
        check,
        initial_unix_millis,
        SubmissionConfirmationMode::PendingUntilAdvanced,
        None,
    )?;
    if !subj_a
        .declaration
        .supported_operations()
        .contains(&SubmissionOperationKind::SubmitIntent)
        || !subj_a
            .declaration
            .supported_operations()
            .contains(&SubmissionOperationKind::QueryReceipt)
    {
        return Ok(1);
    }
    let (_namespace, chain_id) =
        pick_primary_namespace_and_chain(&subj_a.declaration, target_chain_ids, check)?;
    let tls_form = pick_tls_form(&subj_a.declaration, check)?;
    let tls_profile = build_tls_descriptor(tls_form, false, check)?;
    let action = pick_action_kind(&subj_a.declaration, check)?;
    let payment_class = pick_payment_class(&subj_a.declaration, false, check)?;
    let min_tier = pick_confirmation_tier(&subj_a.declaration, payment_class, false, check)?;
    let outcome_version = subj_a
        .declaration
        .emitted_outcome_record_versions()
        .first()
        .copied()
        .unwrap_or(SettlementOutcomeRecordVersion::V1);
    let submit_plan = build_submit_plan_for_declaration(
        &subj_a.declaration,
        chain_id,
        payment_class,
        min_tier,
        check,
    )?;
    let run_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: IdempotencyScopeKind::SagaRun,
        correlation_id: [0x91_u8; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [0x92_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: initial_unix_millis,
    })
    .map_err(|err| SubmissionPortContractViolation::DeclarationFailed {
        check,
        source: Box::new(SubmissionDeclarationError::IdempotencyPrimitive(err)),
    })?;

    // Submit intent into subj_a (pending) and seed lapsed store lease
    let fix_a = build_intent_fixture(chain_id, action, 1, 0x71, 0x31, check)?;
    let sp_a = match submit_plan.sponsorship_envelope_form() {
        Some(form) => Some(build_sponsorship_for_plan(
            form,
            &fix_a.deduplication_key,
            submit_plan.max_sponsor_units(),
            CONTRACT_DEFAULT_EXPIRY_SECS,
            check,
        )?),
        None => None,
    };
    let q_a = match submit_plan.quota_allowance_form() {
        Some(form) => Some(build_quota_for_plan(
            form,
            &fix_a.deduplication_key,
            submit_plan.max_sponsor_units().max(1_000),
            submit_plan.max_sponsor_units().max(1_000),
            CONTRACT_DEFAULT_EXPIRY_SECS,
            BTreeSet::from([action]),
            check,
        )?),
        None => None,
    };
    let stage_key_a = build_stage_key(60, initial_unix_millis, check)?;
    {
        let port_ref: &dyn ISubmissionPort = subj_a.port.as_ref();
        let call_deps = SubmissionCallDeps {
            members: BTreeMap::from([(subj_a.declaration.identifier(), port_ref)]),
        };
        let _ = call_submission(
            &call_deps,
            SubmissionCallParams {
                identifier: subj_a.declaration.identifier(),
                plan_params: submit_plan.clone(),
            },
            build_fresh_port_payload(
                stage_key_a,
                fix_a.product,
                tls_profile.clone(),
                sp_a.clone(),
                q_a.clone(),
            ),
        )
        .await
        .map_err(
            |source| SubmissionPortContractViolation::UnexpectedPortError {
                check,
                operation_kind: SubmissionOperationKind::SubmitIntent,
                source: Box::new(source),
            },
        )?;
    }
    let store_a = setup_lapsed_store_custody(
        initial_unix_millis,
        stage_key_a,
        &fix_a.deduplication_key,
        fix_a.expected_copy,
        outcome_version,
        check,
    )
    .await?;
    let clock_a1 = subj_a
        .driver
        .advance_subject_clock(
            AdvancePortContractClockParams {
                delta_millis: CONTRACT_LEASE_LAPSE_STEP_MILLIS,
            },
            AdvancePortContractClockPayload,
        )
        .await
        .map_err(
            |source| SubmissionPortContractViolation::DriverOperationFailed {
                check,
                source: Box::new(source),
            },
        )?;
    let reconcile_deps_a = SubmissionReconcileDeps {
        submission_members: BTreeMap::from([(
            subj_a.declaration.identifier(),
            SubmissionReconcileRegisteredMember {
                declaration: subj_a.declaration.clone(),
                port: subj_a.port.clone(),
            },
        )]),
        idempotency_store_deps: store_a.store_deps,
    };
    let reconcile_params_a = SubmissionReconcileParams {
        identifier: subj_a.declaration.identifier(),
        submission_plan_params: submit_plan.clone(),
        store_call_params: store_a.store_call_params,
        outcome_record_version: outcome_version,
        absence_policy: SubmissionReconcileAbsencePolicy::RerunUnderDeduplicationKey,
    };
    let out_pending = reconcile_submission_lapsed_lease(
        &reconcile_deps_a,
        reconcile_params_a.clone(),
        SubmissionReconcilePayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key,
                call_started_at_unix_millis: clock_a1,
            },
            stage_key: stage_key_a,
            deduplication_key: fix_a.deduplication_key.clone(),
            expected_input_fingerprint: Some(store_a.input_fingerprint),
            tls_profile: tls_profile.clone(),
            sponsorship_envelope: sp_a.clone(),
            quota_allowance: q_a.clone(),
        },
    )
    .await
    .map_err(
        |source| SubmissionPortContractViolation::ReconciliationFailed {
            check,
            source: Box::new(source),
        },
    )?;
    if !matches!(
        out_pending,
        SubmissionReconcileOutcome::StillPendingOnChain(_)
    ) {
        return Err(SubmissionPortContractViolation::StateInvariantMismatch {
            check,
            operation_kind: SubmissionOperationKind::QueryReceipt,
        });
    }

    // Advance confirmation & clocks, then reconcile again -> SettledFromQueryReceipt
    let _ = subj_a
        .driver
        .advance_confirmation(
            AdvancePortContractConfirmationParams {
                target_tier: min_tier,
            },
            AdvancePortContractConfirmationPayload {
                deduplication_key: fix_a.deduplication_key.clone(),
            },
        )
        .await
        .map_err(
            |source| SubmissionPortContractViolation::DriverOperationFailed {
                check,
                source: Box::new(source),
            },
        )?;
    let _ = store_a
        .substitute
        .advance_virtual_clock(
            AdvanceSubstituteClockParams {
                delta_millis: CONTRACT_LEASE_LAPSE_STEP_MILLIS,
            },
            AdvanceSubstituteClockPayload,
        )
        .map_err(
            |_| SubmissionPortContractViolation::StateInvariantMismatch {
                check,
                operation_kind: SubmissionOperationKind::QueryReceipt,
            },
        )?;
    let clock_a2 = subj_a
        .driver
        .advance_subject_clock(
            AdvancePortContractClockParams {
                delta_millis: CONTRACT_LEASE_LAPSE_STEP_MILLIS,
            },
            AdvancePortContractClockPayload,
        )
        .await
        .map_err(
            |source| SubmissionPortContractViolation::DriverOperationFailed {
                check,
                source: Box::new(source),
            },
        )?;
    let out_settled_query = reconcile_submission_lapsed_lease(
        &reconcile_deps_a,
        reconcile_params_a,
        SubmissionReconcilePayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key,
                call_started_at_unix_millis: clock_a2,
            },
            stage_key: stage_key_a,
            deduplication_key: fix_a.deduplication_key,
            expected_input_fingerprint: Some(store_a.input_fingerprint),
            tls_profile: tls_profile.clone(),
            sponsorship_envelope: sp_a,
            quota_allowance: q_a,
        },
    )
    .await
    .map_err(
        |source| SubmissionPortContractViolation::ReconciliationFailed {
            check,
            source: Box::new(source),
        },
    )?;
    if !matches!(
        out_settled_query,
        SubmissionReconcileOutcome::SettledFromQueryReceipt(_)
    ) {
        return Err(SubmissionPortContractViolation::StateInvariantMismatch {
            check,
            operation_kind: SubmissionOperationKind::QueryReceipt,
        });
    }

    // Scenario B: Absent + RerunUnderDeduplicationKey -> SettledAfterRerun
    let subj_b = prepare_subject(
        deps,
        check,
        initial_unix_millis,
        SubmissionConfirmationMode::ImmediateAtRequestedTier,
        None,
    )?;
    let fix_b = build_intent_fixture(chain_id, action, 2, 0x72, 0x32, check)?;
    let sp_b = match submit_plan.sponsorship_envelope_form() {
        Some(form) => Some(build_sponsorship_for_plan(
            form,
            &fix_b.deduplication_key,
            submit_plan.max_sponsor_units(),
            CONTRACT_DEFAULT_EXPIRY_SECS,
            check,
        )?),
        None => None,
    };
    let q_b = match submit_plan.quota_allowance_form() {
        Some(form) => Some(build_quota_for_plan(
            form,
            &fix_b.deduplication_key,
            submit_plan.max_sponsor_units().max(1_000),
            submit_plan.max_sponsor_units().max(1_000),
            CONTRACT_DEFAULT_EXPIRY_SECS,
            BTreeSet::from([action]),
            check,
        )?),
        None => None,
    };
    let stage_key_b = build_stage_key(61, initial_unix_millis, check)?;
    let store_b = setup_lapsed_store_custody(
        initial_unix_millis,
        stage_key_b,
        &fix_b.deduplication_key,
        fix_b.product,
        outcome_version,
        check,
    )
    .await?;
    let clock_b = subj_b
        .driver
        .advance_subject_clock(
            AdvancePortContractClockParams {
                delta_millis: CONTRACT_LEASE_LAPSE_STEP_MILLIS,
            },
            AdvancePortContractClockPayload,
        )
        .await
        .map_err(
            |source| SubmissionPortContractViolation::DriverOperationFailed {
                check,
                source: Box::new(source),
            },
        )?;
    let reconcile_deps_b = SubmissionReconcileDeps {
        submission_members: BTreeMap::from([(
            subj_b.declaration.identifier(),
            SubmissionReconcileRegisteredMember {
                declaration: subj_b.declaration.clone(),
                port: subj_b.port,
            },
        )]),
        idempotency_store_deps: store_b.store_deps,
    };
    let out_rerun = reconcile_submission_lapsed_lease(
        &reconcile_deps_b,
        SubmissionReconcileParams {
            identifier: subj_b.declaration.identifier(),
            submission_plan_params: submit_plan.clone(),
            store_call_params: store_b.store_call_params,
            outcome_record_version: outcome_version,
            absence_policy: SubmissionReconcileAbsencePolicy::RerunUnderDeduplicationKey,
        },
        SubmissionReconcilePayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key,
                call_started_at_unix_millis: clock_b,
            },
            stage_key: stage_key_b,
            deduplication_key: fix_b.deduplication_key,
            expected_input_fingerprint: Some(store_b.input_fingerprint),
            tls_profile: tls_profile.clone(),
            sponsorship_envelope: sp_b,
            quota_allowance: q_b,
        },
    )
    .await
    .map_err(
        |source| SubmissionPortContractViolation::ReconciliationFailed {
            check,
            source: Box::new(source),
        },
    )?;
    if !matches!(out_rerun, SubmissionReconcileOutcome::SettledAfterRerun(_)) {
        return Err(SubmissionPortContractViolation::StateInvariantMismatch {
            check,
            operation_kind: SubmissionOperationKind::SubmitIntent,
        });
    }

    // Scenario C: Absent + SettleNoEffectObserved -> SettledObservedRefusal with once-only SignedIntentProduct release
    let subj_c = prepare_subject(
        deps,
        check,
        initial_unix_millis,
        SubmissionConfirmationMode::ImmediateAtRequestedTier,
        None,
    )?;
    let fix_c = build_intent_fixture(chain_id, action, 3, 0x73, 0x33, check)?;
    let stage_key_c = build_stage_key(62, initial_unix_millis, check)?;
    let store_c = setup_lapsed_store_custody(
        initial_unix_millis,
        stage_key_c,
        &fix_c.deduplication_key,
        fix_c.product,
        outcome_version,
        check,
    )
    .await?;
    let clock_c = subj_c
        .driver
        .advance_subject_clock(
            AdvancePortContractClockParams {
                delta_millis: CONTRACT_LEASE_LAPSE_STEP_MILLIS,
            },
            AdvancePortContractClockPayload,
        )
        .await
        .map_err(
            |source| SubmissionPortContractViolation::DriverOperationFailed {
                check,
                source: Box::new(source),
            },
        )?;
    let reconcile_deps_c = SubmissionReconcileDeps {
        submission_members: BTreeMap::from([(
            subj_c.declaration.identifier(),
            SubmissionReconcileRegisteredMember {
                declaration: subj_c.declaration.clone(),
                port: subj_c.port,
            },
        )]),
        idempotency_store_deps: store_c.store_deps,
    };
    let params_c = SubmissionReconcileParams {
        identifier: subj_c.declaration.identifier(),
        submission_plan_params: submit_plan,
        store_call_params: store_c.store_call_params,
        outcome_record_version: outcome_version,
        absence_policy: SubmissionReconcileAbsencePolicy::SettleNoEffectObserved,
    };
    let payload_c = SubmissionReconcilePayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key,
            call_started_at_unix_millis: clock_c,
        },
        stage_key: stage_key_c,
        deduplication_key: fix_c.deduplication_key.clone(),
        expected_input_fingerprint: Some(store_c.input_fingerprint),
        tls_profile,
        sponsorship_envelope: None,
        quota_allowance: None,
    };
    let out_refusal =
        reconcile_submission_lapsed_lease(&reconcile_deps_c, params_c.clone(), payload_c.clone())
            .await
            .map_err(
                |source| SubmissionPortContractViolation::ReconciliationFailed {
                    check,
                    source: Box::new(source),
                },
            )?;
    let SubmissionReconcileOutcome::SettledObservedRefusal(settled_refusal) = out_refusal else {
        return Err(SubmissionPortContractViolation::StateInvariantMismatch {
            check,
            operation_kind: SubmissionOperationKind::SubmitIntent,
        });
    };
    let Some(released_intent) = settled_refusal.released_unconsumed_signed_intent else {
        return Err(SubmissionPortContractViolation::SingleUseRecoveryMismatch {
            check,
            operation_kind: SubmissionOperationKind::SubmitIntent,
        });
    };
    if released_intent != fix_c.expected_copy {
        return Err(SubmissionPortContractViolation::SingleUseRecoveryMismatch {
            check,
            operation_kind: SubmissionOperationKind::SubmitIntent,
        });
    }
    let decoded_released = released_intent
        .decode_receipt(SignedIntentReceiptParams {
            accepted_form: fix_c.expected_copy.form_descriptor(),
        })
        .map_err(|err| SubmissionPortContractViolation::DeclarationFailed {
            check,
            source: Box::new(SubmissionDeclarationError::IntentAndVoucherForms(err)),
        })?;
    let released_dedup = SubmissionDeduplicationKey::from_signed_intent_view(&decoded_released)
        .map_err(
            |source| SubmissionPortContractViolation::DeclarationFailed {
                check,
                source: Box::new(source),
            },
        )?;
    if released_dedup != fix_c.deduplication_key {
        return Err(SubmissionPortContractViolation::SingleUseRecoveryMismatch {
            check,
            operation_kind: SubmissionOperationKind::SubmitIntent,
        });
    }

    // Re-running reconciliation on the settled refusal confirms once-only release & custody erasure
    let replay_out = reconcile_submission_lapsed_lease(&reconcile_deps_c, params_c, payload_c)
        .await
        .map_err(
            |source| SubmissionPortContractViolation::ReconciliationFailed {
                check,
                source: Box::new(source),
            },
        )?;
    if !matches!(
        replay_out,
        SubmissionReconcileOutcome::AlreadySettledObservedRefusal(_)
    ) {
        return Err(SubmissionPortContractViolation::StateInvariantMismatch {
            check,
            operation_kind: SubmissionOperationKind::SubmitIntent,
        });
    }
    Ok(5)
}
