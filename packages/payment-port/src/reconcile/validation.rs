//! Pre-dispatch validation, exhaustive store output-arm extraction, lock-snapshot and settlement-output conformance verification, released-custody extraction, and direct workspace `tracing` event helpers for [`super::dispatch`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, MIN_ISSUED_AT_UNIX_MILLIS, ObservedSettlementFactKind,
    SettlementOutcomePayload, StageIdempotencyKey,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyStoreOperationKind, OutcomeOutputSlotDeclaration, ServiceDeduplicationIdentity,
};
use idempotency_store_port::error::RecoveredSingleUseInputs;
use idempotency_store_port::port::{
    IdempotencyStoreOutput, StageOutcomeSettledResponse, StageResumedOrReplayResponse,
};
use protocol_products::deployment_identity::{
    PaymentAssetId, PaymentAssetIdReceiptParams, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
use tracing::{info, warn};

use crate::acceptance::{
    PaymentAcceptanceDeps, PaymentAcceptanceParams, PaymentAcceptancePayload, PaymentAcceptedForms,
    admit_payment_composition,
};
use crate::declaration::{
    CheckedPaymentAmount, PaymentLockId, PaymentLockLifecycleState, PaymentLockStatusSnapshot,
    PaymentSettlementOutput, PublishedLockExpiryWindow, UnconsumedPaymentInputs,
    UnconsumedPaymentInputsConstructorParams,
};
use crate::error::PaymentReceiptSlot;

use super::interface::{
    PaymentReconcileDeps, PaymentReconcileError, PaymentReconcileEscalationReason,
    PaymentReconcileParams, PaymentReconcilePayload, PaymentReconcileRegisteredMember,
};

pub(super) struct ValidatedPreDispatch<'a> {
    pub(super) member: &'a PaymentReconcileRegisteredMember,
    pub(super) accepted_forms: PaymentAcceptedForms,
    pub(super) expected_output_slots: Vec<OutcomeOutputSlotDeclaration>,
}

pub(super) struct PresentLockSnapshot {
    pub(super) payment_asset_id: PaymentAssetId,
    pub(super) amount: CheckedPaymentAmount,
    pub(super) expiry_window: PublishedLockExpiryWindow,
    pub(super) settled_tier: SettlementTierIdentifier,
}

pub(super) enum ValidatedLockSnapshot {
    Absent,
    Present(Box<PresentLockSnapshot>),
}

pub(super) struct SettlementRecordValidationParams<'a> {
    pub(super) params: &'a PaymentReconcileParams,
    pub(super) accepted_forms: &'a PaymentAcceptedForms,
    pub(super) expected_output_slots: &'a [OutcomeOutputSlotDeclaration],
    pub(super) lock_id: PaymentLockId,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) active_fencing_token: FencingToken,
    pub(super) recorded_fingerprint: InputFingerprint,
    pub(super) recorded_deduplication: Option<ServiceDeduplicationIdentity>,
}

pub(super) fn validate_pre_dispatch<'a>(
    deps: &'a PaymentReconcileDeps,
    params: &PaymentReconcileParams,
    payload: &PaymentReconcilePayload,
) -> Result<ValidatedPreDispatch<'a>, PaymentReconcileError> {
    let target_member = params.payment_plan_params.member_id;
    let member = match deps.payment_members.get(&target_member) {
        Some(registered) if registered.declaration.member_id == target_member => registered,
        Some(_) | None => {
            return Err(PaymentReconcileError::UnselectedMember {
                identifier: target_member,
            });
        }
    };

    let key_issued = payload.execution_key.issued_at_unix_millis();
    if payload.observed_at_unix_seconds == 0
        || payload.reconciled_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS
        || payload.reconciled_at_unix_millis < key_issued
    {
        return Err(PaymentReconcileError::InvalidReconcileTimestamp {
            observed_at_unix_seconds: payload.observed_at_unix_seconds,
            reconciled_at_unix_millis: payload.reconciled_at_unix_millis,
            key_issued_at_unix_millis: key_issued,
        });
    }

    let expected_version = params.payment_plan_params.outcome_record_version;
    let expected_output_slots = if params.expected_outcome_form.minimum_record_version()
        > expected_version
    {
        return Err(PaymentReconcileError::InvalidExpectedOutcomeForm { expected_version });
    } else {
        match params.expected_outcome_form.arm_form() {
            IdempotencyOutcomeArmForm::OutputProducts { output_slots }
                if !output_slots.is_empty()
                    && output_slots
                        .iter()
                        .all(|slot| !slot.custody_mode().is_single_use()) =>
            {
                output_slots.clone()
            }
            IdempotencyOutcomeArmForm::OutputProducts { .. }
            | IdempotencyOutcomeArmForm::ObservedSettlement { .. } => {
                return Err(PaymentReconcileError::InvalidExpectedOutcomeForm { expected_version });
            }
        }
    };

    let accepted_forms = admit_payment_composition(
        &PaymentAcceptanceDeps {},
        PaymentAcceptanceParams {
            declaration: member.declaration.clone(),
            plan_params: params.payment_plan_params.clone(),
            min_payment_amount: params.min_payment_amount,
            max_payment_amount: params.max_payment_amount,
            finality_wiring: params.finality_wiring,
        },
        PaymentAcceptancePayload {
            input_form: payload.input_form,
            declared_amount: payload.declared_amount,
        },
    )
    .map_err(|refusal| PaymentReconcileError::CompositionRefusal(Box::new(refusal)))?;

    Ok(ValidatedPreDispatch {
        member,
        accepted_forms,
        expected_output_slots,
    })
}

pub(super) const fn store_output_operation(
    output: &IdempotencyStoreOutput,
) -> IdempotencyStoreOperationKind {
    match output {
        IdempotencyStoreOutput::StageLeaseOrReplay(_) => {
            IdempotencyStoreOperationKind::AcquireStageLease
        }
        IdempotencyStoreOutput::StageResumedOrReplay(_) => {
            IdempotencyStoreOperationKind::ResumeStageByKey
        }
        IdempotencyStoreOutput::StageLeaseRenewed(_) => {
            IdempotencyStoreOperationKind::RenewStageLease
        }
        IdempotencyStoreOutput::StageOutcomeSettled(_) => {
            IdempotencyStoreOperationKind::SettleStageOutcome
        }
        IdempotencyStoreOutput::SingleUseOutputsClaimed(_) => {
            IdempotencyStoreOperationKind::ClaimSingleUseOutputs
        }
        IdempotencyStoreOutput::SagaRunCheckpointed(_) => {
            IdempotencyStoreOperationKind::CheckpointSagaRun
        }
        IdempotencyStoreOutput::LapsedRecordsListed(_) => {
            IdempotencyStoreOperationKind::ListLapsedRecords
        }
        IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
            IdempotencyStoreOperationKind::PurgeExpiredRecords
        }
    }
}

pub(super) fn expect_stage_resumed_or_replay(
    output: IdempotencyStoreOutput,
) -> Result<Box<StageResumedOrReplayResponse>, PaymentReconcileError> {
    match output {
        IdempotencyStoreOutput::StageResumedOrReplay(resp) => Ok(resp),
        other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => {
            Err(PaymentReconcileError::StoreOutputArmMismatch {
                expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                actual_operation: store_output_operation(&other),
            })
        }
    }
}

pub(super) fn expect_stage_outcome_settled(
    output: IdempotencyStoreOutput,
) -> Result<Box<StageOutcomeSettledResponse>, PaymentReconcileError> {
    match output {
        IdempotencyStoreOutput::StageOutcomeSettled(resp) => Ok(resp),
        other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => {
            Err(PaymentReconcileError::StoreOutputArmMismatch {
                expected_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
                actual_operation: store_output_operation(&other),
            })
        }
    }
}

pub(super) fn validate_lock_snapshot(
    snapshot: &PaymentLockStatusSnapshot,
    params: &PaymentReconcileParams,
    expected_lock_id: PaymentLockId,
) -> Result<ValidatedLockSnapshot, PaymentReconcileError> {
    let lifecycle_state = snapshot.lifecycle_state;
    if snapshot.lock_id != expected_lock_id || snapshot.observed_at_unix_seconds == 0 {
        return Err(PaymentReconcileError::MalformedLockSnapshot {
            lock_id: expected_lock_id,
            lifecycle_state,
            rejected_slot: PaymentReceiptSlot::OutputForm,
        });
    }
    match lifecycle_state {
        PaymentLockLifecycleState::Absent => {
            if snapshot.payment_asset_id.is_some() {
                return Err(PaymentReconcileError::MalformedLockSnapshot {
                    lock_id: expected_lock_id,
                    lifecycle_state,
                    rejected_slot: PaymentReceiptSlot::PaymentAsset,
                });
            }
            if snapshot.amount.is_some()
                || snapshot.expiry_window.is_some()
                || snapshot.settled_tier.is_some()
            {
                return Err(PaymentReconcileError::MalformedLockSnapshot {
                    lock_id: expected_lock_id,
                    lifecycle_state,
                    rejected_slot: PaymentReceiptSlot::OutputForm,
                });
            }
            Ok(ValidatedLockSnapshot::Absent)
        }
        PaymentLockLifecycleState::ProvisionalLocked
        | PaymentLockLifecycleState::ReleasedToSeller
        | PaymentLockLifecycleState::RefundedToBuyer => {
            let Some(payment_asset_id) = snapshot.payment_asset_id.clone() else {
                return Err(PaymentReconcileError::MalformedLockSnapshot {
                    lock_id: expected_lock_id,
                    lifecycle_state,
                    rejected_slot: PaymentReceiptSlot::PaymentAsset,
                });
            };
            let accepted_form = params
                .payment_plan_params
                .member_id
                .expected_payment_asset_form();
            if payment_asset_id
                .decode_receipt(PaymentAssetIdReceiptParams { accepted_form })
                .is_err()
            {
                return Err(PaymentReconcileError::MalformedLockSnapshot {
                    lock_id: expected_lock_id,
                    lifecycle_state,
                    rejected_slot: PaymentReceiptSlot::PaymentAsset,
                });
            }
            let (Some(amount), Some(expiry_window), Some(settled_tier)) = (
                snapshot.amount,
                snapshot.expiry_window,
                snapshot.settled_tier,
            ) else {
                return Err(PaymentReconcileError::MalformedLockSnapshot {
                    lock_id: expected_lock_id,
                    lifecycle_state,
                    rejected_slot: PaymentReceiptSlot::OutputForm,
                });
            };
            Ok(ValidatedLockSnapshot::Present(Box::new(
                PresentLockSnapshot {
                    payment_asset_id,
                    amount,
                    expiry_window,
                    settled_tier,
                },
            )))
        }
    }
}

pub(super) fn evaluate_plan_attributes_and_tier(
    present: &PresentLockSnapshot,
    params: &PaymentReconcileParams,
    declared_amount: Option<CheckedPaymentAmount>,
) -> Option<PaymentReconcileEscalationReason> {
    let expiry_exceeds_cap = present.expiry_window.duration_seconds()
        > params.payment_plan_params.max_lock_expiry_window_seconds;
    if expiry_exceeds_cap {
        emit_max_expiry_window_event(
            params.payment_plan_params.max_lock_expiry_window_seconds,
            present.expiry_window.duration_seconds(),
            "expiry_window_exceeds_plan_cap",
        );
    }
    let asset_mismatch = present.payment_asset_id != params.payment_plan_params.payment_asset_id;
    let below_min = present
        .amount
        .checked_remaining_after_debit(params.min_payment_amount)
        .is_err();
    let above_max = params
        .max_payment_amount
        .checked_remaining_after_debit(present.amount)
        .is_err();
    let declared_mismatch = declared_amount.is_some_and(|expected| present.amount != expected);

    if asset_mismatch || below_min || above_max || declared_mismatch || expiry_exceeds_cap {
        return Some(PaymentReconcileEscalationReason::LockAttributesContradictPlan);
    }
    if !present
        .settled_tier
        .satisfies_minimum(params.payment_plan_params.minimum_settlement_tier)
    {
        return Some(PaymentReconcileEscalationReason::SettlementTierBelowMinimum);
    }
    None
}

pub(super) fn validate_settlement_output_and_build_record(
    settlement_output: &PaymentSettlementOutput,
    ctx: &SettlementRecordValidationParams<'_>,
) -> Result<IdempotencyOutcomeRecord, PaymentReconcileError> {
    if settlement_output.output_form() != ctx.accepted_forms.output_form
        || settlement_output.lock_id() != ctx.lock_id
        || settlement_output.lifecycle_state() != ctx.accepted_forms.output_form.resulting_state()
    {
        return Err(PaymentReconcileError::NonConformantSettlementOutput {
            lock_id: ctx.lock_id,
            rejected_slot: PaymentReceiptSlot::OutputForm,
        });
    }
    let envelope = settlement_output.outcome_envelope();
    if envelope.fencing_token() != ctx.active_fencing_token
        || envelope.record_version() != ctx.params.payment_plan_params.outcome_record_version
        || envelope.settled_at_unix_millis() < ctx.stage_key.issued_at_unix_millis()
    {
        return Err(PaymentReconcileError::NonConformantSettlementOutput {
            lock_id: ctx.lock_id,
            rejected_slot: PaymentReceiptSlot::OutcomeEnvelope,
        });
    }
    match envelope.payload() {
        SettlementOutcomePayload::OutputProducts { .. } => {}
        SettlementOutcomePayload::ObservedSettlement(_) => {
            return Err(PaymentReconcileError::NonConformantSettlementOutput {
                lock_id: ctx.lock_id,
                rejected_slot: PaymentReceiptSlot::OutcomeEnvelope,
            });
        }
    }
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: ctx
                .params
                .idempotency_store_params
                .plan_params
                .namespace()
                .clone(),
            stage_key: ctx.stage_key,
            input_fingerprint: ctx.recorded_fingerprint,
            deduplication_identity: ctx.recorded_deduplication.clone(),
            envelope: envelope.clone(),
            output_slot_declarations: ctx.expected_output_slots.to_vec(),
        })
        .map_err(|_| PaymentReconcileError::NonConformantSettlementOutput {
            lock_id: ctx.lock_id,
            rejected_slot: PaymentReceiptSlot::OutcomeEnvelope,
        })?;
    if !outcome_record.matches_form(&ctx.params.expected_outcome_form) {
        return Err(PaymentReconcileError::NonConformantSettlementOutput {
            lock_id: ctx.lock_id,
            rejected_slot: PaymentReceiptSlot::OutcomeEnvelope,
        });
    }
    Ok(outcome_record)
}

pub(super) fn extract_released_unconsumed_inputs(
    lock_id: PaymentLockId,
    fact_kind: ObservedSettlementFactKind,
    expected_signed_intent_form: SignedIntentFormDescriptor,
    mut released: RecoveredSingleUseInputs,
) -> Result<Option<UnconsumedPaymentInputs>, PaymentReconcileError> {
    if fact_kind != ObservedSettlementFactKind::NoEffectObserved {
        if !released.is_empty() {
            return Err(PaymentReconcileError::NonConformantReleasedCustody {
                lock_id,
                released_inputs: Box::new(released),
            });
        }
        return Ok(None);
    }

    let has_other_partitions = !released.raw_wrappers.is_empty()
        || !released.deployment_allocations.is_empty()
        || !released.issuance_secrets.is_empty()
        || !released.claim_vouchers.is_empty();
    let too_many_intents = released.signed_intents.len() > 1;
    let wrong_intent_form = released
        .signed_intents
        .first()
        .is_some_and(|slot| slot.slot_form != expected_signed_intent_form);

    if has_other_partitions || too_many_intents || wrong_intent_form {
        return Err(PaymentReconcileError::NonConformantReleasedCustody {
            lock_id,
            released_inputs: Box::new(released),
        });
    }

    let recovered = released.signed_intents.pop().map(|slot| {
        UnconsumedPaymentInputs::from_signed_intent(UnconsumedPaymentInputsConstructorParams {
            signed_intent: slot.product,
        })
    });
    Ok(recovered)
}

pub(super) fn emit_lease_duration_event(
    lease_duration_millis: u64,
    event_kind: &'static str,
    previous_token_sequence: u64,
    active_token_sequence: Option<u64>,
) {
    info!(
        setting = "idempotency_store.timing_policy.lease_duration_millis",
        lease_duration_millis,
        event_kind,
        previous_token_sequence,
        active_token_sequence,
        "payment_reconcile_lease_setting_event"
    );
}

pub(super) fn emit_max_expiry_window_event(
    max_lock_expiry_window_seconds: u64,
    observed_duration_seconds: u64,
    event_kind: &'static str,
) {
    warn!(
        setting = "payment_plan_params.max_lock_expiry_window_seconds",
        max_lock_expiry_window_seconds,
        observed_duration_seconds,
        event_kind,
        "payment_reconcile_expiry_window_setting_event"
    );
}

pub(super) fn emit_call_deadline_event(
    call_deadline_millis: u64,
    disposition: &'static str,
    event_kind: &'static str,
) {
    warn!(
        setting = "payment_plan_params.call_deadline_millis",
        call_deadline_millis,
        disposition,
        event_kind,
        "payment_reconcile_call_deadline_setting_event"
    );
}

pub(super) fn emit_success_outcome_event(
    outcome_kind: &'static str,
    detail: &'static str,
    duration_millis: u64,
) {
    info!(
        outcome = outcome_kind,
        detail, duration_millis, "payment_reconcile_outcome"
    );
}

const fn error_label(err: &PaymentReconcileError) -> (&'static str, &'static str) {
    match err {
        PaymentReconcileError::PaymentPort(inner) => (
            inner.disposition().name(),
            match inner.refusal_detail_kind() {
                Some(kind) => kind.name(),
                None => "member_source",
            },
        ),
        PaymentReconcileError::IdempotencyStore(inner) => (
            inner.disposition().name(),
            match inner.refusal_kind() {
                Some(kind) => kind.name(),
                None => "member_source",
            },
        ),
        PaymentReconcileError::CompositionRefusal(_) => ("value_refusal", "composition_refusal"),
        PaymentReconcileError::Declaration(_) => ("value_refusal", "declaration"),
        PaymentReconcileError::IdempotencyPrimitive(_) => {
            ("value_refusal", "idempotency_primitive")
        }
        PaymentReconcileError::IdempotencyDeclaration(_) => {
            ("value_refusal", "idempotency_declaration")
        }
        PaymentReconcileError::UnknownEscalationReasonName { .. } => {
            ("value_refusal", "unknown_escalation_reason_name")
        }
        PaymentReconcileError::UnknownEscalationReasonWireCode { .. } => {
            ("value_refusal", "unknown_escalation_reason_wire_code")
        }
        PaymentReconcileError::UnselectedMember { .. } => {
            ("pre_effect_failure", "unselected_member")
        }
        PaymentReconcileError::InvalidReconcileTimestamp { .. } => {
            ("value_refusal", "invalid_reconcile_timestamp")
        }
        PaymentReconcileError::InvalidExpectedOutcomeForm { .. } => {
            ("value_refusal", "invalid_expected_outcome_form")
        }
        PaymentReconcileError::StoreOutputArmMismatch { .. } => {
            ("ambiguous_in_flight_failure", "store_output_arm_mismatch")
        }
        PaymentReconcileError::MalformedLockSnapshot { .. } => {
            ("ambiguous_in_flight_failure", "malformed_lock_snapshot")
        }
        PaymentReconcileError::NonConformantSettlementOutput { .. } => (
            "ambiguous_in_flight_failure",
            "non_conformant_settlement_output",
        ),
        PaymentReconcileError::NonConformantReleasedCustody { .. } => (
            "ambiguous_in_flight_failure",
            "non_conformant_released_custody",
        ),
    }
}

pub(super) fn emit_error_outcome_event(err: &PaymentReconcileError, duration_millis: u64) {
    let (disposition, refusal_detail) = error_label(err);
    warn!(
        outcome = "error",
        disposition, refusal_detail, duration_millis, "payment_reconcile_outcome"
    );
}
