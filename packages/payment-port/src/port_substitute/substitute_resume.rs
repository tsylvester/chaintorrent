//! Key-only `PaymentCallEnvelope::ResumeByKey` execution and re-stamping helpers for [`super::substitute_invoke`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, SettlementOutcomeEnvelope, SettlementOutcomeRecordVersion,
};
use protocol_products::deployment_identity::{
    IntervalIndex, IntervalIndexConstructorParams, IntervalIndexFormDescriptor, IntervalIndexView,
};

use crate::declaration::{
    ExpiryRefundTrigger, PaymentExecutionContext, PaymentLockLifecycleState, PaymentLockReceipt,
    PaymentOperationKind, PaymentOutputFormDescriptor, PaymentPlanParams, PaymentRefundReceipt,
    PaymentReleaseReceipt, PaymentResumeByKeyRequest, PaymentSettlementOutput,
};
use crate::error::{PaymentDisposition, PaymentReceiptSlot, PaymentRefusalDetail};
use crate::port::PaymentPortInvokeReturn;

use super::interface::{
    PaymentPortSubstitute, PaymentSubstituteMemberError, PaymentSubstituteServiceState,
};
use super::interface_substitute::{
    PaymentSubstituteState, StoredExecutionRecord, StoredLockRecord,
};
use super::substitute_helpers::{
    build_outcome_envelope, derive_settlement_digest, make_member_error, make_refusal_error,
};
use super::substitute_resume_exec::{SeededResumeExecParams, execute_seeded_template};

fn restamp_output_envelope(
    mut output: PaymentSettlementOutput,
    envelope: SettlementOutcomeEnvelope,
) -> PaymentSettlementOutput {
    match &mut output {
        PaymentSettlementOutput::Locked(r) => r.outcome_envelope = envelope,
        PaymentSettlementOutput::Released(r) => r.outcome_envelope = envelope,
        PaymentSettlementOutput::Refunded(r) => r.outcome_envelope = envelope,
    }
    output
}

fn default_genesis_interval() -> Option<IntervalIndex> {
    IntervalIndex::try_new(IntervalIndexConstructorParams {
        form_descriptor: IntervalIndexFormDescriptor::GenesisZero,
        view: IntervalIndexView { interval: 0 },
    })
    .ok()
}

fn target_state_for_operation(operation_kind: PaymentOperationKind) -> PaymentLockLifecycleState {
    match operation_kind {
        PaymentOperationKind::CreateLock => PaymentLockLifecycleState::ProvisionalLocked,
        PaymentOperationKind::ReleaseOnDelivery => PaymentLockLifecycleState::ReleasedToSeller,
        PaymentOperationKind::RefundOnExpiry => PaymentLockLifecycleState::RefundedToBuyer,
    }
}

fn build_receipt_from_existing_lock(
    sub: &PaymentPortSubstitute,
    lock: &StoredLockRecord,
    resume: PaymentResumeByKeyRequest,
    plan: &PaymentPlanParams,
    fencing_token: FencingToken,
    settled_at_unix_millis: u64,
    observed_unix_seconds: u64,
) -> Result<PaymentSettlementOutput, PaymentSubstituteMemberError> {
    let digest = derive_settlement_digest(
        &sub.digest_key,
        sub.declaration.member_id,
        resume.operation_kind,
        lock.lock_id,
        fencing_token,
        lock.amount.minor_units(),
    )?;
    let envelope = build_outcome_envelope(
        plan.outcome_record_version,
        fencing_token,
        settled_at_unix_millis,
        lock.lock_id,
        resume.operation_kind,
    )?;
    let output = match resume.operation_kind {
        PaymentOperationKind::CreateLock => {
            PaymentSettlementOutput::Locked(Box::new(PaymentLockReceipt {
                output_form: resume.expected_output_form,
                lock_id: lock.lock_id,
                payment_asset_id: lock.payment_asset_id.clone(),
                amount: lock.amount,
                buyer_principal: lock.buyer_principal.clone(),
                seller_principal: lock.seller_principal.clone(),
                entitlement_id: lock.entitlement_id.clone(),
                expiry_window: lock.expiry_window,
                settled_tier: lock.settled_tier,
                single_use_commit_receipt: lock.last_commit_receipt,
                settlement_digest: digest,
                outcome_envelope: envelope,
            }))
        }
        PaymentOperationKind::ReleaseOnDelivery => {
            let (old_interval, new_interval) = match lock.last_intervals.clone() {
                Some(pair) => pair,
                None => {
                    let Some(genesis) = default_genesis_interval() else {
                        return Err(PaymentSubstituteMemberError::UnknownLockForResume {
                            lock_id: lock.lock_id,
                            operation_kind: resume.operation_kind,
                        });
                    };
                    (genesis.clone(), genesis)
                }
            };
            PaymentSettlementOutput::Released(Box::new(PaymentReleaseReceipt {
                output_form: resume.expected_output_form,
                lock_id: lock.lock_id,
                payment_asset_id: lock.payment_asset_id.clone(),
                amount: lock.amount,
                buyer_principal: lock.buyer_principal.clone(),
                seller_principal: lock.seller_principal.clone(),
                entitlement_id: lock.entitlement_id.clone(),
                old_interval,
                new_interval,
                settled_tier: lock.settled_tier,
                single_use_commit_receipt: lock.last_commit_receipt,
                settlement_digest: digest,
                outcome_envelope: envelope,
            }))
        }
        PaymentOperationKind::RefundOnExpiry => {
            let (refund_trigger, refunded_at_unix_seconds) = match lock.last_refund_info {
                Some(info) => info,
                None => {
                    let trigger = match resume.expected_output_form {
                        PaymentOutputFormDescriptor::RefundedLock { refund_trigger, .. } => {
                            refund_trigger
                        }
                        PaymentOutputFormDescriptor::LockedFunds { .. }
                        | PaymentOutputFormDescriptor::ReleasedSettlement { .. } => {
                            ExpiryRefundTrigger::DeadlineLapsed
                        }
                    };
                    (trigger, observed_unix_seconds)
                }
            };
            PaymentSettlementOutput::Refunded(Box::new(PaymentRefundReceipt {
                output_form: resume.expected_output_form,
                lock_id: lock.lock_id,
                payment_asset_id: lock.payment_asset_id.clone(),
                amount: lock.amount,
                buyer_principal: lock.buyer_principal.clone(),
                seller_principal: lock.seller_principal.clone(),
                entitlement_id: lock.entitlement_id.clone(),
                refund_trigger,
                refunded_at_unix_seconds,
                settled_tier: lock.settled_tier,
                single_use_commit_receipt: lock.last_commit_receipt,
                settlement_digest: digest,
                outcome_envelope: envelope,
            }))
        }
    };
    Ok(output)
}

pub(super) fn handle_resume_by_key(
    sub: &PaymentPortSubstitute,
    guard: &mut PaymentSubstituteState,
    plan: &PaymentPlanParams,
    context: PaymentExecutionContext,
    resume: PaymentResumeByKeyRequest,
) -> PaymentPortInvokeReturn {
    let member_id = sub.declaration.member_id;
    let op = resume.operation_kind;
    let lock_id = resume.lock_id;
    let version: SettlementOutcomeRecordVersion = plan.outcome_record_version;

    if let Err(decl_err) = resume.expected_output_form.validate_form() {
        return Err(make_refusal_error(
            PaymentDisposition::PreEffectFailure,
            Some(member_id),
            Some(op),
            Some(lock_id),
            PaymentRefusalDetail::Declaration(decl_err),
            None,
        ));
    }
    if resume.expected_output_form.operation_kind() != op
        || resume.expected_output_form.payment_identifier() != plan.member_id
        || resume.expected_output_form.chain_namespace() != plan.chain_id.namespace()
        || resume.expected_output_form.outcome_record_version() != version
    {
        return Err(make_refusal_error(
            PaymentDisposition::PreEffectFailure,
            Some(member_id),
            Some(op),
            Some(lock_id),
            PaymentRefusalDetail::ReceiptFormRefusal {
                expected_slot: PaymentReceiptSlot::OutputForm,
            },
            None,
        ));
    }

    let settled_at_unix_millis = context
        .idempotency_key
        .issued_at_unix_millis()
        .max(guard.current_unix_seconds.saturating_mul(1_000));
    let active_state = guard.active_state;

    if let Some(existing_exec) = guard.executions.get(&context.idempotency_key).cloned() {
        if existing_exec.lock_id != lock_id || existing_exec.operation_kind != op {
            return Err(make_refusal_error(
                PaymentDisposition::ValueRefusal,
                Some(member_id),
                Some(op),
                Some(lock_id),
                PaymentRefusalDetail::KeyPayloadMismatch,
                None,
            ));
        }
        if let Some(outcome) = existing_exec.pre_recorded_observed_failure {
            return Err(make_refusal_error(
                PaymentDisposition::SettledPostEffectFailure,
                Some(member_id),
                Some(op),
                Some(lock_id),
                PaymentRefusalDetail::ReplayedFailure { outcome },
                None,
            ));
        }
        if let Some(output) = existing_exec.settled_output {
            if output.output_form() != resume.expected_output_form {
                return Err(make_refusal_error(
                    PaymentDisposition::PreEffectFailure,
                    Some(member_id),
                    Some(op),
                    Some(lock_id),
                    PaymentRefusalDetail::ReceiptFormRefusal {
                        expected_slot: PaymentReceiptSlot::OutputForm,
                    },
                    None,
                ));
            }
            let envelope = build_outcome_envelope(
                version,
                context.fencing_token,
                settled_at_unix_millis,
                lock_id,
                op,
            )
            .map_err(|e| {
                make_member_error(
                    PaymentDisposition::PreEffectFailure,
                    Some(member_id),
                    Some(op),
                    Some(lock_id),
                    Box::new(e),
                    None,
                )
            })?;
            let restamped = restamp_output_envelope(output, envelope);
            if let Some(exec_mut) = guard.executions.get_mut(&context.idempotency_key) {
                exec_mut.last_fencing_token = context.fencing_token;
                exec_mut.settled_output = Some(restamped.clone());
            }
            if active_state == PaymentSubstituteServiceState::NotificationDropped {
                return Err(make_member_error(
                    PaymentDisposition::SettledPostEffectFailure,
                    Some(member_id),
                    Some(op),
                    Some(lock_id),
                    Box::new(
                        PaymentSubstituteMemberError::PostSettlementNotificationLost {
                            operation_kind: op,
                        },
                    ),
                    None,
                ));
            }
            return Ok(restamped);
        }
    }

    let maybe_template = guard
        .resumable_templates
        .get(&context.idempotency_key)
        .cloned()
        .or_else(|| {
            guard
                .resumable_by_lock
                .get(&(lock_id, op))
                .and_then(|k| guard.resumable_templates.get(k).cloned())
        });

    if let Some(template) = maybe_template {
        if template.execution_key == context.idempotency_key
            && template.input_fingerprint != context.input_fingerprint
        {
            return Err(make_refusal_error(
                PaymentDisposition::ValueRefusal,
                Some(member_id),
                Some(op),
                Some(lock_id),
                PaymentRefusalDetail::KeyPayloadMismatch,
                None,
            ));
        }
        if template.input_form.expected_output_form(version) != resume.expected_output_form {
            return Err(make_refusal_error(
                PaymentDisposition::PreEffectFailure,
                Some(member_id),
                Some(op),
                Some(lock_id),
                PaymentRefusalDetail::ReceiptFormRefusal {
                    expected_slot: PaymentReceiptSlot::OutputForm,
                },
                None,
            ));
        }
        if let Some(outcome) = template.pre_recorded_observed_failure {
            return Err(make_refusal_error(
                PaymentDisposition::SettledPostEffectFailure,
                Some(member_id),
                Some(op),
                Some(lock_id),
                PaymentRefusalDetail::ReplayedFailure { outcome },
                None,
            ));
        }
        let target_state = target_state_for_operation(op);
        let output = if let Some(lock) = guard.locks.get(&lock_id).cloned()
            && lock.lifecycle_state == target_state
        {
            build_receipt_from_existing_lock(
                sub,
                &lock,
                resume,
                plan,
                context.fencing_token,
                settled_at_unix_millis,
                guard
                    .current_unix_seconds
                    .max(context.observed_at_unix_seconds),
            )
            .map_err(|e| {
                make_member_error(
                    PaymentDisposition::PreEffectFailure,
                    Some(member_id),
                    Some(op),
                    Some(lock_id),
                    Box::new(e),
                    None,
                )
            })?
        } else {
            execute_seeded_template(
                sub,
                guard,
                SeededResumeExecParams {
                    template: &template,
                    resume,
                    plan,
                    context,
                    settled_at_unix_millis,
                },
            )
            .map_err(|(disp, err)| {
                make_member_error(
                    disp,
                    Some(member_id),
                    Some(op),
                    Some(lock_id),
                    Box::new(err),
                    None,
                )
            })?
        };
        let _ = guard.executions.insert(
            context.idempotency_key,
            StoredExecutionRecord {
                input_fingerprint: context.input_fingerprint,
                last_fencing_token: context.fencing_token,
                lock_id,
                operation_kind: op,
                settled_output: Some(output.clone()),
                pre_recorded_observed_failure: None,
            },
        );
        if active_state == PaymentSubstituteServiceState::NotificationDropped {
            return Err(make_member_error(
                PaymentDisposition::SettledPostEffectFailure,
                Some(member_id),
                Some(op),
                Some(lock_id),
                Box::new(
                    PaymentSubstituteMemberError::PostSettlementNotificationLost {
                        operation_kind: op,
                    },
                ),
                None,
            ));
        }
        return Ok(output);
    }

    let target_state = target_state_for_operation(op);
    if let Some(lock) = guard.locks.get(&lock_id).cloned()
        && lock.lifecycle_state == target_state
    {
        let output = build_receipt_from_existing_lock(
            sub,
            &lock,
            resume,
            plan,
            context.fencing_token,
            settled_at_unix_millis,
            guard
                .current_unix_seconds
                .max(context.observed_at_unix_seconds),
        )
        .map_err(|e| {
            make_member_error(
                PaymentDisposition::PreEffectFailure,
                Some(member_id),
                Some(op),
                Some(lock_id),
                Box::new(e),
                None,
            )
        })?;
        let _ = guard.executions.insert(
            context.idempotency_key,
            StoredExecutionRecord {
                input_fingerprint: context.input_fingerprint,
                last_fencing_token: context.fencing_token,
                lock_id,
                operation_kind: op,
                settled_output: Some(output.clone()),
                pre_recorded_observed_failure: None,
            },
        );
        if active_state == PaymentSubstituteServiceState::NotificationDropped {
            return Err(make_member_error(
                PaymentDisposition::SettledPostEffectFailure,
                Some(member_id),
                Some(op),
                Some(lock_id),
                Box::new(
                    PaymentSubstituteMemberError::PostSettlementNotificationLost {
                        operation_kind: op,
                    },
                ),
                None,
            ));
        }
        return Ok(output);
    }

    Err(make_member_error(
        PaymentDisposition::ValueRefusal,
        Some(member_id),
        Some(op),
        Some(lock_id),
        Box::new(PaymentSubstituteMemberError::UnknownLockForResume {
            lock_id,
            operation_kind: op,
        }),
        None,
    ))
}
