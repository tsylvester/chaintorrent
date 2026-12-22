//! Seeded resumable template execution helper for [`super::substitute_resume`].

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitReceipt,
    SingleUseFormDescriptor,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;

use crate::declaration::{
    ExpiryRefundTrigger, PaymentExecutionContext, PaymentLockLifecycleState, PaymentLockReceipt,
    PaymentOperationKind, PaymentPlanParams, PaymentRefundReceipt, PaymentReleaseReceipt,
    PaymentResumeByKeyRequest, PaymentSettlementOutput,
};
use crate::error::PaymentDisposition;

use super::interface::{
    PaymentAccountAssetKey, PaymentPortSubstitute, PaymentSubstituteMemberError,
};
use super::interface_substitute::{
    PaymentSubstituteState, StoredLockRecord, StoredResumableTemplate,
};
use super::substitute_helpers::{
    build_outcome_envelope, derive_settlement_digest, emit_max_expiry_window_setting_event,
};

fn synthetic_resumed_commit_receipt() -> SingleUseCommitReceipt {
    SingleUseCommitReceipt {
        form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 64,
        },
        commit_mode: SingleUseCommitMode::OutputEmission,
    }
}

pub(super) struct SeededResumeExecParams<'a> {
    pub(super) template: &'a StoredResumableTemplate,
    pub(super) resume: PaymentResumeByKeyRequest,
    pub(super) plan: &'a PaymentPlanParams,
    pub(super) context: PaymentExecutionContext,
    pub(super) settled_at_unix_millis: u64,
}

pub(super) fn execute_seeded_template(
    sub: &PaymentPortSubstitute,
    guard: &mut PaymentSubstituteState,
    exec: SeededResumeExecParams<'_>,
) -> Result<PaymentSettlementOutput, (PaymentDisposition, PaymentSubstituteMemberError)> {
    let template = exec.template;
    let resume = exec.resume;
    let plan = exec.plan;
    let context = exec.context;
    let settled_at_unix_millis = exec.settled_at_unix_millis;

    let observed_tier: SettlementTierIdentifier = guard.observed_settlement_tier;
    if !observed_tier.satisfies_minimum(plan.minimum_settlement_tier) {
        return Err((
            PaymentDisposition::ValueRefusal,
            PaymentSubstituteMemberError::SettlementTierBelowMinimum {
                observed_tier,
                minimum_tier: plan.minimum_settlement_tier,
            },
        ));
    }
    let effective_now = guard
        .current_unix_seconds
        .max(context.observed_at_unix_seconds);
    let commit_receipt = synthetic_resumed_commit_receipt();

    match resume.operation_kind {
        PaymentOperationKind::CreateLock => {
            if guard.locks.contains_key(&template.lock_id) {
                return Err((
                    PaymentDisposition::ValueRefusal,
                    PaymentSubstituteMemberError::LockAlreadyExists {
                        lock_id: template.lock_id,
                    },
                ));
            }
            let buyer_key = PaymentAccountAssetKey {
                principal: template.buyer_principal.clone(),
                asset_key: template.asset_key,
            };
            let available = guard
                .balances
                .get(&buyer_key)
                .copied()
                .unwrap_or(sub.default_unseeded_buyer_balance);
            let required = template.amount.minor_units();
            let Some(remaining) = available.checked_sub(required) else {
                return Err((
                    PaymentDisposition::ValueRefusal,
                    PaymentSubstituteMemberError::InsufficientBuyerBalance {
                        available_minor_units: available,
                        required_minor_units: required,
                    },
                ));
            };
            let digest = derive_settlement_digest(
                &sub.digest_key,
                sub.declaration.member_id,
                PaymentOperationKind::CreateLock,
                template.lock_id,
                context.fencing_token,
                required,
            )
            .map_err(|e| (PaymentDisposition::PreEffectFailure, e))?;
            let envelope = build_outcome_envelope(
                plan.outcome_record_version,
                context.fencing_token,
                settled_at_unix_millis,
                template.lock_id,
                PaymentOperationKind::CreateLock,
            )
            .map_err(|e| (PaymentDisposition::PreEffectFailure, e))?;

            let _ = guard.balances.insert(buyer_key, remaining);
            let _ = guard.locks.insert(
                template.lock_id,
                StoredLockRecord {
                    lock_id: template.lock_id,
                    lifecycle_state: PaymentLockLifecycleState::ProvisionalLocked,
                    payment_asset_id: template.payment_asset_id.clone(),
                    asset_key: template.asset_key,
                    amount: template.amount,
                    buyer_principal: template.buyer_principal.clone(),
                    seller_principal: template.seller_principal.clone(),
                    entitlement_id: template.entitlement_id.clone(),
                    expiry_window: template.expiry_window,
                    settled_tier: observed_tier,
                    last_commit_receipt: commit_receipt,
                    last_intervals: None,
                    last_refund_info: None,
                },
            );
            Ok(PaymentSettlementOutput::Locked(Box::new(
                PaymentLockReceipt {
                    output_form: resume.expected_output_form,
                    lock_id: template.lock_id,
                    payment_asset_id: template.payment_asset_id.clone(),
                    amount: template.amount,
                    buyer_principal: template.buyer_principal.clone(),
                    seller_principal: template.seller_principal.clone(),
                    entitlement_id: template.entitlement_id.clone(),
                    expiry_window: template.expiry_window,
                    settled_tier: observed_tier,
                    single_use_commit_receipt: commit_receipt,
                    settlement_digest: digest,
                    outcome_envelope: envelope,
                },
            )))
        }
        PaymentOperationKind::ReleaseOnDelivery => {
            let Some(existing_lock) = guard.locks.get(&template.lock_id).cloned() else {
                return Err((
                    PaymentDisposition::ValueRefusal,
                    PaymentSubstituteMemberError::LockNotFound {
                        lock_id: template.lock_id,
                    },
                ));
            };
            if existing_lock.lifecycle_state != PaymentLockLifecycleState::ProvisionalLocked {
                return Err((
                    PaymentDisposition::ValueRefusal,
                    PaymentSubstituteMemberError::LockAlreadyTerminal {
                        lock_id: template.lock_id,
                        lifecycle_state: existing_lock.lifecycle_state,
                    },
                ));
            }
            if existing_lock.expiry_window.is_lapsed_at(effective_now) {
                emit_max_expiry_window_setting_event(
                    plan.max_lock_expiry_window_seconds,
                    "resume_release_lock_expired",
                );
                return Err((
                    PaymentDisposition::ValueRefusal,
                    PaymentSubstituteMemberError::LockExpired {
                        lock_id: template.lock_id,
                        expires_at_unix_seconds: existing_lock
                            .expiry_window
                            .expires_at_unix_seconds(),
                        observed_at_unix_seconds: effective_now,
                    },
                ));
            }
            let (Some(old_interval), Some(new_interval)) =
                (template.old_interval.clone(), template.new_interval.clone())
            else {
                return Err((
                    PaymentDisposition::ValueRefusal,
                    PaymentSubstituteMemberError::UnknownLockForResume {
                        lock_id: template.lock_id,
                        operation_kind: PaymentOperationKind::ReleaseOnDelivery,
                    },
                ));
            };
            let seller_key = PaymentAccountAssetKey {
                principal: existing_lock.seller_principal.clone(),
                asset_key: existing_lock.asset_key,
            };
            let seller_current = guard.balances.get(&seller_key).copied().unwrap_or(0);
            let Some(seller_next) = seller_current.checked_add(existing_lock.amount.minor_units())
            else {
                return Err((
                    PaymentDisposition::PreEffectFailure,
                    PaymentSubstituteMemberError::BalanceOverflow,
                ));
            };
            let digest = derive_settlement_digest(
                &sub.digest_key,
                sub.declaration.member_id,
                PaymentOperationKind::ReleaseOnDelivery,
                template.lock_id,
                context.fencing_token,
                existing_lock.amount.minor_units(),
            )
            .map_err(|e| (PaymentDisposition::PreEffectFailure, e))?;
            let envelope = build_outcome_envelope(
                plan.outcome_record_version,
                context.fencing_token,
                settled_at_unix_millis,
                template.lock_id,
                PaymentOperationKind::ReleaseOnDelivery,
            )
            .map_err(|e| (PaymentDisposition::PreEffectFailure, e))?;

            let _ = guard.balances.insert(seller_key, seller_next);
            if let Some(lock_mut) = guard.locks.get_mut(&template.lock_id) {
                lock_mut.lifecycle_state = PaymentLockLifecycleState::ReleasedToSeller;
                lock_mut.settled_tier = observed_tier;
                lock_mut.last_commit_receipt = commit_receipt;
                lock_mut.last_intervals = Some((old_interval.clone(), new_interval.clone()));
            }
            Ok(PaymentSettlementOutput::Released(Box::new(
                PaymentReleaseReceipt {
                    output_form: resume.expected_output_form,
                    lock_id: existing_lock.lock_id,
                    payment_asset_id: existing_lock.payment_asset_id,
                    amount: existing_lock.amount,
                    buyer_principal: existing_lock.buyer_principal,
                    seller_principal: existing_lock.seller_principal,
                    entitlement_id: existing_lock.entitlement_id,
                    old_interval,
                    new_interval,
                    settled_tier: observed_tier,
                    single_use_commit_receipt: commit_receipt,
                    settlement_digest: digest,
                    outcome_envelope: envelope,
                },
            )))
        }
        PaymentOperationKind::RefundOnExpiry => {
            let Some(existing_lock) = guard.locks.get(&template.lock_id).cloned() else {
                return Err((
                    PaymentDisposition::ValueRefusal,
                    PaymentSubstituteMemberError::LockNotFound {
                        lock_id: template.lock_id,
                    },
                ));
            };
            if existing_lock.lifecycle_state != PaymentLockLifecycleState::ProvisionalLocked {
                return Err((
                    PaymentDisposition::ValueRefusal,
                    PaymentSubstituteMemberError::LockAlreadyTerminal {
                        lock_id: template.lock_id,
                        lifecycle_state: existing_lock.lifecycle_state,
                    },
                ));
            }
            let trigger = template
                .refund_trigger
                .unwrap_or(ExpiryRefundTrigger::DeadlineLapsed);
            if trigger == ExpiryRefundTrigger::DeadlineLapsed
                && !existing_lock.expiry_window.is_lapsed_at(effective_now)
            {
                return Err((
                    PaymentDisposition::ValueRefusal,
                    PaymentSubstituteMemberError::LockNotYetLapsed {
                        lock_id: template.lock_id,
                        expires_at_unix_seconds: existing_lock
                            .expiry_window
                            .expires_at_unix_seconds(),
                        observed_at_unix_seconds: effective_now,
                    },
                ));
            }
            let buyer_key = PaymentAccountAssetKey {
                principal: existing_lock.buyer_principal.clone(),
                asset_key: existing_lock.asset_key,
            };
            let buyer_current = guard
                .balances
                .get(&buyer_key)
                .copied()
                .unwrap_or(sub.default_unseeded_buyer_balance);
            let Some(buyer_next) = buyer_current.checked_add(existing_lock.amount.minor_units())
            else {
                return Err((
                    PaymentDisposition::PreEffectFailure,
                    PaymentSubstituteMemberError::BalanceOverflow,
                ));
            };
            let digest = derive_settlement_digest(
                &sub.digest_key,
                sub.declaration.member_id,
                PaymentOperationKind::RefundOnExpiry,
                template.lock_id,
                context.fencing_token,
                existing_lock.amount.minor_units(),
            )
            .map_err(|e| (PaymentDisposition::PreEffectFailure, e))?;
            let envelope = build_outcome_envelope(
                plan.outcome_record_version,
                context.fencing_token,
                settled_at_unix_millis,
                template.lock_id,
                PaymentOperationKind::RefundOnExpiry,
            )
            .map_err(|e| (PaymentDisposition::PreEffectFailure, e))?;

            let _ = guard.balances.insert(buyer_key, buyer_next);
            if trigger == ExpiryRefundTrigger::DeadlineLapsed {
                emit_max_expiry_window_setting_event(
                    plan.max_lock_expiry_window_seconds,
                    "resume_refund_deadline_lapsed",
                );
            }
            if let Some(lock_mut) = guard.locks.get_mut(&template.lock_id) {
                lock_mut.lifecycle_state = PaymentLockLifecycleState::RefundedToBuyer;
                lock_mut.settled_tier = observed_tier;
                lock_mut.last_commit_receipt = commit_receipt;
                lock_mut.last_refund_info = Some((trigger, effective_now));
            }
            Ok(PaymentSettlementOutput::Refunded(Box::new(
                PaymentRefundReceipt {
                    output_form: resume.expected_output_form,
                    lock_id: existing_lock.lock_id,
                    payment_asset_id: existing_lock.payment_asset_id,
                    amount: existing_lock.amount,
                    buyer_principal: existing_lock.buyer_principal,
                    seller_principal: existing_lock.seller_principal,
                    entitlement_id: existing_lock.entitlement_id,
                    refund_trigger: trigger,
                    refunded_at_unix_seconds: effective_now,
                    settled_tier: observed_tier,
                    single_use_commit_receipt: commit_receipt,
                    settlement_digest: digest,
                    outcome_envelope: envelope,
                },
            )))
        }
    }
}
