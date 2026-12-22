//! Fresh `ReleaseOnDelivery` and `RefundOnExpiry` settlement handlers for [`super::substitute_fresh`].

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use protocol_products::deployment_identity::{EntitlementId, PaymentAssetId, PrincipalId};

use crate::declaration::{
    CheckedPaymentAmount, ExpiryRefundTrigger, PaymentExecutionContext, PaymentFreshInput,
    PaymentLockLifecycleState, PaymentOutputFormDescriptor, PaymentPlanParams,
    PaymentRefundReceipt, PaymentReleaseReceipt, PaymentSettlementOutput,
    RefundPaymentOnExpiryRequest, ReleasePaymentOnDeliveryRequest, UnconsumedPaymentInputs,
    UnconsumedPaymentInputsConstructorParams,
};
use crate::error::{PaymentDisposition, PaymentReceiptSlot, PaymentRefusalDetail};
use crate::port::PaymentPortInvokeReturn;

use super::interface::{
    PaymentAccountAssetKey, PaymentPortSubstitute, PaymentSubstituteMemberError,
};
use super::interface_substitute::{PaymentSubstituteState, StoredLockRecord};
use super::substitute_helpers::{
    DecodedFreshReplayMetadata, build_outcome_envelope, derive_settlement_digest,
    emit_max_expiry_window_setting_event, make_member_error, make_refusal_error,
};

fn check_lock_constraints(
    lock: &StoredLockRecord,
    asset: &PaymentAssetId,
    amount: CheckedPaymentAmount,
    buyer: &PrincipalId,
    seller: &PrincipalId,
    entitlement: &EntitlementId,
) -> Option<PaymentReceiptSlot> {
    if &lock.payment_asset_id != asset {
        return Some(PaymentReceiptSlot::PaymentAsset);
    }
    if &lock.buyer_principal != buyer {
        return Some(PaymentReceiptSlot::BuyerPrincipal);
    }
    if &lock.seller_principal != seller {
        return Some(PaymentReceiptSlot::SellerPrincipal);
    }
    if &lock.entitlement_id != entitlement {
        return Some(PaymentReceiptSlot::Entitlement);
    }
    if lock.amount != amount {
        return Some(PaymentReceiptSlot::OutputForm);
    }
    None
}

pub(super) struct FreshSettlementCtx<'a> {
    pub(super) plan: &'a PaymentPlanParams,
    pub(super) context: PaymentExecutionContext,
    pub(super) replay_meta: DecodedFreshReplayMetadata,
    pub(super) output_form: PaymentOutputFormDescriptor,
    pub(super) settled_at_unix_millis: u64,
}

pub(super) fn execute_fresh_release(
    sub: &PaymentPortSubstitute,
    guard: &mut PaymentSubstituteState,
    ctx: FreshSettlementCtx<'_>,
    req: ReleasePaymentOnDeliveryRequest,
) -> PaymentPortInvokeReturn {
    let FreshSettlementCtx {
        plan,
        context,
        replay_meta,
        output_form,
        settled_at_unix_millis,
    } = ctx;
    let member_id = sub.declaration.member_id;
    let op = plan.operation_kind;
    let lock_id = req.lock_id;
    let observed_tier = guard.observed_settlement_tier;

    let Some(existing_lock) = guard.locks.get(&lock_id).cloned() else {
        return Err(make_member_error(
            PaymentDisposition::ValueRefusal,
            Some(member_id),
            Some(op),
            Some(lock_id),
            Box::new(PaymentSubstituteMemberError::LockNotFound { lock_id }),
            Some(PaymentFreshInput::Release(req).into_unconsumed_inputs()),
        ));
    };
    if existing_lock.lifecycle_state != PaymentLockLifecycleState::ProvisionalLocked {
        return Err(make_member_error(
            PaymentDisposition::ValueRefusal,
            Some(member_id),
            Some(op),
            Some(lock_id),
            Box::new(PaymentSubstituteMemberError::LockAlreadyTerminal {
                lock_id,
                lifecycle_state: existing_lock.lifecycle_state,
            }),
            Some(PaymentFreshInput::Release(req).into_unconsumed_inputs()),
        ));
    }
    if let Some(mismatched_slot) = check_lock_constraints(
        &existing_lock,
        &req.payment_asset_id,
        req.amount,
        &req.buyer_principal,
        &req.seller_principal,
        &req.entitlement_id,
    ) {
        return Err(make_member_error(
            PaymentDisposition::ValueRefusal,
            Some(member_id),
            Some(op),
            Some(lock_id),
            Box::new(PaymentSubstituteMemberError::LockConstraintMismatch {
                lock_id,
                mismatched_slot,
            }),
            Some(PaymentFreshInput::Release(req).into_unconsumed_inputs()),
        ));
    }
    let observed_now = guard
        .current_unix_seconds
        .max(context.observed_at_unix_seconds);
    if existing_lock.expiry_window.is_lapsed_at(observed_now) {
        emit_max_expiry_window_setting_event(
            plan.max_lock_expiry_window_seconds,
            "release_lock_expired",
        );
        return Err(make_member_error(
            PaymentDisposition::ValueRefusal,
            Some(member_id),
            Some(op),
            Some(lock_id),
            Box::new(PaymentSubstituteMemberError::LockExpired {
                lock_id,
                expires_at_unix_seconds: existing_lock.expiry_window.expires_at_unix_seconds(),
                observed_at_unix_seconds: observed_now,
            }),
            Some(PaymentFreshInput::Release(req).into_unconsumed_inputs()),
        ));
    }
    let seller_key = PaymentAccountAssetKey {
        principal: req.seller_principal.clone(),
        asset_key: existing_lock.asset_key,
    };
    let seller_current = guard.balances.get(&seller_key).copied().unwrap_or(0);
    let Some(seller_next) = seller_current.checked_add(existing_lock.amount.minor_units()) else {
        return Err(make_member_error(
            PaymentDisposition::PreEffectFailure,
            Some(member_id),
            Some(op),
            Some(lock_id),
            Box::new(PaymentSubstituteMemberError::BalanceOverflow),
            Some(PaymentFreshInput::Release(req).into_unconsumed_inputs()),
        ));
    };
    let digest = match derive_settlement_digest(
        &sub.digest_key,
        member_id,
        op,
        lock_id,
        context.fencing_token,
        existing_lock.amount.minor_units(),
    ) {
        Ok(d) => d,
        Err(e) => {
            return Err(make_member_error(
                PaymentDisposition::PreEffectFailure,
                Some(member_id),
                Some(op),
                Some(lock_id),
                Box::new(e),
                Some(PaymentFreshInput::Release(req).into_unconsumed_inputs()),
            ));
        }
    };
    let envelope = match build_outcome_envelope(
        plan.outcome_record_version,
        context.fencing_token,
        settled_at_unix_millis,
        lock_id,
        op,
    ) {
        Ok(e) => e,
        Err(e) => {
            return Err(make_member_error(
                PaymentDisposition::PreEffectFailure,
                Some(member_id),
                Some(op),
                Some(lock_id),
                Box::new(e),
                Some(PaymentFreshInput::Release(req).into_unconsumed_inputs()),
            ));
        }
    };
    let commit_receipt = match req.release_signed_intent.commit(SingleUseCommitParams {
        mode: SingleUseCommitMode::OutputEmission,
    }) {
        Ok(r) => r,
        Err(commit_err) => {
            return Err(make_refusal_error(
                PaymentDisposition::ValueRefusal,
                Some(member_id),
                Some(op),
                Some(lock_id),
                PaymentRefusalDetail::ReceiptFormRefusal {
                    expected_slot: PaymentReceiptSlot::SignedIntent,
                },
                Some(UnconsumedPaymentInputs::from_signed_intent(
                    UnconsumedPaymentInputsConstructorParams {
                        signed_intent: commit_err.into_unconsumed(),
                    },
                )),
            ));
        }
    };
    let _ = guard.balances.insert(seller_key, seller_next);
    let _ = guard
        .spent_intent_replay_keys
        .insert(replay_meta.intent_replay_key);
    if let Some((interval_key, _, _)) = replay_meta.delivery_interval_key {
        let _ = guard.spent_delivery_intervals.insert(interval_key);
    }
    if let Some(lock_mut) = guard.locks.get_mut(&lock_id) {
        lock_mut.lifecycle_state = PaymentLockLifecycleState::ReleasedToSeller;
        lock_mut.settled_tier = observed_tier;
        lock_mut.last_commit_receipt = commit_receipt;
        lock_mut.last_intervals = Some((req.old_interval.clone(), req.new_interval.clone()));
    }
    Ok(PaymentSettlementOutput::Released(Box::new(
        PaymentReleaseReceipt {
            output_form,
            lock_id,
            payment_asset_id: req.payment_asset_id,
            amount: req.amount,
            buyer_principal: req.buyer_principal,
            seller_principal: req.seller_principal,
            entitlement_id: req.entitlement_id,
            old_interval: req.old_interval,
            new_interval: req.new_interval,
            settled_tier: observed_tier,
            single_use_commit_receipt: commit_receipt,
            settlement_digest: digest,
            outcome_envelope: envelope,
        },
    )))
}

pub(super) fn execute_fresh_refund(
    sub: &PaymentPortSubstitute,
    guard: &mut PaymentSubstituteState,
    ctx: FreshSettlementCtx<'_>,
    req: RefundPaymentOnExpiryRequest,
) -> PaymentPortInvokeReturn {
    let FreshSettlementCtx {
        plan,
        context,
        replay_meta,
        output_form,
        settled_at_unix_millis,
    } = ctx;
    let member_id = sub.declaration.member_id;
    let op = plan.operation_kind;
    let lock_id = req.lock_id;
    let observed_tier = guard.observed_settlement_tier;

    let Some(existing_lock) = guard.locks.get(&lock_id).cloned() else {
        return Err(make_member_error(
            PaymentDisposition::ValueRefusal,
            Some(member_id),
            Some(op),
            Some(lock_id),
            Box::new(PaymentSubstituteMemberError::LockNotFound { lock_id }),
            Some(PaymentFreshInput::Refund(req).into_unconsumed_inputs()),
        ));
    };
    if existing_lock.lifecycle_state != PaymentLockLifecycleState::ProvisionalLocked {
        return Err(make_member_error(
            PaymentDisposition::ValueRefusal,
            Some(member_id),
            Some(op),
            Some(lock_id),
            Box::new(PaymentSubstituteMemberError::LockAlreadyTerminal {
                lock_id,
                lifecycle_state: existing_lock.lifecycle_state,
            }),
            Some(PaymentFreshInput::Refund(req).into_unconsumed_inputs()),
        ));
    }
    if let Some(mismatched_slot) = check_lock_constraints(
        &existing_lock,
        &req.payment_asset_id,
        req.amount,
        &req.buyer_principal,
        &req.seller_principal,
        &req.entitlement_id,
    ) {
        return Err(make_member_error(
            PaymentDisposition::ValueRefusal,
            Some(member_id),
            Some(op),
            Some(lock_id),
            Box::new(PaymentSubstituteMemberError::LockConstraintMismatch {
                lock_id,
                mismatched_slot,
            }),
            Some(PaymentFreshInput::Refund(req).into_unconsumed_inputs()),
        ));
    }
    let observed_now = guard
        .current_unix_seconds
        .max(req.observed_at_unix_seconds)
        .max(context.observed_at_unix_seconds);
    if req.refund_trigger == ExpiryRefundTrigger::DeadlineLapsed
        && !existing_lock.expiry_window.is_lapsed_at(observed_now)
    {
        return Err(make_member_error(
            PaymentDisposition::ValueRefusal,
            Some(member_id),
            Some(op),
            Some(lock_id),
            Box::new(PaymentSubstituteMemberError::LockNotYetLapsed {
                lock_id,
                expires_at_unix_seconds: existing_lock.expiry_window.expires_at_unix_seconds(),
                observed_at_unix_seconds: observed_now,
            }),
            Some(PaymentFreshInput::Refund(req).into_unconsumed_inputs()),
        ));
    }
    let buyer_key = PaymentAccountAssetKey {
        principal: req.buyer_principal.clone(),
        asset_key: existing_lock.asset_key,
    };
    let buyer_current = guard
        .balances
        .get(&buyer_key)
        .copied()
        .unwrap_or(sub.default_unseeded_buyer_balance);
    let Some(buyer_next) = buyer_current.checked_add(existing_lock.amount.minor_units()) else {
        return Err(make_member_error(
            PaymentDisposition::PreEffectFailure,
            Some(member_id),
            Some(op),
            Some(lock_id),
            Box::new(PaymentSubstituteMemberError::BalanceOverflow),
            Some(PaymentFreshInput::Refund(req).into_unconsumed_inputs()),
        ));
    };
    let digest = match derive_settlement_digest(
        &sub.digest_key,
        member_id,
        op,
        lock_id,
        context.fencing_token,
        existing_lock.amount.minor_units(),
    ) {
        Ok(d) => d,
        Err(e) => {
            return Err(make_member_error(
                PaymentDisposition::PreEffectFailure,
                Some(member_id),
                Some(op),
                Some(lock_id),
                Box::new(e),
                Some(PaymentFreshInput::Refund(req).into_unconsumed_inputs()),
            ));
        }
    };
    let envelope = match build_outcome_envelope(
        plan.outcome_record_version,
        context.fencing_token,
        settled_at_unix_millis,
        lock_id,
        op,
    ) {
        Ok(e) => e,
        Err(e) => {
            return Err(make_member_error(
                PaymentDisposition::PreEffectFailure,
                Some(member_id),
                Some(op),
                Some(lock_id),
                Box::new(e),
                Some(PaymentFreshInput::Refund(req).into_unconsumed_inputs()),
            ));
        }
    };
    let commit_receipt = match req.refund_signed_intent.commit(SingleUseCommitParams {
        mode: SingleUseCommitMode::OutputEmission,
    }) {
        Ok(r) => r,
        Err(commit_err) => {
            return Err(make_refusal_error(
                PaymentDisposition::ValueRefusal,
                Some(member_id),
                Some(op),
                Some(lock_id),
                PaymentRefusalDetail::ReceiptFormRefusal {
                    expected_slot: PaymentReceiptSlot::SignedIntent,
                },
                Some(UnconsumedPaymentInputs::from_signed_intent(
                    UnconsumedPaymentInputsConstructorParams {
                        signed_intent: commit_err.into_unconsumed(),
                    },
                )),
            ));
        }
    };
    let _ = guard.balances.insert(buyer_key, buyer_next);
    let _ = guard
        .spent_intent_replay_keys
        .insert(replay_meta.intent_replay_key);
    if req.refund_trigger == ExpiryRefundTrigger::DeadlineLapsed {
        emit_max_expiry_window_setting_event(
            plan.max_lock_expiry_window_seconds,
            "refund_deadline_lapsed",
        );
    }
    if let Some(lock_mut) = guard.locks.get_mut(&lock_id) {
        lock_mut.lifecycle_state = PaymentLockLifecycleState::RefundedToBuyer;
        lock_mut.settled_tier = observed_tier;
        lock_mut.last_commit_receipt = commit_receipt;
        lock_mut.last_refund_info = Some((req.refund_trigger, observed_now));
    }
    Ok(PaymentSettlementOutput::Refunded(Box::new(
        PaymentRefundReceipt {
            output_form,
            lock_id,
            payment_asset_id: req.payment_asset_id,
            amount: req.amount,
            buyer_principal: req.buyer_principal,
            seller_principal: req.seller_principal,
            entitlement_id: req.entitlement_id,
            refund_trigger: req.refund_trigger,
            refunded_at_unix_seconds: observed_now,
            settled_tier: observed_tier,
            single_use_commit_receipt: commit_receipt,
            settlement_digest: digest,
            outcome_envelope: envelope,
        },
    )))
}
