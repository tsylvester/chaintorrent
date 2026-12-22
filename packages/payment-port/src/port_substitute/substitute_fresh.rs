//! Fresh `PaymentCallEnvelope::Fresh` pre-effect validation, replay checks, and lock-creation settlement for [`super::substitute_invoke`].

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use crate::declaration::{
    PaymentDeclarationError, PaymentExecutionContext, PaymentFreshInput,
    PaymentInputFormDescriptor, PaymentLockLifecycleState, PaymentLockReceipt,
    PaymentMemberDeclaration, PaymentPlanParams, PaymentSettlementOutput, UnconsumedPaymentInputs,
    UnconsumedPaymentInputsConstructorParams,
};
use crate::error::{PaymentDisposition, PaymentReceiptSlot, PaymentRefusalDetail};
use crate::port::PaymentPortInvokeReturn;

use super::interface::{
    PaymentAccountAssetKey, PaymentPortSubstitute, PaymentSubstituteMemberError,
    PaymentSubstituteServiceState,
};
use super::interface_substitute::{
    PaymentSubstituteState, StoredExecutionRecord, StoredLockRecord,
};
use super::substitute_fresh_settlement::{
    FreshSettlementCtx, execute_fresh_refund, execute_fresh_release,
};
use super::substitute_helpers::{
    build_outcome_envelope, decode_and_verify_fresh_receipts, derive_settlement_digest,
    make_member_error, make_refusal_error,
};

fn fresh_alignment_matches(
    fresh: &PaymentFreshInput,
    plan: &PaymentPlanParams,
    declaration: &PaymentMemberDeclaration,
) -> bool {
    let input_form = fresh.input_form();
    let variant_ok = match (fresh, input_form) {
        (PaymentFreshInput::Lock(_), PaymentInputFormDescriptor::LockCreation { .. })
        | (PaymentFreshInput::Release(_), PaymentInputFormDescriptor::DeliveryRelease { .. }) => {
            true
        }
        (
            PaymentFreshInput::Refund(req),
            PaymentInputFormDescriptor::ExpiryRefund { refund_trigger, .. },
        ) => req.refund_trigger == refund_trigger,
        (
            PaymentFreshInput::Lock(_),
            PaymentInputFormDescriptor::DeliveryRelease { .. }
            | PaymentInputFormDescriptor::ExpiryRefund { .. },
        )
        | (
            PaymentFreshInput::Release(_),
            PaymentInputFormDescriptor::LockCreation { .. }
            | PaymentInputFormDescriptor::ExpiryRefund { .. },
        )
        | (
            PaymentFreshInput::Refund(_),
            PaymentInputFormDescriptor::LockCreation { .. }
            | PaymentInputFormDescriptor::DeliveryRelease { .. },
        ) => false,
    };
    variant_ok
        && declaration.accepted_input_forms.contains(&input_form)
        && input_form.payment_identifier() == declaration.member_id
        && input_form.chain_namespace() == plan.chain_id.namespace()
        && input_form
            .minimum_settlement_tier()
            .satisfies_minimum(plan.minimum_settlement_tier)
}

pub(super) fn execute_fresh_locked(
    sub: &PaymentPortSubstitute,
    guard: &mut PaymentSubstituteState,
    plan: &PaymentPlanParams,
    context: PaymentExecutionContext,
    fresh: PaymentFreshInput,
    asset_key: [u8; BYTES64_IDENTIFIER_BYTES],
) -> PaymentPortInvokeReturn {
    let member_id = sub.declaration.member_id;
    let op = plan.operation_kind;
    let lock_id = fresh.lock_id();
    let input_form = fresh.input_form();

    if let Err(decl_err) = input_form.validate_form() {
        return Err(make_refusal_error(
            PaymentDisposition::ValueRefusal,
            Some(member_id),
            Some(op),
            Some(lock_id),
            PaymentRefusalDetail::Declaration(decl_err),
            Some(fresh.into_unconsumed_inputs()),
        ));
    }
    if !fresh_alignment_matches(&fresh, plan, &sub.declaration) {
        return Err(make_refusal_error(
            PaymentDisposition::ValueRefusal,
            Some(member_id),
            Some(op),
            Some(lock_id),
            PaymentRefusalDetail::ReceiptFormRefusal {
                expected_slot: PaymentReceiptSlot::InputForm,
            },
            Some(fresh.into_unconsumed_inputs()),
        ));
    }
    if fresh.payment_asset_id() != &plan.payment_asset_id {
        return Err(make_refusal_error(
            PaymentDisposition::ValueRefusal,
            Some(member_id),
            Some(op),
            Some(lock_id),
            PaymentRefusalDetail::ReceiptFormRefusal {
                expected_slot: PaymentReceiptSlot::PaymentAsset,
            },
            Some(fresh.into_unconsumed_inputs()),
        ));
    }
    if let Some((min_amount, max_amount)) = sub.configured_amount_bounds {
        let amount = fresh.amount();
        if amount < min_amount || amount > max_amount {
            return Err(make_member_error(
                PaymentDisposition::ValueRefusal,
                Some(member_id),
                Some(op),
                Some(lock_id),
                Box::new(PaymentSubstituteMemberError::AdapterPolicyRefused { operation_kind: op }),
                Some(fresh.into_unconsumed_inputs()),
            ));
        }
    }
    if !guard
        .observed_settlement_tier
        .satisfies_minimum(plan.minimum_settlement_tier)
    {
        return Err(make_member_error(
            PaymentDisposition::ValueRefusal,
            Some(member_id),
            Some(op),
            Some(lock_id),
            Box::new(PaymentSubstituteMemberError::SettlementTierBelowMinimum {
                observed_tier: guard.observed_settlement_tier,
                minimum_tier: plan.minimum_settlement_tier,
            }),
            Some(fresh.into_unconsumed_inputs()),
        ));
    }

    match &fresh {
        PaymentFreshInput::Lock(req) => {
            if !req.funding_mode.is_admitted_for_nonzero_payment() {
                let funding_mode = req.funding_mode;
                return Err(make_refusal_error(
                    PaymentDisposition::ValueRefusal,
                    Some(member_id),
                    Some(op),
                    Some(lock_id),
                    PaymentRefusalDetail::Declaration(
                        PaymentDeclarationError::SponsoredPaidAcquisitionRefused { funding_mode },
                    ),
                    Some(fresh.into_unconsumed_inputs()),
                ));
            }
            let duration_seconds = req.expiry_window.duration_seconds();
            if duration_seconds > plan.max_lock_expiry_window_seconds {
                return Err(make_refusal_error(
                    PaymentDisposition::ValueRefusal,
                    Some(member_id),
                    Some(op),
                    Some(lock_id),
                    PaymentRefusalDetail::Declaration(
                        PaymentDeclarationError::ExpiryWindowExceedsMaximum {
                            duration_seconds,
                            max_seconds: plan.max_lock_expiry_window_seconds,
                        },
                    ),
                    Some(fresh.into_unconsumed_inputs()),
                ));
            }
        }
        PaymentFreshInput::Release(_) => {}
        PaymentFreshInput::Refund(req) => {
            if req.observed_at_unix_seconds == 0 {
                return Err(make_refusal_error(
                    PaymentDisposition::ValueRefusal,
                    Some(member_id),
                    Some(op),
                    Some(lock_id),
                    PaymentRefusalDetail::Declaration(PaymentDeclarationError::ZeroExpiryTimestamp),
                    Some(fresh.into_unconsumed_inputs()),
                ));
            }
            if !req
                .refund_trigger
                .is_supported_on_namespace(plan.chain_id.namespace())
            {
                return Err(make_refusal_error(
                    PaymentDisposition::ValueRefusal,
                    Some(member_id),
                    Some(op),
                    Some(lock_id),
                    PaymentRefusalDetail::Declaration(
                        PaymentDeclarationError::FreezeCutoverUnsupportedOnNamespace {
                            chain_namespace: plan.chain_id.namespace(),
                        },
                    ),
                    Some(fresh.into_unconsumed_inputs()),
                ));
            }
        }
    }

    let replay_meta = match decode_and_verify_fresh_receipts(&fresh, plan) {
        Ok(meta) => meta,
        Err(expected_slot) => {
            return Err(make_refusal_error(
                PaymentDisposition::ValueRefusal,
                Some(member_id),
                Some(op),
                Some(lock_id),
                PaymentRefusalDetail::ReceiptFormRefusal { expected_slot },
                Some(fresh.into_unconsumed_inputs()),
            ));
        }
    };

    if guard
        .spent_intent_replay_keys
        .contains(&replay_meta.intent_replay_key)
    {
        return Err(make_member_error(
            PaymentDisposition::ValueRefusal,
            Some(member_id),
            Some(op),
            Some(lock_id),
            Box::new(PaymentSubstituteMemberError::IntentNonceReplayed {
                chain_id: replay_meta.intent_chain_id,
                intent_nonce: replay_meta.intent_nonce,
            }),
            Some(fresh.into_unconsumed_inputs()),
        ));
    }
    if let Some((ref interval_key, old_interval, new_interval)) = replay_meta.delivery_interval_key
        && guard.spent_delivery_intervals.contains(interval_key)
    {
        return Err(make_member_error(
            PaymentDisposition::ValueRefusal,
            Some(member_id),
            Some(op),
            Some(lock_id),
            Box::new(PaymentSubstituteMemberError::DeliveryIntervalReplayed {
                old_interval,
                new_interval,
            }),
            Some(fresh.into_unconsumed_inputs()),
        ));
    }

    let settled_at_unix_millis = context
        .idempotency_key
        .issued_at_unix_millis()
        .max(guard.current_unix_seconds.saturating_mul(1_000));
    let observed_tier = guard.observed_settlement_tier;
    let output_form = input_form.expected_output_form(plan.outcome_record_version);

    let output = match fresh {
        PaymentFreshInput::Lock(req) => {
            if guard.locks.contains_key(&req.lock_id) {
                return Err(make_member_error(
                    PaymentDisposition::ValueRefusal,
                    Some(member_id),
                    Some(op),
                    Some(lock_id),
                    Box::new(PaymentSubstituteMemberError::LockAlreadyExists { lock_id }),
                    Some(PaymentFreshInput::Lock(req).into_unconsumed_inputs()),
                ));
            }
            let buyer_key = PaymentAccountAssetKey {
                principal: req.buyer_principal.clone(),
                asset_key,
            };
            let available = guard
                .balances
                .get(&buyer_key)
                .copied()
                .unwrap_or(sub.default_unseeded_buyer_balance);
            let required = req.amount.minor_units();
            let Some(remaining) = available.checked_sub(required) else {
                return Err(make_member_error(
                    PaymentDisposition::ValueRefusal,
                    Some(member_id),
                    Some(op),
                    Some(lock_id),
                    Box::new(PaymentSubstituteMemberError::InsufficientBuyerBalance {
                        available_minor_units: available,
                        required_minor_units: required,
                    }),
                    Some(PaymentFreshInput::Lock(req).into_unconsumed_inputs()),
                ));
            };
            let digest = match derive_settlement_digest(
                &sub.digest_key,
                member_id,
                op,
                lock_id,
                context.fencing_token,
                required,
            ) {
                Ok(d) => d,
                Err(e) => {
                    return Err(make_member_error(
                        PaymentDisposition::PreEffectFailure,
                        Some(member_id),
                        Some(op),
                        Some(lock_id),
                        Box::new(e),
                        Some(PaymentFreshInput::Lock(req).into_unconsumed_inputs()),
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
                        Some(PaymentFreshInput::Lock(req).into_unconsumed_inputs()),
                    ));
                }
            };
            let commit_receipt = match req.buyer_signed_intent.commit(SingleUseCommitParams {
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
            let _ = guard.balances.insert(buyer_key, remaining);
            let _ = guard
                .spent_intent_replay_keys
                .insert(replay_meta.intent_replay_key);
            let _ = guard.locks.insert(
                lock_id,
                StoredLockRecord {
                    lock_id,
                    lifecycle_state: PaymentLockLifecycleState::ProvisionalLocked,
                    payment_asset_id: req.payment_asset_id.clone(),
                    asset_key,
                    amount: req.amount,
                    buyer_principal: req.buyer_principal.clone(),
                    seller_principal: req.seller_principal.clone(),
                    entitlement_id: req.entitlement_id.clone(),
                    expiry_window: req.expiry_window,
                    settled_tier: observed_tier,
                    last_commit_receipt: commit_receipt,
                    last_intervals: None,
                    last_refund_info: None,
                },
            );
            PaymentSettlementOutput::Locked(Box::new(PaymentLockReceipt {
                output_form,
                lock_id,
                payment_asset_id: req.payment_asset_id,
                amount: req.amount,
                buyer_principal: req.buyer_principal,
                seller_principal: req.seller_principal,
                entitlement_id: req.entitlement_id,
                expiry_window: req.expiry_window,
                settled_tier: observed_tier,
                single_use_commit_receipt: commit_receipt,
                settlement_digest: digest,
                outcome_envelope: envelope,
            }))
        }
        PaymentFreshInput::Release(req) => execute_fresh_release(
            sub,
            guard,
            FreshSettlementCtx {
                plan,
                context,
                replay_meta,
                output_form,
                settled_at_unix_millis,
            },
            req,
        )?,
        PaymentFreshInput::Refund(req) => execute_fresh_refund(
            sub,
            guard,
            FreshSettlementCtx {
                plan,
                context,
                replay_meta,
                output_form,
                settled_at_unix_millis,
            },
            req,
        )?,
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
    if guard.active_state == PaymentSubstituteServiceState::NotificationDropped {
        return Err(make_member_error(
            PaymentDisposition::SettledPostEffectFailure,
            Some(member_id),
            Some(op),
            Some(lock_id),
            Box::new(
                PaymentSubstituteMemberError::PostSettlementNotificationLost { operation_kind: op },
            ),
            None,
        ));
    }
    Ok(output)
}
