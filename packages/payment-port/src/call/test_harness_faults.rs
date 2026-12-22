//! Private `#[cfg(test)]` fault-injection modes, output-corruption helpers, and strict slot receipt validation for [`super::test_harness`].

use protocol_products::delivery_statements::{
    DeliveryProofReceiptParams, DeliveryStatementReceiptParams,
};
use protocol_products::deployment_identity::{
    DeploymentIdReceiptParams, EntitlementIdReceiptParams, IntervalIndexConstructorParamsOverrides,
    IntervalIndexFormDescriptor, IntervalIndexReceiptParams, IntervalIndexViewOverrides,
    PaymentAssetId, PaymentAssetIdReceiptParams, PrincipalIdReceiptParams,
    SettlementTierIdentifier, build_entitlement_id, build_interval_index,
    build_interval_index_view, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::SignedIntentReceiptParams;

use crate::declaration::{
    CheckedPaymentAmountConstructorParamsOverrides, ExpiryRefundTrigger, PAYMENT_LOCK_ID_BYTES,
    PaymentFreshInput, PaymentLockIdConstructorParamsOverrides, PaymentRefundReceipt,
    PaymentSettlementOutput, PublishedLockExpiryWindowConstructorParamsOverrides,
    build_checked_payment_amount, build_payment_lock_id, build_payment_lock_receipt,
    build_published_lock_expiry_window,
};
use crate::error::{PaymentDisposition, PaymentReceiptSlot};

/// Fault-injection modes for testing `call_payment` and contract runners.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum HarnessFault {
    None,
    ReturnMemberError(PaymentDisposition),
    CorruptOutputVariant,
    CorruptOutputLockId,
    CorruptOutputTierBelowMin,
    CorruptOutputAsset,
    CorruptMultiOutputFormAndAsset,
    CorruptReceiptBuyer,
    CorruptReceiptSeller,
    CorruptReceiptEntitlement,
    CorruptReceiptIntervals,
    CorruptReceiptCommitKind,
    CorruptReceiptAmount,
    CorruptReceiptExpiryWindow,
    CorruptReceiptRefundTrigger,
    CorruptMultiReceiptBuyerAndAmount,
    FailFreshUnexpectedly,
    FailResumeUnexpectedly,
    FailResumeWithUnconsumedInputs,
    AcceptUnacceptedInputForm,
    AcceptUnboundAsset,
    AcceptOutOfBoundAmount,
    AcceptOutOfBoundDeadline,
    AcceptOutOfBoundExpiryCap,
    AcceptMalformedInput,
    WrongDispositionOnMalformed,
    DropUnconsumedOnRefusal,
}

pub(super) fn apply_output_faults(
    fault: HarnessFault,
    mut output: PaymentSettlementOutput,
    other_asset: PaymentAssetId,
) -> PaymentSettlementOutput {
    match fault {
        HarnessFault::CorruptOutputVariant => {
            return match output {
                PaymentSettlementOutput::Locked(r) => {
                    PaymentSettlementOutput::Refunded(Box::new(PaymentRefundReceipt {
                        output_form: r.output_form,
                        lock_id: r.lock_id,
                        payment_asset_id: r.payment_asset_id,
                        amount: r.amount,
                        buyer_principal: r.buyer_principal,
                        seller_principal: r.seller_principal,
                        entitlement_id: r.entitlement_id,
                        refund_trigger: ExpiryRefundTrigger::DeadlineLapsed,
                        refunded_at_unix_seconds: 1_700_003_600,
                        settled_tier: r.settled_tier,
                        single_use_commit_receipt: r.single_use_commit_receipt,
                        settlement_digest: r.settlement_digest,
                        outcome_envelope: r.outcome_envelope,
                    }))
                }
                PaymentSettlementOutput::Released(_) | PaymentSettlementOutput::Refunded(_) => {
                    PaymentSettlementOutput::Locked(Box::new(build_payment_lock_receipt(
                        Default::default(),
                    )))
                }
            };
        }
        HarnessFault::CorruptOutputLockId => {
            let wrong_id = build_payment_lock_id(PaymentLockIdConstructorParamsOverrides {
                bytes: Some([0xFE_u8; PAYMENT_LOCK_ID_BYTES]),
            });
            match &mut output {
                PaymentSettlementOutput::Locked(r) => r.lock_id = wrong_id,
                PaymentSettlementOutput::Released(r) => r.lock_id = wrong_id,
                PaymentSettlementOutput::Refunded(r) => r.lock_id = wrong_id,
            }
        }
        HarnessFault::CorruptOutputTierBelowMin => match &mut output {
            PaymentSettlementOutput::Locked(r) => {
                r.settled_tier = SettlementTierIdentifier::Included;
            }
            PaymentSettlementOutput::Released(r) => {
                r.settled_tier = SettlementTierIdentifier::Included;
            }
            PaymentSettlementOutput::Refunded(r) => {
                r.settled_tier = SettlementTierIdentifier::Included;
            }
        },
        HarnessFault::CorruptOutputAsset => match &mut output {
            PaymentSettlementOutput::Locked(r) => r.payment_asset_id = other_asset,
            PaymentSettlementOutput::Released(r) => r.payment_asset_id = other_asset,
            PaymentSettlementOutput::Refunded(r) => r.payment_asset_id = other_asset,
        },
        HarnessFault::CorruptMultiOutputFormAndAsset => {
            let wrong_id = build_payment_lock_id(PaymentLockIdConstructorParamsOverrides {
                bytes: Some([0xFD_u8; PAYMENT_LOCK_ID_BYTES]),
            });
            match &mut output {
                PaymentSettlementOutput::Locked(r) => {
                    r.lock_id = wrong_id;
                    r.payment_asset_id = other_asset;
                }
                PaymentSettlementOutput::Released(r) => {
                    r.lock_id = wrong_id;
                    r.payment_asset_id = other_asset;
                }
                PaymentSettlementOutput::Refunded(r) => {
                    r.lock_id = wrong_id;
                    r.payment_asset_id = other_asset;
                }
            }
        }
        HarnessFault::CorruptReceiptBuyer => {
            let other_buyer = build_principal_id(Default::default());
            match &mut output {
                PaymentSettlementOutput::Locked(r) => r.buyer_principal = other_buyer,
                PaymentSettlementOutput::Released(r) => r.buyer_principal = other_buyer,
                PaymentSettlementOutput::Refunded(r) => r.buyer_principal = other_buyer,
            }
        }
        HarnessFault::CorruptReceiptSeller => {
            let other_seller = build_principal_id(Default::default());
            match &mut output {
                PaymentSettlementOutput::Locked(r) => r.seller_principal = other_seller,
                PaymentSettlementOutput::Released(r) => r.seller_principal = other_seller,
                PaymentSettlementOutput::Refunded(r) => r.seller_principal = other_seller,
            }
        }
        HarnessFault::CorruptReceiptEntitlement => {
            let other_entitlement = build_entitlement_id(Default::default());
            match &mut output {
                PaymentSettlementOutput::Locked(r) => r.entitlement_id = other_entitlement,
                PaymentSettlementOutput::Released(r) => r.entitlement_id = other_entitlement,
                PaymentSettlementOutput::Refunded(r) => r.entitlement_id = other_entitlement,
            }
        }
        HarnessFault::CorruptReceiptIntervals => {
            if let PaymentSettlementOutput::Released(r) = &mut output {
                r.new_interval = build_interval_index(IntervalIndexConstructorParamsOverrides {
                    form_descriptor: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
                    view: Some(build_interval_index_view(IntervalIndexViewOverrides {
                        interval: Some(99),
                    })),
                });
            }
        }
        HarnessFault::CorruptReceiptAmount => {
            let wrong_amount =
                build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
                    minor_units: Some(7_777_777),
                });
            match &mut output {
                PaymentSettlementOutput::Locked(r) => r.amount = wrong_amount,
                PaymentSettlementOutput::Released(r) => r.amount = wrong_amount,
                PaymentSettlementOutput::Refunded(r) => r.amount = wrong_amount,
            }
        }
        HarnessFault::CorruptReceiptExpiryWindow => {
            if let PaymentSettlementOutput::Locked(r) = &mut output {
                r.expiry_window = build_published_lock_expiry_window(
                    PublishedLockExpiryWindowConstructorParamsOverrides {
                        created_at_unix_seconds: Some(1_700_000_500),
                        expires_at_unix_seconds: Some(1_700_001_500),
                    },
                );
            }
        }
        HarnessFault::CorruptReceiptRefundTrigger => {
            if let PaymentSettlementOutput::Refunded(r) = &mut output {
                r.refund_trigger = match r.refund_trigger {
                    ExpiryRefundTrigger::DeadlineLapsed => ExpiryRefundTrigger::FreezeCutover,
                    ExpiryRefundTrigger::FreezeCutover => ExpiryRefundTrigger::DeadlineLapsed,
                };
            }
        }
        HarnessFault::CorruptMultiReceiptBuyerAndAmount => {
            let other_buyer = build_principal_id(Default::default());
            let wrong_amount =
                build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
                    minor_units: Some(8_888_888),
                });
            match &mut output {
                PaymentSettlementOutput::Locked(r) => {
                    r.buyer_principal = other_buyer;
                    r.amount = wrong_amount;
                }
                PaymentSettlementOutput::Released(r) => {
                    r.buyer_principal = other_buyer;
                    r.amount = wrong_amount;
                }
                PaymentSettlementOutput::Refunded(r) => {
                    r.buyer_principal = other_buyer;
                    r.amount = wrong_amount;
                }
            }
        }
        HarnessFault::None
        | HarnessFault::ReturnMemberError(_)
        | HarnessFault::CorruptReceiptCommitKind
        | HarnessFault::FailFreshUnexpectedly
        | HarnessFault::FailResumeUnexpectedly
        | HarnessFault::FailResumeWithUnconsumedInputs
        | HarnessFault::AcceptUnacceptedInputForm
        | HarnessFault::AcceptUnboundAsset
        | HarnessFault::AcceptOutOfBoundAmount
        | HarnessFault::AcceptOutOfBoundDeadline
        | HarnessFault::AcceptOutOfBoundExpiryCap
        | HarnessFault::AcceptMalformedInput
        | HarnessFault::WrongDispositionOnMalformed
        | HarnessFault::DropUnconsumedOnRefusal => {}
    }
    output
}

pub(super) fn validate_fresh_slots(fresh: &PaymentFreshInput) -> Option<PaymentReceiptSlot> {
    let input_form = fresh.input_form();
    if fresh
        .payment_asset_id()
        .decode_receipt(PaymentAssetIdReceiptParams {
            accepted_form: input_form.payment_asset_form(),
        })
        .is_err()
    {
        return Some(PaymentReceiptSlot::PaymentAsset);
    }
    let (buyer, seller, entitlement) = match fresh {
        PaymentFreshInput::Lock(r) => (&r.buyer_principal, &r.seller_principal, &r.entitlement_id),
        PaymentFreshInput::Release(r) => {
            (&r.buyer_principal, &r.seller_principal, &r.entitlement_id)
        }
        PaymentFreshInput::Refund(r) => {
            (&r.buyer_principal, &r.seller_principal, &r.entitlement_id)
        }
    };
    if buyer
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: input_form.principal_form(),
        })
        .is_err()
    {
        return Some(PaymentReceiptSlot::BuyerPrincipal);
    }
    if seller
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: input_form.principal_form(),
        })
        .is_err()
    {
        return Some(PaymentReceiptSlot::SellerPrincipal);
    }
    if entitlement
        .decode_receipt(EntitlementIdReceiptParams {
            accepted_form: input_form.entitlement_form(),
        })
        .is_err()
    {
        return Some(PaymentReceiptSlot::Entitlement);
    }
    match fresh {
        PaymentFreshInput::Lock(req) => {
            if req
                .deployment_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: req.deployment_id.form_descriptor(),
                })
                .is_err()
            {
                return Some(PaymentReceiptSlot::Deployment);
            }
        }
        PaymentFreshInput::Release(req) => {
            if req
                .old_interval
                .decode_receipt(IntervalIndexReceiptParams {
                    accepted_form: req.old_interval.form_descriptor(),
                })
                .is_err()
                || req
                    .new_interval
                    .decode_receipt(IntervalIndexReceiptParams {
                        accepted_form: req.new_interval.form_descriptor(),
                    })
                    .is_err()
            {
                return Some(PaymentReceiptSlot::IntervalTransition);
            }
            if req
                .delivery_statement
                .decode_receipt(DeliveryStatementReceiptParams {
                    accepted_form: req.delivery_statement.form_descriptor(),
                })
                .is_err()
            {
                return Some(PaymentReceiptSlot::DeliveryStatement);
            }
            if req
                .delivery_proof
                .decode_receipt(DeliveryProofReceiptParams {
                    accepted_form: req.delivery_proof.form_descriptor(),
                    expected_statement: Some(&req.delivery_statement),
                })
                .is_err()
            {
                return Some(PaymentReceiptSlot::DeliveryProof);
            }
        }
        PaymentFreshInput::Refund(_) => {}
    }
    if fresh
        .signed_intent()
        .decode_receipt(SignedIntentReceiptParams {
            accepted_form: input_form.signed_intent_form(),
        })
        .is_err()
    {
        return Some(PaymentReceiptSlot::SignedIntent);
    }
    None
}
