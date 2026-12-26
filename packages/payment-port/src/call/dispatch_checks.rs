//! Metadata-only [`PaymentCallDeps`] diagnostics and pre-/post-dispatch boundary conformance checks for [`super::dispatch`].

use std::fmt::{Debug, Formatter};

use crate::declaration::{
    PaymentFreshInput, PaymentIdentifier, PaymentInputFormDescriptor, PaymentLockId,
    PaymentOperationKind, PaymentOutputFormDescriptor, PaymentSettlementOutput,
    UnconsumedPaymentInputs,
};
use crate::error::{
    PaymentDisposition, PaymentError, PaymentReceiptSlot, PaymentRefusalDetail,
    PaymentRefusalErrorParams,
};

use super::interface::{PaymentCallDeps, PaymentCallParams, PaymentCallReturn};

impl Debug for PaymentCallDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let members: Vec<&'static str> = self
            .members
            .keys()
            .copied()
            .map(PaymentIdentifier::name)
            .collect();
        f.debug_struct("PaymentCallDeps")
            .field("members", &members)
            .finish()
    }
}

pub(super) fn build_refusal_error(params: PaymentRefusalErrorParams) -> PaymentError {
    match PaymentError::try_from_refusal_detail(params) {
        Ok(error) => error,
        Err(_) => unreachable!("call_payment refusal parameters satisfy PaymentError invariants"),
    }
}

pub(super) fn fail_with_refusal(
    disposition: PaymentDisposition,
    member_id: PaymentIdentifier,
    operation_kind: PaymentOperationKind,
    lock_id: PaymentLockId,
    detail: PaymentRefusalDetail,
    unconsumed_inputs: Option<UnconsumedPaymentInputs>,
) -> PaymentCallReturn {
    Err(build_refusal_error(PaymentRefusalErrorParams {
        disposition,
        member_id: Some(member_id),
        operation_kind: Some(operation_kind),
        lock_id: Some(lock_id),
        detail,
        unconsumed_inputs,
    }))
}

pub(super) fn fresh_matches_plan_alignment(
    fresh: &PaymentFreshInput,
    params: &PaymentCallParams,
) -> bool {
    let input_form = fresh.input_form();
    let variant_matches = match (fresh, input_form) {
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
    variant_matches
        && input_form.payment_identifier() == params.identifier
        && input_form.chain_namespace() == params.plan_params.chain_id.namespace()
        && input_form
            .minimum_settlement_tier()
            .satisfies_minimum(params.plan_params.minimum_settlement_tier)
}

pub(super) fn find_fresh_slot_mismatch(
    fresh: &PaymentFreshInput,
    params: &PaymentCallParams,
) -> Option<PaymentReceiptSlot> {
    let input_form = fresh.input_form();
    if fresh.payment_asset_id() != &params.plan_params.payment_asset_id
        || fresh.payment_asset_id().form_descriptor() != input_form.payment_asset_form()
    {
        return Some(PaymentReceiptSlot::PaymentAsset);
    }
    let (buyer_principal, seller_principal, entitlement_id) = match fresh {
        PaymentFreshInput::Lock(req) => (
            &req.buyer_principal,
            &req.seller_principal,
            &req.entitlement_id,
        ),
        PaymentFreshInput::Release(req) => (
            &req.buyer_principal,
            &req.seller_principal,
            &req.entitlement_id,
        ),
        PaymentFreshInput::Refund(req) => (
            &req.buyer_principal,
            &req.seller_principal,
            &req.entitlement_id,
        ),
    };
    if buyer_principal.form_descriptor() != input_form.principal_form() {
        return Some(PaymentReceiptSlot::BuyerPrincipal);
    }
    if seller_principal.form_descriptor() != input_form.principal_form() {
        return Some(PaymentReceiptSlot::SellerPrincipal);
    }
    if entitlement_id.form_descriptor() != input_form.entitlement_form() {
        return Some(PaymentReceiptSlot::Entitlement);
    }
    if let (
        PaymentFreshInput::Release(req),
        PaymentInputFormDescriptor::DeliveryRelease {
            delivery_statement_form,
            delivery_proof_form,
            ..
        },
    ) = (fresh, input_form)
    {
        if req.delivery_statement.form_descriptor() != delivery_statement_form {
            return Some(PaymentReceiptSlot::DeliveryStatement);
        }
        if req.delivery_proof.form_descriptor() != delivery_proof_form {
            return Some(PaymentReceiptSlot::DeliveryProof);
        }
    }
    if fresh.signed_intent().form_descriptor() != input_form.signed_intent_form() {
        return Some(PaymentReceiptSlot::SignedIntent);
    }
    None
}

pub(super) fn find_output_conformance_mismatch(
    output: &PaymentSettlementOutput,
    expected_output_form: PaymentOutputFormDescriptor,
    expected_lock_id: PaymentLockId,
    params: &PaymentCallParams,
) -> Option<PaymentReceiptSlot> {
    let variant_matches = match (output, expected_output_form) {
        (PaymentSettlementOutput::Locked(_), PaymentOutputFormDescriptor::LockedFunds { .. })
        | (
            PaymentSettlementOutput::Released(_),
            PaymentOutputFormDescriptor::ReleasedSettlement { .. },
        )
        | (
            PaymentSettlementOutput::Refunded(_),
            PaymentOutputFormDescriptor::RefundedLock { .. },
        ) => true,
        (
            PaymentSettlementOutput::Locked(_),
            PaymentOutputFormDescriptor::ReleasedSettlement { .. }
            | PaymentOutputFormDescriptor::RefundedLock { .. },
        )
        | (
            PaymentSettlementOutput::Released(_),
            PaymentOutputFormDescriptor::LockedFunds { .. }
            | PaymentOutputFormDescriptor::RefundedLock { .. },
        )
        | (
            PaymentSettlementOutput::Refunded(_),
            PaymentOutputFormDescriptor::LockedFunds { .. }
            | PaymentOutputFormDescriptor::ReleasedSettlement { .. },
        ) => false,
    };
    let (receipt_asset, settled_tier) = match output {
        PaymentSettlementOutput::Locked(r) => (&r.payment_asset_id, r.settled_tier),
        PaymentSettlementOutput::Released(r) => (&r.payment_asset_id, r.settled_tier),
        PaymentSettlementOutput::Refunded(r) => (&r.payment_asset_id, r.settled_tier),
    };
    if !variant_matches
        || output.output_form() != expected_output_form
        || output.lock_id() != expected_lock_id
        || output.lifecycle_state() != expected_output_form.resulting_state()
        || !settled_tier.satisfies_minimum(params.plan_params.minimum_settlement_tier)
    {
        return Some(PaymentReceiptSlot::OutputForm);
    }
    if receipt_asset != &params.plan_params.payment_asset_id {
        return Some(PaymentReceiptSlot::PaymentAsset);
    }
    if output.outcome_envelope().record_version() != params.plan_params.outcome_record_version {
        return Some(PaymentReceiptSlot::OutcomeEnvelope);
    }
    None
}
