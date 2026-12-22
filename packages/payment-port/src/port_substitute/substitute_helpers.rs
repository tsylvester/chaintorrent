//! Error constructors, digest/envelope builders, fresh receipt decoding and alignment checks, and direct workspace `tracing` helpers for [`super::PaymentPortSubstitute`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, OutputSlotCustodyMode, SettledOutputSlot, SettledOutputSlotConstructorParams,
    SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::{KeyedDigest, KeyedDigestParams, SecretWrapper};
use protocol_products::delivery_statements::{
    DeliveryProofReceiptParams, DeliveryStatementReceiptParams,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdReceiptParams, EntitlementIdReceiptParams,
    EntitlementIdView, EvmBytes20PrincipalView, IntervalIndexReceiptParams, PaymentAssetId,
    PaymentAssetIdReceiptParams, PaymentAssetIdView, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdReceiptParams, PrincipalIdView,
    ProtocolBytes64PrincipalView,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, IntentNonce, SignedIntentReceiptParams, SignedIntentView,
};

use crate::declaration::{
    PAYMENT_KEYED_DIGEST_CUSTOMIZATION, PaymentFreshInput, PaymentIdentifier,
    PaymentInputFormDescriptor, PaymentLockId, PaymentMemberDeclaration, PaymentOperationKind,
    PaymentPlanParams, UnconsumedPaymentInputs,
};
use crate::error::{
    PaymentDisposition, PaymentError, PaymentMemberErrorParams, PaymentOpaqueMemberError,
    PaymentReceiptSlot, PaymentRefusalDetail, PaymentRefusalErrorParams,
};

use super::interface::PaymentSubstituteMemberError;
use super::interface_substitute::{DeliveryIntervalReplayKey, IntentReplayKey};

pub(super) fn make_refusal_error(
    disposition: PaymentDisposition,
    member_id: Option<PaymentIdentifier>,
    operation_kind: Option<PaymentOperationKind>,
    lock_id: Option<PaymentLockId>,
    detail: PaymentRefusalDetail,
    unconsumed_inputs: Option<UnconsumedPaymentInputs>,
) -> PaymentError {
    match PaymentError::try_from_refusal_detail(PaymentRefusalErrorParams {
        disposition,
        member_id,
        operation_kind,
        lock_id,
        detail,
        unconsumed_inputs,
    }) {
        Ok(err) => err,
        Err(rejected) => {
            let recovered = rejected.into_unconsumed_inputs();
            match PaymentError::try_from_member_source(PaymentMemberErrorParams {
                disposition,
                member_id,
                operation_kind,
                lock_id,
                source: Box::new(PaymentSubstituteMemberError::AdapterPolicyRefused {
                    operation_kind: operation_kind.unwrap_or(PaymentOperationKind::CreateLock),
                }),
                unconsumed_inputs: if disposition.admits_unconsumed_input_recovery() {
                    recovered
                } else {
                    None
                },
            }) {
                Ok(fallback) => fallback,
                Err(_) => unreachable!("fallback member error respects disposition recovery rules"),
            }
        }
    }
}

pub(super) fn make_member_error(
    disposition: PaymentDisposition,
    member_id: Option<PaymentIdentifier>,
    operation_kind: Option<PaymentOperationKind>,
    lock_id: Option<PaymentLockId>,
    source: PaymentOpaqueMemberError,
    unconsumed_inputs: Option<UnconsumedPaymentInputs>,
) -> PaymentError {
    let guarded_inputs = if disposition.admits_unconsumed_input_recovery() {
        unconsumed_inputs
    } else {
        None
    };
    match PaymentError::try_from_member_source(PaymentMemberErrorParams {
        disposition,
        member_id,
        operation_kind,
        lock_id,
        source,
        unconsumed_inputs: guarded_inputs,
    }) {
        Ok(err) => err,
        Err(_) => unreachable!("guarded_inputs enforces disposition recovery rules"),
    }
}

pub(super) fn extract_admitted_asset_key(
    declaration: &PaymentMemberDeclaration,
    asset: &PaymentAssetId,
) -> Option<[u8; BYTES64_IDENTIFIER_BYTES]> {
    let expected_form = declaration.member_id.expected_payment_asset_form();
    let decoded = asset
        .decode_receipt(PaymentAssetIdReceiptParams {
            accepted_form: expected_form,
        })
        .ok()?;
    let asset_key = match decoded {
        PaymentAssetIdView::Caip19Native(v) | PaymentAssetIdView::Caip19ContractAsset(v) => {
            v.asset_id
        }
        PaymentAssetIdView::Digest(_) => return None,
    };
    if declaration.admitted_payment_assets.get(&asset_key) == Some(asset) {
        Some(asset_key)
    } else {
        None
    }
}

pub(super) fn derive_settlement_digest(
    digest_key: &SecretWrapper,
    member_id: PaymentIdentifier,
    operation_kind: PaymentOperationKind,
    lock_id: PaymentLockId,
    fencing_token: FencingToken,
    amount_minor_units: u128,
) -> Result<KeyedDigest, PaymentSubstituteMemberError> {
    let mut context = Vec::with_capacity(96);
    context.push(member_id.wire_code());
    context.push(operation_kind.wire_code());
    context.extend_from_slice(lock_id.as_bytes());
    context.extend_from_slice(&fencing_token.sequence().to_le_bytes());
    context.extend_from_slice(&amount_minor_units.to_le_bytes());
    digest_key
        .keyed_digest(KeyedDigestParams {
            digest_key: digest_key.expose_secret_bytes(),
            customization: PAYMENT_KEYED_DIGEST_CUSTOMIZATION,
            context: &context,
        })
        .map_err(PaymentSubstituteMemberError::DigestDerivationFailed)
}

pub(super) fn build_outcome_envelope(
    record_version: SettlementOutcomeRecordVersion,
    fencing_token: FencingToken,
    settled_at_unix_millis: u64,
    lock_id: PaymentLockId,
    operation_kind: PaymentOperationKind,
) -> Result<SettlementOutcomeEnvelope, PaymentSubstituteMemberError> {
    let mut encoded_bytes = Vec::with_capacity(66);
    encoded_bytes.push(operation_kind.wire_code());
    encoded_bytes.extend_from_slice(lock_id.as_bytes());
    let slot = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
        slot_index: 0,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        encoded_bytes,
    })
    .map_err(PaymentSubstituteMemberError::OutcomeEnvelopeConstructionFailed)?;
    SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version,
        fencing_token,
        settled_at_unix_millis,
        payload: SettlementOutcomePayload::OutputProducts { slots: vec![slot] },
    })
    .map_err(PaymentSubstituteMemberError::OutcomeEnvelopeConstructionFailed)
}

pub(super) fn emit_call_deadline_setting_event(call_deadline_millis: u64, reason: &'static str) {
    tracing::warn!(
        setting = "payment_plan_params.call_deadline_millis",
        call_deadline_millis,
        reason,
        "payment_port_substitute_setting_event"
    );
}

pub(super) fn emit_max_expiry_window_setting_event(
    max_lock_expiry_window_seconds: u64,
    reason: &'static str,
) {
    tracing::warn!(
        setting = "payment_plan_params.max_lock_expiry_window_seconds",
        max_lock_expiry_window_seconds,
        reason,
        "payment_port_substitute_setting_event"
    );
}

pub(super) struct DecodedFreshReplayMetadata {
    pub(super) intent_replay_key: IntentReplayKey,
    pub(super) intent_chain_id: u64,
    pub(super) intent_nonce: IntentNonce,
    pub(super) delivery_interval_key: Option<(DeliveryIntervalReplayKey, u64, u64)>,
}

pub(super) fn decode_and_verify_fresh_receipts(
    fresh: &PaymentFreshInput,
    plan: &PaymentPlanParams,
) -> Result<DecodedFreshReplayMetadata, PaymentReceiptSlot> {
    let input_form = fresh.input_form();
    if fresh
        .payment_asset_id()
        .decode_receipt(PaymentAssetIdReceiptParams {
            accepted_form: input_form.payment_asset_form(),
        })
        .is_err()
    {
        return Err(PaymentReceiptSlot::PaymentAsset);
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
        return Err(PaymentReceiptSlot::BuyerPrincipal);
    }
    if seller
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: input_form.principal_form(),
        })
        .is_err()
    {
        return Err(PaymentReceiptSlot::SellerPrincipal);
    }
    let decoded_entitlement = entitlement
        .decode_receipt(EntitlementIdReceiptParams {
            accepted_form: input_form.entitlement_form(),
        })
        .map_err(|_| PaymentReceiptSlot::Entitlement)?;
    let entitlement_bytes = match decoded_entitlement {
        EntitlementIdView::EvmUint256(v) => v.bytes.to_vec(),
        EntitlementIdView::ProtocolBytes64(v) => v.bytes.to_vec(),
    };

    let mut delivery_interval_key = None;
    match fresh {
        PaymentFreshInput::Lock(req) => {
            if req
                .deployment_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: req.deployment_id.form_descriptor(),
                })
                .is_err()
            {
                return Err(PaymentReceiptSlot::Deployment);
            }
        }
        PaymentFreshInput::Release(req) => {
            let old_iv = req
                .old_interval
                .decode_receipt(IntervalIndexReceiptParams {
                    accepted_form: req.old_interval.form_descriptor(),
                })
                .map_err(|_| PaymentReceiptSlot::IntervalTransition)?
                .interval;
            let new_iv = req
                .new_interval
                .decode_receipt(IntervalIndexReceiptParams {
                    accepted_form: req.new_interval.form_descriptor(),
                })
                .map_err(|_| PaymentReceiptSlot::IntervalTransition)?
                .interval;
            let (expected_stmt_form, expected_proof_form) = match input_form {
                PaymentInputFormDescriptor::DeliveryRelease {
                    delivery_statement_form,
                    delivery_proof_form,
                    ..
                } => (delivery_statement_form, delivery_proof_form),
                PaymentInputFormDescriptor::LockCreation { .. }
                | PaymentInputFormDescriptor::ExpiryRefund { .. } => {
                    return Err(PaymentReceiptSlot::InputForm);
                }
            };
            let stmt_view = req
                .delivery_statement
                .decode_receipt(DeliveryStatementReceiptParams {
                    accepted_form: expected_stmt_form,
                })
                .map_err(|_| PaymentReceiptSlot::DeliveryStatement)?;
            let common = stmt_view.common();
            if common.chain_id != plan.chain_id.chain_id()
                || common.old_interval != req.old_interval
                || common.new_interval != req.new_interval
                || common.target_entitlement != req.entitlement_id
                || common.author_principal != req.seller_principal
                || common.recipient_principal != req.buyer_principal
            {
                return Err(PaymentReceiptSlot::DeliveryStatement);
            }
            if req
                .delivery_proof
                .decode_receipt(DeliveryProofReceiptParams {
                    accepted_form: expected_proof_form,
                    expected_statement: Some(&req.delivery_statement),
                })
                .is_err()
            {
                return Err(PaymentReceiptSlot::DeliveryProof);
            }
            delivery_interval_key = Some((
                (
                    plan.chain_id.clone(),
                    input_form.entitlement_form(),
                    entitlement_bytes,
                    old_iv,
                    new_iv,
                ),
                old_iv,
                new_iv,
            ));
        }
        PaymentFreshInput::Refund(_) => {}
    }

    let intent_view = fresh
        .signed_intent()
        .decode_receipt(SignedIntentReceiptParams {
            accepted_form: input_form.signed_intent_form(),
        })
        .map_err(|_| PaymentReceiptSlot::SignedIntent)?;
    let intent_caip2: Caip2ChainId = intent_view
        .caip2_chain_id()
        .map_err(|_| PaymentReceiptSlot::SignedIntent)?;
    if intent_caip2 != plan.chain_id {
        return Err(PaymentReceiptSlot::SignedIntent);
    }
    let (action_kind, intent_nonce, intent_chain_id, acting_principal) = match intent_view {
        SignedIntentView::EvmEip712(v) => {
            let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
                view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                    bytes: v.acting_identity,
                }),
            })
            .map_err(|_| PaymentReceiptSlot::SignedIntent)?;
            (v.action_kind, v.intent_nonce, v.chain_id, principal)
        }
        SignedIntentView::PqNativeMlDsa87(v) => {
            let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
                view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                    bytes: v.acting_identity,
                }),
            })
            .map_err(|_| PaymentReceiptSlot::SignedIntent)?;
            (v.action_kind, v.intent_nonce, v.chain_id, principal)
        }
    };
    if !plan.operation_kind.admits_intent_action(action_kind) {
        return Err(PaymentReceiptSlot::SignedIntent);
    }

    Ok(DecodedFreshReplayMetadata {
        intent_replay_key: (plan.chain_id.clone(), acting_principal, intent_nonce),
        intent_chain_id,
        intent_nonce,
        delivery_interval_key,
    })
}
