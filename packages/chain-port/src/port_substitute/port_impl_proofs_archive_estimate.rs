//! Synchronous read-only execution helpers for `verify_state_and_event_proofs`, `recover_archive_envelope`, and `estimate_fee_and_resources` on [`super::ChainPortSubstitute`].

use protocol_products::delivery_statements::{
    DeliveryProofReceiptParams, DeliveryStatementReceiptParams,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EntitlementIdReceiptParams, IntervalIndexReceiptParams,
    PrincipalIdReceiptParams,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherReceiptParams, SignedIntentReceiptParams,
};

use crate::declaration::{ChainInputSlot, ChainOperation};
use crate::error::ChainPreEffectDisposition;
use crate::ledger_views::{
    CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES, ChainIdentifier, MAX_AUTHORIZATION_BATCH_PAGE_ITEMS,
    MAX_CT_PROOF_PACKET_BYTES, MAX_RECEIPT_EVENT_DATA_BYTES, MAX_RECEIPT_EVENT_TOPICS,
    SettlementReference, VerifiedChainProofBundle,
};
use crate::port::{
    EstimateFeeAndResourcesOutput, EstimateFeeAndResourcesParams, EstimateFeeAndResourcesPayload,
    RecoverArchiveEnvelopeOutput, RecoverArchiveEnvelopeParams, RecoverArchiveEnvelopePayload,
    ResourceEstimationTarget, VerifyStateAndEventProofsOutput, VerifyStateAndEventProofsParams,
    VerifyStateAndEventProofsPayload,
};

use super::interface::{ChainSubstituteMemberError, InternalPortResult};
use super::interface_state::{ChainPortSubstituteMutableState, ChainSubstituteActivePosture};
use super::port_impl::{
    check_post_admission_gates, emit_substitute_event, member_error_chain, receipt_form_chain_err,
};
use super::port_impl_extended::{check_contract_scope, check_reference_for_stage};

fn is_all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|b| *b == 0_u8)
}

fn verify_pq_bundle_bounds(
    bundle: &VerifiedChainProofBundle,
    expected_ref: &SettlementReference,
) -> bool {
    if bundle.settlement_reference() != expected_ref {
        return false;
    }
    for sp in bundle.state_proofs() {
        let Some(total) = sp
            .jmt_proof_bytes()
            .len()
            .checked_add(sp.ancestry_mmr_peak_bytes().len())
        else {
            return false;
        };
        if sp.settlement_reference() != expected_ref
            || sp.jmt_proof_bytes().is_empty()
            || total > MAX_CT_PROOF_PACKET_BYTES
            || total >= CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES
        {
            return false;
        }
    }
    for ep in bundle.event_proofs() {
        let len = ep.receipt_merkle_proof_bytes().len();
        if ep.settlement_reference() != expected_ref
            || len == 0
            || len > MAX_CT_PROOF_PACKET_BYTES
            || len >= CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES
            || ep.event_data().len() > MAX_RECEIPT_EVENT_DATA_BYTES
        {
            return false;
        }
    }
    true
}

pub(super) fn exec_verify_state_and_event_proofs(
    guard: &ChainPortSubstituteMutableState,
    params: VerifyStateAndEventProofsParams,
    payload: VerifyStateAndEventProofsPayload,
) -> InternalPortResult<VerifyStateAndEventProofsOutput> {
    let op = ChainOperation::VerifyStateAndEventProofs;
    let chain = guard.member_declaration.identifier();
    let slot = ChainInputSlot::StateAndEventProofQuery;
    check_post_admission_gates(
        guard,
        op,
        &params.plan_params,
        slot,
        payload.observation_context,
    )?;
    for q in &payload.state_slot_queries {
        check_contract_scope(
            guard,
            op,
            &q.account_principal,
            slot,
            payload.observation_context,
        )?;
    }
    for q in &payload.event_log_queries {
        check_contract_scope(
            guard,
            op,
            &q.emitting_contract,
            slot,
            payload.observation_context,
        )?;
    }
    let is_base = chain == ChainIdentifier::Base;
    let query_total = payload
        .state_slot_queries
        .len()
        .checked_add(payload.event_log_queries.len())
        .ok_or_else(|| receipt_form_chain_err(chain, op, slot, payload.observation_context))?;
    if !check_reference_for_stage(guard, &payload.reference, &params.plan_params)
        || (is_base
            && (!payload.state_slot_queries.is_empty() || payload.supplied_proof_bundle.is_some()))
        || (query_total == 0 && payload.supplied_proof_bundle.is_none())
        || query_total > MAX_AUTHORIZATION_BATCH_PAGE_ITEMS
    {
        return Err(receipt_form_chain_err(
            chain,
            op,
            slot,
            payload.observation_context,
        ));
    }
    for q in &payload.state_slot_queries {
        if q.account_principal
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: q.account_principal.form_descriptor(),
            })
            .is_err()
        {
            return Err(receipt_form_chain_err(
                chain,
                op,
                slot,
                payload.observation_context,
            ));
        }
    }
    for q in &payload.event_log_queries {
        if q.emitting_contract
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: q.emitting_contract.form_descriptor(),
            })
            .is_err()
            || !(1..=MAX_RECEIPT_EVENT_TOPICS).contains(&q.topic_filters.len())
            || q.topic_filters.first().is_some_and(|t| is_all_zero(t))
            || (is_base
                && q.topic_filters
                    .iter()
                    .any(|t| !is_all_zero(&t[32..BYTES64_IDENTIFIER_BYTES])))
        {
            return Err(receipt_form_chain_err(
                chain,
                op,
                slot,
                payload.observation_context,
            ));
        }
    }
    if let Some(ref bundle) = payload.supplied_proof_bundle
        && !verify_pq_bundle_bounds(bundle, &payload.reference)
    {
        return Err(receipt_form_chain_err(
            chain,
            op,
            slot,
            payload.observation_context,
        ));
    }

    if let ChainSubstituteActivePosture::DivergentOverlay(overlay) = &guard.active_posture
        && overlay.target_reference == payload.reference
        && overlay.corrupt_proof_verification
    {
        return Err(member_error_chain(
            ChainPreEffectDisposition::ValueRefusal,
            chain,
            op,
            ChainSubstituteMemberError::EndpointDataCorruption {
                chain,
                operation: op,
            },
            payload.observation_context,
        ));
    }

    if let Some(outcome) = guard
        .proof_verifications
        .iter()
        .find(|p| p.settlement_reference() == payload.reference)
    {
        emit_substitute_event(chain, op, "ok");
        Ok(VerifyStateAndEventProofsOutput {
            verification: outcome.clone(),
        })
    } else {
        Err(member_error_chain(
            ChainPreEffectDisposition::ValueRefusal,
            chain,
            op,
            ChainSubstituteMemberError::UnseededLedgerResource {
                chain,
                operation: op,
            },
            payload.observation_context,
        ))
    }
}

pub(super) fn exec_recover_archive_envelope(
    guard: &ChainPortSubstituteMutableState,
    params: RecoverArchiveEnvelopeParams,
    payload: RecoverArchiveEnvelopePayload,
) -> InternalPortResult<RecoverArchiveEnvelopeOutput> {
    let op = ChainOperation::RecoverArchiveEnvelope;
    let chain = guard.member_declaration.identifier();
    let slot = ChainInputSlot::ArchiveEnvelopeQuery;
    check_post_admission_gates(
        guard,
        op,
        &params.plan_params,
        slot,
        payload.observation_context,
    )?;
    check_contract_scope(
        guard,
        op,
        payload.lookup_key.entitlement_contract(),
        slot,
        payload.observation_context,
    )?;
    if payload.lookup_key.chain_identifier() != chain
        || payload
            .minimum_reference
            .as_ref()
            .is_some_and(|r| !check_reference_for_stage(guard, r, &params.plan_params))
        || payload
            .lookup_key
            .entitlement_contract()
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: payload.lookup_key.entitlement_contract().form_descriptor(),
            })
            .is_err()
        || payload
            .lookup_key
            .entitlement_id()
            .decode_receipt(EntitlementIdReceiptParams {
                accepted_form: payload.lookup_key.entitlement_id().form_descriptor(),
            })
            .is_err()
        || payload
            .lookup_key
            .interval_index()
            .decode_receipt(IntervalIndexReceiptParams {
                accepted_form: payload.lookup_key.interval_index().form_descriptor(),
            })
            .is_err()
    {
        return Err(receipt_form_chain_err(
            chain,
            op,
            slot,
            payload.observation_context,
        ));
    }

    let found = guard.archive_envelopes.iter().find(|env| {
        env.lookup_key() == &payload.lookup_key
            && payload
                .minimum_reference
                .as_ref()
                .is_none_or(|min| env.settlement_reference().block_height() >= min.block_height())
    });
    if let Some(env) = found {
        emit_substitute_event(chain, op, "ok");
        Ok(RecoverArchiveEnvelopeOutput {
            recovered_envelope: env.clone(),
        })
    } else {
        Err(member_error_chain(
            ChainPreEffectDisposition::ValueRefusal,
            chain,
            op,
            ChainSubstituteMemberError::UnseededLedgerResource {
                chain,
                operation: op,
            },
            payload.observation_context,
        ))
    }
}

pub(super) fn exec_estimate_fee_and_resources(
    guard: &ChainPortSubstituteMutableState,
    params: EstimateFeeAndResourcesParams,
    payload: EstimateFeeAndResourcesPayload<'_>,
) -> InternalPortResult<EstimateFeeAndResourcesOutput> {
    let op = ChainOperation::EstimateFeeAndResources;
    let chain = guard.member_declaration.identifier();
    let slot = ChainInputSlot::ResourceEstimationTarget;
    check_post_admission_gates(
        guard,
        op,
        &params.plan_params,
        slot,
        payload.observation_context,
    )?;
    if !check_reference_for_stage(guard, &payload.reference, &params.plan_params) {
        return Err(receipt_form_chain_err(
            chain,
            op,
            slot,
            payload.observation_context,
        ));
    }
    match &payload.target {
        ResourceEstimationTarget::UnsignedIntentCall {
            acting_principal,
            target_contract,
            ..
        } => {
            check_contract_scope(
                guard,
                op,
                target_contract,
                slot,
                payload.observation_context,
            )?;
            if acting_principal
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: acting_principal.form_descriptor(),
                })
                .is_err()
                || target_contract
                    .decode_receipt(PrincipalIdReceiptParams {
                        accepted_form: target_contract.form_descriptor(),
                    })
                    .is_err()
            {
                return Err(receipt_form_chain_err(
                    chain,
                    op,
                    slot,
                    payload.observation_context,
                ));
            }
        }
        ResourceEstimationTarget::DeliveryStatementBundle {
            statement, proof, ..
        } => {
            let stmt = statement
                .decode_receipt(DeliveryStatementReceiptParams {
                    accepted_form: statement.form_descriptor(),
                })
                .map_err(|_| {
                    receipt_form_chain_err(chain, op, slot, payload.observation_context)
                })?;
            check_contract_scope(
                guard,
                op,
                &stmt.common().entitlement_contract,
                slot,
                payload.observation_context,
            )?;
            if proof
                .decode_receipt(DeliveryProofReceiptParams {
                    accepted_form: proof.form_descriptor(),
                    expected_statement: Some(statement),
                })
                .is_err()
            {
                return Err(receipt_form_chain_err(
                    chain,
                    op,
                    slot,
                    payload.observation_context,
                ));
            }
        }
        ResourceEstimationTarget::SignedIntentBorrow { signed_intent } => {
            if signed_intent
                .decode_receipt(SignedIntentReceiptParams {
                    accepted_form: signed_intent.form_descriptor(),
                })
                .is_err()
            {
                return Err(receipt_form_chain_err(
                    chain,
                    op,
                    slot,
                    payload.observation_context,
                ));
            }
        }
        ResourceEstimationTarget::ClaimVoucherBorrow { claim_voucher } => {
            if claim_voucher
                .decode_receipt(ClaimVoucherReceiptParams {
                    accepted_form: claim_voucher.form_descriptor(),
                })
                .is_err()
            {
                return Err(receipt_form_chain_err(
                    chain,
                    op,
                    slot,
                    payload.observation_context,
                ));
            }
        }
    }

    if let Some(est) = guard
        .resource_estimates
        .iter()
        .find(|e| e.settlement_reference() == &payload.reference)
    {
        emit_substitute_event(chain, op, "ok");
        Ok(EstimateFeeAndResourcesOutput {
            resource_estimate: est.clone(),
        })
    } else {
        Err(member_error_chain(
            ChainPreEffectDisposition::ValueRefusal,
            chain,
            op,
            ChainSubstituteMemberError::UnseededLedgerResource {
                chain,
                operation: op,
            },
            payload.observation_context,
        ))
    }
}
