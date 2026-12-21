//! Pre-dispatch and post-dispatch conformance verification and `IChainPort` invocation for `VerifyStateAndEventProofs`, `RecoverArchiveEnvelope`, and `EstimateFeeAndResources`.

use protocol_products::delivery_statements::{
    DeliveryProofReceiptParams, DeliveryStatementReceiptParams,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EntitlementIdReceiptParams, EvmBytes20PrincipalView,
    IntervalIndexReceiptParams, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdReceiptParams, PrincipalIdView,
    ProtocolBytes64PrincipalView,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProductReceiptParams;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherReceiptParams, ClaimVoucherView, MAX_INTENT_CALL_PAYLOAD_BYTES,
    MIN_INTENT_CALL_PAYLOAD_BYTES, SignedIntentReceiptParams, SignedIntentView,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;

use crate::declaration::{
    ChainInputSlot, ChainOutputSlot, ChainStagePlanParams, EstimateFeeAndResourcesInputForms,
    EstimateFeeAndResourcesOutputForms, RecoverArchiveEnvelopeOutputForms,
    ResourceEstimationInputForm, VerifyStateAndEventProofsOutputForms,
};
use crate::error::ChainReceiptSlot;
use crate::ledger_views::{
    ArchiveEnvelopeLookupKey, CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES, ChainIdentifier,
    ChainMeteringEstimate, MAX_AUTHORIZATION_BATCH_PAGE_ITEMS, MAX_CT_PROOF_PACKET_BYTES,
    MAX_RECEIPT_EVENT_DATA_BYTES, MAX_RECEIPT_EVENT_TOPICS, SettlementReference,
    VerifiedChainProofBundle,
};
use crate::port::{
    ChainProofVerificationOutcome, EstimateFeeAndResourcesParams, EstimateFeeAndResourcesPayload,
    ReceiptEventFilterQuery, RecoverArchiveEnvelopeParams, RecoverArchiveEnvelopePayload,
    ResourceEstimationTarget, StateProofSlotQuery, VerifyStateAndEventProofsParams,
    VerifyStateAndEventProofsPayload,
};

use super::checks_common::{
    CallErrorContext, ensure_contract_admitted, is_all_zero, receipt_refusal,
    validate_settlement_reference_for_stage,
};
use super::interface::{ChainCallOutput, ChainRegisteredEndpoint, InternalCheckResult};

pub(super) struct ProofsInput {
    pub(super) reference: SettlementReference,
    pub(super) state_slot_queries: Vec<StateProofSlotQuery>,
    pub(super) event_log_queries: Vec<ReceiptEventFilterQuery>,
    pub(super) supplied_proof_bundle: Option<VerifiedChainProofBundle>,
}

pub(super) struct ArchiveInput {
    pub(super) minimum_reference: Option<SettlementReference>,
    pub(super) lookup_key: ArchiveEnvelopeLookupKey,
}

pub(super) struct EstimateInput<'a> {
    pub(super) input_form: ResourceEstimationInputForm,
    pub(super) is_priced_settlement: bool,
    pub(super) reference: SettlementReference,
    pub(super) target: ResourceEstimationTarget<'a>,
}

fn verify_pq_proof_bundle_bounds(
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

pub(super) async fn exec_verify_state_and_event_proofs(
    ctx: CallErrorContext,
    endpoint: &ChainRegisteredEndpoint,
    plan_params: ChainStagePlanParams,
    output_forms: VerifyStateAndEventProofsOutputForms,
    input: ProofsInput,
) -> InternalCheckResult<ChainCallOutput> {
    let in_slot = ChainReceiptSlot::Input(ChainInputSlot::StateAndEventProofQuery);
    let out_slot = ChainReceiptSlot::Output(ChainOutputSlot::VerifiedStateAndEventProofs);

    for q in &input.state_slot_queries {
        ensure_contract_admitted(ctx, endpoint, &q.account_principal, in_slot)?;
    }
    for q in &input.event_log_queries {
        ensure_contract_admitted(ctx, endpoint, &q.emitting_contract, in_slot)?;
    }

    if !validate_settlement_reference_for_stage(&input.reference, endpoint, &plan_params) {
        return Err(receipt_refusal(ctx, in_slot));
    }
    let is_base = endpoint.chain_identifier() == ChainIdentifier::Base;
    if is_base && (!input.state_slot_queries.is_empty() || input.supplied_proof_bundle.is_some()) {
        return Err(receipt_refusal(ctx, in_slot));
    }
    let query_total = input
        .state_slot_queries
        .len()
        .checked_add(input.event_log_queries.len())
        .ok_or_else(|| receipt_refusal(ctx, in_slot))?;
    if (query_total == 0 && input.supplied_proof_bundle.is_none())
        || query_total > MAX_AUTHORIZATION_BATCH_PAGE_ITEMS
    {
        return Err(receipt_refusal(ctx, in_slot));
    }
    for q in &input.state_slot_queries {
        q.account_principal
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: q.account_principal.form_descriptor(),
            })
            .map_err(|_| receipt_refusal(ctx, in_slot))?;
    }
    for q in &input.event_log_queries {
        q.emitting_contract
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: q.emitting_contract.form_descriptor(),
            })
            .map_err(|_| receipt_refusal(ctx, in_slot))?;
        if !(1..=MAX_RECEIPT_EVENT_TOPICS).contains(&q.topic_filters.len()) {
            return Err(receipt_refusal(ctx, in_slot));
        }
        if let Some(primary) = q.topic_filters.first()
            && is_all_zero(primary)
        {
            return Err(receipt_refusal(ctx, in_slot));
        }
        if is_base
            && q.topic_filters
                .iter()
                .any(|topic| !is_all_zero(&topic[32..BYTES64_IDENTIFIER_BYTES]))
        {
            return Err(receipt_refusal(ctx, in_slot));
        }
    }
    if let Some(ref bundle) = input.supplied_proof_bundle
        && !verify_pq_proof_bundle_bounds(bundle, &input.reference)
    {
        return Err(receipt_refusal(ctx, in_slot));
    }

    let expected_ref = input.reference;
    let output = endpoint
        .port
        .verify_state_and_event_proofs(
            VerifyStateAndEventProofsParams { plan_params },
            VerifyStateAndEventProofsPayload {
                observation_context: ctx.observation_context,
                reference: input.reference,
                state_slot_queries: input.state_slot_queries,
                event_log_queries: input.event_log_queries,
                supplied_proof_bundle: input.supplied_proof_bundle,
            },
        )
        .await
        .map_err(Box::new)?;

    if output.verification.chain_identifier() != endpoint.chain_identifier()
        || output.verification.settlement_reference() != expected_ref
    {
        return Err(receipt_refusal(ctx, out_slot));
    }
    match (&output.verification, endpoint.chain_identifier()) {
        (ChainProofVerificationOutcome::BaseReceiptEvents { .. }, ChainIdentifier::Base) => {}
        (ChainProofVerificationOutcome::ChainPqBundle(bundle), ChainIdentifier::ChainPq) => {
            if !verify_pq_proof_bundle_bounds(bundle, &expected_ref)
                || (output_forms.includes_ct_jmt_state_proofs && bundle.state_proofs().is_empty())
                || (output_forms.includes_receipt_event_proofs && bundle.event_proofs().is_empty())
            {
                return Err(receipt_refusal(ctx, out_slot));
            }
        }
        (ChainProofVerificationOutcome::BaseReceiptEvents { .. }, ChainIdentifier::ChainPq)
        | (ChainProofVerificationOutcome::ChainPqBundle(_), ChainIdentifier::Base) => {
            return Err(receipt_refusal(ctx, out_slot));
        }
    }
    Ok(ChainCallOutput::VerifyStateAndEventProofs(output))
}

pub(super) async fn exec_recover_archive_envelope(
    ctx: CallErrorContext,
    endpoint: &ChainRegisteredEndpoint,
    plan_params: ChainStagePlanParams,
    output_forms: RecoverArchiveEnvelopeOutputForms,
    input: ArchiveInput,
) -> InternalCheckResult<ChainCallOutput> {
    let in_slot = ChainReceiptSlot::Input(ChainInputSlot::ArchiveEnvelopeQuery);
    let out_slot = ChainReceiptSlot::Output(ChainOutputSlot::RecoveredEnvelopeRecord);

    ensure_contract_admitted(
        ctx,
        endpoint,
        input.lookup_key.entitlement_contract(),
        in_slot,
    )?;
    if input.lookup_key.chain_identifier() != endpoint.chain_identifier() {
        return Err(receipt_refusal(ctx, in_slot));
    }
    if let Some(ref min_ref) = input.minimum_reference
        && !validate_settlement_reference_for_stage(min_ref, endpoint, &plan_params)
    {
        return Err(receipt_refusal(ctx, in_slot));
    }
    input
        .lookup_key
        .entitlement_contract()
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: input.lookup_key.entitlement_contract().form_descriptor(),
        })
        .map_err(|_| receipt_refusal(ctx, in_slot))?;
    input
        .lookup_key
        .entitlement_id()
        .decode_receipt(EntitlementIdReceiptParams {
            accepted_form: input.lookup_key.entitlement_id().form_descriptor(),
        })
        .map_err(|_| receipt_refusal(ctx, in_slot))?;
    input
        .lookup_key
        .interval_index()
        .decode_receipt(IntervalIndexReceiptParams {
            accepted_form: input.lookup_key.interval_index().form_descriptor(),
        })
        .map_err(|_| receipt_refusal(ctx, in_slot))?;

    let expected_key = input.lookup_key.clone();
    let min_ref_check = input.minimum_reference;

    let output = endpoint
        .port
        .recover_archive_envelope(
            RecoverArchiveEnvelopeParams {
                plan_params: plan_params.clone(),
            },
            RecoverArchiveEnvelopePayload {
                observation_context: ctx.observation_context,
                minimum_reference: input.minimum_reference,
                lookup_key: input.lookup_key,
            },
        )
        .await
        .map_err(Box::new)?;

    let rec = &output.recovered_envelope;
    if rec.lookup_key() != &expected_key
        || !validate_settlement_reference_for_stage(
            rec.settlement_reference(),
            endpoint,
            &plan_params,
        )
        || min_ref_check
            .as_ref()
            .is_some_and(|min| rec.settlement_reference().block_height() < min.block_height())
        || rec.source_kind() != output_forms.source_kind
        || rec.envelope_member() != output_forms.envelope_member
        || is_all_zero(rec.recorded_envelope_digest())
    {
        return Err(receipt_refusal(ctx, out_slot));
    }
    match (
        endpoint.chain_identifier(),
        rec.tx_envelope_inclusion_proof_bytes(),
    ) {
        (ChainIdentifier::Base, None) => {}
        (ChainIdentifier::ChainPq, Some(proof_bytes))
            if !proof_bytes.is_empty()
                && proof_bytes.len() <= MAX_CT_PROOF_PACKET_BYTES
                && proof_bytes.len() < CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES => {}
        (ChainIdentifier::Base, Some(_)) | (ChainIdentifier::ChainPq, None | Some(_)) => {
            return Err(receipt_refusal(ctx, out_slot));
        }
    }
    rec.recovered_envelope()
        .decode_receipt(EnvelopeProductReceiptParams {
            accepted_form: output_forms.envelope_form,
        })
        .map_err(|_| receipt_refusal(ctx, out_slot))?;
    Ok(ChainCallOutput::RecoverArchiveEnvelope(output))
}

fn principal_from_evm_bytes(bytes: [u8; 20]) -> Option<PrincipalId> {
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes }),
    })
    .ok()
}

fn principal_from_pq_bytes(bytes: [u8; BYTES64_IDENTIFIER_BYTES]) -> Option<PrincipalId> {
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
        view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView { bytes }),
    })
    .ok()
}

pub(super) async fn exec_estimate_fee_and_resources<'a>(
    ctx: CallErrorContext,
    endpoint: &ChainRegisteredEndpoint,
    plan_params: ChainStagePlanParams,
    input_forms: EstimateFeeAndResourcesInputForms,
    output_forms: EstimateFeeAndResourcesOutputForms,
    input: EstimateInput<'a>,
) -> InternalCheckResult<ChainCallOutput> {
    let in_slot = ChainReceiptSlot::Input(ChainInputSlot::ResourceEstimationTarget);
    let out_slot = ChainReceiptSlot::Output(ChainOutputSlot::ResourceAndSponsorshipEstimate);

    if !validate_settlement_reference_for_stage(&input.reference, endpoint, &plan_params)
        || input.is_priced_settlement != plan_params.is_priced_deployment()
        || (input.is_priced_settlement && input_forms.includes_sponsorship_evaluation)
    {
        return Err(receipt_refusal(ctx, in_slot));
    }

    let expected_caip2 = endpoint
        .declaration()
        .service_capabilities()
        .caip2_chain_id();
    let expected_chain_id = expected_caip2.chain_id();

    match &input.target {
        ResourceEstimationTarget::UnsignedIntentCall {
            action_kind,
            caip2_chain_id,
            acting_principal,
            target_contract,
            intent_nonce,
            call_payload_bytes,
        } => {
            ensure_contract_admitted(ctx, endpoint, target_contract, in_slot)?;
            if *action_kind != input_forms.action_kind
                || caip2_chain_id != expected_caip2
                || intent_nonce.replay_mode() != ReplayKeyingModeIdentifier::IntentCounter
                || !(MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES)
                    .contains(&call_payload_bytes.len())
            {
                return Err(receipt_refusal(ctx, in_slot));
            }
            acting_principal
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: acting_principal.form_descriptor(),
                })
                .map_err(|_| receipt_refusal(ctx, in_slot))?;
            target_contract
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: target_contract.form_descriptor(),
                })
                .map_err(|_| receipt_refusal(ctx, in_slot))?;
        }
        ResourceEstimationTarget::DeliveryStatementBundle {
            action_kind,
            statement,
            proof,
        } => {
            if *action_kind != input_forms.action_kind {
                return Err(receipt_refusal(ctx, in_slot));
            }
            let stmt_view = statement
                .decode_receipt(DeliveryStatementReceiptParams {
                    accepted_form: statement.form_descriptor(),
                })
                .map_err(|_| receipt_refusal(ctx, in_slot))?;
            ensure_contract_admitted(
                ctx,
                endpoint,
                &stmt_view.common().entitlement_contract,
                in_slot,
            )?;
            if stmt_view.common().chain_id != expected_chain_id {
                return Err(receipt_refusal(ctx, in_slot));
            }
            proof
                .decode_receipt(DeliveryProofReceiptParams {
                    accepted_form: proof.form_descriptor(),
                    expected_statement: Some(statement),
                })
                .map_err(|_| receipt_refusal(ctx, in_slot))?;
        }
        ResourceEstimationTarget::SignedIntentBorrow { signed_intent } => {
            let decoded = signed_intent
                .decode_receipt(SignedIntentReceiptParams {
                    accepted_form: signed_intent.form_descriptor(),
                })
                .map_err(|_| receipt_refusal(ctx, in_slot))?;
            let (chain_id, action_kind, contract_opt) = match decoded {
                SignedIntentView::EvmEip712(v) => (
                    v.chain_id,
                    v.action_kind,
                    principal_from_evm_bytes(v.target_contract),
                ),
                SignedIntentView::PqNativeMlDsa87(v) => (
                    v.chain_id,
                    v.action_kind,
                    principal_from_pq_bytes(v.target_contract),
                ),
            };
            let target_contract = contract_opt.ok_or_else(|| receipt_refusal(ctx, in_slot))?;
            ensure_contract_admitted(ctx, endpoint, &target_contract, in_slot)?;
            if chain_id != expected_chain_id || action_kind != input_forms.action_kind {
                return Err(receipt_refusal(ctx, in_slot));
            }
        }
        ResourceEstimationTarget::ClaimVoucherBorrow { claim_voucher } => {
            let decoded = claim_voucher
                .decode_receipt(ClaimVoucherReceiptParams {
                    accepted_form: claim_voucher.form_descriptor(),
                })
                .map_err(|_| receipt_refusal(ctx, in_slot))?;
            let (chain_id, contract_opt) = match decoded {
                ClaimVoucherView::BaseDualSigned(v) => {
                    (v.chain_id, principal_from_evm_bytes(v.registry_contract))
                }
                ClaimVoucherView::PqPureMlDsa87(v) => {
                    (v.chain_id, principal_from_pq_bytes(v.registry_contract))
                }
            };
            let registry_contract = contract_opt.ok_or_else(|| receipt_refusal(ctx, in_slot))?;
            ensure_contract_admitted(ctx, endpoint, &registry_contract, in_slot)?;
            if chain_id != expected_chain_id {
                return Err(receipt_refusal(ctx, in_slot));
            }
        }
    }

    let expected_ref = input.reference;
    let is_priced = input.is_priced_settlement;

    let output = endpoint
        .port
        .estimate_fee_and_resources(
            EstimateFeeAndResourcesParams {
                plan_params,
                input_form: input.input_form,
                is_priced_settlement: is_priced,
            },
            EstimateFeeAndResourcesPayload {
                observation_context: ctx.observation_context,
                reference: input.reference,
                target: input.target,
            },
        )
        .await
        .map_err(Box::new)?;

    let est = &output.resource_estimate;
    let metering_matches = match (est.metering(), endpoint.chain_identifier()) {
        (ChainMeteringEstimate::BaseEvm(_), ChainIdentifier::Base) => {
            est.pq_utility_precompile_posture().is_none()
                && est.pq_stark_verifier_posture().is_none()
        }
        (ChainMeteringEstimate::ChainPqVector(_), ChainIdentifier::ChainPq) => {
            est.pq_utility_precompile_posture().is_some()
                && est.pq_stark_verifier_posture().is_some()
        }
        (ChainMeteringEstimate::BaseEvm(_), ChainIdentifier::ChainPq)
        | (ChainMeteringEstimate::ChainPqVector(_), ChainIdentifier::Base) => false,
    };
    let sponsorship_present = est.sponsorship_evaluation().is_some();
    if est.settlement_reference() != &expected_ref
        || !metering_matches
        || sponsorship_present != output_forms.includes_sponsorship_evaluation
        || (is_priced && sponsorship_present)
    {
        return Err(receipt_refusal(ctx, out_slot));
    }
    Ok(ChainCallOutput::EstimateFeeAndResources(output))
}
