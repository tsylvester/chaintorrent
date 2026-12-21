//! Pre-dispatch and post-dispatch conformance verification and `IChainPort` invocation for `ReadEntitlementTransitionsAndLocks`, `ReadGrantRequestsBatch`, and `ReadAccountAndEnvelopeKeys`.

use protocol_products::deployment_identity::{
    CompatibilitySuiteId, CompatibilitySuiteIdReceiptParams, EntitlementId,
    EntitlementIdReceiptParams, IntervalIndex, IntervalIndexReceiptParams,
    PaymentAssetIdReceiptParams, PrincipalId, PrincipalIdReceiptParams,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyProductReceiptParams, PopStatementFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, DidDocumentAnchorReceiptParams,
    HandshakeKeyCommitmentReceiptParams, PqKeyCommitmentReceiptParams, ReplayKeyingModeIdentifier,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleRoot};

use crate::declaration::{
    ChainInputSlot, ChainOutputSlot, ChainStagePlanParams, ReadAccountAndEnvelopeKeysOutputForms,
    ReadEntitlementTransitionsAndLocksOutputForms, ReadGrantRequestsBatchInputForms,
    ReadGrantRequestsBatchOutputForms,
};
use crate::error::ChainReceiptSlot;
use crate::ledger_views::{
    ChainIdentifier, GrantRequestStatus, MAX_GRANT_REQUEST_BATCH_PAGE_ITEMS, SettlementReference,
};
use crate::port::{
    ReadAccountAndEnvelopeKeysParams, ReadAccountAndEnvelopeKeysPayload,
    ReadEntitlementTransitionsAndLocksParams, ReadEntitlementTransitionsAndLocksPayload,
    ReadGrantRequestsBatchParams, ReadGrantRequestsBatchPayload,
};

use super::checks_common::{
    CallErrorContext, ensure_contract_admitted, is_all_zero, receipt_refusal,
    validate_settlement_reference_for_stage, verify_checked_pagination,
};
use super::interface::{ChainCallOutput, ChainRegisteredEndpoint, InternalCheckResult};

pub(super) struct TransitionsInput {
    pub(super) reference: SettlementReference,
    pub(super) entitlement_contract: PrincipalId,
    pub(super) entitlement_id: EntitlementId,
    pub(super) target_interval: Option<IntervalIndex>,
}

pub(super) struct GrantRequestsInput {
    pub(super) include_closed_requests: bool,
    pub(super) reference: SettlementReference,
    pub(super) asset_root: MerkleRoot,
    pub(super) requester_filter: Option<PrincipalId>,
    pub(super) page_offset: u32,
    pub(super) max_page_items: u16,
}

pub(super) struct AccountKeysInput {
    pub(super) suite_filter: Option<CompatibilitySuiteId>,
    pub(super) reference: SettlementReference,
    pub(super) account_principal: PrincipalId,
}

pub(super) async fn exec_read_entitlement_transitions_and_locks(
    ctx: CallErrorContext,
    endpoint: &ChainRegisteredEndpoint,
    plan_params: ChainStagePlanParams,
    _output_forms: ReadEntitlementTransitionsAndLocksOutputForms,
    input: TransitionsInput,
) -> InternalCheckResult<ChainCallOutput> {
    let in_slot = ChainReceiptSlot::Input(ChainInputSlot::EntitlementLookup);
    let out_slot = ChainReceiptSlot::Output(ChainOutputSlot::EntitlementTransitionsAndLocksRecord);

    ensure_contract_admitted(ctx, endpoint, &input.entitlement_contract, in_slot)?;
    if !validate_settlement_reference_for_stage(&input.reference, endpoint, &plan_params) {
        return Err(receipt_refusal(ctx, in_slot));
    }
    input
        .entitlement_contract
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: input.entitlement_contract.form_descriptor(),
        })
        .map_err(|_| receipt_refusal(ctx, in_slot))?;
    input
        .entitlement_id
        .decode_receipt(EntitlementIdReceiptParams {
            accepted_form: input.entitlement_id.form_descriptor(),
        })
        .map_err(|_| receipt_refusal(ctx, in_slot))?;
    if let Some(ref iv) = input.target_interval {
        iv.decode_receipt(IntervalIndexReceiptParams {
            accepted_form: iv.form_descriptor(),
        })
        .map_err(|_| receipt_refusal(ctx, in_slot))?;
    }

    let expected_ref = input.reference;
    let expected_contract = input.entitlement_contract.clone();
    let expected_id = input.entitlement_id.clone();

    let output = endpoint
        .port
        .read_entitlement_transitions_and_locks(
            ReadEntitlementTransitionsAndLocksParams { plan_params },
            ReadEntitlementTransitionsAndLocksPayload {
                observation_context: ctx.observation_context,
                reference: input.reference,
                entitlement_contract: input.entitlement_contract,
                entitlement_id: input.entitlement_id,
                target_interval: input.target_interval,
            },
        )
        .await
        .map_err(Box::new)?;

    let iv = &output.interval_state;
    if iv.settlement_reference() != &expected_ref
        || iv.entitlement_contract() != &expected_contract
        || iv.entitlement_id() != &expected_id
        || !iv.direct_transfer_and_approval_disabled()
        || is_all_zero(iv.recorded_envelope_digest())
    {
        return Err(receipt_refusal(ctx, out_slot));
    }
    iv.holder_envelope_public_key()
        .decode_receipt(EnvelopePublicKeyProductReceiptParams {
            accepted_form: iv.holder_envelope_public_key().form_descriptor(),
        })
        .map_err(|_| receipt_refusal(ctx, out_slot))?;

    if let Some(ref lock) = output.active_or_latest_lock {
        if lock.settlement_reference() != &expected_ref
            || lock.entitlement_contract() != &expected_contract
            || lock.entitlement_id() != &expected_id
            || lock.bound_asset_root() != iv.bound_asset_root()
        {
            return Err(receipt_refusal(ctx, out_slot));
        }
        lock.payment_asset()
            .decode_receipt(PaymentAssetIdReceiptParams {
                accepted_form: lock.payment_asset().form_descriptor(),
            })
            .map_err(|_| receipt_refusal(ctx, out_slot))?;
    }

    let expected_txid_width = endpoint.chain_identifier().block_and_tx_hash_byte_width();
    let caps = endpoint.declaration().service_capabilities();
    for tx in &output.transitions {
        if tx.settlement_reference() != &expected_ref
            || tx.entitlement_contract() != &expected_contract
            || tx.bound_asset_root() != iv.bound_asset_root()
            || !tx.reentrancy_guard_post_final_state()
            || is_all_zero(tx.recorded_envelope_digest())
            || !caps.admits_verifier_form(tx.verifier_form())
            || tx.verifier_form().statement_version() != tx.statement_version()
            || tx.explicit_intent_nonce().replay_mode() != ReplayKeyingModeIdentifier::IntentCounter
            || tx.unsigned_txid().len() != expected_txid_width
            || is_all_zero(tx.unsigned_txid())
        {
            return Err(receipt_refusal(ctx, out_slot));
        }
    }
    Ok(ChainCallOutput::ReadEntitlementTransitionsAndLocks(output))
}

pub(super) async fn exec_read_grant_requests_batch(
    ctx: CallErrorContext,
    endpoint: &ChainRegisteredEndpoint,
    plan_params: ChainStagePlanParams,
    input_forms: ReadGrantRequestsBatchInputForms,
    output_forms: ReadGrantRequestsBatchOutputForms,
    input: GrantRequestsInput,
) -> InternalCheckResult<ChainCallOutput> {
    let in_slot = ChainReceiptSlot::Input(ChainInputSlot::GrantRequestFilter);
    let out_slot = ChainReceiptSlot::Output(ChainOutputSlot::PaginatedGrantRequests);

    if !validate_settlement_reference_for_stage(&input.reference, endpoint, &plan_params)
        || input_forms.asset_root_form.scheme_id() != Some(input.asset_root.scheme_id())
        || (endpoint.chain_identifier() == ChainIdentifier::ChainPq
            && input.asset_root.scheme_id() != CommitmentSchemeId::CtMerkle512_4kV1)
        || !(1..=MAX_GRANT_REQUEST_BATCH_PAGE_ITEMS).contains(&usize::from(input.max_page_items))
    {
        return Err(receipt_refusal(ctx, in_slot));
    }
    if let Some(ref requester) = input.requester_filter {
        requester
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: requester.form_descriptor(),
            })
            .map_err(|_| receipt_refusal(ctx, in_slot))?;
    }

    let expected_ref = input.reference;
    let expected_asset_root = input.asset_root;
    let expected_filter = input.requester_filter.clone();
    let expected_offset = input.page_offset;
    let expected_max = input.max_page_items;
    let include_closed = input.include_closed_requests;

    let output = endpoint
        .port
        .read_grant_requests_batch(
            ReadGrantRequestsBatchParams {
                plan_params,
                include_closed_requests: include_closed,
            },
            ReadGrantRequestsBatchPayload {
                observation_context: ctx.observation_context,
                reference: input.reference,
                asset_root: input.asset_root,
                requester_filter: input.requester_filter,
                page_offset: input.page_offset,
                max_page_items: input.max_page_items,
            },
        )
        .await
        .map_err(Box::new)?;

    let page = &output.page;
    if page.settlement_reference() != &expected_ref
        || page.page_offset() != expected_offset
        || !verify_checked_pagination(
            page.page_offset(),
            page.requests().len(),
            page.total_matching_requests(),
            page.next_page_offset(),
            expected_max,
        )
    {
        return Err(receipt_refusal(ctx, out_slot));
    }
    if let Some(proof) = page.state_proof()
        && (!output_forms.carries_ct_jmt_state_proof
            || proof.settlement_reference() != &expected_ref
            || endpoint.chain_identifier() != ChainIdentifier::ChainPq)
    {
        return Err(receipt_refusal(ctx, out_slot));
    }
    for req in page.requests() {
        if req.asset_root() != &expected_asset_root
            || expected_filter
                .as_ref()
                .is_some_and(|f| req.requester_principal() != f)
            || (!include_closed && req.status() != GrantRequestStatus::OpenZeroAuthority)
            || req.confers_decryption_authority()
        {
            return Err(receipt_refusal(ctx, out_slot));
        }
        req.requester_principal()
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: output_forms.requester_principal_form,
            })
            .map_err(|_| receipt_refusal(ctx, out_slot))?;
        if let Some(ent_id) = req.fulfilling_entitlement_id() {
            ent_id
                .decode_receipt(EntitlementIdReceiptParams {
                    accepted_form: output_forms.fulfilling_entitlement_form,
                })
                .map_err(|_| receipt_refusal(ctx, out_slot))?;
        }
    }
    Ok(ChainCallOutput::ReadGrantRequestsBatch(output))
}

pub(super) async fn exec_read_account_and_envelope_keys(
    ctx: CallErrorContext,
    endpoint: &ChainRegisteredEndpoint,
    plan_params: ChainStagePlanParams,
    output_forms: ReadAccountAndEnvelopeKeysOutputForms,
    input: AccountKeysInput,
) -> InternalCheckResult<ChainCallOutput> {
    let in_slot = ChainReceiptSlot::Input(ChainInputSlot::AccountPrincipalQuery);
    let out_slot = ChainReceiptSlot::Output(ChainOutputSlot::AccountAndEnvelopeKeysRecord);

    if !validate_settlement_reference_for_stage(&input.reference, endpoint, &plan_params) {
        return Err(receipt_refusal(ctx, in_slot));
    }
    input
        .account_principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: input.account_principal.form_descriptor(),
        })
        .map_err(|_| receipt_refusal(ctx, in_slot))?;
    if let Some(ref suite) = input.suite_filter {
        suite
            .decode_receipt(CompatibilitySuiteIdReceiptParams {
                accepted_form: suite.form_descriptor(),
            })
            .map_err(|_| receipt_refusal(ctx, in_slot))?;
    }

    let expected_ref = input.reference;
    let expected_principal = input.account_principal.clone();
    let expected_suite = input.suite_filter.clone();

    let output = endpoint
        .port
        .read_account_and_envelope_keys(
            ReadAccountAndEnvelopeKeysParams {
                plan_params,
                suite_filter: input.suite_filter,
            },
            ReadAccountAndEnvelopeKeysPayload {
                observation_context: ctx.observation_context,
                reference: input.reference,
                account_principal: input.account_principal,
            },
        )
        .await
        .map_err(Box::new)?;

    let acct = &output.account_state;
    if acct.settlement_reference() != &expected_ref
        || acct.account_principal() != &expected_principal
        || acct.next_intent_nonce().replay_mode() != ReplayKeyingModeIdentifier::IntentCounter
        || acct.did_document_anchor().form_descriptor()
            != DidDocumentAnchorFormDescriptor::OnChainJcsDigest
        || acct.device_signers().is_empty()
    {
        return Err(receipt_refusal(ctx, out_slot));
    }
    acct.primary_handshake_key()
        .decode_receipt(HandshakeKeyCommitmentReceiptParams {
            accepted_form: output_forms.handshake_key_form,
        })
        .map_err(|_| receipt_refusal(ctx, out_slot))?;
    acct.pq_key_commitment()
        .decode_receipt(PqKeyCommitmentReceiptParams {
            accepted_form: output_forms.pq_anchor_form,
        })
        .map_err(|_| receipt_refusal(ctx, out_slot))?;
    acct.did_document_anchor()
        .decode_receipt(DidDocumentAnchorReceiptParams {
            accepted_form: output_forms.did_anchor_form,
        })
        .map_err(|_| receipt_refusal(ctx, out_slot))?;

    let is_pq_chain = endpoint.chain_identifier() == ChainIdentifier::ChainPq;
    let mut has_active_control_signer = false;
    for signer in acct.device_signers() {
        if is_pq_chain && !signer.scheme_id().is_post_quantum_or_hybrid() {
            return Err(receipt_refusal(ctx, out_slot));
        }
        if signer.has_pq_rotation_authority()
            && !signer.scheme_id().has_pq_rotation_and_migration_authority()
        {
            return Err(receipt_refusal(ctx, out_slot));
        }
        if signer.is_currently_active() && signer.has_control_branch_permission() {
            has_active_control_signer = true;
        }
    }
    if !has_active_control_signer {
        return Err(receipt_refusal(ctx, out_slot));
    }

    for rec in acct.registered_envelope_keys() {
        if expected_suite
            .as_ref()
            .is_some_and(|s| rec.compatibility_suite_id() != s)
            || is_all_zero(rec.public_key_digest())
            || rec.verified_pop_form()
                != PopStatementFormDescriptor::from_algebra(rec.envelope_algebra())
        {
            return Err(receipt_refusal(ctx, out_slot));
        }
        rec.public_key()
            .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                accepted_form: rec.public_key().form_descriptor(),
            })
            .map_err(|_| receipt_refusal(ctx, out_slot))?;
    }
    Ok(ChainCallOutput::ReadAccountAndEnvelopeKeys(output))
}
