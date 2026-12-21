//! Synchronous read-only execution helpers for `read_entitlement_transitions_and_locks`, `read_grant_requests_batch`, and `read_account_and_envelope_keys` on [`super::ChainPortSubstitute`].

use protocol_products::deployment_identity::{
    CompatibilitySuiteIdReceiptParams, EntitlementIdReceiptParams, IntervalIndexReceiptParams,
    PrincipalId, PrincipalIdReceiptParams, SettlementTierIdentifier,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{ChainInputSlot, ChainOperation, ChainStagePlanParams};
use crate::error::{ChainAccessScopeTarget, ChainPreEffectDisposition, ValidChainQuorumRefusal};
use crate::ledger_views::{
    ChainIdentifier, ChainReadObservationContext, MAX_GRANT_REQUEST_BATCH_PAGE_ITEMS,
    SettlementReference,
};
use crate::port::{
    ReadAccountAndEnvelopeKeysOutput, ReadAccountAndEnvelopeKeysParams,
    ReadAccountAndEnvelopeKeysPayload, ReadEntitlementTransitionsAndLocksOutput,
    ReadEntitlementTransitionsAndLocksParams, ReadEntitlementTransitionsAndLocksPayload,
    ReadGrantRequestsBatchOutput, ReadGrantRequestsBatchParams, ReadGrantRequestsBatchPayload,
};

use super::interface::{ChainSubstituteMemberError, InternalPortResult};
use super::interface_state::{ChainPortSubstituteMutableState, ChainSubstituteActivePosture};
use super::port_impl::{
    check_post_admission_gates, emit_substitute_event, member_error_chain, receipt_form_chain_err,
    scope_violation_chain_err,
};

pub(super) fn check_contract_scope(
    guard: &ChainPortSubstituteMutableState,
    operation: ChainOperation,
    contract: &PrincipalId,
    fallback_slot: ChainInputSlot,
    observation_context: ChainReadObservationContext,
) -> InternalPortResult<()> {
    let caps = guard.member_declaration.service_capabilities();
    let reg = caps.registry_contract();
    let adapter_reg = caps.adapter_registry_contract();
    if !guard
        .member_declaration
        .access_scope()
        .admits_contract(contract, reg, adapter_reg)
    {
        return Err(scope_violation_chain_err(
            guard,
            operation,
            ChainAccessScopeTarget::DisallowedContract {
                contract: contract.clone(),
                registry_contract: reg.clone(),
                adapter_registry_contract: adapter_reg.clone(),
            },
            fallback_slot,
            observation_context,
        ));
    }
    Ok(())
}

pub(super) fn check_reference_for_stage(
    guard: &ChainPortSubstituteMutableState,
    reference: &SettlementReference,
    plan_params: &ChainStagePlanParams,
) -> bool {
    let expected_chain = guard.member_declaration.identifier();
    let expected_chain_id = guard
        .member_declaration
        .service_capabilities()
        .caip2_chain_id()
        .chain_id();
    reference.chain_identifier() == expected_chain
        && reference.chain_id_number() == expected_chain_id
        && reference.satisfies_minimum_tier(plan_params.minimum_settlement_tier())
        && SettlementTierIdentifier::validate_for_deployment_pricing(
            reference.settlement_tier(),
            plan_params.is_priced_deployment(),
        )
        .is_ok()
}

pub(super) fn align_quorum_refusal_operation(
    refusal: &ValidChainQuorumRefusal,
    operation: ChainOperation,
) -> ValidChainQuorumRefusal {
    match refusal.clone() {
        ValidChainQuorumRefusal::InsufficientAgreement {
            chain_identifier,
            counts,
            ..
        } => ValidChainQuorumRefusal::InsufficientAgreement {
            chain_identifier,
            operation,
            counts,
        },
        ValidChainQuorumRefusal::DivergentState {
            reference,
            agreeing_endpoint_count,
            dissenting_endpoint_count,
            ..
        } => ValidChainQuorumRefusal::DivergentState {
            operation,
            reference,
            agreeing_endpoint_count,
            dissenting_endpoint_count,
        },
        ValidChainQuorumRefusal::InvalidProof { target, .. } => {
            ValidChainQuorumRefusal::InvalidProof { operation, target }
        }
        ValidChainQuorumRefusal::StaleReference { staleness, .. } => {
            ValidChainQuorumRefusal::StaleReference {
                operation,
                staleness,
            }
        }
        ValidChainQuorumRefusal::SupersededByReorg { reorg, .. } => {
            ValidChainQuorumRefusal::SupersededByReorg { operation, reorg }
        }
        ValidChainQuorumRefusal::InsufficientTier { deficit, .. } => {
            ValidChainQuorumRefusal::InsufficientTier { operation, deficit }
        }
    }
}

pub(super) fn exec_read_entitlement_transitions_and_locks(
    guard: &ChainPortSubstituteMutableState,
    params: ReadEntitlementTransitionsAndLocksParams,
    payload: ReadEntitlementTransitionsAndLocksPayload,
) -> InternalPortResult<ReadEntitlementTransitionsAndLocksOutput> {
    let op = ChainOperation::ReadEntitlementTransitionsAndLocks;
    let chain = guard.member_declaration.identifier();
    let slot = ChainInputSlot::EntitlementLookup;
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
        &payload.entitlement_contract,
        slot,
        payload.observation_context,
    )?;
    if !check_reference_for_stage(guard, &payload.reference, &params.plan_params)
        || payload
            .entitlement_contract
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: payload.entitlement_contract.form_descriptor(),
            })
            .is_err()
        || payload
            .entitlement_id
            .decode_receipt(EntitlementIdReceiptParams {
                accepted_form: payload.entitlement_id.form_descriptor(),
            })
            .is_err()
        || payload.target_interval.as_ref().is_some_and(|iv| {
            iv.decode_receipt(IntervalIndexReceiptParams {
                accepted_form: iv.form_descriptor(),
            })
            .is_err()
        })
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
        && let Some(conflict_iv) = &overlay.conflicting_interval_state
        && conflict_iv.entitlement_contract() == &payload.entitlement_contract
        && conflict_iv.entitlement_id() == &payload.entitlement_id
    {
        emit_substitute_event(chain, op, "ok_divergent_overlay");
        return Ok(ReadEntitlementTransitionsAndLocksOutput {
            interval_state: conflict_iv.clone(),
            active_or_latest_lock: None,
            transitions: Vec::new(),
        });
    }

    let found = guard.entitlement_views.iter().find(|entry| {
        entry.interval_state.settlement_reference() == &payload.reference
            && entry.interval_state.entitlement_contract() == &payload.entitlement_contract
            && entry.interval_state.entitlement_id() == &payload.entitlement_id
            && payload
                .target_interval
                .as_ref()
                .is_none_or(|iv| entry.interval_state.active_interval() == iv)
    });
    if let Some(entry) = found {
        emit_substitute_event(chain, op, "ok");
        Ok(ReadEntitlementTransitionsAndLocksOutput {
            interval_state: entry.interval_state.clone(),
            active_or_latest_lock: entry.active_or_latest_lock.clone(),
            transitions: entry.transitions.clone(),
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

pub(super) fn exec_read_grant_requests_batch(
    guard: &ChainPortSubstituteMutableState,
    params: ReadGrantRequestsBatchParams,
    payload: ReadGrantRequestsBatchPayload,
) -> InternalPortResult<ReadGrantRequestsBatchOutput> {
    let op = ChainOperation::ReadGrantRequestsBatch;
    let chain = guard.member_declaration.identifier();
    let slot = ChainInputSlot::GrantRequestFilter;
    check_post_admission_gates(
        guard,
        op,
        &params.plan_params,
        slot,
        payload.observation_context,
    )?;
    if !check_reference_for_stage(guard, &payload.reference, &params.plan_params)
        || (chain == ChainIdentifier::ChainPq
            && payload.asset_root.scheme_id() != CommitmentSchemeId::CtMerkle512_4kV1)
        || !(1..=MAX_GRANT_REQUEST_BATCH_PAGE_ITEMS).contains(&usize::from(payload.max_page_items))
        || payload.requester_filter.as_ref().is_some_and(|req| {
            req.decode_receipt(PrincipalIdReceiptParams {
                accepted_form: req.form_descriptor(),
            })
            .is_err()
        })
    {
        return Err(receipt_form_chain_err(
            chain,
            op,
            slot,
            payload.observation_context,
        ));
    }

    let found = guard.grant_request_pages.iter().find(|entry| {
        entry.page_view.settlement_reference() == &payload.reference
            && entry.asset_root == payload.asset_root
            && entry.include_closed_requests == params.include_closed_requests
            && entry.requester_filter == payload.requester_filter
            && entry.page_offset == payload.page_offset
            && entry.max_page_items == payload.max_page_items
    });
    if let Some(entry) = found {
        emit_substitute_event(chain, op, "ok");
        Ok(ReadGrantRequestsBatchOutput {
            page: entry.page_view.clone(),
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

pub(super) fn exec_read_account_and_envelope_keys(
    guard: &ChainPortSubstituteMutableState,
    params: ReadAccountAndEnvelopeKeysParams,
    payload: ReadAccountAndEnvelopeKeysPayload,
) -> InternalPortResult<ReadAccountAndEnvelopeKeysOutput> {
    let op = ChainOperation::ReadAccountAndEnvelopeKeys;
    let chain = guard.member_declaration.identifier();
    let slot = ChainInputSlot::AccountPrincipalQuery;
    check_post_admission_gates(
        guard,
        op,
        &params.plan_params,
        slot,
        payload.observation_context,
    )?;
    if !check_reference_for_stage(guard, &payload.reference, &params.plan_params)
        || payload
            .account_principal
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: payload.account_principal.form_descriptor(),
            })
            .is_err()
        || params.suite_filter.as_ref().is_some_and(|s| {
            s.decode_receipt(CompatibilitySuiteIdReceiptParams {
                accepted_form: s.form_descriptor(),
            })
            .is_err()
        })
    {
        return Err(receipt_form_chain_err(
            chain,
            op,
            slot,
            payload.observation_context,
        ));
    }

    if let Some(acct) = guard.accounts_by_principal.get(&payload.account_principal) {
        emit_substitute_event(chain, op, "ok");
        Ok(ReadAccountAndEnvelopeKeysOutput {
            account_state: acct.clone(),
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
