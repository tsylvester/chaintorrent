//! Synchronous read-only execution helpers for `evaluate_authorization`, `evaluate_authorization_batch`, `read_deployment_and_locators`, and `read_asset_supply_and_parameter_sets` on [`super::ChainPortSubstitute`].

use protocol_products::deployment_identity::{
    DeploymentIdReceiptParams, EntitlementIdReceiptParams, IntervalIndexReceiptParams,
    PrincipalIdReceiptParams,
};
use protocol_products::key_commitment::HandshakeKeyCommitmentReceiptParams;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, DecodeMerkleRootParams, MerkleRootView,
};

use crate::declaration::{
    ChainInputSlot, ChainOperation, MAX_ALIAS_NAMESPACE_BYTES, MIN_ALIAS_NAMESPACE_BYTES,
};
use crate::error::{ChainAccessScopeTarget, ChainPreEffectDisposition};
use crate::ledger_views::{
    AttemptContext, AuthorizationDenialReason, AuthorizationEvaluationOutcome,
    AuthorizationItemEvaluation, ChainIdentifier, DeclaredFreshnessWindowSecondsOverrides,
    DeniedAuthorizationAttemptParams, MAX_ALIAS_OPAQUE_KEY_BYTES,
    MAX_AUTHORIZATION_BATCH_PAGE_ITEMS, SettlementReference,
    ValidatedAuthorizationItemEvaluationParams, ValidatedAuthorizationOutcome,
    build_declared_freshness_window_seconds,
};
use crate::port::{
    AssetLedgerQueryTarget, EvaluateAuthorizationBatchOutput, EvaluateAuthorizationBatchParams,
    EvaluateAuthorizationBatchPayload, EvaluateAuthorizationOutput, EvaluateAuthorizationParams,
    EvaluateAuthorizationPayload, ReadAssetSupplyAndParameterSetsOutput,
    ReadAssetSupplyAndParameterSetsParams, ReadAssetSupplyAndParameterSetsPayload,
    ReadDeploymentAndLocatorsOutput, ReadDeploymentAndLocatorsParams,
    ReadDeploymentAndLocatorsPayload,
};

use super::interface::{
    ChainSubstituteMemberError, ChainSubstituteTransferStage, InternalPortResult,
};
use super::interface_state::{
    ChainPortSubstituteMutableState, ChainSubstituteActivePosture, ChainSubstituteAliasKey,
};
use super::mock::DEFAULT_TAU_SOFT_SECONDS;
use super::port_impl::{
    check_post_admission_gates, emit_substitute_event, member_error_chain, receipt_form_chain_err,
    scope_violation_chain_err,
};
use super::port_impl_extended::{check_contract_scope, check_reference_for_stage};

fn validate_attempt_wrappers(attempt: &AttemptContext) -> bool {
    attempt
        .deployment_id()
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: attempt.deployment_id().form_descriptor(),
        })
        .is_ok()
        && attempt
            .entitlement_contract()
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: attempt.entitlement_contract().form_descriptor(),
            })
            .is_ok()
        && attempt
            .holder_principal()
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: attempt.holder_principal().form_descriptor(),
            })
            .is_ok()
        && attempt
            .entitlement_id()
            .decode_receipt(EntitlementIdReceiptParams {
                accepted_form: attempt.entitlement_id().form_descriptor(),
            })
            .is_ok()
        && attempt
            .credential_interval()
            .decode_receipt(IntervalIndexReceiptParams {
                accepted_form: attempt.credential_interval().form_descriptor(),
            })
            .is_ok()
        && attempt
            .bound_handshake_key()
            .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                accepted_form: attempt.bound_handshake_key().form_descriptor(),
            })
            .is_ok()
}

fn is_device_key_revoked(
    guard: &ChainPortSubstituteMutableState,
    attempt: &AttemptContext,
) -> bool {
    guard
        .accounts_by_principal
        .get(attempt.holder_principal())
        .is_some_and(|acct| {
            acct.device_signers().iter().any(|signer| {
                signer.handshake_key_commitment() == attempt.bound_handshake_key()
                    && (!signer.is_currently_active() || signer.revoked_at_unix_seconds().is_some())
            })
        })
}

fn resolve_authorization_item(
    guard: &ChainPortSubstituteMutableState,
    reference: SettlementReference,
    attempt: &AttemptContext,
) -> Option<AuthorizationItemEvaluation> {
    if let ChainSubstituteActivePosture::DivergentOverlay(overlay) = &guard.active_posture
        && overlay.target_reference == reference
        && let Some(conflict) = &overlay.conflicting_evaluation
        && conflict.attempt_context() == attempt
    {
        return Some(conflict.clone());
    }
    if is_device_key_revoked(guard, attempt) {
        if let Some(seeded_revoked) = guard.authorization_evaluations.iter().find(|ev| {
            ev.attempt_context() == attempt
                && matches!(
                    ev.outcome(),
                    AuthorizationEvaluationOutcome::Denied {
                        reason: AuthorizationDenialReason::HandshakeKeyNotAdmitted,
                        ..
                    }
                )
        }) {
            return Some(seeded_revoked.clone());
        }
        return Some(AuthorizationItemEvaluation::from_validated(
            ValidatedAuthorizationItemEvaluationParams {
                declared_tau_soft_seconds: build_declared_freshness_window_seconds(
                    DeclaredFreshnessWindowSecondsOverrides {
                        seconds: Some(DEFAULT_TAU_SOFT_SECONDS),
                    },
                ),
                outcome: ValidatedAuthorizationOutcome::Denied(DeniedAuthorizationAttemptParams {
                    attempt_context: attempt.clone(),
                    valid_until_unix_seconds: None,
                    reason: AuthorizationDenialReason::HandshakeKeyNotAdmitted,
                    active_interval: None,
                }),
            },
        ));
    }
    if let Some(lifecycle) = guard.entitlement_lifecycles.iter().find(|r| {
        r.entitlement_contract == *attempt.entitlement_contract()
            && r.entitlement_id == *attempt.entitlement_id()
    }) {
        match lifecycle.stage {
            ChainSubstituteTransferStage::ActiveHolderAuthorized
            | ChainSubstituteTransferStage::RolledBackByPreHardReorg => {
                if lifecycle.active_evaluation.attempt_context() == attempt {
                    return Some(lifecycle.active_evaluation.clone());
                }
            }
            ChainSubstituteTransferStage::ObservedPreHardStop => {
                if !reference.has_reached_hard_destruction_tier()
                    && lifecycle.active_evaluation.attempt_context() == attempt
                {
                    return Some(lifecycle.active_evaluation.clone());
                }
            }
            ChainSubstituteTransferStage::FinalizedAtHardDestroy => {
                if reference.has_reached_hard_destruction_tier()
                    && lifecycle.active_evaluation.attempt_context() == attempt
                {
                    return Some(lifecycle.active_evaluation.clone());
                }
            }
        }
    }
    guard
        .authorization_evaluations
        .iter()
        .find(|ev| ev.attempt_context() == attempt)
        .cloned()
}

pub(super) fn exec_evaluate_authorization(
    guard: &ChainPortSubstituteMutableState,
    params: EvaluateAuthorizationParams,
    payload: EvaluateAuthorizationPayload,
) -> InternalPortResult<EvaluateAuthorizationOutput> {
    let op = ChainOperation::EvaluateAuthorization;
    let chain = guard.member_declaration.identifier();
    let slot = ChainInputSlot::SingleAttemptContext;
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
        payload.attempt_context.entitlement_contract(),
        slot,
        payload.observation_context,
    )?;
    if !check_reference_for_stage(guard, &payload.reference, &params.plan_params)
        || payload.attempt_context.settlement_reference() != &payload.reference
        || !validate_attempt_wrappers(&payload.attempt_context)
    {
        return Err(receipt_form_chain_err(
            chain,
            op,
            slot,
            payload.observation_context,
        ));
    }
    match resolve_authorization_item(guard, payload.reference, &payload.attempt_context) {
        Some(evaluation) => {
            emit_substitute_event(chain, op, "ok");
            Ok(EvaluateAuthorizationOutput { evaluation })
        }
        None => Err(member_error_chain(
            ChainPreEffectDisposition::ValueRefusal,
            chain,
            op,
            ChainSubstituteMemberError::UnseededLedgerResource {
                chain,
                operation: op,
            },
            payload.observation_context,
        )),
    }
}

pub(super) fn exec_evaluate_authorization_batch(
    guard: &ChainPortSubstituteMutableState,
    params: EvaluateAuthorizationBatchParams,
    payload: EvaluateAuthorizationBatchPayload,
) -> InternalPortResult<EvaluateAuthorizationBatchOutput> {
    let op = ChainOperation::EvaluateAuthorizationBatch;
    let chain = guard.member_declaration.identifier();
    let slot = ChainInputSlot::AttemptContextBatch;
    check_post_admission_gates(
        guard,
        op,
        &params.plan_params,
        slot,
        payload.observation_context,
    )?;
    let req = &payload.batch_request;
    let max_items = usize::from(req.max_page_items());
    if !check_reference_for_stage(guard, req.settlement_reference(), &params.plan_params)
        || !(1..=MAX_AUTHORIZATION_BATCH_PAGE_ITEMS).contains(&max_items)
        || req.contexts().is_empty()
        || req.contexts().len() > MAX_AUTHORIZATION_BATCH_PAGE_ITEMS
    {
        return Err(receipt_form_chain_err(
            chain,
            op,
            slot,
            payload.observation_context,
        ));
    }
    for ctx in req.contexts() {
        check_contract_scope(
            guard,
            op,
            ctx.entitlement_contract(),
            slot,
            payload.observation_context,
        )?;
        if !validate_attempt_wrappers(ctx) {
            return Err(receipt_form_chain_err(
                chain,
                op,
                slot,
                payload.observation_context,
            ));
        }
    }
    if let ChainSubstituteActivePosture::DivergentOverlay(overlay) = &guard.active_posture
        && &overlay.target_reference == req.settlement_reference()
        && let Some(conflict_page) = &overlay.conflicting_batch_page
    {
        emit_substitute_event(chain, op, "ok_divergent_overlay");
        return Ok(EvaluateAuthorizationBatchOutput {
            page: conflict_page.clone(),
        });
    }
    if let Some(entry) = guard
        .authorization_batch_pages
        .iter()
        .find(|e| &e.batch_request == req)
    {
        emit_substitute_event(chain, op, "ok");
        Ok(EvaluateAuthorizationBatchOutput {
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

pub(super) fn exec_read_deployment_and_locators(
    guard: &ChainPortSubstituteMutableState,
    params: ReadDeploymentAndLocatorsParams,
    payload: ReadDeploymentAndLocatorsPayload,
) -> InternalPortResult<ReadDeploymentAndLocatorsOutput> {
    let op = ChainOperation::ReadDeploymentAndLocators;
    let chain = guard.member_declaration.identifier();
    let slot = ChainInputSlot::DeploymentLookup;
    check_post_admission_gates(
        guard,
        op,
        &params.plan_params,
        slot,
        payload.observation_context,
    )?;
    if !check_reference_for_stage(guard, &payload.reference, &params.plan_params)
        || payload
            .deployment_id
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: payload.deployment_id.form_descriptor(),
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
    if let Some(dep) = guard.deployments.iter().find(|d| {
        d.settlement_reference() == &payload.reference
            && d.deployment_id() == &payload.deployment_id
    }) {
        emit_substitute_event(chain, op, "ok");
        Ok(ReadDeploymentAndLocatorsOutput {
            deployment: dep.clone(),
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

pub(super) fn exec_read_asset_supply_and_parameter_sets(
    guard: &ChainPortSubstituteMutableState,
    params: ReadAssetSupplyAndParameterSetsParams,
    payload: ReadAssetSupplyAndParameterSetsPayload,
) -> InternalPortResult<ReadAssetSupplyAndParameterSetsOutput> {
    let op = ChainOperation::ReadAssetSupplyAndParameterSets;
    let chain = guard.member_declaration.identifier();
    let slot = match &payload.query {
        AssetLedgerQueryTarget::AssetRoot { .. } => ChainInputSlot::AssetRootQuery,
        AssetLedgerQueryTarget::AliasKey { .. } => ChainInputSlot::AliasLookupQuery,
    };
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
    let root = match payload.query {
        AssetLedgerQueryTarget::AssetRoot {
            asset_root,
            root_product,
        } => {
            if chain == ChainIdentifier::ChainPq
                && asset_root.scheme_id() != CommitmentSchemeId::CtMerkle512_4kV1
            {
                return Err(receipt_form_chain_err(
                    chain,
                    op,
                    slot,
                    payload.observation_context,
                ));
            }
            if let Some(prod) = root_product {
                let decoded = prod
                    .decode_receipt(DecodeMerkleRootParams {
                        accepted_form: prod.form(),
                    })
                    .map_err(|_| {
                        receipt_form_chain_err(chain, op, slot, payload.observation_context)
                    })?;
                let decoded_root = match decoded.view {
                    MerkleRootView::PlaintextPublic { root }
                    | MerkleRootView::PlaintextKeyed { root, .. }
                    | MerkleRootView::Ciphertext { root, .. }
                    | MerkleRootView::Sidecar { root, .. }
                    | MerkleRootView::ClaimSet { root } => Some(root),
                    MerkleRootView::PlaintextAbsent => None,
                };
                if decoded_root != Some(asset_root) {
                    return Err(receipt_form_chain_err(
                        chain,
                        op,
                        slot,
                        payload.observation_context,
                    ));
                }
            }
            asset_root
        }
        AssetLedgerQueryTarget::AliasKey {
            namespace,
            opaque_version_key,
        } => {
            if !(MIN_ALIAS_NAMESPACE_BYTES..=MAX_ALIAS_NAMESPACE_BYTES).contains(&namespace.len())
                || !namespace.bytes().all(|b| b.is_ascii_graphic())
                || !(1..=MAX_ALIAS_OPAQUE_KEY_BYTES).contains(&opaque_version_key.len())
            {
                return Err(receipt_form_chain_err(
                    chain,
                    op,
                    slot,
                    payload.observation_context,
                ));
            }
            if !guard
                .member_declaration
                .access_scope()
                .admits_namespace(&namespace)
            {
                return Err(scope_violation_chain_err(
                    guard,
                    op,
                    ChainAccessScopeTarget::DisallowedNamespace(namespace),
                    slot,
                    payload.observation_context,
                ));
            }
            let key = ChainSubstituteAliasKey {
                namespace,
                opaque_version_key,
            };
            let Some(&target_root) = guard.aliases_to_root.get(&key) else {
                return Err(member_error_chain(
                    ChainPreEffectDisposition::ValueRefusal,
                    chain,
                    op,
                    ChainSubstituteMemberError::UnseededLedgerResource {
                        chain,
                        operation: op,
                    },
                    payload.observation_context,
                ));
            };
            target_root
        }
    };
    if let Some(entry) = guard.assets_by_root.get(&root) {
        emit_substitute_event(chain, op, "ok");
        Ok(ReadAssetSupplyAndParameterSetsOutput {
            asset_state: entry.asset_state.clone(),
            registered_deployments: entry.registered_deployments.clone(),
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
