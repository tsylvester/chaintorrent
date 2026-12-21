//! Pre-dispatch and post-dispatch conformance verification and `IChainPort` invocation for `CurrentSettlementReference`, `InspectReferenceTier`, `EvaluateAuthorization`, `EvaluateAuthorizationBatch`, `ReadDeploymentAndLocators`, and `ReadAssetSupplyAndParameterSets`.

use protocol_products::compatibility_suite::{
    CompatibilityStatementReceiptParams, DeploymentAuthorityPosture,
    DeploymentHashCardReceiptParams,
};
use protocol_products::credential_forms::ParameterSetProductReceiptParams;
use protocol_products::deployment_identity::{
    ContentTermsProductReceiptParams, DeploymentId, DeploymentIdReceiptParams,
    EntitlementIdReceiptParams, IntervalIndexReceiptParams, PrincipalIdReceiptParams,
    SettlementTierIdentifier,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentReceiptParams, PqKeyCommitmentFormDescriptor,
    PqKeyCommitmentReceiptParams, ReplayKeyingModeIdentifier,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, DecodeMerkleRootParams, MerkleRootView,
};
use protocol_products::piece_geometry::DecodePieceGeometryReceiptParams;
use protocol_products::swarm_locators::DecodeSwarmLocatorParams;

use crate::declaration::{
    ChainInputSlot, ChainOutputSlot, ChainStagePlanParams, CurrentSettlementReferenceOutputForms,
    EvaluateAuthorizationBatchOutputForms, EvaluateAuthorizationOutputForms,
    InspectReferenceTierOutputForms, MAX_ALIAS_NAMESPACE_BYTES, MIN_ALIAS_NAMESPACE_BYTES,
    ReadAssetSupplyAndParameterSetsInputForms, ReadAssetSupplyAndParameterSetsOutputForms,
    ReadDeploymentAndLocatorsOutputForms,
};
use crate::error::{ChainAccessScopeTarget, ChainReceiptSlot};
use crate::ledger_views::{
    AttemptContext, AuthorizationEvaluationBatchRequest, AuthorizationEvaluationOutcome,
    AuthorizationItemEvaluation, ChainIdentifier, MAX_ALIAS_OPAQUE_KEY_BYTES,
    MAX_AUTHORIZATION_BATCH_PAGE_ITEMS, ParameterSetLifecycleState, SettlementReference,
};
use crate::port::{
    AssetLedgerQueryTarget, CurrentSettlementReferenceParams, CurrentSettlementReferencePayload,
    EvaluateAuthorizationBatchParams, EvaluateAuthorizationBatchPayload,
    EvaluateAuthorizationParams, EvaluateAuthorizationPayload, InspectReferenceTierParams,
    InspectReferenceTierPayload, ReadAssetSupplyAndParameterSetsParams,
    ReadAssetSupplyAndParameterSetsPayload, ReadDeploymentAndLocatorsParams,
    ReadDeploymentAndLocatorsPayload,
};

use super::checks_common::{
    CallErrorContext, ensure_contract_admitted, ensure_stage_reference, is_all_zero,
    receipt_refusal, scope_violation_or_receipt_refusal, validate_settlement_reference_for_stage,
    verify_checked_pagination,
};
use super::interface::{ChainCallOutput, ChainRegisteredEndpoint, InternalCheckResult};

pub(super) async fn exec_current_settlement_reference(
    ctx: CallErrorContext,
    endpoint: &ChainRegisteredEndpoint,
    plan_params: ChainStagePlanParams,
    output_forms: CurrentSettlementReferenceOutputForms,
    target_tier: SettlementTierIdentifier,
) -> InternalCheckResult<ChainCallOutput> {
    let out_slot = ChainReceiptSlot::Output(ChainOutputSlot::CurrentReference);
    let output = endpoint
        .port
        .current_settlement_reference(
            CurrentSettlementReferenceParams {
                plan_params: plan_params.clone(),
                target_tier,
            },
            CurrentSettlementReferencePayload {
                observation_context: ctx.observation_context,
            },
        )
        .await
        .map_err(Box::new)?;

    if !validate_settlement_reference_for_stage(&output.reference, endpoint, &plan_params)
        || !output.reference.satisfies_minimum_tier(target_tier)
        || !output
            .reference
            .satisfies_minimum_tier(output_forms.settlement_tier)
    {
        return Err(receipt_refusal(ctx, out_slot));
    }
    Ok(ChainCallOutput::CurrentSettlementReference(output))
}

pub(super) async fn exec_inspect_reference_tier(
    ctx: CallErrorContext,
    endpoint: &ChainRegisteredEndpoint,
    plan_params: ChainStagePlanParams,
    output_forms: InspectReferenceTierOutputForms,
    checkpoint: SettlementReference,
    observed_now_unix_seconds: u64,
) -> InternalCheckResult<ChainCallOutput> {
    let in_slot = ChainReceiptSlot::Input(ChainInputSlot::ReferenceCheckpoint);
    let out_slot = ChainReceiptSlot::Output(ChainOutputSlot::InspectedReferenceStatus);

    ensure_stage_reference(ctx, &checkpoint, endpoint, &plan_params, in_slot)?;
    let expected_age = checkpoint
        .age_seconds_at(observed_now_unix_seconds)
        .map_err(|_| receipt_refusal(ctx, in_slot))?;

    let output = endpoint
        .port
        .inspect_reference_tier(
            InspectReferenceTierParams {
                plan_params: plan_params.clone(),
            },
            InspectReferenceTierPayload {
                observation_context: ctx.observation_context,
                checkpoint,
                observed_now_unix_seconds,
            },
        )
        .await
        .map_err(Box::new)?;

    let insp = &output.inspection;
    if insp.read_reference() != &checkpoint
        || insp.is_priced() != output_forms.is_priced_deployment
        || !insp
            .effective_read_tier()
            .satisfies_minimum(output_forms.effective_minimum_tier)
        || insp.observed_at_unix_seconds() != observed_now_unix_seconds
        || insp.reference_age_seconds() != expected_age
    {
        return Err(receipt_refusal(ctx, out_slot));
    }
    if let Some(hard_ref) = insp.hard_destruction_reference()
        && (!validate_settlement_reference_for_stage(hard_ref, endpoint, &plan_params)
            || !hard_ref.has_reached_hard_destruction_tier())
    {
        return Err(receipt_refusal(ctx, out_slot));
    }
    if let Some(replacement) = &output.replacement_reference
        && (replacement == &checkpoint
            || !validate_settlement_reference_for_stage(replacement, endpoint, &plan_params))
    {
        return Err(receipt_refusal(ctx, out_slot));
    }
    Ok(ChainCallOutput::InspectReferenceTier(output))
}

fn validate_attempt_context_input(
    ctx: CallErrorContext,
    endpoint: &ChainRegisteredEndpoint,
    plan_params: &ChainStagePlanParams,
    attempt: &AttemptContext,
    expected_ref: &SettlementReference,
    in_slot: ChainReceiptSlot,
) -> InternalCheckResult<()> {
    ensure_contract_admitted(ctx, endpoint, attempt.entitlement_contract(), in_slot)?;
    let decoded_ok = attempt.settlement_reference() == expected_ref
        && validate_settlement_reference_for_stage(
            attempt.settlement_reference(),
            endpoint,
            plan_params,
        )
        && attempt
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
            .is_ok();
    if !decoded_ok {
        return Err(receipt_refusal(ctx, in_slot));
    }
    Ok(())
}

fn verify_authorization_item_output(
    eval: &AuthorizationItemEvaluation,
    expected_attempt: &AttemptContext,
    plan_params: &ChainStagePlanParams,
) -> bool {
    if eval.attempt_context() != expected_attempt {
        return false;
    }
    match eval.outcome() {
        AuthorizationEvaluationOutcome::Authorized {
            active_interval,
            recorded_envelope_digest,
        } => {
            active_interval == expected_attempt.credential_interval()
                && !is_all_zero(recorded_envelope_digest)
        }
        AuthorizationEvaluationOutcome::PendingSettlement {
            required_minimum_tier,
        } => {
            SettlementTierIdentifier::validate_for_deployment_pricing(
                *required_minimum_tier,
                plan_params.is_priced_deployment(),
            )
            .is_ok()
                && !expected_attempt
                    .settlement_reference()
                    .satisfies_minimum_tier(*required_minimum_tier)
        }
        AuthorizationEvaluationOutcome::Denied { .. } => true,
    }
}

pub(super) async fn exec_evaluate_authorization(
    ctx: CallErrorContext,
    endpoint: &ChainRegisteredEndpoint,
    plan_params: ChainStagePlanParams,
    _output_forms: EvaluateAuthorizationOutputForms,
    reference: SettlementReference,
    attempt_context: AttemptContext,
) -> InternalCheckResult<ChainCallOutput> {
    let in_slot = ChainReceiptSlot::Input(ChainInputSlot::SingleAttemptContext);
    let out_slot = ChainReceiptSlot::Output(ChainOutputSlot::SingleAuthorizationEvaluation);

    ensure_stage_reference(ctx, &reference, endpoint, &plan_params, in_slot)?;
    validate_attempt_context_input(
        ctx,
        endpoint,
        &plan_params,
        &attempt_context,
        &reference,
        in_slot,
    )?;

    let output = endpoint
        .port
        .evaluate_authorization(
            EvaluateAuthorizationParams {
                plan_params: plan_params.clone(),
            },
            EvaluateAuthorizationPayload {
                observation_context: ctx.observation_context,
                reference,
                attempt_context: attempt_context.clone(),
            },
        )
        .await
        .map_err(Box::new)?;

    if !verify_authorization_item_output(&output.evaluation, &attempt_context, &plan_params) {
        return Err(receipt_refusal(ctx, out_slot));
    }
    Ok(ChainCallOutput::EvaluateAuthorization(output))
}

pub(super) async fn exec_evaluate_authorization_batch(
    ctx: CallErrorContext,
    endpoint: &ChainRegisteredEndpoint,
    plan_params: ChainStagePlanParams,
    output_forms: EvaluateAuthorizationBatchOutputForms,
    batch_request: AuthorizationEvaluationBatchRequest,
) -> InternalCheckResult<ChainCallOutput> {
    let in_slot = ChainReceiptSlot::Input(ChainInputSlot::AttemptContextBatch);
    let out_slot = ChainReceiptSlot::Output(ChainOutputSlot::PaginatedAuthorizationBatch);

    let max_items = usize::from(batch_request.max_page_items());
    let contexts = batch_request.contexts();
    if !(1..=MAX_AUTHORIZATION_BATCH_PAGE_ITEMS).contains(&max_items)
        || !(1..=MAX_AUTHORIZATION_BATCH_PAGE_ITEMS).contains(&contexts.len())
    {
        return Err(receipt_refusal(ctx, in_slot));
    }
    let req_ref = *batch_request.settlement_reference();
    ensure_stage_reference(ctx, &req_ref, endpoint, &plan_params, in_slot)?;
    for attempt in contexts {
        validate_attempt_context_input(ctx, endpoint, &plan_params, attempt, &req_ref, in_slot)?;
    }

    let expected_offset = batch_request.page_offset();
    let expected_max = batch_request.max_page_items();
    let expected_contexts = contexts.to_vec();

    let output = endpoint
        .port
        .evaluate_authorization_batch(
            EvaluateAuthorizationBatchParams {
                plan_params: plan_params.clone(),
            },
            EvaluateAuthorizationBatchPayload {
                observation_context: ctx.observation_context,
                batch_request,
            },
        )
        .await
        .map_err(Box::new)?;

    let page = &output.page;
    if page.settlement_reference() != &req_ref
        || page.page_offset() != expected_offset
        || !verify_checked_pagination(
            page.page_offset(),
            page.evaluations().len(),
            page.total_requested_items(),
            page.next_page_offset(),
            expected_max,
        )
    {
        return Err(receipt_refusal(ctx, out_slot));
    }
    if let Some(proof) = page.state_proof()
        && (!output_forms.carries_ct_jmt_state_proof
            || proof.settlement_reference() != &req_ref
            || endpoint.chain_identifier() != ChainIdentifier::ChainPq)
    {
        return Err(receipt_refusal(ctx, out_slot));
    }
    for eval in page.evaluations() {
        let matched = expected_contexts
            .iter()
            .find(|expected| *expected == eval.attempt_context());
        let Some(expected_ctx) = matched else {
            return Err(receipt_refusal(ctx, out_slot));
        };
        if !verify_authorization_item_output(eval, expected_ctx, &plan_params) {
            return Err(receipt_refusal(ctx, out_slot));
        }
    }
    Ok(ChainCallOutput::EvaluateAuthorizationBatch(output))
}

pub(super) async fn exec_read_deployment_and_locators(
    ctx: CallErrorContext,
    endpoint: &ChainRegisteredEndpoint,
    plan_params: ChainStagePlanParams,
    output_forms: ReadDeploymentAndLocatorsOutputForms,
    reference: SettlementReference,
    deployment_id: DeploymentId,
) -> InternalCheckResult<ChainCallOutput> {
    let in_slot = ChainReceiptSlot::Input(ChainInputSlot::DeploymentLookup);
    let out_slot = ChainReceiptSlot::Output(ChainOutputSlot::DeploymentAndLocatorsRecord);

    ensure_stage_reference(ctx, &reference, endpoint, &plan_params, in_slot)?;
    deployment_id
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: output_forms.deployment_id_form,
        })
        .map_err(|_| receipt_refusal(ctx, in_slot))?;

    let output = endpoint
        .port
        .read_deployment_and_locators(
            ReadDeploymentAndLocatorsParams {
                plan_params: plan_params.clone(),
            },
            ReadDeploymentAndLocatorsPayload {
                observation_context: ctx.observation_context,
                reference,
                deployment_id: deployment_id.clone(),
            },
        )
        .await
        .map_err(Box::new)?;

    let dep = &output.deployment;
    if dep.settlement_reference() != &reference
        || dep.deployment_id() != &deployment_id
        || !endpoint.chain_identifier().admits_base_catalog_pricing(
            dep.base_pricing_policy(),
            dep.is_priced(),
            dep.plaintext_root_commitment().disclosure_mode(),
        )
        || !endpoint
            .declaration()
            .service_capabilities()
            .admits_hash_card_form(dep.hash_card().form_descriptor(), dep.is_priced())
        || SettlementTierIdentifier::validate_for_deployment_pricing(
            dep.min_settlement_tier(),
            dep.is_priced(),
        )
        .is_err()
    {
        return Err(receipt_refusal(ctx, out_slot));
    }
    let products_ok = dep
        .deployment_id()
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: output_forms.deployment_id_form,
        })
        .is_ok()
        && dep
            .compatibility_statement()
            .decode_receipt(CompatibilityStatementReceiptParams {
                accepted_form: output_forms.compatibility_statement_form,
            })
            .is_ok()
        && dep
            .hash_card()
            .decode_receipt(DeploymentHashCardReceiptParams {
                accepted_form: output_forms.hash_card_form,
                admitted_release_set: None,
            })
            .is_ok()
        && dep
            .content_terms()
            .decode_receipt(ContentTermsProductReceiptParams {
                accepted_form: output_forms.content_terms_form,
            })
            .is_ok()
        && dep
            .piece_geometry()
            .decode_receipt(DecodePieceGeometryReceiptParams {
                accepted_form: output_forms.piece_geometry_form,
            })
            .is_ok()
        && dep.locators_view().ciphertext_locators().iter().all(|loc| {
            loc.decode_receipt(DecodeSwarmLocatorParams {
                accepted_form: output_forms.ciphertext_locator_form,
            })
            .is_ok()
        })
        && dep.locators_view().sidecar_locators().iter().all(|entry| {
            entry.locators().iter().all(|loc| {
                loc.decode_receipt(DecodeSwarmLocatorParams {
                    accepted_form: output_forms.sidecar_locator_form,
                })
                .is_ok()
            })
        });
    if !products_ok {
        return Err(receipt_refusal(ctx, out_slot));
    }
    Ok(ChainCallOutput::ReadDeploymentAndLocators(output))
}

pub(super) async fn exec_read_asset_supply_and_parameter_sets(
    ctx: CallErrorContext,
    endpoint: &ChainRegisteredEndpoint,
    plan_params: ChainStagePlanParams,
    input_forms: ReadAssetSupplyAndParameterSetsInputForms,
    output_forms: ReadAssetSupplyAndParameterSetsOutputForms,
    reference: SettlementReference,
    query: AssetLedgerQueryTarget,
) -> InternalCheckResult<ChainCallOutput> {
    let in_slot = match &query {
        AssetLedgerQueryTarget::AssetRoot { .. } => {
            ChainReceiptSlot::Input(ChainInputSlot::AssetRootQuery)
        }
        AssetLedgerQueryTarget::AliasKey { .. } => {
            ChainReceiptSlot::Input(ChainInputSlot::AliasLookupQuery)
        }
    };
    let out_slot = ChainReceiptSlot::Output(ChainOutputSlot::AssetSupplyAndParameterSetsRecord);

    ensure_stage_reference(ctx, &reference, endpoint, &plan_params, in_slot)?;

    let expected_asset_root = match &query {
        AssetLedgerQueryTarget::AssetRoot {
            asset_root,
            root_product,
        } => {
            if asset_root.scheme_id() != CommitmentSchemeId::CtMerkle512_4kV1 {
                return Err(receipt_refusal(ctx, in_slot));
            }
            if let Some(product) = root_product {
                let decoded = product
                    .decode_receipt(DecodeMerkleRootParams {
                        accepted_form: input_forms.asset_root_form,
                    })
                    .map_err(|_| receipt_refusal(ctx, in_slot))?;
                let decoded_root = match decoded.view {
                    MerkleRootView::PlaintextPublic { root }
                    | MerkleRootView::PlaintextKeyed { root, .. }
                    | MerkleRootView::Ciphertext { root, .. }
                    | MerkleRootView::Sidecar { root, .. }
                    | MerkleRootView::ClaimSet { root } => Some(root),
                    MerkleRootView::PlaintextAbsent => None,
                };
                if decoded_root != Some(*asset_root) {
                    return Err(receipt_refusal(ctx, in_slot));
                }
            }
            Some(*asset_root)
        }
        AssetLedgerQueryTarget::AliasKey {
            namespace,
            opaque_version_key,
        } => {
            if !endpoint
                .declaration()
                .access_scope()
                .admits_namespace(namespace)
            {
                return Err(scope_violation_or_receipt_refusal(
                    ctx,
                    endpoint,
                    ChainAccessScopeTarget::DisallowedNamespace(namespace.clone()),
                    in_slot,
                ));
            }
            if !(MIN_ALIAS_NAMESPACE_BYTES..=MAX_ALIAS_NAMESPACE_BYTES).contains(&namespace.len())
                || !namespace.bytes().all(|b| b.is_ascii_graphic())
                || !(1..=MAX_ALIAS_OPAQUE_KEY_BYTES).contains(&opaque_version_key.len())
            {
                return Err(receipt_refusal(ctx, in_slot));
            }
            None
        }
    };

    let output = endpoint
        .port
        .read_asset_supply_and_parameter_sets(
            ReadAssetSupplyAndParameterSetsParams { plan_params },
            ReadAssetSupplyAndParameterSetsPayload {
                observation_context: ctx.observation_context,
                reference,
                query,
            },
        )
        .await
        .map_err(Box::new)?;

    let state = &output.asset_state;
    let escrow = state.escrow_and_claim();
    let claimed_pq_ok = !escrow.claimed_from_escrow()
        || escrow.claimed_authority_pq_commitment().is_some_and(|pq| {
            pq.decode_receipt(PqKeyCommitmentReceiptParams {
                accepted_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            })
            .is_ok()
        });
    let state_ok = state.settlement_reference() == &reference
        && expected_asset_root.is_none_or(|root| state.asset_root() == &root)
        && !state.supply_state().has_protocol_supply_cap()
        && output.registered_deployments.as_slice() == state.deployment_ids()
        && (escrow.authority_posture() != DeploymentAuthorityPosture::FirstFinderEscrow
            || escrow.escrowed_at_zero_price())
        && escrow
            .settled_claim_voucher_nonce()
            .is_none_or(|n| n.replay_mode() == ReplayKeyingModeIdentifier::VoucherIdentifier)
        && claimed_pq_ok
        && state
            .authority_pq_commitment()
            .decode_receipt(PqKeyCommitmentReceiptParams {
                accepted_form: output_forms.pq_anchor_form,
            })
            .is_ok()
        && state
            .content_terms()
            .decode_receipt(ContentTermsProductReceiptParams {
                accepted_form: output_forms.content_terms_form,
            })
            .is_ok()
        && state
            .alias_bindings()
            .windows(2)
            .all(|pair| pair[0].append_sequence() < pair[1].append_sequence())
        && state.parameter_sets().iter().all(|ps| {
            (ps.lifecycle_state() != ParameterSetLifecycleState::RetiredZeroLiveEntitlements
                || ps.live_entitlement_count() == 0)
                && ps
                    .parameter_set()
                    .decode_receipt(ParameterSetProductReceiptParams {
                        accepted_form: ps.parameter_set().form_descriptor(),
                    })
                    .is_ok()
        })
        && output.registered_deployments.iter().all(|dep_id| {
            dep_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: dep_id.form_descriptor(),
                })
                .is_ok()
        });
    if !state_ok {
        return Err(receipt_refusal(ctx, out_slot));
    }
    Ok(ChainCallOutput::ReadAssetSupplyAndParameterSets(output))
}
