//! Lock-free concurrent primary query and `Chain_PQ` companion proof fan-out, header-proof verification, and `2`-of-`3` state comparison for [`super::read_quorum_view`].

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU8;

use crate::call::{
    ChainCallFuture, ChainCallInput, ChainCallOutput, ChainCallParams, ChainCallPayload,
    ChainEndpointOrdinal, ChainInvocationEnvelope, call_chain,
};
use crate::declaration::REQUIRED_QUORUM_AGREEMENT_COUNT;
use crate::error::{ChainDisposition, ChainError};
use crate::ledger_views::{ChainIdentifier, SettlementReference, VerifiedChainProofBundle};

use super::fanout_head::{HeadAndInspectOutcome, discover_and_inspect_reference};
use super::fanout_helpers::JoinAll;
use super::fanout_helpers::{
    build_divergent_state_error, build_insufficient_agreement_error, build_invalid_pq_proof_error,
    build_primary_call_input, build_reorg_error, count_reachable, derive_endpoint_obs,
    extract_reorg_from_chain_error, is_caller_input_or_scope_refusal, map_call_output_to_verified,
    transport_prevented_quorum, validate_chain_pq_proof_output,
};
use super::interface::{
    InternalQuorumResult, InvalidPqProofTargetSummary, QuorumEndpointDisposition,
    QuorumEndpointObservation, QuorumQueryKind, QuorumReadQuery, QuorumVerifiedOutput,
    QuorumViewError, ReadQuorumViewDeps, ReadQuorumViewParams, ReadQuorumViewPayload,
};
use super::pre_fanout::ValidatedPreFanout;

pub(super) struct AgreedQuorumView {
    pub(super) agreed_reference: SettlementReference,
    pub(super) reachable_endpoint_count: u8,
    pub(super) agreeing_ordinals: BTreeSet<ChainEndpointOrdinal>,
    pub(super) endpoint_observations: Vec<QuorumEndpointObservation>,
    pub(super) verified_chain_pq_proofs: Option<VerifiedChainProofBundle>,
    pub(super) verified_output: QuorumVerifiedOutput,
}

pub(super) async fn execute_quorum_fanout(
    deps: &ReadQuorumViewDeps,
    params: &ReadQuorumViewParams,
    payload: &ReadQuorumViewPayload,
    pre: &ValidatedPreFanout,
) -> InternalQuorumResult<AgreedQuorumView> {
    let chain = params.chain_identifier;
    let plan_op = params.plan_params.operation();
    let base_obs = payload.observation_context;

    let (candidate_reference, mut trackers, confirming_indices) =
        match discover_and_inspect_reference(deps, params, payload, pre).await? {
            HeadAndInspectOutcome::ResolvedDirectly(agreed) => return Ok(*agreed),
            HeadAndInspectOutcome::ReadyForPrimaryQuery {
                candidate_reference,
                trackers,
                confirming_indices,
            } => (*candidate_reference, trackers, confirming_indices),
        };

    // Concurrent lock-free primary query (+ optional Chain_PQ companion proof) across confirming endpoints.
    let _ = build_primary_call_input(
        &payload.query,
        &payload.reference_selection,
        candidate_reference,
    )?;

    let mut primary_futures: Vec<ChainCallFuture<'_>> =
        Vec::with_capacity(confirming_indices.len());
    for &idx in &confirming_indices {
        let ordinal = trackers[idx].ordinal;
        let child_obs = derive_endpoint_obs(
            pre.parent_key,
            base_obs,
            &params.plan_params,
            "query",
            ordinal,
        )?;
        let input = build_primary_call_input(
            &payload.query,
            &payload.reference_selection,
            candidate_reference,
        )?;
        primary_futures.push(call_chain(
            &deps.chain_deps,
            ChainCallParams {
                identifier: chain,
                endpoint_ordinal: ordinal,
                plan_params: params.plan_params.clone(),
                input_forms: params.input_forms,
            },
            ChainCallPayload {
                observation_context: child_obs,
                envelope: ChainInvocationEnvelope::Fresh(Box::new(input)),
            },
        ));
    }

    let mut companion_futures: Vec<ChainCallFuture<'_>> = Vec::new();
    if let Some(companion) = &payload.chain_pq_proof_companion {
        for &idx in &confirming_indices {
            let ordinal = trackers[idx].ordinal;
            let child_obs = derive_endpoint_obs(
                pre.parent_key,
                base_obs,
                &companion.proof_plan_params,
                "pq_proof",
                ordinal,
            )?;
            companion_futures.push(call_chain(
                &deps.chain_deps,
                ChainCallParams {
                    identifier: chain,
                    endpoint_ordinal: ordinal,
                    plan_params: companion.proof_plan_params.clone(),
                    input_forms: companion.proof_input_forms,
                },
                ChainCallPayload {
                    observation_context: child_obs,
                    envelope: ChainInvocationEnvelope::Fresh(Box::new(
                        ChainCallInput::VerifyStateAndEventProofs {
                            reference: candidate_reference,
                            state_slot_queries: companion.state_slot_queries.clone(),
                            event_log_queries: companion.event_log_queries.clone(),
                            supplied_proof_bundle: companion.supplied_proof_bundle.clone(),
                        },
                    )),
                },
            ));
        }
    }

    let primary_outcomes = JoinAll::new(primary_futures).await;
    let companion_outcomes = if companion_futures.is_empty() {
        Vec::new()
    } else {
        JoinAll::new(companion_futures).await
    };

    // Evaluate Chain_PQ companion proofs first when present.
    let mut companion_bundles: BTreeMap<usize, VerifiedChainProofBundle> = BTreeMap::new();
    if let Some(companion) = &payload.chain_pq_proof_companion {
        let default_is_receipts =
            companion.state_slot_queries.is_empty() && !companion.event_log_queries.is_empty();
        for (&idx, outcome) in confirming_indices.iter().zip(companion_outcomes) {
            match outcome {
                Ok(ChainCallOutput::VerifyStateAndEventProofs(out)) => {
                    match validate_chain_pq_proof_output(
                        candidate_reference,
                        &out,
                        &companion.state_slot_queries,
                        &companion.event_log_queries,
                        companion.supplied_proof_bundle.as_ref(),
                    ) {
                        Ok(bundle) => {
                            companion_bundles.insert(idx, bundle);
                        }
                        Err(InvalidPqProofTargetSummary {
                            target_is_receipts,
                            proof_byte_length,
                        }) => {
                            trackers[idx].disposition =
                                QuorumEndpointDisposition::InvalidHeaderProof;
                            return Err(build_invalid_pq_proof_error(
                                plan_op,
                                candidate_reference,
                                target_is_receipts,
                                proof_byte_length,
                                base_obs,
                            ));
                        }
                    }
                }
                Ok(
                    ChainCallOutput::CurrentSettlementReference(_)
                    | ChainCallOutput::InspectReferenceTier(_)
                    | ChainCallOutput::EvaluateAuthorization(_)
                    | ChainCallOutput::EvaluateAuthorizationBatch(_)
                    | ChainCallOutput::ReadDeploymentAndLocators(_)
                    | ChainCallOutput::ReadAssetSupplyAndParameterSets(_)
                    | ChainCallOutput::ReadEntitlementTransitionsAndLocks(_)
                    | ChainCallOutput::ReadGrantRequestsBatch(_)
                    | ChainCallOutput::ReadAccountAndEnvelopeKeys(_)
                    | ChainCallOutput::RecoverArchiveEnvelope(_)
                    | ChainCallOutput::EstimateFeeAndResources(_),
                ) => {
                    trackers[idx].disposition = QuorumEndpointDisposition::InvalidHeaderProof;
                    return Err(build_invalid_pq_proof_error(
                        plan_op,
                        candidate_reference,
                        default_is_receipts,
                        0,
                        base_obs,
                    ));
                }
                Err(err) => {
                    if let Some(reorg) = extract_reorg_from_chain_error(&err) {
                        trackers[idx].disposition = QuorumEndpointDisposition::SupersededByReorg;
                        return Err(build_reorg_error(
                            plan_op,
                            candidate_reference,
                            reorg.replacement_reference,
                            base_obs,
                        ));
                    }
                    if is_caller_input_or_scope_refusal(&err) {
                        return Err(QuorumViewError::Chain(Box::new(err)));
                    }
                    if err.disposition() == ChainDisposition::ValueRefusal {
                        trackers[idx].disposition = QuorumEndpointDisposition::InvalidHeaderProof;
                        return Err(build_invalid_pq_proof_error(
                            plan_op,
                            candidate_reference,
                            default_is_receipts,
                            0,
                            base_obs,
                        ));
                    }
                    trackers[idx].disposition = QuorumEndpointDisposition::TransportUnreachable;
                }
            }
        }
    }

    // Evaluate primary query outcomes across confirming endpoints.
    let mut ok_views: Vec<(
        usize,
        QuorumVerifiedOutput,
        Option<VerifiedChainProofBundle>,
    )> = Vec::new();
    let mut caller_refusals: Vec<ChainError> = Vec::new();
    let mut other_value_refusals: Vec<ChainError> = Vec::new();

    for (&idx, outcome) in confirming_indices.iter().zip(primary_outcomes) {
        if trackers[idx].disposition == QuorumEndpointDisposition::TransportUnreachable {
            continue;
        }
        match outcome {
            Ok(call_out) => {
                // On Chain_PQ StateAndEventProofs, validate proof packets strictly against header roots.
                let direct_pq_bundle = if chain == ChainIdentifier::ChainPq
                    && let ChainCallOutput::VerifyStateAndEventProofs(ref proof_out) = call_out
                    && let QuorumReadQuery::StateAndEventProofs {
                        state_slot_queries,
                        event_log_queries,
                        supplied_proof_bundle,
                    } = &payload.query
                {
                    match validate_chain_pq_proof_output(
                        candidate_reference,
                        proof_out,
                        state_slot_queries,
                        event_log_queries,
                        supplied_proof_bundle.as_ref(),
                    ) {
                        Ok(bundle) => Some(bundle),
                        Err(InvalidPqProofTargetSummary {
                            target_is_receipts,
                            proof_byte_length,
                        }) => {
                            trackers[idx].disposition =
                                QuorumEndpointDisposition::InvalidHeaderProof;
                            return Err(build_invalid_pq_proof_error(
                                plan_op,
                                candidate_reference,
                                target_is_receipts,
                                proof_byte_length,
                                base_obs,
                            ));
                        }
                    }
                } else {
                    companion_bundles.get(&idx).cloned()
                };

                match map_call_output_to_verified(call_out) {
                    Some(verified) => ok_views.push((idx, verified, direct_pq_bundle)),
                    None => {
                        trackers[idx].disposition = QuorumEndpointDisposition::TransportUnreachable;
                    }
                }
            }
            Err(err) => {
                if let Some(reorg) = extract_reorg_from_chain_error(&err) {
                    trackers[idx].disposition = QuorumEndpointDisposition::SupersededByReorg;
                    return Err(build_reorg_error(
                        plan_op,
                        candidate_reference,
                        reorg.replacement_reference,
                        base_obs,
                    ));
                }
                if is_caller_input_or_scope_refusal(&err) {
                    caller_refusals.push(err);
                } else if chain == ChainIdentifier::ChainPq
                    && pre.query_kind == QuorumQueryKind::StateAndEventProofs
                    && err.disposition() == ChainDisposition::ValueRefusal
                {
                    let is_receipts = match &payload.query {
                        QuorumReadQuery::StateAndEventProofs {
                            state_slot_queries,
                            event_log_queries,
                            ..
                        } => state_slot_queries.is_empty() && !event_log_queries.is_empty(),
                        QuorumReadQuery::SettlementHead
                        | QuorumReadQuery::ReferenceTierInspection
                        | QuorumReadQuery::SingleAuthorization { .. }
                        | QuorumReadQuery::AuthorizationBatch { .. }
                        | QuorumReadQuery::DeploymentAndLocators { .. }
                        | QuorumReadQuery::AssetSupplyAndParameterSets { .. }
                        | QuorumReadQuery::EntitlementTransitionsAndLocks { .. }
                        | QuorumReadQuery::GrantRequestsBatch { .. }
                        | QuorumReadQuery::AccountAndEnvelopeKeys { .. }
                        | QuorumReadQuery::ArchiveEnvelopeRecovery { .. } => false,
                    };
                    trackers[idx].disposition = QuorumEndpointDisposition::InvalidHeaderProof;
                    return Err(build_invalid_pq_proof_error(
                        plan_op,
                        candidate_reference,
                        is_receipts,
                        0,
                        base_obs,
                    ));
                } else if err.disposition() == ChainDisposition::ValueRefusal {
                    other_value_refusals.push(err);
                } else {
                    trackers[idx].disposition = QuorumEndpointDisposition::TransportUnreachable;
                }
            }
        }
    }

    // Fail closed on mixed valid vs ValueRefusal outcomes at the same reference.
    if !ok_views.is_empty() && (!other_value_refusals.is_empty() || !caller_refusals.is_empty()) {
        let agree =
            NonZeroU8::new(u8::try_from(ok_views.len()).unwrap_or(1_u8)).unwrap_or(NonZeroU8::MIN);
        let dissent = NonZeroU8::new(
            u8::try_from(
                other_value_refusals
                    .len()
                    .saturating_add(caller_refusals.len()),
            )
            .unwrap_or(1_u8),
        )
        .unwrap_or(NonZeroU8::MIN);
        return Err(build_divergent_state_error(
            plan_op,
            candidate_reference,
            agree,
            dissent,
            base_obs,
        ));
    }

    // Surface caller AccessScopeViolation / input ReceiptFormRefusal unchanged when no peer succeeded.
    if ok_views.is_empty() && !caller_refusals.is_empty() && other_value_refusals.is_empty() {
        return Err(QuorumViewError::Chain(Box::new(caller_refusals.remove(0))));
    }

    // Compare outputs and companion proof bundles across all succeeding peers at candidate_reference.
    if ok_views.len() >= 2 {
        let mut agreeing = NonZeroU8::MIN;
        let mut dissenting: Option<NonZeroU8> = None;
        let first_output = &ok_views[0].1;
        let first_bundle = &ok_views[0].2;
        for (_, other_output, other_bundle) in ok_views.iter().skip(1) {
            if other_output == first_output && other_bundle == first_bundle {
                agreeing = agreeing.saturating_add(1_u8);
            } else {
                dissenting = Some(match dissenting {
                    None => NonZeroU8::MIN,
                    Some(n) => n.saturating_add(1_u8),
                });
            }
        }
        if let Some(dissent_count) = dissenting {
            return Err(build_divergent_state_error(
                plan_op,
                candidate_reference,
                agreeing,
                dissent_count,
                base_obs,
            ));
        }
    }

    if ok_views.len() < usize::from(REQUIRED_QUORUM_AGREEMENT_COUNT) {
        let highest = u8::try_from(ok_views.len()).unwrap_or(u8::MAX);
        return Err(build_insufficient_agreement_error(
            chain,
            plan_op,
            pre.configured_endpoint_count,
            count_reachable(&trackers),
            highest,
            transport_prevented_quorum(&trackers, ok_views.len()),
            base_obs,
        ));
    }

    let mut agreeing_ordinals = BTreeSet::new();
    for &(idx, _, _) in &ok_views {
        trackers[idx].disposition = QuorumEndpointDisposition::AgreedAtReference;
        agreeing_ordinals.insert(trackers[idx].ordinal);
    }
    let (_, verified_output, verified_chain_pq_proofs) = ok_views.remove(0);
    let endpoint_observations = trackers
        .iter()
        .map(|t| QuorumEndpointObservation {
            endpoint_ordinal: t.ordinal,
            disposition: t.disposition,
            observed_head_height: t.observed_head_height,
        })
        .collect();

    Ok(AgreedQuorumView {
        agreed_reference: candidate_reference,
        reachable_endpoint_count: count_reachable(&trackers),
        agreeing_ordinals,
        endpoint_observations,
        verified_chain_pq_proofs,
        verified_output,
    })
}
