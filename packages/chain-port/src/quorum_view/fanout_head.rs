//! Head discovery, same-height equivocation detection, canonical ancestor height selection, and `InspectReferenceTier` confirmation and reorg detection for [`super::fanout`].

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU8;

use crate::call::{
    ChainCallFuture, ChainCallInput, ChainCallOutput, ChainCallParams, ChainCallPayload,
    ChainInvocationEnvelope, call_chain,
};
use crate::declaration::REQUIRED_QUORUM_AGREEMENT_COUNT;
use crate::error::{ChainDisposition, ChainError};
use crate::ledger_views::SettlementReference;
use crate::port::{CurrentSettlementReferenceOutput, InspectReferenceTierOutput};

use super::fanout::AgreedQuorumView;
use super::fanout_helpers::JoinAll;
use super::fanout_helpers::{
    EndpointTracker, build_divergent_state_error, build_insufficient_agreement_error,
    build_reorg_error, count_reachable, derive_endpoint_obs, extract_reorg_from_chain_error,
    is_caller_input_or_scope_refusal, is_lagging_head_error, transport_prevented_quorum,
};
use super::interface::{
    InternalQuorumResult, MILLIS_PER_SECOND, QuorumEndpointDisposition, QuorumEndpointObservation,
    QuorumQueryKind, QuorumReferenceSelection, QuorumVerifiedOutput, QuorumViewError,
    QuorumViewValidationError, ReadQuorumViewDeps, ReadQuorumViewParams, ReadQuorumViewPayload,
};
use super::pre_fanout::{ValidatedPreFanout, validation_error};

pub(super) enum HeadAndInspectOutcome {
    ResolvedDirectly(Box<AgreedQuorumView>),
    ReadyForPrimaryQuery {
        candidate_reference: Box<SettlementReference>,
        trackers: Vec<EndpointTracker>,
        confirming_indices: Vec<usize>,
    },
}

pub(super) async fn discover_and_inspect_reference(
    deps: &ReadQuorumViewDeps,
    params: &ReadQuorumViewParams,
    payload: &ReadQuorumViewPayload,
    pre: &ValidatedPreFanout,
) -> InternalQuorumResult<HeadAndInspectOutcome> {
    let chain = params.chain_identifier;
    let plan_op = params.plan_params.operation();
    let base_obs = payload.observation_context;

    let mut trackers: Vec<EndpointTracker> = pre
        .ordinals
        .iter()
        .copied()
        .map(|ordinal| EndpointTracker {
            ordinal,
            disposition: QuorumEndpointDisposition::LaggingBehindReference,
            observed_head_height: None,
        })
        .collect();

    let head_target_tier = match payload.reference_selection {
        QuorumReferenceSelection::DiscoverCommonHead { target_tier } => target_tier,
        QuorumReferenceSelection::PinnedCheckpoint { .. } => {
            params.plan_params.minimum_settlement_tier()
        }
    };
    let mut head_futures: Vec<ChainCallFuture<'_>> = Vec::with_capacity(pre.ordinals.len());
    for ordinal in &pre.ordinals {
        let child_obs = derive_endpoint_obs(
            pre.parent_key,
            base_obs,
            &pre.aux_current_plan,
            "head",
            *ordinal,
        )?;
        head_futures.push(call_chain(
            &deps.chain_deps,
            ChainCallParams {
                identifier: chain,
                endpoint_ordinal: *ordinal,
                plan_params: pre.aux_current_plan.clone(),
                input_forms: pre.aux_current_input_forms,
            },
            ChainCallPayload {
                observation_context: child_obs,
                envelope: ChainInvocationEnvelope::Fresh(Box::new(
                    ChainCallInput::CurrentSettlementReference {
                        target_tier: head_target_tier,
                    },
                )),
            },
        ));
    }
    let head_outcomes = JoinAll::new(head_futures).await;

    let mut reachable_heads: Vec<(usize, SettlementReference)> = Vec::new();
    for (idx, outcome) in head_outcomes.into_iter().enumerate() {
        match outcome {
            Ok(ChainCallOutput::CurrentSettlementReference(out)) => {
                trackers[idx].observed_head_height = Some(out.reference.block_height());
                match &payload.reference_selection {
                    QuorumReferenceSelection::PinnedCheckpoint { reference } => {
                        if out.reference.block_height() < reference.block_height() {
                            trackers[idx].disposition =
                                QuorumEndpointDisposition::LaggingBehindReference;
                        } else {
                            trackers[idx].disposition =
                                QuorumEndpointDisposition::AgreedAtReference;
                            reachable_heads.push((idx, out.reference));
                        }
                    }
                    QuorumReferenceSelection::DiscoverCommonHead { target_tier } => {
                        if out.reference.satisfies_minimum_tier(*target_tier) {
                            trackers[idx].disposition =
                                QuorumEndpointDisposition::AgreedAtReference;
                            reachable_heads.push((idx, out.reference));
                        } else {
                            trackers[idx].disposition =
                                QuorumEndpointDisposition::LaggingBehindReference;
                        }
                    }
                }
            }
            Ok(
                ChainCallOutput::InspectReferenceTier(_)
                | ChainCallOutput::EvaluateAuthorization(_)
                | ChainCallOutput::EvaluateAuthorizationBatch(_)
                | ChainCallOutput::ReadDeploymentAndLocators(_)
                | ChainCallOutput::ReadAssetSupplyAndParameterSets(_)
                | ChainCallOutput::ReadEntitlementTransitionsAndLocks(_)
                | ChainCallOutput::ReadGrantRequestsBatch(_)
                | ChainCallOutput::ReadAccountAndEnvelopeKeys(_)
                | ChainCallOutput::VerifyStateAndEventProofs(_)
                | ChainCallOutput::RecoverArchiveEnvelope(_)
                | ChainCallOutput::EstimateFeeAndResources(_),
            ) => {
                trackers[idx].disposition = QuorumEndpointDisposition::TransportUnreachable;
            }
            Err(err) => {
                if is_lagging_head_error(&err) {
                    trackers[idx].disposition = QuorumEndpointDisposition::LaggingBehindReference;
                } else {
                    trackers[idx].disposition = QuorumEndpointDisposition::TransportUnreachable;
                }
            }
        }
    }

    let candidate_reference = match &payload.reference_selection {
        QuorumReferenceSelection::PinnedCheckpoint { reference } => **reference,
        QuorumReferenceSelection::DiscoverCommonHead { .. } => {
            let mut by_height: BTreeMap<u64, Vec<SettlementReference>> = BTreeMap::new();
            for &(_, r) in &reachable_heads {
                by_height.entry(r.block_height()).or_default().push(r);
            }
            for refs_at_height in by_height.values() {
                if let Some(first) = refs_at_height.first() {
                    let mut agreeing = NonZeroU8::MIN;
                    let mut dissenting: Option<NonZeroU8> = None;
                    for other in refs_at_height.iter().skip(1) {
                        if other.header_roots() == first.header_roots() {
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
                            *first,
                            agreeing,
                            dissent_count,
                            base_obs,
                        ));
                    }
                }
            }

            if reachable_heads.len() < usize::from(REQUIRED_QUORUM_AGREEMENT_COUNT) {
                let highest = u8::try_from(reachable_heads.len()).unwrap_or(u8::MAX);
                return Err(build_insufficient_agreement_error(
                    chain,
                    plan_op,
                    pre.configured_endpoint_count,
                    count_reachable(&trackers),
                    highest,
                    transport_prevented_quorum(&trackers, reachable_heads.len()),
                    base_obs,
                ));
            }

            let mut candidate: Option<SettlementReference> = None;
            for (&height, refs_at_height) in by_height.iter().rev() {
                let at_or_above = reachable_heads
                    .iter()
                    .filter(|(_, r)| r.block_height() >= height)
                    .count();
                if at_or_above >= usize::from(REQUIRED_QUORUM_AGREEMENT_COUNT)
                    && let Some(chosen) = refs_at_height.first()
                {
                    candidate = Some(*chosen);
                    break;
                }
            }
            let Some(chosen) = candidate else {
                let highest = u8::try_from(reachable_heads.len()).unwrap_or(u8::MAX);
                return Err(build_insufficient_agreement_error(
                    chain,
                    plan_op,
                    pre.configured_endpoint_count,
                    count_reachable(&trackers),
                    highest,
                    transport_prevented_quorum(&trackers, reachable_heads.len()),
                    base_obs,
                ));
            };
            for (idx, r) in &reachable_heads {
                if r.block_height() < chosen.block_height() {
                    trackers[*idx].disposition = QuorumEndpointDisposition::LaggingBehindReference;
                }
            }
            chosen
        }
    };

    // Concurrent lock-free InspectReferenceTier across non-lagging, non-unreachable endpoints.
    let _checked_ref_millis = candidate_reference
        .block_timestamp_unix_seconds()
        .checked_mul(MILLIS_PER_SECOND)
        .ok_or_else(|| validation_error(QuorumViewValidationError::TimestampConversionOverflow))?;
    let obs_secs = base_obs
        .observed_at_unix_millis()
        .checked_div(MILLIS_PER_SECOND)
        .ok_or_else(|| validation_error(QuorumViewValidationError::TimestampConversionOverflow))?;
    let inspect_now_seconds = obs_secs.max(candidate_reference.block_timestamp_unix_seconds());

    let active_indices: Vec<usize> = trackers
        .iter()
        .enumerate()
        .filter(|(_, t)| t.disposition == QuorumEndpointDisposition::AgreedAtReference)
        .map(|(i, _)| i)
        .collect();

    let mut inspect_futures: Vec<ChainCallFuture<'_>> = Vec::with_capacity(active_indices.len());
    for &idx in &active_indices {
        let ordinal = trackers[idx].ordinal;
        let child_obs = derive_endpoint_obs(
            pre.parent_key,
            base_obs,
            &pre.aux_inspect_plan,
            "inspect",
            ordinal,
        )?;
        inspect_futures.push(call_chain(
            &deps.chain_deps,
            ChainCallParams {
                identifier: chain,
                endpoint_ordinal: ordinal,
                plan_params: pre.aux_inspect_plan.clone(),
                input_forms: pre.aux_inspect_input_forms,
            },
            ChainCallPayload {
                observation_context: child_obs,
                envelope: ChainInvocationEnvelope::Fresh(Box::new(
                    ChainCallInput::InspectReferenceTier {
                        checkpoint: candidate_reference,
                        observed_now_unix_seconds: inspect_now_seconds,
                    },
                )),
            },
        ));
    }
    let inspect_outcomes = JoinAll::new(inspect_futures).await;

    let mut confirmed_inspections: Vec<(usize, InspectReferenceTierOutput)> = Vec::new();
    let mut inspect_value_refusals: Vec<(usize, ChainError)> = Vec::new();
    let mut inspect_caller_refusals: Vec<(usize, ChainError)> = Vec::new();

    for (&idx, outcome) in active_indices.iter().zip(inspect_outcomes) {
        match outcome {
            Ok(ChainCallOutput::InspectReferenceTier(out)) => {
                if let Some(replacement) = out.replacement_reference {
                    trackers[idx].disposition = QuorumEndpointDisposition::SupersededByReorg;
                    return Err(build_reorg_error(
                        plan_op,
                        candidate_reference,
                        Some(replacement),
                        base_obs,
                    ));
                }
                if out.inspection.read_reference() != &candidate_reference {
                    trackers[idx].disposition =
                        QuorumEndpointDisposition::DissentingViewAtReference;
                    return Err(build_divergent_state_error(
                        plan_op,
                        candidate_reference,
                        NonZeroU8::MIN,
                        NonZeroU8::MIN,
                        base_obs,
                    ));
                }
                confirmed_inspections.push((idx, out));
            }
            Ok(
                ChainCallOutput::CurrentSettlementReference(_)
                | ChainCallOutput::EvaluateAuthorization(_)
                | ChainCallOutput::EvaluateAuthorizationBatch(_)
                | ChainCallOutput::ReadDeploymentAndLocators(_)
                | ChainCallOutput::ReadAssetSupplyAndParameterSets(_)
                | ChainCallOutput::ReadEntitlementTransitionsAndLocks(_)
                | ChainCallOutput::ReadGrantRequestsBatch(_)
                | ChainCallOutput::ReadAccountAndEnvelopeKeys(_)
                | ChainCallOutput::VerifyStateAndEventProofs(_)
                | ChainCallOutput::RecoverArchiveEnvelope(_)
                | ChainCallOutput::EstimateFeeAndResources(_),
            ) => {
                trackers[idx].disposition = QuorumEndpointDisposition::TransportUnreachable;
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
                    inspect_caller_refusals.push((idx, err));
                } else if err.disposition() == ChainDisposition::PreEffectFailure
                    || err.disposition() == ChainDisposition::SettledPostEffectFailure
                    || err.disposition() == ChainDisposition::AmbiguousInFlightFailure
                {
                    trackers[idx].disposition = QuorumEndpointDisposition::TransportUnreachable;
                } else if is_lagging_head_error(&err) {
                    trackers[idx].disposition = QuorumEndpointDisposition::LaggingBehindReference;
                } else {
                    inspect_value_refusals.push((idx, err));
                }
            }
        }
    }

    if !confirmed_inspections.is_empty()
        && (!inspect_value_refusals.is_empty() || !inspect_caller_refusals.is_empty())
    {
        let agree = NonZeroU8::new(u8::try_from(confirmed_inspections.len()).unwrap_or(1_u8))
            .unwrap_or(NonZeroU8::MIN);
        let dissent = NonZeroU8::new(
            u8::try_from(
                inspect_value_refusals
                    .len()
                    .saturating_add(inspect_caller_refusals.len()),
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

    if confirmed_inspections.is_empty() && !inspect_caller_refusals.is_empty() {
        let (_, first_err) = inspect_caller_refusals.remove(0);
        return Err(QuorumViewError::Chain(Box::new(first_err)));
    }

    if confirmed_inspections.len() < usize::from(REQUIRED_QUORUM_AGREEMENT_COUNT) {
        let highest = u8::try_from(confirmed_inspections.len()).unwrap_or(u8::MAX);
        return Err(build_insufficient_agreement_error(
            chain,
            plan_op,
            pre.configured_endpoint_count,
            count_reachable(&trackers),
            highest,
            transport_prevented_quorum(&trackers, confirmed_inspections.len()),
            base_obs,
        ));
    }

    if pre.query_kind == QuorumQueryKind::SettlementHead {
        let mut agreeing_ordinals = BTreeSet::new();
        for &(idx, _) in &confirmed_inspections {
            trackers[idx].disposition = QuorumEndpointDisposition::AgreedAtReference;
            agreeing_ordinals.insert(trackers[idx].ordinal);
        }
        let endpoint_observations = trackers
            .iter()
            .map(|t| QuorumEndpointObservation {
                endpoint_ordinal: t.ordinal,
                disposition: t.disposition,
                observed_head_height: t.observed_head_height,
            })
            .collect();
        return Ok(HeadAndInspectOutcome::ResolvedDirectly(Box::new(
            AgreedQuorumView {
                agreed_reference: candidate_reference,
                reachable_endpoint_count: count_reachable(&trackers),
                agreeing_ordinals,
                endpoint_observations,
                verified_chain_pq_proofs: None,
                verified_output: QuorumVerifiedOutput::SettlementHead(
                    CurrentSettlementReferenceOutput {
                        reference: candidate_reference,
                    },
                ),
            },
        )));
    }

    if pre.query_kind == QuorumQueryKind::ReferenceTierInspection {
        let mut agreeing = NonZeroU8::MIN;
        let mut dissenting: Option<NonZeroU8> = None;
        let first_out = &confirmed_inspections[0].1;
        for (_, other_out) in confirmed_inspections.iter().skip(1) {
            if other_out == first_out {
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
        let mut agreeing_ordinals = BTreeSet::new();
        for &(idx, _) in &confirmed_inspections {
            trackers[idx].disposition = QuorumEndpointDisposition::AgreedAtReference;
            agreeing_ordinals.insert(trackers[idx].ordinal);
        }
        let verified_out = confirmed_inspections.remove(0).1;
        let endpoint_observations = trackers
            .iter()
            .map(|t| QuorumEndpointObservation {
                endpoint_ordinal: t.ordinal,
                disposition: t.disposition,
                observed_head_height: t.observed_head_height,
            })
            .collect();
        return Ok(HeadAndInspectOutcome::ResolvedDirectly(Box::new(
            AgreedQuorumView {
                agreed_reference: candidate_reference,
                reachable_endpoint_count: count_reachable(&trackers),
                agreeing_ordinals,
                endpoint_observations,
                verified_chain_pq_proofs: None,
                verified_output: QuorumVerifiedOutput::ReferenceTierInspection(verified_out),
            },
        )));
    }

    let confirming_indices = confirmed_inspections.iter().map(|(i, _)| *i).collect();
    Ok(HeadAndInspectOutcome::ReadyForPrimaryQuery {
        candidate_reference: Box::new(candidate_reference),
        trackers,
        confirming_indices,
    })
}
