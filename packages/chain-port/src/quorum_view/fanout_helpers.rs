//! Error constructors, per-endpoint observation key derivation, `Chain_PQ` `< 4 KiB` proof bundle validation, and primary call input/output mapping helpers for [`super::fanout`].

use std::future::Future;
use std::num::NonZeroU8;
use std::pin::Pin;
use std::task::{Context, Poll};

use boundary_wrappers::idempotency_primitives::{
    ChildIdempotencyKeyParams, ExecutionIdempotencyScopeKind, IdempotencyScopeKind,
    StageIdempotencyKey,
};
use protocol_products::merkle_commitment::{CtMerkle512Root, CtMerkle512RootConstructorParams};

use crate::call::{ChainCallInput, ChainCallOutput, ChainEndpointOrdinal};
use crate::declaration::{ChainOperation, ChainStagePlanParams, REQUIRED_QUORUM_AGREEMENT_COUNT};
use crate::error::{
    ChainDisposition, ChainError, ChainPreEffectDisposition, ChainQuorumFailureKind,
    ChainQuorumProofTarget, ChainQuorumRefusal, ChainQuorumRefusalDetail, ChainReceiptSlot,
    ChainRefusalDetail, ChainValidErrorParams, ChainValidFailureEnvelope, ValidChainQuorumRefusal,
    ValidChainQuorumRefusalParams, ValidQuorumReorg, VerifiedChainPqProofTarget,
    VerifiedChainPqProofTargetConstructorParams, VerifiedInsufficientQuorumAgreement,
    VerifiedInsufficientQuorumAgreementConstructorParams, VerifiedReorgReplacement,
    VerifiedReorgReplacementConstructorParams,
};
use crate::ledger_views::{
    AttemptContext, AttemptContextConstructorParams, AuthorizationEvaluationBatchRequest,
    AuthorizationEvaluationBatchRequestConstructorParams, CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES,
    ChainIdentifier, ChainLedgerViewError, ChainReadObservationContext, MAX_CT_PROOF_PACKET_BYTES,
    SettlementReference, ValidatedChainReadObservationContextParams, VerifiedChainProofBundle,
};
use crate::port::{ReceiptEventFilterQuery, StateProofSlotQuery, VerifyStateAndEventProofsOutput};

use super::interface::{
    BoxedSendFuture, BoxedSendFutureVec, ExtractedReorgReplacement, InternalQuorumResult,
    InvalidPqProofTargetSummary, QuorumEndpointDisposition, QuorumReadQuery,
    QuorumReferenceSelection, QuorumVerifiedOutput, QuorumViewError,
    ValidateChainPqProofOutputReturn,
};

#[derive(Clone, Copy)]
pub(super) struct EndpointTracker {
    pub(super) ordinal: ChainEndpointOrdinal,
    pub(super) disposition: QuorumEndpointDisposition,
    pub(super) observed_head_height: Option<u64>,
}

pub(super) fn derive_endpoint_obs(
    parent_key: StageIdempotencyKey,
    base_obs: ChainReadObservationContext,
    target_plan: &ChainStagePlanParams,
    phase: &str,
    ordinal: ChainEndpointOrdinal,
) -> InternalQuorumResult<ChainReadObservationContext> {
    let label = format!("quorum:{phase}:ep:{}", ordinal.index());
    let child_scope_kind = target_plan.observation_correlation_scope().map_or(
        IdempotencyScopeKind::InnerFamilyCall,
        ExecutionIdempotencyScopeKind::into_scope_kind,
    );
    let child_key = parent_key
        .derive_child(ChildIdempotencyKeyParams {
            child_scope_kind,
            child_identity_label: label.as_bytes(),
            issued_at_unix_millis: base_obs.observed_at_unix_millis(),
        })
        .map_err(QuorumViewError::IdempotencyPrimitives)?;
    Ok(ChainReadObservationContext::from_validated(
        ValidatedChainReadObservationContextParams {
            observation_clock: base_obs.observation_clock(),
            stage_idempotency_key: Some(child_key),
            fencing_token: base_obs.fencing_token(),
            input_fingerprint: base_obs.input_fingerprint(),
        },
    ))
}

pub(super) fn is_caller_input_or_scope_refusal(err: &ChainError) -> bool {
    if err.disposition() != ChainDisposition::ValueRefusal {
        return false;
    }
    matches!(
        err.refusal_detail(),
        Some(
            ChainRefusalDetail::AccessScopeViolation { .. }
                | ChainRefusalDetail::ReceiptFormRefusal {
                    slot: ChainReceiptSlot::Input(_),
                    ..
                }
        )
    )
}

pub(super) fn is_lagging_head_error(err: &ChainError) -> bool {
    if err.disposition() != ChainDisposition::ValueRefusal {
        return false;
    }
    if err.member_source().is_some() {
        return true;
    }
    matches!(
        err.refusal_detail(),
        Some(ChainRefusalDetail::QuorumVerification(q))
            if q.failure_kind() == ChainQuorumFailureKind::InsufficientSettlementTier
    )
}

pub(super) fn build_divergent_state_error(
    operation: ChainOperation,
    reference: SettlementReference,
    agreeing_count: NonZeroU8,
    dissenting_count: NonZeroU8,
    observation_context: ChainReadObservationContext,
) -> QuorumViewError {
    let quorum = ChainQuorumRefusal::from_valid(ValidChainQuorumRefusalParams {
        refusal: ValidChainQuorumRefusal::DivergentState {
            operation,
            reference,
            agreeing_endpoint_count: agreeing_count,
            dissenting_endpoint_count: dissenting_count,
        },
    });
    QuorumViewError::Chain(Box::new(ChainError::from_valid(ChainValidErrorParams {
        envelope: ChainValidFailureEnvelope::QuorumRefusal {
            disposition: ChainPreEffectDisposition::ValueRefusal,
            quorum,
            recovered_input: None,
        },
        observation_context: Some(observation_context),
    })))
}

pub(super) fn build_insufficient_agreement_error(
    chain_identifier: ChainIdentifier,
    operation: ChainOperation,
    configured_endpoint_count: u8,
    reachable_endpoint_count: u8,
    highest_agreement_count: u8,
    transport_prevented_quorum: bool,
    observation_context: ChainReadObservationContext,
) -> QuorumViewError {
    let counts = match VerifiedInsufficientQuorumAgreement::try_new(
        VerifiedInsufficientQuorumAgreementConstructorParams {
            configured_endpoint_count,
            reachable_endpoint_count,
            highest_agreement_count,
        },
    ) {
        Ok(c) => c,
        Err(violation) => return QuorumViewError::ChainInvariant(violation),
    };
    let disposition = if transport_prevented_quorum {
        ChainPreEffectDisposition::PreEffectFailure
    } else {
        ChainPreEffectDisposition::ValueRefusal
    };
    let quorum = ChainQuorumRefusal::from_valid(ValidChainQuorumRefusalParams {
        refusal: ValidChainQuorumRefusal::InsufficientAgreement {
            chain_identifier,
            operation,
            counts,
        },
    });
    QuorumViewError::Chain(Box::new(ChainError::from_valid(ChainValidErrorParams {
        envelope: ChainValidFailureEnvelope::QuorumRefusal {
            disposition,
            quorum,
            recovered_input: None,
        },
        observation_context: Some(observation_context),
    })))
}

pub(super) fn build_reorg_error(
    operation: ChainOperation,
    superseded_reference: SettlementReference,
    replacement: Option<SettlementReference>,
    observation_context: ChainReadObservationContext,
) -> QuorumViewError {
    let reorg = match replacement {
        Some(replacement_reference) => {
            match VerifiedReorgReplacement::try_new(VerifiedReorgReplacementConstructorParams {
                superseded_reference,
                replacement_reference,
            }) {
                Ok(verified) => ValidQuorumReorg::Replaced(verified),
                Err(_) => ValidQuorumReorg::Unreplaced {
                    superseded_reference,
                },
            }
        }
        None => ValidQuorumReorg::Unreplaced {
            superseded_reference,
        },
    };
    let quorum = ChainQuorumRefusal::from_valid(ValidChainQuorumRefusalParams {
        refusal: ValidChainQuorumRefusal::SupersededByReorg { operation, reorg },
    });
    QuorumViewError::Chain(Box::new(ChainError::from_valid(ChainValidErrorParams {
        envelope: ChainValidFailureEnvelope::QuorumRefusal {
            disposition: ChainPreEffectDisposition::ValueRefusal,
            quorum,
            recovered_input: None,
        },
        observation_context: Some(observation_context),
    })))
}

pub(super) fn build_invalid_pq_proof_error(
    operation: ChainOperation,
    agreed_reference: SettlementReference,
    target_is_receipts: bool,
    proof_byte_length: usize,
    observation_context: ChainReadObservationContext,
) -> QuorumViewError {
    let Some(pq_roots) = agreed_reference.header_roots().chain_pq_multi_root() else {
        return QuorumViewError::ChainInvariant(
            crate::error::ChainErrorInvariantViolation::QuorumProofRequiresChainPqCtMerkle,
        );
    };
    let root_bytes = if target_is_receipts {
        pq_roots.receipts_root_64b
    } else {
        pq_roots.state_root_64b
    };
    let ct_root =
        match CtMerkle512Root::try_new(CtMerkle512RootConstructorParams { bytes: root_bytes }) {
            Ok(root) => root,
            Err(err) => {
                return QuorumViewError::LedgerViews(Box::new(
                    ChainLedgerViewError::MerkleCommitment(err),
                ));
            }
        };
    let merkle_root = ct_root.into_merkle_root();
    let proof_target = if target_is_receipts {
        ChainQuorumProofTarget::ReceiptsEventLog {
            receipts_root: merkle_root,
            proof_byte_length,
        }
    } else {
        ChainQuorumProofTarget::CtJmtStateRoot {
            state_root: merkle_root,
            proof_byte_length,
        }
    };
    let verified_target =
        match VerifiedChainPqProofTarget::try_new(VerifiedChainPqProofTargetConstructorParams {
            reference: agreed_reference,
            proof_target,
        }) {
            Ok(t) => t,
            Err(violation) => return QuorumViewError::ChainInvariant(violation),
        };
    let quorum = ChainQuorumRefusal::from_valid(ValidChainQuorumRefusalParams {
        refusal: ValidChainQuorumRefusal::InvalidProof {
            operation,
            target: verified_target,
        },
    });
    QuorumViewError::Chain(Box::new(ChainError::from_valid(ChainValidErrorParams {
        envelope: ChainValidFailureEnvelope::QuorumRefusal {
            disposition: ChainPreEffectDisposition::ValueRefusal,
            quorum,
            recovered_input: None,
        },
        observation_context: Some(observation_context),
    })))
}

pub(super) fn validate_chain_pq_proof_output(
    agreed_reference: SettlementReference,
    output: &VerifyStateAndEventProofsOutput,
    state_slot_queries: &[StateProofSlotQuery],
    event_log_queries: &[ReceiptEventFilterQuery],
    supplied_proof_bundle: Option<&VerifiedChainProofBundle>,
) -> ValidateChainPqProofOutputReturn {
    let default_is_receipts = state_slot_queries.is_empty() && !event_log_queries.is_empty();
    let default_err = InvalidPqProofTargetSummary {
        target_is_receipts: default_is_receipts,
        proof_byte_length: 0,
    };
    if output.verification.settlement_reference() != agreed_reference {
        return Err(default_err);
    }
    let Some(bundle) = output.verification.chain_pq_bundle() else {
        return Err(default_err);
    };
    if agreed_reference
        .header_roots()
        .chain_pq_multi_root()
        .is_none()
        || bundle.settlement_reference() != &agreed_reference
    {
        return Err(default_err);
    }
    if let Some(supplied) = supplied_proof_bundle
        && bundle != supplied
    {
        return Err(default_err);
    }
    for sp in bundle.state_proofs() {
        let Some(total) = sp
            .jmt_proof_bytes()
            .len()
            .checked_add(sp.ancestry_mmr_peak_bytes().len())
        else {
            return Err(InvalidPqProofTargetSummary {
                target_is_receipts: false,
                proof_byte_length: usize::MAX,
            });
        };
        if sp.settlement_reference() != &agreed_reference
            || sp.jmt_proof_bytes().is_empty()
            || total > MAX_CT_PROOF_PACKET_BYTES
            || total >= CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES
        {
            return Err(InvalidPqProofTargetSummary {
                target_is_receipts: false,
                proof_byte_length: total,
            });
        }
    }
    for ep in bundle.event_proofs() {
        let len = ep.receipt_merkle_proof_bytes().len();
        if ep.settlement_reference() != &agreed_reference
            || len == 0
            || len > MAX_CT_PROOF_PACKET_BYTES
            || len >= CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES
        {
            return Err(InvalidPqProofTargetSummary {
                target_is_receipts: true,
                proof_byte_length: len,
            });
        }
    }
    for sq in state_slot_queries {
        let matched = bundle.state_proofs().iter().any(|sp| {
            sp.target_principal_64b() == &sq.account_principal
                && sp.slot_key_64b() == &sq.storage_slot_key_64b
        });
        if !matched {
            return Err(InvalidPqProofTargetSummary {
                target_is_receipts: false,
                proof_byte_length: 0,
            });
        }
    }
    for eq in event_log_queries {
        let matched = bundle.event_proofs().iter().any(|ep| {
            ep.emitting_contract_64b() == &eq.emitting_contract
                && ep.topics_64b().first() == eq.topic_filters.first()
        });
        if !matched {
            return Err(InvalidPqProofTargetSummary {
                target_is_receipts: true,
                proof_byte_length: 0,
            });
        }
    }
    Ok(bundle.clone())
}

fn rebind_attempt_context(
    attempt: &AttemptContext,
    agreed_reference: SettlementReference,
) -> InternalQuorumResult<AttemptContext> {
    AttemptContext::try_new(AttemptContextConstructorParams {
        asset_root: *attempt.asset_root(),
        deployment_id: attempt.deployment_id().clone(),
        entitlement_contract: attempt.entitlement_contract().clone(),
        entitlement_id: attempt.entitlement_id().clone(),
        holder_principal: attempt.holder_principal().clone(),
        bound_handshake_key: attempt.bound_handshake_key().clone(),
        credential_interval: attempt.credential_interval().clone(),
        settlement_reference: agreed_reference,
    })
    .map_err(|err| QuorumViewError::LedgerViews(Box::new(err)))
}

pub(super) fn build_primary_call_input(
    query: &QuorumReadQuery,
    selection: &QuorumReferenceSelection,
    agreed_reference: SettlementReference,
) -> InternalQuorumResult<ChainCallInput<'static>> {
    match query {
        QuorumReadQuery::SingleAuthorization { attempt_context } => {
            let bound = match selection {
                QuorumReferenceSelection::DiscoverCommonHead { .. } => {
                    rebind_attempt_context(attempt_context, agreed_reference)?
                }
                QuorumReferenceSelection::PinnedCheckpoint { .. } => attempt_context.clone(),
            };
            Ok(ChainCallInput::EvaluateAuthorization {
                reference: agreed_reference,
                attempt_context: bound,
            })
        }
        QuorumReadQuery::AuthorizationBatch {
            contexts,
            page_offset,
            max_page_items,
        } => {
            let bound_contexts = match selection {
                QuorumReferenceSelection::DiscoverCommonHead { .. } => {
                    let mut out = Vec::with_capacity(contexts.len());
                    for ctx in contexts {
                        out.push(rebind_attempt_context(ctx, agreed_reference)?);
                    }
                    out
                }
                QuorumReferenceSelection::PinnedCheckpoint { .. } => contexts.clone(),
            };
            let batch_request = AuthorizationEvaluationBatchRequest::try_new(
                AuthorizationEvaluationBatchRequestConstructorParams {
                    settlement_reference: agreed_reference,
                    page_offset: *page_offset,
                    max_page_items: *max_page_items,
                    contexts: bound_contexts,
                },
            )
            .map_err(|err| QuorumViewError::LedgerViews(Box::new(err)))?;
            Ok(ChainCallInput::EvaluateAuthorizationBatch { batch_request })
        }
        QuorumReadQuery::DeploymentAndLocators { deployment_id } => {
            Ok(ChainCallInput::ReadDeploymentAndLocators {
                reference: agreed_reference,
                deployment_id: deployment_id.clone(),
            })
        }
        QuorumReadQuery::AssetSupplyAndParameterSets { target } => {
            Ok(ChainCallInput::ReadAssetSupplyAndParameterSets {
                reference: agreed_reference,
                query: target.clone(),
            })
        }
        QuorumReadQuery::EntitlementTransitionsAndLocks {
            entitlement_contract,
            entitlement_id,
            target_interval,
        } => Ok(ChainCallInput::ReadEntitlementTransitionsAndLocks {
            reference: agreed_reference,
            entitlement_contract: entitlement_contract.clone(),
            entitlement_id: entitlement_id.clone(),
            target_interval: target_interval.clone(),
        }),
        QuorumReadQuery::GrantRequestsBatch {
            include_closed_requests,
            asset_root,
            requester_filter,
            page_offset,
            max_page_items,
        } => Ok(ChainCallInput::ReadGrantRequestsBatch {
            include_closed_requests: *include_closed_requests,
            reference: agreed_reference,
            asset_root: *asset_root,
            requester_filter: requester_filter.clone(),
            page_offset: *page_offset,
            max_page_items: *max_page_items,
        }),
        QuorumReadQuery::AccountAndEnvelopeKeys {
            suite_filter,
            account_principal,
        } => Ok(ChainCallInput::ReadAccountAndEnvelopeKeys {
            suite_filter: suite_filter.clone(),
            reference: agreed_reference,
            account_principal: account_principal.clone(),
        }),
        QuorumReadQuery::StateAndEventProofs {
            state_slot_queries,
            event_log_queries,
            supplied_proof_bundle,
        } => Ok(ChainCallInput::VerifyStateAndEventProofs {
            reference: agreed_reference,
            state_slot_queries: state_slot_queries.clone(),
            event_log_queries: event_log_queries.clone(),
            supplied_proof_bundle: supplied_proof_bundle.clone(),
        }),
        QuorumReadQuery::ArchiveEnvelopeRecovery { lookup_key } => {
            Ok(ChainCallInput::RecoverArchiveEnvelope {
                minimum_reference: Some(agreed_reference),
                lookup_key: lookup_key.clone(),
            })
        }
        QuorumReadQuery::SettlementHead | QuorumReadQuery::ReferenceTierInspection => {
            Ok(ChainCallInput::CurrentSettlementReference {
                target_tier: agreed_reference.settlement_tier(),
            })
        }
    }
}

pub(super) fn map_call_output_to_verified(output: ChainCallOutput) -> Option<QuorumVerifiedOutput> {
    match output {
        ChainCallOutput::CurrentSettlementReference(v) => {
            Some(QuorumVerifiedOutput::SettlementHead(v))
        }
        ChainCallOutput::InspectReferenceTier(v) => {
            Some(QuorumVerifiedOutput::ReferenceTierInspection(v))
        }
        ChainCallOutput::EvaluateAuthorization(v) => {
            Some(QuorumVerifiedOutput::SingleAuthorization(v))
        }
        ChainCallOutput::EvaluateAuthorizationBatch(v) => {
            Some(QuorumVerifiedOutput::AuthorizationBatch(v))
        }
        ChainCallOutput::ReadDeploymentAndLocators(v) => {
            Some(QuorumVerifiedOutput::DeploymentAndLocators(v))
        }
        ChainCallOutput::ReadAssetSupplyAndParameterSets(v) => {
            Some(QuorumVerifiedOutput::AssetSupplyAndParameterSets(v))
        }
        ChainCallOutput::ReadEntitlementTransitionsAndLocks(v) => {
            Some(QuorumVerifiedOutput::EntitlementTransitionsAndLocks(v))
        }
        ChainCallOutput::ReadGrantRequestsBatch(v) => {
            Some(QuorumVerifiedOutput::GrantRequestsBatch(v))
        }
        ChainCallOutput::ReadAccountAndEnvelopeKeys(v) => {
            Some(QuorumVerifiedOutput::AccountAndEnvelopeKeys(v))
        }
        ChainCallOutput::VerifyStateAndEventProofs(v) => {
            Some(QuorumVerifiedOutput::StateAndEventProofs(v))
        }
        ChainCallOutput::RecoverArchiveEnvelope(v) => {
            Some(QuorumVerifiedOutput::ArchiveEnvelopeRecovery(v))
        }
        ChainCallOutput::EstimateFeeAndResources(_) => None,
    }
}

pub(super) fn count_reachable(trackers: &[EndpointTracker]) -> u8 {
    let count = trackers
        .iter()
        .filter(|t| t.disposition != QuorumEndpointDisposition::TransportUnreachable)
        .count();
    u8::try_from(count).unwrap_or(u8::MAX)
}

pub(super) fn transport_prevented_quorum(
    trackers: &[EndpointTracker],
    agreeing_count: usize,
) -> bool {
    let transport_down = trackers
        .iter()
        .filter(|t| t.disposition == QuorumEndpointDisposition::TransportUnreachable)
        .count();
    transport_down > 0
        && agreeing_count
            .checked_add(transport_down)
            .is_some_and(|sum| sum >= usize::from(REQUIRED_QUORUM_AGREEMENT_COUNT))
}

pub(super) fn extract_reorg_from_chain_error(
    err: &ChainError,
) -> Option<ExtractedReorgReplacement> {
    if let Some(ChainRefusalDetail::QuorumVerification(quorum)) = err.refusal_detail()
        && let ChainQuorumRefusalDetail::ReferenceSupersededByReorg {
            replacement_reference,
            ..
        } = quorum.detail()
    {
        return Some(ExtractedReorgReplacement {
            replacement_reference: replacement_reference.as_deref().copied(),
        });
    }
    None
}

/// Lock-free pure-`std` concurrent future joiner polling all bounded per-endpoint futures without holding any lock guard across `.await`.
pub(super) struct JoinAll<'a, T> {
    pending: Vec<Option<BoxedSendFuture<'a, T>>>,
    results: Vec<Option<T>>,
}

impl<'a, T> JoinAll<'a, T> {
    pub(super) fn new(futures: BoxedSendFutureVec<'a, T>) -> Self {
        let len = futures.len();
        let mut results = Vec::with_capacity(len);
        for _ in 0..len {
            results.push(None);
        }
        let pending = futures.into_iter().map(Some).collect();
        Self { pending, results }
    }
}

impl<T: Unpin> Future for JoinAll<'_, T> {
    type Output = Vec<T>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut all_ready = true;
        for (slot, out) in this.pending.iter_mut().zip(this.results.iter_mut()) {
            if let Some(fut) = slot.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Ready(value) => {
                        *out = Some(value);
                        *slot = None;
                    }
                    Poll::Pending => {
                        all_ready = false;
                    }
                }
            }
        }
        if all_ready {
            let collected = this.results.drain(..).flatten().collect();
            Poll::Ready(collected)
        } else {
            Poll::Pending
        }
    }
}
