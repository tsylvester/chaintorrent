//! Unit tests proving lock-free head convergence, same-height equivocation, reorganization supersession, `Chain_PQ` header-proof verification failures, and same-reference state divergence for [`super::read_quorum_view`].

use std::num::NonZeroU8;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{IdempotencyPrimitiveError, IdempotencyScopeKind};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides, SettlementTierIdentifier,
    build_deployment_id,
};
use protocol_products::merkle_commitment::{CtMerkle512Root, CtMerkle512RootConstructorParams};

use crate::declaration::ChainOperation;
use crate::error::{
    ChainError, ChainPreEffectDisposition, ChainQuorumProofTarget, ChainQuorumRefusal,
    ChainSafeRecoveryAction, ChainValidErrorParams, ChainValidFailureEnvelope,
    ValidChainQuorumRefusal, ValidChainQuorumRefusalParams, ValidQuorumReorg,
    VerifiedChainPqProofTarget, VerifiedChainPqProofTargetConstructorParams,
    VerifiedInsufficientQuorumAgreement, VerifiedInsufficientQuorumAgreementConstructorParams,
    VerifiedReorgReplacement, VerifiedReorgReplacementConstructorParams,
};
use crate::ledger_views::{ChainIdentifier, ChainReadObservationContext};
use crate::port::{IChainPort, StateProofSlotQuery};

use super::interface::{
    BuiltQuorumCallPair, BuiltQuorumTestDeps, QuorumReadQuery, QuorumReferenceSelection,
    QuorumViewError,
};
use super::read_quorum_view;
use super::test_fixture::{QuorumPortBehavior, QuorumTestChainPort, poll_to_ready};
use super::test_fixture_helpers::{
    QuorumTestCallParams, build_full_declaration, build_keyed_obs_context,
    build_params_and_payload, build_pq_companion_for_registry, build_quorum_deps_with_clock,
    build_ref_at,
};

fn build_three_endpoint_pool(
    chain: ChainIdentifier,
    ep0: Arc<dyn IChainPort>,
    ep1: Arc<dyn IChainPort>,
    ep2: Arc<dyn IChainPort>,
) -> BuiltQuorumTestDeps {
    build_quorum_deps_with_clock(chain, vec![ep0, ep1, ep2], 1_700_000_005_000, 30_000)
}

fn build_quorum_refusal_chain_error(
    disposition: ChainPreEffectDisposition,
    refusal: ValidChainQuorumRefusal,
    observation_context: ChainReadObservationContext,
) -> ChainError {
    ChainError::from_valid(ChainValidErrorParams {
        envelope: ChainValidFailureEnvelope::QuorumRefusal {
            disposition,
            quorum: ChainQuorumRefusal::from_valid(ValidChainQuorumRefusalParams { refusal }),
            recovered_input: None,
        },
        observation_context: Some(observation_context),
    })
}

/// Covers: XA-06@v3, BRANCH-QUORUM-DISCOVER-HEAD-SAME-HEIGHT-FORK-OR-INSUFFICIENT-REACHABLE
/// Contract: read_quorum_view fails closed on same-height header equivocation with DivergentStateAtReference, fails closed when fewer than 2 reachable endpoints satisfy target_tier with InsufficientReachableAgreement, and surfaces IdempotencyPrimitiveError on child-key derivation failure.
/// Arrange: 3-endpoint Base pools with (a) conflicting header roots at identical height 200, (b) 2 unreachable endpoints leaving 1 reachable head, (c) 2 lagging endpoints leaving 1 reachable head, and (d) observation timestamp preceding parent StageIdempotencyKey issue timestamp.
/// Act: invoke read_quorum_view across all four cases under DiscoverCommonHead.
/// Assert: same-height fork yields DivergentStateAtReference, 2 unreachable yields PreEffectFailure InsufficientReachableAgreement, 2 lagging yields ValueRefusal InsufficientReachableAgreement, and child-key precedence yields IdempotencyPrimitives(ChildTimestampPrecedesParent).
#[test]
fn discover_head_refuses_same_height_fork_insufficient_reachable_and_child_key_regression() {
    // Arrange
    let ref_a = build_ref_at(
        ChainIdentifier::Base,
        200,
        SettlementTierIdentifier::Soft,
        1_700_000_000,
        0x11,
    );
    let ref_b_fork = build_ref_at(
        ChainIdentifier::Base,
        200,
        SettlementTierIdentifier::Soft,
        1_700_000_000,
        0x77,
    );

    let BuiltQuorumTestDeps {
        deps: fork_deps,
        substitute: _sub1,
        clock_plan_params: clock_plan,
    } = build_three_endpoint_pool(
        ChainIdentifier::Base,
        QuorumTestChainPort::healthy(ChainIdentifier::Base, ref_a),
        QuorumTestChainPort::healthy(ChainIdentifier::Base, ref_b_fork),
        QuorumTestChainPort::healthy(ChainIdentifier::Base, ref_a),
    );
    let unreach_deps = build_three_endpoint_pool(
        ChainIdentifier::Base,
        QuorumTestChainPort::healthy(ChainIdentifier::Base, ref_a),
        QuorumTestChainPort::with_behavior(
            ChainIdentifier::Base,
            QuorumPortBehavior::TransportUnreachable,
        ),
        QuorumTestChainPort::with_behavior(
            ChainIdentifier::Base,
            QuorumPortBehavior::TransportUnreachable,
        ),
    )
    .deps;
    let lagging_deps = build_three_endpoint_pool(
        ChainIdentifier::Base,
        QuorumTestChainPort::healthy(ChainIdentifier::Base, ref_a),
        QuorumTestChainPort::with_behavior(
            ChainIdentifier::Base,
            QuorumPortBehavior::LaggingTierRefusal,
        ),
        QuorumTestChainPort::with_behavior(
            ChainIdentifier::Base,
            QuorumPortBehavior::LaggingTierRefusal,
        ),
    )
    .deps;
    let BuiltQuorumCallPair {
        params: p_base,
        payload: pl_base,
    } = build_params_and_payload(QuorumTestCallParams {
        chain: ChainIdentifier::Base,
        op: ChainOperation::CurrentSettlementReference,
        clock_plan_params: clock_plan,
        tau_soft_seconds: 30,
        reference: ref_a,
        selection: QuorumReferenceSelection::DiscoverCommonHead {
            target_tier: SettlementTierIdentifier::Soft,
        },
        query: QuorumReadQuery::SettlementHead,
        companion: None,
    });
    let base_obs = pl_base.observation_context;
    let mut pl_child_err = pl_base.clone();
    pl_child_err.observation_context = build_keyed_obs_context(
        ref_a,
        1_700_000_000_500,
        1_700_000_010_000,
        IdempotencyScopeKind::StageExecution,
    );
    let two_nz = match NonZeroU8::new(2) {
        Some(n) => n,
        None => unreachable!("2 is nonzero"),
    };
    let expected_fork_chain_err = build_quorum_refusal_chain_error(
        ChainPreEffectDisposition::ValueRefusal,
        ValidChainQuorumRefusal::DivergentState {
            operation: ChainOperation::CurrentSettlementReference,
            reference: ref_a,
            agreeing_endpoint_count: two_nz,
            dissenting_endpoint_count: NonZeroU8::MIN,
        },
        base_obs,
    );
    let unreach_counts = match VerifiedInsufficientQuorumAgreement::try_new(
        VerifiedInsufficientQuorumAgreementConstructorParams {
            configured_endpoint_count: 3,
            reachable_endpoint_count: 1,
            highest_agreement_count: 1,
        },
    ) {
        Ok(c) => c,
        Err(err) => unreachable!("valid unreach counts: {err}"),
    };
    let expected_unreach_chain_err = build_quorum_refusal_chain_error(
        ChainPreEffectDisposition::PreEffectFailure,
        ValidChainQuorumRefusal::InsufficientAgreement {
            chain_identifier: ChainIdentifier::Base,
            operation: ChainOperation::CurrentSettlementReference,
            counts: unreach_counts,
        },
        base_obs,
    );
    let lagging_counts = match VerifiedInsufficientQuorumAgreement::try_new(
        VerifiedInsufficientQuorumAgreementConstructorParams {
            configured_endpoint_count: 3,
            reachable_endpoint_count: 3,
            highest_agreement_count: 1,
        },
    ) {
        Ok(c) => c,
        Err(err) => unreachable!("valid lagging counts: {err}"),
    };
    let expected_lagging_chain_err = build_quorum_refusal_chain_error(
        ChainPreEffectDisposition::ValueRefusal,
        ValidChainQuorumRefusal::InsufficientAgreement {
            chain_identifier: ChainIdentifier::Base,
            operation: ChainOperation::CurrentSettlementReference,
            counts: lagging_counts,
        },
        base_obs,
    );

    // Act
    let fork_res = poll_to_ready(read_quorum_view(
        &fork_deps,
        p_base.clone(),
        pl_base.clone(),
    ));
    let unreach_res = poll_to_ready(read_quorum_view(
        &unreach_deps,
        p_base.clone(),
        pl_base.clone(),
    ));
    let lagging_res = poll_to_ready(read_quorum_view(&lagging_deps, p_base.clone(), pl_base));
    let child_key_res = poll_to_ready(read_quorum_view(&fork_deps, p_base, pl_child_err));

    // Assert
    assert_eq!(
        expected_fork_chain_err.recovery_action(),
        ChainSafeRecoveryAction::EscalateDivergentOrUnprovedQuorum
    );
    assert_eq!(
        fork_res,
        Err(QuorumViewError::Chain(Box::new(expected_fork_chain_err)))
    );
    assert_eq!(
        unreach_res,
        Err(QuorumViewError::Chain(Box::new(expected_unreach_chain_err)))
    );
    assert_eq!(
        lagging_res,
        Err(QuorumViewError::Chain(Box::new(expected_lagging_chain_err)))
    );
    assert_eq!(
        child_key_res,
        Err(QuorumViewError::IdempotencyPrimitives(
            IdempotencyPrimitiveError::ChildTimestampPrecedesParent {
                parent_issued_at_unix_millis: 1_700_000_010_000,
                child_issued_at_unix_millis: 1_700_000_000_500,
            }
        ))
    );
} // discover_head_refuses_same_height_fork_insufficient_reachable_and_child_key_regression

/// Covers: XA-06@v3, BRANCH-QUORUM-REFERENCE-SUPERSEDED-BY-REORG
/// Contract: read_quorum_view fails closed with ReferenceSupersededByReorg carrying Replaced when any reachable endpoint returns InspectReferenceTierOutput with Some(replacement_reference), and Unreplaced when an endpoint surfaces ReferenceSupersededByReorg without replacement.
/// Arrange: 3-endpoint Base pools where endpoint 2 returns (a) InspectReferenceTierOutput with Some(replacement) and (b) QuorumVerification(ReferenceSupersededByReorg) without replacement.
/// Act: invoke read_quorum_view on both pools against PinnedCheckpoint { reference }.
/// Assert: both pools fail closed with ChainQuorumFailureKind::ReferenceSupersededByReorg carrying Some(Box::new(replacement)) and None respectively.
#[test]
fn reference_superseded_by_reorg_fails_closed_with_replaced_and_unreplaced_evidence() {
    // Arrange
    let checkpoint = build_ref_at(
        ChainIdentifier::Base,
        200,
        SettlementTierIdentifier::Soft,
        1_700_000_000,
        0x11,
    );
    let replacement = build_ref_at(
        ChainIdentifier::Base,
        200,
        SettlementTierIdentifier::Soft,
        1_700_000_002,
        0x33,
    );
    let BuiltQuorumTestDeps {
        deps: replaced_deps,
        substitute: _sub1,
        clock_plan_params: clock_plan,
    } = build_three_endpoint_pool(
        ChainIdentifier::Base,
        QuorumTestChainPort::healthy(ChainIdentifier::Base, checkpoint),
        QuorumTestChainPort::healthy(ChainIdentifier::Base, checkpoint),
        QuorumTestChainPort::with_behavior(
            ChainIdentifier::Base,
            QuorumPortBehavior::ReorgReplaced {
                head: checkpoint,
                replacement: Box::new(replacement),
            },
        ),
    );
    let unreplaced_deps = build_three_endpoint_pool(
        ChainIdentifier::Base,
        QuorumTestChainPort::healthy(ChainIdentifier::Base, checkpoint),
        QuorumTestChainPort::healthy(ChainIdentifier::Base, checkpoint),
        QuorumTestChainPort::with_behavior(
            ChainIdentifier::Base,
            QuorumPortBehavior::ReorgUnreplacedError { head: checkpoint },
        ),
    )
    .deps;
    let BuiltQuorumCallPair { params, payload } = build_params_and_payload(QuorumTestCallParams {
        chain: ChainIdentifier::Base,
        op: ChainOperation::CurrentSettlementReference,
        clock_plan_params: clock_plan,
        tau_soft_seconds: 30,
        reference: checkpoint,
        selection: QuorumReferenceSelection::PinnedCheckpoint {
            reference: Box::new(checkpoint),
        },
        query: QuorumReadQuery::SettlementHead,
        companion: None,
    });
    let expected_obs = payload.observation_context;
    let verified_replacement =
        match VerifiedReorgReplacement::try_new(VerifiedReorgReplacementConstructorParams {
            superseded_reference: checkpoint,
            replacement_reference: replacement,
        }) {
            Ok(v) => v,
            Err(err) => unreachable!("distinct same-chain replacement is valid: {err}"),
        };

    // Act
    let replaced_res = poll_to_ready(read_quorum_view(
        &replaced_deps,
        params.clone(),
        payload.clone(),
    ));
    let unreplaced_res = poll_to_ready(read_quorum_view(&unreplaced_deps, params, payload));

    // Assert
    assert_eq!(
        replaced_res,
        Err(QuorumViewError::Chain(Box::new(
            build_quorum_refusal_chain_error(
                ChainPreEffectDisposition::ValueRefusal,
                ValidChainQuorumRefusal::SupersededByReorg {
                    operation: ChainOperation::CurrentSettlementReference,
                    reorg: ValidQuorumReorg::Replaced(verified_replacement),
                },
                expected_obs,
            )
        )))
    );
    assert_eq!(
        unreplaced_res,
        Err(QuorumViewError::Chain(Box::new(
            build_quorum_refusal_chain_error(
                ChainPreEffectDisposition::ValueRefusal,
                ValidChainQuorumRefusal::SupersededByReorg {
                    operation: ChainOperation::CurrentSettlementReference,
                    reorg: ValidQuorumReorg::Unreplaced {
                        superseded_reference: checkpoint,
                    },
                },
                expected_obs,
            )
        )))
    );
} // reference_superseded_by_reorg_fails_closed_with_replaced_and_unreplaced_evidence

/// Covers: XA-06@v3, BRANCH-QUORUM-CHAIN-PQ-PROOF-INVALID-AGAINST-HEADER
/// Contract: on Chain_PQ, read_quorum_view fails closed with InvalidProofAgainstHeader and EscalateDivergentOrUnprovedQuorum when any reachable non-lagging endpoint returns a proof ValueRefusal or omits requested proof packets on StateAndEventProofs or companion proofs.
/// Arrange: 3-endpoint Chain_PQ pools where endpoint 2 (a) returns CorruptChainPqProofValueRefusal on a companion proof for SingleAuthorization and (b) omits the requested state slot query on StateAndEventProofs.
/// Act: invoke read_quorum_view on both Chain_PQ pools.
/// Assert: both return ChainError with ChainQuorumFailureKind::InvalidProofAgainstHeader and ChainSafeRecoveryAction::EscalateDivergentOrUnprovedQuorum carrying the committed state_root_64b.
#[test]
fn chain_pq_invalid_or_incomplete_proof_against_header_fails_closed() {
    // Arrange
    let pq_ref = build_ref_at(
        ChainIdentifier::ChainPq,
        300,
        SettlementTierIdentifier::Soft,
        1_700_000_000,
        0x22,
    );
    let pq_decl = build_full_declaration(ChainIdentifier::ChainPq);
    let companion = build_pq_companion_for_registry(&pq_decl);
    let registry_principal = pq_decl.service_capabilities().registry_contract().clone();

    let BuiltQuorumTestDeps {
        deps: corrupt_deps,
        substitute: _sub1,
        clock_plan_params: clock_plan,
    } = build_three_endpoint_pool(
        ChainIdentifier::ChainPq,
        QuorumTestChainPort::healthy(ChainIdentifier::ChainPq, pq_ref),
        QuorumTestChainPort::healthy(ChainIdentifier::ChainPq, pq_ref),
        QuorumTestChainPort::with_behavior(
            ChainIdentifier::ChainPq,
            QuorumPortBehavior::CorruptChainPqProofValueRefusal { head: pq_ref },
        ),
    );
    let omit_deps = build_three_endpoint_pool(
        ChainIdentifier::ChainPq,
        QuorumTestChainPort::healthy(ChainIdentifier::ChainPq, pq_ref),
        QuorumTestChainPort::healthy(ChainIdentifier::ChainPq, pq_ref),
        QuorumTestChainPort::with_behavior(
            ChainIdentifier::ChainPq,
            QuorumPortBehavior::OmitChainPqProofQuery { head: pq_ref },
        ),
    )
    .deps;

    let BuiltQuorumCallPair {
        params: p_comp,
        payload: pl_comp,
    } = build_params_and_payload(QuorumTestCallParams {
        chain: ChainIdentifier::ChainPq,
        op: ChainOperation::ReadDeploymentAndLocators,
        clock_plan_params: clock_plan,
        tau_soft_seconds: 30,
        reference: pq_ref,
        selection: QuorumReferenceSelection::PinnedCheckpoint {
            reference: Box::new(pq_ref),
        },
        query: QuorumReadQuery::DeploymentAndLocators {
            deployment_id: build_deployment_id(DeploymentIdConstructorParamsOverrides::default()),
        },
        companion: Some(companion),
    });
    let comp_obs = pl_comp.observation_context;
    let BuiltQuorumCallPair {
        params: p_proofs,
        payload: pl_proofs,
    } = build_params_and_payload(QuorumTestCallParams {
        chain: ChainIdentifier::ChainPq,
        op: ChainOperation::VerifyStateAndEventProofs,
        clock_plan_params: clock_plan,
        tau_soft_seconds: 30,
        reference: pq_ref,
        selection: QuorumReferenceSelection::PinnedCheckpoint {
            reference: Box::new(pq_ref),
        },
        query: QuorumReadQuery::StateAndEventProofs {
            state_slot_queries: vec![StateProofSlotQuery {
                account_principal: registry_principal,
                storage_slot_key_64b: [0x42_u8; BYTES64_IDENTIFIER_BYTES],
            }],
            event_log_queries: Vec::new(),
            supplied_proof_bundle: None,
        },
        companion: None,
    });
    let proofs_obs = pl_proofs.observation_context;
    let committed_state_root = match CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
        bytes: [0x23_u8; BYTES64_IDENTIFIER_BYTES],
    }) {
        Ok(r) => r.into_merkle_root(),
        Err(err) => unreachable!("nonzero committed state_root_64b is valid: {err}"),
    };
    let expected_proof_target =
        match VerifiedChainPqProofTarget::try_new(VerifiedChainPqProofTargetConstructorParams {
            reference: pq_ref,
            proof_target: ChainQuorumProofTarget::CtJmtStateRoot {
                state_root: committed_state_root,
                proof_byte_length: 0,
            },
        }) {
            Ok(t) => t,
            Err(err) => unreachable!("valid Chain_PQ state_root_64b target: {err}"),
        };
    let expected_corrupt_err = build_quorum_refusal_chain_error(
        ChainPreEffectDisposition::ValueRefusal,
        ValidChainQuorumRefusal::InvalidProof {
            operation: ChainOperation::ReadDeploymentAndLocators,
            target: expected_proof_target,
        },
        comp_obs,
    );
    let expected_omit_err = build_quorum_refusal_chain_error(
        ChainPreEffectDisposition::ValueRefusal,
        ValidChainQuorumRefusal::InvalidProof {
            operation: ChainOperation::VerifyStateAndEventProofs,
            target: expected_proof_target,
        },
        proofs_obs,
    );

    // Act
    let corrupt_res = poll_to_ready(read_quorum_view(&corrupt_deps, p_comp, pl_comp));
    let omit_res = poll_to_ready(read_quorum_view(&omit_deps, p_proofs, pl_proofs));

    // Assert
    assert_eq!(
        expected_corrupt_err.recovery_action(),
        ChainSafeRecoveryAction::EscalateDivergentOrUnprovedQuorum
    );
    assert_eq!(
        expected_omit_err.recovery_action(),
        ChainSafeRecoveryAction::EscalateDivergentOrUnprovedQuorum
    );
    assert_eq!(
        corrupt_res,
        Err(QuorumViewError::Chain(Box::new(expected_corrupt_err)))
    );
    assert_eq!(
        omit_res,
        Err(QuorumViewError::Chain(Box::new(expected_omit_err)))
    );
} // chain_pq_invalid_or_incomplete_proof_against_header_fails_closed

/// Covers: XA-06@v3, BRANCH-QUORUM-DIVERGENT-STATE-AT-COMMON-REFERENCE
/// Contract: read_quorum_view fails closed with DivergentStateAtReference even when two other nodes agree whenever a third reachable endpoint returns a differing output or a conflicting ValueRefusal at the identical SettlementReference.
/// Arrange: 3-endpoint Base pools at identical reference 200 where endpoint 2 returns (a) a differing ReadDeploymentAndLocatorsOutput (divergence_tag = 7) and (b) ValueRefusalOnPrimaryQuery while endpoints 0 and 1 agree.
/// Act: invoke read_quorum_view on both pools.
/// Assert: both pools fail closed with ChainQuorumFailureKind::DivergentStateAtReference and EscalateDivergentOrUnprovedQuorum.
#[test]
fn same_reference_state_divergence_fails_closed_even_when_two_peers_agree() {
    // Arrange
    let base_ref = build_ref_at(
        ChainIdentifier::Base,
        200,
        SettlementTierIdentifier::Soft,
        1_700_000_000,
        0x11,
    );
    let BuiltQuorumTestDeps {
        deps: diff_deps,
        substitute: _sub1,
        clock_plan_params: clock_plan,
    } = build_three_endpoint_pool(
        ChainIdentifier::Base,
        QuorumTestChainPort::healthy(ChainIdentifier::Base, base_ref),
        QuorumTestChainPort::healthy(ChainIdentifier::Base, base_ref),
        QuorumTestChainPort::with_behavior(
            ChainIdentifier::Base,
            QuorumPortBehavior::Healthy {
                head: base_ref,
                view_tau_soft_seconds: None,
                valid_until_unix_seconds: None,
                divergence_tag: 7,
                pending_polls: 0,
            },
        ),
    );
    let conflict_refusal_deps = build_three_endpoint_pool(
        ChainIdentifier::Base,
        QuorumTestChainPort::healthy(ChainIdentifier::Base, base_ref),
        QuorumTestChainPort::healthy(ChainIdentifier::Base, base_ref),
        QuorumTestChainPort::with_behavior(
            ChainIdentifier::Base,
            QuorumPortBehavior::ValueRefusalOnPrimaryQuery { head: base_ref },
        ),
    )
    .deps;
    let BuiltQuorumCallPair { params, payload } = build_params_and_payload(QuorumTestCallParams {
        chain: ChainIdentifier::Base,
        op: ChainOperation::ReadDeploymentAndLocators,
        clock_plan_params: clock_plan,
        tau_soft_seconds: 30,
        reference: base_ref,
        selection: QuorumReferenceSelection::PinnedCheckpoint {
            reference: Box::new(base_ref),
        },
        query: QuorumReadQuery::DeploymentAndLocators {
            deployment_id: build_deployment_id(DeploymentIdConstructorParamsOverrides::default()),
        },
        companion: None,
    });
    let expected_obs = payload.observation_context;
    let two_nz = match NonZeroU8::new(2) {
        Some(n) => n,
        None => unreachable!("2 is nonzero"),
    };
    let make_expected_div_err = || {
        build_quorum_refusal_chain_error(
            ChainPreEffectDisposition::ValueRefusal,
            ValidChainQuorumRefusal::DivergentState {
                operation: ChainOperation::ReadDeploymentAndLocators,
                reference: base_ref,
                agreeing_endpoint_count: two_nz,
                dissenting_endpoint_count: NonZeroU8::MIN,
            },
            expected_obs,
        )
    };

    // Act
    let diff_res = poll_to_ready(read_quorum_view(
        &diff_deps,
        params.clone(),
        payload.clone(),
    ));
    let conflict_res = poll_to_ready(read_quorum_view(&conflict_refusal_deps, params, payload));

    // Assert
    assert_eq!(
        make_expected_div_err().recovery_action(),
        ChainSafeRecoveryAction::EscalateDivergentOrUnprovedQuorum
    );
    assert_eq!(
        diff_res,
        Err(QuorumViewError::Chain(Box::new(make_expected_div_err())))
    );
    assert_eq!(
        conflict_res,
        Err(QuorumViewError::Chain(Box::new(make_expected_div_err())))
    );
} // same_reference_state_divergence_fails_closed_even_when_two_peers_agree
