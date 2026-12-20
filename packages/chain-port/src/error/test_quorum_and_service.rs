//! Unit tests for `2`-of-`3` quorum proof/refusal invariant refusals and pre-fold [`ServiceDeclarationRefusal`] invariant refusals.

use protocol_products::compatibility_suite::{
    MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    PrincipalIdView, ProtocolBytes64PrincipalView, SettlementTierIdentifier, build_principal_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use crate::declaration::ChainOperation;
use crate::ledger_views::{
    ChainIdentifier, SettlementReferenceOverrides, build_settlement_reference,
};

use super::interface::ChainErrorInvariantViolation;
use super::interface_quorum::{
    ChainQuorumProofTarget, ChainQuorumRefusal, ChainQuorumRefusalDetail,
    VerifiedChainPqProofTarget, VerifiedInsufficientQuorumAgreement,
    VerifiedInsufficientSettlementTier, VerifiedReorgReplacement, VerifiedStaleQuorumReference,
};
use super::interface_service::{
    ServiceDeclarationFailureDetail, ServiceDeclarationRefusal, VerifiedQuorumReadinessDeficit,
    VerifiedUnreachableEndpoints,
};
use super::mock::{
    ChainQuorumRefusalConstructorParamsOverrides,
    VerifiedChainPqProofTargetConstructorParamsOverrides,
    VerifiedInsufficientQuorumAgreementConstructorParamsOverrides,
    VerifiedInsufficientSettlementTierConstructorParamsOverrides,
    VerifiedReorgReplacementConstructorParamsOverrides,
    VerifiedStaleQuorumReferenceConstructorParamsOverrides,
    build_chain_quorum_refusal_constructor_params,
    build_verified_chain_pq_proof_target_constructor_params,
    build_verified_insufficient_quorum_agreement_constructor_params,
    build_verified_insufficient_settlement_tier_constructor_params,
    build_verified_reorg_replacement_constructor_params,
    build_verified_stale_quorum_reference_constructor_params,
};
use super::mock_service_and_error::{
    ServiceDeclarationRefusalConstructorParamsOverrides,
    VerifiedQuorumReadinessDeficitConstructorParamsOverrides,
    VerifiedUnreachableEndpointsConstructorParamsOverrides,
    build_service_declaration_refusal_constructor_params,
    build_verified_quorum_readiness_deficit_constructor_params,
    build_verified_unreachable_endpoints_constructor_params,
};

/// Covers: XA-06, BRANCH-QUORUM-REFUSAL-INVARIANT-VIOLATION
/// Contract: quorum proof constructors and ChainQuorumRefusal::try_new reject cross-chain references, inconsistent or satisfied 2-of-3 counts, zero divergence counts, Base or non-CT-Merkle proof targets, non-violated tau_soft bounds, identical/cross-chain reorgs, and already-satisfied settlement tiers.
/// Arrange: invalid inputs spanning all seven quorum ChainErrorInvariantViolation variants.
/// Act: invoke each quorum proof try_new and ChainQuorumRefusal::try_new.
/// Assert: each invalid case returns its exact expected ChainErrorInvariantViolation variant.
#[test]
fn quorum_refusal_and_proof_constructors_reject_invariant_violations() {
    // Arrange
    let base_ref = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        block_height: Some(100),
        settlement_tier: Some(SettlementTierIdentifier::Soft),
        ..SettlementReferenceOverrides::default()
    });
    let pq_ref = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        block_height: Some(200),
        settlement_tier: Some(SettlementTierIdentifier::Hard),
        ..SettlementReferenceOverrides::default()
    });
    let ct_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0x33_u8; 64]),
    });
    let mut blake_bytes = [0_u8; 64];
    blake_bytes[..32].fill(0x55_u8);
    let blake_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        bytes: Some(blake_bytes),
    });

    // Act
    let zero_configured = VerifiedInsufficientQuorumAgreement::try_new(
        build_verified_insufficient_quorum_agreement_constructor_params(
            VerifiedInsufficientQuorumAgreementConstructorParamsOverrides {
                configured_endpoint_count: Some(0),
                reachable_endpoint_count: Some(0),
                highest_agreement_count: Some(0),
            },
        ),
    );
    let satisfied_quorum = VerifiedInsufficientQuorumAgreement::try_new(
        build_verified_insufficient_quorum_agreement_constructor_params(
            VerifiedInsufficientQuorumAgreementConstructorParamsOverrides {
                configured_endpoint_count: Some(3),
                reachable_endpoint_count: Some(2),
                highest_agreement_count: Some(2),
            },
        ),
    );
    let base_proof_target = VerifiedChainPqProofTarget::try_new(
        build_verified_chain_pq_proof_target_constructor_params(
            VerifiedChainPqProofTargetConstructorParamsOverrides {
                reference: Some(base_ref),
                proof_target: Some(ChainQuorumProofTarget::CtJmtStateRoot {
                    state_root: ct_root,
                    proof_byte_length: 1_024,
                }),
            },
        ),
    );
    let blake_proof_target = VerifiedChainPqProofTarget::try_new(
        build_verified_chain_pq_proof_target_constructor_params(
            VerifiedChainPqProofTargetConstructorParamsOverrides {
                reference: Some(pq_ref),
                proof_target: Some(ChainQuorumProofTarget::ReceiptsEventLog {
                    receipts_root: blake_root,
                    proof_byte_length: 1_024,
                }),
            },
        ),
    );
    let within_tau_soft = VerifiedStaleQuorumReference::try_new(
        build_verified_stale_quorum_reference_constructor_params(
            VerifiedStaleQuorumReferenceConstructorParamsOverrides {
                reference: Some(base_ref),
                observed_age_seconds: Some(300),
                tau_soft_seconds: Some(300),
            },
        ),
    );
    let oversized_tau_soft = VerifiedStaleQuorumReference::try_new(
        build_verified_stale_quorum_reference_constructor_params(
            VerifiedStaleQuorumReferenceConstructorParamsOverrides {
                reference: Some(base_ref),
                observed_age_seconds: Some(90_000),
                tau_soft_seconds: Some(MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS.saturating_add(1)),
            },
        ),
    );
    let identical_reorg =
        VerifiedReorgReplacement::try_new(build_verified_reorg_replacement_constructor_params(
            VerifiedReorgReplacementConstructorParamsOverrides {
                superseded_reference: Some(base_ref),
                replacement_reference: Some(base_ref),
            },
        ));
    let cross_chain_reorg =
        VerifiedReorgReplacement::try_new(build_verified_reorg_replacement_constructor_params(
            VerifiedReorgReplacementConstructorParamsOverrides {
                superseded_reference: Some(base_ref),
                replacement_reference: Some(pq_ref),
            },
        ));
    let satisfied_tier = VerifiedInsufficientSettlementTier::try_new(
        build_verified_insufficient_settlement_tier_constructor_params(
            VerifiedInsufficientSettlementTierConstructorParamsOverrides {
                reference: Some(pq_ref),
                required_minimum_tier: Some(SettlementTierIdentifier::Soft),
            },
        ),
    );
    let chain_mismatch =
        ChainQuorumRefusal::try_new(build_chain_quorum_refusal_constructor_params(
            ChainQuorumRefusalConstructorParamsOverrides {
                chain_identifier: Some(ChainIdentifier::ChainPq),
                operation: Some(ChainOperation::EvaluateAuthorization),
                detail: Some(ChainQuorumRefusalDetail::DivergentStateAtReference {
                    reference: base_ref,
                    agreeing_endpoint_count: 1,
                    dissenting_endpoint_count: 1,
                }),
            },
        ));
    let zero_dissenting =
        ChainQuorumRefusal::try_new(build_chain_quorum_refusal_constructor_params(
            ChainQuorumRefusalConstructorParamsOverrides {
                chain_identifier: Some(ChainIdentifier::Base),
                operation: Some(ChainOperation::EvaluateAuthorization),
                detail: Some(ChainQuorumRefusalDetail::DivergentStateAtReference {
                    reference: base_ref,
                    agreeing_endpoint_count: 2,
                    dissenting_endpoint_count: 0,
                }),
            },
        ));

    // Assert
    assert_eq!(
        zero_configured,
        Err(ChainErrorInvariantViolation::QuorumEndpointCountsInconsistent)
    );
    assert_eq!(
        satisfied_quorum,
        Err(ChainErrorInvariantViolation::QuorumEndpointCountsInconsistent)
    );
    assert_eq!(
        base_proof_target,
        Err(ChainErrorInvariantViolation::QuorumProofRequiresChainPqCtMerkle)
    );
    assert_eq!(
        blake_proof_target,
        Err(ChainErrorInvariantViolation::QuorumProofRequiresChainPqCtMerkle)
    );
    assert_eq!(
        within_tau_soft,
        Err(ChainErrorInvariantViolation::QuorumStalenessBoundsNotViolated)
    );
    assert_eq!(
        oversized_tau_soft,
        Err(ChainErrorInvariantViolation::QuorumStalenessBoundsNotViolated)
    );
    assert_eq!(
        identical_reorg,
        Err(ChainErrorInvariantViolation::QuorumReorgReplacementInvalid)
    );
    assert_eq!(
        cross_chain_reorg,
        Err(ChainErrorInvariantViolation::QuorumReorgReplacementInvalid)
    );
    assert_eq!(
        satisfied_tier,
        Err(ChainErrorInvariantViolation::QuorumSettlementTierAlreadySatisfied)
    );
    assert_eq!(
        chain_mismatch,
        Err(ChainErrorInvariantViolation::QuorumReferenceChainMismatch)
    );
    assert_eq!(
        zero_dissenting,
        Err(ChainErrorInvariantViolation::QuorumDivergenceCountsInvalid)
    );
} // quorum_refusal_and_proof_constructors_reject_invariant_violations

/// Covers: IC-05, BRANCH-SERVICE-DECLARATION-REFUSAL-INVARIANT-VIOLATION
/// Contract: pre-fold endpoint/quorum proof constructors and ServiceDeclarationRefusal::try_new reject contradictory reachability, chain-ID mismatch, contract-principal width mismatch, PostQuantumOnly on Base, and already-satisfied quorum readiness with ServiceDeclarationInvariantInvalid.
/// Arrange: invalid inputs for every pre-fold invariant branch.
/// Act: invoke VerifiedUnreachableEndpoints::try_new, VerifiedQuorumReadinessDeficit::try_new, and ServiceDeclarationRefusal::try_new.
/// Assert: every call returns Err(ChainErrorInvariantViolation::ServiceDeclarationInvariantInvalid).
#[test]
fn service_declaration_refusal_rejects_contradictory_invariants() {
    // Arrange
    let pq_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            ProtocolBytes64PrincipalView {
                bytes: [0x21_u8; BYTES64_IDENTIFIER_BYTES],
            },
        )),
    });
    let bad_details = [
        (
            "chain_id_mismatch_expected_chain",
            ServiceDeclarationFailureDetail::ChainIdMismatch {
                expected_chain: ChainIdentifier::ChainPq,
                observed_chain_id: Some(8_453),
            },
        ),
        (
            "contract_binding_wrong_principal_form",
            ServiceDeclarationFailureDetail::ContractBindingInvalid {
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                contract_principal: None,
            },
        ),
        (
            "contract_binding_principal_width_mismatch",
            ServiceDeclarationFailureDetail::ContractBindingInvalid {
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                contract_principal: Some(pq_principal),
            },
        ),
        (
            "base_rejects_post_quantum_only_release",
            ServiceDeclarationFailureDetail::CapabilityPolicyViolation {
                release_form: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
                hash_card_form: None,
                declaration_error: None,
            },
        ),
    ];

    // Act
    let zero_unreachable = VerifiedUnreachableEndpoints::try_new(
        build_verified_unreachable_endpoints_constructor_params(
            VerifiedUnreachableEndpointsConstructorParamsOverrides {
                configured_endpoint_count: Some(0),
                reachable_endpoint_count: Some(0),
            },
        ),
    );
    let over_reachable = VerifiedUnreachableEndpoints::try_new(
        build_verified_unreachable_endpoints_constructor_params(
            VerifiedUnreachableEndpointsConstructorParamsOverrides {
                configured_endpoint_count: Some(2),
                reachable_endpoint_count: Some(3),
            },
        ),
    );
    let satisfied_readiness = VerifiedQuorumReadinessDeficit::try_new(
        build_verified_quorum_readiness_deficit_constructor_params(
            VerifiedQuorumReadinessDeficitConstructorParamsOverrides {
                configured_endpoint_count: Some(3),
                agreeing_endpoint_count: Some(2),
                required_endpoint_count: Some(2),
            },
        ),
    );
    let under_required = VerifiedQuorumReadinessDeficit::try_new(
        build_verified_quorum_readiness_deficit_constructor_params(
            VerifiedQuorumReadinessDeficitConstructorParamsOverrides {
                configured_endpoint_count: Some(3),
                agreeing_endpoint_count: Some(1),
                required_endpoint_count: Some(1),
            },
        ),
    );
    let bad_detail_results: Vec<_> = bad_details
        .into_iter()
        .map(|(case_name, failure_detail)| {
            (
                case_name,
                ServiceDeclarationRefusal::try_new(
                    build_service_declaration_refusal_constructor_params(
                        ServiceDeclarationRefusalConstructorParamsOverrides {
                            chain_identifier: Some(ChainIdentifier::Base),
                            failure_detail: Some(failure_detail),
                            member_source: Some(None),
                        },
                    ),
                ),
            )
        })
        .collect();

    // Assert
    assert_eq!(
        zero_unreachable,
        Err(ChainErrorInvariantViolation::ServiceDeclarationInvariantInvalid)
    );
    assert_eq!(
        over_reachable,
        Err(ChainErrorInvariantViolation::ServiceDeclarationInvariantInvalid)
    );
    assert_eq!(
        satisfied_readiness,
        Err(ChainErrorInvariantViolation::ServiceDeclarationInvariantInvalid)
    );
    assert_eq!(
        under_required,
        Err(ChainErrorInvariantViolation::ServiceDeclarationInvariantInvalid)
    );
    for (case_name, result) in bad_detail_results {
        assert_eq!(
            result,
            Err(ChainErrorInvariantViolation::ServiceDeclarationInvariantInvalid),
            "{case_name}"
        );
    }
} // service_declaration_refusal_rejects_contradictory_invariants
