//! Unit tests for valid `2`-of-`3` quorum refusal arms (`from_valid`/`try_new`) and valid pre-fold [`ServiceDeclarationRefusal`] arms, opaque member-source downcasting, outer equality, and secret-free diagnostics.

use std::error::Error;
use std::num::NonZeroU8;

use protocol_products::compatibility_suite::{
    DeploymentHashCardFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, PrincipalIdView, build_principal_id,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

use crate::declaration::{ChainDeclarationError, ChainOperation};
use crate::ledger_views::{
    ChainIdentifier, SettlementReferenceOverrides, build_settlement_reference,
};

use super::interface::{
    BaseAdmittedReleaseForm, ChainQuorumFailureKind, ChainSafeRecoveryAction,
    ServiceDeclarationFailureKind,
};
use super::interface_quorum::{
    ChainQuorumRefusal, ValidChainQuorumRefusal, ValidQuorumReorg,
    VerifiedInsufficientQuorumAgreement,
};
use super::interface_service::{
    ServiceDeclarationRefusal, ValidInvalidContractBinding, ValidServiceDeclarationFailure,
    VerifiedQuorumReadinessDeficit, VerifiedUnreachableEndpoints,
};
use super::mock::{
    ChainQuorumRefusalConstructorParamsOverrides, SampleChainMemberError,
    SampleChainMemberErrorOverrides, ValidChainQuorumRefusalParamsOverrides,
    VerifiedChainPqProofTargetOverrides, VerifiedInsufficientQuorumAgreementOverrides,
    VerifiedInsufficientSettlementTierOverrides, VerifiedReorgReplacementOverrides,
    VerifiedStaleQuorumReferenceOverrides, ZeroReachableQuorumParamsOverrides,
    build_chain_quorum_refusal_constructor_params, build_sample_chain_member_error,
    build_valid_chain_quorum_refusal_params, build_verified_chain_pq_proof_target,
    build_verified_insufficient_quorum_agreement, build_verified_insufficient_settlement_tier,
    build_verified_reorg_replacement, build_verified_stale_quorum_reference,
    build_zero_reachable_quorum_params,
};
use super::mock_service_and_error::{
    ServiceDeclarationRefusalConstructorParamsOverrides, ServiceDeclarationRefusalOverrides,
    ValidServiceDeclarationRefusalParamsOverrides, ValidUnreachableEndpointsParamsOverrides,
    VerifiedQuorumReadinessDeficitOverrides, VerifiedUnreachableEndpointsOverrides,
    ZeroAgreeingQuorumReadinessParamsOverrides, build_service_declaration_refusal,
    build_service_declaration_refusal_constructor_params,
    build_valid_service_declaration_refusal_params, build_valid_unreachable_endpoints_params,
    build_verified_quorum_readiness_deficit, build_verified_unreachable_endpoints,
    build_zero_agreeing_quorum_readiness_params,
};

/// Covers: XA-04, XA-06, BRANCH-QUORUM-REFUSAL-TRY-NEW-AND-FROM-VALID
/// Contract: all six ValidChainQuorumRefusal arms construct ChainQuorumRefusal infallibly via from_valid matching try_new, derive chain_identifier directly, and project exact failure_kind and recovery_action.
/// Arrange: valid proof objects and ZeroReachableQuorumParams across all six quorum failure kinds for Base and ChainPq.
/// Act: construct ZeroReachableQuorumParams via from_valid and each ValidChainQuorumRefusal arm via from_valid and via try_new.
/// Assert: zero_counts reports (3, 0, 0) and from_valid equals try_new on every arm with exact chain_identifier, failure_kind, and recovery_action.
#[test]
fn quorum_refusal_try_new_and_from_valid_cover_all_six_arms() {
    // Arrange
    let zero_params =
        build_zero_reachable_quorum_params(ZeroReachableQuorumParamsOverrides::default());
    let counts = build_verified_insufficient_quorum_agreement(
        VerifiedInsufficientQuorumAgreementOverrides::default(),
    );
    let proof_target =
        build_verified_chain_pq_proof_target(VerifiedChainPqProofTargetOverrides::default());
    let staleness =
        build_verified_stale_quorum_reference(VerifiedStaleQuorumReferenceOverrides::default());
    let reorg = build_verified_reorg_replacement(VerifiedReorgReplacementOverrides::default());
    let deficit = build_verified_insufficient_settlement_tier(
        VerifiedInsufficientSettlementTierOverrides::default(),
    );
    let base_ref = build_settlement_reference(SettlementReferenceOverrides::default());
    let Some(one) = NonZeroU8::new(1_u8) else {
        panic!("1_u8 is nonzero");
    };
    let arm_inputs = [
        (
            "insufficient_agreement",
            ValidChainQuorumRefusal::InsufficientAgreement {
                chain_identifier: ChainIdentifier::Base,
                operation: ChainOperation::CurrentSettlementReference,
                counts,
            },
            ChainIdentifier::Base,
            ChainQuorumFailureKind::InsufficientReachableAgreement,
            ChainSafeRecoveryAction::RefreshHealthyQuorumEndpoints,
        ),
        (
            "divergent_state",
            ValidChainQuorumRefusal::DivergentState {
                operation: ChainOperation::EvaluateAuthorization,
                reference: base_ref,
                agreeing_endpoint_count: one,
                dissenting_endpoint_count: one,
            },
            ChainIdentifier::Base,
            ChainQuorumFailureKind::DivergentStateAtReference,
            ChainSafeRecoveryAction::EscalateDivergentOrUnprovedQuorum,
        ),
        (
            "invalid_proof",
            ValidChainQuorumRefusal::InvalidProof {
                operation: ChainOperation::VerifyStateAndEventProofs,
                target: proof_target,
            },
            ChainIdentifier::ChainPq,
            ChainQuorumFailureKind::InvalidProofAgainstHeader,
            ChainSafeRecoveryAction::EscalateDivergentOrUnprovedQuorum,
        ),
        (
            "stale_reference",
            ValidChainQuorumRefusal::StaleReference {
                operation: ChainOperation::InspectReferenceTier,
                staleness,
            },
            ChainIdentifier::Base,
            ChainQuorumFailureKind::StaleBeyondTauSoft,
            ChainSafeRecoveryAction::RefreshHealthyQuorumEndpoints,
        ),
        (
            "superseded_by_reorg_unreplaced",
            ValidChainQuorumRefusal::SupersededByReorg {
                operation: ChainOperation::ReadDeploymentAndLocators,
                reorg: ValidQuorumReorg::Unreplaced {
                    superseded_reference: base_ref,
                },
            },
            ChainIdentifier::Base,
            ChainQuorumFailureKind::ReferenceSupersededByReorg,
            ChainSafeRecoveryAction::RefreshHealthyQuorumEndpoints,
        ),
        (
            "superseded_by_reorg_replaced",
            ValidChainQuorumRefusal::SupersededByReorg {
                operation: ChainOperation::ReadDeploymentAndLocators,
                reorg: ValidQuorumReorg::Replaced(reorg),
            },
            ChainIdentifier::Base,
            ChainQuorumFailureKind::ReferenceSupersededByReorg,
            ChainSafeRecoveryAction::RefreshHealthyQuorumEndpoints,
        ),
        (
            "insufficient_tier",
            ValidChainQuorumRefusal::InsufficientTier {
                operation: ChainOperation::EvaluateAuthorizationBatch,
                deficit,
            },
            ChainIdentifier::Base,
            ChainQuorumFailureKind::InsufficientSettlementTier,
            ChainSafeRecoveryAction::AwaitRequiredSettlementFinality,
        ),
    ];

    // Act
    let zero_counts = VerifiedInsufficientQuorumAgreement::from_valid(zero_params);
    let cases: Vec<_> = arm_inputs
        .into_iter()
        .map(
            |(case_name, arm, expected_chain, expected_kind, expected_action)| {
                let refusal =
                    ChainQuorumRefusal::from_valid(build_valid_chain_quorum_refusal_params(
                        ValidChainQuorumRefusalParamsOverrides { refusal: Some(arm) },
                    ));
                let round_trip =
                    ChainQuorumRefusal::try_new(build_chain_quorum_refusal_constructor_params(
                        ChainQuorumRefusalConstructorParamsOverrides {
                            chain_identifier: Some(refusal.chain_identifier()),
                            operation: Some(refusal.operation()),
                            detail: Some(refusal.detail().clone()),
                        },
                    ));
                (
                    case_name,
                    refusal,
                    round_trip,
                    expected_chain,
                    expected_kind,
                    expected_action,
                )
            },
        )
        .collect();

    // Assert
    assert_eq!(zero_counts.configured_endpoint_count(), 3);
    assert_eq!(zero_counts.reachable_endpoint_count(), 0);
    assert_eq!(zero_counts.highest_agreement_count(), 0);
    for (case_name, refusal, round_trip, expected_chain, expected_kind, expected_action) in cases {
        assert_eq!(refusal.chain_identifier(), expected_chain, "{case_name}");
        assert_eq!(refusal.failure_kind(), expected_kind, "{case_name}");
        assert_eq!(refusal.recovery_action(), expected_action, "{case_name}");
        assert_eq!(round_trip, Ok(refusal), "{case_name}");
    }
} // quorum_refusal_try_new_and_from_valid_cover_all_six_arms

/// Covers: IC-05, XA-04, BRANCH-SERVICE-DECLARATION-REFUSAL-TRY-NEW-AND-ACCESSORS, BRANCH-SERVICE-DECLARATION-REFUSAL-OPAQUE-SOURCE-AND-EQUALITY
/// Contract: ServiceDeclarationRefusal::from_valid covers all eight ValidServiceDeclarationFailure arms matching try_new, downcasts opaque member_source, falls back to carried ChainDeclarationError in Error::source, ignores member_source in outer PartialEq, and renders secret-free Display/Debug.
/// Arrange: valid pre-fold proofs across all eight ValidServiceDeclarationFailure arms plus SampleChainMemberError and ChainDeclarationError fixtures.
/// Act: construct proof witnesses and refusals via from_valid and try_new, inspect member_source, downcast_member_source_ref, Error::source, PartialEq, Debug, and Display.
/// Assert: zero-reachable and zero-agreeing witnesses match expected counts, every arm round-trips try_new with exact chain/kind/recovery, downcasting recovers exact SampleChainMemberError (and returns None for std::io::Error), decl_only falls back to ChainDeclarationError in Error::source, outer equality ignores member_source, and Display contains chain, kind, and safe recovery spellings.
#[test]
fn service_declaration_refusal_valid_arms_opaque_source_and_equality_hold() {
    // Arrange
    let zero_unreachable_params = build_valid_unreachable_endpoints_params(
        ValidUnreachableEndpointsParamsOverrides::default(),
    );
    let zero_agreeing_params = build_zero_agreeing_quorum_readiness_params(
        ZeroAgreeingQuorumReadinessParamsOverrides::default(),
    );
    let evm_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
        })),
    });
    let counts =
        build_verified_unreachable_endpoints(VerifiedUnreachableEndpointsOverrides::default());
    let deficit =
        build_verified_quorum_readiness_deficit(VerifiedQuorumReadinessDeficitOverrides::default());
    let sample_err = build_sample_chain_member_error(SampleChainMemberErrorOverrides {
        member: Some(ChainIdentifier::ChainPq),
        operation: Some(ChainOperation::ReadServiceDeclaration),
        code: Some(77),
    });

    let arms = [
        (
            "endpoint_unreachable",
            ValidServiceDeclarationFailure::EndpointUnreachable {
                chain_identifier: ChainIdentifier::Base,
                counts,
            },
            ChainIdentifier::Base,
            ServiceDeclarationFailureKind::EndpointUnreachable,
            ChainSafeRecoveryAction::RefreshHealthyQuorumEndpoints,
        ),
        (
            "tls_profile_rejected",
            ValidServiceDeclarationFailure::TlsProfileRejected {
                chain_identifier: ChainIdentifier::ChainPq,
                expected_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            },
            ChainIdentifier::ChainPq,
            ServiceDeclarationFailureKind::TlsProfileRejected,
            ChainSafeRecoveryAction::InspectPlanAndAdapterSelection,
        ),
        (
            "chain_id_mismatch",
            ValidServiceDeclarationFailure::ChainIdMismatch {
                expected_chain: ChainIdentifier::Base,
                observed_chain_id: Some(1),
            },
            ChainIdentifier::Base,
            ServiceDeclarationFailureKind::ChainIdMismatch,
            ChainSafeRecoveryAction::InspectPlanAndAdapterSelection,
        ),
        (
            "contract_binding_unconfigured_slot",
            ValidServiceDeclarationFailure::ContractBindingInvalid(
                ValidInvalidContractBinding::UnconfiguredSlot {
                    chain_identifier: ChainIdentifier::ChainPq,
                },
            ),
            ChainIdentifier::ChainPq,
            ServiceDeclarationFailureKind::ContractBindingInvalid,
            ChainSafeRecoveryAction::InspectPlanAndAdapterSelection,
        ),
        (
            "contract_binding_rejected_principal",
            ValidServiceDeclarationFailure::ContractBindingInvalid(
                ValidInvalidContractBinding::RejectedPrincipal {
                    contract_principal: evm_principal,
                },
            ),
            ChainIdentifier::Base,
            ServiceDeclarationFailureKind::ContractBindingInvalid,
            ChainSafeRecoveryAction::InspectPlanAndAdapterSelection,
        ),
        (
            "base_capability_policy",
            ValidServiceDeclarationFailure::BaseCapabilityPolicy {
                release_form: Some(BaseAdmittedReleaseForm::DualStage),
                hash_card_form: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                declaration_error: Some(ChainDeclarationError::EmptyAllowedOperations),
            },
            ChainIdentifier::Base,
            ServiceDeclarationFailureKind::CapabilityPolicyViolation,
            ChainSafeRecoveryAction::InspectPlanAndAdapterSelection,
        ),
        (
            "chain_pq_capability_policy",
            ValidServiceDeclarationFailure::ChainPqCapabilityPolicy {
                release_form: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
                hash_card_form: Some(
                    DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
                ),
                declaration_error: None,
            },
            ChainIdentifier::ChainPq,
            ServiceDeclarationFailureKind::CapabilityPolicyViolation,
            ChainSafeRecoveryAction::InspectPlanAndAdapterSelection,
        ),
        (
            "quorum_readiness_insufficient",
            ValidServiceDeclarationFailure::QuorumReadinessInsufficient {
                chain_identifier: ChainIdentifier::ChainPq,
                deficit,
            },
            ChainIdentifier::ChainPq,
            ServiceDeclarationFailureKind::QuorumReadinessInsufficient,
            ChainSafeRecoveryAction::RefreshHealthyQuorumEndpoints,
        ),
        (
            "declaration_invariant_rejected",
            ValidServiceDeclarationFailure::DeclarationInvariantRejected {
                chain_identifier: ChainIdentifier::Base,
                declaration_error: ChainDeclarationError::MandatoryProtocolGuardDisabled,
            },
            ChainIdentifier::Base,
            ServiceDeclarationFailureKind::DeclarationInvariantRejected,
            ChainSafeRecoveryAction::InspectPlanAndAdapterSelection,
        ),
    ];

    // Act
    let zero_unreachable = VerifiedUnreachableEndpoints::from_valid(zero_unreachable_params);
    let zero_agreeing = VerifiedQuorumReadinessDeficit::from_valid(zero_agreeing_params);
    let arm_outcomes: Vec<_> = arms
        .into_iter()
        .map(
            |(case_name, failure, expected_chain, expected_kind, expected_action)| {
                let refusal = ServiceDeclarationRefusal::from_valid(
                    build_valid_service_declaration_refusal_params(
                        ValidServiceDeclarationRefusalParamsOverrides {
                            failure: Some(failure),
                            member_source: Some(None),
                        },
                    ),
                );
                let round_trip = ServiceDeclarationRefusal::try_new(
                    build_service_declaration_refusal_constructor_params(
                        ServiceDeclarationRefusalConstructorParamsOverrides {
                            chain_identifier: Some(refusal.chain_identifier()),
                            failure_detail: Some(refusal.failure_detail().clone()),
                            member_source: Some(None),
                        },
                    ),
                );
                (
                    case_name,
                    refusal,
                    round_trip,
                    expected_chain,
                    expected_kind,
                    expected_action,
                )
            },
        )
        .collect();
    let with_source = build_service_declaration_refusal(ServiceDeclarationRefusalOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        member_source: Some(Some(Box::new(sample_err))),
        ..ServiceDeclarationRefusalOverrides::default()
    });
    let without_source = build_service_declaration_refusal(ServiceDeclarationRefusalOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        member_source: Some(None),
        ..ServiceDeclarationRefusalOverrides::default()
    });
    let decl_only =
        ServiceDeclarationRefusal::from_valid(build_valid_service_declaration_refusal_params(
            ValidServiceDeclarationRefusalParamsOverrides {
                failure: Some(
                    ValidServiceDeclarationFailure::DeclarationInvariantRejected {
                        chain_identifier: ChainIdentifier::Base,
                        declaration_error: ChainDeclarationError::MandatoryProtocolGuardDisabled,
                    },
                ),
                member_source: Some(None),
            },
        ));
    let rendered = format!("{with_source} / {with_source:?}");

    // Assert
    assert_eq!(zero_unreachable.configured_endpoint_count(), 3);
    assert_eq!(zero_unreachable.reachable_endpoint_count(), 0);
    assert_eq!(zero_agreeing.agreeing_endpoint_count(), 0);
    assert_eq!(zero_agreeing.required_endpoint_count(), 2);
    for (case_name, refusal, round_trip, expected_chain, expected_kind, expected_action) in
        arm_outcomes
    {
        assert_eq!(refusal.chain_identifier(), expected_chain, "{case_name}");
        assert_eq!(refusal.failure_kind(), expected_kind, "{case_name}");
        assert_eq!(refusal.recovery_action(), expected_action, "{case_name}");
        assert_eq!(round_trip, Ok(refusal), "{case_name}");
    }
    assert_eq!(with_source, without_source);
    assert!(with_source.member_source().is_some());
    assert!(with_source.source().is_some());
    assert_eq!(
        with_source.downcast_member_source_ref::<SampleChainMemberError>(),
        Some(&sample_err)
    );
    assert!(
        with_source
            .downcast_member_source_ref::<std::io::Error>()
            .is_none()
    );
    assert!(decl_only.member_source().is_none());
    let Some(decl_source) = decl_only.source() else {
        panic!("expected ChainDeclarationError as Error::source");
    };
    assert_eq!(
        decl_source.downcast_ref::<ChainDeclarationError>(),
        Some(&ChainDeclarationError::MandatoryProtocolGuardDisabled)
    );
    assert!(rendered.contains(ChainIdentifier::ChainPq.name()));
    assert!(rendered.contains(ServiceDeclarationFailureKind::TlsProfileRejected.name()));
    assert!(rendered.contains(ChainSafeRecoveryAction::InspectPlanAndAdapterSelection.name()));
} // service_declaration_refusal_valid_arms_opaque_source_and_equality_hold
