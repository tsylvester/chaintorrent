//! Unit tests for `SettlementReference`, `AttemptContext`, and `QuorumViewPolicy` in [`super`].

#![allow(clippy::expect_used)]

use protocol_products::compatibility_suite::MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS;
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EntitlementIdConstructorParamsOverrides, EntitlementIdFormDescriptor,
    EntitlementIdView, EvmBytes20PrincipalViewOverrides, EvmUint256EntitlementViewOverrides,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    SettlementTierIdentifier, build_entitlement_id, build_evm_bytes20_principal_view,
    build_evm_uint256_entitlement_view, build_principal_id,
};

use super::interface::{
    AttemptContext, ConsumptionDeclarationError, MAX_QUORUM_CONFIGURED_NODES,
    MIN_ATTEMPT_FRESHNESS_WINDOW_SECONDS, MIN_QUORUM_CONFIGURED_NODES,
    MIN_QUORUM_REQUIRED_AGREEMENTS, QuorumAgreementOutcome, QuorumViewPolicy,
    SETTLEMENT_REFERENCE_DIGEST_BYTES, SettlementReference,
};
use super::mock::{
    AttemptContextConstructorParamsOverrides, AttemptContextFormSummaryOverrides,
    QuorumNodeTallyParamsOverrides, QuorumViewPolicyConstructorParamsOverrides,
    SettlementReferenceConstructorParamsOverrides, build_attempt_context,
    build_attempt_context_constructor_params, build_attempt_context_form_summary,
    build_quorum_node_tally_params, build_quorum_view_policy,
    build_quorum_view_policy_constructor_params, build_settlement_reference_constructor_params,
};

/// Covers: XA-06, BRANCH-SETTLEMENT-REF-ZERO-ORDINAL, BRANCH-SETTLEMENT-REF-ALL-ZERO-DIGEST, BRANCH-SETTLEMENT-REF-VALID
/// Contract: SettlementReference::try_new refuses zero ordinal and all-zero digests and admits positive ordinal with non-zero 64-byte digest.
/// Arrange: zero-ordinal, all-zero-digest, and valid SettlementReferenceConstructorParams.
/// Act: invoke SettlementReference::try_new on all three parameter sets and inspect getters on the valid reference.
/// Assert: zero ordinal returns ZeroSettlementReferenceOrdinal, all-zero digest returns AllZeroSettlementReferenceDigest, and valid reference exposes exact ordinal and opaque_digest.
#[test]
fn settlement_reference_validates_ordinal_and_digest() {
    // Arrange
    let zero_ordinal = build_settlement_reference_constructor_params(
        SettlementReferenceConstructorParamsOverrides {
            ordinal: Some(0_u64),
            opaque_digest: None,
        },
    );
    let zero_digest = build_settlement_reference_constructor_params(
        SettlementReferenceConstructorParamsOverrides {
            ordinal: Some(7_u64),
            opaque_digest: Some([0_u8; SETTLEMENT_REFERENCE_DIGEST_BYTES]),
        },
    );
    let valid_digest = [0x9B_u8; SETTLEMENT_REFERENCE_DIGEST_BYTES];
    let valid_params = build_settlement_reference_constructor_params(
        SettlementReferenceConstructorParamsOverrides {
            ordinal: Some(42_u64),
            opaque_digest: Some(valid_digest),
        },
    );

    // Act
    let zero_ordinal_res = SettlementReference::try_new(zero_ordinal);
    let zero_digest_res = SettlementReference::try_new(zero_digest);
    let valid_res = SettlementReference::try_new(valid_params);

    // Assert
    assert_eq!(
        zero_ordinal_res,
        Err(ConsumptionDeclarationError::ZeroSettlementReferenceOrdinal)
    );
    assert_eq!(
        zero_digest_res,
        Err(ConsumptionDeclarationError::AllZeroSettlementReferenceDigest)
    );
    let valid_ref = valid_res.expect("positive ordinal and non-zero digest construct");
    assert_eq!(valid_ref.ordinal(), 42_u64);
    assert_eq!(valid_ref.opaque_digest(), &valid_digest);
} // settlement_reference_validates_ordinal_and_digest

/// Covers: EC-03, EC-04, EC-05, XA-06, BRANCH-ATTEMPT-CONTEXT-PRINCIPAL-FORM-MISMATCH, BRANCH-ATTEMPT-CONTEXT-ENTITLEMENT-FORM-MISMATCH, BRANCH-ATTEMPT-CONTEXT-HOLDER-EQUALS-CONTRACT, BRANCH-ATTEMPT-CONTEXT-VALID
/// Contract: AttemptContext::try_new refuses mismatched principal widths, mismatched entitlement widths, and holder == contract, admits aligned EVM and ChainPq contexts, and projects form-descriptor-only AttemptContextFormSummary.
/// Arrange: principal-mismatch, entitlement-mismatch, holder-equals-contract, valid ChainPq, and valid EVM AttemptContextConstructorParams.
/// Act: invoke AttemptContext::try_new across all five cases and call getters and form_summary() on valid contexts.
/// Assert: each invalid case returns its exact ConsumptionDeclarationError and valid contexts return expected getters and form summaries.
#[test]
fn attempt_context_enforces_chain_alignment_and_projects_form_summary() {
    // Arrange
    let evm_contract = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0x10_u8; EVM_PRINCIPAL_ID_BYTES]),
            }),
        )),
    });
    let evm_holder = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0x20_u8; EVM_PRINCIPAL_ID_BYTES]),
            }),
        )),
    });
    let evm_entitlement = build_entitlement_id(EntitlementIdConstructorParamsOverrides {
        form_descriptor: Some(EntitlementIdFormDescriptor::EvmUint256),
        view: Some(EntitlementIdView::EvmUint256(
            build_evm_uint256_entitlement_view(EvmUint256EntitlementViewOverrides::default()),
        )),
    });
    let principal_mismatch =
        build_attempt_context_constructor_params(AttemptContextConstructorParamsOverrides {
            holder_identity: Some(evm_holder.clone()),
            ..Default::default()
        });
    let entitlement_mismatch =
        build_attempt_context_constructor_params(AttemptContextConstructorParamsOverrides {
            entitlement_id: Some(evm_entitlement.clone()),
            ..Default::default()
        });
    let holder_eq_contract =
        build_attempt_context_constructor_params(AttemptContextConstructorParamsOverrides {
            entitlement_contract: Some(evm_contract.clone()),
            holder_identity: Some(evm_contract.clone()),
            entitlement_id: Some(evm_entitlement.clone()),
            ..Default::default()
        });
    let valid_evm =
        build_attempt_context_constructor_params(AttemptContextConstructorParamsOverrides {
            entitlement_contract: Some(evm_contract.clone()),
            holder_identity: Some(evm_holder.clone()),
            entitlement_id: Some(evm_entitlement.clone()),
            ..Default::default()
        });

    // Act
    let principal_err = AttemptContext::try_new(principal_mismatch);
    let entitlement_err = AttemptContext::try_new(entitlement_mismatch);
    let equal_err = AttemptContext::try_new(holder_eq_contract);
    let pq_ctx = build_attempt_context(AttemptContextConstructorParamsOverrides::default());
    let evm_ctx = AttemptContext::try_new(valid_evm.clone());

    // Assert
    assert_eq!(
        principal_err,
        Err(ConsumptionDeclarationError::PrincipalFormMismatch {
            expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            actual_form: PrincipalIdFormDescriptor::EvmBytes20,
        })
    );
    assert_eq!(
        entitlement_err,
        Err(ConsumptionDeclarationError::EntitlementFormMismatch {
            expected_form: EntitlementIdFormDescriptor::ProtocolBytes64,
            actual_form: EntitlementIdFormDescriptor::EvmUint256,
        })
    );
    assert_eq!(
        equal_err,
        Err(ConsumptionDeclarationError::HolderIdentityEqualsEntitlementContract)
    );
    assert_eq!(
        pq_ctx.form_summary(),
        build_attempt_context_form_summary(AttemptContextFormSummaryOverrides::default())
    );
    assert_eq!(pq_ctx.declared_tier(), SettlementTierIdentifier::Soft);
    let evm_ctx = evm_ctx.expect("aligned EVM AttemptContext constructs");
    assert_eq!(evm_ctx.asset_root(), valid_evm.asset_root);
    assert_eq!(evm_ctx.deployment_id(), &valid_evm.deployment_id);
    assert_eq!(
        evm_ctx.parameter_set_digest(),
        &valid_evm.parameter_set_digest
    );
    assert_eq!(evm_ctx.group_index(), valid_evm.group_index);
    assert_eq!(evm_ctx.entitlement_contract(), &evm_contract);
    assert_eq!(evm_ctx.entitlement_id(), &evm_entitlement);
    assert_eq!(evm_ctx.holder_identity(), &evm_holder);
    assert_eq!(
        evm_ctx.bound_handshake_key(),
        &valid_evm.bound_handshake_key
    );
    assert_eq!(
        evm_ctx.device_key_commitment(),
        &valid_evm.device_key_commitment
    );
    assert_eq!(evm_ctx.interval_index(), &valid_evm.interval_index);
    assert_eq!(evm_ctx.declared_tier(), SettlementTierIdentifier::Soft);
    assert_eq!(
        evm_ctx.settlement_reference(),
        valid_evm.settlement_reference
    );
    assert_eq!(
        evm_ctx.form_summary().entitlement_contract_form,
        PrincipalIdFormDescriptor::EvmBytes20
    );
    assert_eq!(
        evm_ctx.form_summary().entitlement_id_form,
        EntitlementIdFormDescriptor::EvmUint256
    );
} // attempt_context_enforces_chain_alignment_and_projects_form_summary

/// Covers: EC-04, XA-06, BRANCH-QUORUM-POLICY-NODE-COUNT-OUT-OF-BOUNDS, BRANCH-QUORUM-POLICY-AGREEMENT-COUNT-OUT-OF-BOUNDS, BRANCH-QUORUM-POLICY-TAU-SOFT-OUT-OF-BOUNDS, BRANCH-QUORUM-POLICY-TAU-WALLET-OUT-OF-BOUNDS, BRANCH-QUORUM-POLICY-VALID
/// Contract: QuorumViewPolicy::try_new refuses out-of-bounds node counts, agreement thresholds, τ_soft, and τ_wallet windows, and admits bounded configurations.
/// Arrange: boundary-violating parameter cases for nodes, agreements, τ_soft, and τ_wallet plus a valid parameter set.
/// Act: invoke QuorumViewPolicy::try_new on every invalid and valid case.
/// Assert: every invalid case returns its exact ConsumptionDeclarationError and the valid policy exposes all five fields.
#[test]
fn quorum_view_policy_validates_node_agreement_and_freshness_bounds() {
    // Arrange
    let invalid_cases = [
        (
            "nodes_below_min",
            "BRANCH-QUORUM-POLICY-NODE-COUNT-OUT-OF-BOUNDS",
            build_quorum_view_policy_constructor_params(
                QuorumViewPolicyConstructorParamsOverrides {
                    configured_node_count: Some(2_u8),
                    ..Default::default()
                },
            ),
            ConsumptionDeclarationError::QuorumNodeCountOutOfBounds {
                actual_nodes: 2_u8,
                min_nodes: MIN_QUORUM_CONFIGURED_NODES,
                max_nodes: MAX_QUORUM_CONFIGURED_NODES,
            },
        ),
        (
            "nodes_above_max",
            "BRANCH-QUORUM-POLICY-NODE-COUNT-OUT-OF-BOUNDS",
            build_quorum_view_policy_constructor_params(
                QuorumViewPolicyConstructorParamsOverrides {
                    configured_node_count: Some(65_u8),
                    ..Default::default()
                },
            ),
            ConsumptionDeclarationError::QuorumNodeCountOutOfBounds {
                actual_nodes: 65_u8,
                min_nodes: MIN_QUORUM_CONFIGURED_NODES,
                max_nodes: MAX_QUORUM_CONFIGURED_NODES,
            },
        ),
        (
            "agreements_below_min",
            "BRANCH-QUORUM-POLICY-AGREEMENT-COUNT-OUT-OF-BOUNDS",
            build_quorum_view_policy_constructor_params(
                QuorumViewPolicyConstructorParamsOverrides {
                    required_agreement_count: Some(1_u8),
                    ..Default::default()
                },
            ),
            ConsumptionDeclarationError::QuorumAgreementCountOutOfBounds {
                actual_agreements: 1_u8,
                min_agreements: MIN_QUORUM_REQUIRED_AGREEMENTS,
                configured_nodes: MIN_QUORUM_CONFIGURED_NODES,
            },
        ),
        (
            "agreements_exceed_configured",
            "BRANCH-QUORUM-POLICY-AGREEMENT-COUNT-OUT-OF-BOUNDS",
            build_quorum_view_policy_constructor_params(
                QuorumViewPolicyConstructorParamsOverrides {
                    configured_node_count: Some(3_u8),
                    required_agreement_count: Some(4_u8),
                    ..Default::default()
                },
            ),
            ConsumptionDeclarationError::QuorumAgreementCountOutOfBounds {
                actual_agreements: 4_u8,
                min_agreements: MIN_QUORUM_REQUIRED_AGREEMENTS,
                configured_nodes: 3_u8,
            },
        ),
        (
            "tau_soft_zero",
            "BRANCH-QUORUM-POLICY-TAU-SOFT-OUT-OF-BOUNDS",
            build_quorum_view_policy_constructor_params(
                QuorumViewPolicyConstructorParamsOverrides {
                    tau_soft_seconds: Some(0_u32),
                    ..Default::default()
                },
            ),
            ConsumptionDeclarationError::FreshnessWindowOutOfBounds {
                window_seconds: 0_u32,
                min_seconds: MIN_ATTEMPT_FRESHNESS_WINDOW_SECONDS,
                max_seconds: MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS,
            },
        ),
        (
            "tau_wallet_above_max",
            "BRANCH-QUORUM-POLICY-TAU-WALLET-OUT-OF-BOUNDS",
            build_quorum_view_policy_constructor_params(
                QuorumViewPolicyConstructorParamsOverrides {
                    tau_wallet_seconds: Some(
                        MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS.saturating_add(1_u32),
                    ),
                    ..Default::default()
                },
            ),
            ConsumptionDeclarationError::FreshnessWindowOutOfBounds {
                window_seconds: MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS.saturating_add(1_u32),
                min_seconds: MIN_ATTEMPT_FRESHNESS_WINDOW_SECONDS,
                max_seconds: MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS,
            },
        ),
    ];

    // Act
    let actual_errors: Vec<(
        &str,
        &str,
        Result<QuorumViewPolicy, ConsumptionDeclarationError>,
    )> = invalid_cases
        .iter()
        .map(|(case_name, branch, params, _)| {
            (*case_name, *branch, QuorumViewPolicy::try_new(*params))
        })
        .collect();
    let valid_policy = build_quorum_view_policy(QuorumViewPolicyConstructorParamsOverrides {
        configured_node_count: Some(5_u8),
        required_agreement_count: Some(3_u8),
        tau_soft_seconds: Some(60_u32),
        tau_wallet_seconds: Some(180_u32),
        require_chain_pq_proofs: Some(true),
    });

    // Assert
    for ((case_name, branch, res), (_, _, _, expected_err)) in
        actual_errors.into_iter().zip(invalid_cases.iter())
    {
        assert_eq!(
            res,
            Err(expected_err.clone()),
            "case {case_name} ({branch})"
        );
    }
    assert_eq!(valid_policy.configured_node_count(), 5_u8);
    assert_eq!(valid_policy.required_agreement_count(), 3_u8);
    assert_eq!(valid_policy.tau_soft_seconds(), 60_u32);
    assert_eq!(valid_policy.tau_wallet_seconds(), 180_u32);
    assert!(valid_policy.require_chain_pq_proofs());
} // quorum_view_policy_validates_node_agreement_and_freshness_bounds

/// Covers: EC-04, XA-06, BRANCH-QUORUM-TALLY-EXCEEDS-CONFIGURED, BRANCH-QUORUM-TALLY-DIVERGENT-FAIL-CLOSED, BRANCH-QUORUM-TALLY-INVALID-CHAIN-PQ-PROOF, BRANCH-QUORUM-TALLY-STALE-EXCEEDS-TAU-SOFT, BRANCH-QUORUM-TALLY-INSUFFICIENT-REACHABLE, BRANCH-QUORUM-TALLY-AGREED
/// Contract: QuorumViewPolicy::evaluate_node_tallies rejects tallies exceeding configured nodes and enforces the XA-06 precedence order (divergence -> Chain_PQ proof -> τ_soft staleness -> reachable agreement count -> QuorumAgreed).
/// Arrange: a 3-node 2-of-3 QuorumViewPolicy requiring Chain_PQ proofs and six tally cases exercising every branch.
/// Act: evaluate each tally via evaluate_node_tallies.
/// Assert: each tally returns its exact QuorumTallyEvaluationReturn outcome.
#[test]
fn quorum_view_policy_evaluate_node_tallies_enforces_xa06_table() {
    // Arrange
    let policy = build_quorum_view_policy(QuorumViewPolicyConstructorParamsOverrides {
        configured_node_count: Some(3_u8),
        required_agreement_count: Some(2_u8),
        tau_soft_seconds: Some(120_u32),
        tau_wallet_seconds: Some(300_u32),
        require_chain_pq_proofs: Some(true),
    });
    let evm_policy = build_quorum_view_policy(QuorumViewPolicyConstructorParamsOverrides {
        require_chain_pq_proofs: Some(false),
        ..Default::default()
    });
    let cases = [
        (
            "tally_exceeds_configured",
            "BRANCH-QUORUM-TALLY-EXCEEDS-CONFIGURED",
            build_quorum_node_tally_params(QuorumNodeTallyParamsOverrides {
                agreeing_nodes: Some(2_u8),
                divergent_nodes: Some(1_u8),
                stale_or_unreachable_nodes: Some(1_u8),
                ..Default::default()
            }),
            Err(
                ConsumptionDeclarationError::QuorumTallyExceedsConfiguredNodes {
                    total_reported_nodes: 4_u16,
                    configured_nodes: 3_u8,
                },
            ),
        ),
        (
            "divergent_fails_closed",
            "BRANCH-QUORUM-TALLY-DIVERGENT-FAIL-CLOSED",
            build_quorum_node_tally_params(QuorumNodeTallyParamsOverrides {
                agreeing_nodes: Some(2_u8),
                divergent_nodes: Some(1_u8),
                stale_or_unreachable_nodes: Some(0_u8),
                chain_pq_proofs_valid: Some(false),
                ..Default::default()
            }),
            Ok(QuorumAgreementOutcome::DivergentStateAtCommonReference),
        ),
        (
            "invalid_chain_pq_proof",
            "BRANCH-QUORUM-TALLY-INVALID-CHAIN-PQ-PROOF",
            build_quorum_node_tally_params(QuorumNodeTallyParamsOverrides {
                agreeing_nodes: Some(2_u8),
                divergent_nodes: Some(0_u8),
                stale_or_unreachable_nodes: Some(1_u8),
                chain_pq_proofs_valid: Some(false),
                ..Default::default()
            }),
            Ok(QuorumAgreementOutcome::InvalidChainPqProof),
        ),
        (
            "stale_exceeds_tau_soft",
            "BRANCH-QUORUM-TALLY-STALE-EXCEEDS-TAU-SOFT",
            build_quorum_node_tally_params(QuorumNodeTallyParamsOverrides {
                agreeing_nodes: Some(2_u8),
                divergent_nodes: Some(0_u8),
                stale_or_unreachable_nodes: Some(1_u8),
                view_age_seconds: Some(121_u32),
                ..Default::default()
            }),
            Ok(QuorumAgreementOutcome::StaleViewExceedsTauSoft),
        ),
        (
            "insufficient_reachable",
            "BRANCH-QUORUM-TALLY-INSUFFICIENT-REACHABLE",
            build_quorum_node_tally_params(QuorumNodeTallyParamsOverrides {
                agreeing_nodes: Some(1_u8),
                divergent_nodes: Some(0_u8),
                stale_or_unreachable_nodes: Some(2_u8),
                view_age_seconds: Some(120_u32),
                ..Default::default()
            }),
            Ok(QuorumAgreementOutcome::InsufficientFreshReachableNodes),
        ),
        (
            "quorum_agreed_2_of_3",
            "BRANCH-QUORUM-TALLY-AGREED",
            build_quorum_node_tally_params(QuorumNodeTallyParamsOverrides {
                agreeing_nodes: Some(2_u8),
                divergent_nodes: Some(0_u8),
                stale_or_unreachable_nodes: Some(1_u8),
                view_age_seconds: Some(120_u32),
                ..Default::default()
            }),
            Ok(QuorumAgreementOutcome::QuorumAgreed),
        ),
    ];

    // Act
    let actual: Vec<(
        &str,
        &str,
        Result<QuorumAgreementOutcome, ConsumptionDeclarationError>,
    )> = cases
        .iter()
        .map(|(case_name, branch, params, _)| {
            (*case_name, *branch, policy.evaluate_node_tallies(*params))
        })
        .collect();
    let evm_ignores_chain_pq_flag = evm_policy.evaluate_node_tallies(
        build_quorum_node_tally_params(QuorumNodeTallyParamsOverrides {
            chain_pq_proofs_valid: Some(false),
            ..Default::default()
        }),
    );

    // Assert
    for ((case_name, branch, res), (_, _, _, expected)) in actual.into_iter().zip(cases.iter()) {
        assert_eq!(res, *expected, "case {case_name} ({branch})");
    }
    assert_eq!(
        evm_ignores_chain_pq_flag,
        Ok(QuorumAgreementOutcome::QuorumAgreed)
    );
} // quorum_view_policy_evaluate_node_tallies_enforces_xa06_table
