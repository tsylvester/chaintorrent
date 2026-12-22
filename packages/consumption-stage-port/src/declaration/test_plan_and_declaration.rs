//! Unit tests for `ConsumptionStagePlanParams` and `ConsumptionStageMemberDeclaration` in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    PieceGroupKeyFormDescriptor, WrappedPieceGroupKeyFormDescriptor,
};
use protocol_products::compatibility_suite::{
    MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleOutboardForm, PlaintextRootDisclosureMode,
};

use super::interface::{
    ConsumptionDeclarationError, ConsumptionInnerFamilyKind, ConsumptionInputSlot,
    ConsumptionOperationKind, ConsumptionStageIdentifier, ConsumptionStageMemberDeclaration,
    ConsumptionStagePlanParams, MAX_ATTEMPT_BATCH_SIZE, MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS,
    MAX_QUORUM_CONFIGURED_NODES, MIN_ATTEMPT_FRESHNESS_WINDOW_SECONDS,
    MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS, MIN_QUORUM_CONFIGURED_NODES,
    MIN_QUORUM_REQUIRED_AGREEMENTS,
};
use super::mock::{
    AttemptAuthorizationFormParamsOverrides,
    ConsumptionStageMemberDeclarationConstructorParamsOverrides,
    ConsumptionStagePlanParamsConstructorParamsOverrides, DecryptAndZeroizationFormParamsOverrides,
    HardZeroizationPolicyConstructorParamsOverrides, PieceAcquisitionReceiptFormParamsOverrides,
    PreDecapsulationReceiptFormParamsOverrides, QuorumViewPolicyConstructorParamsOverrides,
    build_attempt_authorization_form_descriptor, build_consumption_stage_member_declaration,
    build_consumption_stage_member_declaration_constructor_params,
    build_consumption_stage_plan_params, build_consumption_stage_plan_params_constructor_params,
    build_decrypt_and_zeroization_form_descriptor, build_hard_zeroization_policy,
    build_piece_acquisition_receipt_form_descriptor,
    build_pre_decapsulation_receipt_form_descriptor, build_quorum_view_policy,
};

/// Covers: EC-01, EC-02, EC-03, EC-04, EC-05, EC-06, EC-07, EC-08, CR-01, CR-04, CR-07, CR-08, XA-06, XA-10, BRANCH-PLAN-PARAMS-BATCH-SIZE-OUT-OF-BOUNDS, BRANCH-PLAN-PARAMS-CROSS-FORM-INCONSISTENT, BRANCH-PLAN-PARAMS-VALID
/// Contract: ConsumptionStagePlanParams::try_new refuses out-of-bounds batch sizes and any cross-form or policy disagreement, and admits coherent stage plans.
/// Arrange: zero/over-ceiling batch sizes, seven distinct cross-form disagreements (scheme, disclosure mode, counter layout, chain forms, authorization stop tier, Chain_PQ proof flag, zeroization stop tier), and a coherent plan.
/// Act: call ConsumptionStagePlanParams::try_new on every invalid case and build a valid plan.
/// Assert: batch-size cases return BatchSizeOutOfBounds, cross-form disagreements return PlanParamsFormInconsistent, and the valid plan exposes exact getters.
#[test]
fn consumption_stage_plan_params_enforces_batch_and_cross_form_coherence() {
    // Arrange
    let zero_batch = build_consumption_stage_plan_params_constructor_params(
        ConsumptionStagePlanParamsConstructorParamsOverrides {
            max_batch_size: Some(0_u16),
            ..Default::default()
        },
    );
    let oversized_batch = build_consumption_stage_plan_params_constructor_params(
        ConsumptionStagePlanParamsConstructorParamsOverrides {
            max_batch_size: Some(MAX_ATTEMPT_BATCH_SIZE.saturating_add(1_u16)),
            ..Default::default()
        },
    );
    let inconsistent_cases = [
        (
            "commitment_scheme_mismatch",
            "BRANCH-PLAN-PARAMS-CROSS-FORM-INCONSISTENT",
            build_consumption_stage_plan_params_constructor_params(
                ConsumptionStagePlanParamsConstructorParamsOverrides {
                    acquisition_form: Some(build_piece_acquisition_receipt_form_descriptor(
                        PieceAcquisitionReceiptFormParamsOverrides {
                            commitment_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
        ),
        (
            "hash_card_rejects_disclosure_mode",
            "BRANCH-PLAN-PARAMS-CROSS-FORM-INCONSISTENT",
            build_consumption_stage_plan_params_constructor_params(
                ConsumptionStagePlanParamsConstructorParamsOverrides {
                    acquisition_form: Some(build_piece_acquisition_receipt_form_descriptor(
                        PieceAcquisitionReceiptFormParamsOverrides {
                            plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Keyed),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
        ),
        (
            "counter_layout_mismatch",
            "BRANCH-PLAN-PARAMS-CROSS-FORM-INCONSISTENT",
            build_consumption_stage_plan_params_constructor_params(
                ConsumptionStagePlanParamsConstructorParamsOverrides {
                    decrypt_form: Some(build_decrypt_and_zeroization_form_descriptor(
                        DecryptAndZeroizationFormParamsOverrides {
                            piece_group_key_form: Some(
                                PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo,
                            ),
                            wrapped_key_form: Some(
                                WrappedPieceGroupKeyFormDescriptor::Kmac256NinetySixIvThirtyTwo,
                            ),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
        ),
        (
            "chain_forms_mismatch",
            "BRANCH-PLAN-PARAMS-CROSS-FORM-INCONSISTENT",
            build_consumption_stage_plan_params_constructor_params(
                ConsumptionStagePlanParamsConstructorParamsOverrides {
                    pre_decapsulation_form: Some(build_pre_decapsulation_receipt_form_descriptor(
                        PreDecapsulationReceiptFormParamsOverrides {
                            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
        ),
        (
            "authorization_stop_tier_mismatch",
            "BRANCH-PLAN-PARAMS-CROSS-FORM-INCONSISTENT",
            build_consumption_stage_plan_params_constructor_params(
                ConsumptionStagePlanParamsConstructorParamsOverrides {
                    authorization_form: Some(build_attempt_authorization_form_descriptor(
                        AttemptAuthorizationFormParamsOverrides {
                            min_settlement_tier: Some(SettlementTierIdentifier::Hard),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
        ),
        (
            "quorum_chain_pq_proof_flag_mismatch",
            "BRANCH-PLAN-PARAMS-CROSS-FORM-INCONSISTENT",
            build_consumption_stage_plan_params_constructor_params(
                ConsumptionStagePlanParamsConstructorParamsOverrides {
                    quorum_policy: Some(build_quorum_view_policy(
                        QuorumViewPolicyConstructorParamsOverrides {
                            require_chain_pq_proofs: Some(false),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
        ),
        (
            "zeroization_stop_tier_mismatch",
            "BRANCH-PLAN-PARAMS-CROSS-FORM-INCONSISTENT",
            build_consumption_stage_plan_params_constructor_params(
                ConsumptionStagePlanParamsConstructorParamsOverrides {
                    zeroization_policy: Some(build_hard_zeroization_policy(
                        HardZeroizationPolicyConstructorParamsOverrides {
                            stop_attempts_tier: Some(SettlementTierIdentifier::Hard),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
        ),
    ];

    // Act
    let zero_res = ConsumptionStagePlanParams::try_new(zero_batch);
    let oversized_res = ConsumptionStagePlanParams::try_new(oversized_batch);
    let inconsistent_results: Vec<(
        &str,
        &str,
        Result<ConsumptionStagePlanParams, ConsumptionDeclarationError>,
    )> = inconsistent_cases
        .iter()
        .map(|(case_name, branch, params)| {
            (
                *case_name,
                *branch,
                ConsumptionStagePlanParams::try_new(params.clone()),
            )
        })
        .collect();
    let valid_plan = build_consumption_stage_plan_params(
        ConsumptionStagePlanParamsConstructorParamsOverrides::default(),
    );

    // Assert
    assert_eq!(
        zero_res,
        Err(ConsumptionDeclarationError::BatchSizeOutOfBounds {
            actual_size: 0_u16,
            max_size: MAX_ATTEMPT_BATCH_SIZE,
        })
    );
    assert_eq!(
        oversized_res,
        Err(ConsumptionDeclarationError::BatchSizeOutOfBounds {
            actual_size: MAX_ATTEMPT_BATCH_SIZE.saturating_add(1_u16),
            max_size: MAX_ATTEMPT_BATCH_SIZE,
        })
    );
    for (case_name, branch, res) in inconsistent_results {
        assert_eq!(
            res,
            Err(ConsumptionDeclarationError::PlanParamsFormInconsistent),
            "case {case_name} ({branch})"
        );
    }
    assert_eq!(
        valid_plan.operation(),
        ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup
    );
    assert_eq!(valid_plan.max_batch_size(), 32_u16);
    assert_eq!(
        valid_plan.decrypt_form().credential_form(),
        CredentialForm::C12MpCat5Asset
    );
} // consumption_stage_plan_params_enforces_batch_and_cross_form_coherence

/// Covers: EC-02, EC-04, EC-05, EC-06, EC-07, EC-08, CR-04, CR-07, XA-06, XA-10, BRANCH-MEMBER-DECL-EMPTY-SLOT-SET, BRANCH-MEMBER-DECL-EMPTY-METADATA, BRANCH-MEMBER-DECL-PLAINTEXT-OUTBOARD-INCONSISTENT, BRANCH-MEMBER-DECL-MISSING-REQUIRED-INNER-FAMILY, BRANCH-MEMBER-DECL-PAIRWISE-ALGEBRA-REFUSED, BRANCH-MEMBER-DECL-NON-MEMORY-ONLY-SINGLE-USE-REFUSED, BRANCH-MEMBER-DECL-POLICY-BOUNDS-INVALID, BRANCH-MEMBER-DECL-VALID, BRANCH-NON-IRREVERSIBLE-NO-EFFECT
/// Contract: ConsumptionStageMemberDeclaration::try_new validates required slot sets, metadata sets, Option C1 plaintext outboard alignment, mandatory AuthorizeAttempt inner families, recipient-only algebras, MemoryOnly single-use forms, and policy ceilings; valid declarations report non-irreversible posture false.
/// Arrange: invalid declaration mutations exercising every rejection branch plus valid full and Absent-only declarations.
/// Act: invoke ConsumptionStageMemberDeclaration::try_new across all cases and query non-irreversible predicates on valid declarations.
/// Assert: every invalid case returns its exact ConsumptionDeclarationError (including lowest missing inner family in Ord order), Absent-only with empty outboard succeeds, and performs_irreversible_side_effect and refusal_can_follow_own_irreversible_effect both return false.
#[test]
fn consumption_stage_member_declaration_enforces_all_invariants() {
    // Arrange
    let custody_su = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 32,
        },
    };
    let mut missing_clock_and_custody: BTreeSet<ConsumptionInnerFamilyKind> =
        ConsumptionInnerFamilyKind::ALL.into_iter().collect();
    missing_clock_and_custody.remove(&ConsumptionInnerFamilyKind::ClockFreshness);
    missing_clock_and_custody.remove(&ConsumptionInnerFamilyKind::CustodyRead);
    let invalid_cases = [
        (
            "empty_hash_card_slot",
            "BRANCH-MEMBER-DECL-EMPTY-SLOT-SET",
            build_consumption_stage_member_declaration_constructor_params(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    accepted_hash_card_forms: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            ConsumptionDeclarationError::EmptyDeclarationSet {
                slot: ConsumptionInputSlot::HashCard,
            },
        ),
        (
            "empty_plaintext_outboard_with_public_keyed",
            "BRANCH-MEMBER-DECL-EMPTY-SLOT-SET",
            build_consumption_stage_member_declaration_constructor_params(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    accepted_plaintext_outboard_forms: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            ConsumptionDeclarationError::EmptyDeclarationSet {
                slot: ConsumptionInputSlot::PlaintextOutboard,
            },
        ),
        (
            "empty_operations_metadata",
            "BRANCH-MEMBER-DECL-EMPTY-METADATA",
            build_consumption_stage_member_declaration_constructor_params(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    accepted_operations: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            ConsumptionDeclarationError::EmptyDeclarationMetadata,
        ),
        (
            "non_plaintext_outboard_refused",
            "BRANCH-MEMBER-DECL-PLAINTEXT-OUTBOARD-INCONSISTENT",
            build_consumption_stage_member_declaration_constructor_params(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    accepted_plaintext_outboard_forms: Some(BTreeSet::from([
                        MerkleOutboardForm::Ciphertext {
                            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                            codec_kind: MerkleCodecKind::EvmAbi,
                        },
                    ])),
                    ..Default::default()
                },
            ),
            ConsumptionDeclarationError::AcquisitionFormInconsistent,
        ),
        (
            "absent_only_forbids_outboard",
            "BRANCH-MEMBER-DECL-PLAINTEXT-OUTBOARD-INCONSISTENT",
            build_consumption_stage_member_declaration_constructor_params(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    accepted_disclosure_modes: Some(BTreeSet::from([
                        PlaintextRootDisclosureMode::Absent,
                    ])),
                    accepted_plaintext_outboard_forms: Some(BTreeSet::from([
                        MerkleOutboardForm::PlaintextPublic {
                            codec_kind: MerkleCodecKind::EvmAbi,
                        },
                    ])),
                    ..Default::default()
                },
            ),
            ConsumptionDeclarationError::AcquisitionFormInconsistent,
        ),
        (
            "keyed_outboard_unaccepted_scheme",
            "BRANCH-MEMBER-DECL-PLAINTEXT-OUTBOARD-INCONSISTENT",
            build_consumption_stage_member_declaration_constructor_params(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    accepted_commitment_schemes: Some(BTreeSet::from([
                        CommitmentSchemeId::CtMerkle512_4kV1,
                    ])),
                    accepted_plaintext_outboard_forms: Some(BTreeSet::from([
                        MerkleOutboardForm::PlaintextPublic {
                            codec_kind: MerkleCodecKind::EvmAbi,
                        },
                        MerkleOutboardForm::PlaintextKeyed {
                            scheme_id: CommitmentSchemeId::Blake3Bao1k,
                            codec_kind: MerkleCodecKind::EvmAbi,
                        },
                    ])),
                    ..Default::default()
                },
            ),
            ConsumptionDeclarationError::AcquisitionFormInconsistent,
        ),
        (
            "missing_required_inner_family_lowest_ord",
            "BRANCH-MEMBER-DECL-MISSING-REQUIRED-INNER-FAMILY",
            build_consumption_stage_member_declaration_constructor_params(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    fixed_inner_families: Some(missing_clock_and_custody),
                    ..Default::default()
                },
            ),
            ConsumptionDeclarationError::MissingRequiredInnerFamily {
                inner_family: ConsumptionInnerFamilyKind::ClockFreshness,
            },
        ),
        (
            "pairwise_algebra_refused",
            "BRANCH-MEMBER-DECL-PAIRWISE-ALGEBRA-REFUSED",
            build_consumption_stage_member_declaration_constructor_params(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    accepted_envelope_algebras: Some(BTreeSet::from([
                        EnvelopeAlgebraIdentifier::ModuleLweCat5,
                        EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
                    ])),
                    ..Default::default()
                },
            ),
            ConsumptionDeclarationError::PairwiseEnvelopeAlgebraRefused {
                algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
            },
        ),
        (
            "custody_single_use_form_refused",
            "BRANCH-MEMBER-DECL-NON-MEMORY-ONLY-SINGLE-USE-REFUSED",
            build_consumption_stage_member_declaration_constructor_params(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    accepted_single_use_decrypt_forms: Some(BTreeSet::from([custody_su])),
                    ..Default::default()
                },
            ),
            ConsumptionDeclarationError::NonMemoryOnlySingleUseFormRefused {
                actual_form: custody_su,
            },
        ),
        (
            "min_quorum_nodes_below_min",
            "BRANCH-MEMBER-DECL-POLICY-BOUNDS-INVALID",
            build_consumption_stage_member_declaration_constructor_params(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    min_quorum_configured_nodes: Some(2_u8),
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
            "min_quorum_agreements_below_min",
            "BRANCH-MEMBER-DECL-POLICY-BOUNDS-INVALID",
            build_consumption_stage_member_declaration_constructor_params(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    min_quorum_required_agreements: Some(1_u8),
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
            "max_freshness_window_zero",
            "BRANCH-MEMBER-DECL-POLICY-BOUNDS-INVALID",
            build_consumption_stage_member_declaration_constructor_params(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    max_freshness_window_seconds: Some(0_u32),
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
            "max_pending_settlement_attempts_zero",
            "BRANCH-MEMBER-DECL-POLICY-BOUNDS-INVALID",
            build_consumption_stage_member_declaration_constructor_params(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    max_pending_settlement_attempts: Some(0_u16),
                    ..Default::default()
                },
            ),
            ConsumptionDeclarationError::RetryAttemptBoundOutOfBounds {
                actual_attempts: 0_u16,
                min_attempts: MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS,
                max_attempts: MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS,
            },
        ),
        (
            "max_batch_size_zero",
            "BRANCH-MEMBER-DECL-POLICY-BOUNDS-INVALID",
            build_consumption_stage_member_declaration_constructor_params(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    max_batch_size: Some(0_u16),
                    ..Default::default()
                },
            ),
            ConsumptionDeclarationError::BatchSizeOutOfBounds {
                actual_size: 0_u16,
                max_size: MAX_ATTEMPT_BATCH_SIZE,
            },
        ),
    ];

    // Act
    let actual_errors: Vec<(
        &str,
        &str,
        Result<ConsumptionStageMemberDeclaration, ConsumptionDeclarationError>,
    )> = invalid_cases
        .iter()
        .map(|(case_name, branch, params, _)| {
            (
                *case_name,
                *branch,
                ConsumptionStageMemberDeclaration::try_new(params.clone()),
            )
        })
        .collect();
    let valid_full = build_consumption_stage_member_declaration(
        ConsumptionStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let valid_absent_only = ConsumptionStageMemberDeclaration::try_new(
        build_consumption_stage_member_declaration_constructor_params(
            ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                accepted_disclosure_modes: Some(BTreeSet::from([
                    PlaintextRootDisclosureMode::Absent,
                ])),
                accepted_plaintext_outboard_forms: Some(BTreeSet::new()),
                ..Default::default()
            },
        ),
    );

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
    assert_eq!(
        valid_full.identifier(),
        ConsumptionStageIdentifier::ReadPath
    );
    assert!(!valid_full.performs_irreversible_side_effect());
    assert!(!valid_full.refusal_can_follow_own_irreversible_effect());
    let valid_absent_only =
        valid_absent_only.expect("Absent-only declaration admits empty plaintext outboard set");
    assert!(
        valid_absent_only
            .accepted_plaintext_outboard_forms()
            .is_empty()
    );
} // consumption_stage_member_declaration_enforces_all_invariants
