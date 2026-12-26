//! Unit tests for relational witnesses, `EC-08` lifecycle records, pre-`Hard` reorg entries, monotonic timelines, `ChainSubstituteInitialState`, and `ChainPortSubstitute::new` in [`super`].

use std::collections::BTreeMap;

use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use crate::error::ValidServiceDeclarationFailure;
use crate::ledger_views::{
    AuthorizationDecision, AuthorizationDenialReason, AuthorizationEvaluationOutcome,
    AuthorizationItemEvaluationOverrides, ChainIdentifier, SettlementReferenceOverrides,
    build_authorization_item_evaluation, build_settlement_reference,
};

use super::{
    ChainPortSubstitute, ChainPortSubstituteConstructorParams, ChainSubstituteActivePosture,
    ChainSubstituteChainAgnosticPosture, ChainSubstituteDivergentOverlayOverrides,
    ChainSubstituteEndpointHealth, ChainSubstituteEntitlementLifecycleRecord,
    ChainSubstituteEntitlementLifecycleRecordConstructorParams, ChainSubstituteError,
    ChainSubstituteInitialState, ChainSubstituteInitialStateConstructorParamsOverrides,
    ChainSubstituteSupersededReorgEntry, ChainSubstituteSupersededReorgEntryConstructorParams,
    ChainSubstituteTable, ChainSubstituteTierTimeline,
    ChainSubstituteTierTimelineConstructorParams, ChainSubstituteTransferStage, HardOrSettledTier,
    ValidAuthorizedLifecycleRecordParams, ValidChainAgnosticPostureBindingParams,
    ValidChainSubstituteInitialStateParams, ValidChainSubstituteTierTimelineParams,
    VerifiedAuthorizedEvaluation, VerifiedAuthorizedEvaluationConstructorParams,
    VerifiedChainDeclarationAndHead, VerifiedChainDeclarationAndHeadConstructorParams,
    VerifiedChainDeclarationAndHeadOverrides, VerifiedSubstitutePostureBinding,
    VerifiedSubstitutePostureBindingConstructorParams, build_chain_substitute_alias_key,
    build_chain_substitute_divergent_overlay,
    build_chain_substitute_entitlement_lifecycle_record_constructor_params,
    build_chain_substitute_initial_state_constructor_params,
    build_chain_substitute_superseded_reorg_entry,
    build_chain_substitute_tier_timeline_constructor_params, build_verified_authorized_evaluation,
    build_verified_chain_declaration_and_head,
    build_verified_chain_declaration_and_head_constructor_params,
};

/// Covers: XA-06@v3, BRANCH-DECLARATION-AND-HEAD-WITNESS-REFUSAL, BRANCH-DECLARATION-AND-HEAD-WITNESS-VALID
/// Contract: VerifiedChainDeclarationAndHead::try_new admits chain-, chain_id_number-, and read_reference()-aligned inputs and refuses any mismatch with exact typed errors.
/// Arrange: valid Base declaration-and-head params plus variants with mismatched chain, mismatched chain_id_number, and mismatched inspection height.
/// Act: invoke VerifiedChainDeclarationAndHead::try_new on all four inputs.
/// Assert: valid params succeed exposing matching accessors; each mismatch returns its exact ChainSubstituteError variant.
#[test]
fn declaration_and_head_witness_validates_alignment_and_refuses_mismatches() {
    // Arrange
    let valid_params =
        build_verified_chain_declaration_and_head_constructor_params(Default::default());
    let wrong_chain_head = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        chain_id_number: Some(512_001),
        ..Default::default()
    });
    let wrong_id_head = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        chain_id_number: Some(9_999),
        ..Default::default()
    });
    let other_head = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        chain_id_number: Some(valid_params.canonical_head.chain_id_number()),
        block_height: Some(valid_params.canonical_head.block_height() + 5),
        ..Default::default()
    });

    // Act
    let valid = VerifiedChainDeclarationAndHead::try_new(valid_params.clone());
    let err_chain = VerifiedChainDeclarationAndHead::try_new(
        VerifiedChainDeclarationAndHeadConstructorParams {
            canonical_head: wrong_chain_head,
            ..valid_params.clone()
        },
    );
    let err_id = VerifiedChainDeclarationAndHead::try_new(
        VerifiedChainDeclarationAndHeadConstructorParams {
            canonical_head: wrong_id_head,
            ..valid_params.clone()
        },
    );
    let err_insp = VerifiedChainDeclarationAndHead::try_new(
        VerifiedChainDeclarationAndHeadConstructorParams {
            canonical_head: other_head,
            ..valid_params
        },
    );

    // Assert
    let witness = valid.expect("aligned params succeed");
    assert_eq!(witness.chain_identifier(), ChainIdentifier::Base);
    assert_eq!(witness.chain_id_number(), 8_453);
    assert_eq!(
        err_chain,
        Err(ChainSubstituteError::ChainIdentityMismatch {
            expected_chain: ChainIdentifier::Base,
            actual_chain: ChainIdentifier::ChainPq,
        })
    );
    assert_eq!(
        err_id,
        Err(ChainSubstituteError::ChainIdNumberMismatch {
            expected_chain_id: 8_453,
            actual_chain_id: 9_999,
        })
    );
    assert_eq!(
        err_insp,
        Err(ChainSubstituteError::InspectionReferenceMismatch {
            expected_height: other_head.block_height(),
            actual_height: witness.canonical_head().block_height(),
        })
    );
} // declaration_and_head_witness_validates_alignment_and_refuses_mismatches

/// Covers: XA-06@v3, BRANCH-POSTURE-BINDING-REFUSAL, BRANCH-POSTURE-BINDING-TRY-NEW-AND-FROM-VALID
/// Contract: VerifiedSubstitutePostureBinding::try_new refuses cross-chain postures, lagging inspection mismatches, and corrupt_proof_verification on Base, while from_valid maps chain-agnostic postures infallibly.
/// Arrange: Base VerifiedChainDeclarationAndHead, ChainPq PreFoldFault, Base DivergentOverlay with corrupt_proof_verification = true, mismatched LaggingBehindHead, and valid HealthyCanonical / TransportUnavailable postures.
/// Act: call VerifiedSubstitutePostureBinding::try_new and VerifiedSubstitutePostureBinding::from_valid.
/// Assert: invalid bindings return exact ChainSubstituteError variants, while try_new and from_valid succeed with exact health_mode().
#[test]
fn posture_binding_refuses_mismatches_and_supports_infallible_from_valid() {
    // Arrange
    let base_head = build_verified_chain_declaration_and_head(Default::default());
    let pq_head =
        build_verified_chain_declaration_and_head(VerifiedChainDeclarationAndHeadOverrides {
            chain_identifier: Some(ChainIdentifier::ChainPq),
            ..Default::default()
        });
    let cross_chain_fault = ChainSubstituteActivePosture::PreFoldFault {
        failure: ValidServiceDeclarationFailure::ChainIdMismatch {
            expected_chain: ChainIdentifier::ChainPq,
            observed_chain_id: Some(1),
        },
        attach_member_source: false,
    };
    let base_corrupt_proof = ChainSubstituteActivePosture::DivergentOverlay(Box::new(
        build_chain_substitute_divergent_overlay(ChainSubstituteDivergentOverlayOverrides {
            target_reference: Some(*base_head.canonical_head()),
            corrupt_proof_verification: Some(true),
            ..Default::default()
        }),
    ));
    let other_ref = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        chain_id_number: Some(base_head.chain_id_number()),
        block_height: Some(base_head.canonical_head().block_height() - 1),
        ..Default::default()
    });
    let mismatched_lag = ChainSubstituteActivePosture::LaggingBehindHead {
        lagging_head: other_ref,
        canonical_inspection: base_head.canonical_inspection().clone(),
    };
    let pq_corrupt_proof = ChainSubstituteActivePosture::DivergentOverlay(Box::new(
        build_chain_substitute_divergent_overlay(ChainSubstituteDivergentOverlayOverrides {
            target_reference: Some(*pq_head.canonical_head()),
            conflicting_evaluation: Some(None),
            corrupt_proof_verification: Some(true),
            ..Default::default()
        }),
    ));

    // Act
    let err_cross = VerifiedSubstitutePostureBinding::try_new(
        VerifiedSubstitutePostureBindingConstructorParams {
            verified_head: base_head.clone(),
            active_posture: cross_chain_fault,
        },
    );
    let err_corrupt_base = VerifiedSubstitutePostureBinding::try_new(
        VerifiedSubstitutePostureBindingConstructorParams {
            verified_head: base_head.clone(),
            active_posture: base_corrupt_proof,
        },
    );
    let err_lag = VerifiedSubstitutePostureBinding::try_new(
        VerifiedSubstitutePostureBindingConstructorParams {
            verified_head: base_head.clone(),
            active_posture: mismatched_lag,
        },
    );
    let ok_pq_corrupt = VerifiedSubstitutePostureBinding::try_new(
        VerifiedSubstitutePostureBindingConstructorParams {
            verified_head: pq_head,
            active_posture: pq_corrupt_proof,
        },
    );
    let ok_from_valid =
        VerifiedSubstitutePostureBinding::from_valid(ValidChainAgnosticPostureBindingParams {
            verified_head: base_head,
            posture: ChainSubstituteChainAgnosticPosture::TransportUnavailable,
        });

    // Assert
    assert_eq!(
        err_cross,
        Err(ChainSubstituteError::ChainIdentityMismatch {
            expected_chain: ChainIdentifier::Base,
            actual_chain: ChainIdentifier::ChainPq,
        })
    );
    assert_eq!(
        err_corrupt_base,
        Err(ChainSubstituteError::ChainIdentityMismatch {
            expected_chain: ChainIdentifier::ChainPq,
            actual_chain: ChainIdentifier::Base,
        })
    );
    assert_eq!(
        err_lag,
        Err(ChainSubstituteError::InspectionReferenceMismatch {
            expected_height: other_ref.block_height(),
            actual_height: ok_from_valid
                .verified_head()
                .canonical_head()
                .block_height(),
        })
    );
    assert_eq!(
        ok_pq_corrupt
            .expect("ChainPq corrupt proof overlay succeeds")
            .endpoint_health(),
        ChainSubstituteEndpointHealth::DivergentViewOverlay
    );
    assert_eq!(
        ok_from_valid.endpoint_health(),
        ChainSubstituteEndpointHealth::TransportUnavailable
    );
} // posture_binding_refuses_mismatches_and_supports_infallible_from_valid

/// Covers: EC-08, BRANCH-LIFECYCLE-RECORD-STAGE-OR-TIER-REFUSAL, BRANCH-LIFECYCLE-RECORD-TRY-NEW-AND-FROM-VALID
/// Contract: VerifiedAuthorizedEvaluation refuses non-Authorized evaluations, ChainSubstituteEntitlementLifecycleRecord::try_new refuses premature pre-Hard destruction and unfinalized Hard states, and from_valid constructs ActiveHolderAuthorized infallibly.
/// Arrange: valid Authorized evaluation, Denied evaluation at Soft vs Hard, ObservedPreHardStop at Hard, and FinalizedAtHardDestroy at Soft.
/// Act: invoke VerifiedAuthorizedEvaluation::try_new, ChainSubstituteEntitlementLifecycleRecord::try_new, and ChainSubstituteEntitlementLifecycleRecord::from_valid.
/// Assert: contradictory EC-08 stage/tier combinations fail with exact errors while valid try_new and from_valid succeed.
#[test]
fn lifecycle_record_enforces_ec08_tier_invariants_and_infallible_from_valid() {
    // Arrange
    let authorized = build_verified_authorized_evaluation(Default::default());
    let soft_ref = *authorized
        .evaluation()
        .attempt_context()
        .settlement_reference();
    let hard_ref = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(soft_ref.chain_identifier()),
        chain_id_number: Some(soft_ref.chain_id_number()),
        block_height: Some(soft_ref.block_height() + 10),
        settlement_tier: Some(SettlementTierIdentifier::Hard),
        block_timestamp_unix_seconds: Some(soft_ref.block_timestamp_unix_seconds() + 120),
        ..Default::default()
    });
    let denied_soft = build_authorization_item_evaluation(AuthorizationItemEvaluationOverrides {
        attempt_context: Some(authorized.evaluation().attempt_context().clone()),
        outcome: Some(AuthorizationEvaluationOutcome::Denied {
            reason: AuthorizationDenialReason::PrincipalNotCurrentHolder,
            active_interval: None,
        }),
        ..Default::default()
    });
    let mut hard_attempt_params =
        build_chain_substitute_entitlement_lifecycle_record_constructor_params(
            super::ChainSubstituteEntitlementLifecycleRecordConstructorParamsOverrides {
                observed_at_reference: Some(hard_ref),
                ..Default::default()
            },
        );
    let denied_hard = build_authorization_item_evaluation(AuthorizationItemEvaluationOverrides {
        attempt_context: Some(
            hard_attempt_params
                .active_evaluation
                .attempt_context()
                .clone(),
        ),
        outcome: Some(AuthorizationEvaluationOutcome::Denied {
            reason: AuthorizationDenialReason::StaleOrMismatchedInterval,
            active_interval: None,
        }),
        ..Default::default()
    });

    // Act
    let err_non_auth =
        VerifiedAuthorizedEvaluation::try_new(VerifiedAuthorizedEvaluationConstructorParams {
            evaluation: denied_soft.clone(),
        });
    let err_pre_hard_at_hard = ChainSubstituteEntitlementLifecycleRecord::try_new(
        ChainSubstituteEntitlementLifecycleRecordConstructorParams {
            stage: ChainSubstituteTransferStage::ObservedPreHardStop,
            active_evaluation: denied_hard.clone(),
            ..hard_attempt_params.clone()
        },
    );
    let err_hard_at_soft = ChainSubstituteEntitlementLifecycleRecord::try_new(
        ChainSubstituteEntitlementLifecycleRecordConstructorParams {
            chain_identifier: soft_ref.chain_identifier(),
            entitlement_contract: denied_soft.attempt_context().entitlement_contract().clone(),
            entitlement_id: denied_soft.attempt_context().entitlement_id().clone(),
            stage: ChainSubstituteTransferStage::FinalizedAtHardDestroy,
            observed_at_reference: soft_ref,
            hard_destruction_reference: Some(hard_ref),
            active_evaluation: denied_soft,
            pre_hard_authorized_backup: None,
        },
    );
    hard_attempt_params.stage = ChainSubstituteTransferStage::FinalizedAtHardDestroy;
    hard_attempt_params.hard_destruction_reference = Some(hard_ref);
    hard_attempt_params.active_evaluation = denied_hard;
    let ok_hard = ChainSubstituteEntitlementLifecycleRecord::try_new(hard_attempt_params);
    let ok_from_valid = ChainSubstituteEntitlementLifecycleRecord::from_valid(
        ValidAuthorizedLifecycleRecordParams {
            verified_authorized: authorized,
        },
    );

    // Assert
    assert_eq!(
        err_non_auth,
        Err(ChainSubstituteError::EvaluationStageMismatch {
            stage: ChainSubstituteTransferStage::ActiveHolderAuthorized,
            decision: AuthorizationDecision::Denied,
            denial_reason: Some(AuthorizationDenialReason::PrincipalNotCurrentHolder),
            reached_hard_destruction_tier: false,
        })
    );
    assert_eq!(
        err_pre_hard_at_hard,
        Err(ChainSubstituteError::InvalidTransferStageProgression {
            from_stage: ChainSubstituteTransferStage::ObservedPreHardStop,
            attempted_stage: ChainSubstituteTransferStage::ObservedPreHardStop,
            observed_tier: SettlementTierIdentifier::Hard,
        })
    );
    assert_eq!(
        err_hard_at_soft,
        Err(ChainSubstituteError::InvalidTransferStageProgression {
            from_stage: ChainSubstituteTransferStage::FinalizedAtHardDestroy,
            attempted_stage: ChainSubstituteTransferStage::FinalizedAtHardDestroy,
            observed_tier: SettlementTierIdentifier::Soft,
        })
    );
    let finalized = ok_hard.expect("valid Hard destruction succeeds");
    assert_eq!(
        finalized.stage(),
        ChainSubstituteTransferStage::FinalizedAtHardDestroy
    );
    assert_eq!(finalized.hard_destruction_reference(), Some(&hard_ref));
    assert_eq!(
        ok_from_valid.stage(),
        ChainSubstituteTransferStage::ActiveHolderAuthorized
    );
    assert_eq!(ok_from_valid.hard_destruction_reference(), None);
} // lifecycle_record_enforces_ec08_tier_invariants_and_infallible_from_valid

/// Covers: XA-06@v3, EC-08, BRANCH-TIER-TIMELINE-AND-REORG-ENTRY-REFUSAL, BRANCH-TIER-TIMELINE-AND-REORG-ENTRY-VALID-AND-FROM-VALID
/// Contract: ChainSubstituteSupersededReorgEntry refuses Hard/Settled references and identical replacements; ChainSubstituteTierTimeline refuses empty, non-monotonic, or overlapping canonical/superseded state while from_valid seeds infallibly.
/// Arrange: Hard reference reorg attempt, identical replacement reorg attempt, non-monotonic Soft < Hard timeline, overlapping canonical/superseded timeline, and valid VerifiedChainDeclarationAndHead.
/// Act: invoke try_new on invalid and valid inputs plus ChainSubstituteTierTimeline::from_valid.
/// Assert: invalid cases fail with FinalizedReferenceReorgForbidden, ReorgReplacementInvalid, NonMonotonicTierTimeline, and TimelineCanonicalSupersededConflict; valid try_new and from_valid succeed.
#[test]
fn tier_timeline_and_reorg_entry_enforce_finality_disjointness_and_monotonicity() {
    // Arrange
    let verified = build_verified_chain_declaration_and_head(Default::default());
    let soft = *verified.canonical_head();
    let hard_higher = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        chain_id_number: Some(soft.chain_id_number()),
        block_height: Some(soft.block_height() + 5),
        settlement_tier: Some(SettlementTierIdentifier::Hard),
        block_timestamp_unix_seconds: Some(soft.block_timestamp_unix_seconds() + 60),
        ..Default::default()
    });
    let hard_insp = crate::ledger_views::build_reference_tier_inspection_view(
        crate::ledger_views::ReferenceTierInspectionViewOverrides {
            is_priced: Some(false),
            declared_minimum_tier: Some(SettlementTierIdentifier::Soft),
            read_reference: Some(hard_higher),
            hard_destruction_reference: Some(Some(hard_higher)),
            observed_at_unix_seconds: Some(hard_higher.block_timestamp_unix_seconds() + 10),
            ..Default::default()
        },
    );
    let reorg_entry = build_chain_substitute_superseded_reorg_entry(Default::default());

    // Act
    let err_finalized = ChainSubstituteSupersededReorgEntry::try_new(
        ChainSubstituteSupersededReorgEntryConstructorParams {
            superseded_reference: hard_higher,
            superseded_inspection: hard_insp,
            replacement_reference: None,
        },
    );
    let err_same_repl = ChainSubstituteSupersededReorgEntry::try_new(
        ChainSubstituteSupersededReorgEntryConstructorParams {
            superseded_reference: soft,
            superseded_inspection: verified.canonical_inspection().clone(),
            replacement_reference: Some(soft),
        },
    );
    let err_non_mono =
        ChainSubstituteTierTimeline::try_new(ChainSubstituteTierTimelineConstructorParams {
            chain_identifier: ChainIdentifier::Base,
            chain_id_number: soft.chain_id_number(),
            tier_heads: BTreeMap::from([
                (SettlementTierIdentifier::Soft, soft),
                (SettlementTierIdentifier::Hard, hard_higher),
            ]),
            canonical_inspections: vec![verified.canonical_inspection().clone()],
            superseded_reorgs: Vec::new(),
        });
    let err_overlap =
        ChainSubstituteTierTimeline::try_new(ChainSubstituteTierTimelineConstructorParams {
            chain_identifier: ChainIdentifier::Base,
            chain_id_number: reorg_entry.superseded_reference().chain_id_number(),
            tier_heads: BTreeMap::from([(
                reorg_entry.superseded_reference().settlement_tier(),
                *reorg_entry.superseded_reference(),
            )]),
            canonical_inspections: vec![reorg_entry.superseded_inspection().clone()],
            superseded_reorgs: vec![reorg_entry.clone()],
        });
    let ok_timeline = ChainSubstituteTierTimeline::try_new(
        build_chain_substitute_tier_timeline_constructor_params(Default::default()),
    );
    let ok_from_valid =
        ChainSubstituteTierTimeline::from_valid(ValidChainSubstituteTierTimelineParams {
            verified_head: verified,
        });

    // Assert
    assert_eq!(
        err_finalized,
        Err(ChainSubstituteError::FinalizedReferenceReorgForbidden {
            finalized_tier: HardOrSettledTier::Hard,
            block_height: hard_higher.block_height(),
        })
    );
    assert_eq!(
        err_same_repl,
        Err(ChainSubstituteError::ReorgReplacementInvalid {
            block_height: soft.block_height(),
        })
    );
    assert_eq!(
        err_non_mono,
        Err(ChainSubstituteError::NonMonotonicTierTimeline {
            lower_tier: SettlementTierIdentifier::Hard,
            higher_tier: SettlementTierIdentifier::Soft,
        })
    );
    assert_eq!(
        err_overlap,
        Err(ChainSubstituteError::TimelineCanonicalSupersededConflict {
            block_height: reorg_entry.superseded_reference().block_height(),
        })
    );
    assert!(ok_timeline.is_ok());
    assert_eq!(ok_from_valid.chain_identifier(), ChainIdentifier::Base);
    assert_eq!(ok_from_valid.tier_heads().len(), 1);
} // tier_timeline_and_reorg_entry_enforce_finality_disjointness_and_monotonicity

/// Covers: XA-06@v3, EC-08, BRANCH-INITIAL-STATE-TABLE-OR-CHAIN-REFUSAL, BRANCH-INITIAL-STATE-VALID-FROM-VALID-AND-SUBSTITUTE-NEW
/// Contract: ChainSubstituteInitialState::try_new refuses unseeded alias targets, duplicate keys, and cross-chain mismatches, while from_valid and ChainPortSubstitute::new construct a live substitute with metadata-only Debug.
/// Arrange: valid initial state params, a dangling alias root variant, a duplicate deployment variant, and a ValidChainSubstituteInitialStateParams binding.
/// Act: call ChainSubstituteInitialState::try_new, ChainSubstituteInitialState::from_valid, and ChainPortSubstitute::new, inspecting chain_identifier(), endpoint_health(), and Debug.
/// Assert: invalid initial states fail with UnseededAliasTargetRoot / DuplicateLedgerEntryKey; valid initial state and substitute report exact chain, health, and secret-free Debug.
#[test]
fn initial_state_refuses_inconsistent_tables_and_constructs_live_substitute() {
    // Arrange
    let mut dangling = build_chain_substitute_initial_state_constructor_params(
        ChainSubstituteInitialStateConstructorParamsOverrides::default(),
    );
    let missing_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0xFE_u8; 64]),
    });
    dangling.aliases_to_root.insert(
        build_chain_substitute_alias_key(Default::default()),
        missing_root,
    );

    let mut dup_dep = build_chain_substitute_initial_state_constructor_params(
        ChainSubstituteInitialStateConstructorParamsOverrides::default(),
    );
    let first_dep = dup_dep.deployments[0].clone();
    dup_dep.deployments.push(first_dep);

    let binding =
        VerifiedSubstitutePostureBinding::from_valid(ValidChainAgnosticPostureBindingParams {
            verified_head: build_verified_chain_declaration_and_head(Default::default()),
            posture: ChainSubstituteChainAgnosticPosture::HealthyCanonical,
        });

    // Act
    let err_dangling = ChainSubstituteInitialState::try_new(dangling);
    let err_dup = ChainSubstituteInitialState::try_new(dup_dep);
    let ok_from_valid =
        ChainSubstituteInitialState::from_valid(ValidChainSubstituteInitialStateParams {
            posture_binding: binding,
        });
    let sub = ChainPortSubstitute::new(ChainPortSubstituteConstructorParams {
        initial_state: ok_from_valid,
    });
    let debug_str = format!("{sub:?}");

    // Assert
    assert_eq!(
        err_dangling,
        Err(ChainSubstituteError::UnseededAliasTargetRoot)
    );
    assert_eq!(
        err_dup,
        Err(ChainSubstituteError::DuplicateLedgerEntryKey {
            table: ChainSubstituteTable::DeploymentRecord,
        })
    );
    assert_eq!(sub.chain_identifier(), ChainIdentifier::Base);
    assert_eq!(
        sub.endpoint_health(),
        ChainSubstituteEndpointHealth::HealthyCanonical
    );
    assert!(debug_str.contains("base"));
    assert!(debug_str.contains("healthy_canonical"));
} // initial_state_refuses_inconsistent_tables_and_constructs_live_substitute
