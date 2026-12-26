//! Unit tests covering `StageEffectProfile`, `StageInnerChainExpectation`, `StageSlotCustodyBindings`, `StageAcceptanceInput`/`FoldedStageOutputForms` family projections, and `FoldedStage`/`FoldedPlan` accessors for [`super`].

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use chain_port::declaration::MIN_QUORUM_ENDPOINT_COUNT;
use chain_port::ledger_views::ChainIdentifier;
use clock_port::declaration::ClockIdentifier;
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, DeploymentIdFormDescriptor, PaymentAssetIdFormDescriptor,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

use crate::error::{
    OrchestratorFamilyIdentifier, SlotNameConstructorParams, StageFinalityMode,
    StageIdConstructorParams, build_slot_name,
};
use crate::plan_intake::{
    AdmittedMemberSelection, PlanDocumentVersion, all_46_family_member_selections,
};

use super::{
    EmptyStageSlotCustodyBindingsParams, FoldPlanFn, FoldPrimitiveError, FoldedPlanOverrides,
    FoldedStageOverrides, IrreversibleStageEffectParams, MAX_CUSTODY_SLOTS_PER_STAGE,
    NonIrreversibleStageEffectParams, StageCrashRepetitionRequirement, StageEffectProfile,
    StageEffectProfileParams, StageInnerChainExpectation, StageInnerChainExpectationParams,
    StageRefusalPosture, StageSlotCustodyBindings, StageSlotCustodyBindingsParams,
    build_expected_hash_card_chain_policy, build_folded_plan, build_folded_stage,
    build_folded_stage_output_forms_for_selection, build_stage_acceptance_input_for_selection,
    build_stage_slot_custody_bindings_params, mock_fold_plan,
};

/// Covers: IC-05, SI-10, BRANCH-EFFECT-PROFILE-INVALID-FINALITY, BRANCH-EFFECT-PROFILE-INVALID-SELF-REFUSAL, BRANCH-EFFECT-PROFILE-VALID-AND-ACCESSORS
/// Contract: StageEffectProfile::try_new refuses finality mismatches and invalid self-refusal claims, and admits valid profiles alongside infallible non_irreversible and irreversible constructors.
/// Arrange: invalid finality params (both directions), invalid self-refusal params (both directions), valid try_new params, and typed infallible params.
/// Act: invoke try_new, non_irreversible, and irreversible and query all five accessors.
/// Assert: invalid cases return exact FoldPrimitiveError variants and valid/infallible cases expose stored fields accurately.
#[test]
fn stage_effect_profile_validates_invariants_and_exposes_accessors() {
    // Arrange
    let missing_finality = StageEffectProfileParams {
        performs_irreversible_effect: true,
        finality_mode: None,
        can_raise_post_admission_refusal: false,
        refusal_can_follow_own_effect: false,
        crash_repetition: StageCrashRepetitionRequirement::IdempotentOrDeduplicated,
    };
    let unexpected_finality = StageEffectProfileParams {
        performs_irreversible_effect: false,
        finality_mode: Some(StageFinalityMode::Terminal),
        can_raise_post_admission_refusal: false,
        refusal_can_follow_own_effect: false,
        crash_repetition: StageCrashRepetitionRequirement::IdempotentOrDeduplicated,
    };
    let self_refusal_non_irrev = StageEffectProfileParams {
        performs_irreversible_effect: false,
        finality_mode: None,
        can_raise_post_admission_refusal: true,
        refusal_can_follow_own_effect: true,
        crash_repetition: StageCrashRepetitionRequirement::IdempotentOrDeduplicated,
    };
    let self_refusal_no_post_refusal = StageEffectProfileParams {
        performs_irreversible_effect: true,
        finality_mode: Some(StageFinalityMode::Compensable),
        can_raise_post_admission_refusal: false,
        refusal_can_follow_own_effect: true,
        crash_repetition: StageCrashRepetitionRequirement::IdempotentOrDeduplicated,
    };
    let valid_params = StageEffectProfileParams {
        performs_irreversible_effect: true,
        finality_mode: Some(StageFinalityMode::Compensable),
        can_raise_post_admission_refusal: true,
        refusal_can_follow_own_effect: true,
        crash_repetition: StageCrashRepetitionRequirement::RequiresExplicitPlanAdmission,
    };

    // Act
    let r1 = StageEffectProfile::try_new(missing_finality);
    let r2 = StageEffectProfile::try_new(unexpected_finality);
    let r3 = StageEffectProfile::try_new(self_refusal_non_irrev);
    let r4 = StageEffectProfile::try_new(self_refusal_no_post_refusal);
    let valid = StageEffectProfile::try_new(valid_params).unwrap();
    let non_irrev = StageEffectProfile::non_irreversible(NonIrreversibleStageEffectParams {
        can_raise_post_admission_refusal: false,
    });
    let irrev = StageEffectProfile::irreversible(IrreversibleStageEffectParams {
        finality_mode: StageFinalityMode::Resumable,
        refusal_posture: StageRefusalPosture::MayFollowOwnEffect,
        crash_repetition: StageCrashRepetitionRequirement::RequiresExplicitPlanAdmission,
    });

    // Assert
    assert_eq!(
        r1,
        Err(FoldPrimitiveError::InvalidIrreversibleFinalityProfile)
    );
    assert_eq!(
        r2,
        Err(FoldPrimitiveError::InvalidIrreversibleFinalityProfile)
    );
    assert_eq!(
        r3,
        Err(FoldPrimitiveError::InvalidRefusalFollowsOwnEffectProfile)
    );
    assert_eq!(
        r4,
        Err(FoldPrimitiveError::InvalidRefusalFollowsOwnEffectProfile)
    );
    assert!(valid.performs_irreversible_effect());
    assert_eq!(valid.finality_mode(), Some(StageFinalityMode::Compensable));
    assert!(valid.can_raise_post_admission_refusal());
    assert!(valid.refusal_can_follow_own_effect());
    assert_eq!(
        valid.crash_repetition(),
        StageCrashRepetitionRequirement::RequiresExplicitPlanAdmission
    );
    assert!(!non_irrev.performs_irreversible_effect());
    assert_eq!(non_irrev.finality_mode(), None);
    assert!(!non_irrev.can_raise_post_admission_refusal());
    assert!(!non_irrev.refusal_can_follow_own_effect());
    assert!(irrev.performs_irreversible_effect());
    assert_eq!(irrev.finality_mode(), Some(StageFinalityMode::Resumable));
    assert!(irrev.can_raise_post_admission_refusal());
    assert!(irrev.refusal_can_follow_own_effect());
} // stage_effect_profile_validates_invariants_and_exposes_accessors

/// Covers: IC-05, BRANCH-INNER-CHAIN-EXP-QUORUM-BELOW-MIN, BRANCH-INNER-CHAIN-EXP-VALID-AND-ACCESSORS
/// Contract: StageInnerChainExpectation::try_new refuses sub-quorum endpoint floors, admits valid expectations, and exposes exact read-only accessors.
/// Arrange: sub-quorum params (minimum_quorum_endpoints: Some(2)) and full valid params with verifier, content-terms, payment-asset, hash-card, TLS, quorum, and deployment-id expectations.
/// Act: invoke StageInnerChainExpectation::try_new on both and query all eight accessors on the admitted expectation.
/// Assert: sub-quorum returns Err(InvalidQuorumEndpointFloor { requested_endpoints: 2, min_required: 3 }) and valid expectation exposes every stored field.
#[test]
fn inner_chain_expectation_validates_quorum_and_exposes_accessors() {
    // Arrange
    let low_quorum = StageInnerChainExpectationParams {
        target_chain: ChainIdentifier::Base,
        expected_verifier_forms: BTreeSet::new(),
        expected_content_terms_forms: BTreeSet::new(),
        expected_payment_asset_forms: BTreeSet::new(),
        expected_hash_card_policy: None,
        expected_tls_profile_form: None,
        minimum_quorum_endpoints: Some(2),
        expected_deployment_id_form: None,
    };
    let hc_policy = build_expected_hash_card_chain_policy(Default::default());
    let valid_params = StageInnerChainExpectationParams {
        target_chain: ChainIdentifier::ChainPq,
        expected_verifier_forms: BTreeSet::from([VerifierForm::Lnp22VeCat5RegimeB]),
        expected_content_terms_forms: BTreeSet::from([ContentTermsFormDescriptor::RightsHolder]),
        expected_payment_asset_forms: BTreeSet::from([PaymentAssetIdFormDescriptor::Digest]),
        expected_hash_card_policy: Some(hc_policy),
        expected_tls_profile_form: Some(TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint),
        minimum_quorum_endpoints: Some(MIN_QUORUM_ENDPOINT_COUNT),
        expected_deployment_id_form: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
    };

    // Act
    let refused = StageInnerChainExpectation::try_new(low_quorum);
    let admitted = StageInnerChainExpectation::try_new(valid_params).unwrap();

    // Assert
    assert_eq!(
        refused,
        Err(FoldPrimitiveError::InvalidQuorumEndpointFloor {
            requested_endpoints: 2,
            min_required: MIN_QUORUM_ENDPOINT_COUNT,
        })
    );
    assert_eq!(admitted.target_chain(), ChainIdentifier::ChainPq);
    assert_eq!(
        admitted.expected_verifier_forms(),
        &BTreeSet::from([VerifierForm::Lnp22VeCat5RegimeB])
    );
    assert_eq!(
        admitted.expected_content_terms_forms(),
        &BTreeSet::from([ContentTermsFormDescriptor::RightsHolder])
    );
    assert_eq!(
        admitted.expected_payment_asset_forms(),
        &BTreeSet::from([PaymentAssetIdFormDescriptor::Digest])
    );
    assert_eq!(admitted.expected_hash_card_policy(), Some(hc_policy));
    assert_eq!(
        admitted.expected_tls_profile_form(),
        Some(TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint)
    );
    assert_eq!(
        admitted.minimum_quorum_endpoints(),
        Some(MIN_QUORUM_ENDPOINT_COUNT)
    );
    assert_eq!(
        admitted.expected_deployment_id_form(),
        Some(DeploymentIdFormDescriptor::CanonicalBytes64)
    );
} // inner_chain_expectation_validates_quorum_and_exposes_accessors

/// Covers: IC-05, BRANCH-CUSTODY-BINDINGS-EXCEEDS-MAX, BRANCH-CUSTODY-BINDINGS-VALID-AND-ACCESSORS
/// Contract: StageSlotCustodyBindings::try_new refuses maps exceeding MAX_CUSTODY_SLOTS_PER_STAGE (64) across all four maps and admits valid maps alongside empty().
/// Arrange: 65-entry oversized maps for produced_single_use, expected_single_use, produced_secret, and expected_secret, plus valid 1-entry maps and empty().
/// Act: invoke try_new on all oversized maps, try_new on valid maps, and empty().
/// Assert: each oversized map returns Err(CustodySlotsExceedMaximum { actual_count: 65, max_count: 64 }) and valid/empty expose exact map references.
#[test]
fn custody_bindings_enforces_slot_ceiling_and_exposes_accessors() {
    // Arrange
    let mut oversized_su = BTreeMap::new();
    let mut oversized_sec = BTreeMap::new();
    let su_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 64,
    };
    let sec_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: 32,
    };
    for idx in 0..=MAX_CUSTODY_SLOTS_PER_STAGE {
        let slot = crate::error::SlotName::try_new(SlotNameConstructorParams {
            raw: format!("slot_{idx}"),
        })
        .unwrap();
        oversized_su.insert(slot.clone(), su_form);
        oversized_sec.insert(slot, sec_form);
    }
    let valid_slot = build_slot_name(Default::default());
    let valid_params =
        build_stage_slot_custody_bindings_params(super::StageSlotCustodyBindingsParamsOverrides {
            produced_single_use_slots: Some(BTreeMap::from([(valid_slot.clone(), su_form)])),
            expected_single_use_input_slots: Some(BTreeMap::from([(valid_slot.clone(), su_form)])),
            produced_secret_slots: Some(BTreeMap::from([(valid_slot.clone(), sec_form)])),
            expected_secret_input_slots: Some(BTreeMap::from([(valid_slot.clone(), sec_form)])),
        });

    // Act
    let r_prod_su = StageSlotCustodyBindings::try_new(StageSlotCustodyBindingsParams {
        produced_single_use_slots: oversized_su.clone(),
        expected_single_use_input_slots: BTreeMap::new(),
        produced_secret_slots: BTreeMap::new(),
        expected_secret_input_slots: BTreeMap::new(),
    });
    let r_exp_su = StageSlotCustodyBindings::try_new(StageSlotCustodyBindingsParams {
        produced_single_use_slots: BTreeMap::new(),
        expected_single_use_input_slots: oversized_su,
        produced_secret_slots: BTreeMap::new(),
        expected_secret_input_slots: BTreeMap::new(),
    });
    let r_prod_sec = StageSlotCustodyBindings::try_new(StageSlotCustodyBindingsParams {
        produced_single_use_slots: BTreeMap::new(),
        expected_single_use_input_slots: BTreeMap::new(),
        produced_secret_slots: oversized_sec.clone(),
        expected_secret_input_slots: BTreeMap::new(),
    });
    let r_exp_sec = StageSlotCustodyBindings::try_new(StageSlotCustodyBindingsParams {
        produced_single_use_slots: BTreeMap::new(),
        expected_single_use_input_slots: BTreeMap::new(),
        produced_secret_slots: BTreeMap::new(),
        expected_secret_input_slots: oversized_sec,
    });
    let admitted = StageSlotCustodyBindings::try_new(valid_params).unwrap();
    let empty = StageSlotCustodyBindings::empty(EmptyStageSlotCustodyBindingsParams {});

    // Assert
    let expected_err = Err(FoldPrimitiveError::CustodySlotsExceedMaximum {
        actual_count: 65,
        max_count: MAX_CUSTODY_SLOTS_PER_STAGE,
    });
    assert_eq!(r_prod_su, expected_err);
    assert_eq!(r_exp_su, expected_err);
    assert_eq!(r_prod_sec, expected_err);
    assert_eq!(r_exp_sec, expected_err);
    assert_eq!(
        admitted.produced_single_use_slots().get(&valid_slot),
        Some(&su_form)
    );
    assert_eq!(
        admitted.expected_single_use_input_slots().get(&valid_slot),
        Some(&su_form)
    );
    assert_eq!(
        admitted.produced_secret_slots().get(&valid_slot),
        Some(&sec_form)
    );
    assert_eq!(
        admitted.expected_secret_input_slots().get(&valid_slot),
        Some(&sec_form)
    );
    assert!(empty.produced_single_use_slots().is_empty());
    assert!(empty.expected_single_use_input_slots().is_empty());
    assert!(empty.produced_secret_slots().is_empty());
    assert!(empty.expected_secret_input_slots().is_empty());
} // custody_bindings_enforces_slot_ceiling_and_exposes_accessors

/// Covers: IC-05, BRANCH-STAGE-IO-FAMILY-PROJECTION
/// Contract: StageAcceptanceInput::family and FoldedStageOutputForms::family project all 46 closed variants onto their exact owning OrchestratorFamilyIdentifier.
/// Arrange: one AdmittedMemberSelection per OrchestratorFamilyIdentifier across all 46 families.
/// Act: build StageAcceptanceInput and FoldedStageOutputForms for every selection and call family().
/// Assert: every variant projects onto selection.family() covering all 46 families in OrchestratorFamilyIdentifier::ALL.
#[test]
fn stage_acceptance_input_and_folded_output_project_all_46_families() {
    // Arrange
    let selections = all_46_family_member_selections();
    let mut seen_inputs = BTreeSet::new();
    let mut seen_outputs = BTreeSet::new();

    // Act
    for selection in selections {
        let input = build_stage_acceptance_input_for_selection(selection);
        let output = build_folded_stage_output_forms_for_selection(selection);
        assert_eq!(input.family(), selection.family());
        assert_eq!(output.family(), selection.family());
        seen_inputs.insert(input.family());
        seen_outputs.insert(output.family());
    }

    // Assert
    let expected: BTreeSet<_> = OrchestratorFamilyIdentifier::ALL.into_iter().collect();
    assert_eq!(seen_inputs, expected);
    assert_eq!(seen_outputs, expected);
} // stage_acceptance_input_and_folded_output_project_all_46_families

/// Covers: IC-05, IC-09, SI-10, BRANCH-FOLDED-STAGE-AND-PLAN-ACCESSORS
/// Contract: FoldedStage and FoldedPlan accessors expose every sealed field, stage lookup, and compensable/refusal-capable predicate, and mock_fold_plan matches FoldPlanFn.
/// Arrange: a built FoldedStage and FoldedPlan with one compensable stage and one refusal-capable stage.
/// Act: invoke every accessor on FoldedStage and FoldedPlan and check FoldPlanFn typing on mock_fold_plan.
/// Assert: every accessor returns the exact sealed value and predicates match counts and orders.
#[test]
fn folded_stage_and_plan_accessors_expose_all_sealed_fields() {
    // Arrange
    let stage_id = crate::error::StageId::try_new(StageIdConstructorParams {
        raw: "stage_clock".to_owned(),
    })
    .unwrap();
    let missing_id = crate::error::StageId::try_new(StageIdConstructorParams {
        raw: "stage_missing".to_owned(),
    })
    .unwrap();
    let selection = AdmittedMemberSelection::Clock(ClockIdentifier::OsClock);
    let stage = build_folded_stage(FoldedStageOverrides {
        stage_id: Some(stage_id.clone()),
        selection: Some(selection),
        admits_crash_repetition: Some(true),
        ..Default::default()
    });
    let plan = build_folded_plan(FoldedPlanOverrides {
        topological_stage_order: Some(vec![stage_id.clone()]),
        compensable_stage_order: Some(vec![stage_id.clone()]),
        reverse_compensable_stage_order: Some(vec![stage_id.clone()]),
        deepest_first_construction_order: Some(vec![selection]),
        stages: Some(BTreeMap::from([(stage_id.clone(), stage.clone())])),
        ..Default::default()
    });
    let mock_fn: FoldPlanFn = mock_fold_plan;
    let _ = mock_fn;

    // Act
    let stage_id_ref = stage.stage_id();
    let stage_selection = stage.selection();
    let stage_family = stage.family();
    let output_family = stage.accepted_output().family();
    let is_irreversible = stage.effect_profile().performs_irreversible_effect();
    let comp_wired = stage.saga_wiring().compensation_wired;
    let admits_rep = stage.admits_crash_repetition();
    let prod_su_empty = stage.produced_single_use_slots().is_empty();
    let cons_su_empty = stage.consumed_single_use_edges().is_empty();
    let prod_sec_empty = stage.produced_secret_slots().is_empty();
    let cons_sec_empty = stage.consumed_secret_slots().is_empty();
    let downstream_empty = stage.strictly_downstream_stages().is_empty();

    let schema_version = plan.schema_version();
    let plan_name_non_empty = !plan.plan_name().as_str().is_empty();
    let compat_suite = plan.compatibility_suite();
    let topo_order = plan.topological_stage_order();
    let comp_order = plan.compensable_stage_order();
    let rev_comp_order = plan.reverse_compensable_stage_order();
    let construct_order = plan.deepest_first_construction_order();
    let stages_len = plan.stages().len();
    let found_stage = plan.stage(&stage_id);
    let missing_stage = plan.stage(&missing_id);
    let edges_empty = plan.edges().is_empty();
    let su_consumers_empty = plan.single_use_consumers().is_empty();
    let non_irrev_count = plan.finality_summary().non_irreversible_count;
    let has_comp = plan.has_compensable_stages();
    let has_refusal = plan.has_refusal_capable_stages();

    // Assert
    assert_eq!(stage_id_ref, &stage_id);
    assert_eq!(stage_selection, selection);
    assert_eq!(stage_family, OrchestratorFamilyIdentifier::Clock);
    assert_eq!(output_family, OrchestratorFamilyIdentifier::Clock);
    assert!(!is_irreversible);
    assert!(comp_wired);
    assert!(admits_rep);
    assert!(prod_su_empty);
    assert!(cons_su_empty);
    assert!(prod_sec_empty);
    assert!(cons_sec_empty);
    assert!(downstream_empty);

    assert_eq!(schema_version, PlanDocumentVersion::V1);
    assert!(plan_name_non_empty);
    assert_eq!(compat_suite, None);
    assert_eq!(topo_order, std::slice::from_ref(&stage_id));
    assert_eq!(comp_order, std::slice::from_ref(&stage_id));
    assert_eq!(rev_comp_order, std::slice::from_ref(&stage_id));
    assert_eq!(construct_order, &[selection]);
    assert_eq!(stages_len, 1);
    assert_eq!(found_stage, Some(&stage));
    assert_eq!(missing_stage, None);
    assert!(edges_empty);
    assert!(su_consumers_empty);
    assert_eq!(non_irrev_count, 1);
    assert!(has_comp);
    assert!(has_refusal);
} // folded_stage_and_plan_accessors_expose_all_sealed_fields
