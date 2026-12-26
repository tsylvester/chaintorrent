//! Unit tests for `fold_plan` compatibility-suite alignment, secret form checking, and single-use single-consumer uniqueness for [`super`].

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use chain_forms_port::declaration::ChainFormsIdentifier;
use clock_port::declaration::ClockIdentifier;
use entropy_port::declaration::EntropyIdentifier;
use kdf_port::declaration::KdfIdentifier;
use protocol_products::compatibility_suite::{
    SuiteCanonicalCodecIdentifier, SuiteChainFormsIdentifier, SuiteEnvelopeConstructionIdentifier,
    SuiteKdfIdentifier, SuiteKemConstructionIdentifier, SuitePayloadCipherIdentifier,
    SuiteProofConstructionIdentifier,
};

use crate::error::{CompositionRefusalDetail, OrchestratorFamilyIdentifier};
use crate::plan_intake::{
    AdmittedMemberSelection, AdmittedPlanCompatibilityBinding, AdmittedPlanDocumentOverrides,
    AdmittedPlanEdge, AdmittedPlanStage, PlanCompatibilityReleaseBinding,
    build_admitted_plan_document,
};

use super::test_fold_dag_and_acceptance::{build_envelope_for_plan, sid, slot};
use super::{
    FoldPlanDeps, FoldPlanParams, FoldPlanPayload, StageFoldSpecOverrides,
    StageSlotCustodyBindings, StageSlotCustodyBindingsParams,
    build_stage_acceptance_input_for_selection, build_stage_fold_spec, fold_plan,
};

fn pq_compatibility_suite() -> AdmittedPlanCompatibilityBinding {
    AdmittedPlanCompatibilityBinding {
        release_binding: PlanCompatibilityReleaseBinding::PostQuantumOnlyPurePostQuantumLattice,
        chain_forms: SuiteChainFormsIdentifier::ChainPq,
        kem: SuiteKemConstructionIdentifier::C12Mp,
        envelope: SuiteEnvelopeConstructionIdentifier::MlweEnvelope,
        proof: SuiteProofConstructionIdentifier::Lnp22Ve,
        payload_cipher: SuitePayloadCipherIdentifier::Aes256Ctr,
        kdf: SuiteKdfIdentifier::Kmac256,
        canonical_codec: SuiteCanonicalCodecIdentifier::EvmAbi,
    }
}

/// Covers: IC-05, IC-09, BRANCH-FOLD-COMPATIBILITY-SUITE-MISMATCH
/// Contract: fold_plan refuses suite-participating stages whose member or accepted forms disagree with the admitted plan's compatibility_suite.
/// Arrange: a PostQuantumOnlyPurePostQuantumLattice/ChainPq compatibility_suite plan containing a ChainForms(Evm) stage, and a separate plan containing a Kdf(Blake3Keyed) stage.
/// Act: invoke fold_plan on both plans.
/// Assert: both return Err(CompositionRefusal) with CompatibilitySuiteMismatch attributed to the offending stage and family.
#[test]
fn fold_plan_refuses_compatibility_suite_mismatch() {
    // Arrange
    let suite = pq_compatibility_suite();
    let cf_stage = sid("stage_chain_forms");
    let cf_sel = AdmittedMemberSelection::ChainForms(ChainFormsIdentifier::Evm);
    let plan_cf = build_admitted_plan_document(AdmittedPlanDocumentOverrides {
        compatibility_suite: Some(Some(suite)),
        stages: Some(BTreeMap::from([(
            cf_stage.clone(),
            AdmittedPlanStage {
                stage_id: cf_stage.clone(),
                selection: cf_sel,
                parameters: BTreeMap::new(),
            },
        )])),
        edges: Some(BTreeSet::new()),
        ..Default::default()
    });
    let env_cf = build_envelope_for_plan(&plan_cf, BTreeMap::new());

    let kdf_stage = sid("stage_kdf");
    let kdf_sel = AdmittedMemberSelection::Kdf(KdfIdentifier::Blake3Keyed);
    let plan_kdf = build_admitted_plan_document(AdmittedPlanDocumentOverrides {
        compatibility_suite: Some(Some(suite)),
        stages: Some(BTreeMap::from([(
            kdf_stage.clone(),
            AdmittedPlanStage {
                stage_id: kdf_stage.clone(),
                selection: kdf_sel,
                parameters: BTreeMap::new(),
            },
        )])),
        edges: Some(BTreeSet::new()),
        ..Default::default()
    });
    let env_kdf = build_envelope_for_plan(&plan_kdf, BTreeMap::new());

    // Act
    let err_cf = fold_plan(
        &FoldPlanDeps {},
        FoldPlanParams {
            declaration_envelope: &env_cf,
        },
        FoldPlanPayload {
            admitted_plan: &plan_cf,
            stage_specs: BTreeMap::from([(
                cf_stage.clone(),
                build_stage_fold_spec(StageFoldSpecOverrides {
                    acceptance_input: Some(build_stage_acceptance_input_for_selection(cf_sel)),
                    ..Default::default()
                }),
            )]),
        },
    )
    .unwrap_err();
    let err_kdf = fold_plan(
        &FoldPlanDeps {},
        FoldPlanParams {
            declaration_envelope: &env_kdf,
        },
        FoldPlanPayload {
            admitted_plan: &plan_kdf,
            stage_specs: BTreeMap::from([(
                kdf_stage.clone(),
                build_stage_fold_spec(StageFoldSpecOverrides {
                    acceptance_input: Some(build_stage_acceptance_input_for_selection(kdf_sel)),
                    ..Default::default()
                }),
            )]),
        },
    )
    .unwrap_err();

    // Assert
    assert_eq!(
        err_cf.detail(),
        &CompositionRefusalDetail::CompatibilitySuiteMismatch {
            stage_id: cf_stage,
            family: OrchestratorFamilyIdentifier::ChainForms,
        }
    );
    assert_eq!(
        err_kdf.detail(),
        &CompositionRefusalDetail::CompatibilitySuiteMismatch {
            stage_id: kdf_stage,
            family: OrchestratorFamilyIdentifier::Kdf,
        }
    );
} // fold_plan_refuses_compatibility_suite_mismatch

/// Covers: IC-05, BRANCH-FOLD-SECRET-FORM-MISMATCH
/// Contract: fold_plan refuses mismatched producer/consumer SecretFormDescriptors across an edge and Entropy produced_secret_slots disagreeing with EntropyOutputForms.
/// Arrange: a 2-stage plan where producer emits EntropyDraw(32) and consumer expects EntropyDraw(64), plus an Entropy stage declaring a mismatched produced_secret_slots entry.
/// Act: invoke fold_plan on both plans.
/// Assert: both return Err(CompositionRefusal) with SecretFormMismatch carrying exact expected_form and actual_form.
#[test]
fn fold_plan_refuses_secret_form_mismatch_on_edge_and_entropy() {
    // Arrange
    let prod = sid("stage_a");
    let cons = sid("stage_b");
    let clock = AdmittedMemberSelection::Clock(ClockIdentifier::OsClock);
    let actual_secret = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: 32,
    };
    let expected_secret = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: 64,
    };
    let plan_edge = build_admitted_plan_document(AdmittedPlanDocumentOverrides {
        stages: Some(BTreeMap::from([
            (
                prod.clone(),
                AdmittedPlanStage {
                    stage_id: prod.clone(),
                    selection: clock,
                    parameters: BTreeMap::new(),
                },
            ),
            (
                cons.clone(),
                AdmittedPlanStage {
                    stage_id: cons.clone(),
                    selection: clock,
                    parameters: BTreeMap::new(),
                },
            ),
        ])),
        edges: Some(BTreeSet::from([AdmittedPlanEdge {
            from_stage: prod.clone(),
            from_output_slot: slot("secret_out"),
            to_stage: cons.clone(),
            to_input_slot: slot("secret_in"),
        }])),
        ..Default::default()
    });
    let env_edge = build_envelope_for_plan(&plan_edge, BTreeMap::new());
    let prod_custody = StageSlotCustodyBindings::try_new(StageSlotCustodyBindingsParams {
        produced_single_use_slots: BTreeMap::new(),
        expected_single_use_input_slots: BTreeMap::new(),
        produced_secret_slots: BTreeMap::from([(slot("secret_out"), actual_secret)]),
        expected_secret_input_slots: BTreeMap::new(),
    })
    .unwrap();
    let cons_custody = StageSlotCustodyBindings::try_new(StageSlotCustodyBindingsParams {
        produced_single_use_slots: BTreeMap::new(),
        expected_single_use_input_slots: BTreeMap::new(),
        produced_secret_slots: BTreeMap::new(),
        expected_secret_input_slots: BTreeMap::from([(slot("secret_in"), expected_secret)]),
    })
    .unwrap();

    // Entropy produced_secret_slots mismatch
    let ent_stage = sid("stage_entropy");
    let ent_sel = AdmittedMemberSelection::Entropy(EntropyIdentifier::Os);
    let plan_ent = build_admitted_plan_document(AdmittedPlanDocumentOverrides {
        stages: Some(BTreeMap::from([(
            ent_stage.clone(),
            AdmittedPlanStage {
                stage_id: ent_stage.clone(),
                selection: ent_sel,
                parameters: BTreeMap::new(),
            },
        )])),
        edges: Some(BTreeSet::new()),
        ..Default::default()
    });
    let env_ent = build_envelope_for_plan(&plan_ent, BTreeMap::new());
    let wrong_ent_secret = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 64,
    };
    let ent_custody = StageSlotCustodyBindings::try_new(StageSlotCustodyBindingsParams {
        produced_single_use_slots: BTreeMap::new(),
        expected_single_use_input_slots: BTreeMap::new(),
        produced_secret_slots: BTreeMap::from([(slot("random_bytes"), wrong_ent_secret)]),
        expected_secret_input_slots: BTreeMap::new(),
    })
    .unwrap();

    // Act
    let err_edge = fold_plan(
        &FoldPlanDeps {},
        FoldPlanParams {
            declaration_envelope: &env_edge,
        },
        FoldPlanPayload {
            admitted_plan: &plan_edge,
            stage_specs: BTreeMap::from([
                (
                    prod,
                    build_stage_fold_spec(StageFoldSpecOverrides {
                        custody_bindings: Some(prod_custody),
                        ..Default::default()
                    }),
                ),
                (
                    cons.clone(),
                    build_stage_fold_spec(StageFoldSpecOverrides {
                        custody_bindings: Some(cons_custody),
                        ..Default::default()
                    }),
                ),
            ]),
        },
    )
    .unwrap_err();
    let err_ent = fold_plan(
        &FoldPlanDeps {},
        FoldPlanParams {
            declaration_envelope: &env_ent,
        },
        FoldPlanPayload {
            admitted_plan: &plan_ent,
            stage_specs: BTreeMap::from([(
                ent_stage.clone(),
                build_stage_fold_spec(StageFoldSpecOverrides {
                    acceptance_input: Some(build_stage_acceptance_input_for_selection(ent_sel)),
                    custody_bindings: Some(ent_custody),
                    ..Default::default()
                }),
            )]),
        },
    )
    .unwrap_err();

    // Assert
    assert_eq!(
        err_edge.detail(),
        &CompositionRefusalDetail::SecretFormMismatch {
            stage_id: cons,
            family: OrchestratorFamilyIdentifier::Clock,
            expected_form: expected_secret,
            actual_form: actual_secret,
        }
    );
    let CompositionRefusalDetail::SecretFormMismatch {
        stage_id,
        family,
        expected_form,
        actual_form,
    } = err_ent.detail()
    else {
        panic!(
            "expected SecretFormMismatch for Entropy, got {:?}",
            err_ent.detail()
        );
    };
    assert_eq!(stage_id, &ent_stage);
    assert_eq!(*family, OrchestratorFamilyIdentifier::Entropy);
    assert_eq!(
        expected_form.material_kind(),
        SecretMaterialKind::EntropyDraw
    );
    assert_eq!(
        expected_form.custody_class(),
        SecretCustodyClass::MemoryOnly
    );
    assert_eq!(*actual_form, wrong_ent_secret);
} // fold_plan_refuses_secret_form_mismatch_on_edge_and_entropy

/// Covers: IC-05, BRANCH-FOLD-SINGLE-USE-MULTIPLE-CONSUMERS
/// Contract: fold_plan refuses routing one produced single-use output slot to two distinct consumer stages with SingleUseMultipleConsumers.
/// Arrange: a 3-stage fan-out DAG (stage_a -> stage_b and stage_a -> stage_c) sharing one single-use output slot on stage_a.
/// Act: invoke fold_plan.
/// Assert: returns Err(CompositionRefusal) with SingleUseMultipleConsumers naming stage_a, existing consumer stage_b, and conflicting consumer stage_c.
#[test]
fn fold_plan_refuses_single_use_multiple_consumers() {
    // Arrange
    let stage_a = sid("stage_a");
    let stage_b = sid("stage_b");
    let stage_c = sid("stage_c");
    let clock = AdmittedMemberSelection::Clock(ClockIdentifier::OsClock);
    let su_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 64,
    };
    let plan = build_admitted_plan_document(AdmittedPlanDocumentOverrides {
        stages: Some(BTreeMap::from([
            (
                stage_a.clone(),
                AdmittedPlanStage {
                    stage_id: stage_a.clone(),
                    selection: clock,
                    parameters: BTreeMap::new(),
                },
            ),
            (
                stage_b.clone(),
                AdmittedPlanStage {
                    stage_id: stage_b.clone(),
                    selection: clock,
                    parameters: BTreeMap::new(),
                },
            ),
            (
                stage_c.clone(),
                AdmittedPlanStage {
                    stage_id: stage_c.clone(),
                    selection: clock,
                    parameters: BTreeMap::new(),
                },
            ),
        ])),
        edges: Some(BTreeSet::from([
            AdmittedPlanEdge {
                from_stage: stage_a.clone(),
                from_output_slot: slot("token_out"),
                to_stage: stage_b.clone(),
                to_input_slot: slot("token_in"),
            },
            AdmittedPlanEdge {
                from_stage: stage_a.clone(),
                from_output_slot: slot("token_out"),
                to_stage: stage_c.clone(),
                to_input_slot: slot("token_in"),
            },
        ])),
        ..Default::default()
    });
    let env = build_envelope_for_plan(&plan, BTreeMap::new());
    let prod_custody = StageSlotCustodyBindings::try_new(StageSlotCustodyBindingsParams {
        produced_single_use_slots: BTreeMap::from([(slot("token_out"), su_form)]),
        expected_single_use_input_slots: BTreeMap::new(),
        produced_secret_slots: BTreeMap::new(),
        expected_secret_input_slots: BTreeMap::new(),
    })
    .unwrap();

    // Act
    let err = fold_plan(
        &FoldPlanDeps {},
        FoldPlanParams {
            declaration_envelope: &env,
        },
        FoldPlanPayload {
            admitted_plan: &plan,
            stage_specs: BTreeMap::from([
                (
                    stage_a.clone(),
                    build_stage_fold_spec(StageFoldSpecOverrides {
                        custody_bindings: Some(prod_custody),
                        ..Default::default()
                    }),
                ),
                (stage_b.clone(), build_stage_fold_spec(Default::default())),
                (stage_c.clone(), build_stage_fold_spec(Default::default())),
            ]),
        },
    )
    .unwrap_err();

    // Assert
    assert_eq!(
        err.detail(),
        &CompositionRefusalDetail::SingleUseMultipleConsumers {
            producer_stage: stage_a,
            output_slot: slot("token_out"),
            existing_consumer_stage: stage_b,
            conflicting_consumer_stage: stage_c,
            form_descriptor: su_form,
        }
    );
} // fold_plan_refuses_single_use_multiple_consumers
