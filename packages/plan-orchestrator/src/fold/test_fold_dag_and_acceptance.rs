//! Unit tests for `fold_plan` DAG structure, declaration coverage, inner service expectations, and per-stage family acceptance (including opaque source downcasting) for [`super`].

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};

use chain_port::ledger_views::ChainIdentifier;
use clock_port::acceptance::ClockCompositionRefusal;
use clock_port::declaration::{
    ClockAuthorityScope, ClockIdentifier, ClockRequestForm, ClockStagePlanParams,
};
use discovery_port::declaration::{DiscoveryIdentifier, DiscoveryStagePlanParamsOverrides};
use entropy_port::declaration::EntropyIdentifier;

use crate::declaration_graph::{
    CheckDeclarationGraphCyclesDeps, CheckDeclarationGraphCyclesParams,
    CheckDeclarationGraphCyclesPayload, CollectedChainServiceDeclarations,
    CollectedChainServiceDeclarationsConstructorParams, DeclarationCollectionEnvelope,
    DeclarationCollectionEnvelopeConstructorParams, DeclaredInnerSelections,
    DeclaredInnerSelectionsConstructorParams, EmptyCollectedChainServiceDeclarationsParams,
    EmptyDeclaredInnerSelectionsParams, StaticMemberDeclarationSet,
    StaticMemberDeclarationSetConstructorParams,
    build_collected_chain_service_declaration_for_chain,
    build_static_member_declaration_for_selection, check_declaration_graph_cycles,
};
use crate::error::{
    CompositionRefusalDetail, OrchestratorFamilyIdentifier, SlotNameConstructorParams,
    StageIdConstructorParams,
};
use crate::plan_intake::{
    AdmitPlanDocumentDeps, AdmitPlanDocumentParams, AdmitPlanDocumentPayload,
    AdmittedMemberSelection, AdmittedPlanDocument, AdmittedPlanEdge, AdmittedPlanStage,
    PlanDocumentByteCeiling, PlanDocumentByteCeilingPreset, PlanDocumentByteCeilingPresetParams,
    PlanDocumentVersion, admit_plan_document, build_admitted_plan_document,
};

use super::{
    FoldPlanDeps, FoldPlanParams, FoldPlanPayload, StageAcceptanceInput, StageFoldSpecOverrides,
    StageInnerChainExpectation, StageInnerChainExpectationParams,
    build_stage_acceptance_input_for_selection, build_stage_fold_spec, fold_plan,
};

pub(super) fn sid(raw: &str) -> crate::error::StageId {
    crate::error::StageId::try_new(StageIdConstructorParams {
        raw: raw.to_owned(),
    })
    .unwrap()
}

pub(super) fn slot(raw: &str) -> crate::error::SlotName {
    crate::error::SlotName::try_new(SlotNameConstructorParams {
        raw: raw.to_owned(),
    })
    .unwrap()
}

pub(super) fn build_envelope_for_plan(
    plan: &AdmittedPlanDocument,
    inner_edges: BTreeMap<AdmittedMemberSelection, BTreeSet<AdmittedMemberSelection>>,
) -> DeclarationCollectionEnvelope {
    let inner_selections = if inner_edges.is_empty() {
        DeclaredInnerSelections::empty(EmptyDeclaredInnerSelectionsParams {})
    } else {
        DeclaredInnerSelections::try_new(DeclaredInnerSelectionsConstructorParams {
            edges: inner_edges,
        })
        .unwrap()
    };
    let graph = check_declaration_graph_cycles(
        &CheckDeclarationGraphCyclesDeps {},
        CheckDeclarationGraphCyclesParams { inner_selections },
        CheckDeclarationGraphCyclesPayload {
            admitted_plan: plan,
        },
    )
    .unwrap();
    let static_decls: Vec<_> = graph
        .required_static_members()
        .into_iter()
        .map(|m| {
            build_static_member_declaration_for_selection(m)
                .expect("required static member has fixture declaration")
        })
        .collect();
    let static_set =
        StaticMemberDeclarationSet::try_new(StaticMemberDeclarationSetConstructorParams {
            declarations: static_decls,
        })
        .unwrap();
    let required_chains = graph.required_chain_service_members();
    let chain_set = if required_chains.is_empty() {
        CollectedChainServiceDeclarations::empty(EmptyCollectedChainServiceDeclarationsParams {})
    } else {
        let decls = required_chains
            .into_iter()
            .map(build_collected_chain_service_declaration_for_chain)
            .collect();
        CollectedChainServiceDeclarations::try_new(
            CollectedChainServiceDeclarationsConstructorParams {
                acyclic_graph: &graph,
                declarations: decls,
            },
        )
        .unwrap()
    };
    DeclarationCollectionEnvelope::try_new(DeclarationCollectionEnvelopeConstructorParams {
        acyclic_graph: graph,
        static_declarations: static_set,
        chain_service_declarations: chain_set,
    })
    .unwrap()
}

/// Covers: IC-05, SI-10, BRANCH-FOLD-MISSING-STAGE-DEPENDENCY
/// Contract: fold_plan refuses dangling edge endpoints and unreferenced stage_specs keys with MissingStageDependency ahead of cycle traversal.
/// Arrange: an admitted plan with an edge naming a missing upstream stage, and a separate payload carrying an extra stage_specs key absent from the plan.
/// Act: invoke fold_plan on both payloads.
/// Assert: both return Err(CompositionRefusal) with MissingStageDependency carrying exact stage_id and missing_upstream_stage.
#[test]
fn fold_plan_refuses_missing_stage_dependency_and_unreferenced_spec() {
    // Arrange
    let stage_a = sid("stage_a");
    let ghost = sid("stage_ghost");
    let clock = AdmittedMemberSelection::Clock(ClockIdentifier::OsClock);
    let plan_dangling_edge =
        build_admitted_plan_document(crate::plan_intake::AdmittedPlanDocumentOverrides {
            stages: Some(BTreeMap::from([(
                stage_a.clone(),
                AdmittedPlanStage {
                    stage_id: stage_a.clone(),
                    selection: clock,
                    parameters: BTreeMap::new(),
                },
            )])),
            edges: Some(BTreeSet::from([AdmittedPlanEdge {
                from_stage: ghost.clone(),
                from_output_slot: slot("out_slot"),
                to_stage: stage_a.clone(),
                to_input_slot: slot("in_slot"),
            }])),
            ..Default::default()
        });
    let env_dangling = build_envelope_for_plan(&plan_dangling_edge, BTreeMap::new());
    let plan_clean =
        build_admitted_plan_document(crate::plan_intake::AdmittedPlanDocumentOverrides {
            stages: Some(BTreeMap::from([(
                stage_a.clone(),
                AdmittedPlanStage {
                    stage_id: stage_a.clone(),
                    selection: clock,
                    parameters: BTreeMap::new(),
                },
            )])),
            edges: Some(BTreeSet::new()),
            ..Default::default()
        });
    let env_clean = build_envelope_for_plan(&plan_clean, BTreeMap::new());
    let mut specs_with_extra = BTreeMap::new();
    specs_with_extra.insert(stage_a.clone(), build_stage_fold_spec(Default::default()));
    specs_with_extra.insert(ghost.clone(), build_stage_fold_spec(Default::default()));

    // Act
    let err_edge = fold_plan(
        &FoldPlanDeps {},
        FoldPlanParams {
            declaration_envelope: &env_dangling,
        },
        FoldPlanPayload {
            admitted_plan: &plan_dangling_edge,
            stage_specs: BTreeMap::from([(
                stage_a.clone(),
                build_stage_fold_spec(Default::default()),
            )]),
        },
    )
    .unwrap_err();
    let err_spec = fold_plan(
        &FoldPlanDeps {},
        FoldPlanParams {
            declaration_envelope: &env_clean,
        },
        FoldPlanPayload {
            admitted_plan: &plan_clean,
            stage_specs: specs_with_extra,
        },
    )
    .unwrap_err();

    // Assert
    assert_eq!(
        err_edge.detail(),
        &CompositionRefusalDetail::MissingStageDependency {
            stage_id: stage_a,
            missing_upstream_stage: ghost.clone(),
        }
    );
    assert_eq!(
        err_spec.detail(),
        &CompositionRefusalDetail::MissingStageDependency {
            stage_id: ghost.clone(),
            missing_upstream_stage: ghost,
        }
    );
} // fold_plan_refuses_missing_stage_dependency_and_unreferenced_spec

/// Covers: IC-05, SI-10, BRANCH-FOLD-PLAN-DAG-CYCLE
/// Contract: fold_plan refuses both self-loop and multi-hop plan DAG cycles with PlanDagCycle carrying the closing stage cycle path.
/// Arrange: a 1-stage self-loop plan (a -> a) and a 2-stage cycle plan (a -> b -> a).
/// Act: invoke fold_plan on both cyclic plans.
/// Assert: returns Err(CompositionRefusal) with PlanDagCycle carrying [a, a] and [a, b, a].
#[test]
fn fold_plan_refuses_self_loop_and_multi_hop_dag_cycles() {
    // Arrange
    let stage_a = sid("stage_a");
    let stage_b = sid("stage_b");
    let clock = AdmittedMemberSelection::Clock(ClockIdentifier::OsClock);
    let self_loop_plan =
        build_admitted_plan_document(crate::plan_intake::AdmittedPlanDocumentOverrides {
            stages: Some(BTreeMap::from([(
                stage_a.clone(),
                AdmittedPlanStage {
                    stage_id: stage_a.clone(),
                    selection: clock,
                    parameters: BTreeMap::new(),
                },
            )])),
            edges: Some(BTreeSet::from([AdmittedPlanEdge {
                from_stage: stage_a.clone(),
                from_output_slot: slot("out_a"),
                to_stage: stage_a.clone(),
                to_input_slot: slot("in_a"),
            }])),
            ..Default::default()
        });
    let self_env = build_envelope_for_plan(&self_loop_plan, BTreeMap::new());

    let two_cycle_plan =
        build_admitted_plan_document(crate::plan_intake::AdmittedPlanDocumentOverrides {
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
            ])),
            edges: Some(BTreeSet::from([
                AdmittedPlanEdge {
                    from_stage: stage_a.clone(),
                    from_output_slot: slot("out_a"),
                    to_stage: stage_b.clone(),
                    to_input_slot: slot("in_b"),
                },
                AdmittedPlanEdge {
                    from_stage: stage_b.clone(),
                    from_output_slot: slot("out_b"),
                    to_stage: stage_a.clone(),
                    to_input_slot: slot("in_a"),
                },
            ])),
            ..Default::default()
        });
    let two_env = build_envelope_for_plan(&two_cycle_plan, BTreeMap::new());

    // Act
    let err_self = fold_plan(
        &FoldPlanDeps {},
        FoldPlanParams {
            declaration_envelope: &self_env,
        },
        FoldPlanPayload {
            admitted_plan: &self_loop_plan,
            stage_specs: BTreeMap::from([(
                stage_a.clone(),
                build_stage_fold_spec(Default::default()),
            )]),
        },
    )
    .unwrap_err();
    let err_two = fold_plan(
        &FoldPlanDeps {},
        FoldPlanParams {
            declaration_envelope: &two_env,
        },
        FoldPlanPayload {
            admitted_plan: &two_cycle_plan,
            stage_specs: BTreeMap::from([
                (stage_a.clone(), build_stage_fold_spec(Default::default())),
                (stage_b.clone(), build_stage_fold_spec(Default::default())),
            ]),
        },
    )
    .unwrap_err();

    // Assert
    assert_eq!(
        err_self.detail(),
        &CompositionRefusalDetail::PlanDagCycle {
            stage_cycle: vec![stage_a.clone(), stage_a.clone()],
        }
    );
    assert_eq!(
        err_two.detail(),
        &CompositionRefusalDetail::PlanDagCycle {
            stage_cycle: vec![stage_a.clone(), stage_b, stage_a],
        }
    );
} // fold_plan_refuses_self_loop_and_multi_hop_dag_cycles

/// Covers: IC-05, SI-10, BRANCH-FOLD-MISSING-DECLARATION-OR-SPEC
/// Contract: fold_plan refuses missing stage fold specs and family-mismatched acceptance inputs with MissingMemberDeclaration.
/// Arrange: a valid Clock plan with (a) empty stage_specs and (b) an Entropy StageAcceptanceInput mismatched against Clock.
/// Act: invoke fold_plan on both payloads.
/// Assert: both return Err(CompositionRefusal) with MissingMemberDeclaration { stage_id, family: Clock }.
#[test]
fn fold_plan_refuses_missing_stage_spec_or_family_mismatch() {
    // Arrange
    let stage_id = sid("stage_clock");
    let clock = AdmittedMemberSelection::Clock(ClockIdentifier::OsClock);
    let plan = build_admitted_plan_document(crate::plan_intake::AdmittedPlanDocumentOverrides {
        stages: Some(BTreeMap::from([(
            stage_id.clone(),
            AdmittedPlanStage {
                stage_id: stage_id.clone(),
                selection: clock,
                parameters: BTreeMap::new(),
            },
        )])),
        edges: Some(BTreeSet::new()),
        ..Default::default()
    });
    let env = build_envelope_for_plan(&plan, BTreeMap::new());
    let wrong_spec = build_stage_fold_spec(StageFoldSpecOverrides {
        acceptance_input: Some(build_stage_acceptance_input_for_selection(
            AdmittedMemberSelection::Entropy(EntropyIdentifier::Os),
        )),
        ..Default::default()
    });

    // Act
    let err_missing = fold_plan(
        &FoldPlanDeps {},
        FoldPlanParams {
            declaration_envelope: &env,
        },
        FoldPlanPayload {
            admitted_plan: &plan,
            stage_specs: BTreeMap::new(),
        },
    )
    .unwrap_err();
    let err_mismatch = fold_plan(
        &FoldPlanDeps {},
        FoldPlanParams {
            declaration_envelope: &env,
        },
        FoldPlanPayload {
            admitted_plan: &plan,
            stage_specs: BTreeMap::from([(stage_id.clone(), wrong_spec)]),
        },
    )
    .unwrap_err();

    // Assert
    let expected = CompositionRefusalDetail::MissingMemberDeclaration {
        stage_id,
        family: OrchestratorFamilyIdentifier::Clock,
    };
    assert_eq!(err_missing.detail(), &expected);
    assert_eq!(err_mismatch.detail(), &expected);
} // fold_plan_refuses_missing_stage_spec_or_family_mismatch

/// Covers: IC-05, BRANCH-FOLD-INNER-SERVICE-EXPECTATION-MISMATCH
/// Contract: fold_plan refuses stages whose StageInnerChainExpectation targets a chain absent from DeclarationCollectionEnvelope or fails quorum/capability checks with InnerServiceExpectationMismatch.
/// Arrange: a Clock stage carrying a StageInnerChainExpectation targeting ChainIdentifier::ChainPq absent from the envelope, and a Discovery(SeederMap) stage whose inner ChainPq quorum floor exceeds the collected declaration.
/// Act: invoke fold_plan on both payloads.
/// Assert: both return Err(CompositionRefusal) carrying InnerServiceExpectationMismatch with inner_family == OrchestratorFamilyIdentifier::Chain.
#[test]
fn fold_plan_refuses_inner_service_expectation_mismatch() {
    // Arrange
    let stage_id = sid("stage_clock");
    let clock = AdmittedMemberSelection::Clock(ClockIdentifier::OsClock);
    let plan = build_admitted_plan_document(crate::plan_intake::AdmittedPlanDocumentOverrides {
        stages: Some(BTreeMap::from([(
            stage_id.clone(),
            AdmittedPlanStage {
                stage_id: stage_id.clone(),
                selection: clock,
                parameters: BTreeMap::new(),
            },
        )])),
        edges: Some(BTreeSet::new()),
        ..Default::default()
    });
    let env = build_envelope_for_plan(&plan, BTreeMap::new());
    let unmet_chain_exp = StageInnerChainExpectation::try_new(StageInnerChainExpectationParams {
        target_chain: ChainIdentifier::ChainPq,
        expected_verifier_forms: BTreeSet::new(),
        expected_content_terms_forms: BTreeSet::new(),
        expected_payment_asset_forms: BTreeSet::new(),
        expected_hash_card_policy: None,
        expected_tls_profile_form: None,
        minimum_quorum_endpoints: Some(3),
        expected_deployment_id_form: None,
    })
    .unwrap();
    let spec_clock = build_stage_fold_spec(StageFoldSpecOverrides {
        inner_chain_expectation: Some(Some(unmet_chain_exp)),
        ..Default::default()
    });

    // Also test a present chain failing quorum floor
    let disc_stage = sid("stage_disc");
    let disc_sel = AdmittedMemberSelection::Discovery(DiscoveryIdentifier::Dht);
    let plan_disc =
        build_admitted_plan_document(crate::plan_intake::AdmittedPlanDocumentOverrides {
            stages: Some(BTreeMap::from([(
                disc_stage.clone(),
                AdmittedPlanStage {
                    stage_id: disc_stage.clone(),
                    selection: disc_sel,
                    parameters: BTreeMap::new(),
                },
            )])),
            edges: Some(BTreeSet::new()),
            ..Default::default()
        });
    let env_disc = build_envelope_for_plan(
        &plan_disc,
        BTreeMap::from([(
            disc_sel,
            BTreeSet::from([AdmittedMemberSelection::Chain(ChainIdentifier::Base)]),
        )]),
    );
    let high_quorum_exp = StageInnerChainExpectation::try_new(StageInnerChainExpectationParams {
        target_chain: ChainIdentifier::Base,
        expected_verifier_forms: BTreeSet::new(),
        expected_content_terms_forms: BTreeSet::new(),
        expected_payment_asset_forms: BTreeSet::new(),
        expected_hash_card_policy: None,
        expected_tls_profile_form: None,
        minimum_quorum_endpoints: Some(255),
        expected_deployment_id_form: None,
    })
    .unwrap();
    let spec_disc = build_stage_fold_spec(StageFoldSpecOverrides {
        acceptance_input: Some(StageAcceptanceInput::Discovery {
            stage_plan_params: Box::new(
                discovery_port::declaration::build_discovery_stage_plan_params(
                    DiscoveryStagePlanParamsOverrides {
                        configured_sources: Some(BTreeSet::from([DiscoveryIdentifier::Dht])),
                        ..Default::default()
                    },
                ),
            ),
            seeder_map_chain_service: None,
            payload: Box::new(discovery_port::acceptance::build_accept_discovery_payload(
                Default::default(),
            )),
        }),
        inner_chain_expectation: Some(Some(high_quorum_exp)),
        ..Default::default()
    });

    // Act
    let err_absent = fold_plan(
        &FoldPlanDeps {},
        FoldPlanParams {
            declaration_envelope: &env,
        },
        FoldPlanPayload {
            admitted_plan: &plan,
            stage_specs: BTreeMap::from([(stage_id.clone(), spec_clock)]),
        },
    )
    .unwrap_err();
    let err_quorum = fold_plan(
        &FoldPlanDeps {},
        FoldPlanParams {
            declaration_envelope: &env_disc,
        },
        FoldPlanPayload {
            admitted_plan: &plan_disc,
            stage_specs: BTreeMap::from([(disc_stage.clone(), spec_disc)]),
        },
    )
    .unwrap_err();

    // Assert
    assert_eq!(
        err_absent.detail(),
        &CompositionRefusalDetail::InnerServiceExpectationMismatch {
            stage_id,
            family: OrchestratorFamilyIdentifier::Clock,
            inner_family: OrchestratorFamilyIdentifier::Chain,
        }
    );
    assert_eq!(
        err_quorum.detail(),
        &CompositionRefusalDetail::InnerServiceExpectationMismatch {
            stage_id: disc_stage,
            family: OrchestratorFamilyIdentifier::Discovery,
            inner_family: OrchestratorFamilyIdentifier::Chain,
        }
    );
} // fold_plan_refuses_inner_service_expectation_mismatch

/// Covers: IC-05, BRANCH-FOLD-FAMILY-ACCEPTANCE-REFUSED
/// Contract: fold_plan preserves upstream family acceptance refusals unchanged as uniquely owned opaque acceptance_source supporting typed downcast_acceptance_source_ref::<E>().
/// Arrange: a Clock stage whose plan_params requests WallAndMonotonicReadAndWait with a request form disagreeing with payload.request_form so accept_clock_forms fails with ClockCompositionRefusal.
/// Act: invoke fold_plan and downcast the returned CompositionRefusal's acceptance source to ClockCompositionRefusal.
/// Assert: detail is FamilyAcceptance { stage_id, family: Clock } and downcast_acceptance_source_ref::<ClockCompositionRefusal>() returns Some.
#[test]
fn fold_plan_preserves_upstream_family_acceptance_refusal_for_downcasting() {
    // Arrange
    let raw = br#"{"schema_version":"v1","plan_name":"clock_refusal","stages":[{"stage_id":"stage_clock","family":"clock","member":"os_clock","parameters":{}}],"edges":[]}"#;
    let plan = admit_plan_document(
        &AdmitPlanDocumentDeps {},
        AdmitPlanDocumentParams {
            byte_ceiling: PlanDocumentByteCeiling::from_preset(
                PlanDocumentByteCeilingPresetParams {
                    preset: PlanDocumentByteCeilingPreset::Standard,
                },
            ),
            admitted_versions: BTreeSet::from([PlanDocumentVersion::V1]),
        },
        AdmitPlanDocumentPayload {
            raw_document_bytes: raw,
        },
    )
    .unwrap();
    let env = build_envelope_for_plan(&plan, BTreeMap::new());
    let stage_id = sid("stage_clock");
    let bad_clock_input = StageAcceptanceInput::Clock {
        plan_params: Box::new(ClockStagePlanParams {
            required_authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
            requested_form: ClockRequestForm::MonotonicSample,
        }),
        payload: Box::new(clock_port::acceptance::AcceptClockFormsPayload {
            request_form: ClockRequestForm::WallClockSample,
        }),
    };
    let spec = build_stage_fold_spec(StageFoldSpecOverrides {
        acceptance_input: Some(bad_clock_input),
        ..Default::default()
    });

    // Act
    let refusal = fold_plan(
        &FoldPlanDeps {},
        FoldPlanParams {
            declaration_envelope: &env,
        },
        FoldPlanPayload {
            admitted_plan: &plan,
            stage_specs: BTreeMap::from([(stage_id.clone(), spec)]),
        },
    )
    .unwrap_err();

    // Assert
    assert_eq!(
        refusal.detail(),
        &CompositionRefusalDetail::FamilyAcceptance {
            stage_id,
            family: OrchestratorFamilyIdentifier::Clock,
        }
    );
    assert!(
        refusal
            .downcast_acceptance_source_ref::<ClockCompositionRefusal>()
            .is_some()
    );
} // fold_plan_preserves_upstream_family_acceptance_refusal_for_downcasting
