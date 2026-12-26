//! Unit tests for `fold_plan` crash-repetition admission, compensable handler wiring, finality ordering, and admitted `FoldedPlan` sealing for [`super`].

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use clock_port::declaration::ClockIdentifier;
use operator_escalation_port::declaration::OperatorEscalationIdentifier;
use redirect_port::declaration::RedirectIdentifier;

use crate::error::{
    CompositionRefusalDetail, MissingCompensableHandlerKind, OrchestratorFamilyIdentifier,
    StageFinalityMode,
};
use crate::plan_intake::{
    AdmittedMemberSelection, AdmittedPlanDocumentOverrides, AdmittedPlanEdge, AdmittedPlanStage,
    build_admitted_plan_document,
};

use super::test_fold_dag_and_acceptance::{build_envelope_for_plan, sid, slot};
use super::{
    FoldPlanDeps, FoldPlanParams, FoldPlanPayload, SingleUseSlotOrigin, StageFoldSpecOverrides,
    StageSagaHandlerWiring, StageSlotCustodyBindings, StageSlotCustodyBindingsParams,
    build_stage_acceptance_input_for_selection, build_stage_fold_spec, fold_plan,
};

/// Covers: IC-05, SI-10, BRANCH-FOLD-UNADMITTED-CRASH-REPETITION
/// Contract: fold_plan refuses an irreversible stage requiring explicit crash-repetition admission when stage_spec.admits_crash_repetition is false.
/// Arrange: an OperatorEscalation stage whose member declaration declares MayRepeatAfterCrash with admits_crash_repetition: false.
/// Act: invoke fold_plan.
/// Assert: returns Err(CompositionRefusal) carrying UnadmittedCrashRepetition { stage_id, family: OperatorEscalation }.
#[test]
fn fold_plan_refuses_unadmitted_crash_repetition() {
    // Arrange
    let stage_id = sid("stage_esc");
    let esc_sel = AdmittedMemberSelection::OperatorEscalation(OperatorEscalationIdentifier::ALL[0]);
    let plan = build_admitted_plan_document(AdmittedPlanDocumentOverrides {
        stages: Some(BTreeMap::from([(
            stage_id.clone(),
            AdmittedPlanStage {
                stage_id: stage_id.clone(),
                selection: esc_sel,
                parameters: BTreeMap::new(),
            },
        )])),
        edges: Some(BTreeSet::new()),
        ..Default::default()
    });
    let inner_edges = BTreeMap::from([(
        esc_sel,
        BTreeSet::from([
            AdmittedMemberSelection::Clock(ClockIdentifier::OsClock),
            AdmittedMemberSelection::IdempotencyStore(
                idempotency_store_port::declaration::IdempotencyStoreIdentifier::ALL[0],
            ),
        ]),
    )]);
    // Build envelope with custom WebhookAlert declaration declaring MayRepeatAfterCrash
    let inner_selections = crate::declaration_graph::DeclaredInnerSelections::try_new(
        crate::declaration_graph::DeclaredInnerSelectionsConstructorParams { edges: inner_edges },
    )
    .unwrap();
    let graph = crate::declaration_graph::check_declaration_graph_cycles(
        &crate::declaration_graph::CheckDeclarationGraphCyclesDeps {},
        crate::declaration_graph::CheckDeclarationGraphCyclesParams { inner_selections },
        crate::declaration_graph::CheckDeclarationGraphCyclesPayload {
            admitted_plan: &plan,
        },
    )
    .unwrap();
    let repeat_decl = operator_escalation_port::declaration::build_operator_escalation_member_declaration(
        operator_escalation_port::declaration::OperatorEscalationMemberDeclarationParamsOverrides {
            identifier: Some(OperatorEscalationIdentifier::ALL[0]),
            crash_repetition: Some(
                operator_escalation_port::declaration::EscalationCrashRepetition::MayRepeatAfterCrash,
            ),
            ..Default::default()
        },
    );
    let mut static_decls = vec![
        crate::declaration_graph::StaticMemberDeclaration::OperatorEscalation(Box::new(
            repeat_decl,
        )),
    ];
    for member in graph.required_static_members() {
        if member != esc_sel {
            static_decls.push(
                crate::declaration_graph::build_static_member_declaration_for_selection(member)
                    .unwrap(),
            );
        }
    }
    let static_set = crate::declaration_graph::StaticMemberDeclarationSet::try_new(
        crate::declaration_graph::StaticMemberDeclarationSetConstructorParams {
            declarations: static_decls,
        },
    )
    .unwrap();
    let env = crate::declaration_graph::DeclarationCollectionEnvelope::try_new(
        crate::declaration_graph::DeclarationCollectionEnvelopeConstructorParams {
            acyclic_graph: graph,
            static_declarations: static_set,
            chain_service_declarations:
                crate::declaration_graph::CollectedChainServiceDeclarations::empty(
                    crate::declaration_graph::EmptyCollectedChainServiceDeclarationsParams {},
                ),
        },
    )
    .unwrap();
    let esc_input = super::StageAcceptanceInput::OperatorEscalation {
        plan_params: operator_escalation_port::declaration::build_operator_escalation_plan_params(
            Default::default(),
        ),
        stage_expected_finality:
            operator_escalation_port::declaration::OperatorEscalationFinalityMode::Resumable,
        finality_order_context:
            operator_escalation_port::acceptance::EscalationFinalityOrderContext::StrictlyDownstream,
        repetition_policy:
            operator_escalation_port::acceptance::EscalationStageRepetitionPolicy::CrashRepetitionAdmitted,
        payload: Box::new(
            operator_escalation_port::acceptance::build_operator_escalation_acceptance_payload(
                Default::default(),
            ),
        ),
    };

    // Act
    let err = fold_plan(
        &FoldPlanDeps {},
        FoldPlanParams {
            declaration_envelope: &env,
        },
        FoldPlanPayload {
            admitted_plan: &plan,
            stage_specs: BTreeMap::from([(
                stage_id.clone(),
                build_stage_fold_spec(StageFoldSpecOverrides {
                    acceptance_input: Some(esc_input),
                    admits_crash_repetition: Some(false),
                    ..Default::default()
                }),
            )]),
        },
    )
    .unwrap_err();

    // Assert
    assert_eq!(
        err.detail(),
        &CompositionRefusalDetail::UnadmittedCrashRepetition {
            stage_id,
            family: OrchestratorFamilyIdentifier::OperatorEscalation,
        }
    );
} // fold_plan_refuses_unadmitted_crash_repetition

/// Covers: IC-05, SI-10, BRANCH-FOLD-UNWIRED-COMPENSABLE-HANDLER
/// Contract: fold_plan refuses a Compensable irreversible stage missing either its compensation or finalizer handler with UnwiredCompensableHandler.
/// Arrange: a Compensable Redirect stage wired with compensation_wired = false, finalizer_wired = true.
/// Act: invoke fold_plan.
/// Assert: returns Err(CompositionRefusal) carrying UnwiredCompensableHandler { stage_id, family: Redirect, missing_handler: Compensation }.
#[test]
fn fold_plan_refuses_unwired_compensable_handler() {
    // Arrange
    let stage_id = sid("stage_redirect");
    let redir_sel = AdmittedMemberSelection::Redirect(RedirectIdentifier::ALL[0]);
    let plan = build_admitted_plan_document(AdmittedPlanDocumentOverrides {
        stages: Some(BTreeMap::from([(
            stage_id.clone(),
            AdmittedPlanStage {
                stage_id: stage_id.clone(),
                selection: redir_sel,
                parameters: BTreeMap::new(),
            },
        )])),
        edges: Some(BTreeSet::new()),
        ..Default::default()
    });
    let env = build_envelope_for_plan(&plan, BTreeMap::new());
    let spec = build_stage_fold_spec(StageFoldSpecOverrides {
        acceptance_input: Some(build_stage_acceptance_input_for_selection(redir_sel)),
        saga_wiring: Some(StageSagaHandlerWiring {
            compensation_wired: false,
            finalizer_wired: true,
        }),
        ..Default::default()
    });

    // Act
    let err = fold_plan(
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
        err.detail(),
        &CompositionRefusalDetail::UnwiredCompensableHandler {
            stage_id,
            family: OrchestratorFamilyIdentifier::Redirect,
            missing_handler: MissingCompensableHandlerKind::Compensation,
        }
    );
} // fold_plan_refuses_unwired_compensable_handler

/// Covers: IC-05, SI-10, BRANCH-FOLD-FINALITY-SELF-REFUSAL-AFTER-EFFECT
/// Contract: validate_finality_ordering refuses a non-Compensable irreversible stage whose post-admission refusal can follow its own effect with FinalityOrderingViolation attributing both refusal_stage and conflicting_stage to that stage.
/// Arrange: a Resumable Storage FoldedStage whose effect profile carries MayFollowOwnEffect refusal posture.
/// Act: invoke super::fold_engine::validate_finality_ordering.
/// Assert: returns Err(CompositionRefusal) carrying FinalityOrderingViolation with refusal_stage == conflicting_stage == stage_id and conflicting_finality == Resumable.
#[test]
fn fold_plan_refuses_non_compensable_self_refusal_after_own_effect() {
    // Arrange
    let stage_id = sid("stage_storage");
    let storage_sel =
        AdmittedMemberSelection::Storage(storage_port::declaration::StorageIdentifier::Redb);
    let stage = super::build_folded_stage(super::FoldedStageOverrides {
        stage_id: Some(stage_id.clone()),
        selection: Some(storage_sel),
        accepted_output: Some(super::build_folded_stage_output_forms_for_selection(
            storage_sel,
        )),
        effect_profile: Some(super::StageEffectProfile::irreversible(
            super::interface::IrreversibleStageEffectParams {
                finality_mode: StageFinalityMode::Resumable,
                refusal_posture: super::interface::StageRefusalPosture::MayFollowOwnEffect,
                crash_repetition:
                    super::interface::StageCrashRepetitionRequirement::IdempotentOrDeduplicated,
            },
        )),
        ..Default::default()
    });
    let order = vec![stage_id.clone()];
    let stages = BTreeMap::from([(stage_id.clone(), stage)]);

    // Act
    let err = super::fold_engine::validate_finality_ordering(&order, &stages).unwrap_err();

    // Assert
    assert_eq!(
        err.detail(),
        &CompositionRefusalDetail::FinalityOrderingViolation {
            refusal_stage: stage_id.clone(),
            conflicting_stage: stage_id,
            conflicting_family: OrchestratorFamilyIdentifier::Storage,
            conflicting_finality: StageFinalityMode::Resumable,
        }
    );
} // fold_plan_refuses_non_compensable_self_refusal_after_own_effect

/// Covers: IC-05, SI-10, BRANCH-FOLD-FINALITY-ORDERING-VIOLATION
/// Contract: fold_plan refuses a Resumable or Terminal stage placed upstream of or concurrent with a refusal-capable stage with FinalityOrderingViolation.
/// Arrange: an OperatorEscalation (Resumable) stage feeding into a refusal-capable Clock stage (so Resumable sits upstream of Clock).
/// Act: invoke fold_plan.
/// Assert: returns Err(CompositionRefusal) carrying FinalityOrderingViolation { refusal_stage: stage_clock, conflicting_stage: stage_esc, conflicting_family: OperatorEscalation, conflicting_finality: Resumable }.
#[test]
fn fold_plan_refuses_finality_ordering_violation() {
    // Arrange
    let stage_esc = sid("stage_esc");
    let stage_clock = sid("stage_clock");
    let esc_sel = AdmittedMemberSelection::OperatorEscalation(OperatorEscalationIdentifier::ALL[0]);
    let clock_sel = AdmittedMemberSelection::Clock(ClockIdentifier::OsClock);
    let plan = build_admitted_plan_document(AdmittedPlanDocumentOverrides {
        stages: Some(BTreeMap::from([
            (
                stage_esc.clone(),
                AdmittedPlanStage {
                    stage_id: stage_esc.clone(),
                    selection: esc_sel,
                    parameters: BTreeMap::new(),
                },
            ),
            (
                stage_clock.clone(),
                AdmittedPlanStage {
                    stage_id: stage_clock.clone(),
                    selection: clock_sel,
                    parameters: BTreeMap::new(),
                },
            ),
        ])),
        edges: Some(BTreeSet::from([AdmittedPlanEdge {
            from_stage: stage_esc.clone(),
            from_output_slot: slot("esc_out"),
            to_stage: stage_clock.clone(),
            to_input_slot: slot("clock_in"),
        }])),
        ..Default::default()
    });
    let env = build_envelope_for_plan(
        &plan,
        BTreeMap::from([(
            esc_sel,
            BTreeSet::from([
                clock_sel,
                AdmittedMemberSelection::IdempotencyStore(
                    idempotency_store_port::declaration::IdempotencyStoreIdentifier::ALL[0],
                ),
            ]),
        )]),
    );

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
                    stage_esc.clone(),
                    build_stage_fold_spec(StageFoldSpecOverrides {
                        acceptance_input: Some(build_stage_acceptance_input_for_selection(esc_sel)),
                        admits_crash_repetition: Some(true),
                        ..Default::default()
                    }),
                ),
                (
                    stage_clock.clone(),
                    build_stage_fold_spec(StageFoldSpecOverrides {
                        acceptance_input: Some(build_stage_acceptance_input_for_selection(
                            clock_sel,
                        )),
                        ..Default::default()
                    }),
                ),
            ]),
        },
    )
    .unwrap_err();

    // Assert
    assert_eq!(
        err.detail(),
        &CompositionRefusalDetail::FinalityOrderingViolation {
            refusal_stage: stage_clock,
            conflicting_stage: stage_esc,
            conflicting_family: OrchestratorFamilyIdentifier::OperatorEscalation,
            conflicting_finality: StageFinalityMode::Resumable,
        }
    );
} // fold_plan_refuses_finality_ordering_violation

/// Covers: IC-05, IC-09, SI-10, BRANCH-FOLD-ADMITTED
/// Contract: fold_plan admits a multi-stage DAG combining non-irreversible, Compensable (with wired compensation/finalizer), single-use edge tracking, and downstream Resumable stages, sealing topological, compensable, reverse-compensable, and deepest-first orders and finality counts.
/// Arrange: a 3-stage chain stage_a (Clock, non-irreversible, produces single-use token) -> stage_b (Redirect, Compensable with both handlers wired, consumes token) -> stage_c (OperatorEscalation, Resumable strictly downstream of refusal stages).
/// Act: invoke fold_plan and inspect topological_stage_order, compensable_stage_order, reverse_compensable_stage_order, single_use_consumers, strictly_downstream_stages, and finality_summary.
/// Assert: returns Ok(FoldedPlan) with exact orders, single-use consumer binding, downstream closure, and finality counts.
#[test]
fn fold_plan_admits_valid_multi_stage_dag_and_seals_folded_plan() {
    // Arrange
    let stage_a = sid("stage_a");
    let stage_b = sid("stage_b");
    let stage_c = sid("stage_c");
    let clock_sel = AdmittedMemberSelection::Clock(ClockIdentifier::OsClock);
    let redir_sel = AdmittedMemberSelection::Redirect(RedirectIdentifier::ALL[0]);
    let esc_sel = AdmittedMemberSelection::OperatorEscalation(OperatorEscalationIdentifier::ALL[0]);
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
                    selection: clock_sel,
                    parameters: BTreeMap::new(),
                },
            ),
            (
                stage_b.clone(),
                AdmittedPlanStage {
                    stage_id: stage_b.clone(),
                    selection: redir_sel,
                    parameters: BTreeMap::new(),
                },
            ),
            (
                stage_c.clone(),
                AdmittedPlanStage {
                    stage_id: stage_c.clone(),
                    selection: esc_sel,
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
                from_stage: stage_b.clone(),
                from_output_slot: slot("redir_out"),
                to_stage: stage_c.clone(),
                to_input_slot: slot("esc_in"),
            },
        ])),
        ..Default::default()
    });
    let env = build_envelope_for_plan(
        &plan,
        BTreeMap::from([(
            esc_sel,
            BTreeSet::from([
                clock_sel,
                AdmittedMemberSelection::IdempotencyStore(
                    idempotency_store_port::declaration::IdempotencyStoreIdentifier::ALL[0],
                ),
            ]),
        )]),
    );
    let a_custody = StageSlotCustodyBindings::try_new(StageSlotCustodyBindingsParams {
        produced_single_use_slots: BTreeMap::from([(slot("token_out"), su_form)]),
        expected_single_use_input_slots: BTreeMap::new(),
        produced_secret_slots: BTreeMap::new(),
        expected_secret_input_slots: BTreeMap::new(),
    })
    .unwrap();
    let b_custody = StageSlotCustodyBindings::try_new(StageSlotCustodyBindingsParams {
        produced_single_use_slots: BTreeMap::new(),
        expected_single_use_input_slots: BTreeMap::from([(slot("token_in"), su_form)]),
        produced_secret_slots: BTreeMap::new(),
        expected_secret_input_slots: BTreeMap::new(),
    })
    .unwrap();

    // Act
    let folded = fold_plan(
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
                        acceptance_input: Some(build_stage_acceptance_input_for_selection(
                            clock_sel,
                        )),
                        custody_bindings: Some(a_custody),
                        ..Default::default()
                    }),
                ),
                (
                    stage_b.clone(),
                    build_stage_fold_spec(StageFoldSpecOverrides {
                        acceptance_input: Some(build_stage_acceptance_input_for_selection(
                            redir_sel,
                        )),
                        saga_wiring: Some(StageSagaHandlerWiring {
                            compensation_wired: true,
                            finalizer_wired: true,
                        }),
                        custody_bindings: Some(b_custody),
                        ..Default::default()
                    }),
                ),
                (
                    stage_c.clone(),
                    build_stage_fold_spec(StageFoldSpecOverrides {
                        acceptance_input: Some(build_stage_acceptance_input_for_selection(esc_sel)),
                        admits_crash_repetition: Some(true),
                        ..Default::default()
                    }),
                ),
            ]),
        },
    )
    .unwrap();

    // Assert
    assert_eq!(
        folded.topological_stage_order(),
        &[stage_a.clone(), stage_b.clone(), stage_c.clone()]
    );
    assert_eq!(
        folded.compensable_stage_order(),
        std::slice::from_ref(&stage_b)
    );
    assert_eq!(
        folded.reverse_compensable_stage_order(),
        std::slice::from_ref(&stage_b)
    );
    assert_eq!(
        folded.deepest_first_construction_order(),
        env.deepest_first_construction_order()
    );
    assert!(folded.has_compensable_stages());
    assert!(folded.has_refusal_capable_stages());
    assert_eq!(folded.finality_summary().non_irreversible_count, 1);
    assert_eq!(folded.finality_summary().compensable_count, 1);
    assert_eq!(folded.finality_summary().resumable_count, 1);
    assert_eq!(folded.finality_summary().terminal_count, 0);
    assert_eq!(
        folded.stage(&stage_a).unwrap().strictly_downstream_stages(),
        &BTreeSet::from([stage_b.clone(), stage_c.clone()])
    );
    assert_eq!(
        folded.stage(&stage_b).unwrap().strictly_downstream_stages(),
        &BTreeSet::from([stage_c.clone()])
    );
    assert!(
        folded
            .stage(&stage_c)
            .unwrap()
            .strictly_downstream_stages()
            .is_empty()
    );
    let origin = SingleUseSlotOrigin {
        producer_stage: stage_a,
        output_slot: slot("token_out"),
    };
    let binding = folded.single_use_consumers().get(&origin).unwrap();
    assert_eq!(binding.consumer_stage, stage_b);
    assert_eq!(binding.input_slot, slot("token_in"));
    assert_eq!(binding.form_descriptor, su_form);
} // fold_plan_admits_valid_multi_stage_dag_and_seals_folded_plan
