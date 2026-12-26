//! Topological fold execution engine and finality-ordering verification for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use crate::error::{
    CompositionRefusal, StageFinalityMode, StageId, ValidatedFoldCompositionRefusalDetail,
    ValidatedFoldCompositionRefusalParams,
};

use super::compatibility_suite;
use super::dag_check;
use super::effect_profile;
use super::family_acceptance;
use super::inner_service;
use super::interface::{
    FoldPlanParams, FoldPlanPayload, FoldPlanReturn, FoldedFinalitySummary, FoldedPlan,
    FoldedStage, FoldedStageMap, SingleUseConsumerBinding, SingleUseConsumerMap,
    SingleUseEdgeBinding, SingleUseSlotOrigin, StageCrashRepetitionRequirement,
};
use super::interface_stage_output::FoldedStageOutputForms;

pub(super) fn execute_fold_plan(
    params: FoldPlanParams<'_>,
    payload: FoldPlanPayload<'_>,
) -> FoldPlanReturn {
    let analyzed = dag_check::analyze_plan_dag(payload.admitted_plan, &payload.stage_specs)?;
    let mut folded_stages: FoldedStageMap = BTreeMap::new();
    let mut single_use_consumers: SingleUseConsumerMap = BTreeMap::new();

    for stage_id in &analyzed.topological_stage_order {
        let Some(plan_stage) = payload.admitted_plan.stage(stage_id) else {
            return Err(CompositionRefusal::from_fold_violation(
                ValidatedFoldCompositionRefusalParams {
                    detail: ValidatedFoldCompositionRefusalDetail::MissingStageDependency {
                        stage_id: stage_id.clone(),
                        missing_upstream_stage: stage_id.clone(),
                    },
                },
            ));
        };
        let family = plan_stage.selection.family();

        // Phase 2: Declaration and spec coverage
        let Some(decl_ref) = params.declaration_envelope.declaration_for_stage(stage_id) else {
            return Err(CompositionRefusal::from_fold_violation(
                ValidatedFoldCompositionRefusalParams {
                    detail: ValidatedFoldCompositionRefusalDetail::MissingMemberDeclaration {
                        stage_id: stage_id.clone(),
                        family,
                    },
                },
            ));
        };
        if decl_ref.selection() != plan_stage.selection {
            return Err(CompositionRefusal::from_fold_violation(
                ValidatedFoldCompositionRefusalParams {
                    detail: ValidatedFoldCompositionRefusalDetail::MissingMemberDeclaration {
                        stage_id: stage_id.clone(),
                        family,
                    },
                },
            ));
        }
        let Some(stage_spec) = payload.stage_specs.get(stage_id) else {
            return Err(CompositionRefusal::from_fold_violation(
                ValidatedFoldCompositionRefusalParams {
                    detail: ValidatedFoldCompositionRefusalDetail::MissingMemberDeclaration {
                        stage_id: stage_id.clone(),
                        family,
                    },
                },
            ));
        };
        if stage_spec.acceptance_input.family() != family {
            return Err(CompositionRefusal::from_fold_violation(
                ValidatedFoldCompositionRefusalParams {
                    detail: ValidatedFoldCompositionRefusalDetail::MissingMemberDeclaration {
                        stage_id: stage_id.clone(),
                        family,
                    },
                },
            ));
        }

        // Phase 3: Inner service-adapter expectation checks
        inner_service::verify_inner_service_expectations(
            stage_id,
            plan_stage.selection,
            decl_ref,
            stage_spec,
            params.declaration_envelope,
        )?;

        // Phase 4: Per-stage 46-family acceptance
        let accepted_output = family_acceptance::evaluate_stage_acceptance(
            stage_id,
            decl_ref,
            &stage_spec.acceptance_input,
        )?;

        // Phase 5: Immutable compatibility_suite alignment
        if let Some(suite_binding) = payload.admitted_plan.compatibility_suite() {
            compatibility_suite::verify_compatibility_suite_alignment(
                stage_id,
                family,
                suite_binding,
                decl_ref,
                &stage_spec.acceptance_input,
                &accepted_output,
            )?;
        }

        // Phase 6a: Secret form parity across incoming edges and Entropy produced slots
        let incoming_edges = analyzed
            .incoming_edges_by_stage
            .get(stage_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let mut consumed_secret_slots = BTreeMap::new();
        for edge in incoming_edges {
            if let Some(producer_stage) = folded_stages.get(&edge.from_stage) {
                let producer_secret = producer_stage
                    .produced_secret_slots
                    .get(&edge.from_output_slot)
                    .copied()
                    .or_else(|| {
                        producer_stage
                            .produced_single_use_slots
                            .get(&edge.from_output_slot)
                            .and_then(|su| su.secret_form())
                    });
                let consumer_secret = stage_spec
                    .custody_bindings
                    .expected_secret_input_slots()
                    .get(&edge.to_input_slot)
                    .copied()
                    .or_else(|| {
                        stage_spec
                            .custody_bindings
                            .expected_single_use_input_slots()
                            .get(&edge.to_input_slot)
                            .and_then(|su| su.secret_form())
                    });
                if let (Some(actual_form), Some(expected_form)) = (producer_secret, consumer_secret)
                {
                    if expected_form != actual_form {
                        return Err(CompositionRefusal::from_fold_violation(
                            ValidatedFoldCompositionRefusalParams {
                                detail: ValidatedFoldCompositionRefusalDetail::SecretFormMismatch {
                                    stage_id: stage_id.clone(),
                                    family,
                                    expected_form,
                                    actual_form,
                                },
                            },
                        ));
                    }
                    consumed_secret_slots.insert(edge.to_input_slot.clone(), actual_form);
                }
            }
        }
        if let FoldedStageOutputForms::Entropy(ent_out) = &accepted_output {
            let expected_form = ent_out.random_bytes.secret_form_descriptor();
            for &actual_form in stage_spec.custody_bindings.produced_secret_slots().values() {
                if actual_form != expected_form {
                    return Err(CompositionRefusal::from_fold_violation(
                        ValidatedFoldCompositionRefusalParams {
                            detail: ValidatedFoldCompositionRefusalDetail::SecretFormMismatch {
                                stage_id: stage_id.clone(),
                                family,
                                expected_form,
                                actual_form,
                            },
                        },
                    ));
                }
            }
        }

        // Phase 6b: Single-use single-consumer uniqueness
        let mut consumed_single_use_edges = BTreeSet::new();
        for edge in incoming_edges {
            let producer_su = folded_stages
                .get(&edge.from_stage)
                .and_then(|p| p.produced_single_use_slots.get(&edge.from_output_slot))
                .copied();
            let consumer_su = stage_spec
                .custody_bindings
                .expected_single_use_input_slots()
                .get(&edge.to_input_slot)
                .copied();
            if let Some(form_descriptor) = producer_su.or(consumer_su) {
                let origin = SingleUseSlotOrigin {
                    producer_stage: edge.from_stage.clone(),
                    output_slot: edge.from_output_slot.clone(),
                };
                if let Some(existing) = single_use_consumers.get(&origin) {
                    return Err(CompositionRefusal::from_fold_violation(
                        ValidatedFoldCompositionRefusalParams {
                            detail:
                                ValidatedFoldCompositionRefusalDetail::SingleUseMultipleConsumers {
                                    producer_stage: origin.producer_stage,
                                    output_slot: origin.output_slot,
                                    existing_consumer_stage: existing.consumer_stage.clone(),
                                    conflicting_consumer_stage: stage_id.clone(),
                                    form_descriptor,
                                },
                        },
                    ));
                }
                single_use_consumers.insert(
                    origin,
                    SingleUseConsumerBinding {
                        consumer_stage: stage_id.clone(),
                        input_slot: edge.to_input_slot.clone(),
                        form_descriptor,
                    },
                );
                consumed_single_use_edges.insert(SingleUseEdgeBinding {
                    producer_stage: edge.from_stage.clone(),
                    output_slot: edge.from_output_slot.clone(),
                    input_slot: edge.to_input_slot.clone(),
                    form_descriptor,
                });
            }
        }

        // Phase 6c: Authoritative StageEffectProfile derivation & crash-repetition admission
        let effect_profile = effect_profile::derive_stage_effect_profile(
            decl_ref,
            &stage_spec.acceptance_input,
            &accepted_output,
        );
        if effect_profile.crash_repetition()
            == StageCrashRepetitionRequirement::RequiresExplicitPlanAdmission
            && !stage_spec.admits_crash_repetition
        {
            return Err(CompositionRefusal::from_fold_violation(
                ValidatedFoldCompositionRefusalParams {
                    detail: ValidatedFoldCompositionRefusalDetail::UnadmittedCrashRepetition {
                        stage_id: stage_id.clone(),
                        family,
                    },
                },
            ));
        }

        let strictly_downstream_stages = analyzed
            .strictly_downstream_by_stage
            .get(stage_id)
            .cloned()
            .unwrap_or_default();
        folded_stages.insert(
            stage_id.clone(),
            FoldedStage {
                stage_id: stage_id.clone(),
                selection: plan_stage.selection,
                accepted_output,
                effect_profile,
                saga_wiring: stage_spec.saga_wiring,
                admits_crash_repetition: stage_spec.admits_crash_repetition,
                produced_single_use_slots: stage_spec
                    .custody_bindings
                    .produced_single_use_slots()
                    .clone(),
                consumed_single_use_edges,
                produced_secret_slots: stage_spec.custody_bindings.produced_secret_slots().clone(),
                consumed_secret_slots,
                strictly_downstream_stages,
            },
        );
    }

    // Phase 7a: Compensable saga handler wiring
    for stage_id in &analyzed.topological_stage_order {
        if let Some(stage) = folded_stages.get(stage_id)
            && stage.effect_profile.finality_mode() == Some(StageFinalityMode::Compensable)
            && let Some(missing_handler) = stage.saga_wiring.missing_compensable_handler()
        {
            return Err(CompositionRefusal::from_fold_violation(
                ValidatedFoldCompositionRefusalParams {
                    detail: ValidatedFoldCompositionRefusalDetail::UnwiredCompensableHandler {
                        stage_id: stage.stage_id.clone(),
                        family: stage.family(),
                        missing_handler,
                    },
                },
            ));
        }
    }

    // Phase 7b & 7c: Self-refusal after own effect and global irreversible finality ordering
    validate_finality_ordering(&analyzed.topological_stage_order, &folded_stages)?;

    // Seal compensable orders and checked finality summary
    let mut compensable_stage_order: Vec<StageId> = Vec::new();
    let mut non_irreversible_count: usize = 0;
    let mut compensable_count: usize = 0;
    let mut terminal_count: usize = 0;
    let mut resumable_count: usize = 0;
    let mut refusal_capable_count: usize = 0;

    for stage_id in &analyzed.topological_stage_order {
        if let Some(stage) = folded_stages.get(stage_id) {
            if stage.effect_profile.can_raise_post_admission_refusal() {
                refusal_capable_count = refusal_capable_count.saturating_add(1);
            }
            match stage.effect_profile.finality_mode() {
                None => {
                    non_irreversible_count = non_irreversible_count.saturating_add(1);
                }
                Some(StageFinalityMode::Compensable) => {
                    compensable_count = compensable_count.saturating_add(1);
                    compensable_stage_order.push(stage_id.clone());
                }
                Some(StageFinalityMode::Terminal) => {
                    terminal_count = terminal_count.saturating_add(1);
                }
                Some(StageFinalityMode::Resumable) => {
                    resumable_count = resumable_count.saturating_add(1);
                }
            }
        }
    }

    let mut reverse_compensable_stage_order = compensable_stage_order.clone();
    reverse_compensable_stage_order.reverse();

    Ok(FoldedPlan {
        plan_name: payload.admitted_plan.plan_name().clone(),
        schema_version: payload.admitted_plan.schema_version(),
        compatibility_suite: payload.admitted_plan.compatibility_suite(),
        topological_stage_order: analyzed.topological_stage_order,
        compensable_stage_order,
        reverse_compensable_stage_order,
        deepest_first_construction_order: params
            .declaration_envelope
            .deepest_first_construction_order()
            .to_vec(),
        stages: folded_stages,
        edges: payload.admitted_plan.edges().clone(),
        single_use_consumers,
        finality_summary: FoldedFinalitySummary {
            non_irreversible_count,
            compensable_count,
            terminal_count,
            resumable_count,
            refusal_capable_count,
        },
    })
}

pub(super) fn validate_finality_ordering(
    topological_stage_order: &[StageId],
    folded_stages: &BTreeMap<StageId, FoldedStage>,
) -> Result<(), CompositionRefusal> {
    // Phase 7b: Self-refusal after own effect
    for stage_id in topological_stage_order {
        if let Some(stage) = folded_stages.get(stage_id)
            && stage.effect_profile.can_raise_post_admission_refusal()
            && stage.effect_profile.performs_irreversible_effect()
            && stage.effect_profile.refusal_can_follow_own_effect()
            && let Some(mode) = stage.effect_profile.finality_mode()
            && mode != StageFinalityMode::Compensable
        {
            return Err(CompositionRefusal::from_fold_violation(
                ValidatedFoldCompositionRefusalParams {
                    detail: ValidatedFoldCompositionRefusalDetail::FinalityOrderingViolation {
                        refusal_stage: stage.stage_id.clone(),
                        conflicting_stage: stage.stage_id.clone(),
                        conflicting_family: stage.family(),
                        conflicting_finality: mode,
                    },
                },
            ));
        }
    }

    // Phase 7c: Global irreversible finality ordering
    for refusal_id in topological_stage_order {
        let Some(refusal_stage) = folded_stages.get(refusal_id) else {
            continue;
        };
        if !refusal_stage
            .effect_profile
            .can_raise_post_admission_refusal()
        {
            continue;
        }
        for other_id in topological_stage_order {
            if other_id == refusal_id {
                continue;
            }
            let Some(other_stage) = folded_stages.get(other_id) else {
                continue;
            };
            if !refusal_stage.strictly_downstream_stages.contains(other_id)
                && let Some(mode) = other_stage.effect_profile.finality_mode()
                && mode != StageFinalityMode::Compensable
            {
                return Err(CompositionRefusal::from_fold_violation(
                    ValidatedFoldCompositionRefusalParams {
                        detail: ValidatedFoldCompositionRefusalDetail::FinalityOrderingViolation {
                            refusal_stage: refusal_stage.stage_id.clone(),
                            conflicting_stage: other_stage.stage_id.clone(),
                            conflicting_family: other_stage.family(),
                            conflicting_finality: mode,
                        },
                    },
                ));
            }
        }
    }

    Ok(())
}
