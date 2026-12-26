//! Reusable `test-support` stage/plan/fold builders and standalone `mock_fold_plan` function mock for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use clock_port::declaration::ClockIdentifier;

use crate::declaration_graph::DeclarationCollectionEnvelope;
use crate::error::{StageId, StageIdConstructorParamsOverrides, build_stage_id};
use crate::plan_intake::{
    AdmittedEdgeSet, AdmittedMemberSelection, AdmittedPlanCompatibilityBinding,
    AdmittedPlanDocument, PlanDocumentVersion, PlanName, PlanNameConstructorParamsOverrides,
    build_plan_name,
};

use super::interface::{
    FoldPlanDeps, FoldPlanParams, FoldPlanPayload, FoldPlanReturn, FoldedFinalitySummary,
    FoldedPlan, FoldedStage, FoldedStageMap, SecretSlotFormMap, SingleUseConsumerMap,
    SingleUseEdgeBinding, SingleUseSlotFormMap, StageEffectProfile, StageFoldSpec,
    StageFoldSpecMap, StageInnerChainExpectation, StageSagaHandlerWiring, StageSlotCustodyBindings,
};
use super::interface_stage_input::StageAcceptanceInput;
use super::interface_stage_output::FoldedStageOutputForms;
use super::mock::{
    build_stage_effect_profile, build_stage_saga_handler_wiring, build_stage_slot_custody_bindings,
};
use super::mock_fixtures::{
    build_folded_stage_output_forms_for_selection, build_stage_acceptance_input_for_selection,
};

const DEFAULT_FOLD_SELECTION: AdmittedMemberSelection =
    AdmittedMemberSelection::Clock(ClockIdentifier::OsClock);

/// Optional field overrides for [`build_stage_fold_spec`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StageFoldSpecOverrides {
    /// Optional replacement `acceptance_input`.
    pub acceptance_input: Option<StageAcceptanceInput>,
    /// Optional replacement `saga_wiring`.
    pub saga_wiring: Option<StageSagaHandlerWiring>,
    /// Optional replacement `admits_crash_repetition` flag.
    pub admits_crash_repetition: Option<bool>,
    /// Optional replacement `inner_chain_expectation`.
    pub inner_chain_expectation: Option<Option<StageInnerChainExpectation>>,
    /// Optional replacement `custody_bindings`.
    pub custody_bindings: Option<StageSlotCustodyBindings>,
}

/// Builds a valid [`StageFoldSpec`] defaulting to a leaf `Clock` stage with wired handlers and empty custody bindings.
#[must_use]
pub fn build_stage_fold_spec(overrides: StageFoldSpecOverrides) -> StageFoldSpec {
    StageFoldSpec {
        acceptance_input: overrides
            .acceptance_input
            .unwrap_or_else(|| build_stage_acceptance_input_for_selection(DEFAULT_FOLD_SELECTION)),
        saga_wiring: overrides
            .saga_wiring
            .unwrap_or_else(|| build_stage_saga_handler_wiring(Default::default())),
        admits_crash_repetition: overrides.admits_crash_repetition.unwrap_or(false),
        inner_chain_expectation: overrides.inner_chain_expectation.unwrap_or(None),
        custody_bindings: overrides
            .custody_bindings
            .unwrap_or_else(|| build_stage_slot_custody_bindings(Default::default())),
    }
}

/// Optional field overrides for [`build_folded_finality_summary`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FoldedFinalitySummaryOverrides {
    /// Optional replacement `non_irreversible_count`.
    pub non_irreversible_count: Option<usize>,
    /// Optional replacement `compensable_count`.
    pub compensable_count: Option<usize>,
    /// Optional replacement `terminal_count`.
    pub terminal_count: Option<usize>,
    /// Optional replacement `resumable_count`.
    pub resumable_count: Option<usize>,
    /// Optional replacement `refusal_capable_count`.
    pub refusal_capable_count: Option<usize>,
}

/// Builds a valid [`FoldedFinalitySummary`] defaulting to one non-irreversible refusal-capable stage.
#[must_use]
pub fn build_folded_finality_summary(
    overrides: FoldedFinalitySummaryOverrides,
) -> FoldedFinalitySummary {
    FoldedFinalitySummary {
        non_irreversible_count: overrides.non_irreversible_count.unwrap_or(1),
        compensable_count: overrides.compensable_count.unwrap_or(0),
        terminal_count: overrides.terminal_count.unwrap_or(0),
        resumable_count: overrides.resumable_count.unwrap_or(0),
        refusal_capable_count: overrides.refusal_capable_count.unwrap_or(1),
    }
}

/// Optional field overrides for [`build_folded_stage`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FoldedStageOverrides {
    /// Optional replacement `stage_id`.
    pub stage_id: Option<StageId>,
    /// Optional replacement `selection`.
    pub selection: Option<AdmittedMemberSelection>,
    /// Optional replacement `accepted_output`.
    pub accepted_output: Option<FoldedStageOutputForms>,
    /// Optional replacement `effect_profile`.
    pub effect_profile: Option<StageEffectProfile>,
    /// Optional replacement `saga_wiring`.
    pub saga_wiring: Option<StageSagaHandlerWiring>,
    /// Optional replacement `admits_crash_repetition`.
    pub admits_crash_repetition: Option<bool>,
    /// Optional replacement `produced_single_use_slots`.
    pub produced_single_use_slots: Option<SingleUseSlotFormMap>,
    /// Optional replacement `consumed_single_use_edges`.
    pub consumed_single_use_edges: Option<BTreeSet<SingleUseEdgeBinding>>,
    /// Optional replacement `produced_secret_slots`.
    pub produced_secret_slots: Option<SecretSlotFormMap>,
    /// Optional replacement `consumed_secret_slots`.
    pub consumed_secret_slots: Option<SecretSlotFormMap>,
    /// Optional replacement `strictly_downstream_stages`.
    pub strictly_downstream_stages: Option<BTreeSet<StageId>>,
}

/// Builds a valid [`FoldedStage`] defaulting to a leaf `Clock` stage.
#[must_use]
pub fn build_folded_stage(overrides: FoldedStageOverrides) -> FoldedStage {
    let selection = overrides.selection.unwrap_or(DEFAULT_FOLD_SELECTION);
    FoldedStage {
        stage_id: overrides
            .stage_id
            .unwrap_or_else(|| build_stage_id(StageIdConstructorParamsOverrides::default())),
        selection,
        accepted_output: overrides
            .accepted_output
            .unwrap_or_else(|| build_folded_stage_output_forms_for_selection(selection)),
        effect_profile: overrides
            .effect_profile
            .unwrap_or_else(|| build_stage_effect_profile(Default::default())),
        saga_wiring: overrides
            .saga_wiring
            .unwrap_or_else(|| build_stage_saga_handler_wiring(Default::default())),
        admits_crash_repetition: overrides.admits_crash_repetition.unwrap_or(false),
        produced_single_use_slots: overrides.produced_single_use_slots.unwrap_or_default(),
        consumed_single_use_edges: overrides.consumed_single_use_edges.unwrap_or_default(),
        produced_secret_slots: overrides.produced_secret_slots.unwrap_or_default(),
        consumed_secret_slots: overrides.consumed_secret_slots.unwrap_or_default(),
        strictly_downstream_stages: overrides.strictly_downstream_stages.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_folded_plan`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FoldedPlanOverrides {
    /// Optional replacement `plan_name`.
    pub plan_name: Option<PlanName>,
    /// Optional replacement `schema_version`.
    pub schema_version: Option<PlanDocumentVersion>,
    /// Optional replacement `compatibility_suite`.
    pub compatibility_suite: Option<Option<AdmittedPlanCompatibilityBinding>>,
    /// Optional replacement `topological_stage_order`.
    pub topological_stage_order: Option<Vec<StageId>>,
    /// Optional replacement `compensable_stage_order`.
    pub compensable_stage_order: Option<Vec<StageId>>,
    /// Optional replacement `reverse_compensable_stage_order`.
    pub reverse_compensable_stage_order: Option<Vec<StageId>>,
    /// Optional replacement `deepest_first_construction_order`.
    pub deepest_first_construction_order: Option<Vec<AdmittedMemberSelection>>,
    /// Optional replacement `stages`.
    pub stages: Option<FoldedStageMap>,
    /// Optional replacement `edges`.
    pub edges: Option<AdmittedEdgeSet>,
    /// Optional replacement `single_use_consumers`.
    pub single_use_consumers: Option<SingleUseConsumerMap>,
    /// Optional replacement `finality_summary`.
    pub finality_summary: Option<FoldedFinalitySummary>,
}

/// Builds a valid [`FoldedPlan`] defaulting to a single-stage `Clock` folded plan.
#[must_use]
pub fn build_folded_plan(overrides: FoldedPlanOverrides) -> FoldedPlan {
    let default_stage = build_folded_stage(FoldedStageOverrides::default());
    let default_stage_id = default_stage.stage_id.clone();
    let stages = overrides.stages.unwrap_or_else(|| {
        let mut map = BTreeMap::new();
        map.insert(default_stage_id.clone(), default_stage);
        map
    });
    let topological_stage_order = overrides
        .topological_stage_order
        .unwrap_or_else(|| stages.keys().cloned().collect());
    let deepest_first_construction_order = overrides
        .deepest_first_construction_order
        .unwrap_or_else(|| vec![DEFAULT_FOLD_SELECTION]);
    FoldedPlan {
        plan_name: overrides
            .plan_name
            .unwrap_or_else(|| build_plan_name(PlanNameConstructorParamsOverrides::default())),
        schema_version: overrides.schema_version.unwrap_or(PlanDocumentVersion::V1),
        compatibility_suite: overrides.compatibility_suite.unwrap_or(None),
        topological_stage_order,
        compensable_stage_order: overrides.compensable_stage_order.unwrap_or_default(),
        reverse_compensable_stage_order: overrides
            .reverse_compensable_stage_order
            .unwrap_or_default(),
        deepest_first_construction_order,
        stages,
        edges: overrides.edges.unwrap_or_default(),
        single_use_consumers: overrides.single_use_consumers.unwrap_or_default(),
        finality_summary: overrides
            .finality_summary
            .unwrap_or_else(|| build_folded_finality_summary(Default::default())),
    }
}

/// Optional field overrides for [`build_fold_plan_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FoldPlanDepsOverrides {}

/// Builds valid [`FoldPlanDeps`].
#[must_use]
pub fn build_fold_plan_deps(_overrides: FoldPlanDepsOverrides) -> FoldPlanDeps {
    FoldPlanDeps {}
}

/// Optional field overrides for [`build_fold_plan_params`] (excluding handed `declaration_envelope`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FoldPlanParamsOverrides {}

/// Builds valid [`FoldPlanParams`] taking the handed `declaration_envelope` ahead of overrides.
#[must_use]
pub fn build_fold_plan_params<'a>(
    declaration_envelope: &'a DeclarationCollectionEnvelope,
    _overrides: FoldPlanParamsOverrides,
) -> FoldPlanParams<'a> {
    FoldPlanParams {
        declaration_envelope,
    }
}

/// Optional field overrides for [`build_fold_plan_payload`] (excluding handed `admitted_plan`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FoldPlanPayloadOverrides {
    /// Optional replacement `stage_specs`.
    pub stage_specs: Option<StageFoldSpecMap>,
}

/// Builds valid [`FoldPlanPayload`] taking the handed `admitted_plan` ahead of overrides and populating matching `stage_specs` by default.
#[must_use]
pub fn build_fold_plan_payload<'a>(
    admitted_plan: &'a AdmittedPlanDocument,
    overrides: FoldPlanPayloadOverrides,
) -> FoldPlanPayload<'a> {
    let stage_specs = overrides.stage_specs.unwrap_or_else(|| {
        let mut map = BTreeMap::new();
        for (stage_id, stage) in admitted_plan.stages() {
            map.insert(
                stage_id.clone(),
                build_stage_fold_spec(StageFoldSpecOverrides {
                    acceptance_input: Some(build_stage_acceptance_input_for_selection(
                        stage.selection,
                    )),
                    ..StageFoldSpecOverrides::default()
                }),
            );
        }
        map
    });
    FoldPlanPayload {
        admitted_plan,
        stage_specs,
    }
}

/// Standalone function mock matching [`super::FoldPlanFn`] with zero extra parameters.
pub fn mock_fold_plan(
    _deps: &FoldPlanDeps,
    _params: FoldPlanParams<'_>,
    _payload: FoldPlanPayload<'_>,
) -> FoldPlanReturn {
    Ok(build_folded_plan(FoldedPlanOverrides::default()))
}
