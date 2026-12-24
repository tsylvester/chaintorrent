//! Reusable `test-support` builders for bounded cycle paths and validated fold composition refusal parameters in [`super`].

#![allow(clippy::expect_used)]

use super::interface::{OrchestratorFamilyIdentifier, StageId};
use super::interface_fold_refusals::{
    BoundedFamilyCyclePath, BoundedFamilyCyclePathParams, BoundedStageCyclePath,
    BoundedStageCyclePathParams, BoundedStageCyclePrefixParams, SimpleFamilyCycleParams,
    ValidatedFoldCompositionRefusalDetail, ValidatedFoldCompositionRefusalParams,
};
use super::mock::{StageIdConstructorParamsOverrides, build_stage_id};

const DEFAULT_SECONDARY_STAGE_ID_RAW: &str = "stage_beta";

/// Optional field overrides for [`build_bounded_family_cycle_path_params`] and [`build_bounded_family_cycle_path`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedFamilyCyclePathParamsOverrides {
    /// Optional replacement traversal-ordered family cycle nodes.
    pub nodes: Option<Vec<OrchestratorFamilyIdentifier>>,
}

/// Builds a valid [`BoundedFamilyCyclePathParams`] instance with documented defaults and overrides.
#[must_use]
pub fn build_bounded_family_cycle_path_params(
    overrides: BoundedFamilyCyclePathParamsOverrides,
) -> BoundedFamilyCyclePathParams {
    BoundedFamilyCyclePathParams {
        nodes: overrides.nodes.unwrap_or_else(|| {
            vec![
                OrchestratorFamilyIdentifier::Chain,
                OrchestratorFamilyIdentifier::Payment,
                OrchestratorFamilyIdentifier::Chain,
            ]
        }),
    }
}

/// Builds a valid real [`BoundedFamilyCyclePath`] instance from [`build_bounded_family_cycle_path_params`].
#[must_use]
pub fn build_bounded_family_cycle_path(
    overrides: BoundedFamilyCyclePathParamsOverrides,
) -> BoundedFamilyCyclePath {
    BoundedFamilyCyclePath::try_new(build_bounded_family_cycle_path_params(overrides))
        .expect("built BoundedFamilyCyclePathParams satisfy bounded family cycle invariants")
}

/// Optional field overrides for [`build_simple_family_cycle_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SimpleFamilyCycleParamsOverrides {
    /// Optional replacement closing family identifier.
    pub closing_family: Option<OrchestratorFamilyIdentifier>,
    /// Optional replacement traversal-ordered intermediate family identifiers.
    pub intermediate_families: Option<Vec<OrchestratorFamilyIdentifier>>,
}

/// Builds a valid [`SimpleFamilyCycleParams`] instance with documented defaults and overrides.
#[must_use]
pub fn build_simple_family_cycle_params(
    overrides: SimpleFamilyCycleParamsOverrides,
) -> SimpleFamilyCycleParams {
    SimpleFamilyCycleParams {
        closing_family: overrides
            .closing_family
            .unwrap_or(OrchestratorFamilyIdentifier::Chain),
        intermediate_families: overrides
            .intermediate_families
            .unwrap_or_else(|| vec![OrchestratorFamilyIdentifier::Payment]),
    }
}

/// Optional field overrides for [`build_bounded_stage_cycle_path_params`] and [`build_bounded_stage_cycle_path`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedStageCyclePathParamsOverrides {
    /// Optional replacement traversal-ordered stage cycle nodes.
    pub nodes: Option<Vec<StageId>>,
}

/// Builds a valid [`BoundedStageCyclePathParams`] instance with documented defaults and overrides.
#[must_use]
pub fn build_bounded_stage_cycle_path_params(
    overrides: BoundedStageCyclePathParamsOverrides,
) -> BoundedStageCyclePathParams {
    BoundedStageCyclePathParams {
        nodes: overrides.nodes.unwrap_or_else(|| {
            let stage_alpha = build_stage_id(Default::default());
            let stage_beta = build_stage_id(StageIdConstructorParamsOverrides {
                raw: Some(DEFAULT_SECONDARY_STAGE_ID_RAW.to_owned()),
            });
            vec![stage_alpha.clone(), stage_beta, stage_alpha]
        }),
    }
}

/// Builds a valid real [`BoundedStageCyclePath`] instance from [`build_bounded_stage_cycle_path_params`].
#[must_use]
pub fn build_bounded_stage_cycle_path(
    overrides: BoundedStageCyclePathParamsOverrides,
) -> BoundedStageCyclePath {
    BoundedStageCyclePath::try_new(build_bounded_stage_cycle_path_params(overrides))
        .expect("built BoundedStageCyclePathParams satisfy bounded stage cycle invariants")
}

/// Optional field overrides for [`build_bounded_stage_cycle_prefix_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedStageCyclePrefixParamsOverrides {
    /// Optional replacement closing stage identifier.
    pub closing_stage: Option<StageId>,
    /// Optional replacement traversal-ordered intermediate stage identifiers.
    pub intermediate_stages: Option<Vec<StageId>>,
}

/// Builds a valid [`BoundedStageCyclePrefixParams`] instance with documented defaults and overrides.
#[must_use]
pub fn build_bounded_stage_cycle_prefix_params(
    overrides: BoundedStageCyclePrefixParamsOverrides,
) -> BoundedStageCyclePrefixParams {
    BoundedStageCyclePrefixParams {
        closing_stage: overrides
            .closing_stage
            .unwrap_or_else(|| build_stage_id(Default::default())),
        intermediate_stages: overrides.intermediate_stages.unwrap_or_else(|| {
            vec![build_stage_id(StageIdConstructorParamsOverrides {
                raw: Some(DEFAULT_SECONDARY_STAGE_ID_RAW.to_owned()),
            })]
        }),
    }
}

/// Optional field overrides for [`build_validated_fold_composition_refusal_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedFoldCompositionRefusalParamsOverrides {
    /// Optional replacement [`ValidatedFoldCompositionRefusalDetail`].
    pub detail: Option<ValidatedFoldCompositionRefusalDetail>,
}

/// Builds a valid [`ValidatedFoldCompositionRefusalParams`] instance with documented defaults and overrides.
#[must_use]
pub fn build_validated_fold_composition_refusal_params(
    overrides: ValidatedFoldCompositionRefusalParamsOverrides,
) -> ValidatedFoldCompositionRefusalParams {
    ValidatedFoldCompositionRefusalParams {
        detail: overrides.detail.unwrap_or_else(|| {
            ValidatedFoldCompositionRefusalDetail::MissingMemberDeclaration {
                stage_id: build_stage_id(Default::default()),
                family: OrchestratorFamilyIdentifier::Chain,
            }
        }),
    }
}
