//! Constructors, total bounded cycle-path builders, lossless widening, and infallible `CompositionRefusal::from_fold_violation` for [`super`].

use std::collections::BTreeSet;

use super::interface::{
    ErrorPrimitiveValidationError, MAX_CYCLE_PATH_LENGTH, OrchestratorFamilyIdentifier, StageId,
};
use super::interface_fold_refusals::{
    BoundedFamilyCyclePath, BoundedFamilyCyclePathParams, BoundedFamilyCyclePathReturn,
    BoundedStageCyclePath, BoundedStageCyclePathParams, BoundedStageCyclePathReturn,
    BoundedStageCyclePrefixParams, SimpleFamilyCycleParams, ValidatedFoldCompositionRefusalDetail,
    ValidatedFoldCompositionRefusalParams,
};
use super::interface_refusals::{
    CompositionRefusal, CompositionRefusalDetail, CompositionRefusalState,
};

impl BoundedFamilyCyclePath {
    /// Validates and constructs a [`BoundedFamilyCyclePath`] enforcing `1..=MAX_CYCLE_PATH_LENGTH` (`64`).
    pub fn try_new(params: BoundedFamilyCyclePathParams) -> BoundedFamilyCyclePathReturn {
        if params.nodes.is_empty() {
            return Err(ErrorPrimitiveValidationError::EmptyCyclePath);
        }
        if params.nodes.len() > MAX_CYCLE_PATH_LENGTH {
            return Err(ErrorPrimitiveValidationError::CyclePathExceedsMaximum {
                actual_length: params.nodes.len(),
                max_length: MAX_CYCLE_PATH_LENGTH,
            });
        }
        Ok(Self {
            nodes: params.nodes,
        })
    }

    /// Infallibly constructs `[closing_family, <unique intermediates != closing_family in traversal order>, closing_family]`.
    #[must_use]
    pub fn from_simple_cycle(params: SimpleFamilyCycleParams) -> Self {
        let mut seen = BTreeSet::new();
        seen.insert(params.closing_family);
        let mut nodes = vec![params.closing_family];
        for family in params.intermediate_families {
            if seen.insert(family) {
                nodes.push(family);
            }
        }
        nodes.push(params.closing_family);
        Self { nodes }
    }

    /// Borrows the validated traversal-ordered family cycle slice.
    #[must_use]
    pub fn as_slice(&self) -> &[OrchestratorFamilyIdentifier] {
        &self.nodes
    }

    /// Consumes this path and returns the validated traversal-ordered family cycle vector.
    #[must_use]
    pub fn into_vec(self) -> Vec<OrchestratorFamilyIdentifier> {
        self.nodes
    }
}

impl BoundedStageCyclePath {
    /// Validates and constructs a [`BoundedStageCyclePath`] enforcing `1..=MAX_CYCLE_PATH_LENGTH` (`64`).
    pub fn try_new(params: BoundedStageCyclePathParams) -> BoundedStageCyclePathReturn {
        if params.nodes.is_empty() {
            return Err(ErrorPrimitiveValidationError::EmptyCyclePath);
        }
        if params.nodes.len() > MAX_CYCLE_PATH_LENGTH {
            return Err(ErrorPrimitiveValidationError::CyclePathExceedsMaximum {
                actual_length: params.nodes.len(),
                max_length: MAX_CYCLE_PATH_LENGTH,
            });
        }
        Ok(Self {
            nodes: params.nodes,
        })
    }

    /// Infallibly constructs a bounded stage cycle prefix retaining `closing_stage`, up to `MAX_CYCLE_PATH_LENGTH - 2` (`62`) unique intermediates distinct from `closing_stage` in traversal order, and closing `closing_stage`.
    #[must_use]
    pub fn from_cycle_prefix(params: BoundedStageCyclePrefixParams) -> Self {
        let max_intermediates = MAX_CYCLE_PATH_LENGTH.saturating_sub(2);
        let mut seen = BTreeSet::new();
        seen.insert(params.closing_stage.clone());
        let mut nodes = vec![params.closing_stage.clone()];
        let mut kept_intermediates: usize = 0;
        for stage in params.intermediate_stages {
            if kept_intermediates >= max_intermediates {
                break;
            }
            if seen.insert(stage.clone()) {
                nodes.push(stage);
                kept_intermediates = kept_intermediates.saturating_add(1);
            }
        }
        nodes.push(params.closing_stage);
        Self { nodes }
    }

    /// Borrows the validated traversal-ordered stage cycle slice.
    #[must_use]
    pub fn as_slice(&self) -> &[StageId] {
        &self.nodes
    }

    /// Consumes this path and returns the validated traversal-ordered stage cycle vector.
    #[must_use]
    pub fn into_vec(self) -> Vec<StageId> {
        self.nodes
    }
}

impl ValidatedFoldCompositionRefusalDetail {
    /// Widens this validated non-`FamilyAcceptance` fold refusal detail losslessly into [`CompositionRefusalDetail`].
    #[must_use]
    pub fn into_detail(self) -> CompositionRefusalDetail {
        match self {
            Self::DeclarationGraphCycle { family_cycle } => {
                CompositionRefusalDetail::DeclarationGraphCycle {
                    family_cycle: family_cycle.into_vec(),
                }
            }
            Self::PlanDagCycle { stage_cycle } => CompositionRefusalDetail::PlanDagCycle {
                stage_cycle: stage_cycle.into_vec(),
            },
            Self::MissingStageDependency {
                stage_id,
                missing_upstream_stage,
            } => CompositionRefusalDetail::MissingStageDependency {
                stage_id,
                missing_upstream_stage,
            },
            Self::MissingMemberDeclaration { stage_id, family } => {
                CompositionRefusalDetail::MissingMemberDeclaration { stage_id, family }
            }
            Self::InnerServiceExpectationMismatch {
                stage_id,
                family,
                inner_family,
            } => CompositionRefusalDetail::InnerServiceExpectationMismatch {
                stage_id,
                family,
                inner_family,
            },
            Self::CompatibilitySuiteMismatch { stage_id, family } => {
                CompositionRefusalDetail::CompatibilitySuiteMismatch { stage_id, family }
            }
            Self::SingleUseMultipleConsumers {
                producer_stage,
                output_slot,
                existing_consumer_stage,
                conflicting_consumer_stage,
                form_descriptor,
            } => CompositionRefusalDetail::SingleUseMultipleConsumers {
                producer_stage,
                output_slot,
                existing_consumer_stage,
                conflicting_consumer_stage,
                form_descriptor,
            },
            Self::SecretFormMismatch {
                stage_id,
                family,
                expected_form,
                actual_form,
            } => CompositionRefusalDetail::SecretFormMismatch {
                stage_id,
                family,
                expected_form,
                actual_form,
            },
            Self::UnadmittedCrashRepetition { stage_id, family } => {
                CompositionRefusalDetail::UnadmittedCrashRepetition { stage_id, family }
            }
            Self::FinalityOrderingViolation {
                refusal_stage,
                conflicting_stage,
                conflicting_family,
                conflicting_finality,
            } => CompositionRefusalDetail::FinalityOrderingViolation {
                refusal_stage,
                conflicting_stage,
                conflicting_family,
                conflicting_finality,
            },
            Self::UnwiredCompensableHandler {
                stage_id,
                family,
                missing_handler,
            } => CompositionRefusalDetail::UnwiredCompensableHandler {
                stage_id,
                family,
                missing_handler,
            },
        }
    }
}

impl CompositionRefusal {
    /// Infallibly constructs a fold-only [`CompositionRefusal`] from a validated [`ValidatedFoldCompositionRefusalParams`].
    #[must_use]
    pub fn from_fold_violation(params: ValidatedFoldCompositionRefusalParams) -> Self {
        Self {
            state: Box::new(CompositionRefusalState {
                detail: params.detail.into_detail(),
                acceptance_source: None,
            }),
        }
    }
}
