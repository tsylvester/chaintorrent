//! Production-typed standalone function mock for [`super`], matching [`AdmitPublishStageCompositionFn`](super::AdmitPublishStageCompositionFn) with zero extra parameters.

use crate::declaration::{
    PublishStageInputForms, PublishStageMemberDeclaration, PublishStagePlanParams,
    build_publish_stage_output_forms,
};

use super::interface::PublishStageAcceptanceReturn;

/// Production-typed standalone function mock matching [`super::AdmitPublishStageCompositionFn`] with identical signature, zero extra arguments, zero option bags, and zero call-recording state.
pub fn mock_admit_publish_stage_composition(
    _declaration: &PublishStageMemberDeclaration,
    _plan_params: &PublishStagePlanParams,
    _input_forms: &PublishStageInputForms,
) -> PublishStageAcceptanceReturn {
    Ok(build_publish_stage_output_forms(Default::default()))
}
