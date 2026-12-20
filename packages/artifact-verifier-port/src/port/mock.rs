//! Reusable `test-support` `*Overrides` and `build_*` builders for [`super::ArtifactVerifierPortParams`] and [`super::ArtifactVerifierPortPayload`].

use crate::declaration::{
    ArtifactVerifierExecutionContext, ArtifactVerifierExecutionContextConstructorParamsOverrides,
    ArtifactVerifierInput, ArtifactVerifierInputOverrides, ArtifactVerifierPlanParams,
    ArtifactVerifierPlanParamsConstructorParamsOverrides,
    build_artifact_verifier_execution_context, build_artifact_verifier_input,
    build_artifact_verifier_plan_params,
};

use super::interface::{ArtifactVerifierPortParams, ArtifactVerifierPortPayload};

/// Optional field overrides for [`build_artifact_verifier_port_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArtifactVerifierPortParamsOverrides {
    /// Optional replacement [`ArtifactVerifierPlanParams`].
    pub plan_params: Option<ArtifactVerifierPlanParams>,
}

/// Builds valid [`ArtifactVerifierPortParams`] defaulting `plan_params` via [`build_artifact_verifier_plan_params`].
#[must_use]
pub fn build_artifact_verifier_port_params(
    overrides: ArtifactVerifierPortParamsOverrides,
) -> ArtifactVerifierPortParams {
    ArtifactVerifierPortParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_artifact_verifier_plan_params(
                ArtifactVerifierPlanParamsConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_artifact_verifier_port_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ArtifactVerifierPortPayloadOverrides {
    /// Optional replacement [`ArtifactVerifierExecutionContext`].
    pub execution_context: Option<ArtifactVerifierExecutionContext>,
    /// Optional replacement move-only [`ArtifactVerifierInput`].
    pub input: Option<ArtifactVerifierInput>,
}

/// Builds a valid move-only [`ArtifactVerifierPortPayload`] defaulting `execution_context` via [`build_artifact_verifier_execution_context`] and `input` via [`build_artifact_verifier_input`].
#[must_use]
pub fn build_artifact_verifier_port_payload(
    overrides: ArtifactVerifierPortPayloadOverrides,
) -> ArtifactVerifierPortPayload {
    ArtifactVerifierPortPayload {
        execution_context: overrides.execution_context.unwrap_or_else(|| {
            build_artifact_verifier_execution_context(
                ArtifactVerifierExecutionContextConstructorParamsOverrides::default(),
            )
        }),
        input: overrides.input.unwrap_or_else(|| {
            build_artifact_verifier_input(ArtifactVerifierInputOverrides::default())
        }),
    }
}
