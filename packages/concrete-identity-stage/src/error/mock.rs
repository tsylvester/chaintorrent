//! Owned-object `Overrides` and `build_*` test-support builders for [`super`].

use identity_stage_port::declaration::{IdentityStageOperationKind, IdentityStageUnconsumedInputs};

use super::interface::{
    IdentityLifecycleError, IdentityLifecycleProjectionParams, RecoveryBundleRefusal,
};

/// Field-level overrides for [`build_identity_lifecycle_projection_params`].
#[derive(Default)]
pub struct IdentityLifecycleProjectionParamsOverrides {
    /// Optional replacement [`IdentityStageOperationKind`] (defaults to [`IdentityStageOperationKind::BindIdentity`]).
    pub operation: Option<IdentityStageOperationKind>,
    /// Optional replacement move-only [`IdentityStageUnconsumedInputs`] (defaults to [`IdentityStageUnconsumedInputs::None`]).
    pub unconsumed_inputs: Option<IdentityStageUnconsumedInputs>,
}

/// Builds valid move-only [`IdentityLifecycleProjectionParams`] defaulting to `BindIdentity` with `IdentityStageUnconsumedInputs::None`.
#[must_use]
pub fn build_identity_lifecycle_projection_params(
    overrides: IdentityLifecycleProjectionParamsOverrides,
) -> IdentityLifecycleProjectionParams {
    IdentityLifecycleProjectionParams {
        operation: overrides
            .operation
            .unwrap_or(IdentityStageOperationKind::BindIdentity),
        unconsumed_inputs: overrides
            .unconsumed_inputs
            .unwrap_or(IdentityStageUnconsumedInputs::None),
    }
}

/// Builds a default `ValueRefusal` [`IdentityLifecycleError`] carrying [`RecoveryBundleRefusal::MalformedSyntax`].
#[must_use]
pub fn build_identity_lifecycle_error() -> IdentityLifecycleError {
    IdentityLifecycleError::RecoveryBundle(RecoveryBundleRefusal::MalformedSyntax)
}
