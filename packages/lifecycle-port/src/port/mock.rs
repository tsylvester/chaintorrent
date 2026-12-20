//! Reusable `test-support` owned-object `Overrides` structs and `build_*` builders for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};

use crate::declaration::{
    LifecycleFamilyInputOverrides, LifecycleInvocationEnvelope, LifecycleStagePlanParams,
    LifecycleStagePlanVerifiedParamsOverrides, build_lifecycle_family_input,
    build_lifecycle_stage_plan_params,
};

use super::interface::{LifecyclePayload, LifecyclePortParams};

/// Optional field overrides for [`build_lifecycle_port_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecyclePortParamsOverrides {
    /// Optional replacement fold-admitted [`LifecycleStagePlanParams`].
    pub plan_params: Option<LifecycleStagePlanParams>,
}

/// Builds valid [`LifecyclePortParams`] defaulting `plan_params` via [`build_lifecycle_stage_plan_params`].
#[must_use]
pub fn build_lifecycle_port_params(overrides: LifecyclePortParamsOverrides) -> LifecyclePortParams {
    LifecyclePortParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_lifecycle_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct LifecyclePayloadOverrides {
    /// Optional replacement narrowed non-`SagaRun` [`ExecutionStageIdempotencyKey`].
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement move-only [`LifecycleInvocationEnvelope`].
    pub envelope: Option<LifecycleInvocationEnvelope>,
}

/// Builds a valid move-only [`LifecyclePayload`] defaulting `idempotency_key` via [`build_execution_stage_idempotency_key`] and `envelope` to `LifecycleInvocationEnvelope::Fresh(build_lifecycle_family_input(Default::default()))`.
#[must_use]
pub fn build_lifecycle_payload(overrides: LifecyclePayloadOverrides) -> LifecyclePayload {
    LifecyclePayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            LifecycleInvocationEnvelope::Fresh(build_lifecycle_family_input(
                LifecycleFamilyInputOverrides::default(),
            ))
        }),
    }
}
