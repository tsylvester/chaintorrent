//! Reusable `test-support` builders for [`super`] owned port parameter and payload structs.

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};

use crate::declaration::{
    EntropyInputOverrides, EntropyPlanParams, EntropyPlanParamsOverrides, build_entropy_input,
    build_entropy_plan_params,
};

use super::interface::{EntropyInvocationEnvelope, EntropyPortParams, EntropyPortPayload};

/// Optional field overrides for [`build_entropy_port_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EntropyPortParamsOverrides {
    /// Optional replacement admitted stage [`EntropyPlanParams`].
    pub plan_params: Option<EntropyPlanParams>,
}

/// Builds a valid [`EntropyPortParams`] delegating default stage plan parameters (`32` bytes) to [`build_entropy_plan_params`].
#[must_use]
pub fn build_entropy_port_params(overrides: EntropyPortParamsOverrides) -> EntropyPortParams {
    EntropyPortParams {
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_entropy_plan_params(EntropyPlanParamsOverrides::default())),
    }
}

/// Optional field overrides for [`build_entropy_port_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EntropyPortPayloadOverrides {
    /// Optional replacement per-run [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`EntropyInvocationEnvelope`].
    pub envelope: Option<EntropyInvocationEnvelope>,
}

/// Builds a valid [`EntropyPortPayload`] delegating default idempotency-key creation to [`build_stage_idempotency_key`] and default fresh input envelope creation (`32` bytes) to [`build_entropy_input`].
#[must_use]
pub fn build_entropy_port_payload(overrides: EntropyPortPayloadOverrides) -> EntropyPortPayload {
    EntropyPortPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            EntropyInvocationEnvelope::Fresh(build_entropy_input(EntropyInputOverrides::default()))
        }),
    }
}
