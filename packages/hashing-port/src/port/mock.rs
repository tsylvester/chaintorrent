//! Reusable `test-support` owned-object builders for [`super`].

use boundary_wrappers::idempotency_primitives::{StageIdempotencyKey, build_stage_idempotency_key};

use crate::declaration::{
    HashingStagePlanParams, build_hashing_input, build_hashing_stage_plan_params,
};

use super::interface::{HashingInvocationEnvelope, HashingPortParams, HashingPortPayload};

/// Optional field overrides for [`build_hashing_port_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HashingPortParamsOverrides {
    /// Optional replacement [`HashingStagePlanParams`].
    pub plan_params: Option<HashingStagePlanParams>,
}

/// Builds a valid [`HashingPortParams`] delegating default plan parameters to [`build_hashing_stage_plan_params`].
#[must_use]
pub fn build_hashing_port_params(overrides: HashingPortParamsOverrides) -> HashingPortParams {
    HashingPortParams {
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_hashing_stage_plan_params(Default::default())),
    }
}

/// Optional field overrides for [`build_hashing_port_payload`].
#[derive(Debug, Default)]
pub struct HashingPortPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`HashingInvocationEnvelope`].
    pub envelope: Option<HashingInvocationEnvelope>,
}

/// Builds a valid move-only [`HashingPortPayload`] delegating default idempotency-key and fresh input construction to
/// [`build_stage_idempotency_key`] and [`build_hashing_input`].
#[must_use]
pub fn build_hashing_port_payload(overrides: HashingPortPayloadOverrides) -> HashingPortPayload {
    HashingPortPayload {
        idempotency_key: overrides
            .idempotency_key
            .unwrap_or_else(|| build_stage_idempotency_key(Default::default())),
        envelope: overrides.envelope.unwrap_or_else(|| {
            HashingInvocationEnvelope::Fresh(build_hashing_input(Default::default()))
        }),
    }
}
