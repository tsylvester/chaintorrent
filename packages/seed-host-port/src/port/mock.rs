//! Reusable `test-support` `*Overrides` and `build_*` builders for [`super::SeedHostPortParams`], [`super::SeedHostLeaseContext`], and [`super::SeedHostPortPayload`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token,
    build_stage_idempotency_key,
};

use crate::declaration::{
    SeedHostDeduplicationIdentity, SeedHostDeduplicationIdentityOverrides,
    SeedHostInvocationEnvelope, SeedHostInvocationEnvelopeOverrides, SeedHostPlanParams,
    SeedHostPlanParamsOverrides, build_seed_host_deduplication_identity,
    build_seed_host_invocation_envelope, build_seed_host_plan_params,
};

use super::interface::{SeedHostLeaseContext, SeedHostPortParams, SeedHostPortPayload};

/// Optional field overrides for [`build_seed_host_port_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostPortParamsOverrides {
    /// Optional replacement [`SeedHostPlanParams`].
    pub plan_params: Option<SeedHostPlanParams>,
}

/// Builds valid [`SeedHostPortParams`] defaulting `plan_params` via [`build_seed_host_plan_params`].
#[must_use]
pub fn build_seed_host_port_params(overrides: SeedHostPortParamsOverrides) -> SeedHostPortParams {
    SeedHostPortParams {
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_seed_host_plan_params(SeedHostPlanParamsOverrides::default())),
    }
}

/// Optional field overrides for [`build_seed_host_lease_context`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostLeaseContextOverrides {
    /// Optional replacement active [`FencingToken`].
    pub fencing_token: Option<FencingToken>,
    /// Optional replacement [`SeedHostDeduplicationIdentity`].
    pub deduplication_identity: Option<SeedHostDeduplicationIdentity>,
}

/// Builds a valid [`SeedHostLeaseContext`] defaulting `fencing_token` via [`build_fencing_token`] and `deduplication_identity` via [`build_seed_host_deduplication_identity`].
#[must_use]
pub fn build_seed_host_lease_context(
    overrides: SeedHostLeaseContextOverrides,
) -> SeedHostLeaseContext {
    SeedHostLeaseContext {
        fencing_token: overrides.fencing_token.unwrap_or_else(|| {
            build_fencing_token(FencingTokenConstructorParamsOverrides::default())
        }),
        deduplication_identity:
            overrides.deduplication_identity.unwrap_or_else(|| {
                build_seed_host_deduplication_identity(
                    SeedHostDeduplicationIdentityOverrides::default(),
                )
            }),
    }
}

/// Optional field overrides for [`build_seed_host_port_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SeedHostPortPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement `Option<SeedHostLeaseContext>` (`None` by default).
    pub lease_context: Option<Option<SeedHostLeaseContext>>,
    /// Optional replacement move-only [`SeedHostInvocationEnvelope`].
    pub envelope: Option<SeedHostInvocationEnvelope>,
}

/// Builds a valid move-only [`SeedHostPortPayload`] defaulting `idempotency_key` via [`build_stage_idempotency_key`], `lease_context` to `None`, and `envelope` via [`build_seed_host_invocation_envelope`].
#[must_use]
pub fn build_seed_host_port_payload(
    overrides: SeedHostPortPayloadOverrides,
) -> SeedHostPortPayload {
    SeedHostPortPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        lease_context: overrides.lease_context.unwrap_or(None),
        envelope: overrides.envelope.unwrap_or_else(|| {
            build_seed_host_invocation_envelope(SeedHostInvocationEnvelopeOverrides::default())
        }),
    }
}
