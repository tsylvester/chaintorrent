//! Reusable `test-support` `Option`-override builders for [`super::PublisherProofPortParams`] and [`super::PublisherProofPortPayload`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};

use crate::declaration::{
    PublisherProofEvidenceConstructorParamsOverrides, PublisherProofEvidenceProduct,
    PublisherProofPlanParams, PublisherProofPlanParamsConstructorParamsOverrides,
    build_publisher_proof_evidence_product, build_publisher_proof_plan_params,
};

use super::interface::{PublisherProofPortParams, PublisherProofPortPayload};

/// Optional field overrides for [`build_publisher_proof_port_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherProofPortParamsOverrides {
    /// Optional replacement [`PublisherProofPlanParams`].
    pub plan_params: Option<PublisherProofPlanParams>,
}

/// Builds valid [`PublisherProofPortParams`] defaulting `plan_params` via [`build_publisher_proof_plan_params`].
#[must_use]
pub fn build_publisher_proof_port_params(
    overrides: PublisherProofPortParamsOverrides,
) -> PublisherProofPortParams {
    PublisherProofPortParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_publisher_proof_plan_params(
                PublisherProofPlanParamsConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_publisher_proof_port_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublisherProofPortPayloadOverrides {
    /// Optional replacement [`ExecutionStageIdempotencyKey`].
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement secret-wrapped [`PublisherProofEvidenceProduct`].
    pub evidence: Option<PublisherProofEvidenceProduct>,
}

/// Builds a valid [`PublisherProofPortPayload`] defaulting `idempotency_key` via [`build_execution_stage_idempotency_key`] and `evidence` via [`build_publisher_proof_evidence_product`].
#[must_use]
pub fn build_publisher_proof_port_payload(
    overrides: PublisherProofPortPayloadOverrides,
) -> PublisherProofPortPayload {
    PublisherProofPortPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        evidence: overrides.evidence.unwrap_or_else(|| {
            build_publisher_proof_evidence_product(
                PublisherProofEvidenceConstructorParamsOverrides::default(),
            )
        }),
    }
}
