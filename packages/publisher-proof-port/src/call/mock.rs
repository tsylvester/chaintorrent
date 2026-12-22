//! Reusable `test-support` `Option`-override builders and production-typed function mocks for [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;

use crate::declaration::{
    PackageProvenanceAvailability, PublisherProofEvidenceConstructorParamsOverrides,
    PublisherProofEvidenceProduct, PublisherProofIdentifier, PublisherProofMemberDeclaration,
    PublisherProofMemberDeclarationConstructorParamsOverrides, PublisherProofPlanParams,
    PublisherProofPlanParamsConstructorParamsOverrides,
    PublisherProofVerdictConstructorParamsOverrides, build_publisher_proof_evidence_product,
    build_publisher_proof_member_declaration, build_publisher_proof_plan_params,
    build_publisher_proof_verdict_product,
};

use super::interface::{
    CallPublisherProofFn, PublisherProofCallDeps, PublisherProofCallFuture,
    PublisherProofCallParams, PublisherProofCallPayload, PublisherProofMemberRegistry,
    PublisherProofPortHandle, PublisherProofRegisteredMember,
};
use super::interface_contract::{
    PublisherProofConsumerContractParams, PublisherProofContractDeps, PublisherProofContractFuture,
    PublisherProofContractPayload, PublisherProofContractSuccessReturn,
    PublisherProofProducerContractParams, RunPublisherProofConsumerContractFn,
    RunPublisherProofProducerContractFn,
};

const DEFAULT_CONTRACT_SAMPLES_PER_FORM: u32 = 4;
const DEFAULT_CONTRACT_SEED: [u8; 32] = [0x5A_u8; 32];

/// Optional field overrides for [`build_publisher_proof_registered_member`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublisherProofRegisteredMemberOverrides {
    /// Optional replacement [`PublisherProofMemberDeclaration`].
    pub declaration: Option<PublisherProofMemberDeclaration>,
}

/// Builds a [`PublisherProofRegisteredMember`] pairing handed `port` with a validated declaration.
#[must_use]
pub fn build_publisher_proof_registered_member(
    port: PublisherProofPortHandle,
    overrides: PublisherProofRegisteredMemberOverrides,
) -> PublisherProofRegisteredMember {
    PublisherProofRegisteredMember {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_publisher_proof_member_declaration(
                PublisherProofMemberDeclarationConstructorParamsOverrides::default(),
            )
        }),
        port,
    }
}

/// Optional field overrides for [`build_publisher_proof_call_deps`].
#[derive(Clone, Debug, Default)]
pub struct PublisherProofCallDepsOverrides {
    /// Optional replacement [`PublisherProofMemberRegistry`].
    pub members: Option<PublisherProofMemberRegistry>,
}

/// Builds a [`PublisherProofCallDeps`] defaulting `members` to an empty ordered [`BTreeMap`].
#[must_use]
pub fn build_publisher_proof_call_deps(
    overrides: PublisherProofCallDepsOverrides,
) -> PublisherProofCallDeps {
    PublisherProofCallDeps {
        members: overrides.members.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_publisher_proof_call_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherProofCallParamsOverrides {
    /// Optional replacement [`PublisherProofIdentifier`].
    pub identifier: Option<PublisherProofIdentifier>,
    /// Optional replacement [`PublisherProofPlanParams`].
    pub plan_params: Option<PublisherProofPlanParams>,
}

/// Builds valid [`PublisherProofCallParams`] aligning default `plan_params` to `identifier`.
#[must_use]
pub fn build_publisher_proof_call_params(
    overrides: PublisherProofCallParamsOverrides,
) -> PublisherProofCallParams {
    let identifier = overrides
        .identifier
        .unwrap_or(PublisherProofIdentifier::Provenance);
    let plan_params = overrides.plan_params.unwrap_or_else(|| {
        let (provenance_availability, minimum_proof_class) = match identifier.proof_class() {
            ClaimProofClassIdentifier::Provenance => (
                PackageProvenanceAvailability::Available,
                ClaimProofClassIdentifier::Provenance,
            ),
            ClaimProofClassIdentifier::MaintainerOauth => (
                PackageProvenanceAvailability::Absent,
                ClaimProofClassIdentifier::MaintainerOauth,
            ),
        };
        build_publisher_proof_plan_params(PublisherProofPlanParamsConstructorParamsOverrides {
            provenance_availability: Some(provenance_availability),
            minimum_proof_class: Some(minimum_proof_class),
            ..PublisherProofPlanParamsConstructorParamsOverrides::default()
        })
    });
    PublisherProofCallParams {
        identifier,
        plan_params,
    }
}

/// Optional field overrides for [`build_publisher_proof_call_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublisherProofCallPayloadOverrides {
    /// Optional replacement [`ExecutionStageIdempotencyKey`].
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement [`PublisherProofEvidenceProduct`].
    pub evidence: Option<PublisherProofEvidenceProduct>,
}

/// Builds a valid [`PublisherProofCallPayload`] with an execution-scoped key and fresh evidence product.
#[must_use]
pub fn build_publisher_proof_call_payload(
    overrides: PublisherProofCallPayloadOverrides,
) -> PublisherProofCallPayload {
    PublisherProofCallPayload {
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

/// Optional field overrides for [`build_publisher_proof_contract_deps`].
#[derive(Clone, Debug, Default)]
pub struct PublisherProofContractDepsOverrides {
    /// Optional replacement [`PublisherProofCallDeps`].
    pub call_deps: Option<PublisherProofCallDeps>,
}

/// Builds [`PublisherProofContractDeps`] defaulting `call_deps` via [`build_publisher_proof_call_deps`].
#[must_use]
pub fn build_publisher_proof_contract_deps(
    overrides: PublisherProofContractDepsOverrides,
) -> PublisherProofContractDeps {
    PublisherProofContractDeps {
        call_deps: overrides.call_deps.unwrap_or_else(|| {
            build_publisher_proof_call_deps(PublisherProofCallDepsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_publisher_proof_producer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherProofProducerContractParamsOverrides {
    /// Optional replacement target [`PublisherProofIdentifier`].
    pub identifier: Option<PublisherProofIdentifier>,
    /// Optional replacement per-form valid sample count.
    pub samples_per_form: Option<u32>,
    /// Optional replacement deterministic `32`-byte seed.
    pub seed: Option<[u8; 32]>,
}

/// Builds valid [`PublisherProofProducerContractParams`].
#[must_use]
pub fn build_publisher_proof_producer_contract_params(
    overrides: PublisherProofProducerContractParamsOverrides,
) -> PublisherProofProducerContractParams {
    PublisherProofProducerContractParams {
        identifier: overrides
            .identifier
            .unwrap_or(PublisherProofIdentifier::Provenance),
        samples_per_form: overrides
            .samples_per_form
            .unwrap_or(DEFAULT_CONTRACT_SAMPLES_PER_FORM),
        seed: overrides.seed.unwrap_or(DEFAULT_CONTRACT_SEED),
    }
}

/// Optional field overrides for [`build_publisher_proof_consumer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherProofConsumerContractParamsOverrides {
    /// Optional replacement target [`PublisherProofIdentifier`].
    pub identifier: Option<PublisherProofIdentifier>,
    /// Optional replacement per-form valid sample count.
    pub samples_per_form: Option<u32>,
    /// Optional replacement per-form malformed sample count.
    pub malformed_samples_per_form: Option<u32>,
    /// Optional replacement deterministic `32`-byte seed.
    pub seed: Option<[u8; 32]>,
}

/// Builds valid [`PublisherProofConsumerContractParams`].
#[must_use]
pub fn build_publisher_proof_consumer_contract_params(
    overrides: PublisherProofConsumerContractParamsOverrides,
) -> PublisherProofConsumerContractParams {
    PublisherProofConsumerContractParams {
        identifier: overrides
            .identifier
            .unwrap_or(PublisherProofIdentifier::Provenance),
        samples_per_form: overrides
            .samples_per_form
            .unwrap_or(DEFAULT_CONTRACT_SAMPLES_PER_FORM),
        malformed_samples_per_form: overrides
            .malformed_samples_per_form
            .unwrap_or(DEFAULT_CONTRACT_SAMPLES_PER_FORM),
        seed: overrides.seed.unwrap_or(DEFAULT_CONTRACT_SEED),
    }
}

/// Optional field overrides for [`build_publisher_proof_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublisherProofContractPayloadOverrides {
    /// Optional replacement [`ExecutionStageIdempotencyKey`].
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement persisted valid evidence regressions.
    pub persisted_valid_regressions: Option<Vec<PublisherProofEvidenceProduct>>,
    /// Optional replacement persisted malformed evidence regressions.
    pub persisted_malformed_regressions: Option<Vec<PublisherProofEvidenceProduct>>,
}

/// Builds a valid [`PublisherProofContractPayload`].
#[must_use]
pub fn build_publisher_proof_contract_payload(
    overrides: PublisherProofContractPayloadOverrides,
) -> PublisherProofContractPayload {
    PublisherProofContractPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        persisted_valid_regressions: overrides.persisted_valid_regressions.unwrap_or_default(),
        persisted_malformed_regressions: overrides
            .persisted_malformed_regressions
            .unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_publisher_proof_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherProofContractSuccessReturnOverrides {
    /// Optional replacement [`PublisherProofIdentifier`].
    pub identifier: Option<PublisherProofIdentifier>,
    /// Optional replacement verified case count.
    pub cases_verified: Option<usize>,
    /// Optional replacement verified form count.
    pub forms_verified: Option<usize>,
}

/// Builds a valid [`PublisherProofContractSuccessReturn`].
#[must_use]
pub fn build_publisher_proof_contract_success_return(
    overrides: PublisherProofContractSuccessReturnOverrides,
) -> PublisherProofContractSuccessReturn {
    PublisherProofContractSuccessReturn {
        identifier: overrides
            .identifier
            .unwrap_or(PublisherProofIdentifier::Provenance),
        cases_verified: overrides.cases_verified.unwrap_or(1),
        forms_verified: overrides.forms_verified.unwrap_or(1),
    }
}

/// Production-typed function mock matching [`CallPublisherProofFn`] identically with zero extra parameters.
pub fn mock_call_publisher_proof<'a>(
    _deps: &'a PublisherProofCallDeps,
    _params: PublisherProofCallParams,
    _payload: PublisherProofCallPayload,
) -> PublisherProofCallFuture<'a> {
    Box::pin(async {
        Ok(build_publisher_proof_verdict_product(
            PublisherProofVerdictConstructorParamsOverrides::default(),
        ))
    })
}

/// Production-typed function mock matching [`RunPublisherProofProducerContractFn`] identically with zero extra parameters.
pub fn mock_run_publisher_proof_producer_contract<'a>(
    _deps: &'a PublisherProofContractDeps,
    _params: PublisherProofProducerContractParams,
    _payload: PublisherProofContractPayload,
) -> PublisherProofContractFuture<'a> {
    Box::pin(async {
        Ok(build_publisher_proof_contract_success_return(
            PublisherProofContractSuccessReturnOverrides::default(),
        ))
    })
}

/// Production-typed function mock matching [`RunPublisherProofConsumerContractFn`] identically with zero extra parameters.
pub fn mock_run_publisher_proof_consumer_contract<'a>(
    _deps: &'a PublisherProofContractDeps,
    _params: PublisherProofConsumerContractParams,
    _payload: PublisherProofContractPayload,
) -> PublisherProofContractFuture<'a> {
    Box::pin(async {
        Ok(build_publisher_proof_contract_success_return(
            PublisherProofContractSuccessReturnOverrides::default(),
        ))
    })
}

const _: CallPublisherProofFn = mock_call_publisher_proof;
const _: RunPublisherProofProducerContractFn = mock_run_publisher_proof_producer_contract;
const _: RunPublisherProofConsumerContractFn = mock_run_publisher_proof_consumer_contract;

/// Compiles an empty-registry helper check ensuring `BTreeMap` backing stays deterministic.
const _: fn() -> PublisherProofMemberRegistry = BTreeMap::new;
