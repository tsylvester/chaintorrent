//! Reusable `test-support` owned-object `Overrides`, `build_*` builders, and exact-signature function mocks for [`super`], re-exporting consumer-baseline builders.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::declaration::{
    BoundIdentityOutputOverrides, IdentityStageCallParams, IdentityStageIdentifier,
    IdentityStageMemberDeclaration, IdentityStageOperationKind, IdentityStageOutput,
    IdentityStagePayload, IdentityStagePayloadOverrides, IdentityStagePlanParameters,
    IdentityStagePlanParametersConstructorParamsOverrides, build_bound_identity_output,
    build_identity_stage_payload, build_identity_stage_plan_parameters,
};
use crate::port::{IIdentityStagePort, IdentityStageCallFuture};

use super::interface::{IdentityStageCallDeps, IdentityStageCallFn};
use super::interface_contract::{
    IdentityStageConsumerBaselines, IdentityStageConsumerContractFn,
    IdentityStageConsumerContractFuture, IdentityStageConsumerContractParams,
    IdentityStageConsumerContractPayload, IdentityStageConsumerContractSuccessReturn,
    IdentityStageContractCase, IdentityStageContractDeps, IdentityStageProducerContractFn,
    IdentityStageProducerContractFuture, IdentityStageProducerContractParams,
    IdentityStageProducerContractPayload, IdentityStageProducerContractSuccessReturn,
    MIN_CONTRACT_SAMPLES_PER_SLOT,
};
pub use super::mock_baselines::{
    IdentityStageBindBaselineOverrides, IdentityStageConsumerBaselinesOverrides,
    IdentityStagePairingBaselineOverrides, IdentityStageRegisterEnvelopeBaselineOverrides,
    IdentityStageRotateAuthorityBaselineOverrides, build_identity_stage_bind_baseline,
    build_identity_stage_consumer_baselines, build_identity_stage_pairing_baseline,
    build_identity_stage_register_envelope_baseline,
    build_identity_stage_rotate_authority_baseline,
};

const DEFAULT_CONSUMER_CONTRACT_SEED: u64 = 0x517C_C1B7_2722_0A95;

/// Optional field overrides for [`build_identity_stage_call_deps`].
#[derive(Default)]
pub struct IdentityStageCallDepsOverrides {
    /// Optional replacement registered member port map (defaults to an empty `BTreeMap`).
    pub members: Option<BTreeMap<IdentityStageIdentifier, Arc<dyn IIdentityStagePort>>>,
}

/// Builds a valid [`IdentityStageCallDeps`], defaulting omitted `members` to an empty `BTreeMap::new()`.
#[must_use]
pub fn build_identity_stage_call_deps(
    overrides: IdentityStageCallDepsOverrides,
) -> IdentityStageCallDeps {
    IdentityStageCallDeps {
        members: overrides.members.unwrap_or_default(),
    }
}

/// Empty overrides bag for [`build_identity_stage_contract_deps`], whose borrowed fields are handed directly as leading parameters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IdentityStageContractDepsOverrides {}

/// Builds a valid [`IdentityStageContractDeps`] taking handed `call_deps` and `declaration` borrows ahead of `overrides`.
#[must_use]
pub fn build_identity_stage_contract_deps<'a>(
    call_deps: &'a IdentityStageCallDeps,
    declaration: &'a IdentityStageMemberDeclaration,
    _overrides: IdentityStageContractDepsOverrides,
) -> IdentityStageContractDeps<'a> {
    IdentityStageContractDeps {
        call_deps,
        declaration,
    }
}

/// Optional field overrides for [`build_identity_stage_contract_case`].
#[derive(Default)]
pub struct IdentityStageContractCaseOverrides {
    /// Optional replacement [`IdentityStagePlanParameters`].
    pub plan_params: Option<IdentityStagePlanParameters>,
    /// Optional replacement move-only [`IdentityStagePayload`].
    pub payload: Option<IdentityStagePayload>,
}

/// Builds a valid move-only [`IdentityStageContractCase`] aligned on `BindIdentity` by default.
#[must_use]
pub fn build_identity_stage_contract_case(
    overrides: IdentityStageContractCaseOverrides,
) -> IdentityStageContractCase {
    IdentityStageContractCase {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides::default(),
            )
        }),
        payload: overrides.payload.unwrap_or_else(|| {
            build_identity_stage_payload(IdentityStagePayloadOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_identity_stage_producer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IdentityStageProducerContractParamsOverrides {
    /// Optional replacement [`IdentityStageIdentifier`].
    pub identifier: Option<IdentityStageIdentifier>,
}

/// Builds a valid [`IdentityStageProducerContractParams`].
#[must_use]
pub fn build_identity_stage_producer_contract_params(
    overrides: IdentityStageProducerContractParamsOverrides,
) -> IdentityStageProducerContractParams {
    IdentityStageProducerContractParams {
        identifier: overrides
            .identifier
            .unwrap_or(IdentityStageIdentifier::AccountLifecycle),
    }
}

/// Optional field overrides for [`build_identity_stage_producer_contract_payload`].
#[derive(Default)]
pub struct IdentityStageProducerContractPayloadOverrides {
    /// Optional replacement fresh cases list.
    pub fresh_cases: Option<Vec<IdentityStageContractCase>>,
    /// Optional replacement key-only resume cases list.
    pub resume_cases: Option<Vec<IdentityStageContractCase>>,
}

/// Builds a valid move-only [`IdentityStageProducerContractPayload`].
#[must_use]
pub fn build_identity_stage_producer_contract_payload(
    overrides: IdentityStageProducerContractPayloadOverrides,
) -> IdentityStageProducerContractPayload {
    IdentityStageProducerContractPayload {
        fresh_cases: overrides.fresh_cases.unwrap_or_else(|| {
            vec![build_identity_stage_contract_case(
                IdentityStageContractCaseOverrides::default(),
            )]
        }),
        resume_cases: overrides.resume_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_identity_stage_producer_contract_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdentityStageProducerContractSuccessReturnOverrides {
    /// Optional replacement count of verified fresh cases.
    pub fresh_cases_verified: Option<usize>,
    /// Optional replacement count of verified resume cases.
    pub resume_cases_verified: Option<usize>,
    /// Optional replacement verified operations set.
    pub verified_operations: Option<BTreeSet<IdentityStageOperationKind>>,
}

/// Builds a valid [`IdentityStageProducerContractSuccessReturn`].
#[must_use]
pub fn build_identity_stage_producer_contract_success_return(
    overrides: IdentityStageProducerContractSuccessReturnOverrides,
) -> IdentityStageProducerContractSuccessReturn {
    IdentityStageProducerContractSuccessReturn {
        fresh_cases_verified: overrides.fresh_cases_verified.unwrap_or(1),
        resume_cases_verified: overrides.resume_cases_verified.unwrap_or(0),
        verified_operations: overrides
            .verified_operations
            .unwrap_or_else(|| BTreeSet::from([IdentityStageOperationKind::BindIdentity])),
    }
}

/// Optional field overrides for [`build_identity_stage_consumer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IdentityStageConsumerContractParamsOverrides {
    /// Optional replacement [`IdentityStageIdentifier`].
    pub identifier: Option<IdentityStageIdentifier>,
    /// Optional replacement deterministic PRNG seed.
    pub seed: Option<u64>,
    /// Optional replacement per-slot malformed sample budget.
    pub malformed_samples_per_slot: Option<u16>,
}

/// Builds a valid [`IdentityStageConsumerContractParams`].
#[must_use]
pub fn build_identity_stage_consumer_contract_params(
    overrides: IdentityStageConsumerContractParamsOverrides,
) -> IdentityStageConsumerContractParams {
    IdentityStageConsumerContractParams {
        identifier: overrides
            .identifier
            .unwrap_or(IdentityStageIdentifier::AccountLifecycle),
        seed: overrides.seed.unwrap_or(DEFAULT_CONSUMER_CONTRACT_SEED),
        malformed_samples_per_slot: overrides
            .malformed_samples_per_slot
            .unwrap_or(MIN_CONTRACT_SAMPLES_PER_SLOT),
    }
}

/// Optional field overrides for [`build_identity_stage_consumer_contract_payload`].
#[derive(Default)]
pub struct IdentityStageConsumerContractPayloadOverrides {
    /// Optional replacement accepted fresh cases list.
    pub accepted_cases: Option<Vec<IdentityStageContractCase>>,
    /// Optional replacement accepted resume cases list.
    pub accepted_resume_cases: Option<Vec<IdentityStageContractCase>>,
    /// Optional replacement [`IdentityStageConsumerBaselines`].
    pub baselines: Option<IdentityStageConsumerBaselines>,
}

/// Builds a valid move-only [`IdentityStageConsumerContractPayload`].
#[must_use]
pub fn build_identity_stage_consumer_contract_payload(
    overrides: IdentityStageConsumerContractPayloadOverrides,
) -> IdentityStageConsumerContractPayload {
    IdentityStageConsumerContractPayload {
        accepted_cases: overrides.accepted_cases.unwrap_or_else(|| {
            vec![build_identity_stage_contract_case(
                IdentityStageContractCaseOverrides::default(),
            )]
        }),
        accepted_resume_cases: overrides.accepted_resume_cases.unwrap_or_default(),
        baselines: overrides.baselines.unwrap_or_else(|| {
            build_identity_stage_consumer_baselines(
                IdentityStageConsumerBaselinesOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_identity_stage_consumer_contract_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdentityStageConsumerContractSuccessReturnOverrides {
    /// Optional replacement count of verified accepted fresh cases.
    pub accepted_cases_verified: Option<usize>,
    /// Optional replacement count of verified resume cases.
    pub resume_cases_verified: Option<usize>,
    /// Optional replacement count of refused unaccepted descriptor variants.
    pub unaccepted_variants_refused: Option<usize>,
    /// Optional replacement count of verified bound checks.
    pub bound_checks_verified: Option<usize>,
    /// Optional replacement count of refused malformed-encoding samples.
    pub malformed_samples_refused: Option<usize>,
    /// Optional replacement count of verified single-use move recoveries.
    pub single_use_recoveries_verified: Option<usize>,
}

/// Builds a valid [`IdentityStageConsumerContractSuccessReturn`].
#[must_use]
pub fn build_identity_stage_consumer_contract_success_return(
    overrides: IdentityStageConsumerContractSuccessReturnOverrides,
) -> IdentityStageConsumerContractSuccessReturn {
    IdentityStageConsumerContractSuccessReturn {
        accepted_cases_verified: overrides.accepted_cases_verified.unwrap_or(1),
        resume_cases_verified: overrides.resume_cases_verified.unwrap_or(0),
        unaccepted_variants_refused: overrides.unaccepted_variants_refused.unwrap_or(1),
        bound_checks_verified: overrides.bound_checks_verified.unwrap_or(1),
        malformed_samples_refused: overrides.malformed_samples_refused.unwrap_or(1),
        single_use_recoveries_verified: overrides.single_use_recoveries_verified.unwrap_or(1),
    }
}

/// Exact-signature production function mock matching [`IdentityStageCallFn`] with zero extra parameters, configuration bags, or call-recording state.
#[must_use]
pub fn mock_call_identity_stage<'a>(
    _deps: &'a IdentityStageCallDeps,
    _params: IdentityStageCallParams,
    _payload: IdentityStagePayload,
) -> IdentityStageCallFuture<'a> {
    Box::pin(async {
        Ok(IdentityStageOutput::BoundIdentity(
            build_bound_identity_output(BoundIdentityOutputOverrides::default()),
        ))
    })
}

/// Exact-signature function mock matching [`IdentityStageProducerContractFn`] with zero extra parameters, configuration bags, or call-recording state.
#[must_use]
pub fn mock_run_identity_stage_producer_contract<'a>(
    _deps: &'a IdentityStageContractDeps<'a>,
    _params: IdentityStageProducerContractParams,
    _payload: IdentityStageProducerContractPayload,
) -> IdentityStageProducerContractFuture<'a> {
    Box::pin(async {
        Ok(build_identity_stage_producer_contract_success_return(
            IdentityStageProducerContractSuccessReturnOverrides::default(),
        ))
    })
}

/// Exact-signature function mock matching [`IdentityStageConsumerContractFn`] with zero extra parameters, configuration bags, or call-recording state.
#[must_use]
pub fn mock_run_identity_stage_consumer_contract<'a>(
    _deps: &'a IdentityStageContractDeps<'a>,
    _params: IdentityStageConsumerContractParams,
    _payload: IdentityStageConsumerContractPayload,
) -> IdentityStageConsumerContractFuture<'a> {
    Box::pin(async {
        Ok(build_identity_stage_consumer_contract_success_return(
            IdentityStageConsumerContractSuccessReturnOverrides::default(),
        ))
    })
}

const _: IdentityStageCallFn = mock_call_identity_stage;
const _: IdentityStageProducerContractFn = mock_run_identity_stage_producer_contract;
const _: IdentityStageConsumerContractFn = mock_run_identity_stage_consumer_contract;
