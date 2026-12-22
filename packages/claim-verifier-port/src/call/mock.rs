//! Reusable `test-support` production-slot builders, function mock [`mock_call_claim_verifier`], and re-exported contract-runner builders and mocks for [`super`].

use std::collections::BTreeMap;
use std::fmt::{Debug, Formatter};
use std::future::ready;
use std::sync::Arc;

use crate::declaration::{
    ClaimVerifierIdentifier, ClaimVerifierOutputOverrides, ClaimVerifierPayload,
    ClaimVerifierPlanParams, ClaimVerifierPlanParamsConstructorParamsOverrides,
    build_claim_verifier_output, build_claim_verifier_plan_params,
};
use crate::port::{ClaimVerifierCallFuture, IClaimVerifierPort};

use super::interface::{ClaimVerifierCallDeps, ClaimVerifierCallFn, ClaimVerifierCallParams};

pub use super::mock_contract::{
    ClaimVerifierConsumerContractDepsOverrides, ClaimVerifierConsumerContractParamsOverrides,
    ClaimVerifierConsumerContractPayloadOverrides,
    ClaimVerifierConsumerContractSuccessReturnOverrides,
    ClaimVerifierConsumerRefusedFormCaseOverrides, ClaimVerifierConsumerValueRefusalCaseOverrides,
    ClaimVerifierProducerContractCaseOverrides, ClaimVerifierProducerContractDepsOverrides,
    ClaimVerifierProducerContractParamsOverrides, ClaimVerifierProducerContractPayloadOverrides,
    ClaimVerifierProducerContractSuccessReturnOverrides,
    build_claim_verifier_consumer_contract_deps, build_claim_verifier_consumer_contract_params,
    build_claim_verifier_consumer_contract_payload,
    build_claim_verifier_consumer_contract_success_return,
    build_claim_verifier_consumer_refused_form_case,
    build_claim_verifier_consumer_value_refusal_case, build_claim_verifier_producer_contract_case,
    build_claim_verifier_producer_contract_deps, build_claim_verifier_producer_contract_params,
    build_claim_verifier_producer_contract_payload,
    build_claim_verifier_producer_contract_success_return,
    mock_run_claim_verifier_consumer_contract, mock_run_claim_verifier_producer_contract,
};

/// Optional field overrides for [`build_claim_verifier_call_deps`].
#[derive(Clone, Default)]
pub struct ClaimVerifierCallDepsOverrides {
    /// Optional replacement registered member map (defaults to an empty [`BTreeMap`]).
    pub members: Option<BTreeMap<ClaimVerifierIdentifier, Arc<dyn IClaimVerifierPort>>>,
}

impl Debug for ClaimVerifierCallDepsOverrides {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let keys: Option<Vec<ClaimVerifierIdentifier>> = self
            .members
            .as_ref()
            .map(|members| members.keys().copied().collect());
        f.debug_struct("ClaimVerifierCallDepsOverrides")
            .field("members", &keys)
            .finish()
    }
}

/// Builds a valid [`ClaimVerifierCallDeps`] defaulting omitted `members` to an empty [`BTreeMap`] with zero concrete, adapter, or port-substitute dependency.
#[must_use]
pub fn build_claim_verifier_call_deps(
    overrides: ClaimVerifierCallDepsOverrides,
) -> ClaimVerifierCallDeps {
    ClaimVerifierCallDeps {
        members: overrides.members.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_claim_verifier_call_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClaimVerifierCallParamsOverrides {
    /// Optional replacement [`ClaimVerifierPlanParams`].
    pub plan_params: Option<ClaimVerifierPlanParams>,
}

/// Builds valid [`ClaimVerifierCallParams`], delegating omitted `plan_params` to [`build_claim_verifier_plan_params`].
#[must_use]
pub fn build_claim_verifier_call_params(
    overrides: ClaimVerifierCallParamsOverrides,
) -> ClaimVerifierCallParams {
    ClaimVerifierCallParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_claim_verifier_plan_params(
                ClaimVerifierPlanParamsConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Standalone function mock matching [`ClaimVerifierCallFn`] with zero extra parameters, returning an immediately ready future resolving to built default [`crate::declaration::ClaimVerifierOutput`].
pub fn mock_call_claim_verifier<'a>(
    _deps: &'a ClaimVerifierCallDeps,
    _params: ClaimVerifierCallParams,
    _payload: ClaimVerifierPayload,
) -> ClaimVerifierCallFuture<'a> {
    Box::pin(ready(Ok(build_claim_verifier_output(
        ClaimVerifierOutputOverrides::default(),
    ))))
}

const _: ClaimVerifierCallFn = mock_call_claim_verifier;
