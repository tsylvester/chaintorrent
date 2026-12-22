//! Reusable `test-support` parameter builder for [`ClaimVerifierPortParams`].

use crate::declaration::{ClaimVerifierPlanParams, build_claim_verifier_plan_params};

use super::interface::ClaimVerifierPortParams;

/// Optional field overrides for [`build_claim_verifier_port_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClaimVerifierPortParamsOverrides {
    /// Optional replacement admitted stage [`ClaimVerifierPlanParams`].
    pub plan_params: Option<ClaimVerifierPlanParams>,
}

/// Builds valid [`ClaimVerifierPortParams`], delegating omitted `plan_params` to [`build_claim_verifier_plan_params`].
#[must_use]
pub fn build_claim_verifier_port_params(
    overrides: ClaimVerifierPortParamsOverrides,
) -> ClaimVerifierPortParams {
    ClaimVerifierPortParams {
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_claim_verifier_plan_params(Default::default())),
    }
}
