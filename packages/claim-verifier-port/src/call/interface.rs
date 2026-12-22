//! Production family call collaborator dependencies, call parameters, and standalone function-pointer signature for [`super`].

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::declaration::{ClaimVerifierIdentifier, ClaimVerifierPayload, ClaimVerifierPlanParams};
use crate::port::{ClaimVerifierCallFuture, IClaimVerifierPort};

/// Collaborator-dependency container holding dynamically dispatchable [`IClaimVerifierPort`] handles keyed by closed [`ClaimVerifierIdentifier`] (`PC-03`, `PC-04`, `PC-06`, `PC-07`, `XA-11`, `X33`).
///
/// Carries strictly the registered member map that [`super::call_claim_verifier`] dispatches to —
/// zero concrete types, zero adapter or vendor types, zero logger/metrics adapters, and zero
/// unused collaborators.
///
/// Custom [`std::fmt::Debug`] renders strictly the sorted [`ClaimVerifierIdentifier`] keys present
/// in `members` without requiring `Debug` on [`IClaimVerifierPort`] or exposing collaborator state.
#[derive(Clone)]
pub struct ClaimVerifierCallDeps {
    /// Deterministic ordered map from closed [`ClaimVerifierIdentifier`] to dynamically dispatchable [`IClaimVerifierPort`] handles.
    pub members: BTreeMap<ClaimVerifierIdentifier, Arc<dyn IClaimVerifierPort>>,
}

/// Trusted call parameters handed to [`super::call_claim_verifier`], carrying validated stage [`ClaimVerifierPlanParams`] with zero collaborator handles and zero duplicated identifier fields (`PC-03`, `PC-07`, `XA-11`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimVerifierCallParams {
    /// Admitted stage plan parameters carrying `member_id`, operation kind, `CAIP-2` chain, voucher version, `XA-11` TLS profile, admitted proof classes, key forms, TTL, deadline, and retry bounds.
    pub plan_params: ClaimVerifierPlanParams,
}

/// Standalone family-call function-pointer signature implemented by [`super::call_claim_verifier`].
pub type ClaimVerifierCallFn = for<'a> fn(
    &'a ClaimVerifierCallDeps,
    ClaimVerifierCallParams,
    ClaimVerifierPayload,
) -> ClaimVerifierCallFuture<'a>;
