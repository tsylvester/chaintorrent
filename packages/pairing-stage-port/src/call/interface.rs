//! Public family-call collaborator-table aliases, dependency and parameter structs, and direct function-pointer signature for [`super`].

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::declaration::{PairingStageIdentifier, PairingStagePlanParams};
use crate::port::{IPairingStagePort, PairingStageCallFuture, PairingStagePayload};

/// Shared dynamically dispatched collaborator handle for an [`IPairingStagePort`] member (`Arc` confined to port handles; zero `Arc` on errors or secret/single-use products).
pub type PairingStagePortHandle = Arc<dyn IPairingStagePort>;

/// Deterministic least-authority collaborator table keyed by closed [`PairingStageIdentifier`] with zero `HashMap`.
pub type PairingStageMemberMap = BTreeMap<PairingStageIdentifier, PairingStagePortHandle>;

/// Production family-call dependencies holding the ordered collaborator table of [`IPairingStagePort`] members, with zero production `Default` and secret-free `Debug`.
#[derive(Clone)]
pub struct PairingStageCallDeps {
    /// Ordered collaborator map from closed [`PairingStageIdentifier`] to its dynamically dispatched member handle.
    pub members: PairingStageMemberMap,
}

/// Production family-call parameters selecting a closed [`PairingStageIdentifier`] and validated [`PairingStagePlanParams`], with zero production `Default`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PairingStageCallParams {
    /// Closed family member identifier selected by the active plan.
    pub identifier: PairingStageIdentifier,
    /// Validated pairing-stage plan parameters deterministically fixing input and output slot forms.
    pub plan_params: PairingStagePlanParams,
}

/// Direct four-slot family-call function-pointer signature reusing [`PairingStagePayload`] and [`PairingStageCallFuture`] with zero per-function return wrapper (`IW-05`, `XA-02`, `X33`).
pub type PairingStageCallFn = for<'a> fn(
    &'a PairingStageCallDeps,
    PairingStageCallParams,
    PairingStagePayload,
) -> PairingStageCallFuture<'a>;
