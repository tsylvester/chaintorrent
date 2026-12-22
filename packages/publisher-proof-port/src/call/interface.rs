//! Public `publisher-proof-port` family call signature aliases, port-handle and ordered registry aliases, and four-slot boundary types for [`super`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;

use crate::declaration::{
    PublisherProofEvidenceProduct, PublisherProofIdentifier, PublisherProofMemberDeclaration,
    PublisherProofPlanParams,
};
use crate::port::{IPublisherProofPort, PublisherProofPortFuture, PublisherProofPortReturn};

/// Direct two-arm family call return pairing [`crate::declaration::PublisherProofVerdictProduct`] with [`crate::error::PublisherProofError`] without a per-function return wrapper (`PC-01`, `PC-02`, `PC-03`).
pub type PublisherProofCallReturn = PublisherProofPortReturn;

/// Heap-allocated, `'a`-lifetime-bound, `Send` boxed future returned by [`super::call_publisher_proof`] without holding any `!Send` lock or span guard across `.await` (`PC-01`, `PC-02`, `PC-03`).
pub type PublisherProofCallFuture<'a> = PublisherProofPortFuture<'a>;

/// Thread-safe dynamically dispatchable port handle constructed once per member at a composition root and wired into [`PublisherProofCallDeps`] without exposing concrete or adapter types (`PC-01`, `PC-02`, `PC-03`).
pub type PublisherProofPortHandle = Arc<dyn IPublisherProofPort>;

/// Ordered deterministic member registry keyed by [`PublisherProofIdentifier`] pairing each validated declaration with its [`PublisherProofPortHandle`].
pub type PublisherProofMemberRegistry =
    BTreeMap<PublisherProofIdentifier, PublisherProofRegisteredMember>;

/// Function-pointer alias for the sole family invocation entrypoint [`super::call_publisher_proof`].
pub type CallPublisherProofFn = for<'a> fn(
    &'a PublisherProofCallDeps,
    PublisherProofCallParams,
    PublisherProofCallPayload,
) -> PublisherProofCallFuture<'a>;

/// Registry entry pairing a validated [`PublisherProofMemberDeclaration`] with its dynamically dispatchable [`PublisherProofPortHandle`] so declaration-less ports and port-less declarations remain structurally unrepresentable (`PC-01`, `PC-02`, `PC-03`).
#[derive(Clone)]
pub struct PublisherProofRegisteredMember {
    /// Validated member capability declaration evaluated by [`crate::acceptance::admit_publisher_proof_composition`] ahead of port dispatch.
    pub declaration: PublisherProofMemberDeclaration,
    /// Thread-safe dynamically dispatchable port handle serving verification calls for this member.
    pub port: PublisherProofPortHandle,
}

/// Collaborator bundle holding exclusively constructed dynamically dispatchable [`IPublisherProofPort`] handles and validated declarations keyed by [`PublisherProofIdentifier`] (`PC-01`, `PC-02`, `PC-03`).
#[derive(Clone, Debug)]
pub struct PublisherProofCallDeps {
    /// Deterministic ordered map of registered `publisher-proof-port` members keyed by [`PublisherProofIdentifier`].
    pub members: PublisherProofMemberRegistry,
}

/// Call parameter object selecting the target [`PublisherProofIdentifier`] alongside the admitted stage's pre-validated [`PublisherProofPlanParams`] (`PC-01`, `PC-02`, `PC-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherProofCallParams {
    /// Closed family member identifier selected for this verification call.
    pub identifier: PublisherProofIdentifier,
    /// Pre-validated stage plan parameters binding purpose, authority posture, principal form, provenance availability, minimum proof class, and maximum validity window.
    pub plan_params: PublisherProofPlanParams,
}

/// Per-run call payload carrying an execution-scoped [`ExecutionStageIdempotencyKey`] and fresh secret-wrapped [`PublisherProofEvidenceProduct`] for [`crate::declaration::PublisherProofInputSlot::Evidence`] (`PC-01`, `PC-02`, `PC-03`).
#[derive(Clone)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct PublisherProofCallPayload {
    /// Execution-scoped idempotency key carrying non-secret correlation, stage-identity, scope, and issue-timestamp metadata.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Fresh secret-wrapped evidence boundary product for `PublisherProofInputSlot::Evidence`.
    pub evidence: PublisherProofEvidenceProduct,
}
