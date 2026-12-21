//! Production member registration, family call dependencies, parameters, payload, and direct return aliases for [`super`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;

use crate::declaration::{IngestIdentifier, IngestMemberDeclaration, IngestStagePlanParams};
use crate::port::{IIngestPort, IngestCallFuture, IngestInvocationEnvelope, IngestPortReturn};

#[cfg(any(test, feature = "test-support"))]
pub use super::interface_contract::{
    IngestConsumerContractCheck, IngestConsumerContractDeps, IngestConsumerContractError,
    IngestConsumerContractFuture, IngestConsumerContractParams, IngestConsumerContractPayload,
    IngestConsumerContractReturn, IngestConsumerContractSuccess, IngestConsumerRegressionCase,
    IngestContractSeedCorpus, IngestProducerContractCheck, IngestProducerContractDeps,
    IngestProducerContractError, IngestProducerContractFuture, IngestProducerContractParams,
    IngestProducerContractPayload, IngestProducerContractReturn, IngestProducerContractSuccess,
    RunIngestConsumerContractFn, RunIngestProducerContractFn,
};

/// Admitted `ingest-port` member pairing its validated [`IngestMemberDeclaration`] with its dynamically dispatchable [`IIngestPort`] handle (`FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Clone)]
pub struct IngestRegisteredMember {
    /// Validated member declaration used for pre-decode acceptance gating and output form projection.
    pub declaration: IngestMemberDeclaration,
    /// Dynamically dispatchable `Send + Sync` member port constructed once post-fold by the composition root.
    pub port: Arc<dyn IIngestPort>,
}

/// Deterministic ascending registration table of admitted [`IngestRegisteredMember`] handles consumed by [`super::call_ingest`] (`FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Clone)]
pub struct IngestCallDeps {
    /// Registered upstream ingest members keyed by closed [`IngestIdentifier`].
    pub members: BTreeMap<IngestIdentifier, IngestRegisteredMember>,
}

/// Fold-admitted family call parameters identifying the target member and stage plan parameters (`FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IngestCallParams {
    /// Closed upstream ingest member identifier selected for dispatch.
    pub identifier: IngestIdentifier,
    /// Concrete-independent stage plan parameters projected onto [`crate::port::IngestPortParams`].
    pub plan_params: IngestStagePlanParams,
}

/// Per-run execution key and read-only invocation envelope passed to [`super::call_ingest`] (`FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestCallPayload {
    /// Run- and stage-scoped idempotency key admitting `StageExecution` or `InnerFamilyCall`.
    pub stage_idempotency_key: StageIdempotencyKey,
    /// Read-only fresh stage invocation envelope carrying [`crate::port::IngestInput`].
    pub envelope: IngestInvocationEnvelope,
}

/// Direct two-arm family call return alias pairing [`crate::port::IngestOutput`] and [`crate::error::IngestError`] with zero per-function return wrapper (`FF-01`, `PC-02`, `LC08`, `S30`).
pub type IngestCallReturn = IngestPortReturn;

/// Three-slot family call function-pointer type implemented by [`super::call_ingest`] (`FF-01`, `PC-02`, `LC08`, `S30`).
pub type CallIngestFn =
    for<'a> fn(&'a IngestCallDeps, IngestCallParams, IngestCallPayload) -> IngestCallFuture<'a>;
