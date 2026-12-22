//! Public collaborator aliases, four-slot reconciliation inputs, move-only settled outcomes, and error re-exports for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, ObservedSettlementOutcome,
    StageIdempotencyKey,
};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
use idempotency_store_port::port::{SettledStageReplay, StageOutcomeSettledResponse};

use crate::acceptance::{ClaimStageAcceptancePlanParams, ClaimStageInputForms};
use crate::declaration::{ClaimStageIdentifier, ClaimStageMemberDeclaration, ClaimStageOperation};
use crate::port::{ClaimStageDeduplicationIdentity, ClaimStageOutput, IClaimStagePort};

pub use super::interface_error::ClaimStageReconcileError;
pub use super::interface_identifiers::{
    CLAIM_HANDOVER_OUTCOME_RECORD_BYTES, CLAIM_RECONCILE_OUTCOME_ENCODING_VERSION_V1,
    ClaimStageReconcileDomain, ClaimStageReconcileDomainAdmissionReturn,
    ClaimStageReconcileFailureDisposition, ClaimStageReconcileFailureDispositionAdmissionReturn,
    ClaimStageReconcileIdentifierError, ClaimStageReconcileOutcomeKind,
    ClaimStageReconcileOutcomeKindAdmissionReturn,
};

/// Shared dynamically dispatchable [`IClaimStagePort`] handle stored inside [`ClaimStageRegisteredReconcileMember`].
pub type SharedClaimStagePort = Arc<dyn IClaimStagePort>;

/// Deterministic ordered map pairing each registered [`ClaimStageIdentifier`] with its [`ClaimStageRegisteredReconcileMember`].
pub type ClaimStageReconcileMemberMap =
    BTreeMap<ClaimStageIdentifier, ClaimStageRegisteredReconcileMember>;

/// Direct two-arm reconciliation outcome returning [`ClaimStageReconcileOutcome`] or [`ClaimStageReconcileError`] with zero per-function wrapper.
pub type ClaimStageReconcileReturn = Result<ClaimStageReconcileOutcome, ClaimStageReconcileError>;

/// Heap-allocated sendable future returned by [`super::reconcile_claim_stage`].
pub type ClaimStageReconcileFuture<'a> =
    Pin<Box<dyn Future<Output = ClaimStageReconcileReturn> + Send + 'a>>;

/// Standalone four-slot function-pointer signature implemented by [`super::reconcile_claim_stage`].
pub type ReconcileClaimStageFn = for<'a> fn(
    &'a ClaimStageReconcileDeps,
    ClaimStageReconcileParams,
    ClaimStageReconcilePayload,
) -> ClaimStageReconcileFuture<'a>;

/// Constructed claim-stage family member paired with its static [`ClaimStageMemberDeclaration`] for pre-dispatch member-ID and acceptance verification.
#[derive(Clone)]
pub struct ClaimStageRegisteredReconcileMember {
    /// Static member declaration checked for member-ID parity and `admit_claim_stage_composition`.
    pub declaration: ClaimStageMemberDeclaration,
    /// Shared dynamically dispatchable [`IClaimStagePort`] handle.
    pub port: SharedClaimStagePort,
}

/// Collaborator dependency table for [`super::reconcile_claim_stage`] holding solely `idempotency-store-port/call` dependencies and registered [`IClaimStagePort`] members with zero unused handles.
#[derive(Clone)]
pub struct ClaimStageReconcileDeps {
    /// Durable idempotency-store collaborator map passed directly into `call_idempotency_store`.
    pub idempotency_store: IdempotencyStoreCallDeps,
    /// Registered claim-stage members keyed by [`ClaimStageIdentifier`].
    pub claim_members: ClaimStageReconcileMemberMap,
}

/// Admitted plan parameters for [`super::reconcile_claim_stage`] pairing member selection, acceptance plan parameters, input slot forms, and holder-scoped store call parameters.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimStageReconcileParams {
    /// Selected [`ClaimStageIdentifier`] member to reconcile.
    pub member_id: ClaimStageIdentifier,
    /// Admitted stage plan parameters, release form, wired collaborator set, finality ordering, and sidecar count.
    pub acceptance_plan_params: ClaimStageAcceptancePlanParams,
    /// Declared input slot form descriptors verified by `admit_claim_stage_composition` and used to derive `custodied_input_slots`.
    pub input_forms: ClaimStageInputForms,
    /// Holder-scoped least-authority `idempotency-store-port` member identifier and plan parameters.
    pub store_params: IdempotencyStoreCallParams,
}

/// Key-only reconciliation payload carrying enclosing run key, narrowed execution stage key, explicit-nonce signature-byte-free deduplication identity, optional expected fingerprint, and caller `clock-port`-issued start timestamp (`XA-03`, `PC-03`, `PC-04`, `PC-07`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimStageReconcilePayload {
    /// Enclosing run or parent [`StageIdempotencyKey`] supplying span attribution and store execution context.
    pub run_key: StageIdempotencyKey,
    /// Narrowed non-`SagaRun` [`ExecutionStageIdempotencyKey`] identifying the lapsed claim stage record.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Explicit-nonce signature-byte-free [`ClaimStageDeduplicationIdentity`] (`IntentNonce` and `(verifier_key_id, VoucherNonce)`).
    pub deduplication_identity: ClaimStageDeduplicationIdentity,
    /// Optional expected composite [`InputFingerprint`] checked on `ResumeStageByKey` when supplied.
    pub expected_fingerprint: Option<InputFingerprint>,
    /// Caller `clock-port`-issued reconciliation start timestamp in Unix milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub reconcile_started_at_unix_millis: u64,
}

/// Settled reconciliation outcome reporting an already-settled `OutputProducts` record replayed directly from `idempotency-store-port` without querying or re-executing `IClaimStagePort`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlreadySettledClaimOutput {
    /// Reconciled [`ExecutionStageIdempotencyKey`].
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Admitted [`ClaimStageOperation`].
    pub operation: ClaimStageOperation,
    /// Data-only settled `OutputProducts` replay payload and per-slot claim availability statuses.
    pub settled_replay: SettledStageReplay,
}

/// Move-only settled reconciliation outcome pairing the authoritative [`FencingToken`], durable store settlement confirmation, and verified [`ClaimStageOutput`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SettledClaimOutputReconciliation {
    /// Reconciled [`ExecutionStageIdempotencyKey`].
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Admitted [`ClaimStageOperation`].
    pub operation: ClaimStageOperation,
    /// Authoritative monotonically advanced [`FencingToken`] authorizing durable settlement.
    pub active_fencing_token: FencingToken,
    /// Durable store settlement confirmation from `SettleStageOutcome`.
    pub settled_response: StageOutcomeSettledResponse,
    /// Verified move-only [`ClaimStageOutput`] observed or re-executed for this stage.
    pub output: ClaimStageOutput,
}

/// Move-only settled reconciliation outcome pairing the authoritative [`FencingToken`], data-only [`ObservedSettlementOutcome`], and durable store settlement confirmation (carrying any once-released single-use inputs inside `settled_response.released_unconsumed_inputs` on `NoEffectObserved`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SettledClaimRefusalReconciliation {
    /// Reconciled [`ExecutionStageIdempotencyKey`].
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Admitted [`ClaimStageOperation`].
    pub operation: ClaimStageOperation,
    /// Authoritative monotonically advanced [`FencingToken`] authorizing durable settlement.
    pub active_fencing_token: FencingToken,
    /// Data-only outside-service refusal observation carrying zero stored errors or error codes.
    pub observed_outcome: ObservedSettlementOutcome,
    /// Durable store settlement confirmation carrying any once-released unconsumed single-use inputs.
    pub settled_response: StageOutcomeSettledResponse,
}

/// Closed move-only (`!Clone`, `!Copy`) success arm returned directly from [`super::reconcile_claim_stage`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum ClaimStageReconcileOutcome {
    /// Record was already settled as `OutputProducts` in `idempotency-store-port`.
    AlreadySettled(Box<AlreadySettledClaimOutput>),
    /// Outside-service `ClaimStageOutput` was observed via `observe_settlement` and settled under `active_fencing_token`.
    ObservedOutput(Box<SettledClaimOutputReconciliation>),
    /// Outside-service data-only `ObservedSettlementOutcome` was observed via `observe_settlement` and settled under `active_fencing_token`.
    ObservedRefusal(Box<SettledClaimRefusalReconciliation>),
    /// Unrecorded effect was re-executed via key-only `IClaimStagePort::invoke` (`ResumeByKey`) and settled under `active_fencing_token`.
    ReexecutedOutput(Box<SettledClaimOutputReconciliation>),
}
