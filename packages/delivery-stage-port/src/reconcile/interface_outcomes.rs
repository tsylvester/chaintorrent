//! Structured reconciliation outcome records and move-only [`DeliveryStageReconcileOutcome`] for [`super`].

use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, ObservedServiceSettlement,
};
use boundary_wrappers::secret_wrapper::KeyedDigest;
use idempotency_store_port::declaration::ObservedSettlementOutcomeRecord;
use idempotency_store_port::port::{SettledStageReplay, StageOutcomeSettledResponse};
use protocol_products::deployment_identity::{IntervalIndex, SettlementTierIdentifier};

use crate::declaration::DeliveryStageOperationKind;

use super::interface_identifiers::DeliveryStageEscalationReason;

/// Short-circuit replay of an already-settled `OutputProducts` record returned by durable store custody (`XA-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconciledSettledReplay {
    /// Stage idempotency key already settled in durable store custody.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Admitted delivery operation kind.
    pub operation_kind: DeliveryStageOperationKind,
    /// Settled `OutputProducts` replay record and per-slot claim availability statuses.
    pub settled_replay: SettledStageReplay,
}

/// Short-circuit replay of an already-settled strictly data-only `ObservedServiceSettlement` record (`XA-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconciledObservedRefusalReplay {
    /// Stage idempotency key already settled with an external refusal fact.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Admitted delivery operation kind.
    pub operation_kind: DeliveryStageOperationKind,
    /// Narrowed data-only observed outside-service settlement record.
    pub observed_outcome: ObservedSettlementOutcomeRecord,
}

/// Non-terminal outcome reporting that an active non-lapsed lease currently guards the stage key (`XA-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReconciledLiveLease {
    /// Stage idempotency key guarded by an active lease.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Admitted delivery operation kind.
    pub operation_kind: DeliveryStageOperationKind,
    /// Authoritative active [`FencingToken`] currently holding the lease.
    pub active_fencing_token: FencingToken,
    /// Active lease expiry deadline in Unix milliseconds.
    pub lease_expires_at_unix_millis: u64,
}

/// Terminal outcome reporting that the target stage key is absent from the holder's durable namespace (`XA-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReconciledAbsentRecord {
    /// Stage idempotency key confirmed absent from durable store custody.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Admitted delivery operation kind.
    pub operation_kind: DeliveryStageOperationKind,
}

/// Move-only outcome recording durable settlement committed from read-only external delivery observation (`XA-03`, `CD-01` to `CD-06`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ReconciledExternalSettlement {
    /// Stage idempotency key settled from external observation.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Admitted delivery operation kind.
    pub operation_kind: DeliveryStageOperationKind,
    /// Reclaimed authoritative [`FencingToken`] under which settlement committed.
    pub settled_fencing_token: FencingToken,
    /// Prior lapsed [`FencingToken`] superseded by reclamation.
    pub previous_lapsed_token: FencingToken,
    /// Observed settlement finality tier satisfying required finality depth.
    pub observed_tier: SettlementTierIdentifier,
    /// Observed settled interval index, when applicable.
    pub settled_interval: Option<IntervalIndex>,
    /// Secret-safe `64`-byte `KMAC256` [`KeyedDigest`] binding the observed settlement outcome.
    pub outcome_digest: KeyedDigest,
    /// Move-only durable settlement confirmation returned by `idempotency-store-port`.
    pub settled_response: StageOutcomeSettledResponse,
}

/// Move-only outcome recording durable settlement committed after a key-only `ResumeByKey` rerun (`XA-03`, `CD-01` to `CD-06`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ReconciledRerunSettlement {
    /// Stage idempotency key settled after key-only rerun.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Admitted delivery operation kind.
    pub operation_kind: DeliveryStageOperationKind,
    /// Reclaimed authoritative [`FencingToken`] under which settlement committed.
    pub settled_fencing_token: FencingToken,
    /// Prior lapsed [`FencingToken`] superseded by reclamation.
    pub previous_lapsed_token: FencingToken,
    /// Observed settlement finality tier reported by the rerun, if applicable.
    pub observed_tier: Option<SettlementTierIdentifier>,
    /// Move-only durable settlement confirmation returned by `idempotency-store-port`.
    pub settled_response: StageOutcomeSettledResponse,
}

/// Move-only outcome recording durable settlement of a strictly data-only external or no-effect refusal observation (`XA-03`, `CD-01` to `CD-06`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ReconciledObservedRefusalSettlement {
    /// Stage idempotency key settled with a data-only observed refusal fact.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Admitted delivery operation kind.
    pub operation_kind: DeliveryStageOperationKind,
    /// Reclaimed authoritative [`FencingToken`] under which settlement committed.
    pub settled_fencing_token: FencingToken,
    /// Prior lapsed [`FencingToken`] superseded by reclamation.
    pub previous_lapsed_token: FencingToken,
    /// Strictly data-only outside-service observation carrying zero stored errors or secrets.
    pub observation: ObservedServiceSettlement,
    /// Move-only durable settlement confirmation carrying any unconsumed single-use inputs released on `NoEffectObserved`.
    pub settled_response: StageOutcomeSettledResponse,
}

/// Non-terminal outcome reporting that external settlement remains pending and the reclaimed lease was renewed (`XA-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReconciledPendingSettlement {
    /// Stage idempotency key still awaiting required external settlement finality.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Admitted delivery operation kind.
    pub operation_kind: DeliveryStageOperationKind,
    /// Reclaimed authoritative [`FencingToken`] whose lease was renewed.
    pub active_fencing_token: FencingToken,
    /// Prior lapsed [`FencingToken`] superseded by reclamation.
    pub previous_lapsed_token: FencingToken,
    /// Tentatively observed settlement finality tier, if any.
    pub observed_tier: Option<SettlementTierIdentifier>,
    /// Nonzero Unix observation timestamp in milliseconds.
    pub observed_at_unix_millis: NonZeroU64,
    /// Extended lease expiry deadline in Unix milliseconds.
    pub lease_expires_at_unix_millis: u64,
}

/// Non-terminal operator escalation payload classifying an unresolvable lapsed-lease delivery record for `plan-orchestrator/completer` (`XA-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryStageReconcileEscalation {
    /// Stage idempotency key requiring operator escalation.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Admitted delivery operation kind.
    pub operation_kind: DeliveryStageOperationKind,
    /// Reclaimed authoritative [`FencingToken`] remaining fenced for escalation attribution.
    pub active_fencing_token: FencingToken,
    /// Prior lapsed [`FencingToken`] superseded by reclamation.
    pub previous_lapsed_token: FencingToken,
    /// Reclaimed lease expiry deadline in Unix milliseconds.
    pub lease_expires_at_unix_millis: u64,
    /// Persisted composite `KMAC256` [`InputFingerprint`] of the unresolvable stage record.
    pub input_fingerprint: InputFingerprint,
    /// Closed operator escalation reason carrying zero stored errors or secrets.
    pub reason: DeliveryStageEscalationReason,
    /// Observed external settlement finality tier when available.
    pub observed_tier: Option<SettlementTierIdentifier>,
}

/// Closed nine-arm move-only outcome union returned on success by [`super::reconcile_delivery_stage`] (`XA-03`, `CD-01` to `CD-06`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum DeliveryStageReconcileOutcome {
    /// Durable store already held a settled `OutputProducts` record.
    AlreadySettledOutputs(Box<ReconciledSettledReplay>),
    /// Durable store already held a settled data-only `ObservedServiceSettlement` record.
    AlreadySettledObservedRefusal(Box<ReconciledObservedRefusalReplay>),
    /// Another active caller currently holds an unexpired fencing lease.
    LiveLeaseHeld(Box<ReconciledLiveLease>),
    /// Target stage key does not exist in durable store custody.
    RecordAbsentInStore(ReconciledAbsentRecord),
    /// External read-only settlement observation was durably committed.
    SettledFromExternalObservation(Box<ReconciledExternalSettlement>),
    /// Key-only `ResumeByKey` rerun succeeded and was durably committed.
    SettledAfterRerun(Box<ReconciledRerunSettlement>),
    /// Definitive external or no-effect refusal observation was durably committed.
    SettledObservedRefusal(Box<ReconciledObservedRefusalSettlement>),
    /// External delivery submission remains pending confirmation and the reclaimed lease was renewed.
    StillPending(Box<ReconciledPendingSettlement>),
    /// Unresolvable lapsed-lease delivery record requires operator escalation.
    EscalationRequired(Box<DeliveryStageReconcileEscalation>),
}
