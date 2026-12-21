//! Discrete success-arm flavor records and move-only [`LifecycleReconcileSuccessReturn`] for [`super`].

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, FencingToken};
use idempotency_store_port::declaration::ObservedSettlementOutcomeRecord;
use idempotency_store_port::error::RecoveredSingleUseInputs;

use crate::declaration::LifecycleFamilyOutput;

use super::interface::LifecycleUnresolvableReason;

/// Success record returned when `stage_key` is already durably settled in `idempotency-store-port` with `OutputProducts`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconciledSettledReplay {
    /// Reconciled non-`SagaRun` stage execution key.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Authoritative [`FencingToken`] under which the stage settled.
    pub settled_fencing_token: FencingToken,
    /// Durable settlement Unix timestamp in milliseconds.
    pub settled_at_unix_millis: u64,
    /// Durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
    /// Restored validated [`LifecycleFamilyOutput`] decoded from settled slot `0`.
    pub output: LifecycleFamilyOutput,
}

/// Success record returned when read-only host inspection proved the mutation settled and reconciliation committed `OutputProducts`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconciledHostObservation {
    /// Reconciled non-`SagaRun` stage execution key.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Lapsed [`FencingToken`] superseded by lease reclamation.
    pub previous_lapsed_token: FencingToken,
    /// Monotonically advanced [`FencingToken`] under which `OutputProducts` settled.
    pub settled_fencing_token: FencingToken,
    /// Durable settlement Unix timestamp in milliseconds.
    pub settled_at_unix_millis: u64,
    /// Durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
    /// Re-encoded validated [`LifecycleFamilyOutput`] committed into durable settlement slot `0`.
    pub output: LifecycleFamilyOutput,
}

/// Move-only success record returned when host inspection observed a definitive non-effect conflict and committed data-only `ObservedServiceSettlement`.
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ReconciledConflictSettlement {
    /// Reconciled non-`SagaRun` stage execution key.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Lapsed [`FencingToken`] superseded by lease reclamation.
    pub previous_lapsed_token: FencingToken,
    /// Monotonically advanced [`FencingToken`] under which `ObservedServiceSettlement` settled.
    pub settled_fencing_token: FencingToken,
    /// Narrowed strictly data-only [`ObservedSettlementOutcomeRecord`] carrying the `13`-byte observation fact.
    pub observed_outcome: ObservedSettlementOutcomeRecord,
    /// Durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
    /// Move-only unconsumed single-use inputs released once on `NoEffectObserved` (empty on all other conflict facts).
    pub released_unconsumed_inputs: RecoveredSingleUseInputs,
}

/// Success record returned when an unsettled mutation resumed through `ILifecyclePort::invoke` (`ResumeByKey`) and settled durably.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconciledPortExecution {
    /// Reconciled non-`SagaRun` stage execution key.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Lapsed [`FencingToken`] originally observed on the lapsed record.
    pub previous_lapsed_token: FencingToken,
    /// Authoritative [`FencingToken`] under which durable `OutputProducts` settlement completed.
    pub settled_fencing_token: FencingToken,
    /// Durable settlement Unix timestamp in milliseconds.
    pub settled_at_unix_millis: u64,
    /// Durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
    /// Validated [`LifecycleFamilyOutput`] confirmed in durable settlement slot `0`.
    pub output: LifecycleFamilyOutput,
}

/// Escalation notice returned without fabricating settlement when host state is unresolvable or inspection is unsupported without crash repetition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconcileEscalationNotice {
    /// Reconciled non-`SagaRun` stage execution key left unsettled for operator escalation.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Lapsed [`FencingToken`] observed on the unsettled store record.
    pub lapsed_fencing_token: FencingToken,
    /// Expired lease deadline in Unix milliseconds observed on the lapsed record.
    pub lease_expires_at_unix_millis: u64,
    /// Closed reason requiring operator escalation.
    pub reason: LifecycleUnresolvableReason,
}

/// Move-only closed reconciliation success outcome nested inside the `Ok` arm of [`super::LifecycleReconcileReturn`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum LifecycleReconcileSuccessReturn {
    /// Stage was already durably settled in `idempotency-store-port`.
    AlreadySettled(Box<ReconciledSettledReplay>),
    /// Host inspection proved the mutation settled and reconciliation committed `OutputProducts`.
    SettledFromHost(Box<ReconciledHostObservation>),
    /// Host inspection observed a definitive non-effect conflict and committed `ObservedServiceSettlement`.
    ObservedConflict(Box<ReconciledConflictSettlement>),
    /// Unsettled mutation resumed through `ILifecyclePort::invoke` (`ResumeByKey`) and settled durably.
    Resumed(Box<ReconciledPortExecution>),
    /// Unresolvable host state or unsupported inspection without crash repetition awaiting operator escalation.
    EscalationRequired(Box<ReconcileEscalationNotice>),
}
