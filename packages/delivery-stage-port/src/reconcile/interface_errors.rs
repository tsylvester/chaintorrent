//! Concrete-independent, move-only, thread-safe reconciliation error [`DeliveryStageReconcileError`] for [`super`].

use boundary_wrappers::idempotency_primitives::{ExecutionIdempotencyScopeKind, FencingToken};
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::error::IdempotencyStoreError;

use crate::declaration::{
    DeliveryStageFinalityMode, DeliveryStageIdentifier, DeliveryStageOperationKind,
};
use crate::error::DeliveryStageError;

use super::interface_identifiers::DeliveryStageReconcilePortDefect;

/// Concrete-independent, move-only, thread-safe error returned by [`super::reconcile_delivery_stage`] (`XA-03`, `CD-01` to `CD-06`).
///
/// Boxing callee errors keeps [`super::DeliveryStageReconcileReturn`] compact while preserving
/// downcastable opaque member sources and secret-free `Display`/`Debug` diagnostics.
#[derive(PartialEq, Eq)]
pub enum DeliveryStageReconcileError {
    /// Requested delivery stage member identifier is absent from `DeliveryStageReconcileDeps::delivery_members`.
    UnselectedDeliveryMember {
        /// Unselected delivery stage member identifier.
        identifier: DeliveryStageIdentifier,
    },
    /// Caller clock start timestamp `call_started_at_unix_millis` is below `MIN_ISSUED_AT_UNIX_MILLIS`.
    ZeroReconcileStartTimestamp,
    /// Supplied `DeliveryStageOutputForms` failed internal form, verifier, release, or handover-slot consistency checks.
    AdmittedOutputFormsInconsistent,
    /// Plan disabled `enforces_delivery_only_ownership_guard` on an ownership-mutating delivery form.
    DeliveryOnlyOwnershipGuardMissing {
        /// Ownership-mutating delivery operation kind whose guard was missing.
        operation_kind: DeliveryStageOperationKind,
    },
    /// Stage idempotency key execution scope is disallowed for the declared finality declaration.
    ExecutionScopeDisallowed {
        /// Admitted delivery operation kind.
        operation_kind: DeliveryStageOperationKind,
        /// Declared static finality mode.
        finality_mode: DeliveryStageFinalityMode,
        /// Declared primary execution scope kind.
        declared_scope: ExecutionIdempotencyScopeKind,
        /// Actual execution scope kind carried by `payload.idempotency_key`.
        actual_scope: ExecutionIdempotencyScopeKind,
    },
    /// Expected settlement outcome form disagrees with `OutputProducts` or single-use claim-once custody rules.
    ExpectedOutcomeFormInvalid {
        /// Admitted delivery operation kind.
        operation_kind: DeliveryStageOperationKind,
    },
    /// Holder's `IdempotencyStorePlanParams` omits a store operation required for reconciliation.
    StorePlanMissingRequiredOperation {
        /// Lowest ascending required `IdempotencyStoreOperationKind` missing from `plan_params`.
        operation_kind: IdempotencyStoreOperationKind,
    },
    /// Durable `idempotency-store-port` invocation returned an unabsorbed error.
    IdempotencyStore {
        /// Store operation kind (`ResumeStageByKey`, `RenewStageLease`, or `SettleStageOutcome`) that failed.
        operation_kind: IdempotencyStoreOperationKind,
        /// Preserved uniquely owned `IdempotencyStoreError` retaining disposition, refusal detail, and opaque member source.
        source: Box<IdempotencyStoreError>,
    },
    /// Read-only `IDeliveryStagePort::inspect_settlement` call failed after reclaiming a lapsed lease.
    DeliveryStageInspection {
        /// Admitted delivery operation kind under inspection.
        operation_kind: DeliveryStageOperationKind,
        /// Reclaimed authoritative [`FencingToken`] active during inspection.
        active_fencing_token: FencingToken,
        /// Preserved uniquely owned `DeliveryStageError` retaining disposition, capability, recovery action, and opaque member source.
        source: Box<DeliveryStageError>,
    },
    /// Key-only `IDeliveryStagePort::invoke(ResumeByKey)` rerun failed with a retryable pre-effect error.
    DeliveryStageRerun {
        /// Admitted delivery operation kind under key-only rerun.
        operation_kind: DeliveryStageOperationKind,
        /// Reclaimed authoritative [`FencingToken`] active during rerun.
        active_fencing_token: FencingToken,
        /// Preserved uniquely owned `DeliveryStageError` retaining disposition, capability, recovery action, and opaque member source.
        source: Box<DeliveryStageError>,
    },
    /// Delivery port snapshot or rerun output violated fail-closed reconciliation conformance checks.
    NonConformantPortOutput {
        /// Closed port-conformance defect classification.
        defect: DeliveryStageReconcilePortDefect,
        /// Reclaimed authoritative [`FencingToken`] active when the defect was detected.
        active_fencing_token: FencingToken,
    },
}
