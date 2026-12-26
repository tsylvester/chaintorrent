//! Four-slot reconciliation collaborators, plan parameters, payload, named return/future/function aliases, and public re-exports for [`super`].

use std::collections::BTreeMap;
use std::fmt::{Debug, Formatter};
use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, InputFingerprint};
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
};
use idempotency_store_port::declaration::{IdempotencyOutcomeRecordForm, SingleUseCustodySlotForm};
use protocol_products::deployment_identity::{
    DeploymentId, EntitlementId, IntervalIndex, ParameterSetDigest,
};

use crate::acceptance::DeliveryStageOutputForms;
use crate::declaration::DeliveryStageIdentifier;
use crate::port::IDeliveryStagePort;

pub use super::interface_errors::DeliveryStageReconcileError;
pub use super::interface_identifiers::{
    DeliveryStageEscalationReason, DeliveryStageEscalationReasonAdmissionReturn,
    DeliveryStageReconcileDomain, DeliveryStageReconcileDomainAdmissionReturn,
    DeliveryStageReconcileErrorKind, DeliveryStageReconcileErrorKindAdmissionReturn,
    DeliveryStageReconcileIdentifierError, DeliveryStageReconcileOutcomeKind,
    DeliveryStageReconcileOutcomeKindAdmissionReturn, DeliveryStageReconcilePortDefect,
    DeliveryStageReconcilePortDefectAdmissionReturn,
};
pub use super::interface_outcomes::{
    DeliveryStageReconcileEscalation, DeliveryStageReconcileOutcome, ReconciledAbsentRecord,
    ReconciledExternalSettlement, ReconciledLiveLease, ReconciledObservedRefusalReplay,
    ReconciledObservedRefusalSettlement, ReconciledPendingSettlement, ReconciledRerunSettlement,
    ReconciledSettledReplay,
};

/// Direct two-arm return alias for [`super::reconcile_delivery_stage`].
pub type DeliveryStageReconcileReturn =
    Result<DeliveryStageReconcileOutcome, DeliveryStageReconcileError>;

/// Heap-allocated sendable future returned by [`super::reconcile_delivery_stage`].
pub type DeliveryStageReconcileFuture<'a> =
    Pin<Box<dyn Future<Output = DeliveryStageReconcileReturn> + Send + 'a>>;

/// Standalone four-slot reconciliation function-pointer signature implemented by [`super::reconcile_delivery_stage`].
pub type DeliveryStageReconcileFn = for<'a> fn(
    &'a DeliveryStageReconcileDeps,
    DeliveryStageReconcileParams,
    DeliveryStageReconcilePayload,
) -> DeliveryStageReconcileFuture<'a>;

/// Collaborator bundle for [`super::reconcile_delivery_stage`] holding uniquely owned [`IDeliveryStagePort`] members and [`IdempotencyStoreCallDeps`] (`XA-03`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v3, BRANCH-RECONCILE-DEPS-DEBUG-KEYS-ONLY
/// // Contract: DeliveryStageReconcileDeps formats solely sorted DeliveryStageIdentifier::name keys alongside IdempotencyStoreCallDeps metadata without exposing concrete port internals.
/// // Arrange: a non-Debug IDeliveryStagePort implementer holding a private sentinel string inserted under SettlementDelivery inside DeliveryStageReconcileDeps.
/// // Act: format DeliveryStageReconcileDeps via std::fmt::Debug.
/// // Assert: output contains "DeliveryStageReconcileDeps" and "settlement_delivery" and omits the private sentinel string.
/// use std::collections::BTreeMap;
///
/// use delivery_stage_port::declaration::DeliveryStageIdentifier;
/// use delivery_stage_port::error::{DeliveryStageError, LiveLeaseConflictErrorParams};
/// use delivery_stage_port::port::{
///     DeliveryStagePortFuture, DeliveryStagePortParams, DeliveryStagePortPayload,
///     DeliveryStageSettlementQuery, DeliveryStageSettlementQueryFuture, IDeliveryStagePort,
/// };
/// use delivery_stage_port::reconcile::DeliveryStageReconcileDeps;
/// use idempotency_store_port::call::IdempotencyStoreCallDeps;
///
/// struct OpaqueDeliveryPort {
///     private_sentinel: &'static str,
/// }
///
/// impl IDeliveryStagePort for OpaqueDeliveryPort {
///     fn invoke<'a>(
///         &'a self,
///         params: DeliveryStagePortParams,
///         _payload: DeliveryStagePortPayload,
///     ) -> DeliveryStagePortFuture<'a> {
///         let _ = self.private_sentinel;
///         Box::pin(std::future::ready(Err(
///             DeliveryStageError::from_live_lease_conflict(LiveLeaseConflictErrorParams {
///                 operation_kind: params.selected_form.operation_kind(),
///                 unconsumed_inputs: None,
///             }),
///         )))
///     }
///
///     fn inspect_settlement<'a>(
///         &'a self,
///         _params: DeliveryStagePortParams,
///         payload: DeliveryStageSettlementQuery,
///     ) -> DeliveryStageSettlementQueryFuture<'a> {
///         let _ = self.private_sentinel;
///         Box::pin(std::future::ready(Err(
///             DeliveryStageError::from_live_lease_conflict(LiveLeaseConflictErrorParams {
///                 operation_kind: payload.operation_kind,
///                 unconsumed_inputs: None,
///             }),
///         )))
///     }
/// }
///
/// // Arrange
/// let mut delivery_members: BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>> =
///     BTreeMap::new();
/// delivery_members.insert(
///     DeliveryStageIdentifier::SettlementDelivery,
///     Box::new(OpaqueDeliveryPort {
///         private_sentinel: "DELIVERY_PORT_SECRET_SENTINEL_9A4C",
///     }),
/// );
/// let deps = DeliveryStageReconcileDeps {
///     delivery_members,
///     idempotency_store: IdempotencyStoreCallDeps {
///         members: BTreeMap::new(),
///     },
/// };
///
/// // Act
/// let rendered = format!("{deps:?}");
///
/// // Assert
/// assert!(rendered.contains("DeliveryStageReconcileDeps"));
/// assert!(rendered.contains("settlement_delivery"));
/// assert!(!rendered.contains("DELIVERY_PORT_SECRET_SENTINEL_9A4C"));
/// ```
pub struct DeliveryStageReconcileDeps {
    /// Deterministic ordered map of uniquely owned [`IDeliveryStagePort`] members keyed by [`DeliveryStageIdentifier`].
    pub delivery_members: BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>>,
    /// Collaborator map routing all store reads, renewals, and settlements through `call_idempotency_store`.
    pub idempotency_store: IdempotencyStoreCallDeps,
}

impl Debug for DeliveryStageReconcileDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let delivery_member_names: Vec<&'static str> =
            self.delivery_members.keys().map(|id| id.name()).collect();
        f.debug_struct("DeliveryStageReconcileDeps")
            .field("delivery_members", &delivery_member_names)
            .field("idempotency_store", &self.idempotency_store)
            .finish()
    }
}

/// Fixed-plan parameters governing [`super::reconcile_delivery_stage`] derived from fold-admitted output forms and store plan parameters (`XA-03`, `CD-01` to `CD-06`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryStageReconcileParams {
    /// Fold-admitted stage declaration projection from [`crate::acceptance`].
    pub admitted_output_forms: DeliveryStageOutputForms,
    /// Plan-admitted `LC-11` delivery-only ownership transition guard propagated onto `DeliveryStagePortParams`.
    pub enforces_delivery_only_ownership_guard: bool,
    /// Selected `IdempotencyStoreIdentifier` and holder-scoped `IdempotencyStorePlanParams`.
    pub store_call_params: IdempotencyStoreCallParams,
    /// Plan policy governing whether an `Absent` external observation may initiate key-only `ResumeByKey` re-execution.
    pub admit_crash_repetition_rerun: bool,
}

/// Per-record reconciliation payload handed to [`super::reconcile_delivery_stage`] (`XA-03`, `CD-01` to `CD-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryStageReconcilePayload {
    /// Enclosing run key and `clock-port`-issued `call_started_at_unix_millis`.
    pub execution_context: IdempotencyCallExecutionContext,
    /// Narrowed non-`SagaRun` stage, inner-call, finalizer, or compensation idempotency key.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Optional `64`-byte `KMAC256` [`InputFingerprint`] verified on `ResumeStageByKey`.
    pub expected_fingerprint: Option<InputFingerprint>,
    /// Positional `0..slot_count` declared single-use input custody-slot forms passed to `ResumeStageByKey`.
    pub custodied_input_slots: Vec<SingleUseCustodySlotForm>,
    /// Declared `OutputProducts` settlement outcome record schema governing replay and settlement commits.
    pub expected_outcome_form: IdempotencyOutcomeRecordForm,
    /// Target [`DeploymentId`] assembling settlement inspection and key-only resume requests.
    pub deployment_id: DeploymentId,
    /// Optional target [`EntitlementId`] when scoped to an entitlement.
    pub entitlement_id: Option<EntitlementId>,
    /// Optional target [`IntervalIndex`] when scoped to a delivery interval.
    pub target_interval: Option<IntervalIndex>,
    /// Optional target [`ParameterSetDigest`] when scoped to a parameter set.
    pub parameter_set_digest: Option<ParameterSetDigest>,
}
