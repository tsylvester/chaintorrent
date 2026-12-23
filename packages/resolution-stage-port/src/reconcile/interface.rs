//! Public reconciliation constants, named collaborator/return/future/function-pointer aliases, four-slot input types, and outcome/error re-exports for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, InputFingerprint, SettlementOutcomeRecordVersion,
    StageIdempotencyKey,
};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
use idempotency_store_port::declaration::{IdempotencyOutcomeRecordForm, SingleUseCustodySlotForm};
use idempotency_store_port::port::LapsedRecordFilter;

use crate::declaration::{
    ResolutionStageIdentifier, ResolutionStageInputForm, ResolutionStageMemberDeclaration,
    ResolutionStagePlanParameters,
};
use crate::port::IResolutionStagePort;

pub use super::interface_errors::{
    ResolutionStageReconcileError, ResolutionStageUnresolvableCause,
};
pub use super::interface_outcomes::{
    ReconciledAlreadySettledFailure, ReconciledAlreadySettledOutput, ReconciledDeferredRetry,
    ReconciledLiveLeaseConflict, ReconciledObservedFailure, ReconciledSettledOutput,
    ReconciledUnresolvableRecord, ResolutionStageReconcileEntry, ResolutionStageReconcileOutcome,
    ResolutionStageReconcileOutcomeKind, ResolutionStageReconcileReport,
};

/// Inclusive minimum lapsed-record scan batch limit (`1_u16`), refusing zero-record no-op scans (`XA-03`).
pub const MIN_RECONCILE_SCAN_BATCH_LIMIT: u16 = 1_u16;

/// Nonzero leading encoding-version discriminant (`1_u8`) prepended ahead of `operation_kind.wire_code()` and deterministic fixed-width little-endian non-secret output encodings inside slot-`0` `PublicMultiUse` `SettledOutputSlot` records (`XA-03`).
pub const RESOLUTION_RECONCILE_OUTCOME_ENCODING_VERSION_V1: u8 = 1_u8;

/// Shared dynamically dispatchable [`IResolutionStagePort`] handle stored inside [`ResolutionStageReconcileMember`].
pub type SharedResolutionStagePort = Arc<dyn IResolutionStagePort>;

/// Deterministic ordered member map keying [`ResolutionStageReconcileMember`] entries by [`ResolutionStageIdentifier`].
pub type ResolutionStageReconcileMemberMap =
    BTreeMap<ResolutionStageIdentifier, ResolutionStageReconcileMember>;

/// Direct two-arm reconciliation return yielding [`ResolutionStageReconcileReport`] or pass-level [`ResolutionStageReconcileError`].
pub type ResolutionStageReconcileReturn =
    Result<ResolutionStageReconcileReport, ResolutionStageReconcileError>;

/// Heap-allocated sendable future returned by [`super::reconcile_resolution_stage`].
pub type ResolutionStageReconcileFuture<'a> =
    Pin<Box<dyn Future<Output = ResolutionStageReconcileReturn> + Send + 'a>>;

/// Standalone four-slot reconciliation function-pointer signature implemented by [`super::reconcile_resolution_stage`].
pub type ReconcileResolutionStageFn = for<'a> fn(
    &'a ResolutionStageReconcileDeps,
    ResolutionStageReconcileParams,
    ResolutionStageReconcilePayload,
) -> ResolutionStageReconcileFuture<'a>;

/// Registered resolution-stage member pairing its static [`ResolutionStageMemberDeclaration`] with its dynamically dispatchable [`SharedResolutionStagePort`] handle (`XA-03`, `PR-10`, `PR-11`, `LC-12`).
///
/// Formats `declaration` metadata alone via [`std::fmt::Debug`] without requiring `Debug` on `dyn IResolutionStagePort`.
///
/// # Examples
///
/// ```
/// // Covers: XA-03, BRANCH-RECONCILE-DEBUG-DISPLAY-SOURCE-AND-EQUALITY
/// // Contract: ResolutionStageReconcileMember formats declaration metadata alone via Debug without requiring Debug on dyn IResolutionStagePort or exposing private adapter state.
/// // Arrange: a non-Debug IResolutionStagePort implementer holding a private sentinel string and the canonical HedgedResolution member declaration.
/// // Act: wrap both in ResolutionStageReconcileMember and format via std::fmt::Debug.
/// // Assert: Debug text names ResolutionStageReconcileMember and HedgedResolution while omitting the private sentinel string.
/// use std::sync::Arc;
/// use resolution_stage_port::declaration::{
///     ResolutionStageIdentifier, ResolutionStageMemberDeclaration, ResolutionStagePayload,
///     ResolutionStagePortParams,
/// };
/// use resolution_stage_port::port::{IResolutionStagePort, ResolutionStageCallFuture};
/// use resolution_stage_port::reconcile::ResolutionStageReconcileMember;
///
/// struct OpaqueStagePort {
///     private_sentinel: &'static str,
/// }
///
/// impl IResolutionStagePort for OpaqueStagePort {
///     fn invoke<'a>(
///         &'a self,
///         _params: ResolutionStagePortParams,
///         _payload: ResolutionStagePayload,
///     ) -> ResolutionStageCallFuture<'a> {
///         let _ = self.private_sentinel;
///         unreachable!("not invoked during Debug formatting")
///     }
/// }
///
/// // Arrange
/// let member = ResolutionStageReconcileMember {
///     declaration: ResolutionStageMemberDeclaration::for_member(
///         ResolutionStageIdentifier::HedgedResolution,
///     ),
///     port: Arc::new(OpaqueStagePort {
///         private_sentinel: "STAGE_PRIVATE_SENTINEL_9A4C",
///     }),
/// };
///
/// // Act
/// let rendered = format!("{member:?}");
///
/// // Assert
/// assert!(rendered.contains("ResolutionStageReconcileMember"));
/// assert!(rendered.contains("HedgedResolution"));
/// assert!(!rendered.contains("STAGE_PRIVATE_SENTINEL_9A4C"));
/// ```
#[derive(Clone)]
pub struct ResolutionStageReconcileMember {
    /// Static concrete-independent `resolution-stage-port` member declaration checked ahead of dispatch.
    pub declaration: ResolutionStageMemberDeclaration,
    /// Shared dynamically dispatchable [`IResolutionStagePort`] handle.
    pub port: SharedResolutionStagePort,
}

/// Collaborator dependency registry for [`super::reconcile_resolution_stage`] holding solely the two collaborator maps invoked on reconciliation branches (`XA-03`).
#[derive(Clone, Debug)]
pub struct ResolutionStageReconcileDeps {
    /// Collaborator dependency map forwarded to [`idempotency_store_port::call::call_idempotency_store`].
    pub idempotency_store_deps: IdempotencyStoreCallDeps,
    /// Ordered registry of constructed resolution-stage members keyed by [`ResolutionStageIdentifier`].
    pub resolution_stage_members: ResolutionStageReconcileMemberMap,
}

/// Fixed reconciliation parameters binding the selected member, admitted `DefaultHedged` write-path plan, input form descriptor, holder-scoped store parameters, canonical slot-`0` `PublicMultiUse` outcome schema, additive outcome version, and bounded scan ceiling (`XA-03`, `PR-10`, `PR-11`, `LC-12`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolutionStageReconcileParams {
    /// Selected resolution-stage member identifier.
    pub member_id: ResolutionStageIdentifier,
    /// Validated stage plan parameters (must be `DefaultHedged` `EnqueueGrantRequestBatch` or `PrefetchSetMatch`).
    pub plan_parameters: ResolutionStagePlanParameters,
    /// Accepted input form descriptor checked via [`crate::acceptance::admit_resolution_stage_composition`].
    pub accepted_input_form: ResolutionStageInputForm,
    /// Holder-scoped least-authority `idempotency-store-port` call parameters.
    pub idempotency_store_params: IdempotencyStoreCallParams,
    /// Expected canonical single-slot (`slot_index == 0`, `PublicMultiUse`) `OutputProducts` outcome record form.
    pub expected_outcome_form: IdempotencyOutcomeRecordForm,
    /// Additive durable settlement outcome record version (`>= expected_outcome_form.minimum_record_version()`).
    pub outcome_record_version: SettlementOutcomeRecordVersion,
    /// Bounded lapsed-record scan ceiling (`MIN_RECONCILE_SCAN_BATCH_LIMIT..=MAX_SCAN_BATCH_RECORDS`).
    pub scan_batch_limit: u16,
}

/// Closed reconciliation target selector separating background `ListLapsedRecords` batch sweeps from targeted single-key retries (`XA-03`, `PR-10`, `PR-11`, `LC-12`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolutionStageReconcileTarget {
    /// Bounded cursor-paginated `ListLapsedRecords` sweep over `StageLeasesAndOutcomes` for `plan-orchestrator/completer`.
    ScanLapsedBatch {
        /// Optional exclusive lower-bound [`StageIdempotencyKey`] pagination cursor.
        resume_after_key: Option<StageIdempotencyKey>,
        /// Optional closed-descriptor [`LapsedRecordFilter`].
        filter: Option<LapsedRecordFilter>,
    },
    /// Direct single-key reclamation via `ResumeStageByKey` carrying expected positional single-use custody slot descriptors.
    SingleStageKey {
        /// Target narrowed non-`SagaRun` [`ExecutionStageIdempotencyKey`].
        stage_key: ExecutionStageIdempotencyKey,
        /// Optional expected composite [`InputFingerprint`] checked by the store.
        expected_fingerprint: Option<InputFingerprint>,
        /// Positional single-use custody slot descriptors (`0..slot_count`) validated against `params.accepted_input_form`.
        custodied_input_slots: Vec<SingleUseCustodySlotForm>,
    },
}

/// Per-pass reconciliation invocation payload pairing enclosing run key, `clock-port`-issued timestamp, and closed reconciliation target (`XA-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolutionStageReconcilePayload {
    /// Enclosing run's [`StageIdempotencyKey`] supplying `IdempotencyCallExecutionContext` and `tracing` span attribution.
    pub run_key: StageIdempotencyKey,
    /// Caller's `clock-port`-issued Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub reconciled_at_unix_millis: u64,
    /// Closed batch-sweep or single-key reconciliation target.
    pub target: ResolutionStageReconcileTarget,
}

pub(super) type PreDispatchValidationReturn =
    Result<super::validation::ValidatedPreDispatch, ResolutionStageReconcileError>;

pub(super) type EncodedSettledSlotReturn = Result<
    boundary_wrappers::idempotency_primitives::SettledOutputSlot,
    ResolutionStageUnresolvableCause,
>;

pub(super) type InternalUnitEncodeReturn = Result<(), ResolutionStageUnresolvableCause>;

pub(super) struct NarrowedScannedStageEntry {
    pub(super) stage_key: ExecutionStageIdempotencyKey,
    pub(super) summary: Box<idempotency_store_port::port::LapsedStageLeaseSummary>,
}

pub(super) type NarrowedScannedEntriesReturn =
    Result<Vec<NarrowedScannedStageEntry>, ResolutionStageReconcileError>;

pub(super) type ExpectedLapsedRecordsListedReturn = Result<
    Box<idempotency_store_port::port::LapsedRecordsListedResponse>,
    ResolutionStageReconcileError,
>;

pub(super) type ExpectedStageResumedOrReplayReturn = Result<
    Box<idempotency_store_port::port::StageResumedOrReplayResponse>,
    ResolutionStageUnresolvableCause,
>;

pub(super) type ExpectedStageOutcomeSettledReturn = Result<
    Box<idempotency_store_port::port::StageOutcomeSettledResponse>,
    ResolutionStageUnresolvableCause,
>;

#[cfg(test)]
pub(super) type TestTelemetryEventMap = BTreeMap<String, String>;

#[cfg(test)]
pub(super) type SharedTestTelemetry =
    Arc<std::sync::Mutex<super::test_telemetry::RecordedTelemetry>>;
