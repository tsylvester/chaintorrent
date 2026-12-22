//! Public collaborator aliases, closed reconciliation identifiers, validated parameters/targets/payloads, outcome/report objects, and validation/source errors for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use idempotency_store_port::port::{LapsedRecordsListedResponse, StageResumedOrReplayResponse};

use crate::declaration::FirstFinderStageIdentifier;
use crate::error::FirstFinderStageError;
use crate::port::IFirstFinderStagePort;

pub use super::interface_errors::{
    FirstFinderStageReconcileSourceError, FirstFinderStageReconcileValidationError,
};
pub use super::interface_identifiers::{
    FirstFinderDurableBootstrapPhase, FirstFinderDurableBootstrapPhaseAdmissionReturn,
    FirstFinderDurableCompensablePhase, FirstFinderDurableCompensablePhaseAdmissionReturn,
    FirstFinderDurablePhaseAction, FirstFinderDurablePhaseActionConstructorParams,
    FirstFinderDurablePhaseActionReturn, FirstFinderReconcileEscalationReason,
    FirstFinderReconcileEscalationReasonAdmissionReturn, FirstFinderReconcileOutcomeKind,
    FirstFinderReconcileOutcomeKindAdmissionReturn, FirstFinderReconcileTargetKind,
    FirstFinderReconcileTargetKindAdmissionReturn, FirstFinderStageReconcileDomain,
    FirstFinderStageReconcileDomainAdmissionReturn,
};
pub use super::interface_inputs::{
    FirstFinderReconcileScanBatchTarget, FirstFinderReconcileTarget, FirstFinderReconcileTargetKey,
    FirstFinderReconcileTargetKeyConstructorParams, FirstFinderReconcileTargetKeyReturn,
    FirstFinderStageReconcileDeps, FirstFinderStageReconcileMember,
    FirstFinderStageReconcileNonZeroPayloadParams, FirstFinderStageReconcileParams,
    FirstFinderStageReconcileParamsConstructorParams, FirstFinderStageReconcileParamsReturn,
    FirstFinderStageReconcilePayload, FirstFinderStageReconcilePayloadConstructorParams,
    FirstFinderStageReconcilePayloadReturn,
};
pub use super::interface_outcomes::{
    FirstFinderReconcileEscalationCause, FirstFinderReconcileRecordOutcome,
    FirstFinderReconciledRecord, FirstFinderSettledFailureSummary,
    FirstFinderSettledOutputsSummary, FirstFinderStageReconcileReport,
    FirstFinderUnresolvableRecord, FirstFinderUnresolvableSummary,
};

/// Shared dynamically dispatchable [`IFirstFinderStagePort`] handle stored inside [`FirstFinderStageReconcileMember`].
pub type SharedFirstFinderStagePort = Arc<dyn IFirstFinderStagePort>;

/// Deterministic ordered member map keying constructed [`FirstFinderStageReconcileMember`] entries by [`FirstFinderStageIdentifier`].
pub type FirstFinderStageReconcileMemberMap =
    BTreeMap<FirstFinderStageIdentifier, FirstFinderStageReconcileMember>;

/// Direct two-arm reconciliation return yielding [`FirstFinderStageReconcileReport`] or concrete-independent [`FirstFinderStageError`] with zero per-function return wrapper.
pub type FirstFinderStageReconcileReturn =
    Result<FirstFinderStageReconcileReport, FirstFinderStageError>;

/// Heap-allocated sendable future returned by `reconcile_first_finder_stage`.
pub type FirstFinderStageReconcileFuture<'a> =
    Pin<Box<dyn Future<Output = FirstFinderStageReconcileReturn> + Send + 'a>>;

/// Standalone four-slot reconciliation function-pointer signature implemented by `reconcile_first_finder_stage`.
pub type ReconcileFirstFinderStageFn = for<'a> fn(
    &'a FirstFinderStageReconcileDeps,
    FirstFinderStageReconcileParams,
    FirstFinderStageReconcilePayload,
) -> FirstFinderStageReconcileFuture<'a>;

pub(super) struct SingleKeyReconcileOutcome {
    pub(super) record_outcome: FirstFinderReconcileRecordOutcome,
    pub(super) granted_at_unix_millis: Option<u64>,
}

pub(super) enum ScanOutputClassification {
    Listed(Box<LapsedRecordsListedResponse>),
    Failed(FirstFinderStageError),
}

pub(super) enum ResumeOutputClassification {
    Resumed(Box<StageResumedOrReplayResponse>),
    Unresolvable(FirstFinderReconcileRecordOutcome),
}
