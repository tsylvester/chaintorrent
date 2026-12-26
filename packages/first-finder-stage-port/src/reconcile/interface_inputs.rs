//! Collaborator dependencies, validated static reconciliation parameters, batch and targeted-key descriptors, and per-run payload surface for [`super`].

use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, InputFingerprint, StageIdempotencyKey,
};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
use idempotency_store_port::declaration::{IdempotencyOutcomeRecordForm, SingleUseCustodySlotForm};
use idempotency_store_port::port::LapsedRecordFilter;

use crate::acceptance::{
    FirstFinderStageCollaboratorSet, FirstFinderStageFinalityWiring,
    FirstFinderStageInputFormBundle,
};
use crate::declaration::{
    FirstFinderCheckpointKind, FirstFinderStageIdentifier, FirstFinderStageMemberDeclaration,
    FirstFinderStagePlanParameters,
};

use super::interface::{FirstFinderStageReconcileMemberMap, SharedFirstFinderStagePort};
use super::interface_errors::FirstFinderStageReconcileValidationError;
use super::interface_identifiers::FirstFinderDurablePhaseAction;

/// Constructed First Finder stage member paired with its static [`FirstFinderStageMemberDeclaration`] (`XA-03`).
#[derive(Clone)]
pub struct FirstFinderStageReconcileMember {
    /// Selected member's static capability, slot-form, and finality declaration.
    pub declaration: FirstFinderStageMemberDeclaration,
    /// Shared dynamically dispatchable [`crate::port::IFirstFinderStagePort`] handle.
    pub port: SharedFirstFinderStagePort,
}

/// Collaborator dependency handles injected into `reconcile_first_finder_stage`, holding strictly the stage member map and idempotency store dependencies called by reconciliation (`XA-03`).
#[derive(Clone, Debug)]
pub struct FirstFinderStageReconcileDeps {
    /// Deterministic ordered map of constructed [`FirstFinderStageReconcileMember`] entries keyed by [`FirstFinderStageIdentifier`].
    pub stage_members: FirstFinderStageReconcileMemberMap,
    /// Injected durable idempotency-store collaborator map passed to `call_idempotency_store`.
    pub idempotency_store: IdempotencyStoreCallDeps,
}

/// Boundary constructor parameters for [`FirstFinderStageReconcileParams::try_new`] (`XA-03`, `FF-03` to `FF-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstFinderStageReconcileParamsConstructorParams {
    /// Selected First Finder stage family member identifier.
    pub stage_member: FirstFinderStageIdentifier,
    /// Admitted stage plan parameters verified during pre-reconciliation composition admission.
    pub stage_plan_parameters: FirstFinderStagePlanParameters,
    /// Validated durable bootstrap phase and lifecycle action pair.
    pub phase_action: FirstFinderDurablePhaseAction,
    /// Bundle of all four validated First Finder stage input slot descriptors.
    pub input_forms: FirstFinderStageInputFormBundle,
    /// Wired inner family collaborator selection set verified against the member declaration.
    pub collaborators: FirstFinderStageCollaboratorSet,
    /// Pre-fold saga finality and recovery wiring assertions.
    pub finality_wiring: FirstFinderStageFinalityWiring,
    /// Holder-scoped least-authority idempotency-store call parameters (must admit `StageLeasesAndOutcomes` and `ResumeStageByKey`).
    pub store_call_params: IdempotencyStoreCallParams,
    /// Expected data-only settlement outcome record form descriptor passed on `ResumeStageByKey`.
    pub expected_outcome_form: IdempotencyOutcomeRecordForm,
    /// Maximum lapsed records scanned per `ScanBatch` pass (`1..=MAX_SCAN_BATCH_RECORDS`).
    pub max_records_per_pass: u16,
}

/// Two-arm boundary constructor return alias for [`FirstFinderStageReconcileParams::try_new`].
pub type FirstFinderStageReconcileParamsReturn =
    Result<FirstFinderStageReconcileParams, FirstFinderStageReconcileValidationError>;

/// Validated static reconciliation parameters enforcing `StageLeasesAndOutcomes` table authority, `ResumeStageByKey` operation authority, and bounded `max_records_per_pass` (`XA-03`, `FF-03` to `FF-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstFinderStageReconcileParams {
    pub(super) stage_member: FirstFinderStageIdentifier,
    pub(super) stage_plan_parameters: FirstFinderStagePlanParameters,
    pub(super) phase_action: FirstFinderDurablePhaseAction,
    pub(super) input_forms: FirstFinderStageInputFormBundle,
    pub(super) collaborators: FirstFinderStageCollaboratorSet,
    pub(super) finality_wiring: FirstFinderStageFinalityWiring,
    pub(super) store_call_params: IdempotencyStoreCallParams,
    pub(super) expected_outcome_form: IdempotencyOutcomeRecordForm,
    pub(super) max_records_per_pass: u16,
}

/// Cursor-paginated closed-descriptor batch scan target for `ScanBatch` reconciliation passes (`XA-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstFinderReconcileScanBatchTarget {
    /// Optional exclusive lower-bound narrowed execution key pagination cursor (making `SagaRun` cursors unrepresentable).
    pub resume_after_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional closed-descriptor [`LapsedRecordFilter`] scoping lapsed-lease queries without text predicates.
    pub filter: Option<LapsedRecordFilter>,
    /// Optional last observed [`FirstFinderCheckpointKind`] forwarded on key-only stage resume.
    pub last_observed_checkpoint: Option<FirstFinderCheckpointKind>,
}

/// Boundary constructor parameters for [`FirstFinderReconcileTargetKey::try_new`] (`XA-03`, `FF-04`, `FF-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstFinderReconcileTargetKeyConstructorParams {
    /// Narrowed non-`SagaRun` execution idempotency key to reclaim and reconcile.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Optional expected secret-safe composite [`InputFingerprint`] verified during `ResumeStageByKey`.
    pub expected_input_fingerprint: Option<InputFingerprint>,
    /// Optional last observed [`FirstFinderCheckpointKind`] forwarded on key-only stage resume.
    pub last_observed_checkpoint: Option<FirstFinderCheckpointKind>,
    /// Ordered `0..slot_count` positional custody slot descriptors (`0..=MAX_SINGLE_USE_CUSTODY_SLOTS`) validated for durable custody eligibility.
    pub custodied_input_slots: Vec<SingleUseCustodySlotForm>,
}

/// Two-arm boundary constructor return alias for [`FirstFinderReconcileTargetKey::try_new`].
pub type FirstFinderReconcileTargetKeyReturn =
    Result<FirstFinderReconcileTargetKey, FirstFinderStageReconcileValidationError>;

/// Validated targeted single-key reconciliation descriptor enforcing bounded custody-eligible input slot forms ahead of store dispatch (`XA-03`, `FF-04`, `FF-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstFinderReconcileTargetKey {
    pub(super) stage_key: ExecutionStageIdempotencyKey,
    pub(super) expected_input_fingerprint: Option<InputFingerprint>,
    pub(super) last_observed_checkpoint: Option<FirstFinderCheckpointKind>,
    pub(super) custodied_input_slots: Vec<SingleUseCustodySlotForm>,
}

/// Closed target sum selecting bounded `ListLapsedRecords` batch scanning or targeted single-key recovery (`XA-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirstFinderReconcileTarget {
    /// Bounded cursor-paginated `ListLapsedRecords` scan over `StageLeasesAndOutcomes`.
    ScanBatch(Box<FirstFinderReconcileScanBatchTarget>),
    /// Targeted single-key `ResumeStageByKey` recovery without requiring `ListLapsedRecords` authority.
    TargetKey(Box<FirstFinderReconcileTargetKey>),
}

/// Boundary constructor parameters for [`FirstFinderStageReconcilePayload::try_new`] (`XA-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstFinderStageReconcilePayloadConstructorParams {
    /// Enclosing saga-run or reconciliation [`StageIdempotencyKey`] for the store call execution context.
    pub run_key: StageIdempotencyKey,
    /// Caller `clock-port`-issued start timestamp in Unix milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub call_started_at_unix_millis: u64,
    /// Closed batch-scan or targeted-key reconciliation target.
    pub target: FirstFinderReconcileTarget,
}

/// Validated constructor parameters for infallible [`FirstFinderStageReconcilePayload::from_nonzero_start`] (`XA-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstFinderStageReconcileNonZeroPayloadParams {
    /// Enclosing saga-run or reconciliation [`StageIdempotencyKey`] for the store call execution context.
    pub run_key: StageIdempotencyKey,
    /// Caller `clock-port`-issued nonzero start timestamp in Unix milliseconds.
    pub call_started_at_unix_millis: NonZeroU64,
    /// Closed batch-scan or targeted-key reconciliation target.
    pub target: FirstFinderReconcileTarget,
}

/// Two-arm boundary constructor return alias for [`FirstFinderStageReconcilePayload::try_new`].
pub type FirstFinderStageReconcilePayloadReturn =
    Result<FirstFinderStageReconcilePayload, FirstFinderStageReconcileValidationError>;

/// Validated per-run reconciliation payload carrying the enclosing run key, caller `clock-port` start timestamp, and target (`XA-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstFinderStageReconcilePayload {
    pub(super) run_key: StageIdempotencyKey,
    pub(super) call_started_at_unix_millis: u64,
    pub(super) target: FirstFinderReconcileTarget,
}
