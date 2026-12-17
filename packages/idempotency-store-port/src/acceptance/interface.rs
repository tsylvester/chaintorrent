//! Four-slot family acceptance input objects, closed per-operation slot-descriptor schema, and direct two-arm return aliases for [`super`].

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, ObservedSettlementFactKind, SettlementOutcomeRecordVersion,
};
use protocol_products::credential_forms::IdentityScope;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    IdempotencyOutcomeRecordForm, IdempotencyRecordTableKind, IdempotencyStoreDeclaration,
    IdempotencyStoreInputForm, IdempotencyStoreOutputForm, IdempotencyStorePlanParams,
    InputFingerprintSlotForm, ServiceDeduplicationForm, SingleUseCustodySlotForm,
};

pub use super::interface_refusal::IdempotencyStoreCompositionRefusal;

pub(super) type InternalValidationReturn = Result<(), IdempotencyStoreCompositionRefusal>;

/// Empty dependency struct for [`super::accept_idempotency_store_forms`] holding zero collaborator handles or process-boundary authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdempotencyStoreAcceptanceDeps;

/// Fixed member declaration and holder least-authority plan parameters consumed by [`super::accept_idempotency_store_forms`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdempotencyStoreAcceptanceParams {
    /// Selected durable idempotency-store adapter capability and timing/slot bound declaration.
    pub declaration: IdempotencyStoreDeclaration,
    /// Holder-scoped least-authority namespace, timing policy, admitted tables, and admitted operations.
    pub plan_params: IdempotencyStorePlanParams,
}

/// Closed per-operation slot-descriptor schema checked by [`super::accept_idempotency_store_forms`] without reading payload bytes.
///
/// # Examples
///
/// ```
/// // Covers: XA-03, BRANCH-OPERATION-SLOTS-PROJECTIONS, BRANCH-CLOSED-SET-ORDER
/// // Contract: IdempotencyStoreOperationSlotForms projects operation_kind, target_table_kind, and to_input_form and orders deterministically by variant declaration order in BTreeSet.
/// // Arrange: one RenewStageLease slot form and one CheckpointSagaRun slot form.
/// // Act: project operation_kind, target_table_kind, and to_input_form, and collect both variants into a BTreeSet.
/// // Assert: RenewStageLease targets StageLeasesAndOutcomes, CheckpointSagaRun targets SagaRuns, and BTreeSet orders RenewStageLease ahead of CheckpointSagaRun.
/// use std::collections::BTreeSet;
/// use boundary_wrappers::idempotency_primitives::{
///     IdempotencyScopeKind, SettlementOutcomeRecordVersion,
/// };
/// use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
/// use idempotency_store_port::declaration::{
///     IdempotencyRecordTableKind, IdempotencyStoreInputForm, IdempotencyStoreOperationKind,
/// };
///
/// // Arrange
/// let renew = IdempotencyStoreOperationSlotForms::RenewStageLease {
///     scope_kind: IdempotencyScopeKind::StageExecution,
/// };
/// let checkpoint = IdempotencyStoreOperationSlotForms::CheckpointSagaRun {
///     scope_kind: IdempotencyScopeKind::SagaRun,
///     record_version: SettlementOutcomeRecordVersion::V1,
///     compensable_stage_count: 0,
/// };
///
/// // Act
/// let renew_pair = (renew.operation_kind(), renew.target_table_kind());
/// let checkpoint_input = checkpoint.to_input_form();
/// let ordered: Vec<IdempotencyStoreOperationKind> = BTreeSet::from([checkpoint, renew])
///     .into_iter()
///     .map(|slots| slots.operation_kind())
///     .collect();
///
/// // Assert
/// assert_eq!(
///     renew_pair,
///     (
///         IdempotencyStoreOperationKind::RenewStageLease,
///         IdempotencyRecordTableKind::StageLeasesAndOutcomes,
///     )
/// );
/// assert_eq!(
///     checkpoint_input,
///     IdempotencyStoreInputForm::CheckpointSagaRun {
///         scope_kind: IdempotencyScopeKind::SagaRun,
///         record_version: SettlementOutcomeRecordVersion::V1,
///         compensable_stage_count: 0,
///     }
/// );
/// assert_eq!(
///     ordered,
///     vec![
///         IdempotencyStoreOperationKind::RenewStageLease,
///         IdempotencyStoreOperationKind::CheckpointSagaRun,
///     ]
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdempotencyStoreOperationSlotForms {
    /// Stage lease acquisition or settled replay slot descriptors targeting [`IdempotencyRecordTableKind::StageLeasesAndOutcomes`].
    AcquireStageLease {
        /// Stage execution scope kind.
        scope_kind: IdempotencyScopeKind,
        /// Positional input fingerprint slot descriptors (`0..slot_count` where identical slot forms may repeat across positions).
        fingerprint_slots: Vec<InputFingerprintSlotForm>,
        /// Positional single-use input custody slot descriptors (`0..slot_count` where identical slot forms may repeat across positions).
        custody_slots: Vec<SingleUseCustodySlotForm>,
        /// Optional external-service deduplication form descriptor.
        deduplication_form: Option<ServiceDeduplicationForm>,
        /// Expected settlement outcome record form descriptor.
        expected_outcome_form: IdempotencyOutcomeRecordForm,
        /// Optional required credential-KEM identity scope across input and claim-once output custody slots.
        expected_issuance_scope: Option<IdentityScope>,
        /// Optional required Merkle artifact commitment scheme on `deduplication_form`.
        expected_artifact_commitment_scheme: Option<CommitmentSchemeId>,
        /// Optional required explicit replay-keying mode projected from `deduplication_form`.
        expected_replay_keying_mode: Option<ReplayKeyingModeIdentifier>,
        /// Optional minimum required settlement finality tier on `RegistryDeploymentAllocation` deduplication.
        required_minimum_settlement_tier: Option<SettlementTierIdentifier>,
    },
    /// Key-only in-flight stage reclamation or settled replay slot descriptors targeting [`IdempotencyRecordTableKind::StageLeasesAndOutcomes`].
    ResumeStageByKey {
        /// Stage execution scope kind.
        scope_kind: IdempotencyScopeKind,
        /// Positional custodied single-use input slot descriptors (`0..slot_count`).
        custodied_input_slots: Vec<SingleUseCustodySlotForm>,
        /// Expected settlement outcome record form descriptor.
        expected_outcome_form: IdempotencyOutcomeRecordForm,
    },
    /// Active lease renewal slot descriptors targeting [`IdempotencyRecordTableKind::StageLeasesAndOutcomes`].
    RenewStageLease {
        /// Stage execution scope kind.
        scope_kind: IdempotencyScopeKind,
    },
    /// Fenced data-only stage outcome settlement slot descriptors targeting [`IdempotencyRecordTableKind::StageLeasesAndOutcomes`].
    SettleStageOutcome {
        /// Stage execution scope kind.
        scope_kind: IdempotencyScopeKind,
        /// Additive settlement outcome record version.
        record_version: SettlementOutcomeRecordVersion,
        /// Settled data-only outcome record form descriptor.
        outcome_form: IdempotencyOutcomeRecordForm,
        /// Optional observed outside-service settlement fact classification (`None` on `OutputProducts`).
        observed_fact_kind: Option<ObservedSettlementFactKind>,
    },
    /// Claim-once single-use settled output delivery slot descriptors targeting [`IdempotencyRecordTableKind::StageLeasesAndOutcomes`].
    ClaimSingleUseOutputs {
        /// Stage execution scope kind.
        scope_kind: IdempotencyScopeKind,
        /// Positional claimed single-use output slot descriptors (`1..=MAX_SINGLE_USE_CUSTODY_SLOTS`).
        claimed_output_slots: Vec<SingleUseCustodySlotForm>,
    },
    /// Run-level saga progress checkpoint slot descriptors targeting [`IdempotencyRecordTableKind::SagaRuns`].
    CheckpointSagaRun {
        /// Run-level idempotency scope kind (`IdempotencyScopeKind::SagaRun`).
        scope_kind: IdempotencyScopeKind,
        /// Additive checkpoint schema version.
        record_version: SettlementOutcomeRecordVersion,
        /// Declared compensable stage count (`0..=MAX_SAGA_STAGE_PROGRESS_ENTRIES`).
        compensable_stage_count: u16,
    },
    /// Bounded lapsed-record discovery slot descriptors targeting `table_kind`.
    ListLapsedRecords {
        /// Target durable record table kind.
        table_kind: IdempotencyRecordTableKind,
        /// Maximum records returned per call (`1..=MAX_SCAN_BATCH_RECORDS`).
        max_records: u16,
    },
    /// Bounded retention-expired settled-record purge slot descriptors targeting `table_kind`.
    PurgeExpiredRecords {
        /// Target durable record table kind.
        table_kind: IdempotencyRecordTableKind,
        /// Maximum records purged per call (`1..=MAX_SCAN_BATCH_RECORDS`).
        max_records: u16,
    },
}

/// Per-operation form acceptance payload aligning [`IdempotencyStoreInputForm`] with [`IdempotencyStoreOperationSlotForms`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdempotencyStoreAcceptancePayload {
    /// Closed operation input form descriptor from [`crate::declaration`].
    pub input_form: IdempotencyStoreInputForm,
    /// Closed per-operation slot-descriptor schema and cross-slot expectations.
    pub operation_slots: IdempotencyStoreOperationSlotForms,
}

/// Direct two-arm family acceptance outcome returning [`IdempotencyStoreOutputForm`] or [`IdempotencyStoreCompositionRefusal`] with zero per-function wrapper.
pub type IdempotencyStoreAcceptanceReturn =
    Result<IdempotencyStoreOutputForm, IdempotencyStoreCompositionRefusal>;

/// Standalone four-slot family acceptance function type implemented by [`super::accept_idempotency_store_forms`].
pub type AcceptIdempotencyStoreFormsFn = fn(
    &IdempotencyStoreAcceptanceDeps,
    IdempotencyStoreAcceptanceParams,
    IdempotencyStoreAcceptancePayload,
) -> IdempotencyStoreAcceptanceReturn;
