//! Narrowed outcome/saga witnesses and infallible constructor parameter types for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, ObservedServiceSettlement, ObservedSettlementFactKind,
    SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};

use super::interface_identifiers::{
    IdempotencyNamespace, IdempotencyRecordTableKind, IdempotencyStoreOperationKind,
    RetentionAndLeasePolicy, SagaEscalationState,
};
use super::interface_keys_and_leases::{LapsedSagaLease, NamespacedSagaRunKey};
use super::interface_records_and_error::{
    IdempotencyOutcomeRecord, OutcomeOutputSlotDeclaration, SagaRunProgressRecord,
};

/// Closed multi-use output-slot custody subset (`OutputSlotCustodyMode::is_single_use() == false`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MultiUseOutputCustodyMode {
    /// Multi-use plain canonical public product output (`PublicMultiUse`).
    PublicCanonical,
    /// Multi-use authenticated at-rest encrypted secret product output (`EncryptedMultiUse`).
    EncryptedAtRest,
}

/// Closed valid output-slot descriptor sum guaranteeing encryption and single-use custody alignment by type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValidOutcomeOutputSlotKind {
    /// Multi-use output slot carrying zero single-use custody form.
    MultiUse(MultiUseOutputCustodyMode),
    /// Public single-use deployment allocation output slot.
    DeploymentAllocation(DeploymentIdFormDescriptor),
    /// At-rest-encrypted single-use credential issuance secret output slot.
    IssuanceSecret(IssuanceSecretFormDescriptor),
    /// Public single-use external-wallet signed intent output slot.
    SignedIntent(SignedIntentFormDescriptor),
    /// Public single-use claim-verifier voucher output slot.
    ClaimVoucher(ClaimVoucherFormDescriptor),
}

/// Infallible constructor parameters for [`OutcomeOutputSlotDeclaration::from_valid_slot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidOutcomeOutputSlotParams {
    /// Zero-based canonical output slot index.
    pub slot_index: u16,
    /// Valid output-slot kind aligning custody mode, encryption, and single-use form by type.
    pub slot_kind: ValidOutcomeOutputSlotKind,
}

/// Infallible constructor parameters for [`super::IdempotencyOutcomeRecordForm::from_observed_settlement_form`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObservedSettlementOutcomeFormParams {
    /// Minimum retained [`SettlementOutcomeRecordVersion`] accepted on replay.
    pub minimum_record_version: SettlementOutcomeRecordVersion,
    /// Optional single allowed [`ObservedSettlementFactKind`] constraint.
    pub allowed_fact_kind: Option<ObservedSettlementFactKind>,
}

/// Infallible constructor parameters for [`super::IdempotencyOutcomeRecordForm::from_single_output_slot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SingleOutputOutcomeFormParams {
    /// Minimum retained [`SettlementOutcomeRecordVersion`] accepted on replay.
    pub minimum_record_version: SettlementOutcomeRecordVersion,
    /// Single validated [`OutcomeOutputSlotDeclaration`] forming a `1`-slot `OutputProducts` arm.
    pub output_slot: OutcomeOutputSlotDeclaration,
}

/// Fallible constructor parameters for [`ObservedSettlementOutcomeRecord::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedSettlementOutcomeRecordConstructorParams {
    /// Holder-scoped [`IdempotencyNamespace`] owning the settled stage record.
    pub namespace: IdempotencyNamespace,
    /// Stage, inner-call, compensation, or finalizer [`StageIdempotencyKey`].
    pub stage_key: StageIdempotencyKey,
    /// Recorded stage [`InputFingerprint`].
    pub input_fingerprint: InputFingerprint,
    /// Optional external-service deduplication identity recorded with the stage.
    pub deduplication_identity:
        Option<super::interface_slots_and_dedup::ServiceDeduplicationIdentity>,
    /// Explicit additive [`SettlementOutcomeRecordVersion`] governing durable decoding.
    pub record_version: SettlementOutcomeRecordVersion,
    /// Authoritative [`FencingToken`] under which the observed settlement settled.
    pub fencing_token: FencingToken,
    /// Settlement Unix timestamp in milliseconds (`>= stage_key.issued_at_unix_millis()`).
    pub settled_at_unix_millis: u64,
    /// Data-only outside-service settlement observation carrying zero stored errors or error codes.
    pub observed_settlement: ObservedServiceSettlement,
}

/// Narrowed strictly data-only settled stage outcome record guaranteed to carry an [`ObservedServiceSettlement`].
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-OBSERVED-OUTCOME-RECORD-TRY-NEW, BRANCH-OBSERVED-OUTCOME-RECORD-CLASSIFY
/// // Contract: ObservedSettlementOutcomeRecord::try_new validates data-only observed settlements and classify partitions them into ClassifiedOutcomeRecord::ObservedSettlement.
/// // Arrange: validated namespace, StageExecution key, InputFingerprint, and ObservedServiceSettlement.
/// // Act: construct ObservedSettlementOutcomeRecord via try_new, convert via into_record, and classify back via ObservedSettlementOutcomeRecord::classify.
/// // Assert: classify returns ClassifiedOutcomeRecord::ObservedSettlement with fact_kind NoEffectObserved.
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, FencingToken, IdempotencyScopeKind, InputFingerprint,
///     InputFingerprintConstructorParams, ObservedServiceSettlement,
///     ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind,
///     STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettlementOutcomeRecordVersion, StageIdempotencyKey,
///     StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigest};
/// use idempotency_store_port::declaration::{
///     ClassifiedOutcomeRecord, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
///     ObservedSettlementOutcomeRecord, ObservedSettlementOutcomeRecordConstructorParams,
/// };
///
/// // Arrange
/// let namespace = IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///     namespace: "stage.chain.submit".to_owned(),
/// })?;
/// let stage_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x12_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x34_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let input_fingerprint = InputFingerprint::try_new(InputFingerprintConstructorParams {
///     digest: KeyedDigest { bytes: [0x56_u8; KEYED_DIGEST_BYTE_LENGTH] },
/// })?;
/// let observed_settlement = ObservedServiceSettlement::try_new(
///     ObservedServiceSettlementConstructorParams {
///         fact_kind: ObservedSettlementFactKind::NoEffectObserved,
///         observed_at_unix_millis: 1_700_000_000_500,
///         observed_fact_bytes: vec![0xAA],
///     },
/// )?;
///
/// // Act
/// let observed = ObservedSettlementOutcomeRecord::try_new(
///     ObservedSettlementOutcomeRecordConstructorParams {
///         namespace,
///         stage_key,
///         input_fingerprint,
///         deduplication_identity: None,
///         record_version: SettlementOutcomeRecordVersion::V1,
///         fencing_token: FencingToken::initial(),
///         settled_at_unix_millis: 1_700_000_001_000,
///         observed_settlement,
///     },
/// )?;
/// let classified = ObservedSettlementOutcomeRecord::classify(observed.into_record());
///
/// // Assert
/// assert!(matches!(
///     classified,
///     ClassifiedOutcomeRecord::ObservedSettlement(narrowed)
///         if narrowed.fact_kind() == ObservedSettlementFactKind::NoEffectObserved
/// ));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedSettlementOutcomeRecord {
    pub(super) record: IdempotencyOutcomeRecord,
    pub(super) observed_settlement: ObservedServiceSettlement,
}

/// Closed two-arm partition classifying a validated [`IdempotencyOutcomeRecord`] without re-validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClassifiedOutcomeRecord {
    /// Settled output-products record carrying committed output encodings.
    OutputProducts(Box<IdempotencyOutcomeRecord>),
    /// Narrowed observed outside-service settlement record for data-only `ReplayedFailure` replay.
    ObservedSettlement(Box<ObservedSettlementOutcomeRecord>),
}

/// Closed non-`Clear` operator escalation subset required on unresolvable saga failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SagaOperatorAlertState {
    /// Unresolvable compensation failure recorded and awaiting operator alert dispatch (`"pending_operator_alert"`).
    PendingOperatorAlert,
    /// Operator alert dispatched while record remains retained for manual resolution (`"alert_dispatched"`).
    AlertDispatched,
}

/// Closed valid `(SagaRunLifecycleState, SagaEscalationState)` pairing making unescalated `EscalatedUnresolvable` runs unrepresentable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValidSagaLifecycleAndEscalation {
    /// Forward topological execution with `escalation_state`.
    ExecutingForward {
        /// Current operator escalation state.
        escalation_state: SagaEscalationState,
    },
    /// Reverse-topological compensation with `escalation_state`.
    CompensatingReverse {
        /// Current operator escalation state.
        escalation_state: SagaEscalationState,
    },
    /// Post-refusal-window finalization with `escalation_state`.
    Finalizing {
        /// Current operator escalation state.
        escalation_state: SagaEscalationState,
    },
    /// Completed saga run with `escalation_state`.
    Completed {
        /// Current operator escalation state.
        escalation_state: SagaEscalationState,
    },
    /// Cleanly compensated aborted saga run with `escalation_state`.
    CompensatedAborted {
        /// Current operator escalation state.
        escalation_state: SagaEscalationState,
    },
    /// Unresolvable escalated saga run guaranteed non-`Clear` via [`SagaOperatorAlertState`].
    EscalatedUnresolvable {
        /// Mandatory non-`Clear` operator alert state.
        alert_state: SagaOperatorAlertState,
    },
}

/// Infallible constructor parameters for [`SagaRunProgressRecord::from_initial_run`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InitialSagaRunProgressParams {
    /// Additive durable schema version governing `saga_runs` decoding.
    pub record_version: SettlementOutcomeRecordVersion,
    /// Validated [`NamespacedSagaRunKey`] owning the initial run checkpoint.
    pub run_key: NamespacedSagaRunKey,
    /// Authoritative monotonic [`FencingToken`] issued for the initial checkpoint.
    pub fencing_token: FencingToken,
    /// Validated lifecycle and escalation state pair.
    pub lifecycle_and_escalation: ValidSagaLifecycleAndEscalation,
}

/// Infallible constructor parameters for [`SagaRunProgressRecord::from_lapsed_reclamation`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReclaimedSagaRunParams {
    /// Lapsed unsettled [`LapsedSagaLease`] witness whose progress record is reclaimed.
    pub lapsed_lease: LapsedSagaLease,
    /// Newly advanced authoritative [`FencingToken`] issued on reclamation.
    pub reclaimed_fencing_token: FencingToken,
}

/// Infallible constructor parameters for [`SagaRunProgressRecord::from_fenced_escalation`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FencedSagaEscalationParams {
    /// Existing validated [`SagaRunProgressRecord`] transitioning to `EscalatedUnresolvable`.
    pub previous_record: SagaRunProgressRecord,
    /// Authoritative [`FencingToken`] fencing the escalation checkpoint.
    pub fencing_token: FencingToken,
    /// Non-`Clear` [`SagaOperatorAlertState`] recorded with the escalation.
    pub alert_state: SagaOperatorAlertState,
}

/// Infallible constructor parameters for [`super::IdempotencyStorePlanParams::from_operations`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DerivedTablePlanParams {
    /// Validated least-authority holder namespace.
    pub namespace: IdempotencyNamespace,
    /// Validated holder lease and retention timing policy.
    pub timing_policy: RetentionAndLeasePolicy,
    /// Primary durable table admitted for the holder.
    pub primary_table: IdempotencyRecordTableKind,
    /// Additional durable tables admitted for the holder.
    pub additional_tables: BTreeSet<IdempotencyRecordTableKind>,
    /// Primary store operation admitted for the holder.
    pub primary_operation: IdempotencyStoreOperationKind,
    /// Additional store operations admitted for the holder (whose fixed tables are automatically unioned).
    pub additional_operations: BTreeSet<IdempotencyStoreOperationKind>,
}
