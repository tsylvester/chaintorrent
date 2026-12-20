//! Discrete reconciliation success records, nested two-arm success flavors, uniquely owned thread-safe error types, and internal return aliases for [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyPrimitiveError, InputFingerprint, ObservedSettlementFactKind,
    StageIdempotencyKey,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationError, IdempotencyStoreOperationKind,
};
use idempotency_store_port::error::IdempotencyStoreError;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};

use crate::acceptance::{
    EscalationUpstreamDescriptorBindings, OperatorEscalationAcceptedForms,
    OperatorEscalationCompositionRefusal,
};
use crate::declaration::{
    EscalationCrashRepetition, OperatorEscalationAlertProduct, OperatorEscalationDeclarationError,
    OperatorEscalationIdentifier, OperatorEscalationReceiptProduct, OperatorEscalationReceiptView,
};
use crate::error::OperatorEscalationError;

use super::interface::{EscalationDescriptorConflictField, ReconciledReceiptViolationKind};

/// Settled `OutputProducts` acknowledgement receipt replayed from durable idempotency storage without invoking [`crate::port::IOperatorEscalationPort::reconcile_incident`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettledEscalationReplayRecord {
    /// Reconciled stage [`StageIdempotencyKey`].
    pub stage_key: StageIdempotencyKey,
    /// Authoritative [`FencingToken`] under which the replayed record settled.
    pub settled_fencing_token: FencingToken,
    /// Durable store settlement timestamp in Unix milliseconds.
    pub settled_at_unix_millis: u64,
    /// Durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
    /// Re-sealed acknowledgement receipt product normalized to `DeduplicatedReplay`.
    pub acknowledgement_receipt: OperatorEscalationReceiptProduct,
    /// Decoded secret-free [`OperatorEscalationReceiptView`] normalized to `DeduplicatedReplay`.
    pub receipt_view: OperatorEscalationReceiptView,
}

/// Newly reconciled and durably committed acknowledgement receipt record under an advanced monotonic [`FencingToken`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommittedEscalationReceiptRecord {
    /// Reconciled stage [`StageIdempotencyKey`].
    pub stage_key: StageIdempotencyKey,
    /// Advanced authoritative [`FencingToken`] under which reconciliation settled.
    pub active_fencing_token: FencingToken,
    /// Superseded prior lapsed [`FencingToken`].
    pub previous_lapsed_token: FencingToken,
    /// Durable store settlement timestamp in Unix milliseconds.
    pub settled_at_unix_millis: u64,
    /// Durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
    /// Validated acknowledgement receipt product returned by [`crate::port::IOperatorEscalationPort::reconcile_incident`].
    pub acknowledgement_receipt: OperatorEscalationReceiptProduct,
    /// Decoded secret-free [`OperatorEscalationReceiptView`] matching the committed receipt.
    pub receipt_view: OperatorEscalationReceiptView,
}

/// Data-only `ObservedSettlementFactKind::NoEffectObserved` settlement committed for an absent external receipt on a `KeyDeduplicated` member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoEffectEscalationSettledRecord {
    /// Reconciled stage [`StageIdempotencyKey`].
    pub stage_key: StageIdempotencyKey,
    /// Advanced authoritative [`FencingToken`] under which the no-effect fact settled.
    pub active_fencing_token: FencingToken,
    /// Superseded prior lapsed [`FencingToken`].
    pub previous_lapsed_token: FencingToken,
    /// Objective external-service observation (`ObservedSettlementFactKind::NoEffectObserved`).
    pub observed_fact: ObservedSettlementFactKind,
    /// Durable store settlement timestamp in Unix milliseconds.
    pub settled_at_unix_millis: u64,
    /// Durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
}

/// Reclaimed `Resumable` stage lease left active under [`super::OperatorEscalationAbsentSinkPolicy::AwaitRetry`] awaiting `retry_alert: Some(_)` delivery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingEscalationRetryRecord {
    /// Reconciled stage [`StageIdempotencyKey`].
    pub stage_key: StageIdempotencyKey,
    /// Advanced authoritative [`FencingToken`] currently guarding the reclaimed lease.
    pub active_fencing_token: FencingToken,
    /// Superseded prior lapsed [`FencingToken`].
    pub previous_lapsed_token: FencingToken,
    /// Reclaimed lease expiry deadline in Unix milliseconds.
    pub lease_expires_at_unix_millis: u64,
    /// Recorded stage payload [`InputFingerprint`] awaiting retry delivery.
    pub expected_alert_fingerprint: InputFingerprint,
    /// Declared [`EscalationCrashRepetition`] classification of the selected escalation member.
    pub crash_repetition: EscalationCrashRepetition,
}

/// Closed per-record reconciliation outcome across settled replay, committed receipt, no-effect settlement, and retry-pending lease reclamation.
///
/// # Examples
///
/// ```
/// // Covers: XA-03, XA-04@v2, BRANCH-RECONCILE-UNION-PROJECTIONS
/// // Contract: EscalationRecordReconcileOutcome projects resolution_kind() and stage_key() across every closed variant.
/// // Arrange: a PendingEscalationRetryRecord wrapped in EscalationRecordReconcileOutcome::RetryPending.
/// // Act: inspect resolution_kind() and stage_key().
/// // Assert: resolution_kind equals RetryPending and stage_key matches the carried StageIdempotencyKey.
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, FencingToken, FencingTokenConstructorParams,
///     IdempotencyScopeKind, InputFingerprint, InputFingerprintConstructorParams,
///     STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
///     StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::KeyedDigest;
/// use operator_escalation_port::declaration::EscalationCrashRepetition;
/// use operator_escalation_port::reconcile::{
///     EscalationReconcileResolutionKind, EscalationRecordReconcileOutcome,
///     PendingEscalationRetryRecord,
/// };
///
/// // Arrange
/// let stage_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let outcome = EscalationRecordReconcileOutcome::RetryPending(PendingEscalationRetryRecord {
///     stage_key,
///     active_fencing_token: FencingToken::try_new(FencingTokenConstructorParams { sequence: 2 })?,
///     previous_lapsed_token: FencingToken::initial(),
///     lease_expires_at_unix_millis: 1_700_000_010_000,
///     expected_alert_fingerprint: InputFingerprint::try_new(InputFingerprintConstructorParams {
///         digest: KeyedDigest { bytes: [0x33_u8; 64] },
///     })?,
///     crash_repetition: EscalationCrashRepetition::KeyDeduplicated,
/// });
///
/// // Act
/// let kind = outcome.resolution_kind();
/// let key = outcome.stage_key();
///
/// // Assert
/// assert_eq!(kind, EscalationReconcileResolutionKind::RetryPending);
/// assert_eq!(key, stage_key);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EscalationRecordReconcileOutcome {
    /// Already-settled `OutputProducts` acknowledgement receipt replayed from durable store.
    SettledReplay(SettledEscalationReplayRecord),
    /// Reclaimed lease reconciled and committed a validated acknowledgement receipt.
    ReceiptCommitted(CommittedEscalationReceiptRecord),
    /// Reclaimed lease settled data-only `NoEffectObserved` on a `KeyDeduplicated` member.
    NoEffectSettled(NoEffectEscalationSettledRecord),
    /// Reclaimed lease left active awaiting retry alert delivery under `AwaitRetry`.
    RetryPending(PendingEscalationRetryRecord),
}

/// Completed bounded lapsed-batch reconciliation report preserving scan observation time, ascending per-record outcomes, and pagination cursor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LapsedEscalationBatchReconcileReport {
    /// Durable store clock timestamp in Unix milliseconds at which lapsed leases were observed.
    pub observed_at_unix_millis: u64,
    /// Per-record reconciliation outcomes in strictly ascending [`StageIdempotencyKey`] scan order.
    pub reconciled_records: Vec<EscalationRecordReconcileOutcome>,
    /// Optional exclusive pagination cursor for subsequent `LapsedBatch` scans.
    pub next_cursor: Option<StageIdempotencyKey>,
}

/// Closed two-arm reconciliation success return matching [`super::OperatorEscalationReconcileRequest`].
///
/// # Examples
///
/// ```
/// // Covers: XA-03, XA-04@v2, BRANCH-RECONCILE-UNION-PROJECTIONS
/// // Contract: OperatorEscalationReconcileSuccessReturn::mode projects LapsedBatch onto OperatorEscalationReconcileMode::LapsedBatch.
/// // Arrange: an empty LapsedEscalationBatchReconcileReport wrapped in OperatorEscalationReconcileSuccessReturn::LapsedBatch.
/// // Act: inspect mode().
/// // Assert: mode equals OperatorEscalationReconcileMode::LapsedBatch.
/// use operator_escalation_port::reconcile::{
///     LapsedEscalationBatchReconcileReport, OperatorEscalationReconcileMode,
///     OperatorEscalationReconcileSuccessReturn,
/// };
///
/// // Arrange
/// let success = OperatorEscalationReconcileSuccessReturn::LapsedBatch(
///     LapsedEscalationBatchReconcileReport {
///         observed_at_unix_millis: 1_700_000_005_000,
///         reconciled_records: Vec::new(),
///         next_cursor: None,
///     },
/// );
///
/// // Act
/// let mode = success.mode();
///
/// // Assert
/// assert_eq!(mode, OperatorEscalationReconcileMode::LapsedBatch);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OperatorEscalationReconcileSuccessReturn {
    /// Targeted single-key reconciliation outcome.
    SingleKey(Box<EscalationRecordReconcileOutcome>),
    /// Bounded lapsed-batch reconciliation report.
    LapsedBatch(LapsedEscalationBatchReconcileReport),
}

/// Secret-free reconciliation protocol invariant and upstream framing error (`Send + Sync + 'static`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03, XA-04@v2, BRANCH-PROTOCOL-ERROR-DISPLAY-AND-SOURCE
/// // Contract: OperatorEscalationReconcileProtocolError formats secret-free Display text from canonical spellings and exposes wrapped upstream errors through Error::source while returning None on local invariant variants.
/// // Arrange: local ZeroStartTimestamp, local ConflictingUpstreamDescriptors(Caip2Namespace), and upstream AlertDigestCalculation(EmptyProductEncoding).
/// // Act: render Display text and inspect std::error::Error::source on all three errors.
/// // Assert: Display uses canonical snake-case names without Debug variant spellings, local errors return source() == None, and AlertDigestCalculation downcasts source() to OperatorEscalationDeclarationError::EmptyProductEncoding.
/// use std::error::Error;
/// use operator_escalation_port::declaration::OperatorEscalationDeclarationError;
/// use operator_escalation_port::reconcile::{
///     EscalationDescriptorConflictField, OperatorEscalationReconcileProtocolError,
/// };
///
/// // Arrange
/// let zero_ts = OperatorEscalationReconcileProtocolError::ZeroStartTimestamp;
/// let conflict = OperatorEscalationReconcileProtocolError::ConflictingUpstreamDescriptors {
///     field_name: EscalationDescriptorConflictField::Caip2Namespace,
/// };
/// let upstream = OperatorEscalationReconcileProtocolError::AlertDigestCalculation(
///     OperatorEscalationDeclarationError::EmptyProductEncoding,
/// );
///
/// // Act
/// let conflict_msg = conflict.to_string();
/// let upstream_source = upstream
///     .source()
///     .and_then(|err| err.downcast_ref::<OperatorEscalationDeclarationError>());
///
/// // Assert
/// assert!(zero_ts.source().is_none());
/// assert!(conflict.source().is_none());
/// assert!(conflict_msg.contains("caip2_namespace"));
/// assert!(!conflict_msg.contains("Caip2Namespace"));
/// assert_eq!(
///     upstream_source,
///     Some(&OperatorEscalationDeclarationError::EmptyProductEncoding)
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OperatorEscalationReconcileProtocolError {
    /// Caller supplied uninitialized zero `reconcile_started_at_unix_millis` (`< MIN_ISSUED_AT_UNIX_MILLIS`).
    ZeroStartTimestamp,
    /// Decoded retry alert diagnostic `idempotency_key` disagreed with the targeted stage key.
    AlertStageKeyMismatch {
        /// Target stage [`StageIdempotencyKey`] under reconciliation.
        expected_key: StageIdempotencyKey,
        /// Diverging [`StageIdempotencyKey`] decoded from the retry alert.
        alert_key: StageIdempotencyKey,
    },
    /// Keyed digest evaluation over the supplied retry alert failed.
    AlertDigestCalculation(OperatorEscalationDeclarationError),
    /// Boundary primitive construction or framing failed during reconciliation.
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Store declaration record construction failed during reconciliation settlement.
    StoreDeclaration(IdempotencyStoreDeclarationError),
    /// Computed retry-alert keyed digest fingerprint disagreed with the expected or persisted stage fingerprint.
    AlertDigestFingerprintMismatch {
        /// Expected or persisted stage [`InputFingerprint`].
        expected_fingerprint: InputFingerprint,
        /// Diverging [`InputFingerprint`] computed from the supplied retry alert.
        computed_fingerprint: InputFingerprint,
    },
    /// Caller-supplied [`EscalationUpstreamDescriptorBindings`] disagreed with projected alert or deduplication descriptors on `field_name`.
    ConflictingUpstreamDescriptors {
        /// Closed descriptor field experiencing conflicting `Some(_)` bindings.
        field_name: EscalationDescriptorConflictField,
    },
    /// Durable idempotency store returned an output arm belonging to a different [`IdempotencyStoreOperationKind`].
    UnexpectedStoreOutput {
        /// Operation kind invoked by reconciliation.
        expected_operation: IdempotencyStoreOperationKind,
        /// Operation kind projected from the mismatched store output envelope.
        actual_operation: IdempotencyStoreOperationKind,
    },
    /// `StageLeasesAndOutcomes` lapsed-batch scan unexpectedly yielded a `SagaRun` entry.
    UnexpectedSagaEntryInStageScan {
        /// Unexpected `SagaRun` [`StageIdempotencyKey`] returned in a stage scan.
        run_key: StageIdempotencyKey,
    },
    /// Operator-escalation stage record unexpectedly carried persisted single-use custody slots.
    UnexpectedSingleUseCustody {
        /// Stage [`StageIdempotencyKey`] carrying unexpected custody slots.
        stage_key: StageIdempotencyKey,
        /// Count of unexpected single-use custody slots.
        slot_count: usize,
    },
    /// Settled `OutputProducts` replay lacked a single `PublicMultiUse` slot at `slot_index == 0`.
    SettledReplaySlotInvalid {
        /// Stage [`StageIdempotencyKey`] with invalid settled output slots.
        stage_key: StageIdempotencyKey,
        /// Observed output-slot count in the settled replay envelope.
        slot_count: usize,
    },
    /// Canonical `V1` acknowledgement receipt decoding or validation failed.
    SettledReceiptDecode(OperatorEscalationDeclarationError),
    /// Decoded acknowledgement receipt violated a reconciliation invariant ahead of durable settlement.
    ReconciledReceiptInvariantViolation {
        /// Stage [`StageIdempotencyKey`] whose receipt violated invariants.
        stage_key: StageIdempotencyKey,
        /// Closed violation classifier.
        reason: ReconciledReceiptViolationKind,
    },
    /// Escalation port returned `recorded_receipt: None` after receiving `retry_alert: Some(_)`.
    MissingReceiptAfterRetry {
        /// Selected [`OperatorEscalationIdentifier`].
        identifier: OperatorEscalationIdentifier,
        /// Stage [`StageIdempotencyKey`] awaiting retry receipt.
        stage_key: StageIdempotencyKey,
        /// Active reclaimed [`FencingToken`].
        fencing_token: FencingToken,
    },
    /// `SettleNoEffect` refused on a `MayRepeatAfterCrash` escalation member that cannot prove absence of side effects.
    CrashRepeatingNoEffectUnprovable {
        /// Selected [`OperatorEscalationIdentifier`].
        identifier: OperatorEscalationIdentifier,
        /// Stage [`StageIdempotencyKey`] refused from `NoEffectObserved` settlement.
        stage_key: StageIdempotencyKey,
        /// Active reclaimed [`FencingToken`].
        fencing_token: FencingToken,
    },
}

/// Uniquely owned thread-safe (`!Clone`, `Send + Sync + 'static`) reconciliation error return preserving callee errors unchanged across store, escalation-port, composition, and protocol arms.
///
/// # Examples
///
/// ```
/// // Covers: XA-03, XA-04@v2, BRANCH-RECONCILE-ERROR-DISPLAY-AND-SOURCE
/// // Contract: OperatorEscalationReconcileErrorReturn delegates Display to the unchanged inner error and exposes every arm via std::error::Error::source.
/// // Arrange: Composition(ResumableOrderingViolation) and Protocol(ZeroStartTimestamp) error returns.
/// // Act: format both via Display and downcast Error::source on both arms.
/// // Assert: Display matches inner Display verbatim and Error::source downcasts to the unchanged inner error types.
/// use std::error::Error;
/// use operator_escalation_port::acceptance::OperatorEscalationCompositionRefusal;
/// use operator_escalation_port::reconcile::{
///     OperatorEscalationReconcileErrorReturn, OperatorEscalationReconcileProtocolError,
/// };
///
/// // Arrange
/// let comp_inner = OperatorEscalationCompositionRefusal::ResumableOrderingViolation;
/// let comp_err = OperatorEscalationReconcileErrorReturn::Composition(comp_inner);
/// let proto_inner = OperatorEscalationReconcileProtocolError::ZeroStartTimestamp;
/// let proto_err = OperatorEscalationReconcileErrorReturn::Protocol(proto_inner.clone());
///
/// // Act
/// let comp_source = comp_err
///     .source()
///     .and_then(|err| err.downcast_ref::<OperatorEscalationCompositionRefusal>());
/// let proto_source = proto_err
///     .source()
///     .and_then(|err| err.downcast_ref::<OperatorEscalationReconcileProtocolError>());
///
/// // Assert
/// assert_eq!(comp_err.to_string(), comp_inner.to_string());
/// assert_eq!(proto_err.to_string(), proto_inner.to_string());
/// assert_eq!(comp_source, Some(&comp_inner));
/// assert_eq!(proto_source, Some(&proto_inner));
/// ```
#[derive(Debug, PartialEq, Eq)]
pub enum OperatorEscalationReconcileErrorReturn {
    /// Unchanged [`IdempotencyStoreError`] surfaced from [`idempotency_store_port::call::call_idempotency_store`].
    IdempotencyStore(Box<IdempotencyStoreError>),
    /// Unchanged [`OperatorEscalationError`] surfaced from member selection, receipt checks, replayed failures, or [`crate::port::IOperatorEscalationPort::reconcile_incident`].
    OperatorEscalation(Box<OperatorEscalationError>),
    /// Unchanged [`OperatorEscalationCompositionRefusal`] surfaced from [`crate::acceptance::accept_operator_escalation`].
    Composition(OperatorEscalationCompositionRefusal),
    /// Secret-free reconciliation protocol invariant or framing error.
    Protocol(OperatorEscalationReconcileProtocolError),
}

pub(super) struct ValidatedRetryAlert {
    pub(super) alert_product: OperatorEscalationAlertProduct,
    pub(super) computed_fingerprint: Option<InputFingerprint>,
}

pub(super) type ValidatedRetryAlertMap = BTreeMap<StageIdempotencyKey, ValidatedRetryAlert>;

pub(super) type InternalReconcileError = Box<OperatorEscalationReconcileErrorReturn>;

pub(super) type InternalMergeBindingsReturn =
    Result<EscalationUpstreamDescriptorBindings, EscalationDescriptorConflictField>;

pub(super) type InternalValidatedRetryAlertReturn =
    Result<ValidatedRetryAlert, InternalReconcileError>;

pub(super) type InternalAcceptedFormsReturn =
    Result<OperatorEscalationAcceptedForms, InternalReconcileError>;

pub(super) type InternalRecordReconcileReturn =
    Result<EscalationRecordReconcileOutcome, InternalReconcileError>;

pub(super) type InternalBatchReconcileReturn =
    Result<LapsedEscalationBatchReconcileReport, InternalReconcileError>;

pub(super) type InternalExecuteReconcileReturn =
    Result<OperatorEscalationReconcileSuccessReturn, InternalReconcileError>;

pub(super) struct ProjectedReplayWitnessForms {
    pub(super) signed_intent_form: Option<SignedIntentFormDescriptor>,
    pub(super) claim_voucher_form: Option<ClaimVoucherFormDescriptor>,
}

pub(super) type InternalMergedFieldReturn<T> = Result<Option<T>, EscalationDescriptorConflictField>;

pub(super) struct DecodedReplayReceipt {
    pub(super) acknowledgement_receipt: OperatorEscalationReceiptProduct,
    pub(super) receipt_view: OperatorEscalationReceiptView,
}

pub(super) type InternalDecodedReplayReceiptReturn =
    Result<DecodedReplayReceipt, InternalReconcileError>;

pub(super) type InternalByteReadReturn = Result<u8, InternalReconcileError>;

pub(super) type InternalFixedBytesReadReturn<const N: usize> =
    Result<[u8; N], InternalReconcileError>;

pub(super) type InternalListedStoreOutputReturn =
    Result<Box<idempotency_store_port::port::LapsedRecordsListedResponse>, InternalReconcileError>;

pub(super) type InternalResumedStoreOutputReturn =
    Result<Box<idempotency_store_port::port::StageResumedOrReplayResponse>, InternalReconcileError>;

pub(super) type InternalSettledStoreOutputReturn =
    Result<Box<idempotency_store_port::port::StageOutcomeSettledResponse>, InternalReconcileError>;

#[cfg(test)]
pub(super) type InternalTelemetryEventMap = BTreeMap<String, String>;

#[cfg(test)]
pub(super) type InternalTelemetryEventRef<'a> = Option<&'a InternalTelemetryEventMap>;

#[cfg(test)]
pub(super) type SharedRecordedTelemetryState =
    std::sync::Arc<std::sync::Mutex<super::test_harness::RecordedTelemetry>>;

#[cfg(test)]
pub(super) struct PolledWithTelemetry<T> {
    pub(super) output: T,
    pub(super) telemetry: super::test_harness::RecordedTelemetry,
}

#[cfg(test)]
pub(super) struct SubstituteStoreAndDeps {
    pub(super) substitute:
        std::sync::Arc<idempotency_store_port::port_substitute::IdempotencyStorePortSubstitute>,
    pub(super) store_deps: idempotency_store_port::call::IdempotencyStoreCallDeps,
}
