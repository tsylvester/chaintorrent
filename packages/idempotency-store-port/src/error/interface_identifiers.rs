//! Closed error-domain, disposition, slot-kind, cause-kind, refusal-kind, compile-time selector, and error-build validation types for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, OutputSlotCustodyMode,
};

use crate::declaration::{IdempotencyRecordTableKind, IdempotencyStoreOperationKind};

/// Closed identifier naming every wire-coded error identifier domain in [`super`] for typed boundary refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdempotencyStoreErrorDomain {
    /// Error-domain identifier set itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Concrete-independent store failure-disposition identifier set (`"failure_disposition"`, wire code `2_u8`).
    FailureDisposition,
    /// Receipt-form refusal store-slot identifier set (`"store_slot"`, wire code `3_u8`).
    StoreSlot,
    /// Family-error cause-kind identifier set (`"cause_kind"`, wire code `4_u8`).
    CauseKind,
    /// Protocol-level family refusal-kind identifier set (`"refusal_kind"`, wire code `5_u8`).
    RefusalKind,
}

/// Concrete-independent failure disposition classifying every [`super::IdempotencyStoreError`].
///
/// # Examples
///
/// ```
/// // Covers: XA-03, BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-DISPOSITION-PERMITS-SINGLE-USE-RECOVERY, BRANCH-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY
/// // Contract: IdempotencyStoreDisposition maps closed variants to canonical spellings and nonzero wire codes, round-trips text and wire codes, and restricts single-use recovery to ValueRefusal and PreEffectFailure.
/// // Arrange: ValueRefusal and AmbiguousInFlightFailure disposition variants.
/// // Act: project name(), wire_code(), try_from_name, try_from_wire_code, and permits_single_use_recovery.
/// // Assert: spellings and wire codes round-trip to the exact variants, ValueRefusal permits recovery, and AmbiguousInFlightFailure forbids recovery.
/// use idempotency_store_port::error::{
///     IdempotencyStoreDisposition, IdempotencyStoreErrorBuildReason,
/// };
///
/// // Arrange
/// let pre_custody = IdempotencyStoreDisposition::ValueRefusal;
/// let in_flight = IdempotencyStoreDisposition::AmbiguousInFlightFailure;
///
/// // Act
/// let from_name = IdempotencyStoreDisposition::try_from_name(pre_custody.name())?;
/// let from_code = IdempotencyStoreDisposition::try_from_wire_code(in_flight.wire_code())?;
/// let pre_permits = pre_custody.permits_single_use_recovery();
/// let post_permits = in_flight.permits_single_use_recovery();
///
/// // Assert
/// assert_eq!(pre_custody.name(), "value_refusal");
/// assert_eq!(pre_custody.wire_code(), 1_u8);
/// assert_eq!(from_name, IdempotencyStoreDisposition::ValueRefusal);
/// assert_eq!(from_code, IdempotencyStoreDisposition::AmbiguousInFlightFailure);
/// assert!(pre_permits);
/// assert!(!post_permits);
/// # Ok::<(), IdempotencyStoreErrorBuildReason>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdempotencyStoreDisposition {
    /// Payload, receipt, or protocol refusal with zero irreversible effect or durable custody write performed (`"value_refusal"`, wire code `1_u8`).
    ValueRefusal,
    /// Store or adapter failure before single-use inputs enter durable in-flight store custody (`"pre_effect_failure"`, wire code `2_u8`).
    PreEffectFailure,
    /// Failure observed after a durable settlement write committed (`"settled_post_effect_failure"`, wire code `3_u8`).
    SettledPostEffectFailure,
    /// Failure while an unsettled lease or durability state remains ambiguous under store custody (`"ambiguous_in_flight_failure"`, wire code `4_u8`).
    AmbiguousInFlightFailure,
}

/// Closed identifier classifying the store slot rejected by [`super::ReceiptFormRefusalContext`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdempotencyStoreSlotKind {
    /// Confining least-authority holder namespace slot (`"holder_namespace"`, wire code `1_u8`).
    HolderNamespace,
    /// Durable record table-kind slot (`"target_table"`, wire code `2_u8`).
    TargetTable,
    /// Operation input form descriptor slot (`"operation_input_form"`, wire code `3_u8`).
    OperationInputForm,
    /// Lease and retention timing-window policy slot (`"timing_window"`, wire code `4_u8`).
    TimingWindow,
    /// Stage input-fingerprint record slot (`"input_fingerprint_record"`, wire code `5_u8`).
    InputFingerprintRecord,
    /// Single-use custody slot batch (`"single_use_custody_batch"`, wire code `6_u8`).
    SingleUseCustodyBatch,
    /// External-service deduplication identity slot (`"service_deduplication_slot"`, wire code `7_u8`).
    ServiceDeduplicationSlot,
    /// Data-only settlement outcome record envelope slot (`"outcome_record_envelope"`, wire code `8_u8`).
    OutcomeRecordEnvelope,
    /// Run-level `saga_runs` progress checkpoint slot (`"saga_progress_checkpoint"`, wire code `9_u8`).
    SagaProgressCheckpoint,
    /// Post-invoke emitted output form conformance slot (`"emitted_output_form"`, wire code `10_u8`).
    EmittedOutputForm,
}

/// Closed identifier classifying whether [`super::IdempotencyStoreCause`] holds an opaque member error or a family refusal detail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdempotencyStoreCauseKind {
    /// Uniquely owned opaque adapter/concrete member error (`"member_source"`, wire code `1_u8`).
    MemberSource,
    /// Protocol-level family refusal detail (`"refusal_detail"`, wire code `2_u8`).
    RefusalDetail,
}

/// Closed identifier classifying the protocol-level refusal variant of [`super::IdempotencyStoreRefusalDetail`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdempotencyStoreRefusalKind {
    /// Pre-invoke or post-invoke form/receipt conformance refusal (`"receipt_form_refusal"`, wire code `1_u8`).
    ReceiptFormRefusal,
    /// Unselected store adapter member identifier refusal (`"unselected_identifier"`, wire code `2_u8`).
    UnselectedIdentifier,
    /// Active unexpired in-flight lease already held on the target record (`"live_lease_conflict"`, wire code `3_u8`).
    LiveLeaseConflict,
    /// Presented fencing token does not match the store's authoritative active grant (`"superseded_fencing_token"`, wire code `4_u8`).
    SupersededFencingToken,
    /// In-flight lease expired at or before observation without renewal (`"lease_lapsed"`, wire code `5_u8`).
    LeaseLapsed,
    /// Retry under an existing stage key presented a divergent input fingerprint or deduplication identity (`"key_payload_mismatch"`, wire code `6_u8`).
    KeyPayloadMismatch,
    /// Target namespaced record does not exist in the specified durable table (`"record_not_found"`, wire code `7_u8`).
    RecordNotFound,
    /// Operation requiring a settled outcome encountered an unsettled in-flight stage lease (`"record_not_settled"`, wire code `8_u8`).
    RecordNotSettled,
    /// Write or reclamation requiring an unsettled record encountered an already-settled record (`"record_already_settled"`, wire code `9_u8`).
    RecordAlreadySettled,
    /// Single-use claim-once settled output slot was already claimed and erased (`"already_claimed_single_use_output"`, wire code `10_u8`).
    AlreadyClaimedSingleUseOutput,
    /// Replay of a data-only observed outside-service settlement fact without stored errors (`"replayed_failure"`, wire code `11_u8`).
    ReplayedFailure,
}

/// Compile-time pre-custody disposition subset admitting by-move single-use input recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdempotencyStorePreCustodyDisposition {
    /// Payload, receipt, or protocol refusal with zero durable custody write (`"value_refusal"`).
    ValueRefusal,
    /// Store or adapter failure before single-use inputs enter durable store custody (`"pre_effect_failure"`).
    PreEffectFailure,
}

/// Compile-time post-custody disposition subset forbidding single-use input recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdempotencyStorePostCustodyDisposition {
    /// Failure observed after a durable settlement write committed (`"settled_post_effect_failure"`).
    SettledPostEffect,
    /// Failure while an unsettled lease or durability state remains under store custody (`"ambiguous_in_flight_failure"`).
    AmbiguousInFlight,
}

/// Compile-time single-use claim-once output custody subset (`OutputSlotCustodyMode::is_single_use() == true`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SingleUseOutputCustodyMode {
    /// Public single-use claim-once output slot (`"public_claim_once"` -> `PublicSingleUseClaimOnce`).
    PublicClaimOnce,
    /// Authenticated at-rest encrypted single-use claim-once output slot (`"encrypted_claim_once"` -> `EncryptedSingleUseClaimOnce`).
    EncryptedClaimOnce,
}

/// Compile-time universal receipt-refusal slot subset applicable across all eight [`IdempotencyStoreOperationKind`] variants.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdempotencyStoreUniversalSlotKind {
    /// Confining least-authority holder namespace slot.
    HolderNamespace,
    /// Durable record table-kind slot.
    TargetTable,
    /// Operation input form descriptor slot.
    OperationInputForm,
    /// Lease and retention timing-window policy slot.
    TimingWindow,
    /// Post-invoke emitted output form conformance slot.
    EmittedOutputForm,
}

/// Compile-time `StageLeasesAndOutcomes` store operation subset (`AcquireStageLease`..=`ClaimSingleUseOutputs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdempotencyStoreStageOperationKind {
    /// Stage lease acquisition or settled replay operation.
    AcquireStageLease,
    /// Key-only lapsed stage reclamation operation.
    ResumeStageByKey,
    /// Active stage lease renewal operation.
    RenewStageLease,
    /// Fenced stage settlement outcome write operation.
    SettleStageOutcome,
    /// Claim-once single-use output delivery operation.
    ClaimSingleUseOutputs,
}

/// Compile-time `StageLeasesAndOutcomes`-scoped receipt-refusal slot subset.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdempotencyStoreStageSlotKind {
    /// Stage input-fingerprint record slot.
    InputFingerprintRecord,
    /// Single-use custody slot batch.
    SingleUseCustodyBatch,
    /// External-service deduplication identity slot.
    ServiceDeduplicationSlot,
    /// Data-only settlement outcome record envelope slot.
    OutcomeRecordEnvelope,
}

/// Closed operation-scoped receipt-refusal target in one-to-one correspondence with every `(operation_kind, rejected_slot)` pair satisfying [`IdempotencyStoreSlotKind::admits_operation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OperationScopedReceiptSlot {
    /// Universal slot rejected on any [`IdempotencyStoreOperationKind`] (`8 * 5 = 40` pairs).
    Universal {
        /// Store operation rejecting the universal slot.
        operation_kind: IdempotencyStoreOperationKind,
        /// Rejected universal slot kind.
        rejected_slot: IdempotencyStoreUniversalSlotKind,
    },
    /// Stage-table slot rejected on a `StageLeasesAndOutcomes` operation (`5 * 4 = 20` pairs).
    StageTable {
        /// Stage-table operation rejecting the slot.
        stage_operation: IdempotencyStoreStageOperationKind,
        /// Rejected stage-table slot kind.
        rejected_slot: IdempotencyStoreStageSlotKind,
    },
    /// Run-level saga checkpoint slot rejected on `CheckpointSagaRun` (`1` pair).
    SagaProgressCheckpoint,
}

/// Uniquely owned, thread-safe, secret-free validation error returned by [`super`] identifier admissions, fallible refusal-context constructors, and [`super::IdempotencyStoreError::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdempotencyStoreErrorBuildReason {
    /// Boundary text matched no closed identifier spelling in `domain`.
    UnknownIdentifierName {
        /// Closed error-identifier domain rejecting `unrecognized_name`.
        domain: IdempotencyStoreErrorDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no closed identifier variant in `domain`.
    UnknownWireCode {
        /// Closed error-identifier domain rejecting `wire_code`.
        domain: IdempotencyStoreErrorDomain,
        /// Rejected wire code (`0_u8` or out-of-range).
        wire_code: u8,
    },
    /// `ReceiptFormRefusalContext` attributed `rejected_slot` to an inapplicable `operation_kind`.
    SlotNotApplicableToOperation {
        /// Store operation kind rejecting the slot attribution.
        operation_kind: IdempotencyStoreOperationKind,
        /// Inapplicable slot kind.
        rejected_slot: IdempotencyStoreSlotKind,
    },
    /// `StageIdempotencyKey::scope_kind` is not admitted by `table_kind`.
    ScopeNotAdmittedByTable {
        /// Target durable record table kind.
        table_kind: IdempotencyRecordTableKind,
        /// Rejected key execution scope kind.
        scope_kind: IdempotencyScopeKind,
    },
    /// Lease expiry timestamp was not strictly after the key's `issued_at_unix_millis`.
    LeaseExpiryNotAfterKeyIssue {
        /// Key issue timestamp in Unix milliseconds.
        issued_at_unix_millis: u64,
        /// Non-after rejected lease expiry timestamp in Unix milliseconds.
        lease_expires_at_unix_millis: u64,
    },
    /// `SupersededFencingTokenContext` received `presented_token == active_grant`.
    FencingTokenMatchesActiveGrant {
        /// Authoritative active grant fencing token matched by `presented_token`.
        active_grant: FencingToken,
    },
    /// `LeaseLapsedContext` observation timestamp preceded `lease_expires_at_unix_millis`.
    LeaseStillLiveAtObservation {
        /// Active lease expiry timestamp in Unix milliseconds.
        lease_expires_at_unix_millis: u64,
        /// Earlier observation timestamp in Unix milliseconds.
        observed_at_unix_millis: u64,
    },
    /// `KeyPayloadMismatchContext` received identical input fingerprints and deduplication identities.
    IdenticalKeyPayloadNotMismatched,
    /// Settlement or checkpoint timestamp causally preceded `issued_at_unix_millis`.
    SettlementPrecedesKeyIssue {
        /// Key issue timestamp in Unix milliseconds.
        issued_at_unix_millis: u64,
        /// Earlier rejected settlement or checkpoint timestamp in Unix milliseconds.
        settled_at_unix_millis: u64,
    },
    /// `RecordAlreadySettledContext` paired `None` `outcome_kind` with `StageLeasesAndOutcomes` or `Some(_)` with `SagaRuns`.
    OutcomeKindTableMismatch {
        /// Table kind whose `outcome_kind` presence invariant was violated.
        table_kind: IdempotencyRecordTableKind,
    },
    /// `AlreadyClaimedOutputContext` received a multi-use `OutputSlotCustodyMode` (`!is_single_use()`).
    MultiUseOutputCannotBeAlreadyClaimed {
        /// Multi-use output custody mode rejected by claim-once refusal context.
        custody_mode: OutputSlotCustodyMode,
    },
    /// `IdempotencyStoreRefusalDetail::try_replayed_failure` received an `OutputProducts` settlement record rather than `ObservedSettlement`.
    ReplayedFailureRequiresObservedSettlement,
    /// Post-custody disposition was paired with a pre-write family refusal detail or non-`EmittedOutputForm` `ReceiptFormRefusal`.
    RefusalDetailRequiresPreEffectOrValueDisposition {
        /// Post-custody disposition rejecting `refusal_kind`.
        disposition: IdempotencyStoreDisposition,
        /// Refusal kind requiring `ValueRefusal` or `PreEffectFailure`.
        refusal_kind: IdempotencyStoreRefusalKind,
    },
    /// Outer `IdempotencyStoreError::operation_kind` disagreed with `ReceiptFormRefusalContext::operation_kind`.
    OperationKindMismatch {
        /// Outer error operation kind.
        error_operation: IdempotencyStoreOperationKind,
        /// Inner `ReceiptFormRefusalContext` operation kind.
        detail_operation: IdempotencyStoreOperationKind,
    },
    /// `ReplayedFailure` was paired with non-empty `unconsumed_single_use_slots`.
    ReplayedFailureForbidsSingleUseRecovery {
        /// Rejected non-zero unconsumed single-use slot count.
        slot_count: usize,
    },
    /// `SettledPostEffectFailure` or `AmbiguousInFlightFailure` was paired with non-empty `unconsumed_single_use_slots`.
    SingleUseRecoveryForbiddenForDisposition {
        /// Post-custody disposition forbidding single-use input recovery.
        disposition: IdempotencyStoreDisposition,
        /// Rejected non-zero unconsumed single-use slot count.
        slot_count: usize,
    },
}
