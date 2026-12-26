//! Closed absent-sink policy, reconciliation-mode, resolution-kind, descriptor-conflict, and receipt-violation identifiers for [`super`].

/// Closed policy selecting how a key-only sink probe (`retry_alert: None`) handles an absent external receipt (`recorded_receipt: None`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v3, XA-04@v4, BRANCH-RECONCILE-ENUM-SPELLING, BRANCH-CLOSED-SET-ORDER
/// // Contract: OperatorEscalationAbsentSinkPolicy::ALL orders AwaitRetry before SettleNoEffect and maps each variant to its canonical snake-case spelling.
/// // Arrange: OperatorEscalationAbsentSinkPolicy::ALL.
/// // Act: inspect name() spellings and compare variants under Ord.
/// // Assert: spellings equal ["await_retry", "settle_no_effect"] and ALL[0] < ALL[1].
/// use operator_escalation_port::reconcile::OperatorEscalationAbsentSinkPolicy;
///
/// // Arrange
/// let all = OperatorEscalationAbsentSinkPolicy::ALL;
///
/// // Act
/// let spellings = all.map(OperatorEscalationAbsentSinkPolicy::name);
///
/// // Assert
/// assert_eq!(spellings, ["await_retry", "settle_no_effect"]);
/// assert!(all[0] < all[1]);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OperatorEscalationAbsentSinkPolicy {
    /// Keep the reclaimed `Resumable` lease active awaiting `retry_alert: Some(_)` completion (`"await_retry"`).
    AwaitRetry,
    /// Commit a data-only `ObservedSettlementFactKind::NoEffectObserved` record on a `KeyDeduplicated` member (`"settle_no_effect"`).
    SettleNoEffect,
}

/// Closed reconciliation request mode classifying targeted single-key reconciliation versus bounded lapsed-batch discovery and completion.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v3, XA-04@v4, BRANCH-RECONCILE-ENUM-SPELLING, BRANCH-CLOSED-SET-ORDER
/// // Contract: OperatorEscalationReconcileMode::ALL orders SingleKey before LapsedBatch and maps each variant to its canonical snake-case spelling.
/// // Arrange: OperatorEscalationReconcileMode::ALL.
/// // Act: inspect name() spellings and compare variants under Ord.
/// // Assert: spellings equal ["single_key", "lapsed_batch"] and ALL[0] < ALL[1].
/// use operator_escalation_port::reconcile::OperatorEscalationReconcileMode;
///
/// // Arrange
/// let all = OperatorEscalationReconcileMode::ALL;
///
/// // Act
/// let spellings = all.map(OperatorEscalationReconcileMode::name);
///
/// // Assert
/// assert_eq!(spellings, ["single_key", "lapsed_batch"]);
/// assert!(all[0] < all[1]);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OperatorEscalationReconcileMode {
    /// Targeted single-key reconciliation (`"single_key"`).
    SingleKey,
    /// Bounded `StageLeasesAndOutcomes` lapsed-batch scan and reconciliation (`"lapsed_batch"`).
    LapsedBatch,
}

/// Closed per-record reconciliation outcome classifier for typed control-surface inspection and adapter reporting.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v3, XA-04@v4, BRANCH-RECONCILE-ENUM-SPELLING, BRANCH-CLOSED-SET-ORDER
/// // Contract: EscalationReconcileResolutionKind::ALL is strictly ascending under Ord and maps each variant to its canonical snake-case spelling.
/// // Arrange: EscalationReconcileResolutionKind::ALL.
/// // Act: inspect name() spellings and verify strict ascending Ord.
/// // Assert: spellings match all four variants and adjacent elements are strictly ascending.
/// use operator_escalation_port::reconcile::EscalationReconcileResolutionKind;
///
/// // Arrange
/// let all = EscalationReconcileResolutionKind::ALL;
///
/// // Act
/// let spellings = all.map(EscalationReconcileResolutionKind::name);
///
/// // Assert
/// assert_eq!(
///     spellings,
///     [
///         "settled_replay",
///         "receipt_committed",
///         "no_effect_settled",
///         "retry_pending",
///     ]
/// );
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EscalationReconcileResolutionKind {
    /// Already-settled durable `OutputProducts` acknowledgement receipt replayed (`"settled_replay"`).
    SettledReplay,
    /// Reclaimed lease reconciled and committed a validated acknowledgement receipt (`"receipt_committed"`).
    ReceiptCommitted,
    /// Reclaimed lease observed absent sink state and settled data-only `NoEffectObserved` (`"no_effect_settled"`).
    NoEffectSettled,
    /// Reclaimed lease observed absent sink state under `AwaitRetry` leaving the lease active (`"retry_pending"`).
    RetryPending,
}

/// Closed field classifier typing disagreements between caller-supplied [`crate::acceptance::EscalationUpstreamDescriptorBindings`] and projected alert or deduplication descriptors.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v3, XA-04@v4, BRANCH-RECONCILE-ENUM-SPELLING, BRANCH-CLOSED-SET-ORDER
/// // Contract: EscalationDescriptorConflictField::ALL orders all twelve descriptor fields strictly ascending with canonical snake-case spellings.
/// // Arrange: EscalationDescriptorConflictField::ALL.
/// // Act: inspect name() spellings and verify strict ascending Ord.
/// // Assert: ALL has 12 variants starting at "key_scope" and ending at "claim_voucher" in strictly ascending Ord order.
/// use operator_escalation_port::reconcile::EscalationDescriptorConflictField;
///
/// // Arrange
/// let all = EscalationDescriptorConflictField::ALL;
///
/// // Act
/// let spellings = all.map(EscalationDescriptorConflictField::name);
///
/// // Assert
/// assert_eq!(spellings.len(), 12);
/// assert_eq!(spellings[0], "key_scope");
/// assert_eq!(spellings[11], "claim_voucher");
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EscalationDescriptorConflictField {
    /// Disagreement on `key_scope_kind` (`"key_scope"`).
    KeyScope,
    /// Disagreement on `durable_job_state` (`"durable_job_state"`).
    DurableJobState,
    /// Disagreement on `custodied_secret_form` (`"custodied_secret"`).
    CustodiedSecret,
    /// Disagreement on `custodied_single_use_form` (`"custodied_single_use"`).
    CustodiedSingleUse,
    /// Disagreement on `content_commitment_root_form` (`"content_commitment_root"`).
    ContentCommitmentRoot,
    /// Disagreement on `caip2_namespace` (`"caip2_namespace"`).
    Caip2Namespace,
    /// Disagreement on `principal_form` (`"principal"`).
    Principal,
    /// Disagreement on `entitlement_form` (`"entitlement"`).
    Entitlement,
    /// Disagreement on `handshake_key_commitment_form` (`"handshake_key_commitment"`).
    HandshakeKeyCommitment,
    /// Disagreement on `credential_form` (`"credential"`).
    Credential,
    /// Disagreement on `signed_intent_form` (`"signed_intent"`).
    SignedIntent,
    /// Disagreement on `claim_voucher_form` (`"claim_voucher"`).
    ClaimVoucher,
}

/// Closed classifier typing post-reconcile or replay acknowledgement-receipt invariant violations ahead of durable outcome settlement.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v3, XA-04@v4, BRANCH-RECONCILE-ENUM-SPELLING, BRANCH-CLOSED-SET-ORDER
/// // Contract: ReconciledReceiptViolationKind::ALL orders all five violation kinds strictly ascending with canonical snake-case spellings.
/// // Arrange: ReconciledReceiptViolationKind::ALL.
/// // Act: inspect name() spellings and verify strict ascending Ord.
/// // Assert: spellings match all five variants and ALL is strictly ascending under Ord.
/// use operator_escalation_port::reconcile::ReconciledReceiptViolationKind;
///
/// // Arrange
/// let all = ReconciledReceiptViolationKind::ALL;
///
/// // Act
/// let spellings = all.map(ReconciledReceiptViolationKind::name);
///
/// // Assert
/// assert_eq!(
///     spellings,
///     [
///         "form_descriptor_mismatch",
///         "idempotency_key_mismatch",
///         "alert_fingerprint_mismatch",
///         "fencing_token_mismatch_on_new_record",
///         "unexpected_new_record_without_retry_alert",
///     ]
/// );
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReconciledReceiptViolationKind {
    /// Emitted acknowledgement receipt form descriptor disagreed with `accepted_forms.emitted_receipt_form` (`"form_descriptor_mismatch"`).
    FormDescriptorMismatch,
    /// Decoded acknowledgement receipt `idempotency_key` disagreed with the target `stage_key` (`"idempotency_key_mismatch"`).
    IdempotencyKeyMismatch,
    /// Decoded acknowledgement receipt `alert_fingerprint` disagreed with the recorded stage fingerprint (`"alert_fingerprint_mismatch"`).
    AlertFingerprintMismatch,
    /// Newly recorded acknowledgement receipt carried a `fencing_token` differing from `active_fencing_token` (`"fencing_token_mismatch_on_new_record"`).
    FencingTokenMismatchOnNewRecord,
    /// Key-only sink probe (`retry_alert: None`) returned `EscalationRecordDisposition::NewlyRecorded` (`"unexpected_new_record_without_retry_alert"`).
    UnexpectedNewRecordWithoutRetryAlert,
}
