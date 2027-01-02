//! Closed slot-form sum, validated receipt-form and key-payload mismatch value objects, refusal details, opaque member-source carrier, and constructor validation error for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, ObservedSettlementOutcome,
};

use crate::declaration::{
    FirstFinderDeclaredSlotKind, FirstFinderStageIdentifier, FirstFinderStageInputForm,
    FirstFinderStageOutputForm,
};

use super::interface_identifiers::{
    FirstFinderRefusalDetailKind, FirstFinderStageDisposition, FirstFinderStageErrorDomain,
};

/// Closed slot-form sum unifying all four First Finder input slot forms and emitted output slot forms.
///
/// # Examples
///
/// ```
/// // Covers: FF-01, FF-02, BRANCH-SLOT-FORM-INPUT-KIND, BRANCH-SLOT-FORM-OUTPUT-KIND, BRANCH-RECEIPT-FORM-COMPARE-OR-TRY-NEW-IDENTICAL, BRANCH-RECEIPT-FORM-COMPARE-OR-TRY-NEW-MISMATCHED
/// // Contract: FirstFinderStageSlotForm derives its declared slot kind and compares expected vs actual forms into Matched or validated Mismatched.
/// // Arrange: a ForegroundIngest input slot form and a ForegroundCasServed output slot form.
/// // Act: inspect slot_kind() on both forms and call compare_receipt_form() for equal and distinct pairs.
/// // Assert: slot kinds equal ForegroundIngest and EmittedOutput, equal forms return Matched, and distinct forms return Mismatched deriving slot_kind from expected_form.
/// use first_finder_stage_port::declaration::{
///     ContentByteLimitPolicy, FirstFinderDeclaredSlotKind, FirstFinderStageInputForm,
///     FirstFinderStageOutputForm, ForegroundIngestInputForm,
///     ForegroundIngestInputFormConstructorParams, MAX_FIRST_FINDER_FRAME_BYTES,
///     MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
/// };
/// use first_finder_stage_port::error::{
///     FirstFinderSlotFormComparison, FirstFinderStageSlotForm,
/// };
/// use protocol_products::compatibility_suite::UpstreamAttestationPresence;
/// use protocol_products::key_commitment::SignatureSchemeId;
/// use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};
///
/// // Arrange
/// let root_form = MerkleRootForm::PlaintextPublic {
///     codec_kind: MerkleCodecKind::EvmAbi,
/// };
/// let ingest = ForegroundIngestInputForm::try_new(ForegroundIngestInputFormConstructorParams {
///     plaintext_root_form: root_form,
///     upstream_attestation_presence: UpstreamAttestationPresence::SignedSourceStatement,
///     attestation_scheme: Some(SignatureSchemeId::EcdsaP256),
///     content_byte_limit_policy: ContentByteLimitPolicy::Unbounded,
///     max_verified_slice_bytes: MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
///     max_frame_bytes: MAX_FIRST_FINDER_FRAME_BYTES,
/// })?;
/// let input_slot = FirstFinderStageSlotForm::Input(
///     FirstFinderStageInputForm::ForegroundIngest(ingest),
/// );
/// let output_slot = FirstFinderStageSlotForm::Output(
///     FirstFinderStageOutputForm::ForegroundCasServed {
///         plaintext_root_form: root_form,
///         upstream_attestation_presence: UpstreamAttestationPresence::SignedSourceStatement,
///     },
/// );
///
/// // Act
/// let input_kind = input_slot.slot_kind();
/// let output_kind = output_slot.slot_kind();
/// let matched = input_slot.compare_receipt_form(input_slot);
/// let mismatched = input_slot.compare_receipt_form(output_slot);
///
/// // Assert
/// assert_eq!(input_kind, FirstFinderDeclaredSlotKind::ForegroundIngest);
/// assert_eq!(output_kind, FirstFinderDeclaredSlotKind::EmittedOutput);
/// assert_eq!(matched, FirstFinderSlotFormComparison::Matched(input_slot));
/// match mismatched {
///     FirstFinderSlotFormComparison::Mismatched(mismatch) => {
///         assert_eq!(mismatch.slot_kind(), FirstFinderDeclaredSlotKind::ForegroundIngest);
///         assert_eq!(mismatch.expected_form(), input_slot);
///         assert_eq!(mismatch.actual_form(), output_slot);
///     }
///     FirstFinderSlotFormComparison::Matched(_) => panic!("expected Mismatched comparison"),
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderStageSlotForm {
    /// Declared input slot form descriptor across all four First Finder input slots.
    Input(FirstFinderStageInputForm),
    /// Declared emitted output slot form descriptor.
    Output(FirstFinderStageOutputForm),
}

/// Closed comparison sum returned by [`FirstFinderStageSlotForm::compare_receipt_form`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderSlotFormComparison {
    /// Expected and actual slot form descriptors matched identically.
    Matched(FirstFinderStageSlotForm),
    /// Expected and actual slot form descriptors differed, producing a validated [`FirstFinderReceiptFormMismatch`].
    Mismatched(FirstFinderReceiptFormMismatch),
}

/// Boundary constructor parameters for [`FirstFinderReceiptFormMismatch::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirstFinderReceiptFormMismatchConstructorParams {
    /// Expected closed slot form descriptor whose derived slot kind governs the mismatch.
    pub expected_form: FirstFinderStageSlotForm,
    /// Actual closed slot form descriptor observed at receipt validation (must differ from `expected_form`).
    pub actual_form: FirstFinderStageSlotForm,
}

/// Two-arm boundary constructor return alias for [`FirstFinderReceiptFormMismatch::try_new`].
pub type FirstFinderReceiptFormMismatchReturn =
    Result<FirstFinderReceiptFormMismatch, FirstFinderStageErrorValidationError>;

/// Validated non-vacuous receipt form mismatch guaranteeing `expected_form != actual_form`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirstFinderReceiptFormMismatch {
    pub(super) expected_form: FirstFinderStageSlotForm,
    pub(super) actual_form: FirstFinderStageSlotForm,
}

/// Comparison parameters consumed by [`FirstFinderKeyPayloadMismatch::compare_fingerprints`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirstFinderKeyPayloadComparisonParams {
    /// Narrowed non-`SagaRun` execution idempotency key under check.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Recorded expected secret-safe `KMAC256` input fingerprint bound to `idempotency_key`.
    pub expected_fingerprint: InputFingerprint,
    /// Actual secret-safe `KMAC256` input fingerprint computed for the incoming call.
    pub actual_fingerprint: InputFingerprint,
}

/// Closed comparison sum returned by [`FirstFinderKeyPayloadMismatch::compare_fingerprints`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderKeyPayloadComparison {
    /// Expected and actual secret-safe `KMAC256` fingerprints matched identically.
    Matched {
        /// Execution idempotency key whose payload fingerprint matched.
        idempotency_key: ExecutionStageIdempotencyKey,
        /// Matching secret-safe `KMAC256` input fingerprint.
        fingerprint: InputFingerprint,
    },
    /// Expected and actual secret-safe `KMAC256` fingerprints differed, producing a validated [`FirstFinderKeyPayloadMismatch`].
    Mismatched(FirstFinderKeyPayloadMismatch),
}

/// Boundary constructor parameters for [`FirstFinderKeyPayloadMismatch::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirstFinderKeyPayloadMismatchConstructorParams {
    /// Narrowed non-`SagaRun` execution idempotency key reused with a divergent payload.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Recorded expected secret-safe `KMAC256` input fingerprint bound to `idempotency_key`.
    pub expected_fingerprint: InputFingerprint,
    /// Actual secret-safe `KMAC256` input fingerprint observed (must differ from `expected_fingerprint`).
    pub actual_fingerprint: InputFingerprint,
}

/// Two-arm boundary constructor return alias for [`FirstFinderKeyPayloadMismatch::try_new`].
pub type FirstFinderKeyPayloadMismatchReturn =
    Result<FirstFinderKeyPayloadMismatch, FirstFinderStageErrorValidationError>;

/// Validated non-vacuous key-payload fingerprint mismatch guaranteeing `expected_fingerprint != actual_fingerprint` (`FF-03`, `FF-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirstFinderKeyPayloadMismatch {
    pub(super) idempotency_key: ExecutionStageIdempotencyKey,
    pub(super) expected_fingerprint: InputFingerprint,
    pub(super) actual_fingerprint: InputFingerprint,
}

/// Closed family-level refusal detail carrying zero concrete variants, zero stored error objects, zero error codes, and zero raw secret bytes (`FF-03`, `FF-07`).
///
/// # Examples
///
/// ```
/// // Covers: FF-03, FF-07, BRANCH-REFUSAL-DETAIL-PRE-EFFECT-VALUE-REFUSAL, BRANCH-REFUSAL-DETAIL-LIVE-LEASE-CONFLICT, BRANCH-REFUSAL-DETAIL-SETTLED-REPLAY-OR-CLAIMED
/// // Contract: FirstFinderStageRefusalDetail projects its kind, admits only compatible dispositions, and forbids unconsumed inputs strictly on ReplayedFailure and AlreadyClaimedSingleUseOutput.
/// // Arrange: an UnselectedIdentifier detail, a LiveLeaseConflict detail, and an AlreadyClaimedSingleUseOutput detail.
/// // Act: query kind(), admits_disposition(), and forbids_unconsumed_inputs() across all three refusal details.
/// // Assert: UnselectedIdentifier admits solely ValueRefusal and permits recovery, LiveLeaseConflict admits solely PreEffectFailure and permits recovery, and AlreadyClaimedSingleUseOutput admits ValueRefusal and SettledPostEffectFailure while forbidding recovery.
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, FencingToken,
///     STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
/// };
/// use first_finder_stage_port::declaration::FirstFinderStageIdentifier;
/// use first_finder_stage_port::error::{
///     FirstFinderRefusalDetailKind, FirstFinderStageDisposition, FirstFinderStageRefusalDetail,
/// };
///
/// // Arrange
/// let key = ExecutionStageIdempotencyKey::try_new(
///     ExecutionStageIdempotencyKeyConstructorParams {
///         scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_000,
///     },
/// )?;
/// let unselected = FirstFinderStageRefusalDetail::UnselectedIdentifier {
///     identifier: FirstFinderStageIdentifier::Bootstrap,
/// };
/// let lease_conflict = FirstFinderStageRefusalDetail::LiveLeaseConflict {
///     idempotency_key: key,
///     active_fencing_token: FencingToken::initial(),
/// };
/// let claimed = FirstFinderStageRefusalDetail::AlreadyClaimedSingleUseOutput {
///     idempotency_key: key,
///     output_slot_index: 0,
/// };
///
/// // Act
/// let unselected_kind = unselected.kind();
/// let unselected_admits_value = unselected.admits_disposition(FirstFinderStageDisposition::ValueRefusal);
/// let unselected_admits_pre = unselected.admits_disposition(FirstFinderStageDisposition::PreEffectFailure);
/// let unselected_forbids_recovery = unselected.forbids_unconsumed_inputs();
/// let lease_kind = lease_conflict.kind();
/// let lease_admits_pre = lease_conflict.admits_disposition(FirstFinderStageDisposition::PreEffectFailure);
/// let lease_admits_value = lease_conflict.admits_disposition(FirstFinderStageDisposition::ValueRefusal);
/// let lease_forbids_recovery = lease_conflict.forbids_unconsumed_inputs();
/// let claimed_kind = claimed.kind();
/// let claimed_admits_value = claimed.admits_disposition(FirstFinderStageDisposition::ValueRefusal);
/// let claimed_admits_settled = claimed.admits_disposition(FirstFinderStageDisposition::SettledPostEffectFailure);
/// let claimed_admits_pre = claimed.admits_disposition(FirstFinderStageDisposition::PreEffectFailure);
/// let claimed_forbids_recovery = claimed.forbids_unconsumed_inputs();
///
/// // Assert
/// assert_eq!(unselected_kind, FirstFinderRefusalDetailKind::UnselectedIdentifier);
/// assert!(unselected_admits_value);
/// assert!(!unselected_admits_pre);
/// assert!(!unselected_forbids_recovery);
///
/// assert_eq!(lease_kind, FirstFinderRefusalDetailKind::LiveLeaseConflict);
/// assert!(lease_admits_pre);
/// assert!(!lease_admits_value);
/// assert!(!lease_forbids_recovery);
///
/// assert_eq!(
///     claimed_kind,
///     FirstFinderRefusalDetailKind::AlreadyClaimedSingleUseOutput
/// );
/// assert!(claimed_admits_value);
/// assert!(claimed_admits_settled);
/// assert!(!claimed_admits_pre);
/// assert!(claimed_forbids_recovery);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirstFinderStageRefusalDetail {
    /// Pre-decode receipt form mismatch naming validated expected vs actual closed slot form descriptors.
    ReceiptFormRefusal(Box<FirstFinderReceiptFormMismatch>),
    /// Invocation targeting a closed member identifier absent from admitted call dependencies.
    UnselectedIdentifier {
        /// Closed member identifier absent from the wired dependency map.
        identifier: FirstFinderStageIdentifier,
    },
    /// Retry of an already-settled failure carrying only a data-only settlement observation.
    ReplayedFailure {
        /// Lease-fenced data-only settlement outcome record without any reconstructed member error.
        outcome: ObservedSettlementOutcome,
    },
    /// Pre-effect durable store conflict against a live fencing-token lease held by an active execution (`FF-03`, `FF-07`).
    LiveLeaseConflict {
        /// Narrowed non-`SagaRun` execution idempotency key with an active lease.
        idempotency_key: ExecutionStageIdempotencyKey,
        /// Authoritative active [`FencingToken`] held by the live lease owner.
        active_fencing_token: FencingToken,
    },
    /// Reuse of an idempotency key with a differing secret-safe `KMAC256` input fingerprint (`FF-03`, `FF-07`).
    KeyPayloadMismatch(Box<FirstFinderKeyPayloadMismatch>),
    /// Duplicate claim against a settled single-use output slot already delivered by move once (`FF-03`, `FF-07`).
    AlreadyClaimedSingleUseOutput {
        /// Narrowed non-`SagaRun` execution idempotency key owning the claimed output slot.
        idempotency_key: ExecutionStageIdempotencyKey,
        /// Zero-based settled output slot index already claimed once.
        output_slot_index: u16,
    },
}

/// Narrowed `ValueRefusal` refusal-detail subset admitting pre-effect single-use input recovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirstFinderValueRefusalDetail {
    /// Pre-decode receipt form mismatch naming validated expected vs actual closed slot form descriptors.
    ReceiptFormRefusal(Box<FirstFinderReceiptFormMismatch>),
    /// Invocation targeting a closed member identifier absent from admitted call dependencies.
    UnselectedIdentifier {
        /// Closed member identifier absent from the wired dependency map.
        identifier: FirstFinderStageIdentifier,
    },
    /// Reuse of an idempotency key with a differing secret-safe `KMAC256` input fingerprint (`FF-03`, `FF-07`).
    KeyPayloadMismatch(Box<FirstFinderKeyPayloadMismatch>),
}

/// Narrowed settled-refusal detail subset forbidding unconsumed single-use input recovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirstFinderSettledRefusalDetail {
    /// Retry of an already-settled failure carrying only a data-only settlement observation.
    ReplayedFailure {
        /// Lease-fenced data-only settlement outcome record without any reconstructed member error.
        outcome: ObservedSettlementOutcome,
    },
    /// Duplicate claim against a settled single-use output slot already delivered by move once (`FF-03`, `FF-07`).
    AlreadyClaimedSingleUseOutput {
        /// Narrowed non-`SagaRun` execution idempotency key owning the claimed output slot.
        idempotency_key: ExecutionStageIdempotencyKey,
        /// Zero-based settled output slot index already claimed once.
        output_slot_index: u16,
    },
}

/// Uniquely owned thread-safe opaque concrete or adapter member error source carrying zero `Arc`/`Rc` handles.
pub type FirstFinderStageMemberSource = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Closed move-only family-level error cause carrying either an opaque member source or a closed family refusal detail.
pub enum FirstFinderStageErrorCause {
    /// Concrete or adapter member error preserved unchanged for typed reference downcasting.
    MemberSource(FirstFinderStageMemberSource),
    /// Closed family-level refusal detail where no live member error exists.
    RefusalDetail(FirstFinderStageRefusalDetail),
}

/// Uniquely owned secret-free thread-safe constructor and boundary-admission validation error for [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirstFinderStageErrorValidationError {
    /// Boundary text name did not match any closed variant in `domain`.
    UnknownIdentifierName {
        /// Closed identifier domain whose boundary text admission refused `unrecognized_name`.
        domain: FirstFinderStageErrorDomain,
        /// Unrecognized boundary text spelling.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code did not match any closed variant in `domain` (including reserved `0_u8`).
    UnknownWireCode {
        /// Closed identifier domain whose wire-code admission refused `wire_code`.
        domain: FirstFinderStageErrorDomain,
        /// Unrecognized or reserved wire code byte.
        wire_code: u8,
    },
    /// All eight single-use recovery slots were empty in [`super::FirstFinderStageUnconsumedInputs::try_new`].
    EmptyUnconsumedInputsBundle,
    /// An empty vector was supplied to [`super::NonEmptyRecoveredPieceGroupKeys::try_new`].
    EmptyRecoveredPieceGroupKeys,
    /// An empty vector was supplied to [`super::NonEmptyRecoveredEncapsulatedKeys::try_new`].
    EmptyRecoveredEncapsulatedKeys,
    /// An empty vector was supplied to [`super::NonEmptyRecoveredSignedIntents::try_new`].
    EmptyRecoveredSignedIntents,
    /// Recovered piece-group key vector length exceeded [`super::MAX_RECOVERED_PIECE_GROUP_KEYS`].
    RecoveredPieceGroupKeyCountExceedsMaximum {
        /// Observed length of the rejected piece-group key vector.
        actual_count: usize,
        /// Inclusive maximum admitted count (`MAX_RECOVERED_PIECE_GROUP_KEYS`).
        max_count: usize,
    },
    /// Recovered encapsulated-key vector length exceeded [`super::MAX_RECOVERED_ENCAPSULATED_KEYS`].
    RecoveredEncapsulatedKeyCountExceedsMaximum {
        /// Observed length of the rejected encapsulated-key vector.
        actual_count: usize,
        /// Inclusive maximum admitted count (`MAX_RECOVERED_ENCAPSULATED_KEYS`).
        max_count: usize,
    },
    /// Recovered signed-intent vector length exceeded [`super::MAX_RECOVERED_SIGNED_INTENTS`].
    RecoveredSignedIntentCountExceedsMaximum {
        /// Observed length of the rejected signed-intent vector.
        actual_count: usize,
        /// Inclusive maximum admitted count (`MAX_RECOVERED_SIGNED_INTENTS`).
        max_count: usize,
    },
    /// Disposition and family-level refusal detail pairing is disallowed by the family error contract.
    IncompatibleRefusalDetailDisposition {
        /// Requested concrete-independent failure disposition.
        disposition: FirstFinderStageDisposition,
        /// Refusal detail kind incompatible with `disposition`.
        detail_kind: FirstFinderRefusalDetailKind,
    },
    /// Receipt-form mismatch constructor received identical expected and actual slot forms.
    IdenticalReceiptFormExpectedAndActual {
        /// Derived declared slot kind of the identical form.
        slot_kind: FirstFinderDeclaredSlotKind,
        /// Identical slot form descriptor supplied as both expected and actual.
        form: Box<FirstFinderStageSlotForm>,
    },
    /// Key-payload mismatch constructor received identical expected and actual fingerprints.
    IdenticalKeyPayloadMismatchFingerprints {
        /// Execution idempotency key whose expected and actual fingerprints were identical.
        idempotency_key: Box<ExecutionStageIdempotencyKey>,
    },
    /// Unconsumed single-use inputs were attached to an in-flight or settled disposition that forbids recovery.
    UnconsumedInputsDisallowedForDisposition {
        /// Post-effect or in-flight disposition forbidding single-use input recovery.
        disposition: FirstFinderStageDisposition,
    },
    /// Unconsumed single-use inputs were attached to a settled refusal detail (`ReplayedFailure` or `AlreadyClaimedSingleUseOutput`) that forbids recovery.
    UnconsumedInputsDisallowedForRefusalDetail {
        /// Refusal detail kind forbidding single-use input recovery.
        detail_kind: FirstFinderRefusalDetailKind,
    },
}
