//! Closed swarm transport failure identifiers, receipt-form mismatch and object-scope descriptors, resumable piece-window progress, family refusal details, move-only opaque member-source error [`TransportError`], and [`TransportErrorValidationError`] for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, SettlementOutcomeEnvelope, StageIdempotencyKey,
};
use protocol_products::deployment_identity::{DeploymentId, ParameterSetDigest};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRoot};
use protocol_products::piece_geometry::{PieceGeometryForm, PieceIndex};
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind};

use crate::declaration::{
    TransportCapabilityField, TransportDeclarationError, TransportIdentifier, TransportInputSlot,
    TransportObjectKind, TransportOperationKind, TransportSlotRelation,
    TransportTransferEnvelopeForm, TransportVerifiedOutputForm,
};

/// Internal two-arm admission return alias for closed error identifier helpers in [`super`].
pub(super) type InternalAdmissionReturn<T> = Result<T, TransportErrorValidationError>;

/// Marker confirming [`TransportRefusalDetail`] passed detail-level invariant checks.
pub(super) struct ValidateRefusalDetailInvariantsSuccessReturn;

/// Two-arm outcome returned by internal [`TransportRefusalDetail`] invariant validation in [`super`].
pub(super) type ValidateRefusalDetailInvariantsReturn =
    Result<ValidateRefusalDetailInvariantsSuccessReturn, TransportErrorValidationError>;

/// Closed identifier naming every identifier domain in [`super`] for typed unknown-name and unknown-wire-code boundary refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportErrorDomain {
    /// Closed [`TransportErrorDomain`] domain (`"domain"`, wire code `1`).
    Domain,
    /// Closed [`TransportDisposition`] domain (`"disposition"`, wire code `2`).
    Disposition,
    /// Closed [`TransportReceiptBoundary`] domain (`"receipt_boundary"`, wire code `3`).
    ReceiptBoundary,
    /// Closed [`TransportPieceVerificationFailureReason`] domain (`"piece_verification_failure_reason"`, wire code `4`).
    PieceVerificationFailureReason,
    /// Closed [`TransportInterruptionReason`] domain (`"interruption_reason"`, wire code `5`).
    InterruptionReason,
}

/// Two-arm boundary admission return type for [`TransportErrorDomain`].
pub type TransportErrorDomainAdmissionReturn =
    Result<TransportErrorDomain, TransportErrorValidationError>;

/// Concrete-independent failure disposition classifying swarm transport and piece-verification failures (`SW-01`, `SW-06`).
///
/// # Examples
///
/// ```
/// // Covers: SW-01, SW-06, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-DISPOSITION-RESUMABLE-PRE-EFFECT-STATE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// // Contract: TransportDisposition maps each closed variant to a distinct canonical spelling, nonzero wire code, and pre-effect resumability verdict that round-trips boundary admission.
/// // Arrange: TransportDisposition::ValueRefusal, PreEffectFailure, SettledPostEffectFailure, and AmbiguousInFlightFailure.
/// // Act: project name, wire_code, and preserves_resumable_pre_effect_state, and admit back via try_from_name and try_from_wire_code.
/// // Assert: ValueRefusal and PreEffectFailure preserve resumable pre-effect state while post- and in-flight dispositions do not, and spellings and wire codes round-trip.
/// use transport_port::error::{TransportDisposition, TransportErrorValidationError};
///
/// // Arrange
/// let refusal = TransportDisposition::ValueRefusal;
/// let pre_effect = TransportDisposition::PreEffectFailure;
/// let settled = TransportDisposition::SettledPostEffectFailure;
/// let ambiguous = TransportDisposition::AmbiguousInFlightFailure;
///
/// // Act
/// let admitted_by_name = TransportDisposition::try_from_name(pre_effect.name())?;
/// let admitted_by_code = TransportDisposition::try_from_wire_code(settled.wire_code())?;
///
/// // Assert
/// assert_eq!(refusal.name(), "value_refusal");
/// assert_eq!(refusal.wire_code(), 1_u8);
/// assert!(refusal.preserves_resumable_pre_effect_state());
/// assert!(pre_effect.preserves_resumable_pre_effect_state());
/// assert!(!settled.preserves_resumable_pre_effect_state());
/// assert!(!ambiguous.preserves_resumable_pre_effect_state());
/// assert_eq!(admitted_by_name, TransportDisposition::PreEffectFailure);
/// assert_eq!(admitted_by_code, TransportDisposition::SettledPostEffectFailure);
/// # Ok::<(), TransportErrorValidationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportDisposition {
    /// Payload, capability, receipt-form, or piece-verification refusal before any effect or byte storage (`"value_refusal"`, wire code `1`).
    ValueRefusal,
    /// Pre-effect transport or peer interruption leaving resumable transfer state intact (`"pre_effect_failure"`, wire code `2`).
    PreEffectFailure,
    /// Observed failure after an effect settled (`"settled_post_effect_failure"`, wire code `3`).
    SettledPostEffectFailure,
    /// Failure while an effect is in flight and unsettled (`"ambiguous_in_flight_failure"`, wire code `4`).
    AmbiguousInFlightFailure,
}

/// Two-arm boundary admission return type for [`TransportDisposition`].
pub type TransportDispositionAdmissionReturn =
    Result<TransportDisposition, TransportErrorValidationError>;

/// Closed receipt-validation boundary identifier distinguishing input-envelope, input-slot, and emitted-output checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportReceiptBoundary {
    /// Pre-decode input transfer-envelope form boundary (`"input_envelope"`, wire code `1`).
    InputEnvelope,
    /// Per-slot capability or cross-slot relation boundary (`"input_slot"`, wire code `2`).
    InputSlot,
    /// Post-call emitted verified output boundary (`"emitted_output"`, wire code `3`).
    EmittedOutput,
}

/// Two-arm boundary admission return type for [`TransportReceiptBoundary`].
pub type TransportReceiptBoundaryAdmissionReturn =
    Result<TransportReceiptBoundary, TransportErrorValidationError>;

/// Closed reason identifier classifying why received piece or slice bytes failed streaming Merkle verification before entering storage (`SW-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportPieceVerificationFailureReason {
    /// Bao or streaming Merkle branch proof failed against the authenticated `MerkleRoot` (`"streaming_merkle_path_mismatch"`, wire code `1`).
    StreamingMerklePathMismatch,
    /// Trailing leaf byte length disagreed with the committed object extent (`"final_leaf_byte_length_mismatch"`, wire code `2`).
    FinalLeafByteLengthMismatch,
    /// Verified slices failed to cover the exact piece byte span (`"piece_span_coverage_mismatch"`, wire code `3`).
    PieceSpanCoverageMismatch,
    /// Slice root or total byte extent disagreed with the target object (`"object_root_or_extent_disagreement"`, wire code `4`).
    ObjectRootOrExtentDisagreement,
}

/// Two-arm boundary admission return type for [`TransportPieceVerificationFailureReason`].
pub type TransportPieceVerificationFailureReasonAdmissionReturn =
    Result<TransportPieceVerificationFailureReason, TransportErrorValidationError>;

/// Closed reason identifier classifying why a network acquisition or seed-staging call halted cleanly at a verified piece boundary (`SW-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportInterruptionReason {
    /// Remote swarm peer disconnected mid-window (`"peer_disconnected"`, wire code `1`).
    PeerDisconnected,
    /// Bounded process-boundary call deadline elapsed (`"call_deadline_elapsed"`, wire code `2`).
    CallDeadlineElapsed,
    /// Caller or shutdown token cancelled the transfer (`"transfer_cancelled"`, wire code `3`).
    TransferCancelled,
    /// Every candidate peer in the bounded peer set became unreachable (`"no_reachable_candidate_peers"`, wire code `4`).
    NoReachableCandidatePeers,
}

/// Two-arm boundary admission return type for [`TransportInterruptionReason`].
pub type TransportInterruptionReasonAdmissionReturn =
    Result<TransportInterruptionReason, TransportErrorValidationError>;

/// Closed pre-decode input, capability, cross-slot relation, and post-call output form mismatch descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportReceiptFormMismatch {
    /// Pre-decode input transfer-envelope form disagreed with stage plan parameters.
    InputEnvelopeForm {
        /// Expected [`TransportTransferEnvelopeForm`] fixed by admitted stage plan parameters.
        expected_form: TransportTransferEnvelopeForm,
        /// Actual [`TransportTransferEnvelopeForm`] carried on the received envelope.
        actual_form: TransportTransferEnvelopeForm,
    },
    /// Input-slot form violated a declared member capability field.
    InputSlotCapability {
        /// Offending [`TransportInputSlot`].
        slot: TransportInputSlot,
        /// Violated [`TransportCapabilityField`] on the member declaration.
        capability_field: TransportCapabilityField,
    },
    /// Cross-slot provenance or geometry relation failed across input slots.
    SlotRelation {
        /// Violated [`TransportSlotRelation`].
        violated_relation: TransportSlotRelation,
    },
    /// Emitted output form descriptor disagreed with the stage's computed output form.
    OutputEnvelopeForm {
        /// Expected [`TransportVerifiedOutputForm`] computed from plan parameters and input forms.
        expected_form: TransportVerifiedOutputForm,
        /// Actual [`TransportVerifiedOutputForm`] emitted by the member.
        actual_form: TransportVerifiedOutputForm,
    },
}

/// Closed swarm-object target identity scope isolating ciphertext and per-parameter-set header-sidecar failures (`SW-01`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TransportObjectErrorScope {
    /// Registry-assigned `DeploymentId`-scoped ciphertext swarm object.
    DeploymentCiphertext {
        /// Owning deployment identifier product.
        deployment_id: DeploymentId,
        /// Authenticated `bytes64` [`MerkleRoot`] of the ciphertext object.
        object_root: MerkleRoot,
    },
    /// Independent `(DeploymentId, ParameterSetDigest)`-scoped header-sidecar swarm object.
    HeaderSidecar {
        /// Owning deployment identifier product.
        deployment_id: DeploymentId,
        /// Live parameter-set digest isolating this header sidecar.
        parameter_set_digest: ParameterSetDigest,
        /// Authenticated `bytes64` [`MerkleRoot`] of the header sidecar.
        object_root: MerkleRoot,
    },
    /// Content-root-only ciphertext swarm object.
    RootScopedCiphertext {
        /// Authenticated `bytes64` [`MerkleRoot`] of the ciphertext object.
        object_root: MerkleRoot,
    },
}

/// Constructor parameters for [`TransportResumableWindowProgress::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportResumableWindowProgressConstructorParams {
    /// Piece geometry form descriptor governing piece indexing.
    pub geometry_form: PieceGeometryForm,
    /// Declared total piece count of the target swarm object.
    pub total_piece_count: u64,
    /// Count of streaming-Merkle-verified pieces completed before interruption (`<= total_piece_count`).
    pub verified_piece_count: u64,
    /// Resumption cursor (`None` when `verified_piece_count == total_piece_count`, `Some(index)` with `index.index() < total_piece_count` otherwise).
    pub next_missing_piece_index: Option<PieceIndex>,
}

/// Two-arm outcome returned by [`TransportResumableWindowProgress::try_new`].
pub type TransportResumableWindowProgressTryNewReturn =
    Result<TransportResumableWindowProgress, TransportErrorValidationError>;

/// Validated resumable piece-window progress accounting at a clean verified piece boundary (`SW-06`).
///
/// # Examples
///
/// ```
/// // Covers: SW-06, BRANCH-PROGRESS-VALID-AND-INSPECT
/// // Contract: TransportResumableWindowProgress::try_new derives remaining_piece_count via checked subtraction and preserves the next missing PieceIndex cursor.
/// // Arrange: a 6-piece FieldFrame geometry window with 2 verified pieces and PieceIndex(2) as the next missing piece.
/// // Act: construct TransportResumableWindowProgress via try_new and inspect its accessors.
/// // Assert: remaining_piece_count equals 4 and all stored counts, geometry_form, and next_missing_piece_index match.
/// use protocol_products::piece_geometry::{
///     CounterLayout, ExtentWireWidth, PieceGeometryError, PieceGeometryForm, PieceIndex,
///     PieceIndexConstructorParams,
/// };
/// use transport_port::error::{
///     TransportResumableWindowProgress, TransportResumableWindowProgressConstructorParams,
/// };
///
/// // Arrange
/// let geometry_form = PieceGeometryForm::FieldFrame {
///     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///     extent_width: ExtentWireWidth::SixtyFour,
/// };
/// let cursor = PieceIndex::try_new(PieceIndexConstructorParams { index: 2 })?;
///
/// // Act
/// let progress = TransportResumableWindowProgress::try_new(
///     TransportResumableWindowProgressConstructorParams {
///         geometry_form,
///         total_piece_count: 6,
///         verified_piece_count: 2,
///         next_missing_piece_index: Some(cursor),
///     },
/// )
/// .expect("in-bounds missing piece cursor constructs valid progress");
///
/// // Assert
/// assert_eq!(progress.geometry_form(), geometry_form);
/// assert_eq!(progress.total_piece_count(), 6);
/// assert_eq!(progress.verified_piece_count(), 2);
/// assert_eq!(progress.remaining_piece_count(), 4);
/// assert_eq!(progress.next_missing_piece_index(), Some(cursor));
/// # Ok::<(), PieceGeometryError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportResumableWindowProgress {
    pub(super) geometry_form: PieceGeometryForm,
    pub(super) total_piece_count: u64,
    pub(super) verified_piece_count: u64,
    pub(super) remaining_piece_count: u64,
    pub(super) next_missing_piece_index: Option<PieceIndex>,
}

/// Closed concrete-independent family refusal detail carrying zero vendor handles and zero raw secret bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportRefusalDetail {
    /// Pre-decode input envelope, input-slot capability, slot-relation, or emitted output form refusal.
    ReceiptFormRefusal {
        /// Exact form, capability, or slot-relation mismatch.
        mismatch: TransportReceiptFormMismatch,
    },
    /// Least-authority [`crate::declaration::TransportHolderScope`] capability refusal.
    HolderScopeRefusal {
        /// Violated holder-scope capability field.
        violated_field: TransportCapabilityField,
        /// Attempted transport operation kind.
        operation_kind: TransportOperationKind,
        /// Attempted swarm object kind.
        object_kind: TransportObjectKind,
        /// Attempted swarm locator kind.
        locator_kind: SwarmLocatorKind,
        /// Attempted peer dial policy (`None` on `TranslateRootToLocator`).
        peer_dial_policy: Option<CandidatePeerPolicy>,
    },
    /// Envelope or output receipt-conformance failure carrying [`TransportDeclarationError`] unchanged.
    DeclarationValidation {
        /// Boundary at which declaration/receipt validation failed.
        boundary: TransportReceiptBoundary,
        /// Intact [`TransportDeclarationError`].
        error: TransportDeclarationError,
    },
    /// Streaming Merkle piece-verification refusal before byte storage (`SW-01`).
    PieceMerkleVerificationRefusal {
        /// Ciphertext or independent header-sidecar identity scope.
        object_scope: TransportObjectErrorScope,
        /// Declared streaming Merkle commitment scheme (`CT-MERKLE-512-4K-V1` or `BLAKE3`/`Bao`).
        commitment_scheme_id: CommitmentSchemeId,
        /// Merkle wire framing codec kind.
        merkle_codec_kind: MerkleCodecKind,
        /// Swarm locator wire framing codec kind.
        swarm_codec_kind: SwarmCodecKind,
        /// Offending piece index (`None` for a `0`-byte root leaf, `Some(PieceIndex)` for a piece).
        offending_piece_index: Option<PieceIndex>,
        /// Closed streaming Merkle verification failure reason.
        reason: TransportPieceVerificationFailureReason,
    },
    /// Clean network transfer interruption at a verified piece boundary with zero partial byte exposure (`SW-06`).
    ResumableTransferInterrupted {
        /// Interrupted network operation (`AcquireVerifiedPieces` or `StageVerifiedObjectForSeeding`).
        operation_kind: TransportOperationKind,
        /// Ciphertext or independent header-sidecar identity scope.
        object_scope: TransportObjectErrorScope,
        /// Active swarm locator addressing family.
        locator_kind: SwarmLocatorKind,
        /// Closed interruption reason.
        reason: TransportInterruptionReason,
        /// Validated resumable piece-window progress snapshot.
        progress: TransportResumableWindowProgress,
    },
    /// Family-call dispatch refusal when `identifier` is absent from the wired port table.
    UnselectedIdentifier {
        /// Unwired member identifier requested by stage plan parameters.
        identifier: TransportIdentifier,
    },
    /// Settled-failure replay carrying the data-only [`SettlementOutcomeEnvelope`] without stored error strings or codes.
    ReplayedFailure {
        /// Stage idempotency key under which the settled observation was recorded.
        idempotency_key: StageIdempotencyKey,
        /// Data-only observed-settlement outcome envelope.
        outcome: SettlementOutcomeEnvelope,
    },
    /// Active in-flight lease conflict under `active_fencing_token`.
    LiveLeaseConflict {
        /// Contested stage idempotency key.
        idempotency_key: StageIdempotencyKey,
        /// Active lease grant fencing token.
        active_fencing_token: FencingToken,
    },
    /// Idempotency-key reuse with differing [`InputFingerprint`] values.
    KeyPayloadMismatch {
        /// Reused stage idempotency key.
        idempotency_key: StageIdempotencyKey,
        /// Recorded stage input fingerprint.
        expected_fingerprint: InputFingerprint,
        /// Newly computed mismatched input fingerprint.
        actual_fingerprint: InputFingerprint,
    },
    /// Repeat claim against an already-delivered claim-once output slot.
    AlreadyClaimedSingleUseOutput {
        /// Stage idempotency key whose claim-once output was already consumed.
        idempotency_key: StageIdempotencyKey,
    },
}

/// Uniquely owned thread-safe opaque adapter member error (`Send + Sync + 'static`, zero `Arc` or `Rc`).
pub type OpaqueTransportMemberError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Shared reference to a thread-safe opaque adapter member error.
pub type BorrowedTransportMemberError<'a> = &'a (dyn std::error::Error + Send + Sync + 'static);

/// Optional shared reference to a thread-safe opaque adapter member error.
pub type OptionalBorrowedTransportMemberError<'a> = Option<BorrowedTransportMemberError<'a>>;

/// Move-only closed family cause pairing an adapter [`OpaqueTransportMemberError`] or [`TransportRefusalDetail`].
#[derive(Debug)]
pub enum TransportErrorCause {
    /// Adapter's own typed error carried unchanged behind an opaque thread-safe trait object.
    MemberSource {
        /// Adapter member identifier that raised `source`.
        member_identifier: TransportIdentifier,
        /// Uniquely owned thread-safe opaque member error.
        source: OpaqueTransportMemberError,
    },
    /// Concrete-independent family refusal detail where no opaque adapter error exists.
    RefusalDetail {
        /// Optional selected member identifier when refusal occurred at or after member dispatch.
        member_identifier: Option<TransportIdentifier>,
        /// Uniquely owned boxed closed family refusal detail.
        detail: Box<TransportRefusalDetail>,
    },
}

/// Borrowed inspection view over [`TransportErrorCause`].
#[derive(Clone, Copy, Debug)]
pub enum TransportErrorCauseView<'a> {
    /// Borrowed adapter opaque member error cause.
    MemberSource {
        /// Adapter member identifier that raised `source`.
        member_identifier: TransportIdentifier,
        /// Shared reference to the opaque member error.
        source: BorrowedTransportMemberError<'a>,
    },
    /// Borrowed family refusal detail cause.
    RefusalDetail {
        /// Optional selected member identifier recorded on the cause.
        member_identifier: Option<TransportIdentifier>,
        /// Shared reference to the [`TransportRefusalDetail`].
        detail: &'a TransportRefusalDetail,
    },
}

/// Constructor parameters for [`TransportError::try_new`].
#[derive(Debug)]
pub struct TransportErrorConstructorParams {
    /// Concrete-independent failure disposition.
    pub disposition: TransportDisposition,
    /// Optional stage operation kind (backfilled from `detail.implied_operation_kind()` when `None`).
    pub operation_kind: Option<TransportOperationKind>,
    /// Optional stage idempotency key (backfilled from `detail.implied_idempotency_key()` when `None`).
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Move-only closed family error cause.
    pub cause: TransportErrorCause,
}

/// Two-arm outcome returned by [`TransportError::try_new`].
pub type TransportErrorTryNewReturn = Result<TransportError, TransportErrorValidationError>;

/// Uniquely owned, move-only, thread-safe family error for `transport-port` and all its adapters (`SW-01`, `SW-06`).
///
/// # Examples
///
/// ```
/// // Covers: SW-01, SW-06, BRANCH-TRANSPORT-ERROR-REFUSAL-DETAIL-VALID, BRANCH-TRANSPORT-ERROR-INSPECT-REFUSAL-DETAIL, BRANCH-TRANSPORT-ERROR-OUTER-EQUALITY
/// // Contract: TransportError::try_new validates PieceMerkleVerificationRefusal against the target MerkleRoot scheme, exposes refusal_detail, and compares outer fields by value.
/// // Arrange: a RootScopedCiphertext CtMerkle512_4kV1 MerkleRoot and two matching PieceMerkleVerificationRefusal constructor payloads.
/// // Act: construct both TransportError values via try_new and inspect disposition, member_identifier, refusal_detail, and outer equality.
/// // Assert: first reports ValueRefusal, Some(TransportIdentifier::Rqbit) for member_identifier, Some(&detail) for refusal_detail, and None for member_source, and first equals second.
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleRoot,
///     MerkleRootConstructorParams,
/// };
/// use protocol_products::swarm_locators::SwarmCodecKind;
/// use transport_port::declaration::{TransportIdentifier, TransportOperationKind};
/// use transport_port::error::{
///     TransportDisposition, TransportError, TransportErrorCause, TransportErrorConstructorParams,
///     TransportErrorValidationError, TransportObjectErrorScope,
///     TransportPieceVerificationFailureReason, TransportRefusalDetail,
/// };
///
/// // Arrange
/// let root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: [0x44_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })
/// .expect("non-zero CtMerkle512_4kV1 bytes construct valid MerkleRoot");
/// let detail = TransportRefusalDetail::PieceMerkleVerificationRefusal {
///     object_scope: TransportObjectErrorScope::RootScopedCiphertext { object_root: root },
///     commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     merkle_codec_kind: MerkleCodecKind::FieldFrame,
///     swarm_codec_kind: SwarmCodecKind::FieldFrame,
///     offending_piece_index: None,
///     reason: TransportPieceVerificationFailureReason::StreamingMerklePathMismatch,
/// };
///
/// // Act
/// let first = TransportError::try_new(TransportErrorConstructorParams {
///     disposition: TransportDisposition::ValueRefusal,
///     operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
///     idempotency_key: None,
///     cause: TransportErrorCause::RefusalDetail {
///         member_identifier: Some(TransportIdentifier::Rqbit),
///         detail: Box::new(detail.clone()),
///     },
/// })?;
/// let second = TransportError::try_new(TransportErrorConstructorParams {
///     disposition: TransportDisposition::ValueRefusal,
///     operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
///     idempotency_key: None,
///     cause: TransportErrorCause::RefusalDetail {
///         member_identifier: Some(TransportIdentifier::Rqbit),
///         detail: Box::new(detail.clone()),
///     },
/// })?;
///
/// // Assert
/// assert_eq!(first.disposition(), TransportDisposition::ValueRefusal);
/// assert_eq!(first.member_identifier(), Some(TransportIdentifier::Rqbit));
/// assert_eq!(first.refusal_detail(), Some(&detail));
/// assert!(first.member_source().is_none());
/// assert_eq!(first, second);
/// # Ok::<(), TransportErrorValidationError>(())
/// ```
#[derive(Debug)]
pub struct TransportError {
    pub(super) disposition: TransportDisposition,
    pub(super) operation_kind: Option<TransportOperationKind>,
    pub(super) idempotency_key: Option<StageIdempotencyKey>,
    pub(super) cause: TransportErrorCause,
}

/// Secret-free, uniquely owned, thread-safe validation error for [`super`] identifiers, progress windows, and [`TransportError::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportErrorValidationError {
    /// Boundary text matched no closed variant in `domain`.
    UnknownIdentifierName {
        /// Closed error identifier domain scanned.
        domain: TransportErrorDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Boundary wire code matched no closed variant in `domain` (including `0_u8`).
    UnknownWireCode {
        /// Closed error identifier domain scanned.
        domain: TransportErrorDomain,
        /// Rejected wire code byte.
        wire_code: u8,
    },
    /// `verified_piece_count` exceeded `total_piece_count` on [`TransportResumableWindowProgress::try_new`].
    VerifiedPieceCountExceedsTotal {
        /// Rejected verified piece count.
        verified_piece_count: u64,
        /// Declared total piece count.
        total_piece_count: u64,
    },
    /// `next_missing_piece_index` was `Some(_)` when `verified_piece_count == total_piece_count`.
    UnexpectedMissingPieceWhenComplete {
        /// Unexpected missing-piece cursor supplied on a complete window.
        next_missing_piece_index: PieceIndex,
        /// Declared total piece count.
        total_piece_count: u64,
    },
    /// `next_missing_piece_index` was `None` while `verified_piece_count < total_piece_count`.
    MissingNextPieceIndexForIncompleteWindow {
        /// Completed verified piece count.
        verified_piece_count: u64,
        /// Declared total piece count.
        total_piece_count: u64,
    },
    /// `next_missing_piece_index.index()` was `>= total_piece_count` on an incomplete window.
    NextMissingPieceIndexOutOfRange {
        /// Out-of-bounds missing-piece cursor.
        next_missing_piece_index: PieceIndex,
        /// Declared total piece count.
        total_piece_count: u64,
    },
    /// `InputEnvelopeForm` carried `expected_form == actual_form`.
    IdenticalInputEnvelopeForms {
        /// Duplicated [`TransportTransferEnvelopeForm`].
        form: TransportTransferEnvelopeForm,
    },
    /// `OutputEnvelopeForm` carried `expected_form == actual_form`.
    IdenticalOutputEnvelopeForms {
        /// Duplicated [`TransportVerifiedOutputForm`].
        form: TransportVerifiedOutputForm,
    },
    /// `PieceMerkleVerificationRefusal` declared `commitment_scheme_id` disagreeing with `object_scope.object_root().scheme_id()`.
    PieceVerificationSchemeDisagreement {
        /// Commitment scheme carried by `object_scope.object_root()`.
        root_scheme_id: CommitmentSchemeId,
        /// Contradictory declared `commitment_scheme_id`.
        declared_scheme_id: CommitmentSchemeId,
    },
    /// `ResumableTransferInterrupted` named a non-network operation (`!operation_kind.uses_network_peers()`).
    NonNetworkOperationCannotInterruptTransfer {
        /// Non-network operation kind (`TranslateRootToLocator`).
        operation_kind: TransportOperationKind,
    },
    /// `UnselectedIdentifier` disagreed with an explicit outer `member_identifier`.
    ConflictingMemberIdentifierContext {
        /// Outer `member_identifier` supplied on `RefusalDetail`.
        outer_identifier: TransportIdentifier,
        /// Inner `identifier` carried by `UnselectedIdentifier`.
        detail_identifier: TransportIdentifier,
    },
    /// `ReplayedFailure` carried `SettlementOutcomePayload::OutputProducts` instead of `ObservedSettlement`.
    ReplayedFailureCarriesOutputProducts,
    /// `KeyPayloadMismatch` carried `expected_fingerprint == actual_fingerprint`.
    IdenticalKeyPayloadFingerprints,
    /// `params.disposition` is not admitted by `detail.admits_disposition(params.disposition)`.
    IncompatibleRefusalDisposition {
        /// Rejected outer disposition.
        disposition: TransportDisposition,
        /// Canonical default disposition of `detail`.
        default_disposition: TransportDisposition,
    },
    /// Explicit outer `params.operation_kind` disagreed with `detail.implied_operation_kind()`.
    ConflictingOperationKindContext {
        /// Explicit outer operation kind.
        outer_operation_kind: TransportOperationKind,
        /// Operation kind implied by `detail`.
        detail_operation_kind: TransportOperationKind,
    },
    /// Explicit outer `params.idempotency_key` disagreed with `detail.implied_idempotency_key()`.
    ConflictingIdempotencyKeyContext {
        /// Explicit outer stage idempotency key.
        outer_key: Box<StageIdempotencyKey>,
        /// Stage idempotency key implied by `detail`.
        detail_key: Box<StageIdempotencyKey>,
    },
}
