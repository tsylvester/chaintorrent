//! Closed disposition and network-operation subsets, total non-panicking distinctness narrowings, initial and typed resumable window progress parameters, and infallible [`super::TransportError`] constructor parameter structs for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, ObservedSettlementOutcome, StageIdempotencyKey,
};
use protocol_products::merkle_commitment::MerkleCodecKind;
use protocol_products::piece_geometry::{PieceGeometryForm, PieceIndex};
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind};

use crate::declaration::{
    TransportCapabilityField, TransportDeclarationError, TransportIdentifier, TransportInputSlot,
    TransportObjectKind, TransportOperationKind, TransportSlotRelation,
    TransportTransferEnvelopeForm, TransportVerifiedOutputForm,
};

use super::interface::{
    OpaqueTransportMemberError, TransportDisposition, TransportErrorValidationError,
    TransportInterruptionReason, TransportObjectErrorScope,
    TransportPieceVerificationFailureReason, TransportReceiptBoundary,
    TransportResumableWindowProgress,
};

/// Closed disposition subset admitted on [`super::TransportRefusalDetail::UnselectedIdentifier`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportUnselectedIdentifierDisposition {
    /// Unselected identifier rejected as a value refusal (`"value_refusal"`, wire code `1`).
    ValueRefusal,
    /// Unselected identifier rejected before effect custody (`"pre_effect_failure"`, wire code `2`).
    PreEffectFailure,
}

/// Two-arm boundary admission return type for [`TransportUnselectedIdentifierDisposition`].
pub type TransportUnselectedIdentifierDispositionAdmissionReturn =
    Result<TransportUnselectedIdentifierDisposition, TransportErrorValidationError>;

/// Closed disposition subset admitted on [`super::TransportRefusalDetail::LiveLeaseConflict`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportLiveLeaseDisposition {
    /// Lease conflict observed before any effect entered custody (`"pre_effect_failure"`, wire code `1`).
    PreEffectFailure,
    /// Lease conflict observed while an in-flight effect remains unsettled (`"ambiguous_in_flight_failure"`, wire code `2`).
    AmbiguousInFlightFailure,
}

/// Two-arm boundary admission return type for [`TransportLiveLeaseDisposition`].
pub type TransportLiveLeaseDispositionAdmissionReturn =
    Result<TransportLiveLeaseDisposition, TransportErrorValidationError>;

/// Closed disposition subset admitted on [`super::TransportRefusalDetail::AlreadyClaimedSingleUseOutput`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportAlreadyClaimedDisposition {
    /// Duplicate claim rejected as a value refusal (`"value_refusal"`, wire code `1`).
    ValueRefusal,
    /// Duplicate claim classified against a settled post-effect record (`"settled_post_effect_failure"`, wire code `2`).
    SettledPostEffectFailure,
}

/// Two-arm boundary admission return type for [`TransportAlreadyClaimedDisposition`].
pub type TransportAlreadyClaimedDispositionAdmissionReturn =
    Result<TransportAlreadyClaimedDisposition, TransportErrorValidationError>;

/// Closed disposition subset admitted on [`super::TransportRefusalDetail::ReplayedFailure`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportReplayedFailureDisposition {
    /// Replayed observed settlement classified as a value refusal (`"value_refusal"`, wire code `1`).
    ValueRefusal,
    /// Replayed observed settlement classified as a settled post-effect failure (`"settled_post_effect_failure"`, wire code `2`).
    SettledPostEffectFailure,
}

/// Two-arm boundary admission return type for [`TransportReplayedFailureDisposition`].
pub type TransportReplayedFailureDispositionAdmissionReturn =
    Result<TransportReplayedFailureDisposition, TransportErrorValidationError>;

/// Closed network-peer-using subset of [`TransportOperationKind`] eligible for [`super::TransportRefusalDetail::ResumableTransferInterrupted`] (`SW-06@v3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportNetworkOperationKind {
    /// Network swarm piece-acquisition operation (`"acquire_verified_pieces"`, wire code `1`).
    AcquireVerifiedPieces,
    /// Network verified-object seed-staging operation (`"stage_verified_object_for_seeding"`, wire code `2`).
    StageVerifiedObjectForSeeding,
}

/// Two-arm boundary admission return type for [`TransportNetworkOperationKind`].
pub type TransportNetworkOperationKindAdmissionReturn =
    Result<TransportNetworkOperationKind, TransportErrorValidationError>;

/// Closed partition returned by [`TransportNetworkOperationKind::narrow`] (`SW-06@v3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportOperationKindNarrowing {
    /// Pure in-process root-to-locator translation carrying zero network peer transfer.
    NonNetwork(TransportOperationKind),
    /// Network-peer-using swarm acquisition or seed-staging operation.
    Network(TransportNetworkOperationKind),
}

/// Parameters compared by [`DistinctInputEnvelopeForms::compare`] and [`DistinctInputEnvelopeForms::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CompareInputEnvelopeFormsParams {
    /// Expected [`TransportTransferEnvelopeForm`] fixed by admitted stage plan parameters.
    pub expected_form: TransportTransferEnvelopeForm,
    /// Actual [`TransportTransferEnvelopeForm`] observed on the received transfer envelope.
    pub actual_form: TransportTransferEnvelopeForm,
}

/// Validated pair of distinct [`TransportTransferEnvelopeForm`] descriptors (`expected_form != actual_form`, `SW-01@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DistinctInputEnvelopeForms {
    pub(super) expected_form: TransportTransferEnvelopeForm,
    pub(super) actual_form: TransportTransferEnvelopeForm,
}

/// Closed two-arm comparison outcome returned by [`DistinctInputEnvelopeForms::compare`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InputEnvelopeFormComparison {
    /// Both envelope form descriptors are equal.
    Identical {
        /// Shared [`TransportTransferEnvelopeForm`].
        form: TransportTransferEnvelopeForm,
    },
    /// Envelope form descriptors differ (`expected_form != actual_form`).
    Distinct(DistinctInputEnvelopeForms),
}

/// Two-arm boundary construction return type for [`DistinctInputEnvelopeForms::try_new`].
pub type DistinctInputEnvelopeFormsTryNewReturn =
    Result<DistinctInputEnvelopeForms, TransportErrorValidationError>;

/// Parameters compared by [`DistinctOutputEnvelopeForms::compare`] and [`DistinctOutputEnvelopeForms::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CompareOutputEnvelopeFormsParams {
    /// Expected [`TransportVerifiedOutputForm`] computed from admitted stage plan parameters.
    pub expected_form: TransportVerifiedOutputForm,
    /// Actual [`TransportVerifiedOutputForm`] emitted by the member.
    pub actual_form: TransportVerifiedOutputForm,
}

/// Validated pair of distinct [`TransportVerifiedOutputForm`] descriptors (`expected_form != actual_form`, `SW-01@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DistinctOutputEnvelopeForms {
    pub(super) expected_form: TransportVerifiedOutputForm,
    pub(super) actual_form: TransportVerifiedOutputForm,
}

/// Closed two-arm comparison outcome returned by [`DistinctOutputEnvelopeForms::compare`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OutputEnvelopeFormComparison {
    /// Both verified-output form descriptors are equal.
    Identical {
        /// Shared [`TransportVerifiedOutputForm`].
        form: TransportVerifiedOutputForm,
    },
    /// Verified-output form descriptors differ (`expected_form != actual_form`).
    Distinct(DistinctOutputEnvelopeForms),
}

/// Two-arm boundary construction return type for [`DistinctOutputEnvelopeForms::try_new`].
pub type DistinctOutputEnvelopeFormsTryNewReturn =
    Result<DistinctOutputEnvelopeForms, TransportErrorValidationError>;

/// Parameters compared by [`DistinctInputFingerprints::compare`] and [`DistinctInputFingerprints::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CompareInputFingerprintsParams {
    /// Recorded stage [`InputFingerprint`].
    pub expected_fingerprint: InputFingerprint,
    /// Newly computed stage [`InputFingerprint`].
    pub actual_fingerprint: InputFingerprint,
}

/// Validated pair of distinct [`InputFingerprint`] values (`expected_fingerprint != actual_fingerprint`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DistinctInputFingerprints {
    pub(super) expected_fingerprint: InputFingerprint,
    pub(super) actual_fingerprint: InputFingerprint,
}

/// Closed two-arm comparison outcome returned by [`DistinctInputFingerprints::compare`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InputFingerprintComparison {
    /// Both stage input fingerprints are equal.
    Identical {
        /// Shared [`InputFingerprint`].
        fingerprint: InputFingerprint,
    },
    /// Stage input fingerprints differ (`expected_fingerprint != actual_fingerprint`).
    Distinct(DistinctInputFingerprints),
}

/// Two-arm boundary construction return type for [`DistinctInputFingerprints::try_new`].
pub type DistinctInputFingerprintsTryNewReturn =
    Result<DistinctInputFingerprints, TransportErrorValidationError>;

/// Closed initial `0`-verified-piece window geometry consumed by [`TransportResumableWindowProgress::from_initial_geometry`] (`SW-06@v3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InitialWindowGeometry {
    /// `0`-byte swarm object carrying zero pieces and `None` resumption cursor.
    EmptyObject,
    /// Non-empty swarm object starting at `first_missing_piece_index` with `additional_pieces_after_first` trailing pieces.
    NonEmpty {
        /// Initial missing piece cursor (`first_missing_piece_index.index() < total_piece_count` by construction).
        first_missing_piece_index: PieceIndex,
        /// Count of pieces after `first_missing_piece_index` in the target object extent.
        additional_pieces_after_first: u64,
    },
}

/// Parameters consumed by [`TransportResumableWindowProgress::from_initial_geometry`] (`SW-06@v3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InitialWindowProgressParams {
    /// Piece geometry form descriptor governing piece indexing.
    pub geometry_form: PieceGeometryForm,
    /// Closed empty or non-empty initial window geometry.
    pub window: InitialWindowGeometry,
}

/// Closed witness bounding verified piece counts inside [`TransportWindowProgressState::MissingPiecesRemain`] (`SW-06@v3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VerifiedWindowPieceCount {
    /// Bounded verified piece count (`0..=u64::from(u32::MAX)`).
    WindowCount(u32),
    /// Verified piece count covering inclusive prefix `0..=piece_index.index()` (`1..=MAX_PIECE_INDEX + 1`).
    ThroughPiece(PieceIndex),
}

/// Closed completed or incomplete resumable window progress state consumed by [`TransportResumableWindowProgress::from_window_state`] (`SW-06@v3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportWindowProgressState {
    /// Every piece in the window has been verified (`0`-piece empty object or completed non-empty window).
    AllPiecesVerified {
        /// Total and verified piece count (`remaining_piece_count == 0_u64`, `next_missing_piece_index == None`).
        verified_piece_count: u64,
    },
    /// At least one missing piece remains at `next_missing_piece_index` alongside `verified_pieces` completed pieces.
    MissingPiecesRemain {
        /// Bounded witness of completed verified pieces (`<= MAX_PIECE_INDEX + 1`).
        verified_pieces: VerifiedWindowPieceCount,
        /// Resumption cursor for the next unfetched piece (`< total_piece_count` by construction).
        next_missing_piece_index: PieceIndex,
        /// Additional pieces in the target object extent beyond the floor required by `verified_pieces` and `next_missing_piece_index`.
        additional_pieces_beyond_floor: u64,
    },
}

/// Parameters consumed by [`TransportResumableWindowProgress::from_window_state`] (`SW-06@v3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportWindowProgressParams {
    /// Piece geometry form descriptor governing piece indexing.
    pub geometry_form: PieceGeometryForm,
    /// Closed completed or incomplete resumable window progress state.
    pub state: TransportWindowProgressState,
}

/// Typed parameters for [`super::TransportError::from_member_source`] (`SW-01@v2`, `SW-06@v3`).
#[derive(Debug)]
pub struct TransportMemberSourceErrorParams {
    /// Concrete-independent failure disposition.
    pub disposition: TransportDisposition,
    /// Emitting adapter member identifier.
    pub member_identifier: TransportIdentifier,
    /// Optional stage operation kind.
    pub operation_kind: Option<TransportOperationKind>,
    /// Optional stage idempotency key.
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Uniquely owned thread-safe opaque adapter member error.
    pub source: OpaqueTransportMemberError,
}

/// Typed parameters for [`super::TransportError::unselected_identifier`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportUnselectedIdentifierErrorParams {
    /// Narrowed disposition admitted on `UnselectedIdentifier`.
    pub disposition: TransportUnselectedIdentifierDisposition,
    /// Unwired member identifier absent from the port table.
    pub identifier: TransportIdentifier,
    /// Optional stage operation kind.
    pub operation_kind: Option<TransportOperationKind>,
    /// Optional stage idempotency key.
    pub idempotency_key: Option<StageIdempotencyKey>,
}

/// Typed parameters for [`super::TransportError::input_envelope_form_refusal`] (`SW-01@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportInputEnvelopeFormRefusalParams {
    /// Optional selected member identifier.
    pub member_identifier: Option<TransportIdentifier>,
    /// Optional stage idempotency key.
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Narrowed distinct expected and actual input transfer-envelope forms.
    pub forms: DistinctInputEnvelopeForms,
}

/// Typed parameters for [`super::TransportError::output_envelope_form_refusal`] (`SW-01@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportOutputEnvelopeFormRefusalParams {
    /// Optional selected member identifier.
    pub member_identifier: Option<TransportIdentifier>,
    /// Optional stage idempotency key.
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Narrowed distinct expected and actual verified-output forms.
    pub forms: DistinctOutputEnvelopeForms,
}

/// Typed parameters for [`super::TransportError::input_slot_capability_refusal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportInputSlotCapabilityRefusalParams {
    /// Optional selected member identifier.
    pub member_identifier: Option<TransportIdentifier>,
    /// Optional stage operation kind.
    pub operation_kind: Option<TransportOperationKind>,
    /// Optional stage idempotency key.
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Offending [`TransportInputSlot`].
    pub slot: TransportInputSlot,
    /// Violated [`TransportCapabilityField`].
    pub capability_field: TransportCapabilityField,
}

/// Typed parameters for [`super::TransportError::slot_relation_refusal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportSlotRelationRefusalParams {
    /// Optional selected member identifier.
    pub member_identifier: Option<TransportIdentifier>,
    /// Optional stage operation kind.
    pub operation_kind: Option<TransportOperationKind>,
    /// Optional stage idempotency key.
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Violated [`TransportSlotRelation`].
    pub violated_relation: TransportSlotRelation,
}

/// Typed parameters for [`super::TransportError::holder_scope_refusal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportHolderScopeRefusalParams {
    /// Optional selected member identifier.
    pub member_identifier: Option<TransportIdentifier>,
    /// Optional stage idempotency key.
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Violated holder-scope [`TransportCapabilityField`].
    pub violated_field: TransportCapabilityField,
    /// Attempted [`TransportOperationKind`].
    pub operation_kind: TransportOperationKind,
    /// Attempted [`TransportObjectKind`].
    pub object_kind: TransportObjectKind,
    /// Attempted [`SwarmLocatorKind`].
    pub locator_kind: SwarmLocatorKind,
    /// Attempted optional [`CandidatePeerPolicy`].
    pub peer_dial_policy: Option<CandidatePeerPolicy>,
}

/// Typed parameters for [`super::TransportError::declaration_validation_refusal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportDeclarationValidationRefusalParams {
    /// Optional selected member identifier.
    pub member_identifier: Option<TransportIdentifier>,
    /// Optional stage operation kind.
    pub operation_kind: Option<TransportOperationKind>,
    /// Optional stage idempotency key.
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Receipt validation boundary.
    pub boundary: TransportReceiptBoundary,
    /// Intact [`TransportDeclarationError`].
    pub error: TransportDeclarationError,
}

/// Typed parameters for [`super::TransportError::piece_merkle_verification_refusal`] (`SW-01@v2`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TransportPieceMerkleVerificationRefusalParams {
    /// Optional selected member identifier.
    pub member_identifier: Option<TransportIdentifier>,
    /// Optional stage operation kind.
    pub operation_kind: Option<TransportOperationKind>,
    /// Optional stage idempotency key.
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Ciphertext or independent header-sidecar identity scope (fixing `commitment_scheme_id`).
    pub object_scope: TransportObjectErrorScope,
    /// Merkle wire framing codec kind.
    pub merkle_codec_kind: MerkleCodecKind,
    /// Swarm locator wire framing codec kind.
    pub swarm_codec_kind: SwarmCodecKind,
    /// Offending piece index (`None` for `0`-byte root leaf, `Some(PieceIndex)` for a piece).
    pub offending_piece_index: Option<PieceIndex>,
    /// Closed streaming Merkle verification failure reason.
    pub reason: TransportPieceVerificationFailureReason,
}

/// Typed parameters for [`super::TransportError::resumable_transfer_interrupted`] (`SW-06@v3`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TransportResumableTransferInterruptedParams {
    /// Optional selected member identifier.
    pub member_identifier: Option<TransportIdentifier>,
    /// Optional stage idempotency key.
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Narrowed network operation kind (`AcquireVerifiedPieces` or `StageVerifiedObjectForSeeding`).
    pub network_operation_kind: TransportNetworkOperationKind,
    /// Ciphertext or independent header-sidecar identity scope.
    pub object_scope: TransportObjectErrorScope,
    /// Active swarm locator addressing family.
    pub locator_kind: SwarmLocatorKind,
    /// Closed interruption reason.
    pub reason: TransportInterruptionReason,
    /// Validated resumable piece-window progress snapshot.
    pub progress: TransportResumableWindowProgress,
}

/// Typed parameters for [`super::TransportError::live_lease_conflict`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportLiveLeaseConflictErrorParams {
    /// Narrowed disposition admitted on `LiveLeaseConflict`.
    pub disposition: TransportLiveLeaseDisposition,
    /// Optional selected member identifier.
    pub member_identifier: Option<TransportIdentifier>,
    /// Optional stage operation kind.
    pub operation_kind: Option<TransportOperationKind>,
    /// Contested stage idempotency key.
    pub idempotency_key: StageIdempotencyKey,
    /// Active lease grant fencing token.
    pub active_fencing_token: FencingToken,
}

/// Typed parameters for [`super::TransportError::key_payload_mismatch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportKeyPayloadMismatchErrorParams {
    /// Optional selected member identifier.
    pub member_identifier: Option<TransportIdentifier>,
    /// Optional stage operation kind.
    pub operation_kind: Option<TransportOperationKind>,
    /// Reused stage idempotency key.
    pub idempotency_key: StageIdempotencyKey,
    /// Narrowed distinct expected and actual input fingerprints.
    pub fingerprints: DistinctInputFingerprints,
}

/// Typed parameters for [`super::TransportError::already_claimed_single_use_output`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportAlreadyClaimedOutputErrorParams {
    /// Narrowed disposition admitted on `AlreadyClaimedSingleUseOutput`.
    pub disposition: TransportAlreadyClaimedDisposition,
    /// Optional selected member identifier.
    pub member_identifier: Option<TransportIdentifier>,
    /// Optional stage operation kind.
    pub operation_kind: Option<TransportOperationKind>,
    /// Stage idempotency key whose claim-once output was already consumed.
    pub idempotency_key: StageIdempotencyKey,
}

/// Typed parameters for [`super::TransportError::replayed_failure`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportReplayedFailureErrorParams {
    /// Narrowed disposition admitted on `ReplayedFailure`.
    pub disposition: TransportReplayedFailureDisposition,
    /// Optional selected member identifier.
    pub member_identifier: Option<TransportIdentifier>,
    /// Optional stage operation kind.
    pub operation_kind: Option<TransportOperationKind>,
    /// Stage idempotency key under which the settled observation was recorded.
    pub idempotency_key: StageIdempotencyKey,
    /// Narrowed lease-fenced data-only observed-settlement outcome record.
    pub outcome: ObservedSettlementOutcome,
}
