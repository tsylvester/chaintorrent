//! Stage plan parameters, execution context, holder-scoped least-authority capabilities, static member declaration, and thread-safe [`TransportDeclarationError`] surface for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{IdempotencyPrimitiveError, StageIdempotencyKey};
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleCommitmentError,
};
use protocol_products::piece_geometry::{PieceGeometryError, PieceGeometryForm};
use protocol_products::swarm_locators::{
    CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind, SwarmLocatorsError,
};

use super::interface::{
    TransportCapabilityField, TransportCrashRepetitionPolicy, TransportDialingOperationKind,
    TransportDomain, TransportFinalityProfile, TransportIdentifier,
    TransportLocatorTranslationForm, TransportObjectKind, TransportObjectTargetForm,
    TransportOperationKind, TransportPeerDialPolicy, TransportPieceVerificationAuthority,
    TransportPostAdmissionRefusalCapability, TransportSlotRelation, TransportTransferEnvelopeForm,
    TransportVerifiedOutputForm,
};

/// Closed operation-plan sum pairing dialing operations with bogon-filtered [`TransportPeerDialPolicy`] by construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportStageOperationPlan {
    /// Root-to-locator translation requiring zero network peer dial policy.
    TranslateRootToLocator,
    /// Network dialing operation paired with an admitted bogon-filtered peer dial policy.
    Dialing {
        /// Network-peer dialing operation (`AcquireVerifiedPieces` or `StageVerifiedObjectForSeeding`).
        operation_kind: TransportDialingOperationKind,
        /// Bogon-filtered peer dial policy (`LocalNetworkAdmitted` or `GlobalUnicastAdmitted`).
        peer_dial_policy: TransportPeerDialPolicy,
    },
}

/// Compile-time-valid parameters for [`TransportStagePlanParams::from_operation_plan`].
///
/// # Examples
///
/// ```
/// // Covers: SW-01@v2, SW-06@v2, EC-02@v2, BRANCH-PLAN-PARAMS-INFALLIBLE, BRANCH-HOLDER-SCOPE-INFALLIBLE
/// // Contract: TransportStagePlanParams::from_operation_plan and TransportHolderScope::from_admitted construct valid bogon-filtered stage plans and holder scopes infallibly with zero runtime checks.
/// // Arrange: AdmittedTransportStagePlanParams and AdmittedTransportHolderScopeParams for AcquireVerifiedPieces under GlobalUnicastAdmitted.
/// // Act: construct TransportStagePlanParams and TransportHolderScope through their infallible constructors.
/// // Assert: stage plan projects GlobalUnicastAdmitted policy and holder scope permits the stage plan.
/// use std::collections::BTreeSet;
/// use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
/// use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
/// use protocol_products::swarm_locators::{
///     CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind,
/// };
/// use transport_port::declaration::{
///     AdmittedTransportHolderScopeParams, AdmittedTransportStagePlanParams,
///     TransportDialingOperationKind, TransportHolderOperationScope, TransportHolderScope,
///     TransportObjectKind, TransportObjectTargetForm, TransportPeerDialPolicy,
///     TransportStageOperationPlan, TransportStagePlanParams,
/// };
///
/// // Arrange
/// let target_form = TransportObjectTargetForm {
///     object_kind: TransportObjectKind::DeploymentCiphertext,
///     commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     merkle_codec_kind: MerkleCodecKind::FieldFrame,
///     geometry_form: PieceGeometryForm::FieldFrame {
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         extent_width: ExtentWireWidth::SixtyFour,
///     },
/// };
///
/// // Act
/// let plan_params = TransportStagePlanParams::from_operation_plan(AdmittedTransportStagePlanParams {
///     operation_plan: TransportStageOperationPlan::Dialing {
///         operation_kind: TransportDialingOperationKind::AcquireVerifiedPieces,
///         peer_dial_policy: TransportPeerDialPolicy::GlobalUnicastAdmitted,
///     },
///     target_form,
///     locator_kind: SwarmLocatorKind::BitTorrentV1,
///     swarm_codec_kind: SwarmCodecKind::FieldFrame,
/// });
/// let holder_scope = TransportHolderScope::from_admitted(AdmittedTransportHolderScopeParams {
///     operation_scope: TransportHolderOperationScope::Dialing {
///         first_dialing_operation: TransportDialingOperationKind::AcquireVerifiedPieces,
///         additional_operations: BTreeSet::new(),
///         first_peer_dial_policy: TransportPeerDialPolicy::GlobalUnicastAdmitted,
///         additional_peer_dial_policies: BTreeSet::new(),
///     },
///     first_object_kind: TransportObjectKind::DeploymentCiphertext,
///     additional_object_kinds: BTreeSet::new(),
///     first_locator_kind: SwarmLocatorKind::BitTorrentV1,
///     additional_locator_kinds: BTreeSet::new(),
/// });
///
/// // Assert
/// assert_eq!(plan_params.peer_dial_policy(), Some(CandidatePeerPolicy::GlobalUnicastAdmitted));
/// assert!(holder_scope.permits_stage_plan_params(plan_params));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmittedTransportStagePlanParams {
    /// Operation and bogon-filtered peer dial policy matched by construction.
    pub operation_plan: TransportStageOperationPlan,
    /// Expected swarm object target form descriptor.
    pub target_form: TransportObjectTargetForm,
    /// Emitted or accepted swarm locator kind.
    pub locator_kind: SwarmLocatorKind,
    /// Canonical swarm-locator and candidate-peer wire codec kind.
    pub swarm_codec_kind: SwarmCodecKind,
}

/// Constructor parameters for [`TransportStagePlanParams::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportStagePlanParamsConstructorParams {
    /// Selected cohesive transport operation kind.
    pub operation_kind: TransportOperationKind,
    /// Expected swarm object target form descriptor.
    pub target_form: TransportObjectTargetForm,
    /// Emitted or accepted swarm locator kind.
    pub locator_kind: SwarmLocatorKind,
    /// Canonical swarm-locator and candidate-peer wire codec kind.
    pub swarm_codec_kind: SwarmCodecKind,
    /// Peer dial policy (`None` on `TranslateRootToLocator`, `Some(LocalNetworkAdmitted | GlobalUnicastAdmitted)` on network operations).
    pub peer_dial_policy: Option<CandidatePeerPolicy>,
}

/// Two-arm outcome returned by [`TransportStagePlanParams::try_new`].
pub type TransportStagePlanParamsTryNewReturn =
    Result<TransportStagePlanParams, TransportDeclarationError>;

/// Validated stage plan parameters fixing input and output transport form descriptors ahead of fold execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportStagePlanParams {
    pub(super) operation_kind: TransportOperationKind,
    pub(super) target_form: TransportObjectTargetForm,
    pub(super) locator_kind: SwarmLocatorKind,
    pub(super) swarm_codec_kind: SwarmCodecKind,
    pub(super) peer_dial_policy: Option<CandidatePeerPolicy>,
    pub(super) input_form: TransportTransferEnvelopeForm,
}

/// Per-call execution context carrying the caller-issued [`StageIdempotencyKey`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportExecutionContext {
    /// Deterministic stage idempotency key governing retry correlation.
    pub idempotency_key: StageIdempotencyKey,
}

/// Closed holder operation-authority sum enforcing peer-dial-policy presence iff dialing operations are permitted.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportHolderOperationScope {
    /// Permits solely [`TransportOperationKind::TranslateRootToLocator`] with empty peer dial policies.
    TranslationOnly,
    /// Permits at least one [`TransportDialingOperationKind`] and at least one [`TransportPeerDialPolicy`].
    Dialing {
        /// Guaranteed first dialing operation permitted to this holder.
        first_dialing_operation: TransportDialingOperationKind,
        /// Optional additional permitted operations (including `TranslateRootToLocator` or other dialing operations).
        additional_operations: BTreeSet<TransportOperationKind>,
        /// Guaranteed first bogon-filtered peer dial policy permitted to this holder.
        first_peer_dial_policy: TransportPeerDialPolicy,
        /// Optional additional bogon-filtered peer dial policies permitted to this holder.
        additional_peer_dial_policies: BTreeSet<TransportPeerDialPolicy>,
    },
}

/// Compile-time-valid non-empty parameters for [`TransportHolderScope::from_admitted`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmittedTransportHolderScopeParams {
    /// Operation and peer-dial-policy scope matched by construction.
    pub operation_scope: TransportHolderOperationScope,
    /// Guaranteed first permitted swarm object kind.
    pub first_object_kind: TransportObjectKind,
    /// Optional additional permitted swarm object kinds.
    pub additional_object_kinds: BTreeSet<TransportObjectKind>,
    /// Guaranteed first permitted swarm locator kind.
    pub first_locator_kind: SwarmLocatorKind,
    /// Optional additional permitted swarm locator kinds.
    pub additional_locator_kinds: BTreeSet<SwarmLocatorKind>,
}

/// Constructor parameters for [`TransportHolderScope::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportHolderScopeConstructorParams {
    /// Non-empty set of operations permitted to this adapter handle holder.
    pub allowed_operations: BTreeSet<TransportOperationKind>,
    /// Non-empty set of swarm object kinds permitted to this holder.
    pub allowed_object_kinds: BTreeSet<TransportObjectKind>,
    /// Non-empty set of swarm locator kinds permitted to this holder.
    pub allowed_locator_kinds: BTreeSet<SwarmLocatorKind>,
    /// Permitted peer dial policies (empty when translation-only; non-empty within `{LocalNetworkAdmitted, GlobalUnicastAdmitted}` when network operations are permitted).
    pub allowed_peer_dial_policies: BTreeSet<CandidatePeerPolicy>,
}

/// Two-arm outcome returned by [`TransportHolderScope::try_new`].
pub type TransportHolderScopeTryNewReturn = Result<TransportHolderScope, TransportDeclarationError>;

/// Holder-scoped least-authority capability envelope bounding operations, object kinds, locator kinds, and peer dial policies on an adapter handle.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportHolderScope {
    pub(super) allowed_operations: BTreeSet<TransportOperationKind>,
    pub(super) allowed_object_kinds: BTreeSet<TransportObjectKind>,
    pub(super) allowed_locator_kinds: BTreeSet<SwarmLocatorKind>,
    pub(super) allowed_peer_dial_policies: BTreeSet<CandidatePeerPolicy>,
}

/// Compile-time-valid parameters for [`TransportDeclaration::from_admitted`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmittedTransportDeclarationParams {
    /// Shipped transport adapter member identifier.
    pub identifier: TransportIdentifier,
    /// Guaranteed first accepted swarm object kind.
    pub first_object_kind: TransportObjectKind,
    /// Optional additional accepted swarm object kinds.
    pub additional_object_kinds: BTreeSet<TransportObjectKind>,
    /// Guaranteed first accepted Merkle commitment scheme.
    pub first_commitment_scheme: CommitmentSchemeId,
    /// Optional additional accepted Merkle commitment schemes.
    pub additional_commitment_schemes: BTreeSet<CommitmentSchemeId>,
    /// Guaranteed first accepted swarm locator kind.
    pub first_locator_kind: SwarmLocatorKind,
    /// Optional additional accepted swarm locator kinds.
    pub additional_locator_kinds: BTreeSet<SwarmLocatorKind>,
    /// Guaranteed first accepted Merkle wire codec.
    pub first_merkle_codec: MerkleCodecKind,
    /// Optional additional accepted Merkle wire codecs.
    pub additional_merkle_codecs: BTreeSet<MerkleCodecKind>,
    /// Guaranteed first accepted swarm wire codec.
    pub first_swarm_codec: SwarmCodecKind,
    /// Optional additional accepted swarm wire codecs.
    pub additional_swarm_codecs: BTreeSet<SwarmCodecKind>,
    /// Guaranteed first accepted piece geometry form.
    pub first_geometry_form: PieceGeometryForm,
    /// Optional additional accepted piece geometry forms.
    pub additional_geometry_forms: BTreeSet<PieceGeometryForm>,
    /// Guaranteed first accepted bogon-filtered peer dial policy.
    pub first_peer_dial_policy: TransportPeerDialPolicy,
    /// Optional additional accepted bogon-filtered peer dial policies.
    pub additional_peer_dial_policies: BTreeSet<TransportPeerDialPolicy>,
    /// Authoritative piece verification mode (`StreamingMerkleRootOnly`).
    pub verification_authority: TransportPieceVerificationAuthority,
    /// Stage finality profile (`NonIrreversible`).
    pub finality_profile: TransportFinalityProfile,
    /// Crash-repetition policy (`IdempotentRetryableByPieceWindow`).
    pub crash_repetition_policy: TransportCrashRepetitionPolicy,
    /// Post-admission refusal capability (`CanRaiseValueOrPreEffectFailure`).
    pub post_admission_refusal_capability: TransportPostAdmissionRefusalCapability,
}

/// Constructor parameters for [`TransportDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportDeclarationConstructorParams {
    /// Shipped transport adapter member identifier.
    pub identifier: TransportIdentifier,
    /// Cohesive supported operation set (must include all of [`TransportOperationKind::ALL`]).
    pub supported_operations: BTreeSet<TransportOperationKind>,
    /// Non-empty accepted swarm object kinds.
    pub accepted_object_kinds: BTreeSet<TransportObjectKind>,
    /// Non-empty accepted Merkle commitment schemes.
    pub accepted_commitment_schemes: BTreeSet<CommitmentSchemeId>,
    /// Non-empty accepted swarm locator kinds.
    pub accepted_locator_kinds: BTreeSet<SwarmLocatorKind>,
    /// Non-empty accepted Merkle wire codecs.
    pub accepted_merkle_codecs: BTreeSet<MerkleCodecKind>,
    /// Non-empty accepted swarm wire codecs.
    pub accepted_swarm_codecs: BTreeSet<SwarmCodecKind>,
    /// Non-empty accepted piece geometry forms.
    pub accepted_geometry_forms: BTreeSet<PieceGeometryForm>,
    /// Non-empty accepted bogon-filtered peer dial policies (`{LocalNetworkAdmitted, GlobalUnicastAdmitted}`).
    pub accepted_peer_dial_policies: BTreeSet<CandidatePeerPolicy>,
    /// Mandatory cross-slot relation invariants (must include all of [`TransportSlotRelation::ALL`]).
    pub required_slot_relations: BTreeSet<TransportSlotRelation>,
    /// Authoritative piece verification mode (`StreamingMerkleRootOnly`).
    pub verification_authority: TransportPieceVerificationAuthority,
    /// Stage finality profile (`NonIrreversible`).
    pub finality_profile: TransportFinalityProfile,
    /// Crash-repetition policy (`IdempotentRetryableByPieceWindow`).
    pub crash_repetition_policy: TransportCrashRepetitionPolicy,
    /// Post-admission refusal capability (`CanRaiseValueOrPreEffectFailure`).
    pub post_admission_refusal_capability: TransportPostAdmissionRefusalCapability,
}

/// Two-arm outcome returned by [`TransportDeclaration::try_new`].
pub type TransportDeclarationTryNewReturn = Result<TransportDeclaration, TransportDeclarationError>;

/// Static or pre-fold member declaration describing a `transport-port` adapter's accepted forms, mandatory slot relations, and execution semantics.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportDeclaration {
    pub(super) identifier: TransportIdentifier,
    pub(super) supported_operations: BTreeSet<TransportOperationKind>,
    pub(super) accepted_object_kinds: BTreeSet<TransportObjectKind>,
    pub(super) accepted_commitment_schemes: BTreeSet<CommitmentSchemeId>,
    pub(super) accepted_locator_kinds: BTreeSet<SwarmLocatorKind>,
    pub(super) accepted_merkle_codecs: BTreeSet<MerkleCodecKind>,
    pub(super) accepted_swarm_codecs: BTreeSet<SwarmCodecKind>,
    pub(super) accepted_geometry_forms: BTreeSet<PieceGeometryForm>,
    pub(super) accepted_peer_dial_policies: BTreeSet<CandidatePeerPolicy>,
    pub(super) required_slot_relations: BTreeSet<TransportSlotRelation>,
    pub(super) verification_authority: TransportPieceVerificationAuthority,
    pub(super) finality_profile: TransportFinalityProfile,
    pub(super) crash_repetition_policy: TransportCrashRepetitionPolicy,
    pub(super) post_admission_refusal_capability: TransportPostAdmissionRefusalCapability,
}

/// Secret-free, uniquely owned, thread-safe validation and receipt-conformance error surface for [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportDeclarationError {
    /// Underlying [`SecretWrapperError`] surfaced unchanged.
    SecretWrapper(SecretWrapperError),
    /// Underlying [`IdempotencyPrimitiveError`] surfaced unchanged.
    IdempotencyPrimitives(IdempotencyPrimitiveError),
    /// Underlying [`DeploymentIdentityError`] surfaced unchanged.
    DeploymentIdentity(DeploymentIdentityError),
    /// Underlying [`PieceGeometryError`] surfaced unchanged.
    PieceGeometry(PieceGeometryError),
    /// Underlying [`MerkleCommitmentError`] surfaced unchanged.
    MerkleCommitment(MerkleCommitmentError),
    /// Underlying [`SwarmLocatorsError`] surfaced unchanged.
    SwarmLocators(SwarmLocatorsError),
    /// Boundary text matched no closed variant in `domain`.
    UnknownIdentifierName {
        /// Identifier domain rejecting `unrecognized_name`.
        domain: TransportDomain,
        /// Unrecognized boundary identifier text.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no closed variant in `domain`.
    UnknownWireCode {
        /// Identifier domain rejecting `wire_code`.
        domain: TransportDomain,
        /// Unrecognized `u8` wire code.
        wire_code: u8,
    },
    /// Checked integer conversion or arithmetic overflowed.
    CheckedArithmeticOverflow,
    /// [`super::SwarmObjectTarget`] form descriptor disagreed with `accepted_form`.
    TargetFormMismatch {
        /// Expected closed target form descriptor.
        expected_form: TransportObjectTargetForm,
        /// Actual closed target form descriptor.
        actual_form: TransportObjectTargetForm,
    },
    /// [`super::SwarmObjectIdentity`] variant disagreed with `form.object_kind`.
    ObjectIdentityKindMismatch {
        /// Expected object kind declared on `form`.
        expected_kind: TransportObjectKind,
        /// Actual object kind carried by `identity`.
        actual_kind: TransportObjectKind,
    },
    /// Decoded `AddressableExtent` exceeded `u64::MAX` streaming Merkle tree byte ceiling.
    ExtentExceedsStreamingU64Ceiling {
        /// Rejected `u128` byte extent (`> u128::from(u64::MAX)`).
        total_bytes: u128,
    },
    /// Decoded `PieceSize` exceeded [`super::MAX_TRANSPORT_PIECE_PAYLOAD_BYTES`].
    PieceSizeExceedsTransportCeiling {
        /// Rejected piece byte width.
        piece_size_bytes: u32,
        /// Maximum permitted per-piece payload byte length.
        max_piece_payload_bytes: usize,
    },
    /// Verified piece carried zero `MerkleVerifiedSliceProduct` frames.
    EmptyVerifiedSliceList,
    /// Verified piece carried more than [`super::MAX_VERIFIED_SLICES_PER_PIECE`] frames.
    VerifiedSliceCountExceedsMaximum {
        /// Observed slice count.
        actual_count: usize,
        /// Maximum permitted slice count per piece.
        max_count: usize,
    },
    /// Accumulated verified slice payload bytes exceeded [`super::MAX_TRANSPORT_PIECE_PAYLOAD_BYTES`].
    VerifiedPiecePayloadExceedsMaximum {
        /// Observed accumulated byte count.
        actual_bytes: usize,
        /// Maximum permitted single-piece payload byte count.
        max_bytes: usize,
    },
    /// Decoded `MerkleVerifiedSliceView` disagreed with `target` on `MerkleRoot` or `total_byte_length`.
    VerifiedSliceRootOrExtentDisagreement {
        /// Expected `u64` object byte extent from `target`.
        expected_total_bytes: u64,
        /// Actual `u64` object byte extent decoded from slice.
        actual_total_bytes: u64,
    },
    /// Decoded verified slice `slice_start` left a gap, overlapped, or started at the wrong offset.
    NonContiguousVerifiedSliceWindow {
        /// Expected contiguous starting byte offset.
        expected_slice_start: u64,
        /// Actual `slice_start` decoded from slice.
        actual_slice_start: u64,
    },
    /// Verified slices did not cover the exact `PieceSpan::byte_length`.
    IncompleteVerifiedPieceSpan {
        /// Expected piece byte length from `PieceSpan`.
        expected_piece_bytes: u32,
        /// Actual verified byte count accumulated across slices.
        actual_verified_bytes: u32,
    },
    /// Empty (`0`-piece) swarm object received a piece batch or missing-piece selection instead of `EmptyObjectRootLeaf`.
    EmptyObjectRequiresRootLeafPayload {
        /// Actual piece or selection count supplied against the `0`-piece target.
        actual_piece_count: u64,
    },
    /// Non-empty (`piece_count >= 1`) swarm object received `EmptyObjectRootLeaf` instead of a piece batch or missing-piece selection.
    NonEmptyObjectRequiresPieceBatch,
    /// `EmptyObjectRootLeaf` slice decoded to non-empty `slice_bytes`.
    NonZeroPayloadOnEmptyObjectRootLeaf {
        /// Non-zero byte count observed on the root-leaf slice.
        actual_bytes: usize,
    },
    /// `VerifiedPieceBatchPayload::Pieces` carried zero pieces.
    EmptyPieceBatch,
    /// `VerifiedPieceBatchPayload::Pieces` exceeded [`super::MAX_TRANSPORT_PIECE_BATCH_COUNT`].
    PieceBatchCountExceedsMaximum {
        /// Observed piece count in batch.
        actual_count: usize,
        /// Maximum permitted piece batch count.
        max_count: usize,
    },
    /// Adjacent `VerifiedTransportPiece` entries were duplicate or not in strictly ascending `PieceIndex` order.
    NonAscendingPieceBatchOrder {
        /// Preceding piece index in the non-ascending pair.
        previous_piece_index: u64,
        /// Duplicate or lesser following piece index.
        offending_piece_index: u64,
    },
    /// [`super::TransportLocatorTranslationProduct`] form descriptor disagreed with `accepted_form`.
    LocatorTranslationFormMismatch {
        /// Expected translation form descriptor.
        expected_form: TransportLocatorTranslationForm,
        /// Actual translation form descriptor.
        actual_form: TransportLocatorTranslationForm,
    },
    /// Decoded `SwarmLocatorView::target` disagreed with `SwarmObjectTarget` on scope, identities, or `MerkleRoot`.
    LocatorTargetBindingDisagreement,
    /// Transfer input envelope form descriptor disagreed with `accepted_form` or operation arm.
    TransferEnvelopeFormMismatch {
        /// Expected transfer envelope form descriptor.
        expected_form: TransportTransferEnvelopeForm,
        /// Actual transfer envelope form descriptor.
        actual_form: TransportTransferEnvelopeForm,
    },
    /// Decoded `MerkleOutboardView` disagreed with `target` on `MerkleRoot` or `total_byte_length`.
    OutboardRootOrExtentDisagreement {
        /// Expected `u64` object byte extent from `target`.
        expected_total_bytes: u64,
        /// Actual `u64` object byte extent decoded from outboard.
        actual_total_bytes: u64,
    },
    /// Root-to-locator translation envelope omitted one or more pieces in `0..target.piece_count()`.
    TranslationRequiresCompleteObjectPieces {
        /// Total pieces required by `target.piece_count()`.
        expected_piece_count: u64,
        /// Actual verified piece count supplied in `verified_payload`.
        actual_piece_count: usize,
    },
    /// `relay_hint_uri` was supplied on a `SwarmLocatorKind::BitTorrentV1` translation envelope.
    RelayHintForbiddenOnBitTorrentLocator,
    /// Transfer envelope or seed-staging output carried an empty swarm locator set.
    EmptyLocatorSet,
    /// Swarm locator set exceeded [`super::MAX_TRANSPORT_LOCATOR_SET_COUNT`].
    LocatorSetExceedsMaximum {
        /// Observed locator count.
        actual_count: usize,
        /// Maximum permitted locator count.
        max_count: usize,
    },
    /// Swarm locator set contained duplicate `SwarmLocatorProduct` entries.
    DuplicateSwarmLocatorInSet,
    /// `PieceAcquisitionSelection::MissingPieces` carried zero piece indices.
    EmptyMissingPieceSelection,
    /// `PieceAcquisitionSelection::MissingPieces` exceeded [`super::MAX_TRANSPORT_PIECE_BATCH_COUNT`].
    MissingPieceSelectionExceedsMaximum {
        /// Observed requested piece index count.
        actual_count: usize,
        /// Maximum permitted missing-piece batch count.
        max_count: usize,
    },
    /// Adjacent `PieceIndex` entries in `MissingPieces` were duplicate or not strictly ascending.
    NonAscendingMissingPieceSelection {
        /// Preceding requested piece index in the non-ascending pair.
        previous_piece_index: u64,
        /// Duplicate or lesser following requested piece index.
        offending_piece_index: u64,
    },
    /// `CandidatePeerPolicy::ObservedUnfiltered` was supplied on a transport stage, envelope, holder scope, or declaration.
    UnfilteredCandidatePeerPolicyForbidden,
    /// A peer dial policy was supplied on `TransportOperationKind::TranslateRootToLocator`.
    PeerDialPolicyForbiddenOnTranslation,
    /// `peer_dial_policy` was `None` on a network-peer transport operation (`AcquireVerifiedPieces` or `StageVerifiedObjectForSeeding`).
    MissingPeerDialPolicyForNetworkOperation {
        /// Network-using operation missing a bogon-filtered `CandidatePeerPolicy`.
        operation_kind: TransportOperationKind,
    },
    /// Candidate peer set exceeded [`super::MAX_TRANSPORT_CANDIDATE_PEERS`].
    CandidatePeerCountExceedsMaximum {
        /// Observed candidate peer count.
        actual_count: usize,
        /// Maximum permitted candidate peer count.
        max_count: usize,
    },
    /// Decoded `CandidatePeerView::object_root` disagreed with `target.decoded_root()`.
    CandidatePeerRootDisagreement,
    /// Candidate peer set contained two entries with the same `CandidatePeerDeduplicationKey`.
    DuplicateCandidatePeerEndpoint,
    /// Verified output product form descriptor disagreed with `accepted_form` or output arm.
    VerifiedOutputFormMismatch {
        /// Expected verified output form descriptor.
        expected_form: TransportVerifiedOutputForm,
        /// Actual verified output form descriptor.
        actual_form: TransportVerifiedOutputForm,
    },
    /// Output product `target` disagreed with the originating request envelope's `target`.
    OutputTargetMismatch,
    /// `VerifiedPieceAcquisitionOutput::active_locator` was not present in `request.locators()`.
    ActiveLocatorAbsentFromRequest,
    /// Delivered `VerifiedPieceBatchPayload` did not match the requested `PieceAcquisitionSelection`.
    DeliveredPiecesDoNotMatchRequestedSelection,
    /// `remaining_unfetched_piece_count` exceeded `target.piece_count() - delivered_count`.
    RemainingUnfetchedPieceCountInvalid {
        /// Total pieces on `target`.
        piece_count: u64,
        /// Count of verified pieces delivered in this batch.
        delivered_count: u64,
        /// Rejected `remaining_unfetched_piece_count`.
        reported_remaining: u64,
    },
    /// `VerifiedSeedStagingOutput::registered_locators` disagreed with `request.locators()`.
    RegisteredLocatorsMismatch,
    /// `staged_piece_count` exceeded `target.piece_count()`.
    StagedPieceCountExceedsObjectPieceCount {
        /// Total pieces on `target`.
        piece_count: u64,
        /// Rejected `staged_piece_count`.
        staged_piece_count: u64,
    },
    /// `complete_object_staged` disagreed with `staged_piece_count == target.piece_count()`.
    CompleteObjectStagedFlagInconsistent {
        /// Total pieces on `target`.
        piece_count: u64,
        /// Reported `staged_piece_count`.
        staged_piece_count: u64,
        /// Rejected `complete_object_staged` flag.
        complete_object_staged: bool,
    },
    /// `staged_piece_count` was smaller than `request`'s delivered piece count.
    StagedPieceCountBelowDelivered {
        /// Reported `staged_piece_count`.
        staged_piece_count: u32,
        /// Verified piece count delivered in `request`.
        delivered_piece_count: u32,
    },
    /// A required holder-scope or member-declaration capability `BTreeSet` was empty.
    EmptyDeclaredCapabilitySet {
        /// Closed identifier naming the empty capability field.
        field: TransportCapabilityField,
    },
    /// `TransportDeclaration::supported_operations` omitted a cohesive `TransportOperationKind`.
    NonCohesiveOperationSet {
        /// First omitted `TransportOperationKind` in canonical order.
        missing_operation: TransportOperationKind,
    },
    /// `TransportDeclaration::required_slot_relations` omitted a mandatory `TransportSlotRelation`.
    IncompleteDeclaredSlotRelations {
        /// First omitted `TransportSlotRelation` in canonical order.
        missing_relation: TransportSlotRelation,
    },
    /// `TransportHolderScope` permitted network operations while `allowed_peer_dial_policies` was empty.
    PeerDialPoliciesRequiredWhenNetworkOperationsPermitted,
    /// `TransportHolderScope` permitted solely `TranslateRootToLocator` while `allowed_peer_dial_policies` was non-empty.
    PeerDialPoliciesForbiddenOnTranslationOnlyScope,
}

pub(super) type InternalAdmissionReturn<T> = Result<T, TransportDeclarationError>;
pub(super) type InternalUnitReturn = Result<(), TransportDeclarationError>;
pub(super) type InternalBytesReturn = Result<Vec<u8>, TransportDeclarationError>;
pub(super) type InternalLocatorsViewReturn =
    Result<Vec<protocol_products::swarm_locators::SwarmLocatorView>, TransportDeclarationError>;
pub(super) type InternalPeersViewReturn =
    Result<Vec<protocol_products::swarm_locators::CandidatePeerView>, TransportDeclarationError>;
pub(super) type InternalOutboardViewReturn =
    Result<protocol_products::merkle_commitment::MerkleOutboardView, TransportDeclarationError>;
pub(super) type InternalDecodedSlicesReturn = Result<
    Vec<protocol_products::merkle_commitment::MerkleVerifiedSliceView>,
    TransportDeclarationError,
>;

pub(super) struct DecodedTargetComponents {
    pub(super) deployment_id: Option<protocol_products::deployment_identity::DeploymentIdView>,
    pub(super) parameter_set_digest:
        Option<protocol_products::deployment_identity::ParameterSetDigestView>,
    pub(super) object_root: protocol_products::merkle_commitment::MerkleRoot,
    pub(super) geometry: protocol_products::piece_geometry::PieceGeometry,
    pub(super) total_byte_length: u64,
}

pub(super) type InternalDecodedTargetReturn =
    Result<DecodedTargetComponents, TransportDeclarationError>;
#[cfg(test)]
pub(super) type InternalProptestRunReturn<T> = Result<(), proptest::test_runner::TestError<T>>;
