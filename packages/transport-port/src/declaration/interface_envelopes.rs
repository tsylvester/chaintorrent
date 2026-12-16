//! Per-object swarm transfer input envelopes, verified family output products, typed views, fingerprinting parameters, and return aliases for [`super`].

use boundary_wrappers::idempotency_primitives::InputFingerprint;
use boundary_wrappers::secret_wrapper::SecretWrapper;
use protocol_products::merkle_commitment::{MerkleOutboardProduct, MerkleOutboardView};
use protocol_products::piece_geometry::PieceIndex;
use protocol_products::swarm_locators::{
    CandidatePeerProduct, CandidatePeerView, SwarmLocatorProduct, SwarmLocatorView,
};

use super::interface::{TransportTransferEnvelopeForm, TransportVerifiedOutputForm};
use super::interface_declaration::TransportDeclarationError;
use super::interface_products::{
    SwarmObjectTarget, SwarmObjectTargetView, TransportLocatorTranslationProduct,
    TransportLocatorTranslationView, VerifiedPieceBatchPayload, VerifiedPieceBatchPayloadView,
};

/// Constructor parameters for [`RootToLocatorTranslationEnvelope::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootToLocatorTranslationEnvelopeConstructorParams {
    /// Closed transfer envelope form descriptor (`TranslateRootToLocator`).
    pub form: TransportTransferEnvelopeForm,
    /// Authenticated swarm object target.
    pub target: SwarmObjectTarget,
    /// Verified-streaming Merkle outboard matching `target`.
    pub outboard: MerkleOutboardProduct,
    /// Complete verified piece payload covering `0..target.piece_count()` (or `EmptyObjectRootLeaf` when `0` bytes).
    pub verified_payload: VerifiedPieceBatchPayload,
    /// Optional trackerless DNS relay hint URI (refused on `BitTorrentV1`, validated on `MerkleStreamNative`).
    pub relay_hint_uri: Option<String>,
}

/// Receipt-validation parameters for [`RootToLocatorTranslationEnvelope::validate_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ValidateRootToLocatorEnvelopeParams {
    /// Expected closed transfer envelope form descriptor.
    pub accepted_form: TransportTransferEnvelopeForm,
}

/// Decoded typed view projected by [`RootToLocatorTranslationEnvelope::validate_receipt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootToLocatorTranslationEnvelopeView {
    /// Validated closed transfer envelope form descriptor.
    pub form: TransportTransferEnvelopeForm,
    /// Validated swarm object target view.
    pub target: SwarmObjectTargetView,
    /// Decoded Merkle outboard view matching `target`.
    pub outboard: MerkleOutboardView,
    /// Validated complete verified piece batch payload view.
    pub verified_payload: VerifiedPieceBatchPayloadView,
    /// Validated optional relay hint URI.
    pub relay_hint_uri: Option<String>,
}

/// Two-arm outcome returned by [`RootToLocatorTranslationEnvelope::try_new`].
pub type RootToLocatorTranslationEnvelopeTryNewReturn =
    Result<RootToLocatorTranslationEnvelope, TransportDeclarationError>;

/// Two-arm outcome returned by [`RootToLocatorTranslationEnvelope::validate_receipt`].
pub type ValidateRootToLocatorEnvelopeReturn =
    Result<RootToLocatorTranslationEnvelopeView, TransportDeclarationError>;

/// Transfer input envelope requesting adapter-owned translation from authenticated `bytes64` object bytes into a [`SwarmLocatorProduct`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootToLocatorTranslationEnvelope {
    pub(super) form: TransportTransferEnvelopeForm,
    pub(super) target: SwarmObjectTarget,
    pub(super) outboard: MerkleOutboardProduct,
    pub(super) verified_payload: VerifiedPieceBatchPayload,
    pub(super) relay_hint_uri: Option<String>,
}

/// Closed piece-selection sum type for resumable swarm piece acquisition (`SW-06`, `EC-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PieceAcquisitionSelection {
    /// Requests the single `0`-byte root-leaf slice for an empty (`0`-piece) swarm object (`EC-02`).
    EmptyObjectRootLeaf,
    /// Requests `1..=MAX_TRANSPORT_PIECE_BATCH_COUNT` strictly ascending missing `PieceIndex` entries (`SW-06`).
    MissingPieces {
        /// Strictly ascending, non-duplicate missing piece indices (`< target.piece_count()`).
        piece_indices: Vec<PieceIndex>,
    },
}

/// Constructor parameters for [`PieceAcquisitionTransferEnvelope::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PieceAcquisitionEnvelopeConstructorParams {
    /// Closed transfer envelope form descriptor (`AcquireVerifiedPieces`).
    pub form: TransportTransferEnvelopeForm,
    /// Authenticated swarm object target.
    pub target: SwarmObjectTarget,
    /// Non-empty deduplicated compatible swarm locators (`1..=MAX_TRANSPORT_LOCATOR_SET_COUNT`).
    pub locators: Vec<SwarmLocatorProduct>,
    /// Resumable missing-piece or empty-object root-leaf selection.
    pub selection: PieceAcquisitionSelection,
    /// Policy-admitted deduplicated candidate peer products (`0..=MAX_TRANSPORT_CANDIDATE_PEERS`).
    pub candidate_peers: Vec<CandidatePeerProduct>,
}

/// Receipt-validation parameters for [`PieceAcquisitionTransferEnvelope::validate_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ValidatePieceAcquisitionEnvelopeParams {
    /// Expected closed transfer envelope form descriptor.
    pub accepted_form: TransportTransferEnvelopeForm,
}

/// Decoded typed view projected by [`PieceAcquisitionTransferEnvelope::validate_receipt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PieceAcquisitionEnvelopeView {
    /// Validated closed transfer envelope form descriptor.
    pub form: TransportTransferEnvelopeForm,
    /// Validated swarm object target view.
    pub target: SwarmObjectTargetView,
    /// Decoded compatible swarm locator views.
    pub locators: Vec<SwarmLocatorView>,
    /// Validated missing-piece or empty-object selection.
    pub selection: PieceAcquisitionSelection,
    /// Decoded deduplicated candidate peer views.
    pub candidate_peers: Vec<CandidatePeerView>,
}

/// Two-arm outcome returned by [`PieceAcquisitionTransferEnvelope::try_new`].
pub type PieceAcquisitionEnvelopeTryNewReturn =
    Result<PieceAcquisitionTransferEnvelope, TransportDeclarationError>;

/// Two-arm outcome returned by [`PieceAcquisitionTransferEnvelope::validate_receipt`].
pub type ValidatePieceAcquisitionEnvelopeReturn =
    Result<PieceAcquisitionEnvelopeView, TransportDeclarationError>;

/// Transfer input envelope requesting resumable streaming-Merkle-verified piece acquisition across compatible locators and candidate peers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PieceAcquisitionTransferEnvelope {
    pub(super) form: TransportTransferEnvelopeForm,
    pub(super) target: SwarmObjectTarget,
    pub(super) locators: Vec<SwarmLocatorProduct>,
    pub(super) selection: PieceAcquisitionSelection,
    pub(super) candidate_peers: Vec<CandidatePeerProduct>,
}

/// Constructor parameters for [`ObjectSeedingTransferEnvelope::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectSeedingEnvelopeConstructorParams {
    /// Closed transfer envelope form descriptor (`StageVerifiedObjectForSeeding`).
    pub form: TransportTransferEnvelopeForm,
    /// Authenticated swarm object target.
    pub target: SwarmObjectTarget,
    /// Non-empty deduplicated compatible swarm locators (`1..=MAX_TRANSPORT_LOCATOR_SET_COUNT`).
    pub locators: Vec<SwarmLocatorProduct>,
    /// Verified-streaming Merkle outboard matching `target`.
    pub outboard: MerkleOutboardProduct,
    /// Full or resumed incremental verified piece batch payload (`SW-06`).
    pub verified_payload: VerifiedPieceBatchPayload,
    /// Policy-admitted deduplicated candidate peer products (`0..=MAX_TRANSPORT_CANDIDATE_PEERS`).
    pub candidate_peers: Vec<CandidatePeerProduct>,
}

/// Receipt-validation parameters for [`ObjectSeedingTransferEnvelope::validate_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ValidateObjectSeedingEnvelopeParams {
    /// Expected closed transfer envelope form descriptor.
    pub accepted_form: TransportTransferEnvelopeForm,
}

/// Decoded typed view projected by [`ObjectSeedingTransferEnvelope::validate_receipt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectSeedingEnvelopeView {
    /// Validated closed transfer envelope form descriptor.
    pub form: TransportTransferEnvelopeForm,
    /// Validated swarm object target view.
    pub target: SwarmObjectTargetView,
    /// Decoded compatible swarm locator views.
    pub locators: Vec<SwarmLocatorView>,
    /// Decoded Merkle outboard view matching `target`.
    pub outboard: MerkleOutboardView,
    /// Validated verified piece batch payload view.
    pub verified_payload: VerifiedPieceBatchPayloadView,
    /// Decoded deduplicated candidate peer views.
    pub candidate_peers: Vec<CandidatePeerView>,
}

/// Two-arm outcome returned by [`ObjectSeedingTransferEnvelope::try_new`].
pub type ObjectSeedingEnvelopeTryNewReturn =
    Result<ObjectSeedingTransferEnvelope, TransportDeclarationError>;

/// Two-arm outcome returned by [`ObjectSeedingTransferEnvelope::validate_receipt`].
pub type ValidateObjectSeedingEnvelopeReturn =
    Result<ObjectSeedingEnvelopeView, TransportDeclarationError>;

/// Transfer input envelope staging full or resumed incremental verified swarm object pieces for peer seeding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectSeedingTransferEnvelope {
    pub(super) form: TransportTransferEnvelopeForm,
    pub(super) target: SwarmObjectTarget,
    pub(super) locators: Vec<SwarmLocatorProduct>,
    pub(super) outboard: MerkleOutboardProduct,
    pub(super) verified_payload: VerifiedPieceBatchPayload,
    pub(super) candidate_peers: Vec<CandidatePeerProduct>,
}

/// Unified family transfer input envelope across all cohesive `transport-port` operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportTransferEnvelope {
    /// Root-to-locator translation envelope.
    TranslateRootToLocator(RootToLocatorTranslationEnvelope),
    /// Resumable verified piece acquisition envelope.
    AcquireVerifiedPieces(PieceAcquisitionTransferEnvelope),
    /// Verified object seeding envelope.
    StageVerifiedObjectForSeeding(ObjectSeedingTransferEnvelope),
}

/// Receipt-validation parameters for [`TransportTransferEnvelope::validate_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ValidateTransportTransferEnvelopeParams {
    /// Expected closed transfer envelope form descriptor.
    pub accepted_form: TransportTransferEnvelopeForm,
}

/// Unified decoded typed view projected by [`TransportTransferEnvelope::validate_receipt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportTransferEnvelopeView {
    /// Validated root-to-locator translation envelope view.
    TranslateRootToLocator(RootToLocatorTranslationEnvelopeView),
    /// Validated piece acquisition envelope view.
    AcquireVerifiedPieces(PieceAcquisitionEnvelopeView),
    /// Validated object seeding envelope view.
    StageVerifiedObjectForSeeding(ObjectSeedingEnvelopeView),
}

/// Two-arm outcome returned by [`TransportTransferEnvelope::validate_receipt`].
pub type ValidateTransportTransferEnvelopeReturn =
    Result<TransportTransferEnvelopeView, TransportDeclarationError>;

/// Domain-separated `KMAC256` fingerprinting parameters consumed by [`TransportTransferEnvelope::compute_envelope_fingerprint`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct TransportFingerprintParams<'a> {
    /// `KMAC256` PRF key slice delegated to [`SecretWrapper::keyed_digest`] and [`InputFingerprint::from_components`].
    pub digest_key: &'a [u8],
    /// Optional secret context bound via [`SecretWrapper::keyed_digest`] without exposing raw secret bytes.
    pub secret_context: Option<&'a SecretWrapper>,
}

/// Two-arm outcome returned by [`TransportTransferEnvelope::compute_envelope_fingerprint`].
pub type TransportFingerprintReturn = Result<InputFingerprint, TransportDeclarationError>;

/// Constructor parameters for [`VerifiedPieceAcquisitionOutput::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPieceAcquisitionOutputConstructorParams {
    /// Closed verified output form descriptor (`VerifiedPieceBatch`).
    pub form: TransportVerifiedOutputForm,
    /// Authenticated swarm object target.
    pub target: SwarmObjectTarget,
    /// Active swarm locator product through which the batch was acquired.
    pub active_locator: SwarmLocatorProduct,
    /// Streaming-Merkle-verified piece batch payload matching the requested selection.
    pub verified_payload: VerifiedPieceBatchPayload,
    /// Count of remaining unfetched pieces (`<= target.piece_count() - delivered_count`).
    pub remaining_unfetched_piece_count: u64,
}

/// Receipt-validation parameters for [`VerifiedPieceAcquisitionOutput::validate_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ValidateVerifiedPieceAcquisitionOutputParams {
    /// Expected closed verified output form descriptor.
    pub accepted_form: TransportVerifiedOutputForm,
}

/// Relational validation parameters for [`VerifiedPieceAcquisitionOutput::validate_against_request`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidateAcquisitionOutputAgainstRequestParams<'a> {
    /// Expected closed verified output form descriptor.
    pub accepted_form: TransportVerifiedOutputForm,
    /// Originating [`PieceAcquisitionTransferEnvelope`] request against which target, active locator, and delivered selection are checked.
    pub request: &'a PieceAcquisitionTransferEnvelope,
}

/// Decoded typed view projected by [`VerifiedPieceAcquisitionOutput::validate_receipt`] and [`VerifiedPieceAcquisitionOutput::validate_against_request`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPieceAcquisitionOutputView {
    /// Validated closed verified output form descriptor.
    pub form: TransportVerifiedOutputForm,
    /// Decoded swarm object target view.
    pub target: SwarmObjectTargetView,
    /// Decoded active swarm locator view.
    pub active_locator: SwarmLocatorView,
    /// Validated verified piece batch payload view.
    pub verified_payload: VerifiedPieceBatchPayloadView,
    /// Validated count of remaining unfetched pieces.
    pub remaining_unfetched_piece_count: u64,
}

/// Two-arm outcome returned by [`VerifiedPieceAcquisitionOutput::try_new`].
pub type VerifiedPieceAcquisitionOutputTryNewReturn =
    Result<VerifiedPieceAcquisitionOutput, TransportDeclarationError>;

/// Two-arm outcome returned by [`VerifiedPieceAcquisitionOutput::validate_receipt`] and [`VerifiedPieceAcquisitionOutput::validate_against_request`].
pub type ValidateVerifiedPieceAcquisitionOutputReturn =
    Result<VerifiedPieceAcquisitionOutputView, TransportDeclarationError>;

/// Owned streaming-Merkle-verified piece acquisition output product (`SW-01`, `SW-06`, `EC-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPieceAcquisitionOutput {
    pub(super) form: TransportVerifiedOutputForm,
    pub(super) target: SwarmObjectTarget,
    pub(super) active_locator: SwarmLocatorProduct,
    pub(super) verified_payload: VerifiedPieceBatchPayload,
    pub(super) remaining_unfetched_piece_count: u64,
}

/// Constructor parameters for [`VerifiedSeedStagingOutput::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSeedStagingOutputConstructorParams {
    /// Closed verified output form descriptor (`StagedSeedReceipt`).
    pub form: TransportVerifiedOutputForm,
    /// Authenticated swarm object target.
    pub target: SwarmObjectTarget,
    /// Non-empty deduplicated registered swarm locators (`1..=MAX_TRANSPORT_LOCATOR_SET_COUNT`).
    pub registered_locators: Vec<SwarmLocatorProduct>,
    /// Cumulative verified staged piece count (`<= target.piece_count()`).
    pub staged_piece_count: u64,
    /// Exact completion flag (`staged_piece_count == target.piece_count()`).
    pub complete_object_staged: bool,
}

/// Receipt-validation parameters for [`VerifiedSeedStagingOutput::validate_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ValidateVerifiedSeedStagingOutputParams {
    /// Expected closed verified output form descriptor.
    pub accepted_form: TransportVerifiedOutputForm,
}

/// Relational validation parameters for [`VerifiedSeedStagingOutput::validate_against_request`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidateSeedStagingOutputAgainstRequestParams<'a> {
    /// Expected closed verified output form descriptor.
    pub accepted_form: TransportVerifiedOutputForm,
    /// Originating [`ObjectSeedingTransferEnvelope`] request against which target, registered locators, and staged piece progress are checked.
    pub request: &'a ObjectSeedingTransferEnvelope,
}

/// Decoded typed view projected by [`VerifiedSeedStagingOutput::validate_receipt`] and [`VerifiedSeedStagingOutput::validate_against_request`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSeedStagingOutputView {
    /// Validated closed verified output form descriptor.
    pub form: TransportVerifiedOutputForm,
    /// Decoded swarm object target view.
    pub target: SwarmObjectTargetView,
    /// Decoded registered swarm locator views.
    pub registered_locators: Vec<SwarmLocatorView>,
    /// Validated cumulative staged piece count.
    pub staged_piece_count: u64,
    /// Validated completion flag (`staged_piece_count == target.piece_count()`).
    pub complete_object_staged: bool,
}

/// Two-arm outcome returned by [`VerifiedSeedStagingOutput::try_new`].
pub type VerifiedSeedStagingOutputTryNewReturn =
    Result<VerifiedSeedStagingOutput, TransportDeclarationError>;

/// Two-arm outcome returned by [`VerifiedSeedStagingOutput::validate_receipt`] and [`VerifiedSeedStagingOutput::validate_against_request`].
pub type ValidateVerifiedSeedStagingOutputReturn =
    Result<VerifiedSeedStagingOutputView, TransportDeclarationError>;

/// Owned verified seed-staging receipt output product (`SW-01`, `SW-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSeedStagingOutput {
    pub(super) form: TransportVerifiedOutputForm,
    pub(super) target: SwarmObjectTarget,
    pub(super) registered_locators: Vec<SwarmLocatorProduct>,
    pub(super) staged_piece_count: u64,
    pub(super) complete_object_staged: bool,
}

/// Unified family output across all cohesive `transport-port` operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportFamilyOutput {
    /// Translated swarm locator output.
    LocatorTranslated(TransportLocatorTranslationProduct),
    /// Streaming-Merkle-verified piece acquisition batch output.
    VerifiedPiecesAcquired(VerifiedPieceAcquisitionOutput),
    /// Verified seed-staging receipt output.
    ObjectStagedForSeeding(VerifiedSeedStagingOutput),
}

/// Receipt-validation parameters for [`TransportFamilyOutput::validate_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ValidateTransportFamilyOutputParams {
    /// Expected closed verified output form descriptor.
    pub accepted_form: TransportVerifiedOutputForm,
}

/// Unified decoded typed view projected by [`TransportFamilyOutput::validate_receipt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportFamilyOutputView {
    /// Decoded root-to-locator translation output view.
    LocatorTranslated(TransportLocatorTranslationView),
    /// Decoded verified piece acquisition output view.
    VerifiedPiecesAcquired(VerifiedPieceAcquisitionOutputView),
    /// Decoded verified seed-staging output view.
    ObjectStagedForSeeding(VerifiedSeedStagingOutputView),
}

/// Two-arm outcome returned by [`TransportFamilyOutput::validate_receipt`].
pub type ValidateTransportFamilyOutputReturn =
    Result<TransportFamilyOutputView, TransportDeclarationError>;
