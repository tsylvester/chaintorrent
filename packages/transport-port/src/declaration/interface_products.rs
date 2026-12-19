//! Owned swarm object targets, streaming-Merkle-verified piece and batch products, root-to-locator translation products, typed views, constructor/validation parameter objects, and return aliases for [`super`].

use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdView, ParameterSetDigest, ParameterSetDigestView,
};
use protocol_products::merkle_commitment::{
    MerkleRoot, MerkleRootProduct, MerkleVerifiedSliceProduct, MerkleVerifiedSliceView,
};
use protocol_products::piece_geometry::{PieceGeometry, PieceGeometryProduct, PieceIndex};
use protocol_products::swarm_locators::{SwarmLocatorProduct, SwarmLocatorView};

use super::interface::{TransportLocatorTranslationForm, TransportObjectTargetForm};
use super::interface_declaration::TransportDeclarationError;

/// Closed swarm object identity binding deployment ciphertext, independent per-parameter-set header sidecars, or content-root-only ciphertext addressing.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum SwarmObjectIdentity {
    /// Registry-assigned deployment ciphertext object (`FF-04`).
    DeploymentCiphertext {
        /// Canonical `64`-byte deployment identifier product.
        deployment_id: DeploymentId,
    },
    /// Independent per-live-parameter-set header-sidecar swarm object (`FF-04`, `SW-01`).
    HeaderSidecar {
        /// Canonical `64`-byte deployment identifier product.
        deployment_id: DeploymentId,
        /// Canonical `64`-byte parameter-set digest product.
        parameter_set_digest: ParameterSetDigest,
    },
    /// Content-root-only ciphertext swarm object (`SW-01`, `EC-02`).
    RootScopedCiphertext,
}

/// Constructor parameters for [`SwarmObjectTarget::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwarmObjectTargetConstructorParams {
    /// Closed bounded target form descriptor.
    pub form: TransportObjectTargetForm,
    /// Swarm object identity matching `form.object_kind`.
    pub identity: SwarmObjectIdentity,
    /// Canonical `MerkleRootProduct` matching `form.merkle_root_form()`.
    pub object_root: MerkleRootProduct,
    /// Canonical `PieceGeometryProduct` matching `form.geometry_form`.
    pub piece_geometry: PieceGeometryProduct,
}

/// Receipt-validation parameters for [`SwarmObjectTarget::validate_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ValidateSwarmObjectTargetParams {
    /// Expected closed target form descriptor accepted by the consumer.
    pub accepted_form: TransportObjectTargetForm,
}

/// Decoded typed view projected by [`SwarmObjectTarget::validate_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SwarmObjectTargetView {
    /// Validated closed target form descriptor.
    pub form: TransportObjectTargetForm,
    /// Decoded `DeploymentIdView` when `form.object_kind` is `DeploymentCiphertext` or `HeaderSidecar`.
    pub deployment_id: Option<DeploymentIdView>,
    /// Decoded `ParameterSetDigestView` when `form.object_kind` is `HeaderSidecar`.
    pub parameter_set_digest: Option<ParameterSetDigestView>,
    /// Decoded `64`-byte object `MerkleRoot`.
    pub object_root: MerkleRoot,
    /// Decoded `PieceGeometry`.
    pub geometry: PieceGeometry,
    /// Validated `u64` streaming byte extent.
    pub total_byte_length: u64,
}

/// Two-arm outcome returned by [`SwarmObjectTarget::try_new`].
pub type SwarmObjectTargetTryNewReturn = Result<SwarmObjectTarget, TransportDeclarationError>;

/// Two-arm outcome returned by [`SwarmObjectTarget::validate_receipt`].
pub type ValidateSwarmObjectTargetReturn = Result<SwarmObjectTargetView, TransportDeclarationError>;

/// Owned swarm object target pairing a [`TransportObjectTargetForm`], [`SwarmObjectIdentity`], [`MerkleRootProduct`], and [`PieceGeometryProduct`].
///
/// # Examples
///
/// ```
/// // Covers: SW-01@v3, EC-02@v3, BRANCH-TARGET-VALID
/// // Contract: SwarmObjectTarget::try_new validates root-scoped ciphertext targets against canonical root and piece-geometry wrappers and projects SwarmObjectTargetView.
/// // Arrange: construct canonical CtMerkle512_4kV1 Ciphertext MerkleRootProduct and 16 KiB PieceGeometryProduct for a 32 KiB object.
/// // Act: construct SwarmObjectTarget via try_new and validate via validate_receipt.
/// // Assert: target exposes 32_768 total_byte_length, 16_384 piece_size_bytes, and 2 piece_count, and validate_receipt returns matching SwarmObjectTargetView.
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleRoot,
///     MerkleRootConstructorParams, MerkleRootForm, MerkleRootProduct,
///     MerkleRootProductConstructorParams, MerkleRootView,
/// };
/// use protocol_products::piece_geometry::{
///     AddressableExtent, AddressableExtentConstructorParams, CounterLayout,
///     EncodePieceGeometryParams, ExtentWireWidth, MIN_PIECE_SIZE_BYTES, PieceGeometry,
///     PieceGeometryConstructorParams, PieceGeometryForm, PieceGeometryProduct,
///     PieceGeometryView, PieceGroupSize, PieceGroupSizeConstructorParams, PieceSize,
///     PieceSizeConstructorParams,
/// };
/// use transport_port::declaration::{
///     SwarmObjectIdentity, SwarmObjectTarget, SwarmObjectTargetConstructorParams,
///     TransportDeclarationError, TransportObjectKind, TransportObjectTargetForm,
///     ValidateSwarmObjectTargetParams,
/// };
///
/// // Arrange
/// let root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: [0x44_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })
/// .map_err(TransportDeclarationError::MerkleCommitment)?;
/// let root_form = MerkleRootForm::Ciphertext {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     codec_kind: MerkleCodecKind::FieldFrame,
/// };
/// let object_root = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
///     form: root_form,
///     view: MerkleRootView::Ciphertext {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         root,
///     },
/// })
/// .map_err(TransportDeclarationError::MerkleCommitment)?;
/// let geometry_form = PieceGeometryForm::FieldFrame {
///     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///     extent_width: ExtentWireWidth::SixtyFour,
/// };
/// let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
///     piece_size: PieceSize::try_new(PieceSizeConstructorParams {
///         bytes: MIN_PIECE_SIZE_BYTES,
///     })
///     .map_err(TransportDeclarationError::PieceGeometry)?,
///     piece_group_size: PieceGroupSize::try_new(PieceGroupSizeConstructorParams {
///         bytes: MIN_PIECE_SIZE_BYTES,
///     })
///     .map_err(TransportDeclarationError::PieceGeometry)?,
///     addressable_extent: AddressableExtent::try_new(AddressableExtentConstructorParams {
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         total_bytes: 32_768,
///     })
///     .map_err(TransportDeclarationError::PieceGeometry)?,
/// })
/// .map_err(TransportDeclarationError::PieceGeometry)?;
/// let piece_geometry = PieceGeometryProduct::encode(EncodePieceGeometryParams {
///     form: geometry_form,
///     view: PieceGeometryView { geometry },
/// })
/// .map_err(TransportDeclarationError::PieceGeometry)?;
/// let target_form = TransportObjectTargetForm {
///     object_kind: TransportObjectKind::RootScopedCiphertext,
///     commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     merkle_codec_kind: MerkleCodecKind::FieldFrame,
///     geometry_form,
/// };
///
/// // Act
/// let target = SwarmObjectTarget::try_new(SwarmObjectTargetConstructorParams {
///     form: target_form,
///     identity: SwarmObjectIdentity::RootScopedCiphertext,
///     object_root,
///     piece_geometry,
/// })?;
/// let view = target.validate_receipt(ValidateSwarmObjectTargetParams {
///     accepted_form: target_form,
/// })?;
///
/// // Assert
/// assert_eq!(target.total_byte_length(), 32_768);
/// assert_eq!(target.piece_size_bytes(), MIN_PIECE_SIZE_BYTES);
/// assert_eq!(target.piece_count(), 2);
/// assert_eq!(view.object_root, root);
/// assert_eq!(view.deployment_id, None);
/// # Ok::<(), TransportDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwarmObjectTarget {
    pub(super) form: TransportObjectTargetForm,
    pub(super) identity: SwarmObjectIdentity,
    pub(super) object_root_product: MerkleRootProduct,
    pub(super) piece_geometry_product: PieceGeometryProduct,
    pub(super) decoded_root: MerkleRoot,
    pub(super) total_byte_length: u64,
    pub(super) piece_size_bytes: u32,
    pub(super) piece_count: u64,
}

/// Constructor parameters for [`VerifiedTransportPiece::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedTransportPieceConstructorParams {
    /// Expected closed target form descriptor under which `target` and `verified_slices` are validated.
    pub expected_target_form: TransportObjectTargetForm,
    /// Authenticated swarm object target governing `piece_index` and slice commitments.
    pub target: SwarmObjectTarget,
    /// Zero-based piece index (`< target.piece_count()`).
    pub piece_index: PieceIndex,
    /// Contiguous `1..=MAX_VERIFIED_SLICES_PER_PIECE` verified Merkle slice products covering `piece_index`.
    pub verified_slices: Vec<MerkleVerifiedSliceProduct>,
}

/// Receipt-validation parameters for [`VerifiedTransportPiece::validate_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidateVerifiedTransportPieceParams<'a> {
    /// Borrowed swarm object target against which this piece is verified.
    pub target: &'a SwarmObjectTarget,
    /// Expected closed target form descriptor accepted by the consumer.
    pub expected_target_form: TransportObjectTargetForm,
}

/// Decoded typed view projected by [`VerifiedTransportPiece::validate_receipt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedTransportPieceView {
    /// Validated closed target form descriptor.
    pub target_form: TransportObjectTargetForm,
    /// Authenticated `64`-byte object `MerkleRoot`.
    pub object_root: MerkleRoot,
    /// Validated in-range `PieceIndex`.
    pub piece_index: PieceIndex,
    /// Exact starting byte offset of `piece_index` within `target`.
    pub piece_byte_offset: u64,
    /// Exact occupied byte length of `piece_index` (`1..=MAX_TRANSPORT_PIECE_PAYLOAD_BYTES`).
    pub piece_byte_length: u32,
    /// Decoded contiguous `MerkleVerifiedSliceView` frames covering `[piece_byte_offset .. piece_byte_offset + piece_byte_length)`.
    pub decoded_slices: Vec<MerkleVerifiedSliceView>,
}

/// Two-arm outcome returned by [`VerifiedTransportPiece::try_new`].
pub type VerifiedTransportPieceTryNewReturn =
    Result<VerifiedTransportPiece, TransportDeclarationError>;

/// Two-arm outcome returned by [`VerifiedTransportPiece::validate_receipt`].
pub type ValidateVerifiedTransportPieceReturn =
    Result<VerifiedTransportPieceView, TransportDeclarationError>;

/// Two-arm outcome returned by [`VerifiedTransportPiece::reassemble_verified_bytes`].
pub type ReassembleVerifiedPieceReturn = Result<Vec<u8>, TransportDeclarationError>;

/// Streaming-Merkle-verified transport piece pairing an in-range [`PieceIndex`] with contiguous [`MerkleVerifiedSliceProduct`] frames.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedTransportPiece {
    pub(super) target_form: TransportObjectTargetForm,
    pub(super) object_root: MerkleRoot,
    pub(super) total_byte_length: u64,
    pub(super) piece_index: PieceIndex,
    pub(super) piece_byte_offset: u64,
    pub(super) piece_byte_length: u32,
    pub(super) verified_slices: Vec<MerkleVerifiedSliceProduct>,
}

/// Closed two-arm verified piece batch payload partitioning `0`-byte root-leaf swarm objects from non-empty piece batches (`EC-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifiedPieceBatchPayload {
    /// Single `0`-byte empty-object root-leaf slice when `total_byte_length == 0` and `piece_count == 0`.
    EmptyObjectRootLeaf {
        /// Canonical `0`-byte root-leaf `MerkleVerifiedSliceProduct`.
        root_leaf_slice: MerkleVerifiedSliceProduct,
    },
    /// Non-empty strictly ascending verified piece batch (`1..=MAX_TRANSPORT_PIECE_BATCH_COUNT`) when `total_byte_length >= 1`.
    Pieces {
        /// Verified pieces ordered strictly by ascending `PieceIndex`.
        pieces: Vec<VerifiedTransportPiece>,
    },
}

/// Receipt-validation parameters for [`VerifiedPieceBatchPayload::validate_for_target`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidateVerifiedPieceBatchParams<'a> {
    /// Borrowed swarm object target against which the batch payload is verified.
    pub target: &'a SwarmObjectTarget,
    /// Expected closed target form descriptor accepted by the consumer.
    pub expected_target_form: TransportObjectTargetForm,
}

/// Decoded typed view projected by [`VerifiedPieceBatchPayload::validate_for_target`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifiedPieceBatchPayloadView {
    /// Decoded `0`-byte empty-object root-leaf view.
    EmptyObjectRootLeaf {
        /// Decoded `0`-byte `MerkleVerifiedSliceView`.
        root_leaf_view: Box<MerkleVerifiedSliceView>,
    },
    /// Decoded strictly ascending verified piece views.
    Pieces {
        /// Validated `VerifiedTransportPieceView` entries in strictly ascending `PieceIndex` order.
        pieces: Vec<VerifiedTransportPieceView>,
    },
}

/// Two-arm outcome returned by [`VerifiedPieceBatchPayload::validate_for_target`].
pub type ValidateVerifiedPieceBatchReturn =
    Result<VerifiedPieceBatchPayloadView, TransportDeclarationError>;

/// Constructor parameters for [`TransportLocatorTranslationProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportLocatorTranslationConstructorParams {
    /// Closed translation form descriptor.
    pub form: TransportLocatorTranslationForm,
    /// Authenticated swarm object target.
    pub target: SwarmObjectTarget,
    /// Adapter-translated `SwarmLocatorProduct` bound to `target`.
    pub locator: SwarmLocatorProduct,
}

/// Receipt-validation parameters for [`TransportLocatorTranslationProduct::validate_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ValidateTransportLocatorTranslationParams {
    /// Expected closed translation form descriptor accepted by the consumer.
    pub accepted_form: TransportLocatorTranslationForm,
}

/// Decoded typed view projected by [`TransportLocatorTranslationProduct::validate_receipt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportLocatorTranslationView {
    /// Validated closed translation form descriptor.
    pub form: TransportLocatorTranslationForm,
    /// Decoded swarm object target view.
    pub target: SwarmObjectTargetView,
    /// Decoded swarm locator view bound to `target`.
    pub locator: SwarmLocatorView,
}

/// Two-arm outcome returned by [`TransportLocatorTranslationProduct::try_new`].
pub type TransportLocatorTranslationTryNewReturn =
    Result<TransportLocatorTranslationProduct, TransportDeclarationError>;

/// Two-arm outcome returned by [`TransportLocatorTranslationProduct::validate_receipt`].
pub type ValidateTransportLocatorTranslationReturn =
    Result<TransportLocatorTranslationView, TransportDeclarationError>;

/// Owned root-to-locator translation output product pairing a validated [`SwarmObjectTarget`] with its [`SwarmLocatorProduct`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportLocatorTranslationProduct {
    pub(super) form: TransportLocatorTranslationForm,
    pub(super) target: SwarmObjectTarget,
    pub(super) locator: SwarmLocatorProduct,
}
