//! Single-family boundary product views, wrappers, keyed-digest parameter structs, return aliases, and `test-support` strategy aliases for [`super`].

use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretWrapper};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitReceipt, SingleUseWrapper};
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;
use protocol_products::compatibility_suite::PayloadCipherIv;
use protocol_products::deployment_identity::DeploymentId;
#[cfg(any(test, feature = "test-support"))]
use protocol_products::piece_geometry::PieceGeometry;
use protocol_products::piece_geometry::{CounterLayout, GroupIndex};

use super::interface::{
    CipherCounterWindow, CipherIvFormDescriptor, CipherSliceFormDescriptor, CipherSlicePayloadKind,
};
use super::interface_error::CipherDeclarationError;

/// Domain-separated `NIST SP 800-185` `KMAC256` fingerprinting input parameters for public [`CipherIvProduct`] and [`CipherSliceProduct`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CipherPublicKeyedDigestParams<'a> {
    /// Zeroize-on-drop secret wrapper delegating `KMAC256` evaluation without exposing raw secret bytes.
    pub secret: &'a SecretWrapper,
    /// `KMAC256` PRF key slice delegated to [`SecretWrapper::keyed_digest`].
    pub digest_key: &'a [u8],
    /// Public caller transcript context bounded to `0..=MAX_CIPHER_DECLARATION_DIGEST_CONTEXT_BYTES`.
    pub context: &'a [u8],
}

/// Domain-separated `NIST SP 800-185` `KMAC256` fingerprinting input parameters for move-only [`SingleUseCipherIvProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CipherSingleUseKeyedDigestParams<'a> {
    /// `KMAC256` PRF key slice delegated to [`SingleUseWrapper::keyed_digest`].
    pub digest_key: &'a [u8],
    /// Public caller transcript context bounded to `0..=MAX_CIPHER_DECLARATION_DIGEST_CONTEXT_BYTES`.
    pub context: &'a [u8],
}

/// Two-arm `64`-byte `KMAC256` digest outcome returned by `<Product>::keyed_digest`.
pub type CipherKeyedDigestReturn = Result<KeyedDigest, CipherDeclarationError>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ResolvedWindowBlockBounds {
    pub(super) starting_block_index: u64,
    pub(super) ending_block_index: u64,
    pub(super) block_count: u32,
    pub(super) trailing_partial_block_bytes: Option<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PublicDigestTranscriptDimensions {
    pub(super) context_len_u32: u32,
    pub(super) encoding_len_u32: u32,
    pub(super) outer_transcript_capacity: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PublicDigestChunkDimensions {
    pub(super) chunk_index_u32: u32,
    pub(super) chunk_capacity: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SingleUseDigestTranscriptDimensions {
    pub(super) context_len_u32: u32,
    pub(super) transcript_capacity: usize,
}

pub(super) type InternalAdmissionReturn<T> = Result<T, CipherDeclarationError>;
pub(super) type InternalUnitReturn = Result<(), CipherDeclarationError>;
pub(super) type InternalBytesReturn = Result<Vec<u8>, CipherDeclarationError>;
pub(super) type InternalWindowBlockBoundsReturn =
    Result<ResolvedWindowBlockBounds, CipherDeclarationError>;
pub(super) type InternalPublicTranscriptDimensionsReturn =
    Result<PublicDigestTranscriptDimensions, CipherDeclarationError>;
pub(super) type InternalPublicChunkDimensionsReturn =
    Result<PublicDigestChunkDimensions, CipherDeclarationError>;
pub(super) type InternalSingleUseTranscriptDimensionsReturn =
    Result<SingleUseDigestTranscriptDimensions, CipherDeclarationError>;

/// Decoded deployment initialization-vector boundary view (`CR-01`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CipherIvView {
    /// Non-zero `bytes64` [`DeploymentId`] binding the initialization vector to one deployment stream.
    pub deployment_id: DeploymentId,
    /// Non-zero `8`-byte (`64/64`) or `12`-byte (`96/32`) [`PayloadCipherIv`].
    pub initialization_vector: PayloadCipherIv,
}

/// Form-encoder input parameters for [`CipherIvProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CipherIvProductConstructorParams {
    /// Expected closed [`CipherIvFormDescriptor`].
    pub form_descriptor: CipherIvFormDescriptor,
    /// Validated deployment initialization-vector view matching `form_descriptor`.
    pub view: CipherIvView,
}

/// Receipt-decoder conformance parameters for [`CipherIvProduct::decode_receipt`] and [`SingleUseCipherIvProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CipherIvReceiptParams {
    /// Accepted [`CipherIvFormDescriptor`] checked before wire decoding.
    pub accepted_form: CipherIvFormDescriptor,
}

/// Two-arm form-encoder return type for [`CipherIvProduct::try_new`].
pub type CipherIvProductTryNewReturn = Result<CipherIvProduct, CipherDeclarationError>;

/// Two-arm receipt-decoder return type for [`CipherIvProduct::decode_receipt`] and [`SingleUseCipherIvProduct::decode_receipt`].
pub type CipherIvDecodeReceiptReturn = Result<CipherIvView, CipherDeclarationError>;

/// Reusable deployment initialization-vector boundary product pairing [`CipherIvFormDescriptor`] with a private `V1` canonical byte encoding (`75` or `79` bytes).
///
/// # Examples
///
/// ```
/// // Covers: CR-01, BRANCH-CIPHER-IV-ENCODE-VALID, BRANCH-CIPHER-IV-DECODE-VALID, BRANCH-SINGLE-USE-IV-ENCODE-VALID, BRANCH-SINGLE-USE-IV-DECODE-VALID, BRANCH-SINGLE-USE-IV-COMMIT-SUCCESS
/// // Contract: SingleUseCipherIvProduct supports borrow-only decode_receipt and commits once under OutputEmission into a reusable CipherIvProduct matching direct try_new encoding.
/// // Arrange: non-zero 64-byte DeploymentId and 8-byte SixtyFourIvSixtyFour PayloadCipherIv.
/// // Act: encode direct CipherIvProduct via try_new, construct SingleUseCipherIvProduct, borrow-decode via decode_receipt, commit under OutputEmission, and decode the resulting CipherIvProduct.
/// // Assert: borrowed and committed decoded views equal the input CipherIvView, commit receipt records OutputEmission, and committed cipher_iv equals direct try_new CipherIvProduct.
/// use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
/// use cipher_port::declaration::{
///     CipherIvFormDescriptor, CipherIvProduct, CipherIvProductConstructorParams,
///     CipherIvReceiptParams, CipherIvView, SingleUseCipherIvProduct,
///     SingleUseCipherIvProductConstructorParams,
/// };
/// use protocol_products::compatibility_suite::{PayloadCipherIv, PayloadCipherIvConstructorParams};
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
///     DeploymentIdFormDescriptor, DeploymentIdView,
/// };
/// use protocol_products::piece_geometry::CounterLayout;
///
/// // Arrange
/// let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView { bytes: [0x33_u8; BYTES64_IDENTIFIER_BYTES] },
/// })?;
/// let iv = PayloadCipherIv::try_new(PayloadCipherIvConstructorParams {
///     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///     bytes: &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
/// })?;
/// let expected_view = CipherIvView { deployment_id, initialization_vector: iv };
///
/// // Act
/// let direct_iv = CipherIvProduct::try_new(CipherIvProductConstructorParams {
///     form_descriptor: CipherIvFormDescriptor::SixtyFourBit,
///     view: expected_view.clone(),
/// })?;
/// let single_use_iv = SingleUseCipherIvProduct::try_new(SingleUseCipherIvProductConstructorParams {
///     form_descriptor: CipherIvFormDescriptor::SixtyFourBit,
///     view: expected_view.clone(),
/// })?;
/// let borrowed_view = single_use_iv.decode_receipt(CipherIvReceiptParams {
///     accepted_form: CipherIvFormDescriptor::SixtyFourBit,
/// })?;
/// let committed = single_use_iv
///     .commit(SingleUseCommitParams { mode: SingleUseCommitMode::OutputEmission })
///     .map_err(|err| err.reason().clone())?;
/// let committed_view = committed.cipher_iv.decode_receipt(CipherIvReceiptParams {
///     accepted_form: CipherIvFormDescriptor::SixtyFourBit,
/// })?;
///
/// // Assert
/// assert_eq!(borrowed_view, expected_view);
/// assert_eq!(committed.commit_receipt.commit_mode, SingleUseCommitMode::OutputEmission);
/// assert_eq!(committed.cipher_iv, direct_iv);
/// assert_eq!(committed_view, expected_view);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CipherIvProduct {
    pub(super) form_descriptor: CipherIvFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Form-encoder input parameters for [`SingleUseCipherIvProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SingleUseCipherIvProductConstructorParams {
    /// Expected closed [`CipherIvFormDescriptor`].
    pub form_descriptor: CipherIvFormDescriptor,
    /// Validated deployment initialization-vector allocation view matching `form_descriptor`.
    pub view: CipherIvView,
}

/// Two-arm form-encoder return type for [`SingleUseCipherIvProduct::try_new`].
pub type SingleUseCipherIvProductTryNewReturn =
    Result<SingleUseCipherIvProduct, CipherDeclarationError>;

/// Move-only single-use initialization-vector allocation boundary product over [`SingleUseWrapper`] (`PublicSingleUseMaterialKind::PayloadCipherIv`).
pub struct SingleUseCipherIvProduct {
    pub(super) form_descriptor: CipherIvFormDescriptor,
    pub(super) wrapper: SingleUseWrapper,
}

/// Secret-free consumption receipt paired with the reusable [`CipherIvProduct`] successor returned by [`SingleUseCipherIvProduct::commit`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SingleUseCipherIvCommitOutcome {
    /// Secret-free consumption receipt emitted by [`SingleUseWrapper::commit`].
    pub commit_receipt: SingleUseCommitReceipt,
    /// Reusable [`CipherIvProduct`] bound upon consuming the single-use IV allocation.
    pub cipher_iv: CipherIvProduct,
}

/// Move-only pre-effect commit refusal pairing a secret-free [`CipherDeclarationError`] with the unconsumed [`SingleUseCipherIvProduct`].
pub struct SingleUseCipherIvCommitError {
    pub(super) reason: Box<CipherDeclarationError>,
    pub(super) unconsumed: Box<SingleUseCipherIvProduct>,
}

/// Two-arm consuming commit return type for [`SingleUseCipherIvProduct::commit`].
pub type SingleUseCipherIvCommitReturn =
    Result<SingleUseCipherIvCommitOutcome, SingleUseCipherIvCommitError>;

/// Two-arm block-count projection return type for [`CipherSliceView::block_count`].
pub type CipherBlockCountReturn = Result<u32, CipherDeclarationError>;

/// Two-arm ending-block-index projection return type for [`CipherSliceView::ending_block_index`].
pub type CipherBlockIndexReturn = Result<u64, CipherDeclarationError>;

/// Two-arm counter-window agreement return type for [`CipherSliceView::validate_against_window`].
pub type CipherCounterWindowCheckReturn = Result<CipherCounterWindow, CipherDeclarationError>;

/// Decoded aligned piece-group slice boundary view (`CR-01`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CipherSliceView {
    /// Slice payload confidentiality state (`Plaintext` vs `Ciphertext`).
    pub payload_kind: CipherSlicePayloadKind,
    /// Governing AES-CTR initialization-vector and block-counter layout.
    pub counter_layout: CounterLayout,
    /// Non-zero `bytes64` [`DeploymentId`] binding the slice to its deployment stream.
    pub deployment_id: DeploymentId,
    /// Validated zero-based [`GroupIndex`] (`0..=MAX_GROUP_INDEX`) of the containing piece group.
    pub group_index: GroupIndex,
    /// `16`-byte-aligned starting byte offset within `group_index`.
    pub group_byte_offset: u32,
    /// Starting `16`-byte AES-CTR block counter index in the deployment stream.
    pub starting_block_index: u64,
    /// Whether this slice terminates at the exact end of the deployment stream (admitting `1..=15`-byte keystream truncation).
    pub is_final_deployment_slice: bool,
    /// Non-empty slice payload bytes (`1..=MAX_CIPHER_SLICE_BYTES`).
    pub slice_bytes: Vec<u8>,
}

/// Form-encoder input parameters for [`CipherSliceProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CipherSliceProductConstructorParams {
    /// Expected closed [`CipherSliceFormDescriptor`].
    pub form_descriptor: CipherSliceFormDescriptor,
    /// Validated piece-group slice view matching `form_descriptor`.
    pub view: CipherSliceView,
}

/// Receipt-decoder conformance parameters for [`CipherSliceProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CipherSliceReceiptParams {
    /// Accepted [`CipherSliceFormDescriptor`] checked before wire decoding.
    pub accepted_form: CipherSliceFormDescriptor,
}

/// Two-arm form-encoder return type for [`CipherSliceProduct::try_new`].
pub type CipherSliceProductTryNewReturn = Result<CipherSliceProduct, CipherDeclarationError>;

/// Two-arm receipt-decoder return type for [`CipherSliceProduct::decode_receipt`].
pub type CipherSliceDecodeReceiptReturn = Result<CipherSliceView, CipherDeclarationError>;

/// Aligned piece-group slice boundary product pairing [`CipherSliceFormDescriptor`] with a private `93 + N`-byte `V1` canonical encoding bounded to [`super::MAX_CIPHER_SLICE_ENCODED_BYTES`].
///
/// # Examples
///
/// ```
/// // Covers: CR-01, BRANCH-WINDOW-RESOLVE-VALID, BRANCH-CIPHER-SLICE-ENCODE-VALID, BRANCH-CIPHER-SLICE-DECODE-VALID, BRANCH-CIPHER-SLICE-VIEW-PROJECTIONS-AND-WINDOW-CHECK
/// // Contract: CipherCounterWindow::resolve admits a keystream-truncated final deployment slice and CipherSliceProduct::decode_receipt validates against that window.
/// // Arrange: 16 KiB-piece, 16 KiB-group PieceGeometry with 16_391-byte total extent (7-byte truncated final block in group 1), 8-byte IV, and non-zero DeploymentId.
/// // Act: resolve CipherCounterWindow for the 7-byte final slice in group 1, encode CipherSliceProduct, decode via decode_receipt, query block_count, and call validate_against_window.
/// // Assert: window reports trailing_partial_block_bytes Some(7) and is_final_deployment_slice true, decoded block_count is 1, and validate_against_window returns Ok(window).
/// use cipher_port::declaration::{
///     CipherCounterWindow, CipherSliceFormDescriptor, CipherSlicePayloadKind, CipherSliceProduct,
///     CipherSliceProductConstructorParams, CipherSliceReceiptParams, CipherSliceView,
///     ResolveCipherCounterWindowParams,
/// };
/// use protocol_products::compatibility_suite::{PayloadCipherIv, PayloadCipherIvConstructorParams};
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
///     DeploymentIdFormDescriptor, DeploymentIdView,
/// };
/// use protocol_products::piece_geometry::{
///     AddressableExtent, AddressableExtentConstructorParams, CounterLayout, GroupIndex,
///     GroupIndexConstructorParams, MIN_PIECE_SIZE_BYTES, PieceGeometry,
///     PieceGeometryConstructorParams, PieceGroupSize, PieceGroupSizeConstructorParams, PieceSize,
///     PieceSizeConstructorParams,
/// };
///
/// // Arrange
/// let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
///     piece_size: PieceSize::try_new(PieceSizeConstructorParams { bytes: MIN_PIECE_SIZE_BYTES })?,
///     piece_group_size: PieceGroupSize::try_new(PieceGroupSizeConstructorParams {
///         bytes: MIN_PIECE_SIZE_BYTES,
///     })?,
///     addressable_extent: AddressableExtent::try_new(AddressableExtentConstructorParams {
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         total_bytes: 16_391,
///     })?,
/// })?;
/// let iv = PayloadCipherIv::try_new(PayloadCipherIvConstructorParams {
///     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///     bytes: &[0x22_u8; 8],
/// })?;
/// let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView { bytes: [0x44_u8; BYTES64_IDENTIFIER_BYTES] },
/// })?;
/// let group_one = GroupIndex::try_new(GroupIndexConstructorParams { index: 1 })?;
///
/// // Act
/// let window = CipherCounterWindow::resolve(ResolveCipherCounterWindowParams {
///     geometry: &geometry,
///     initialization_vector: iv,
///     group_index: group_one,
///     group_byte_offset: 0,
///     slice_byte_length: 7,
/// })?;
/// let product = CipherSliceProduct::try_new(CipherSliceProductConstructorParams {
///     form_descriptor: CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
///     view: CipherSliceView {
///         payload_kind: CipherSlicePayloadKind::Plaintext,
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         deployment_id,
///         group_index: group_one,
///         group_byte_offset: 0,
///         starting_block_index: window.starting_block_index(),
///         is_final_deployment_slice: window.is_final_deployment_slice(),
///         slice_bytes: vec![0x9A_u8; 7],
///     },
/// })?;
/// let decoded = product.decode_receipt(CipherSliceReceiptParams {
///     accepted_form: CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
/// })?;
/// let checked_window = decoded.validate_against_window(&window)?;
///
/// // Assert
/// assert_eq!(window.trailing_partial_block_bytes(), Some(7));
/// assert!(window.is_final_deployment_slice());
/// assert_eq!(decoded.block_count()?, 1);
/// assert_eq!(checked_window, window);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CipherSliceProduct {
    pub(super) form_descriptor: CipherSliceFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Consistent `(PieceGeometry, DeploymentId, PayloadCipherIv, CipherCounterWindow, CipherSliceProduct)` tuple emitted by `arb_related_cipher_window_and_slice_sample`.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RelatedCipherWindowAndSliceSample {
    /// Validated manifest [`PieceGeometry`] against which `window` was resolved.
    pub geometry: PieceGeometry,
    /// Non-zero `bytes64` [`DeploymentId`] carried by `slice_product`.
    pub deployment_id: DeploymentId,
    /// Validated [`PayloadCipherIv`] matching `geometry.counter_layout()`.
    pub initialization_vector: PayloadCipherIv,
    /// Resolved [`CipherCounterWindow`] governing `slice_product`.
    pub window: CipherCounterWindow,
    /// Closed [`CipherSliceFormDescriptor`] carried by `slice_product`.
    pub slice_form: CipherSliceFormDescriptor,
    /// Encoded [`CipherSliceProduct`] whose decoded view passes `validate_against_window(&window)`.
    pub slice_product: CipherSliceProduct,
}

/// Named `proptest` strategy alias emitting valid [`CipherIvProduct`] values.
#[cfg(any(test, feature = "test-support"))]
pub type CipherIvProductStrategy = BoxedStrategy<CipherIvProduct>;

/// Named `proptest` strategy alias emitting valid move-only [`SingleUseCipherIvProduct`] values.
#[cfg(any(test, feature = "test-support"))]
pub type SingleUseCipherIvProductStrategy = BoxedStrategy<SingleUseCipherIvProduct>;

/// Named `proptest` strategy alias emitting valid [`CipherSliceProduct`] values.
#[cfg(any(test, feature = "test-support"))]
pub type CipherSliceProductStrategy = BoxedStrategy<CipherSliceProduct>;

/// Named `proptest` strategy alias emitting consistent [`RelatedCipherWindowAndSliceSample`] tuples.
#[cfg(any(test, feature = "test-support"))]
pub type RelatedCipherWindowAndSliceSampleStrategy =
    BoxedStrategy<RelatedCipherWindowAndSliceSample>;
