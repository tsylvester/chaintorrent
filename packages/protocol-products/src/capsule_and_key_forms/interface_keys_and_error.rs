//! Typed piece-group key, wrapped piece-group key, and header-sidecar entry views and boundary product wrappers for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitReceipt, SingleUseWrapper, SingleUseWrapperError,
};

use crate::deployment_identity::{DeploymentId, ParameterSetDigest};
use crate::piece_geometry::{CounterLayout, GroupIndex};

use super::interface::{
    AES_256_PIECE_GROUP_KEY_BYTES, PieceGroupKeyFormDescriptor, SidecarEntryFormDescriptor,
    SidecarWrapSuiteIdentifier, WrappedPieceGroupKeyFormDescriptor,
};
use super::interface_error::CapsuleAndKeyFormsError;
use super::interface_products::CapsuleView;

/// Decoded memory-only secret symmetric piece-group key view (`SecretMaterialKind::PieceGroupKey`, `SecretCustodyClass::MemoryOnly`).
#[derive(Clone, Debug)]
pub struct PieceGroupKeyView {
    /// Non-zero `bytes64` [`DeploymentId`] bound into the piece-group key frame.
    pub deployment_id: DeploymentId,
    /// Validated zero-based [`GroupIndex`] (`0..=MAX_GROUP_INDEX`).
    pub group_index: GroupIndex,
    /// Cipher IV/counter layout [`CounterLayout`] governing addressable block bounds.
    pub counter_layout: CounterLayout,
    /// Memory-only `32`-byte symmetric `AES-256` key held in [`SecretWrapper`].
    pub key_material: SecretWrapper,
}

/// Form-encoder input parameters for [`PieceGroupKeyProduct::try_new`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct PieceGroupKeyProductConstructorParams {
    /// Expected closed [`PieceGroupKeyFormDescriptor`].
    pub form_descriptor: PieceGroupKeyFormDescriptor,
    /// Secret-wrapped piece-group key view matching `form_descriptor`.
    pub view: PieceGroupKeyView,
}

/// Receipt-decoder conformance parameters for [`PieceGroupKeyProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PieceGroupKeyProductReceiptParams {
    /// Accepted [`PieceGroupKeyFormDescriptor`] checked before wire decoding.
    pub accepted_form: PieceGroupKeyFormDescriptor,
}

/// Two-arm form-encoder return type for [`PieceGroupKeyProduct::try_new`].
pub type PieceGroupKeyProductTryNewReturn = Result<PieceGroupKeyProduct, CapsuleAndKeyFormsError>;
/// Two-arm receipt-decoder return type for [`PieceGroupKeyProduct::decode_receipt`].
pub type PieceGroupKeyProductDecodeReceiptReturn =
    Result<PieceGroupKeyView, CapsuleAndKeyFormsError>;

/// Multi-use in-memory secret piece-group key boundary product (`Clone` with independent zeroizing allocation, `SecretMaterialKind::PieceGroupKey`, `MemoryOnly`).
#[derive(Clone)]
pub struct PieceGroupKeyProduct {
    pub(super) form_descriptor: PieceGroupKeyFormDescriptor,
    pub(super) encoding: SecretWrapper,
}

/// Form-encoder input parameters for [`SingleUsePieceGroupKeyProduct::try_new`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SingleUsePieceGroupKeyProductConstructorParams {
    /// Expected closed [`PieceGroupKeyFormDescriptor`].
    pub form_descriptor: PieceGroupKeyFormDescriptor,
    /// Secret-wrapped piece-group key view matching `form_descriptor`.
    pub view: PieceGroupKeyView,
}

/// Receipt-decoder conformance parameters for [`SingleUsePieceGroupKeyProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SingleUsePieceGroupKeyProductReceiptParams {
    /// Accepted [`PieceGroupKeyFormDescriptor`] checked before non-consuming wrapper inspection and wire decoding.
    pub accepted_form: PieceGroupKeyFormDescriptor,
}

/// Two-arm form-encoder return type for [`SingleUsePieceGroupKeyProduct::try_new`].
pub type SingleUsePieceGroupKeyProductTryNewReturn =
    Result<SingleUsePieceGroupKeyProduct, CapsuleAndKeyFormsError>;
/// Two-arm receipt-decoder return type for [`SingleUsePieceGroupKeyProduct::decode_receipt`].
pub type SingleUsePieceGroupKeyProductDecodeReceiptReturn =
    Result<PieceGroupKeyView, CapsuleAndKeyFormsError>;

/// Move-only pre-effect commit refusal pairing a secret-free [`SingleUseWrapperError`] reason with the intact unconsumed [`SingleUsePieceGroupKeyProduct`].
pub struct SingleUsePieceGroupKeyCommitError {
    /// Secret-free typed refusal reason explaining why [`SingleUsePieceGroupKeyProduct::commit`] refused consumption.
    pub reason: SingleUseWrapperError,
    /// Unconsumed move-only [`SingleUsePieceGroupKeyProduct`] preserved intact for pre-effect error recovery.
    pub unconsumed: SingleUsePieceGroupKeyProduct,
}

/// Two-arm consuming commit return type for [`SingleUsePieceGroupKeyProduct::commit`].
pub type SingleUsePieceGroupKeyCommitReturn =
    Result<SingleUseCommitReceipt, SingleUsePieceGroupKeyCommitError>;

/// Move-only `!Clone` single-use memory-only symmetric piece-group key boundary product (`SecretMaterialKind::PieceGroupKey`, `MemoryOnly`, `SingleUseScope::Unscoped`).
///
/// # Examples
///
/// ```
/// // Covers: CR-06, CR-07, BRANCH-PIECE-GROUP-KEY-ENCODE-VALID, BRANCH-PIECE-GROUP-KEY-INTO-SINGLE-USE, BRANCH-PIECE-GROUP-KEY-EXPOSE-FOR-CUSTODY-REFUSED-MEMORY-ONLY, BRANCH-SINGLE-USE-PIECE-GROUP-KEY-COMMIT-SUCCESS
/// // Contract: PieceGroupKeyProduct transitions into move-only SingleUsePieceGroupKeyProduct refusing persistent custody exposure and committing once under OutputEmission.
/// // Arrange: non-zero DeploymentId, GroupIndex(0), CounterLayout::AesCtr64Iv64Block, and 32-byte PieceGroupKey SecretWrapper.
/// // Act: encode PieceGroupKeyProduct, transition via into_single_use, check expose_for_custody, and consume via commit(OutputEmission).
/// // Assert: expose_for_custody fails with MemoryOnlySecretPersistenceRefused for PieceGroupKey and commit returns OutputEmission receipt.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretMaterialKind, SecretWrapper, SecretWrapperConstructorParams,
///     SecretWrapperError,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseCommitMode, SingleUseCommitParams, SingleUseWrapperError,
/// };
/// use protocol_products::capsule_and_key_forms::{
///     AES_256_PIECE_GROUP_KEY_BYTES, CapsuleAndKeyFormsError, PieceGroupKeyFormDescriptor,
///     PieceGroupKeyProduct, PieceGroupKeyProductConstructorParams, PieceGroupKeyView,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
///     DeploymentIdFormDescriptor, DeploymentIdView,
/// };
/// use protocol_products::piece_geometry::{
///     CounterLayout, GroupIndex, GroupIndexConstructorParams,
/// };
///
/// // Arrange
/// let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView { bytes: [0x11_u8; BYTES64_IDENTIFIER_BYTES] },
/// })?;
/// let group_index = GroupIndex::try_new(GroupIndexConstructorParams { index: 0 })?;
/// let key_material = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::PieceGroupKey {
///         declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
///     },
///     secret_bytes: vec![0x77_u8; AES_256_PIECE_GROUP_KEY_BYTES],
/// })?;
/// let multi_use = PieceGroupKeyProduct::try_new(PieceGroupKeyProductConstructorParams {
///     form_descriptor: PieceGroupKeyFormDescriptor::Aes256Ctr64Iv64Block,
///     view: PieceGroupKeyView {
///         deployment_id,
///         group_index,
///         counter_layout: CounterLayout::AesCtr64Iv64Block,
///         key_material,
///     },
/// })?;
///
/// // Act
/// let single_use = multi_use.into_single_use();
/// let custody_refusal = single_use.expose_for_custody().map(<[u8]>::to_vec);
/// let receipt = single_use
///     .commit(SingleUseCommitParams { mode: SingleUseCommitMode::OutputEmission })
///     .map_err(|err| err.reason)?;
///
/// // Assert
/// assert_eq!(
///     custody_refusal,
///     Err(CapsuleAndKeyFormsError::SingleUseWrapper(
///         SingleUseWrapperError::SecretWrapper(
///             SecretWrapperError::MemoryOnlySecretPersistenceRefused {
///                 material_kind: SecretMaterialKind::PieceGroupKey,
///             }
///         )
///     ))
/// );
/// assert_eq!(receipt.commit_mode, SingleUseCommitMode::OutputEmission);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct SingleUsePieceGroupKeyProduct {
    pub(super) form_descriptor: PieceGroupKeyFormDescriptor,
    pub(super) encoding: SingleUseWrapper,
}

/// Decoded public XOR-wrapped piece-group key view.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct WrappedPieceGroupKeyView {
    /// Sidecar key-wrapping suite [`SidecarWrapSuiteIdentifier`].
    pub wrap_suite: SidecarWrapSuiteIdentifier,
    /// Cipher IV/counter layout [`CounterLayout`].
    pub counter_layout: CounterLayout,
    /// Non-zero `bytes64` [`DeploymentId`].
    pub deployment_id: DeploymentId,
    /// Non-zero `bytes64` [`ParameterSetDigest`].
    pub parameter_set_digest: ParameterSetDigest,
    /// Validated zero-based [`GroupIndex`] (`0..=MAX_GROUP_INDEX`).
    pub group_index: GroupIndex,
    /// Non-zero `32`-byte XOR-wrapped piece-group key ciphertext.
    pub wrapped_key_bytes: [u8; AES_256_PIECE_GROUP_KEY_BYTES],
}

/// Form-encoder input parameters for [`WrappedPieceGroupKeyProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct WrappedPieceGroupKeyProductConstructorParams {
    /// Expected closed [`WrappedPieceGroupKeyFormDescriptor`].
    pub form_descriptor: WrappedPieceGroupKeyFormDescriptor,
    /// Public wrapped piece-group key view matching `form_descriptor`.
    pub view: WrappedPieceGroupKeyView,
}

/// Receipt-decoder conformance parameters for [`WrappedPieceGroupKeyProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WrappedPieceGroupKeyProductReceiptParams {
    /// Accepted [`WrappedPieceGroupKeyFormDescriptor`] checked before wire decoding.
    pub accepted_form: WrappedPieceGroupKeyFormDescriptor,
}

/// Two-arm form-encoder return type for [`WrappedPieceGroupKeyProduct::try_new`].
pub type WrappedPieceGroupKeyProductTryNewReturn =
    Result<WrappedPieceGroupKeyProduct, CapsuleAndKeyFormsError>;
/// Two-arm receipt-decoder return type for [`WrappedPieceGroupKeyProduct::decode_receipt`].
pub type WrappedPieceGroupKeyProductDecodeReceiptReturn =
    Result<WrappedPieceGroupKeyView, CapsuleAndKeyFormsError>;

/// Owned public XOR-wrapped piece-group key boundary product pairing [`WrappedPieceGroupKeyFormDescriptor`] with a private canonical `EvmAbiCodec` encoding.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct WrappedPieceGroupKeyProduct {
    pub(super) form_descriptor: WrappedPieceGroupKeyFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Decoded public per-group header-sidecar entry view binding a [`CapsuleView`] and `32`-byte wrapped piece-group key to deployment and group geometry.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SidecarEntryView {
    /// Sidecar key-wrapping suite [`SidecarWrapSuiteIdentifier`].
    pub wrap_suite: SidecarWrapSuiteIdentifier,
    /// Cipher IV/counter layout [`CounterLayout`].
    pub counter_layout: CounterLayout,
    /// Non-zero `bytes64` [`DeploymentId`].
    pub deployment_id: DeploymentId,
    /// Validated zero-based [`GroupIndex`] (`0..=MAX_GROUP_INDEX`).
    pub group_index: GroupIndex,
    /// Validated public [`CapsuleView`] for the target parameter set.
    pub capsule: CapsuleView,
    /// Non-zero `32`-byte XOR-wrapped piece-group key ciphertext.
    pub wrapped_key_bytes: [u8; AES_256_PIECE_GROUP_KEY_BYTES],
}

/// Form-encoder input parameters for [`SidecarEntryProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SidecarEntryProductConstructorParams {
    /// Expected closed [`SidecarEntryFormDescriptor`].
    pub form_descriptor: SidecarEntryFormDescriptor,
    /// Public header-sidecar entry view matching `form_descriptor`.
    pub view: SidecarEntryView,
}

/// Receipt-decoder conformance parameters for [`SidecarEntryProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SidecarEntryProductReceiptParams {
    /// Accepted [`SidecarEntryFormDescriptor`] checked before wire decoding and ahead of credential exercise.
    pub accepted_form: SidecarEntryFormDescriptor,
}

/// Two-arm form-encoder return type for [`SidecarEntryProduct::try_new`].
pub type SidecarEntryProductTryNewReturn = Result<SidecarEntryProduct, CapsuleAndKeyFormsError>;
/// Two-arm receipt-decoder return type for [`SidecarEntryProduct::decode_receipt`].
pub type SidecarEntryProductDecodeReceiptReturn = Result<SidecarEntryView, CapsuleAndKeyFormsError>;

/// Owned public header-sidecar entry boundary product pairing [`SidecarEntryFormDescriptor`] with a private canonical `EvmAbiCodec` encoding.
///
/// # Examples
///
/// ```
/// // Covers: CR-06, XA-01, BRANCH-SIDECAR-ENTRY-ENCODE-VALID, BRANCH-SIDECAR-ENTRY-DECODE-VALID, BRANCH-SIDECAR-ENTRY-EXTRACT-COMPONENTS
/// // Contract: SidecarEntryProduct::try_new encodes a header-sidecar entry and decode_receipt yields a SidecarEntryView extracting standalone CapsuleProduct and WrappedPieceGroupKeyProduct instances.
/// // Arrange: BN254 BonehBoyen capsule material, Kmac256OptionH1, AesCtr96Iv32Block, DeploymentId, GroupIndex(3), and non-zero 32-byte wrapped key.
/// // Act: encode SidecarEntryProduct, decode SidecarEntryView, and extract standalone CapsuleProduct and WrappedPieceGroupKeyProduct.
/// // Assert: decoded view equals the input SidecarEntryView and extracted components carry the projected CapsuleFormDescriptor and WrappedPieceGroupKeyFormDescriptor.
/// use protocol_products::capsule_and_key_forms::{
///     AES_256_PIECE_GROUP_KEY_BYTES, BonehBoyenBn254CapsuleMaterialView, CapsuleFormDescriptor,
///     CapsuleView, SidecarEntryFormDescriptor, SidecarEntryProduct,
///     SidecarEntryProductConstructorParams, SidecarEntryProductReceiptParams, SidecarEntryView,
///     SidecarWrapSuiteIdentifier, WrappedPieceGroupKeyFormDescriptor,
/// };
/// use protocol_products::credential_forms::{BN254_EIP196_G1_BYTES, BN254_EIP197_G2_BYTES};
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
///     DeploymentIdFormDescriptor, DeploymentIdView, ParameterSetDigest,
///     ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor,
///     ParameterSetDigestView,
/// };
/// use protocol_products::piece_geometry::{
///     CounterLayout, GroupIndex, GroupIndexConstructorParams,
/// };
///
/// // Arrange
/// let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView { bytes: [0x11_u8; BYTES64_IDENTIFIER_BYTES] },
/// })?;
/// let digest = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
///     form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///     view: ParameterSetDigestView { bytes: [0x33_u8; BYTES64_IDENTIFIER_BYTES] },
/// })?;
/// let group_index = GroupIndex::try_new(GroupIndexConstructorParams { index: 3 })?;
/// let capsule = CapsuleView::BonehBoyenBn254Asset(BonehBoyenBn254CapsuleMaterialView {
///     parameter_set_digest: digest,
///     point_u_g2: [0x41_u8; BN254_EIP197_G2_BYTES],
///     point_v_g1: [0x42_u8; BN254_EIP196_G1_BYTES],
///     point_w_g1: [0x43_u8; BN254_EIP196_G1_BYTES],
/// });
/// let expected_view = SidecarEntryView {
///     wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
///     counter_layout: CounterLayout::AesCtr96Iv32Block,
///     deployment_id,
///     group_index,
///     capsule,
///     wrapped_key_bytes: [0xA5_u8; AES_256_PIECE_GROUP_KEY_BYTES],
/// };
///
/// // Act
/// let entry = SidecarEntryProduct::try_new(SidecarEntryProductConstructorParams {
///     form_descriptor: SidecarEntryFormDescriptor::BonehBoyenBn254AssetKmac256,
///     view: expected_view.clone(),
/// })?;
/// let decoded = entry.decode_receipt(SidecarEntryProductReceiptParams {
///     accepted_form: SidecarEntryFormDescriptor::BonehBoyenBn254AssetKmac256,
/// })?;
/// let extracted_capsule = decoded.extract_capsule()?;
/// let extracted_wrapped = decoded.extract_wrapped_piece_group_key()?;
///
/// // Assert
/// assert_eq!(decoded, expected_view);
/// assert_eq!(extracted_capsule.form_descriptor(), CapsuleFormDescriptor::BonehBoyenBn254Asset);
/// assert_eq!(
///     extracted_wrapped.form_descriptor(),
///     WrappedPieceGroupKeyFormDescriptor::Kmac256Aes256Ctr96Iv32Block
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SidecarEntryProduct {
    pub(super) form_descriptor: SidecarEntryFormDescriptor,
    pub(super) encoding: Vec<u8>,
}
