//! Owned header-sidecar bundle and pre-decapsulation gate boundary products, typed views, constructor/receipt parameter structs, and move-only custody carriers for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::capsule_and_key_forms::{
    CapsuleProduct, EncapsulatedKeyProduct, PieceGroupKeyProduct, SidecarEntryFormDescriptor,
    SidecarEntryProduct, SidecarWrapSuiteIdentifier, SingleUseEncapsulatedKeyProduct,
    SingleUsePieceGroupKeyProduct,
};
use protocol_products::compatibility_suite::{
    DeploymentHashCardProduct, ReleaseCompatibilitySetProduct,
};
use protocol_products::credential_forms::ParameterSetProduct;
use protocol_products::deployment_identity::{
    CompatibilitySuiteId, DeploymentId, ParameterSetDigest, SingleUseDeploymentId,
};
use protocol_products::merkle_commitment::{
    MerkleOutboardProduct, MerkleRootProduct, VERIFICATION_SECRET_BYTE_LENGTH,
};
use protocol_products::piece_geometry::{GroupIndex, PieceGeometryProduct};
use protocol_products::swarm_locators::SwarmLocatorProduct;

use super::interface::{HeaderSidecarBundleForm, ValidatedSidecarGateForm};

/// Typed view for [`KeyedVerificationSidecarEntry`] binding a `32`-byte wrapped verification-secret mask to a per-set [`CapsuleProduct`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct KeyedVerificationSidecarEntryView {
    /// Authenticated `64`-byte deployment identifier.
    pub deployment_id: DeploymentId,
    /// Authenticated `64`-byte live parameter-set digest matching `capsule`.
    pub parameter_set_digest: ParameterSetDigest,
    /// Option H1 sidecar key-wrapping suite identifier (`CR-11`).
    pub wrap_suite: SidecarWrapSuiteIdentifier,
    /// Public `O(1)` per-parameter-set capsule product.
    pub capsule: CapsuleProduct,
    /// Non-zero `32`-byte XOR-wrapped `Keyed`-disclosure verification-secret mask.
    pub wrapped_verification_secret_bytes: [u8; VERIFICATION_SECRET_BYTE_LENGTH],
}

/// Form-encoder constructor parameters for [`KeyedVerificationSidecarEntry::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct KeyedVerificationSidecarEntryConstructorParams {
    /// Emitted closed [`SidecarEntryFormDescriptor`].
    pub form: SidecarEntryFormDescriptor,
    /// Typed keyed-verification sidecar entry view matching `form`.
    pub view: KeyedVerificationSidecarEntryView,
}

/// Receipt-decoder conformance parameters for [`KeyedVerificationSidecarEntry::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeKeyedVerificationSidecarEntryParams {
    /// Expected closed [`SidecarEntryFormDescriptor`] accepted by the consumer.
    pub accepted_form: SidecarEntryFormDescriptor,
}

/// Owned Option C1 `Keyed`-mode verification sidecar entry boundary product pairing [`SidecarEntryFormDescriptor`] with a private `1`-byte `V1`-prefixed `u32le`-length-delimited canonical encoding.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct KeyedVerificationSidecarEntry {
    pub(super) form: SidecarEntryFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Typed view for [`HeaderSidecarBundle`] holding contiguous `0..group_count` per-group entries, optional Option C1 `Keyed` entry, and `sidecar_root` / `sidecar_outboard` commitments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderSidecarBundleView {
    /// Authenticated `64`-byte deployment identifier.
    pub deployment_id: DeploymentId,
    /// Authenticated `64`-byte live parameter-set digest.
    pub parameter_set_digest: ParameterSetDigest,
    /// Validated manifest piece-geometry boundary product.
    pub piece_geometry: PieceGeometryProduct,
    /// Contiguous `0..group_count` per-group sidecar entries in strictly ascending `GroupIndex` order with zero duplicates.
    pub entries: Vec<SidecarEntryProduct>,
    /// Optional Option C1 `Keyed`-disclosure verification entry (`Some` iff `PlaintextRootDisclosureMode::Keyed`).
    pub keyed_verification_entry: Option<KeyedVerificationSidecarEntry>,
    /// Per-parameter-set `bytes64` `sidecar_root` Merkle commitment product.
    pub sidecar_root: MerkleRootProduct,
    /// Per-parameter-set Bao pre-order `sidecar_outboard` product matching `sidecar_root` and `canonical_merkle_bytes.len()`.
    pub sidecar_outboard: MerkleOutboardProduct,
}

/// Form-encoder constructor parameters for [`HeaderSidecarBundle::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderSidecarBundleConstructorParams {
    /// Emitted closed [`HeaderSidecarBundleForm`].
    pub form: HeaderSidecarBundleForm,
    /// Typed header-sidecar bundle view matching `form`.
    pub view: HeaderSidecarBundleView,
}

/// Receipt-decoder conformance parameters for [`HeaderSidecarBundle::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeHeaderSidecarBundleParams {
    /// Expected closed [`HeaderSidecarBundleForm`] accepted by the consumer.
    pub accepted_form: HeaderSidecarBundleForm,
}

/// Owned per-live-parameter-set header-sidecar bundle boundary product pairing [`HeaderSidecarBundleForm`] with a private `1`-byte `V1`-prefixed `u32le`-length-delimited canonical encoding.
///
/// # Examples
///
/// ```
/// // Covers: CR-06, CR-11, EC-01, BRANCH-BUNDLE-VALID-AND-PROJECTIONS
/// // Contract: HeaderSidecarBundle::try_new encodes a 0-group Public bundle with a 149-byte V1-prefixed canonical Merkle byte stream and round-trips via decode_receipt.
/// // Arrange: a 0-byte FirstFinderEscrow C12MpCat5AssetKmac256 HeaderSidecarBundleForm and matching 0-group HeaderSidecarBundleView.
/// // Act: encode canonical Merkle bytes, construct HeaderSidecarBundle via try_new, and decode via decode_receipt.
/// // Assert: canonical Merkle bytes equal SIDECAR_OBJECT_HEADER_FIXED_BYTES (149) headed by V1 wire_tag 1_u8, and decoded view matches the input view.
/// use protocol_products::capsule_and_key_forms::SidecarEntryFormDescriptor;
/// use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
///     DeploymentIdFormDescriptor, DeploymentIdView, ParameterSetDigest,
///     ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor,
///     ParameterSetDigestView,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleOutboardForm,
///     MerkleOutboardProduct, MerkleOutboardProductConstructorParams, MerkleOutboardView,
///     MerkleRoot, MerkleRootConstructorParams, MerkleRootForm, MerkleRootProduct,
///     MerkleRootProductConstructorParams, MerkleRootView, PlaintextRootDisclosureMode,
/// };
/// use protocol_products::piece_geometry::{
///     AddressableExtent, AddressableExtentConstructorParams, CounterLayout,
///     EncodePieceGeometryParams, ExtentWireWidth, MIN_PIECE_SIZE_BYTES,
///     PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES, PieceGeometry, PieceGeometryConstructorParams,
///     PieceGeometryForm, PieceGeometryProduct, PieceGeometryView, PieceGroupSize,
///     PieceGroupSizeConstructorParams, PieceSize, PieceSizeConstructorParams,
/// };
/// use sidecar_stage_port::declaration::{
///     DecodeHeaderSidecarBundleParams, HeaderSidecarBundle, HeaderSidecarBundleConstructorParams,
///     HeaderSidecarBundleForm, HeaderSidecarBundleView, SIDECAR_OBJECT_HEADER_FIXED_BYTES,
///     SidecarObjectEncodingVersion,
/// };
///
/// // Arrange
/// let geometry_form = PieceGeometryForm::EvmAbi {
///     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///     extent_width: ExtentWireWidth::SixtyFour,
/// };
/// let form = HeaderSidecarBundleForm {
///     authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
///     entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
///     piece_geometry_form: geometry_form,
///     deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///     merkle_codec_kind: MerkleCodecKind::EvmAbi,
///     plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
/// };
/// let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView { bytes: [0x11_u8; BYTES64_IDENTIFIER_BYTES] },
/// })?;
/// let parameter_set_digest = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
///     form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///     view: ParameterSetDigestView { bytes: [0x22_u8; BYTES64_IDENTIFIER_BYTES] },
/// })?;
/// let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
///     piece_size: PieceSize::try_new(PieceSizeConstructorParams { bytes: MIN_PIECE_SIZE_BYTES })?,
///     piece_group_size: PieceGroupSize::try_new(PieceGroupSizeConstructorParams {
///         bytes: PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
///     })?,
///     addressable_extent: AddressableExtent::try_new(AddressableExtentConstructorParams {
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         total_bytes: 0,
///     })?,
/// })?;
/// let piece_geometry = PieceGeometryProduct::encode(EncodePieceGeometryParams {
///     form: geometry_form,
///     view: PieceGeometryView { geometry },
/// })?;
/// let root_val = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: [0x44_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })?;
/// let sidecar_root = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
///     form: MerkleRootForm::Sidecar {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         codec_kind: MerkleCodecKind::EvmAbi,
///     },
///     view: MerkleRootView::Sidecar {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         root: root_val,
///     },
/// })?;
/// let total_len = u64::try_from(SIDECAR_OBJECT_HEADER_FIXED_BYTES)?;
/// let sidecar_outboard = MerkleOutboardProduct::try_new(MerkleOutboardProductConstructorParams {
///     form: MerkleOutboardForm::Sidecar {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         codec_kind: MerkleCodecKind::EvmAbi,
///     },
///     view: MerkleOutboardView {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         disclosure_mode: None,
///         root: root_val,
///         total_byte_length: total_len,
///         outboard_bytes: total_len.to_le_bytes().to_vec(),
///     },
/// })?;
/// let view = HeaderSidecarBundleView {
///     deployment_id,
///     parameter_set_digest,
///     piece_geometry,
///     entries: Vec::new(),
///     keyed_verification_entry: None,
///     sidecar_root,
///     sidecar_outboard,
/// };
///
/// // Act
/// let merkle_bytes = view.encode_canonical_merkle_bytes(form)?;
/// let bundle = HeaderSidecarBundle::try_new(HeaderSidecarBundleConstructorParams {
///     form,
///     view: view.clone(),
/// })?;
/// let decoded = bundle.decode_receipt(DecodeHeaderSidecarBundleParams {
///     accepted_form: form,
/// })?;
///
/// // Assert
/// assert_eq!(merkle_bytes.len(), SIDECAR_OBJECT_HEADER_FIXED_BYTES);
/// assert_eq!(merkle_bytes[0], SidecarObjectEncodingVersion::V1.wire_tag());
/// assert_eq!(bundle.form(), form);
/// assert_eq!(decoded, view);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderSidecarBundle {
    pub(super) form: HeaderSidecarBundleForm,
    pub(super) encoding: Vec<u8>,
}

/// Typed view for [`ValidatedSidecarGateProduct`] produced only after all four [`super::SidecarValidationPhase`] checks succeed ahead of credential decapsulation (`CR-06`, `EC-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedSidecarGateView {
    /// Authenticated `64`-byte deployment identifier from the deployment hash card.
    pub deployment_id: DeploymentId,
    /// Admitted `64`-byte compatibility-suite identifier.
    pub compatibility_suite_id: CompatibilitySuiteId,
    /// Authenticated `64`-byte live parameter-set digest present in `live_sidecars`.
    pub parameter_set_digest: ParameterSetDigest,
    /// Validated manifest piece-geometry boundary product.
    pub piece_geometry: PieceGeometryProduct,
    /// Authenticated per-parameter-set `bytes64` `sidecar_root` Merkle commitment product.
    pub sidecar_root: MerkleRootProduct,
    /// Wire-ordered duplicate-free authenticated sidecar locators (`1..=MAX_LOCATORS_PER_SWARM_OBJECT`).
    pub authenticated_locators: Vec<SwarmLocatorProduct>,
    /// Validated per-group sidecar entries (`0..group_count` on `FullSidecarBundle`, or single entry at `target_group_index` on `SingleGroupVerifiedSlice`).
    pub validated_entries: Vec<SidecarEntryProduct>,
    /// Optional validated Option C1 `Keyed`-disclosure verification entry (`Some` iff `PlaintextRootDisclosureMode::Keyed`).
    pub validated_keyed_verification_entry: Option<KeyedVerificationSidecarEntry>,
    /// Target piece-group index (`None` on `FullSidecarBundle`, `Some(< group_count)` on `SingleGroupVerifiedSlice`).
    pub target_group_index: Option<GroupIndex>,
}

/// Borrowed and owned form-encoder constructor parameters for [`ValidatedSidecarGateProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedSidecarGateConstructorParams<'a> {
    /// Authenticated deployment hash-card boundary product checked in `ReleaseAndHashCardAdmission`.
    pub hash_card: &'a DeploymentHashCardProduct,
    /// Optional `IC-09` release compatibility-set boundary product enforced when `form.release_admission_policy` is `EnforceReleaseSet`.
    pub admitted_release_set: Option<&'a ReleaseCompatibilitySetProduct>,
    /// Live public parameter-set boundary product checked in `LiveParameterSetAndSidecarRoot`.
    pub parameter_set: &'a ParameterSetProduct,
    /// Emitted closed [`ValidatedSidecarGateForm`].
    pub form: ValidatedSidecarGateForm,
    /// Candidate pre-decapsulation gate view validated across `SidecarValidationPhase::ALL`.
    pub view: ValidatedSidecarGateView,
}

/// Receipt-decoder conformance parameters for [`ValidatedSidecarGateProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeValidatedSidecarGateParams {
    /// Expected closed [`ValidatedSidecarGateForm`] accepted by the consumer.
    pub accepted_form: ValidatedSidecarGateForm,
}

/// Owned pre-decapsulation gate boundary product pairing [`ValidatedSidecarGateForm`] with a private `1`-byte `V1`-prefixed `u32le`-length-delimited canonical encoding (`CR-06`, `EC-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedSidecarGateProduct {
    pub(super) form: ValidatedSidecarGateForm,
    pub(super) encoding: Vec<u8>,
}

/// Move-only input custody carrier for an encapsulated KEM shared secret (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub enum SidecarEncapsulatedKeyInput {
    /// Multi-use in-memory encapsulated key (`Clone` inside, non-cloneable carrier).
    MultiUseInMemory(EncapsulatedKeyProduct),
    /// Move-only single-use encapsulated key preserved on pre-effect refusal.
    SingleUseMoveOnly(SingleUseEncapsulatedKeyProduct),
}

/// Move-only input custody carrier for a symmetric `AES-256-CTR` piece-group key (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub enum SidecarPieceGroupKeyInput {
    /// Multi-use in-memory piece-group key (for wrapping across coexisting live parameter sets).
    MultiUseInMemory(PieceGroupKeyProduct),
    /// Move-only single-use piece-group key preserved on pre-effect refusal.
    SingleUseMoveOnly(SingleUsePieceGroupKeyProduct),
}

/// Move-only output custody carrier for an unwrapped symmetric `AES-256-CTR` piece-group key (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub enum SidecarPieceGroupKeyOutput {
    /// Multi-use in-memory decrypted piece-group key.
    MultiUseInMemory(PieceGroupKeyProduct),
    /// Move-only single-use decrypted piece-group key for single-consumption payload decryption.
    SingleUseMoveOnly(SingleUsePieceGroupKeyProduct),
}

/// Move-only input custody carrier for a deployment identifier (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub enum SidecarDeploymentIdentityInput {
    /// Multi-use `64`-byte deployment identifier product.
    MultiUseInMemory(DeploymentId),
    /// Move-only single-use registry-allocated `64`-byte deployment identifier product.
    SingleUseMoveOnly(SingleUseDeploymentId),
}

/// Move-only input custody carrier for capsule derivation seed or single-use encapsulation entropy (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub enum SidecarCapsuleCoinInput {
    /// Multi-use in-memory confidential seed held in [`SecretWrapper`].
    ConfidentialSeed(SecretWrapper),
    /// Move-only single-use entropy draw held in [`SingleUseWrapper`].
    SingleUseEntropy(SingleUseWrapper),
}

/// Unified move-only pre-effect recovery item preserving unconsumed single-use inputs across pre-effect refusals (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub enum SidecarUnconsumedSingleUseItem {
    /// Unconsumed move-only single-use encapsulated key product.
    EncapsulatedKey(SingleUseEncapsulatedKeyProduct),
    /// Unconsumed move-only single-use symmetric piece-group key product.
    PieceGroupKey(SingleUsePieceGroupKeyProduct),
    /// Unconsumed move-only single-use deployment identifier product.
    DeploymentIdentity(SingleUseDeploymentId),
    /// Unconsumed move-only single-use capsule-coin entropy wrapper.
    CapsuleCoins(SingleUseWrapper),
}

/// Boxed `proptest` strategy alias emitting validated [`super::SidecarStagePlanParams`] values.
#[cfg(any(test, feature = "test-support"))]
pub type SidecarStagePlanParamsStrategy =
    proptest::prelude::BoxedStrategy<super::SidecarStagePlanParams>;

/// Boxed `proptest` strategy alias emitting [`KeyedVerificationSidecarEntry`] wrappers.
#[cfg(any(test, feature = "test-support"))]
pub type KeyedVerificationSidecarEntryStrategy =
    proptest::prelude::BoxedStrategy<KeyedVerificationSidecarEntry>;

/// Boxed `proptest` strategy alias emitting validated [`HeaderSidecarBundleForm`] descriptors.
#[cfg(any(test, feature = "test-support"))]
pub type HeaderSidecarBundleFormStrategy =
    proptest::prelude::BoxedStrategy<HeaderSidecarBundleForm>;

/// Boxed `proptest` strategy alias emitting [`HeaderSidecarBundle`] wrappers.
#[cfg(any(test, feature = "test-support"))]
pub type HeaderSidecarBundleStrategy = proptest::prelude::BoxedStrategy<HeaderSidecarBundle>;

/// Boxed `proptest` strategy alias emitting validated [`ValidatedSidecarGateForm`] descriptors.
#[cfg(any(test, feature = "test-support"))]
pub type ValidatedSidecarGateFormStrategy =
    proptest::prelude::BoxedStrategy<ValidatedSidecarGateForm>;

/// Boxed `proptest` strategy alias emitting [`ValidatedSidecarGateProduct`] wrappers.
#[cfg(any(test, feature = "test-support"))]
pub type ValidatedSidecarGateStrategy =
    proptest::prelude::BoxedStrategy<ValidatedSidecarGateProduct>;
