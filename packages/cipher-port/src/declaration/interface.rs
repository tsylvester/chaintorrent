//! Public constants, closed identifiers, closed bounded form descriptors, disjoint-field counter-block and counter-window types, plan parameters, and static member declarations for [`super`].

use std::collections::BTreeSet;

use protocol_products::capsule_and_key_forms::AES_256_PIECE_GROUP_KEY_BYTES;
use protocol_products::compatibility_suite::{PayloadCipherIv, SuitePayloadCipherIdentifier};
use protocol_products::piece_geometry::{
    AES_CTR_BLOCK_BYTES, CounterLayout, GroupIndex, PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
    PieceGeometry, PieceGeometryForm,
};

pub use super::interface_error::CipherDeclarationError;
#[cfg(any(test, feature = "test-support"))]
pub use super::interface_error::{
    CipherDeclarationConformanceCheck, CipherDeclarationConformanceDeps,
    CipherDeclarationConformanceError, CipherDeclarationConformanceFn,
    CipherDeclarationConformanceParams, CipherDeclarationConformancePayload,
    CipherDeclarationConformanceReturn, CipherDeclarationConformanceSuccessReturn,
    CipherDeclarationProductSample, CipherDeclarationRegressionCase,
};
pub use super::interface_products::{
    CipherBlockCountReturn, CipherBlockIndexReturn, CipherCounterWindowCheckReturn,
    CipherIvDecodeReceiptReturn, CipherIvProduct, CipherIvProductConstructorParams,
    CipherIvProductTryNewReturn, CipherIvReceiptParams, CipherIvView, CipherKeyedDigestReturn,
    CipherPublicKeyedDigestParams, CipherSingleUseKeyedDigestParams,
    CipherSliceDecodeReceiptReturn, CipherSliceProduct, CipherSliceProductConstructorParams,
    CipherSliceProductTryNewReturn, CipherSliceReceiptParams, CipherSliceView,
    SingleUseCipherIvCommitError, SingleUseCipherIvCommitOutcome, SingleUseCipherIvCommitReturn,
    SingleUseCipherIvProduct, SingleUseCipherIvProductConstructorParams,
    SingleUseCipherIvProductTryNewReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use super::interface_products::{
    CipherIvProductStrategy, CipherSliceProductStrategy, RelatedCipherWindowAndSliceSample,
    RelatedCipherWindowAndSliceSampleStrategy, SingleUseCipherIvProductStrategy,
};

/// `128`-bit AES counter-block width in bytes (`16`), split into disjoint high-order IV bytes and low-order big-endian block-counter bytes.
pub const AES_CTR_COUNTER_BLOCK_BYTES: usize = 16;

/// Canonical `256`-bit AES symmetric piece-group key width in bytes (`32`).
pub const AES_256_KEY_BYTES: usize = AES_256_PIECE_GROUP_KEY_BYTES;

/// Canonical `128`-bit AES-CTR cipher block width in bytes (`16`).
pub const CIPHER_BLOCK_BYTES: u32 = AES_CTR_BLOCK_BYTES;

/// Highest valid `64`-bit block counter value under [`CounterLayout::SixtyFourIvSixtyFour`] (`u64::MAX`) before checked overflow.
pub const AES_CTR_64_64_MAX_COUNTER_VALUE: u64 = u64::MAX;

/// Highest valid `32`-bit block counter value under [`CounterLayout::NinetySixIvThirtyTwo`] (`u32::MAX`) before checked overflow.
pub const AES_CTR_96_32_MAX_COUNTER_VALUE: u32 = u32::MAX;

/// Largest `16`-byte-aligned `u32` piece-group byte width admitted by `PieceGroupSize` (`0xFFFF_FFF0`, `4_294_967_280`).
pub const MAX_PIECE_GROUP_SIZE_BYTES: u32 = 0xFFFF_FFF0_u32;

/// Inclusive minimum slice payload length in bytes (`1`, refusing empty `0`-byte slices).
pub const MIN_CIPHER_SLICE_BYTES: u32 = 1;

/// Inclusive maximum slice payload length in bytes (`4_194_304`, `4 MiB`).
pub const MAX_CIPHER_SLICE_BYTES: u32 = PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES;

/// Single leading `u8` [`CipherEncodingVersion`] discriminant byte width (`1`).
pub const ENCODING_VERSION_TAG_BYTES: usize = 1;

/// Exact `V1`-encoded byte length of [`CipherIvProduct`] under [`CipherIvFormDescriptor::SixtyFourBit`] (`75`, `1 + 1 + 1 + 64 + 8`).
pub const CIPHER_IV_64_ENCODED_BYTES: usize = 75;

/// Exact `V1`-encoded byte length of [`CipherIvProduct`] under [`CipherIvFormDescriptor::NinetySixBit`] (`79`, `1 + 1 + 1 + 64 + 12`).
pub const CIPHER_IV_96_ENCODED_BYTES: usize = 79;

/// Maximum `V1`-encoded byte length across all [`CipherIvFormDescriptor`] variants (`79`).
pub const MAX_CIPHER_IV_ENCODED_BYTES: usize = 79;

/// Fixed `V1` metadata header byte width of [`CipherSliceProduct`] ahead of the `4`-byte payload length (`89`, `1 + 1 + 1 + 1 + 64 + 8 + 4 + 8 + 1`).
pub const CIPHER_SLICE_V1_HEADER_BYTES: usize = 89;

/// Total `V1` prefix byte width of [`CipherSliceProduct`] including its `4`-byte big-endian `u32` payload length (`93`).
pub const CIPHER_SLICE_V1_PREFIX_BYTES: usize = 93;

/// Maximum `V1`-encoded byte length of [`CipherSliceProduct`] (`4_194_397`, `93 + 4_194_304`).
pub const MAX_CIPHER_SLICE_ENCODED_BYTES: usize = 4_194_397;

/// Keyed-digest header byte width `[product_kind_tag, form_descriptor.wire_code()]` (`2`).
pub const CIPHER_DIGEST_HEADER_BYTES: usize = 2;

/// Target-width-independent `u32` little-endian length-prefix byte width in keyed-digest transcripts (`4`).
pub const CIPHER_DIGEST_LENGTH_PREFIX_BYTES: usize = 4;

/// Maximum caller-supplied `context` byte length (`32_768`, `32 KiB`) and public-encoding chunk-fold width for `keyed_digest`.
pub const MAX_CIPHER_DECLARATION_DIGEST_CONTEXT_BYTES: usize = 32_768;

/// Domain-separation `NIST SP 800-185` `KMAC256` customization string `S` folding `32_768`-byte chunks of public product encodings.
pub const CIPHER_DECLARATION_ENCODING_CHUNK_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.cipher-port.declaration.encoding-chunk.v1";

/// Domain-separation `NIST SP 800-185` `KMAC256` customization string `S` finalizing product keyed digests.
pub const CIPHER_DECLARATION_KEYED_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.cipher-port.declaration.digest.v1";

pub use super::interface_identifiers::{
    CipherCrashRepetitionBehavior, CipherCrashRepetitionBehaviorAdmissionReturn,
    CipherCrossSlotRelation, CipherCrossSlotRelationAdmissionReturn, CipherDeclarationDomain,
    CipherDeclarationDomainAdmissionReturn, CipherDeclarationInvariantViolation,
    CipherDeclarationInvariantViolationAdmissionReturn, CipherEffectPosture,
    CipherEffectPostureAdmissionReturn, CipherEncodingVersion,
    CipherEncodingVersionAdmissionReturn, CipherIdentifier, CipherIdentifierAdmissionReturn,
    CipherInheritedProperty, CipherInheritedPropertyAdmissionReturn, CipherInnerSelectionPolicy,
    CipherInnerSelectionPolicyAdmissionReturn, CipherInputSlot, CipherInputSlotAdmissionReturn,
    CipherIvCustodyMode, CipherIvCustodyModeAdmissionReturn, CipherKeyCustodyMode,
    CipherKeyCustodyModeAdmissionReturn, CipherOperation, CipherOperationAdmissionReturn,
    CipherOutputSlot, CipherOutputSlotAdmissionReturn, CipherSlicePayloadKind,
    CipherSlicePayloadKindAdmissionReturn,
};

/// Closed bounded form descriptor for [`CipherIvProduct`] and [`SingleUseCipherIvProduct`] (`1_u8..=2_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CipherIvFormDescriptor {
    /// `64`-bit (`8`-byte) deployment IV form (`"cipher_iv_64_bit"`, wire code `1`, `75` encoded bytes).
    SixtyFourBit,
    /// `96`-bit (`12`-byte) deployment IV form (`"cipher_iv_96_bit"`, wire code `2`, `79` encoded bytes).
    NinetySixBit,
}

/// Two-arm boundary admission return type for [`CipherIvFormDescriptor`].
pub type CipherIvFormDescriptorAdmissionReturn =
    Result<CipherIvFormDescriptor, CipherDeclarationError>;

/// Closed bounded slot-form descriptor for [`CipherInputSlot::InitializationVector`] (`1_u8..=4_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CipherIvSlotFormDescriptor {
    /// Multi-use deployment IV under `64/64` layout (`"cipher_iv_slot_multi_use_aes_ctr_64_iv_64_block"`, wire code `1`).
    MultiUseSixtyFourIvSixtyFour,
    /// Single-use encryption IV allocation under `64/64` layout (`"cipher_iv_slot_single_use_aes_ctr_64_iv_64_block"`, wire code `2`).
    SingleUseSixtyFourIvSixtyFour,
    /// Multi-use deployment IV under `96/32` layout (`"cipher_iv_slot_multi_use_aes_ctr_96_iv_32_block"`, wire code `3`).
    MultiUseNinetySixIvThirtyTwo,
    /// Single-use encryption IV allocation under `96/32` layout (`"cipher_iv_slot_single_use_aes_ctr_96_iv_32_block"`, wire code `4`).
    SingleUseNinetySixIvThirtyTwo,
}

/// Two-arm boundary admission return type for [`CipherIvSlotFormDescriptor`].
pub type CipherIvSlotFormDescriptorAdmissionReturn =
    Result<CipherIvSlotFormDescriptor, CipherDeclarationError>;

/// Closed bounded slot-form descriptor for [`CipherInputSlot::PieceGroupKey`] (`1_u8..=4_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CipherKeySlotFormDescriptor {
    /// Multi-use in-memory `256`-bit key under `64/64` layout (`"cipher_key_slot_multi_use_aes256_ctr_64_iv_64_block"`, wire code `1`).
    MultiUseSixtyFourIvSixtyFour,
    /// Single-use move-only `256`-bit key under `64/64` layout (`"cipher_key_slot_single_use_aes256_ctr_64_iv_64_block"`, wire code `2`).
    SingleUseSixtyFourIvSixtyFour,
    /// Multi-use in-memory `256`-bit key under `96/32` layout (`"cipher_key_slot_multi_use_aes256_ctr_96_iv_32_block"`, wire code `3`).
    MultiUseNinetySixIvThirtyTwo,
    /// Single-use move-only `256`-bit key under `96/32` layout (`"cipher_key_slot_single_use_aes256_ctr_96_iv_32_block"`, wire code `4`).
    SingleUseNinetySixIvThirtyTwo,
}

/// Two-arm boundary admission return type for [`CipherKeySlotFormDescriptor`].
pub type CipherKeySlotFormDescriptorAdmissionReturn =
    Result<CipherKeySlotFormDescriptor, CipherDeclarationError>;

/// Closed bounded form descriptor for [`CipherSliceProduct`] (`1_u8..=4_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CipherSliceFormDescriptor {
    /// Plaintext aligned piece-group slice under `64/64` layout (`"cipher_slice_plaintext_aes_ctr_64_iv_64_block"`, wire code `1`).
    PlaintextSixtyFourIvSixtyFour,
    /// Plaintext aligned piece-group slice under `96/32` layout (`"cipher_slice_plaintext_aes_ctr_96_iv_32_block"`, wire code `2`).
    PlaintextNinetySixIvThirtyTwo,
    /// Ciphertext aligned piece-group slice under `64/64` layout (`"cipher_slice_ciphertext_aes_ctr_64_iv_64_block"`, wire code `3`).
    CiphertextSixtyFourIvSixtyFour,
    /// Ciphertext aligned piece-group slice under `96/32` layout (`"cipher_slice_ciphertext_aes_ctr_96_iv_32_block"`, wire code `4`).
    CiphertextNinetySixIvThirtyTwo,
}

/// Two-arm boundary admission return type for [`CipherSliceFormDescriptor`].
pub type CipherSliceFormDescriptorAdmissionReturn =
    Result<CipherSliceFormDescriptor, CipherDeclarationError>;

/// Constructor parameters for [`CipherCounterBlock::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CipherCounterBlockConstructorParams {
    /// Non-zero `8`-byte (`64/64`) or `12`-byte (`96/32`) [`PayloadCipherIv`].
    pub initialization_vector: PayloadCipherIv,
    /// Zero-based `16`-byte AES-CTR block counter value (`0..=u64::MAX` on `64/64`; `0..=u32::MAX` on `96/32`).
    pub block_counter: u64,
}

/// Two-arm return type for [`CipherCounterBlock::try_new`] and [`CipherCounterBlock::advance`].
pub type CipherCounterBlockTryNewReturn = Result<CipherCounterBlock, CipherDeclarationError>;

/// Validated disjoint-field `128`-bit (`16`-byte) AES-CTR counter block (`CR-01`).
///
/// # Examples
///
/// ```
/// // Covers: CR-01, BRANCH-COUNTER-BLOCK-DISJOINT-64-64-VALID, BRANCH-COUNTER-BLOCK-ADVANCE-VALID, BRANCH-COUNTER-BLOCK-ADVANCE-OVERFLOW
/// // Contract: CipherCounterBlock concatenates 8-byte IV and 8-byte big-endian counter as disjoint fields and refuses u64::MAX + 1 wraparound without carrying into the IV field.
/// // Arrange: non-zero 8-byte SixtyFourIvSixtyFour PayloadCipherIv and block counter u64::MAX - 1.
/// // Act: construct CipherCounterBlock, advance by 1 block to u64::MAX, and attempt to advance by 1 further block.
/// // Assert: high 8 IV bytes stay unchanged, low 8 counter bytes equal [0xFF; 8] at u64::MAX, and advancing past u64::MAX fails with CounterBlockOverflow.
/// use cipher_port::declaration::{
///     CipherCounterBlock, CipherCounterBlockConstructorParams, CipherDeclarationError,
/// };
/// use protocol_products::compatibility_suite::{PayloadCipherIv, PayloadCipherIvConstructorParams};
/// use protocol_products::piece_geometry::CounterLayout;
///
/// // Arrange
/// let iv_bytes = [0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18];
/// let iv = PayloadCipherIv::try_new(PayloadCipherIvConstructorParams {
///     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///     bytes: &iv_bytes,
/// })?;
///
/// // Act
/// let near_max = CipherCounterBlock::try_new(CipherCounterBlockConstructorParams {
///     initialization_vector: iv,
///     block_counter: u64::MAX - 1,
/// })?;
/// let at_max = near_max.advance(1)?;
/// let wrapped = at_max.advance(1);
///
/// // Assert
/// assert_eq!(&at_max.as_bytes()[0..8], &iv_bytes);
/// assert_eq!(&at_max.as_bytes()[8..16], &[0xFF_u8; 8]);
/// assert_eq!(
///     wrapped,
///     Err(CipherDeclarationError::CounterBlockOverflow {
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         starting_block_index: u64::MAX,
///         block_count: 1,
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CipherCounterBlock {
    pub(super) counter_layout: CounterLayout,
    pub(super) initialization_vector: PayloadCipherIv,
    pub(super) block_counter: u64,
    pub(super) bytes: [u8; AES_CTR_COUNTER_BLOCK_BYTES],
}

/// Input parameters for [`CipherCounterWindow::resolve`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ResolveCipherCounterWindowParams<'a> {
    /// Manifest piece and piece-group geometry governing group bounds and total byte extent.
    pub geometry: &'a PieceGeometry,
    /// Deployment initialization vector whose counter layout must match `geometry.counter_layout()`.
    pub initialization_vector: PayloadCipherIv,
    /// Target piece-group index (`< geometry.group_count()`).
    pub group_index: GroupIndex,
    /// `16`-byte-aligned byte offset inside `group_index`.
    pub group_byte_offset: u32,
    /// Non-empty slice byte length (`MIN_CIPHER_SLICE_BYTES..=MAX_CIPHER_SLICE_BYTES`).
    pub slice_byte_length: u32,
}

/// Two-arm return type for [`CipherCounterWindow::resolve`].
pub type ResolveCipherCounterWindowReturn = Result<CipherCounterWindow, CipherDeclarationError>;

/// Validated non-wrapping counter-block window and deployment byte span for one aligned piece-group slice (`CR-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CipherCounterWindow {
    pub(super) counter_layout: CounterLayout,
    pub(super) initialization_vector: PayloadCipherIv,
    pub(super) group_index: GroupIndex,
    pub(super) group_byte_offset: u32,
    pub(super) slice_byte_length: u32,
    pub(super) deployment_start_byte: u128,
    pub(super) deployment_end_byte: u128,
    pub(super) starting_block_index: u64,
    pub(super) ending_block_index: u64,
    pub(super) block_count: u32,
    pub(super) trailing_partial_block_bytes: Option<u8>,
    pub(super) is_final_deployment_slice: bool,
}

/// Stage plan parameters governing `cipher-port` DAG fold acceptance and runtime receipt checks (`CR-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CipherPlanParams {
    /// Selected payload-cipher transform direction (`Encrypt` vs `Decrypt`).
    pub operation: CipherOperation,
    /// Required AES-CTR initialization-vector and block-counter layout.
    pub counter_layout: CounterLayout,
    /// Required initialization-vector custody mode (`MultiUseDeployment` vs `SingleUseAllocation`).
    pub iv_custody_mode: CipherIvCustodyMode,
    /// Required piece-group key custody mode (`MultiUseInMemory` vs `SingleUseMoveOnly`).
    pub key_custody_mode: CipherKeyCustodyMode,
}

/// Output-property lineage rule mapping one [`CipherInheritedProperty`] on `output_slot` to `source_input_slot`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CipherOutputInheritanceRule {
    /// Target output slot receiving the inherited property.
    pub output_slot: CipherOutputSlot,
    /// Inherited property preserved across the cipher stage.
    pub property: CipherInheritedProperty,
    /// Named input slot supplying `property`.
    pub source_input_slot: CipherInputSlot,
}

/// Constructor parameters for [`CipherMemberDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CipherMemberDeclarationConstructorParams {
    /// Closed payload-cipher member identifier.
    pub identifier: CipherIdentifier,
    /// Compatibility-suite payload-cipher identifier bound to `identifier`.
    pub suite_payload_cipher: SuitePayloadCipherIdentifier,
    /// Symmetric piece-group key width in bytes (`32`).
    pub key_byte_length: usize,
    /// Symmetric cipher block width in bytes (`16`).
    pub block_byte_length: u32,
    /// Governing AES-CTR initialization-vector and block-counter layout.
    pub counter_layout: CounterLayout,
    /// Maximum non-wrapping addressable `16`-byte blocks (`1_u128 << 64` on `64/64`).
    pub max_blocks: u128,
    /// Highest valid block counter state (`u64::MAX` on `64/64`; `u32::MAX` on `96/32`).
    pub max_counter_value: u64,
    /// Maximum non-wrapping addressable deployment bytes (`1_u128 << 68` on `64/64`).
    pub max_addressable_bytes: u128,
    /// Maximum slice payload byte ceiling (`CIPHER_BLOCK_BYTES..=MAX_CIPHER_SLICE_BYTES`).
    pub max_slice_payload_bytes: u32,
    /// Accepted [`PieceGeometryForm`] variants on [`CipherInputSlot::PieceGeometry`].
    pub accepted_piece_geometry_forms: BTreeSet<PieceGeometryForm>,
    /// Accepted [`CipherIvFormDescriptor`] variants.
    pub accepted_iv_forms: BTreeSet<CipherIvFormDescriptor>,
    /// Accepted [`CipherIvSlotFormDescriptor`] variants under [`CipherOperation::Encrypt`].
    pub accepted_encrypt_iv_slot_forms: BTreeSet<CipherIvSlotFormDescriptor>,
    /// Accepted [`CipherIvSlotFormDescriptor`] variants under [`CipherOperation::Decrypt`].
    pub accepted_decrypt_iv_slot_forms: BTreeSet<CipherIvSlotFormDescriptor>,
    /// Accepted [`CipherKeySlotFormDescriptor`] variants on [`CipherInputSlot::PieceGroupKey`].
    pub accepted_key_slot_forms: BTreeSet<CipherKeySlotFormDescriptor>,
    /// Accepted [`CipherSliceFormDescriptor`] variants under [`CipherOperation::Encrypt`].
    pub accepted_encrypt_input_slice_forms: BTreeSet<CipherSliceFormDescriptor>,
    /// Accepted [`CipherSliceFormDescriptor`] variants under [`CipherOperation::Decrypt`].
    pub accepted_decrypt_input_slice_forms: BTreeSet<CipherSliceFormDescriptor>,
    /// Required [`CipherCrossSlotRelation`] rules enforced across slots.
    pub required_cross_slot_relations: BTreeSet<CipherCrossSlotRelation>,
    /// Declared [`CipherOutputInheritanceRule`] mappings onto output slots.
    pub output_inheritance_rules: BTreeSet<CipherOutputInheritanceRule>,
    /// Fixed inner family selection policy (`CipherInnerSelectionPolicy::None`).
    pub inner_selection_policy: CipherInnerSelectionPolicy,
    /// Side-effect posture (`CipherEffectPosture::PureInProcessTransform`).
    pub effect_posture: CipherEffectPosture,
    /// Crash-repetition behavior (`CipherCrashRepetitionBehavior::DeterministicIdempotentRecomputation`).
    pub crash_repetition_behavior: CipherCrashRepetitionBehavior,
    /// Whether runtime receipt, alignment, or counter-overflow refusals can occur post-admission (`true`).
    pub can_raise_post_admission_refusal: bool,
}

/// Two-arm return type for [`CipherMemberDeclaration::try_new`].
pub type CipherMemberDeclarationTryNewReturn =
    Result<CipherMemberDeclaration, CipherDeclarationError>;

/// Validated static capability, slot-form, counter-bound, and inheritance declaration for a `cipher-port` member (`CR-01`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CipherMemberDeclaration {
    pub(super) identifier: CipherIdentifier,
    pub(super) suite_payload_cipher: SuitePayloadCipherIdentifier,
    pub(super) key_byte_length: usize,
    pub(super) block_byte_length: u32,
    pub(super) counter_layout: CounterLayout,
    pub(super) max_blocks: u128,
    pub(super) max_counter_value: u64,
    pub(super) max_addressable_bytes: u128,
    pub(super) max_slice_payload_bytes: u32,
    pub(super) accepted_piece_geometry_forms: BTreeSet<PieceGeometryForm>,
    pub(super) accepted_iv_forms: BTreeSet<CipherIvFormDescriptor>,
    pub(super) accepted_encrypt_iv_slot_forms: BTreeSet<CipherIvSlotFormDescriptor>,
    pub(super) accepted_decrypt_iv_slot_forms: BTreeSet<CipherIvSlotFormDescriptor>,
    pub(super) accepted_key_slot_forms: BTreeSet<CipherKeySlotFormDescriptor>,
    pub(super) accepted_encrypt_input_slice_forms: BTreeSet<CipherSliceFormDescriptor>,
    pub(super) accepted_decrypt_input_slice_forms: BTreeSet<CipherSliceFormDescriptor>,
    pub(super) required_cross_slot_relations: BTreeSet<CipherCrossSlotRelation>,
    pub(super) output_inheritance_rules: BTreeSet<CipherOutputInheritanceRule>,
    pub(super) inner_selection_policy: CipherInnerSelectionPolicy,
    pub(super) effect_posture: CipherEffectPosture,
    pub(super) crash_repetition_behavior: CipherCrashRepetitionBehavior,
    pub(super) can_raise_post_admission_refusal: bool,
}
