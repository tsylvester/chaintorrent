//! Public alignment and counter-extent constants, closed form descriptors, validated geometric value objects,
//! boundary product wrappers, typed views, and thread-safe error surface for deterministic piece geometry.

pub use super::error::PieceGeometryError;

/// AES-CTR cipher block width in bytes (`16`).
pub const AES_CTR_BLOCK_BYTES: u32 = 16;

/// Inclusive minimum valid CAN piece size in bytes (`16_384`, `16 KiB`).
pub const MIN_PIECE_SIZE_BYTES: u32 = 16_384;

/// Inclusive maximum valid power-of-two CAN piece size in bytes (`2_147_483_648`, `2 GiB`).
pub const MAX_PIECE_SIZE_BYTES: u32 = 1_u32 << 31;

/// Reference classical suite piece-group size in bytes (`16_384`, `16 KiB`); never used as an implicit production fallback.
pub const CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES: u32 = 16_384;

/// Reference post-quantum suite piece-group size in bytes (`4_194_304`, `4 MiB`); never used as an implicit production fallback.
pub const PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES: u32 = 4_194_304;

/// Maximum addressable `16`-byte cipher blocks under `CounterLayout::SixtyFourIvSixtyFour` (`2^64`).
pub const AES_CTR_64_64_MAX_BLOCKS: u128 = 1_u128 << 64;

/// Maximum addressable deployment byte extent under `CounterLayout::SixtyFourIvSixtyFour` (`2^68`, `256 EiB`).
pub const AES_CTR_64_64_MAX_ADDRESSABLE_BYTES: u128 = 1_u128 << 68;

/// Maximum addressable `16`-byte cipher blocks under `CounterLayout::NinetySixIvThirtyTwo` (`2^32`).
pub const AES_CTR_96_32_MAX_BLOCKS: u128 = 1_u128 << 32;

/// Maximum addressable deployment byte extent under `CounterLayout::NinetySixIvThirtyTwo` (`2^36`, `64 GiB`).
pub const AES_CTR_96_32_MAX_ADDRESSABLE_BYTES: u128 = 1_u128 << 36;

/// Maximum addressable zero-based piece index (`2^54 - 1`, corresponding to `2^68` bytes at `16 KiB` pieces).
pub const MAX_PIECE_INDEX: u64 = 0x003F_FFFF_FFFF_FFFF_u64;

/// Maximum addressable zero-based piece-group index (`2^54 - 1`, corresponding to `2^68` bytes at `16 KiB` groups).
pub const MAX_GROUP_INDEX: u64 = 0x003F_FFFF_FFFF_FFFF_u64;

/// Versioned canonical product byte ceiling for `GroupIndexProduct` (`33`, `1`-byte version tag + `32`-byte `EvmAbiCodec` ceiling).
pub const GROUP_INDEX_MAX_ENCODED_BYTES: usize = 33;

/// Versioned canonical product byte ceiling for `PieceGeometryProduct` (`193`, `1`-byte version tag + `192`-byte `EvmAbiCodec` ceiling).
pub const PIECE_GEOMETRY_MAX_ENCODED_BYTES: usize = 193;

/// Closed additive encoding-version identifier prepended ahead of every piece-geometry product frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PieceGeometryEncodingVersion {
    /// Initial `1`-byte additive wire version (`"v1"`, wire tag `1_u8`).
    V1,
}

impl PieceGeometryEncodingVersion {
    /// Complete ordered array of all closed `PieceGeometryEncodingVersion` variants.
    pub const ALL: [Self; 1] = [Self::V1];
}

/// Two-arm return type for `PieceGeometryEncodingVersion::try_from_name` and `TryFrom<&str>`.
pub type PieceGeometryEncodingVersionTryFromNameReturn =
    Result<PieceGeometryEncodingVersion, PieceGeometryError>;

/// Two-arm return type for `PieceGeometryEncodingVersion::try_from_wire_tag` and `TryFrom<u8>`.
pub type PieceGeometryEncodingVersionTryFromWireTagReturn =
    Result<PieceGeometryEncodingVersion, PieceGeometryError>;

/// Closed canonical wire-encoding identifier for piece-geometry boundary product forms.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PieceGeometryWireEncoding {
    /// Self-tagged byte-frame wire encoding (`"field_frame"`).
    FieldFrame,
    /// Schema-driven `32`-byte word EVM canonical ABI wire encoding (`"evm_abi"`).
    EvmAbi,
}

impl PieceGeometryWireEncoding {
    /// Complete ordered array of all two closed `PieceGeometryWireEncoding` variants.
    pub const ALL: [Self; 2] = [Self::FieldFrame, Self::EvmAbi];
}

/// Two-arm return type for `PieceGeometryWireEncoding::try_from_name` and `TryFrom<&str>`.
pub type PieceGeometryWireEncodingTryFromNameReturn =
    Result<PieceGeometryWireEncoding, PieceGeometryError>;

/// Closed AES-CTR cipher IV/counter layout identifier governing addressable block and byte ceilings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CounterLayout {
    /// `64`-bit IV + `64`-bit block counter layout (`"aes_ctr_64_iv_64_block"`, wire code `1`, `2^68` bytes).
    SixtyFourIvSixtyFour,
    /// `96`-bit IV + `32`-bit block counter layout (`"aes_ctr_96_iv_32_block"`, wire code `2`, `2^36` bytes).
    NinetySixIvThirtyTwo,
}

impl CounterLayout {
    /// Complete ordered array of all two closed `CounterLayout` variants.
    pub const ALL: [Self; 2] = [Self::SixtyFourIvSixtyFour, Self::NinetySixIvThirtyTwo];
}

/// Two-arm return type for `CounterLayout::try_from_name` and `TryFrom<&str>`.
pub type CounterLayoutTryFromNameReturn = Result<CounterLayout, PieceGeometryError>;

/// Two-arm return type for `CounterLayout::try_from_wire_code` and `TryFrom<u8>`.
pub type CounterLayoutTryFromWireCodeReturn = Result<CounterLayout, PieceGeometryError>;

/// Closed wire field-width identifier for `PieceGeometry` addressable byte extent serialization.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ExtentWireWidth {
    /// `64`-bit unsigned integer extent slot (`"uint64"`).
    SixtyFour,
    /// `256`-bit big-endian unsigned integer extent slot (`"uint256"`).
    TwoFiftySix,
}

impl ExtentWireWidth {
    /// Complete ordered array of all two closed `ExtentWireWidth` variants.
    pub const ALL: [Self; 2] = [Self::SixtyFour, Self::TwoFiftySix];
}

/// Two-arm return type for `ExtentWireWidth::try_from_name` and `TryFrom<&str>`.
pub type ExtentWireWidthTryFromNameReturn = Result<ExtentWireWidth, PieceGeometryError>;

/// Closed bounded form descriptor for `GroupIndexProduct` (`[FieldDescriptor::Uint64]`, `33`-byte versioned ceiling).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum GroupIndexForm {
    /// Self-tagged `12`-byte `V1`-prefixed `FieldFrame` encoding (`"group_index_field_frame"`).
    FieldFrame,
    /// Canonical `33`-byte `V1`-prefixed EVM ABI `uint64` word encoding (`"group_index_evm_abi"`).
    EvmAbi,
}

impl GroupIndexForm {
    /// Complete ordered array of all two closed `GroupIndexForm` variants.
    pub const ALL: [Self; 2] = [Self::FieldFrame, Self::EvmAbi];
}

/// Two-arm return type for `GroupIndexForm::try_from_name` and `TryFrom<&str>`.
pub type GroupIndexFormTryFromNameReturn = Result<GroupIndexForm, PieceGeometryError>;

/// Closed bounded form descriptor for `PieceGeometryProduct` (`6`-field schema, `193`-byte versioned ceiling).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PieceGeometryForm {
    /// Self-tagged `FieldFrame` encoding parameterized by `CounterLayout` and `ExtentWireWidth`.
    FieldFrame {
        /// Declared cipher counter layout enforced at encode and receipt decode.
        counter_layout: CounterLayout,
        /// Declared wire integer width for `total_extent` at slot `3`.
        extent_width: ExtentWireWidth,
    },
    /// Canonical `193`-byte (`1 + 6 * 32`) EVM ABI encoding parameterized by `CounterLayout` and `ExtentWireWidth`.
    EvmAbi {
        /// Declared cipher counter layout enforced at encode and receipt decode.
        counter_layout: CounterLayout,
        /// Declared wire integer width for `total_extent` at slot `3`.
        extent_width: ExtentWireWidth,
    },
}

impl PieceGeometryForm {
    /// Complete ordered array of all eight closed `PieceGeometryForm` combinations.
    pub const ALL: [Self; 8] = [
        Self::FieldFrame {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            extent_width: ExtentWireWidth::SixtyFour,
        },
        Self::FieldFrame {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            extent_width: ExtentWireWidth::TwoFiftySix,
        },
        Self::FieldFrame {
            counter_layout: CounterLayout::NinetySixIvThirtyTwo,
            extent_width: ExtentWireWidth::SixtyFour,
        },
        Self::FieldFrame {
            counter_layout: CounterLayout::NinetySixIvThirtyTwo,
            extent_width: ExtentWireWidth::TwoFiftySix,
        },
        Self::EvmAbi {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            extent_width: ExtentWireWidth::SixtyFour,
        },
        Self::EvmAbi {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            extent_width: ExtentWireWidth::TwoFiftySix,
        },
        Self::EvmAbi {
            counter_layout: CounterLayout::NinetySixIvThirtyTwo,
            extent_width: ExtentWireWidth::SixtyFour,
        },
        Self::EvmAbi {
            counter_layout: CounterLayout::NinetySixIvThirtyTwo,
            extent_width: ExtentWireWidth::TwoFiftySix,
        },
    ];
}

/// Two-arm return type for `PieceGeometryForm::try_from_name` and `TryFrom<&str>`.
pub type PieceGeometryFormTryFromNameReturn = Result<PieceGeometryForm, PieceGeometryError>;

/// Typed constructor parameters for `PieceSize::try_new`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PieceSizeConstructorParams {
    /// Candidate power-of-two piece width in bytes (`MIN_PIECE_SIZE_BYTES..=MAX_PIECE_SIZE_BYTES`).
    pub bytes: u32,
}

/// Two-arm return type for `PieceSize::try_new`.
pub type PieceSizeTryNewReturn = Result<PieceSize, PieceGeometryError>;

/// Validated power-of-two CAN piece byte width (`16 KiB..=2 GiB`, divisible by `AES_CTR_BLOCK_BYTES`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PieceSize {
    /// Validated power-of-two piece width in bytes.
    pub(super) bytes: u32,
    /// Precomputed `16`-byte AES-CTR cipher block count per full piece (`bytes / 16`).
    pub(super) blocks_per_piece: u32,
}

/// Typed constructor parameters for `PieceGroupSize::try_new`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PieceGroupSizeConstructorParams {
    /// Candidate `16`-byte-aligned piece-group width in bytes (`>= MIN_PIECE_SIZE_BYTES`).
    pub bytes: u32,
}

/// Two-arm return type for `PieceGroupSize::try_new`.
pub type PieceGroupSizeTryNewReturn = Result<PieceGroupSize, PieceGeometryError>;

/// Validated `16`-byte-aligned piece-group byte width (`>= 16 KiB`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PieceGroupSize {
    /// Validated `16`-byte-aligned piece-group width in bytes.
    pub(super) bytes: u32,
    /// Precomputed `16`-byte AES-CTR cipher block count per full piece group (`bytes / 16`).
    pub(super) blocks_per_group: u32,
}

/// Typed constructor parameters for `AddressableExtent::try_new`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AddressableExtentConstructorParams {
    /// Cipher counter layout governing the addressable block and byte ceiling.
    pub counter_layout: CounterLayout,
    /// Total addressable deployment byte extent (`0..=counter_layout.max_addressable_bytes()`).
    pub total_bytes: u128,
}

/// Two-arm return type for `AddressableExtent::try_new`.
pub type AddressableExtentTryNewReturn = Result<AddressableExtent, PieceGeometryError>;

/// Validated deployment byte extent bounded by its `CounterLayout` non-wrapping counter ceiling.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AddressableExtent {
    /// Validated cipher counter layout.
    pub(super) counter_layout: CounterLayout,
    /// Validated total byte extent (`0..=counter_layout.max_addressable_bytes()`).
    pub(super) total_bytes: u128,
    /// Precomputed `16`-byte AES-CTR cipher block count (`0..=counter_layout.max_blocks()`).
    pub(super) total_blocks: u128,
    /// Precomputed inclusive highest `16`-byte cipher block index (`None` when `total_bytes == 0`).
    pub(super) highest_block_index: Option<u64>,
}

/// Typed constructor parameters for `PieceIndex::try_new`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PieceIndexConstructorParams {
    /// Candidate zero-based piece index (`0..=MAX_PIECE_INDEX`).
    pub index: u64,
}

/// Two-arm return type for `PieceIndex::try_new`.
pub type PieceIndexTryNewReturn = Result<PieceIndex, PieceGeometryError>;

/// Validated zero-based piece index bounded by `0..=MAX_PIECE_INDEX`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PieceIndex {
    /// Validated zero-based piece index.
    pub(super) index: u64,
}

/// Typed constructor parameters for `GroupIndex::try_new`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GroupIndexConstructorParams {
    /// Candidate zero-based piece-group index (`0..=MAX_GROUP_INDEX`).
    pub index: u64,
}

/// Two-arm return type for `GroupIndex::try_new`.
pub type GroupIndexTryNewReturn = Result<GroupIndex, PieceGeometryError>;

/// Validated zero-based piece-group index bounded by `0..=MAX_GROUP_INDEX`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GroupIndex {
    /// Validated zero-based piece-group index.
    pub(super) index: u64,
}

/// Typed constructor parameters for `PieceGeometry::try_new`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PieceGeometryConstructorParams {
    /// Validated power-of-two piece byte width.
    pub piece_size: PieceSize,
    /// Validated `16`-byte-aligned piece-group byte width (must be an exact multiple of `piece_size`).
    pub piece_group_size: PieceGroupSize,
    /// Validated cipher counter layout and addressable byte extent.
    pub addressable_extent: AddressableExtent,
}

/// Two-arm return type for `PieceGeometry::try_new`.
pub type PieceGeometryTryNewReturn = Result<PieceGeometry, PieceGeometryError>;

/// Validated manifest piece, piece-group, and cipher counter-extent alignment record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PieceGeometry {
    /// Validated power-of-two piece byte width.
    pub(super) piece_size: PieceSize,
    /// Validated `16`-byte-aligned piece-group byte width (`pieces_per_group * piece_size`).
    pub(super) piece_group_size: PieceGroupSize,
    /// Validated deployment counter layout and byte extent.
    pub(super) addressable_extent: AddressableExtent,
    /// Exact positive integer piece multiple per group (`piece_group_size / piece_size`, `>= 1`).
    pub(super) pieces_per_group: u32,
    /// Total piece count covering `addressable_extent` (`0..=1_u64 << 54`).
    pub(super) piece_count: u64,
    /// Total piece-group count covering `addressable_extent` (`0..=1_u64 << 54`).
    pub(super) group_count: u64,
}

/// Parameters for `PieceGeometry::resolve_piece`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ResolvePieceSpanParams {
    /// Zero-based piece index to resolve against manifest `piece_count`.
    pub piece_index: PieceIndex,
}

/// Resolved group membership, byte window, and non-wrapping `64`-bit AES-CTR block-counter bounds for one piece.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PieceSpan {
    /// Resolved piece index (`< piece_count`).
    pub piece_index: PieceIndex,
    /// Zero-based index of the containing piece group (`piece_index / pieces_per_group`).
    pub containing_group_index: GroupIndex,
    /// Zero-based piece offset within `containing_group_index` (`0..pieces_per_group`).
    pub piece_offset_in_group: u32,
    /// Exact starting byte offset (`piece_index * piece_size`, `< total_bytes`).
    pub byte_offset: u128,
    /// Exact occupied byte length of this piece (`1..=piece_size.bytes()`).
    pub byte_length: u32,
    /// Starting `16`-byte AES-CTR block counter (`(piece_index * piece_size) / 16`).
    pub starting_block_index: u64,
    /// Count of `16`-byte AES-CTR cipher blocks occupied by this piece (`1..=blocks_per_piece`).
    pub block_count: u32,
    /// Inclusive ending `16`-byte AES-CTR block counter (`starting_block_index + u64::from(block_count - 1)`).
    pub ending_block_index: u64,
}

/// Two-arm return type for `PieceGeometry::resolve_piece`.
pub type ResolvePieceSpanReturn = Result<PieceSpan, PieceGeometryError>;

/// Parameters for `PieceGeometry::resolve_group`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ResolveGroupSpanParams {
    /// Zero-based piece-group index to resolve against manifest `group_count`.
    pub group_index: GroupIndex,
}

/// Resolved piece window, byte window, and non-wrapping `64`-bit AES-CTR block-counter bounds for one piece group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GroupSpan {
    /// Resolved piece-group index (`< group_count`).
    pub group_index: GroupIndex,
    /// First piece index belonging to this piece group (`group_index * pieces_per_group`).
    pub first_piece_index: PieceIndex,
    /// Number of pieces present in this group (`1..=pieces_per_group`).
    pub piece_count_in_group: u32,
    /// Exact starting byte offset (`group_index * piece_group_size`, `< total_bytes`).
    pub byte_offset: u128,
    /// Exact occupied byte length of this piece group (`1..=piece_group_size.bytes()`).
    pub byte_length: u32,
    /// Starting `16`-byte AES-CTR block counter (`(group_index * piece_group_size) / 16`).
    pub starting_block_index: u64,
    /// Count of `16`-byte AES-CTR cipher blocks occupied by this piece group (`1..=blocks_per_group`).
    pub block_count: u32,
    /// Inclusive ending `16`-byte AES-CTR block counter (`starting_block_index + u64::from(block_count - 1)`).
    pub ending_block_index: u64,
}

/// Two-arm return type for `PieceGeometry::resolve_group`.
pub type ResolveGroupSpanReturn = Result<GroupSpan, PieceGeometryError>;

/// Typed view for `GroupIndexProduct` exposing the validated `GroupIndex`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GroupIndexView {
    /// Validated zero-based piece-group index (`0..=MAX_GROUP_INDEX`).
    pub group_index: GroupIndex,
}

/// Parameters for `GroupIndexProduct::encode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EncodeGroupIndexParams {
    /// Closed bounded form descriptor selecting the canonical wire encoding.
    pub form: GroupIndexForm,
    /// Validated typed view to encode.
    pub view: GroupIndexView,
}

/// Two-arm return type for `GroupIndexProduct::encode`.
pub type EncodeGroupIndexReturn = Result<GroupIndexProduct, PieceGeometryError>;

/// Parameters for `GroupIndexProduct::decode_receipt`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeGroupIndexReceiptParams {
    /// Closed bounded form descriptor accepted by the receiving stage or check.
    pub accepted_form: GroupIndexForm,
}

/// Two-arm return type for `GroupIndexProduct::decode_receipt`.
pub type DecodeGroupIndexReceiptReturn = Result<GroupIndexView, PieceGeometryError>;

/// Family boundary product wrapper pairing a `GroupIndexForm` with a private canonical wire encoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupIndexProduct {
    /// Closed bounded form descriptor governing `encoding`.
    pub(super) form: GroupIndexForm,
    /// Private canonical wire encoding (`FieldFrame` or `32`-byte EVM ABI word).
    pub(super) encoding: Vec<u8>,
}

/// Typed view for `PieceGeometryProduct` exposing the validated `PieceGeometry`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PieceGeometryView {
    /// Validated manifest piece, piece-group, and cipher counter-extent alignment record.
    pub geometry: PieceGeometry,
}

/// Parameters for `PieceGeometryProduct::encode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EncodePieceGeometryParams {
    /// Closed bounded form descriptor fixing wire encoding, counter layout, and extent wire width.
    pub form: PieceGeometryForm,
    /// Validated typed view to encode.
    pub view: PieceGeometryView,
}

/// Two-arm return type for `PieceGeometryProduct::encode`.
pub type EncodePieceGeometryReturn = Result<PieceGeometryProduct, PieceGeometryError>;

/// Parameters for `PieceGeometryProduct::decode_receipt`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodePieceGeometryReceiptParams {
    /// Closed bounded form descriptor accepted by the receiving stage or check.
    pub accepted_form: PieceGeometryForm,
}

/// Two-arm return type for `PieceGeometryProduct::decode_receipt`.
pub type DecodePieceGeometryReceiptReturn = Result<PieceGeometryView, PieceGeometryError>;

/// Family boundary product wrapper pairing a `PieceGeometryForm` with a private canonical wire encoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PieceGeometryProduct {
    /// Closed bounded form descriptor governing `encoding`.
    pub(super) form: PieceGeometryForm,
    /// Private additive-versioned canonical wire encoding (`FieldFrame` or `192`-byte EVM ABI words).
    pub(super) encoding: Vec<u8>,
}

/// Split `128`-bit big-endian words of a `256`-bit wire integer (`raw_be_bytes[0..16]` and `raw_be_bytes[16..32]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Uint256BeWords {
    /// Upper `16` big-endian bytes (`raw_be_bytes[0..16]`).
    pub(super) upper_be_bytes: [u8; 16],
    /// Lower `16` big-endian bytes (`raw_be_bytes[16..32]`).
    pub(super) lower_be_bytes: [u8; 16],
}
