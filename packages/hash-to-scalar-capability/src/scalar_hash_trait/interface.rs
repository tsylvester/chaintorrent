//! Public bounds, prime-modulus constants, closed modulus and algorithm identifiers, validated domain-tag and scalar
//! value objects, four-slot domain-envelope encoder signature types, `IHashToScalarCapability` trait, and
//! `ScalarHashError` surface.

use canonical_codec::field_frame::{CanonicalCodecError, FieldFrame, FieldFrameSchema};

/// Canonical fixed byte width of a big-endian scalar-field element or prime modulus (`32`).
pub const SCALAR_FIELD_BYTE_LENGTH: usize = 32;

/// Canonical `32`-byte big-endian `BN254` scalar-field prime order
/// (`0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001`).
pub const BN254_SCALAR_MODULUS_BE: [u8; SCALAR_FIELD_BYTE_LENGTH] = [
    0x30, 0x64, 0x4E, 0x72, 0xE1, 0x31, 0xA0, 0x29, 0xB8, 0x50, 0x45, 0xB6, 0x81, 0x81, 0x58, 0x5D,
    0x28, 0x33, 0xE8, 0x48, 0x79, 0xB9, 0x70, 0x91, 0x43, 0xE1, 0xF5, 0x93, 0xF0, 0x00, 0x00, 0x01,
];

/// Canonical `32`-byte big-endian `BLS12-381` scalar-field prime order
/// (`0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001`).
pub const BLS12_381_SCALAR_MODULUS_BE: [u8; SCALAR_FIELD_BYTE_LENGTH] = [
    0x73, 0xED, 0xA7, 0x53, 0x29, 0x9D, 0x7D, 0x48, 0x33, 0x39, 0xD8, 0x08, 0x09, 0xA1, 0xD8, 0x05,
    0x53, 0xBD, 0xA4, 0x02, 0xFF, 0xFE, 0x5B, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01,
];

/// Inclusive upper bound on the byte length of a `ScalarHashDomainTag` (`128`).
pub const MAX_SCALAR_HASH_DOMAIN_TAG_BYTES: usize = 128;

/// Inclusive upper bound on the byte length of a pre-hash raw payload or serialized inner `FieldFrame` (`1_048_576`).
pub const MAX_SCALAR_HASH_PAYLOAD_BYTES: usize = 1_048_576;

/// Outer domain-envelope mode discriminant identifying an uninterpreted raw byte payload (`0x00`).
pub const DOMAIN_PAYLOAD_MODE_RAW_BYTES: u8 = 0x00;

/// Outer domain-envelope mode discriminant identifying a `FieldFrameCodec`-serialized structured frame (`0x01`).
pub const DOMAIN_PAYLOAD_MODE_STRUCTURED_FRAME: u8 = 0x01;

/// Closed target scalar-field prime-modulus identifier selected explicitly via `params`.
///
/// # Examples
///
/// ```
/// // Covers: CR-08, CR-10, BRANCH-MODULUS-ID-NAME, BRANCH-MODULUS-ID-ADMIT-KNOWN, BRANCH-MODULUS-ID-BE-BYTES, BRANCH-MODULUS-ID-BIT-LENGTH
/// // Contract: ScalarFieldModulusId maps closed variants to canonical spellings, admits known names, and projects prime orders and bit widths.
/// // Arrange: boundary identifier "bn254_scalar_field" and ScalarFieldModulusId::Bls12381.
/// // Act: admit "bn254_scalar_field" via try_from_name and query name(), modulus_be_bytes(), and modulus_bit_length() on both variants.
/// // Assert: ScalarFieldModulusId::ALL.len() equals 2; bn254 equals Bn254 with name "bn254_scalar_field", modulus_be_bytes BN254_SCALAR_MODULUS_BE, and modulus_bit_length 254; bls has name "bls12_381_scalar_field", modulus_be_bytes BLS12_381_SCALAR_MODULUS_BE, and modulus_bit_length 255.
/// use hash_to_scalar_capability::scalar_hash_trait::{
///     BLS12_381_SCALAR_MODULUS_BE, BN254_SCALAR_MODULUS_BE, ScalarFieldModulusId,
/// };
///
/// // Arrange
/// let raw_name = "bn254_scalar_field";
/// let bls = ScalarFieldModulusId::Bls12381;
///
/// // Act
/// let bn254 = ScalarFieldModulusId::try_from_name(raw_name)?;
/// let bn254_name = bn254.name();
/// let bn254_modulus = bn254.modulus_be_bytes();
/// let bn254_bits = bn254.modulus_bit_length();
/// let bls_name = bls.name();
/// let bls_modulus = bls.modulus_be_bytes();
/// let bls_bits = bls.modulus_bit_length();
///
/// // Assert
/// assert_eq!(ScalarFieldModulusId::ALL.len(), 2);
/// assert_eq!(bn254, ScalarFieldModulusId::Bn254);
/// assert_eq!(bn254_name, "bn254_scalar_field");
/// assert_eq!(bn254_modulus, BN254_SCALAR_MODULUS_BE);
/// assert_eq!(bn254_bits, 254);
/// assert_eq!(bls_name, "bls12_381_scalar_field");
/// assert_eq!(bls_modulus, BLS12_381_SCALAR_MODULUS_BE);
/// assert_eq!(bls_bits, 255);
/// # Ok::<(), hash_to_scalar_capability::scalar_hash_trait::ScalarHashError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ScalarFieldModulusId {
    /// `BN254` scalar field (`"bn254_scalar_field"`, `254`-bit prime order `BN254_SCALAR_MODULUS_BE`).
    Bn254,
    /// `BLS12-381` scalar field (`"bls12_381_scalar_field"`, `255`-bit prime order `BLS12_381_SCALAR_MODULUS_BE`).
    Bls12381,
}

impl ScalarFieldModulusId {
    /// Complete ordered array of all closed `ScalarFieldModulusId` variants.
    pub const ALL: [Self; 2] = [Self::Bn254, Self::Bls12381];
}

/// Two-arm return type for `ScalarFieldModulusId::try_from_name` and `TryFrom<&str> for ScalarFieldModulusId`.
pub type ScalarFieldModulusIdTryFromNameReturn = Result<ScalarFieldModulusId, ScalarHashError>;

/// Closed identifier for every domain-tagged hash-to-scalar algorithm instantiation.
///
/// # Examples
///
/// ```
/// // Covers: CR-08, CR-10, BRANCH-ALGORITHM-ID-NAME, BRANCH-ALGORITHM-ID-WIRE-CODE, BRANCH-ALGORITHM-ID-ADMIT-KNOWN-NAME, BRANCH-ALGORITHM-ID-ADMIT-KNOWN-WIRE-CODE
/// // Contract: HashToScalarAlgorithmId maps closed variants to canonical spellings and non-zero wire codes and admits both back.
/// // Arrange: boundary name "cshake256_wide_mod_order" and wire code 0x01.
/// // Act: admit raw_name via try_from_name, query wire_code() on cshake, admit raw_wire_code via try_from_wire_code, and query name() on keccak.
/// // Assert: HashToScalarAlgorithmId::ALL.len() equals 2, cshake equals CShake256Wide, cshake_wire_code equals 0x02, keccak equals Keccak256, and keccak_name equals "keccak256_mod_order".
/// use hash_to_scalar_capability::scalar_hash_trait::HashToScalarAlgorithmId;
///
/// // Arrange
/// let raw_name = "cshake256_wide_mod_order";
/// let raw_wire_code = 0x01_u8;
///
/// // Act
/// let cshake = HashToScalarAlgorithmId::try_from_name(raw_name)?;
/// let cshake_wire_code = cshake.wire_code();
/// let keccak = HashToScalarAlgorithmId::try_from_wire_code(raw_wire_code)?;
/// let keccak_name = keccak.name();
///
/// // Assert
/// assert_eq!(HashToScalarAlgorithmId::ALL.len(), 2);
/// assert_eq!(cshake, HashToScalarAlgorithmId::CShake256Wide);
/// assert_eq!(cshake_wire_code, 0x02_u8);
/// assert_eq!(keccak, HashToScalarAlgorithmId::Keccak256);
/// assert_eq!(keccak_name, "keccak256_mod_order");
/// # Ok::<(), hash_to_scalar_capability::scalar_hash_trait::ScalarHashError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HashToScalarAlgorithmId {
    /// `Keccak-256` modular reduction (`"keccak256_mod_order"`, wire tag `0x01`).
    Keccak256,
    /// `Chain_PQ` `Alternative D` `cSHAKE256-512` `512`-bit wide modular reduction (`"cshake256_wide_mod_order"`, wire tag `0x02`).
    CShake256Wide,
}

impl HashToScalarAlgorithmId {
    /// Complete ordered array of all closed `HashToScalarAlgorithmId` variants.
    pub const ALL: [Self; 2] = [Self::Keccak256, Self::CShake256Wide];
}

/// Two-arm return type for `HashToScalarAlgorithmId::try_from_name` and `TryFrom<&str> for HashToScalarAlgorithmId`.
pub type HashToScalarAlgorithmIdTryFromNameReturn =
    Result<HashToScalarAlgorithmId, ScalarHashError>;

/// Two-arm return type for `HashToScalarAlgorithmId::try_from_wire_code` and `TryFrom<u8> for HashToScalarAlgorithmId`.
pub type HashToScalarAlgorithmIdTryFromWireCodeReturn =
    Result<HashToScalarAlgorithmId, ScalarHashError>;

/// Typed constructor parameters for `ScalarHashDomainTag::try_new`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScalarHashDomainTagConstructorParams {
    /// Candidate domain-separation label (`1..=MAX_SCALAR_HASH_DOMAIN_TAG_BYTES` visible printable ASCII `0x21..=0x7E`).
    pub tag: String,
}

/// Two-arm return type for `ScalarHashDomainTag::try_new`.
pub type ScalarHashDomainTagTryNewReturn = Result<ScalarHashDomainTag, ScalarHashError>;

/// Validated non-empty visible-printable-ASCII (`0x21..=0x7E`) domain-separation tag bounded by
/// `MAX_SCALAR_HASH_DOMAIN_TAG_BYTES`.
///
/// # Examples
///
/// ```
/// // Covers: CR-08, CR-10, BRANCH-DOMAIN-TAG-VALID, BRANCH-DOMAIN-TAG-LOWEST-INDEX-INVALID-ASCII
/// // Contract: ScalarHashDomainTag::try_new admits visible ASCII 0x21..=0x7E labels and halts at the lowest non-visible byte index.
/// // Arrange: valid ScalarHashDomainTagConstructorParams for "ct/v1/challenge" and invalid ScalarHashDomainTagConstructorParams for "ct v1\x7f" with space at index 2.
/// // Act: call ScalarHashDomainTag::try_new on both parameter structs.
/// // Assert: tag.as_str() equals "ct/v1/challenge", tag.as_bytes() equals b"ct/v1/challenge", tag.byte_len() equals 15, and rejected equals Err(ScalarHashError::DomainTagInvalidAsciiByte { index: 2, invalid_byte: 0x20 }).
/// use hash_to_scalar_capability::scalar_hash_trait::{
///     ScalarHashDomainTag, ScalarHashDomainTagConstructorParams, ScalarHashError,
/// };
///
/// // Arrange
/// let valid_params = ScalarHashDomainTagConstructorParams {
///     tag: String::from("ct/v1/challenge"),
/// };
/// let invalid_params = ScalarHashDomainTagConstructorParams {
///     tag: String::from("ct v1\x7f"),
/// };
///
/// // Act
/// let tag = ScalarHashDomainTag::try_new(valid_params)?;
/// let rejected = ScalarHashDomainTag::try_new(invalid_params);
///
/// // Assert
/// assert_eq!(tag.as_str(), "ct/v1/challenge");
/// assert_eq!(tag.as_bytes(), b"ct/v1/challenge");
/// assert_eq!(tag.byte_len(), 15);
/// assert_eq!(
///     rejected,
///     Err(ScalarHashError::DomainTagInvalidAsciiByte {
///         index: 2,
///         invalid_byte: 0x20,
///     })
/// );
/// # Ok::<(), ScalarHashError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ScalarHashDomainTag {
    /// Validated visible-ASCII domain-separation string (`1..=MAX_SCALAR_HASH_DOMAIN_TAG_BYTES` bytes).
    pub(super) tag: String,
}

/// Typed constructor parameters for `ScalarFieldElement::try_new`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ScalarFieldElementConstructorParams {
    /// Target prime scalar-field modulus governing canonical reduction.
    pub modulus_id: ScalarFieldModulusId,
    /// Candidate `32`-byte unsigned big-endian representation (`< modulus_id.modulus_be_bytes()`).
    pub canonical_be_bytes: [u8; SCALAR_FIELD_BYTE_LENGTH],
}

/// Two-arm return type for `ScalarFieldElement::try_new`.
pub type ScalarFieldElementTryNewReturn = Result<ScalarFieldElement, ScalarHashError>;

/// Validated canonical scalar-field element strictly reduced below `modulus_id.modulus_be_bytes()`.
///
/// # Examples
///
/// ```
/// // Covers: CR-08, CR-10, BRANCH-SCALAR-ELEMENT-VALID, BRANCH-SCALAR-ELEMENT-ZERO, BRANCH-SCALAR-ELEMENT-NONZERO, BRANCH-SCALAR-ELEMENT-NOT-REDUCED
/// // Contract: ScalarFieldElement::try_new admits [0, r) big-endian scalars, detects zero vs non-zero, and refuses unreduced bytes >= r.
/// // Arrange: ScalarFieldElementConstructorParams for zero bytes, non-zero [0, ..., 7] bytes, and exact BN254_SCALAR_MODULUS_BE under ScalarFieldModulusId::Bn254.
/// // Act: construct ScalarFieldElement instances via ScalarFieldElement::try_new and query is_zero(), modulus_id(), and as_be_bytes().
/// // Assert: zero_is_zero is true; seven_is_zero is false, seven_modulus_id equals ScalarFieldModulusId::Bn254, and seven_bytes equals &seven_be; unreduced equals Err(ScalarHashError::ScalarBytesNotReduced { modulus_id: ScalarFieldModulusId::Bn254 }).
/// use hash_to_scalar_capability::scalar_hash_trait::{
///     BN254_SCALAR_MODULUS_BE, SCALAR_FIELD_BYTE_LENGTH, ScalarFieldElement,
///     ScalarFieldElementConstructorParams, ScalarFieldModulusId, ScalarHashError,
/// };
///
/// // Arrange
/// let mut seven_be = [0_u8; SCALAR_FIELD_BYTE_LENGTH];
/// seven_be[31] = 7;
/// let zero_params = ScalarFieldElementConstructorParams {
///     modulus_id: ScalarFieldModulusId::Bn254,
///     canonical_be_bytes: [0_u8; SCALAR_FIELD_BYTE_LENGTH],
/// };
/// let seven_params = ScalarFieldElementConstructorParams {
///     modulus_id: ScalarFieldModulusId::Bn254,
///     canonical_be_bytes: seven_be,
/// };
/// let unreduced_params = ScalarFieldElementConstructorParams {
///     modulus_id: ScalarFieldModulusId::Bn254,
///     canonical_be_bytes: BN254_SCALAR_MODULUS_BE,
/// };
///
/// // Act
/// let zero = ScalarFieldElement::try_new(zero_params)?;
/// let zero_is_zero = zero.is_zero();
/// let seven = ScalarFieldElement::try_new(seven_params)?;
/// let seven_is_zero = seven.is_zero();
/// let seven_modulus_id = seven.modulus_id();
/// let seven_bytes = seven.as_be_bytes();
/// let unreduced = ScalarFieldElement::try_new(unreduced_params);
///
/// // Assert
/// assert!(zero_is_zero);
/// assert!(!seven_is_zero);
/// assert_eq!(seven_modulus_id, ScalarFieldModulusId::Bn254);
/// assert_eq!(seven_bytes, &seven_be);
/// assert_eq!(
///     unreduced,
///     Err(ScalarHashError::ScalarBytesNotReduced {
///         modulus_id: ScalarFieldModulusId::Bn254,
///     })
/// );
/// # Ok::<(), ScalarHashError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ScalarFieldElement {
    /// Target scalar-field modulus identifier under which `canonical_be_bytes` is reduced.
    pub(super) modulus_id: ScalarFieldModulusId,
    /// Canonical `32`-byte unsigned big-endian scalar value in `[0, r)`.
    pub(super) canonical_be_bytes: [u8; SCALAR_FIELD_BYTE_LENGTH],
}

/// Collaborator dependencies slot for `encode_domain_tagged_payload` (stateless canonical framing).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncodeDomainTaggedPayloadDeps;

/// Fixed domain-tag parameters slot for `encode_domain_tagged_payload`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodeDomainTaggedPayloadParams {
    /// Validated domain-separation tag embedded into slot `1` of the outer domain envelope.
    pub domain_tag: ScalarHashDomainTag,
}

/// Borrowed raw byte-slice variant payload for `EncodeDomainTaggedPayload::RawBytes`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawBytesDomainPayload<'a> {
    /// Uninterpreted raw payload byte slice (`0..=MAX_SCALAR_HASH_PAYLOAD_BYTES` bytes).
    pub bytes: &'a [u8],
}

/// Borrowed schema-and-frame variant payload for `EncodeDomainTaggedPayload::StructuredFrame`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StructuredFrameDomainPayload<'a> {
    /// Validated schema governing inner `FieldFrameCodec` serialization.
    pub schema: &'a FieldFrameSchema,
    /// Validated structured frame serialized as the inner domain-envelope payload.
    pub frame: &'a FieldFrame,
}

/// Closed mode-partitioned runtime payload for `encode_domain_tagged_payload`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncodeDomainTaggedPayload<'a> {
    /// Uninterpreted raw byte slice framed under `DOMAIN_PAYLOAD_MODE_RAW_BYTES` (`0x00`).
    RawBytes(RawBytesDomainPayload<'a>),
    /// `FieldFrameCodec`-serialized structured frame framed under `DOMAIN_PAYLOAD_MODE_STRUCTURED_FRAME` (`0x01`).
    StructuredFrame(StructuredFrameDomainPayload<'a>),
}

/// Success return value of `encode_domain_tagged_payload`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodeDomainTaggedPayloadSuccessReturn {
    /// Deterministic `FieldFrameCodec`-serialized outer three-slot domain-envelope bytes.
    pub framed_bytes: Vec<u8>,
}

/// Two-arm return type for `encode_domain_tagged_payload`.
pub type EncodeDomainTaggedPayloadReturn =
    Result<EncodeDomainTaggedPayloadSuccessReturn, ScalarHashError>;

/// Four-slot standalone function type for `encode_domain_tagged_payload`.
pub type EncodeDomainTaggedPayloadFn = fn(
    &EncodeDomainTaggedPayloadDeps,
    EncodeDomainTaggedPayloadParams,
    EncodeDomainTaggedPayload<'_>,
) -> EncodeDomainTaggedPayloadReturn;

/// Fieldless control-parameters slot for `IHashToScalarCapability::algorithm_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlgorithmIdParams;

/// Fieldless runtime-payload slot for `IHashToScalarCapability::algorithm_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlgorithmIdPayload;

/// Fixed modulus and domain-tag parameters slot for `IHashToScalarCapability::hash_bytes_to_scalar`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashBytesToScalarParams {
    /// Target scalar-field modulus into which the domain-framed digest is reduced.
    pub modulus_id: ScalarFieldModulusId,
    /// Validated domain-separation tag partitioning this hash invocation.
    pub domain_tag: ScalarHashDomainTag,
}

/// Borrowed raw byte-slice payload slot for `IHashToScalarCapability::hash_bytes_to_scalar`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HashBytesToScalarPayload<'a> {
    /// Raw byte slice (`0..=MAX_SCALAR_HASH_PAYLOAD_BYTES` bytes) to frame and map into `params.modulus_id`.
    pub bytes: &'a [u8],
}

/// Success return value of `IHashToScalarCapability::hash_bytes_to_scalar`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HashBytesToScalarSuccessReturn {
    /// Canonical reduced scalar-field element in `params.modulus_id`.
    pub scalar: ScalarFieldElement,
}

/// Two-arm return type for `IHashToScalarCapability::hash_bytes_to_scalar`.
pub type HashBytesToScalarReturn = Result<HashBytesToScalarSuccessReturn, ScalarHashError>;

/// Fixed modulus and domain-tag parameters slot for `IHashToScalarCapability::hash_frame_to_scalar`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashFrameToScalarParams {
    /// Target scalar-field modulus into which the domain-framed structured payload is reduced.
    pub modulus_id: ScalarFieldModulusId,
    /// Validated domain-separation tag partitioning this structured-frame hash invocation.
    pub domain_tag: ScalarHashDomainTag,
}

/// Borrowed schema and structured-frame payload slot for `IHashToScalarCapability::hash_frame_to_scalar`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HashFrameToScalarPayload<'a> {
    /// Validated schema governing canonical serialization of `frame`.
    pub schema: &'a FieldFrameSchema,
    /// Validated structured `FieldFrame` to serialize, domain-frame, and map into `params.modulus_id`.
    pub frame: &'a FieldFrame,
}

/// Success return value of `IHashToScalarCapability::hash_frame_to_scalar`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HashFrameToScalarSuccessReturn {
    /// Canonical reduced scalar-field element in `params.modulus_id`.
    pub scalar: ScalarFieldElement,
}

/// Two-arm return type for `IHashToScalarCapability::hash_frame_to_scalar`.
pub type HashFrameToScalarReturn = Result<HashFrameToScalarSuccessReturn, ScalarHashError>;

/// Thread-safe algebraic-capability trait mapping domain-tagged byte slices and structured `FieldFrame` values into
/// a `params`-selected prime scalar field.
///
/// # Examples
///
/// ```
/// // Covers: CR-08, CR-10, BRANCH-ENCODE-RAW-BYTES-SUCCESS, BRANCH-ENCODE-STRUCTURED-FRAME-SUCCESS
/// // Contract: encode_domain_tagged_payload partitions raw byte slices (mode 0x00) from structured FieldFrame payloads (mode 0x01) under the same ScalarHashDomainTag.
/// // Arrange: EncodeDomainTaggedPayloadDeps, EncodeDomainTaggedPayloadParams for domain tag "ct/v1", StructuredFrameDomainPayload over 2-field schema [Bool, Uint16] with frame [Bool(true), Uint16(0x1234)], and RawBytesDomainPayload over [0x00, 0x02, 0x01, 0x01, 0x03, 0x12, 0x34] identical to that inner frame encoding.
/// // Act: frame both payloads with encode_domain_tagged_payload under "ct/v1".
/// // Assert: raw_framed.framed_bytes[3] equals DOMAIN_PAYLOAD_MODE_RAW_BYTES (0x00), structured_framed.framed_bytes[3] equals DOMAIN_PAYLOAD_MODE_STRUCTURED_FRAME (0x01), and raw_framed.framed_bytes does not equal structured_framed.framed_bytes.
/// use canonical_codec::field_frame::{
///     FieldDescriptor, FieldFrame, FieldFrameConstructorParams, FieldFrameSchema,
///     FieldFrameSchemaConstructorParams, FieldValue,
/// };
/// use hash_to_scalar_capability::scalar_hash_trait::{
///     DOMAIN_PAYLOAD_MODE_RAW_BYTES, DOMAIN_PAYLOAD_MODE_STRUCTURED_FRAME,
///     EncodeDomainTaggedPayload, EncodeDomainTaggedPayloadDeps, EncodeDomainTaggedPayloadParams,
///     RawBytesDomainPayload, ScalarHashDomainTag, ScalarHashDomainTagConstructorParams,
///     ScalarHashError, StructuredFrameDomainPayload, encode_domain_tagged_payload,
/// };
///
/// // Arrange
/// let domain_tag = ScalarHashDomainTag::try_new(ScalarHashDomainTagConstructorParams {
///     tag: String::from("ct/v1"),
/// })?;
/// let schema = FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
///     descriptors: vec![FieldDescriptor::Bool, FieldDescriptor::Uint16],
///     max_encoded_bytes: 64,
/// })?;
/// let frame = FieldFrame::try_new(FieldFrameConstructorParams {
///     fields: vec![FieldValue::Bool(true), FieldValue::Uint16(0x1234)],
/// })?;
/// let deps = EncodeDomainTaggedPayloadDeps;
/// let raw_params = EncodeDomainTaggedPayloadParams {
///     domain_tag: domain_tag.clone(),
/// };
/// let structured_params = EncodeDomainTaggedPayloadParams { domain_tag };
/// let raw_bytes: [u8; 7] = [0x00, 0x02, 0x01, 0x01, 0x03, 0x12, 0x34];
/// let raw_payload =
///     EncodeDomainTaggedPayload::RawBytes(RawBytesDomainPayload { bytes: &raw_bytes });
/// let structured_payload =
///     EncodeDomainTaggedPayload::StructuredFrame(StructuredFrameDomainPayload {
///         schema: &schema,
///         frame: &frame,
///     });
///
/// // Act
/// let raw_framed = encode_domain_tagged_payload(&deps, raw_params, raw_payload)?;
/// let structured_framed =
///     encode_domain_tagged_payload(&deps, structured_params, structured_payload)?;
///
/// // Assert
/// assert_eq!(raw_framed.framed_bytes[3], DOMAIN_PAYLOAD_MODE_RAW_BYTES);
/// assert_eq!(structured_framed.framed_bytes[3], DOMAIN_PAYLOAD_MODE_STRUCTURED_FRAME);
/// assert_ne!(raw_framed.framed_bytes, structured_framed.framed_bytes);
/// # Ok::<(), ScalarHashError>(())
/// ```
pub trait IHashToScalarCapability: Send + Sync {
    /// Returns the closed `HashToScalarAlgorithmId` identifying this capability instantiation.
    fn algorithm_id(
        &self,
        params: AlgorithmIdParams,
        payload: AlgorithmIdPayload,
    ) -> HashToScalarAlgorithmId;

    /// Frames `payload.bytes` under `DOMAIN_PAYLOAD_MODE_RAW_BYTES` and `params.domain_tag` and maps it into
    /// `params.modulus_id`.
    fn hash_bytes_to_scalar(
        &self,
        params: HashBytesToScalarParams,
        payload: HashBytesToScalarPayload<'_>,
    ) -> HashBytesToScalarReturn;

    /// Serializes `payload.frame` against `payload.schema`, frames it under `DOMAIN_PAYLOAD_MODE_STRUCTURED_FRAME`
    /// and `params.domain_tag`, and maps it into `params.modulus_id`.
    fn hash_frame_to_scalar(
        &self,
        params: HashFrameToScalarParams,
        payload: HashFrameToScalarPayload<'_>,
    ) -> HashFrameToScalarReturn;
}

/// Uniquely owned thread-safe structural error for modulus/algorithm admission, domain-tag validation, scalar
/// canonicality, domain-envelope framing, and hash-to-scalar operations.
///
/// Captures only structural indices, byte counts, wire tags, closed identifiers, and callee `CanonicalCodecError`
/// values, carrying zero raw payload or scalar bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScalarHashError {
    /// Boundary text matched no closed spelling in `ScalarFieldModulusId::ALL`.
    UnknownModulusName {
        /// Unrecognized boundary text supplied to `ScalarFieldModulusId::try_from_name`.
        unrecognized_name: String,
    },
    /// Boundary text matched no closed spelling in `HashToScalarAlgorithmId::ALL`.
    UnknownAlgorithmName {
        /// Unrecognized boundary text supplied to `HashToScalarAlgorithmId::try_from_name`.
        unrecognized_name: String,
    },
    /// Boundary `uint8` wire code matched no `wire_code()` in `HashToScalarAlgorithmId::ALL`.
    UnknownAlgorithmWireCode {
        /// Unrecognized `uint8` wire tag supplied to `HashToScalarAlgorithmId::try_from_wire_code`.
        wire_code: u8,
    },
    /// Candidate domain-tag byte length fell outside `1..=MAX_SCALAR_HASH_DOMAIN_TAG_BYTES`.
    DomainTagLengthOutOfBounds {
        /// Minimum permitted domain-tag byte length (`1`).
        min_bytes: usize,
        /// Maximum permitted domain-tag byte length (`MAX_SCALAR_HASH_DOMAIN_TAG_BYTES`).
        max_bytes: usize,
        /// Actual byte length supplied.
        actual_bytes: usize,
    },
    /// Lowest-index byte in a length-valid candidate domain tag fell outside visible printable ASCII `0x21..=0x7E`.
    DomainTagInvalidAsciiByte {
        /// Lowest zero-based byte index carrying an invalid ASCII or non-ASCII byte.
        index: usize,
        /// Offending byte value observed at `index`.
        invalid_byte: u8,
    },
    /// Candidate `32`-byte big-endian scalar value was greater than or equal to `modulus_id.modulus_be_bytes()`.
    ScalarBytesNotReduced {
        /// Target scalar-field modulus whose `[0, r)` canonical range was violated.
        modulus_id: ScalarFieldModulusId,
    },
    /// Raw byte slice or serialized inner `FieldFrame` exceeded `MAX_SCALAR_HASH_PAYLOAD_BYTES`.
    PayloadBytesExceedMax {
        /// Inclusive byte-length ceiling (`MAX_SCALAR_HASH_PAYLOAD_BYTES`).
        max_bytes: usize,
        /// Actual raw or serialized inner frame byte length observed.
        actual_bytes: usize,
    },
    /// Inner or outer canonical frame validation or encoding failed in `canonical_codec::field_frame`.
    CanonicalCodec(CanonicalCodecError),
}
