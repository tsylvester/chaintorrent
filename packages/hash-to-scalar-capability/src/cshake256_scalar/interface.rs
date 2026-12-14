//! Public sponge-width and `NIST SP 800-185` `cSHAKE256` customization constants, constructor parameters, and
//! stateless `CShake256ScalarHasher` capability struct.

/// Fixed `64`-byte (`512`-bit) `cSHAKE256` wide-digest output length squeezed ahead of `U512` modular reduction (`64`).
///
/// Squeezing `512` bits ahead of prime-order modular reduction provides `256`-bit classical collision resistance and
/// `256`-bit post-quantum Grover preimage margin while bounding modular-reduction statistical bias modulo `254`-bit
/// `BN254_SCALAR_MODULUS_BE` or `255`-bit `BLS12_381_SCALAR_MODULUS_BE` strictly below `2^{-257}` without
/// variable-time rejection sampling.
pub const CSHAKE256_WIDE_DIGEST_BYTE_LENGTH: usize = 64;

/// Empty `NIST SP 800-185` function-name `N` slice (`b""`), because `NIST SP 800-185` reserves non-empty `N` strings
/// exclusively for NIST-defined primitives.
pub const CSHAKE256_FUNCTION_NAME: &[u8] = b"";

/// Non-empty `NIST SP 800-185` customization `S` slice (`b"CT-HASH-TO-SCALAR-V1"`) isolating `cSHAKE256-512`
/// scalar-field mapping at the `136`-byte sponge `bytepad` block (`0x04` `cSHAKE` domain padding) from uncustomized
/// `FIPS 202` `SHAKE256` (`0x1F` padding), `Keccak-256` (`0x01` padding), `CT-MERKLE-512-4K-V1` tree commitments,
/// `KMAC256` derivations, `bytes64` key commitments, and `E84` QROM Fiat-Shamir chains.
pub const CSHAKE256_SCALAR_CUSTOMIZATION: &[u8] = b"CT-HASH-TO-SCALAR-V1";

/// Typed constructor parameters for `CShake256ScalarHasher::new`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CShake256ScalarHasherConstructorParams;

/// Stateless deterministic `NIST SP 800-185` `cSHAKE256-512` and constant-time `U512` wide modular-reduction
/// implementation of [`crate::scalar_hash_trait::IHashToScalarCapability`].
///
/// # Examples
///
/// ```
/// // Covers: CR-08, CR-10, CR-11, S32, E93, BRANCH-HASHER-NEW, BRANCH-ALGORITHM-ID, BRANCH-HASH-BYTES-SUCCESS, BRANCH-HASH-FRAME-SUCCESS
/// // Contract: CShake256ScalarHasher constructs deterministically, reports HashToScalarAlgorithmId::CShake256Wide, and maps domain-tagged raw byte slices and structured FieldFrame payloads into canonical reduced scalars with mode isolation.
/// // Arrange: CShake256ScalarHasherConstructorParams, validated domain tag "ct/v1", raw bytes [0xAA, 0xBB], 2-field schema [Bool, Uint16] with frame [Bool(true), Uint16(0x1234)], and raw bytes [0x00, 0x02, 0x01, 0x01, 0x03, 0x12, 0x34] matching the inner serialized frame.
/// // Act: construct CShake256ScalarHasher::new, query algorithm_id, hash raw bytes into Bn254, and hash both the structured frame and its raw serialized bytes into Bls12381.
/// // Assert: algorithm_id equals CShake256Wide, raw_bn254 matches the exact frozen 32-byte U512-reduced Bn254 literal below BN254_SCALAR_MODULUS_BE, frame_bls matches the exact frozen 32-byte U512-reduced Bls12381 literal below BLS12_381_SCALAR_MODULUS_BE, and frame_bls diverges from raw_serialized_bls.
/// use canonical_codec::field_frame::{
///     FieldDescriptor, FieldFrame, FieldFrameConstructorParams, FieldFrameSchema,
///     FieldFrameSchemaConstructorParams, FieldValue,
/// };
/// use hash_to_scalar_capability::cshake256_scalar::{
///     CShake256ScalarHasher, CShake256ScalarHasherConstructorParams,
/// };
/// use hash_to_scalar_capability::scalar_hash_trait::{
///     AlgorithmIdParams, AlgorithmIdPayload, BLS12_381_SCALAR_MODULUS_BE,
///     BN254_SCALAR_MODULUS_BE, HashBytesToScalarParams, HashBytesToScalarPayload,
///     HashFrameToScalarParams, HashFrameToScalarPayload, HashToScalarAlgorithmId,
///     IHashToScalarCapability, ScalarFieldModulusId, ScalarHashDomainTag,
///     ScalarHashDomainTagConstructorParams, ScalarHashError,
/// };
///
/// // Arrange
/// let params = CShake256ScalarHasherConstructorParams;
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
/// let raw_serialized_inner: [u8; 7] = [0x00, 0x02, 0x01, 0x01, 0x03, 0x12, 0x34];
/// let expected_raw_bn254: [u8; 32] = [
///     0x18, 0x6E, 0x93, 0x75, 0x2C, 0x46, 0x3D, 0x73, 0x10, 0x32, 0x4D, 0x08, 0x9A, 0xCB, 0x14,
///     0x0A, 0xF2, 0x0F, 0x5B, 0x4F, 0xA0, 0xF6, 0x79, 0x36, 0xE2, 0x76, 0x02, 0x6E, 0xA8, 0x1D,
///     0x43, 0xC9,
/// ];
/// let expected_frame_bls: [u8; 32] = [
///     0x65, 0x68, 0x6C, 0xCC, 0x67, 0xA3, 0x95, 0xE2, 0x6F, 0xB4, 0x3F, 0x1B, 0x72, 0xA2, 0xA6,
///     0xE1, 0x3F, 0xF5, 0x20, 0xAB, 0x60, 0xD4, 0xDA, 0x17, 0xCD, 0x57, 0x94, 0x74, 0x7F, 0xB3,
///     0x10, 0xF9,
/// ];
///
/// // Act
/// let hasher = CShake256ScalarHasher::new(params);
/// let alg = hasher.algorithm_id(AlgorithmIdParams, AlgorithmIdPayload);
/// let raw_bn254 = hasher.hash_bytes_to_scalar(
///     HashBytesToScalarParams {
///         modulus_id: ScalarFieldModulusId::Bn254,
///         domain_tag: domain_tag.clone(),
///     },
///     HashBytesToScalarPayload { bytes: &[0xAA, 0xBB] },
/// )?;
/// let frame_bls = hasher.hash_frame_to_scalar(
///     HashFrameToScalarParams {
///         modulus_id: ScalarFieldModulusId::Bls12381,
///         domain_tag: domain_tag.clone(),
///     },
///     HashFrameToScalarPayload {
///         schema: &schema,
///         frame: &frame,
///     },
/// )?;
/// let raw_serialized_bls = hasher.hash_bytes_to_scalar(
///     HashBytesToScalarParams {
///         modulus_id: ScalarFieldModulusId::Bls12381,
///         domain_tag,
///     },
///     HashBytesToScalarPayload {
///         bytes: &raw_serialized_inner,
///     },
/// )?;
///
/// // Assert
/// assert_eq!(alg, HashToScalarAlgorithmId::CShake256Wide);
/// assert_eq!(raw_bn254.scalar.modulus_id(), ScalarFieldModulusId::Bn254);
/// assert_eq!(raw_bn254.scalar.as_be_bytes(), &expected_raw_bn254);
/// assert!(raw_bn254.scalar.as_be_bytes() < &BN254_SCALAR_MODULUS_BE);
/// assert_eq!(frame_bls.scalar.modulus_id(), ScalarFieldModulusId::Bls12381);
/// assert_eq!(frame_bls.scalar.as_be_bytes(), &expected_frame_bls);
/// assert!(frame_bls.scalar.as_be_bytes() < &BLS12_381_SCALAR_MODULUS_BE);
/// assert_ne!(frame_bls.scalar, raw_serialized_bls.scalar);
/// # Ok::<(), ScalarHashError>(())
/// ```
///
/// ```
/// // Covers: CR-08, CR-10, BRANCH-HASH-BYTES-EXCEED-MAX, BRANCH-HASH-FRAME-SCHEMA-REFUSAL
/// // Contract: CShake256ScalarHasher refuses oversized raw byte payloads exceeding MAX_SCALAR_HASH_PAYLOAD_BYTES and propagates inner FieldFrame schema refusals unchanged.
/// // Arrange: CShake256ScalarHasher, validated domain tag "ct/v1", 1_048_577-byte oversized raw slice, 2-field schema [Bool, Uint64], and 1-field non-conforming frame [Bool(true)].
/// // Act: call hash_bytes_to_scalar on the oversized slice and hash_frame_to_scalar on the mismatched frame.
/// // Assert: bytes_refusal equals Err(ScalarHashError::PayloadBytesExceedMax { max_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES, actual_bytes: 1_048_577 }) and frame_refusal equals Err(ScalarHashError::CanonicalCodec(CanonicalCodecError::FieldCountMismatch { expected_fields: 2, actual_fields: 1 })).
/// use canonical_codec::field_frame::{
///     CanonicalCodecError, FieldDescriptor, FieldFrame, FieldFrameConstructorParams,
///     FieldFrameSchema, FieldFrameSchemaConstructorParams, FieldValue,
/// };
/// use hash_to_scalar_capability::cshake256_scalar::{
///     CShake256ScalarHasher, CShake256ScalarHasherConstructorParams,
/// };
/// use hash_to_scalar_capability::scalar_hash_trait::{
///     HashBytesToScalarParams, HashBytesToScalarPayload, HashFrameToScalarParams,
///     HashFrameToScalarPayload, IHashToScalarCapability, MAX_SCALAR_HASH_PAYLOAD_BYTES,
///     ScalarFieldModulusId, ScalarHashDomainTag, ScalarHashDomainTagConstructorParams,
///     ScalarHashError,
/// };
///
/// // Arrange
/// let hasher = CShake256ScalarHasher::new(CShake256ScalarHasherConstructorParams);
/// let domain_tag = ScalarHashDomainTag::try_new(ScalarHashDomainTagConstructorParams {
///     tag: String::from("ct/v1"),
/// })?;
/// let oversized = vec![0x5A_u8; MAX_SCALAR_HASH_PAYLOAD_BYTES + 1];
/// let schema = FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
///     descriptors: vec![FieldDescriptor::Bool, FieldDescriptor::Uint64],
///     max_encoded_bytes: 64,
/// })?;
/// let bad_frame = FieldFrame::try_new(FieldFrameConstructorParams {
///     fields: vec![FieldValue::Bool(true)],
/// })?;
///
/// // Act
/// let bytes_refusal = hasher.hash_bytes_to_scalar(
///     HashBytesToScalarParams {
///         modulus_id: ScalarFieldModulusId::Bn254,
///         domain_tag: domain_tag.clone(),
///     },
///     HashBytesToScalarPayload { bytes: &oversized },
/// );
/// let frame_refusal = hasher.hash_frame_to_scalar(
///     HashFrameToScalarParams {
///         modulus_id: ScalarFieldModulusId::Bn254,
///         domain_tag,
///     },
///     HashFrameToScalarPayload {
///         schema: &schema,
///         frame: &bad_frame,
///     },
/// );
///
/// // Assert
/// assert_eq!(
///     bytes_refusal,
///     Err(ScalarHashError::PayloadBytesExceedMax {
///         max_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES,
///         actual_bytes: 1_048_577,
///     })
/// );
/// assert_eq!(
///     frame_refusal,
///     Err(ScalarHashError::CanonicalCodec(
///         CanonicalCodecError::FieldCountMismatch {
///             expected_fields: 2,
///             actual_fields: 1,
///         }
///     ))
/// );
/// # Ok::<(), ScalarHashError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CShake256ScalarHasher {
    /// Private unit field enforcing construction via `CShake256ScalarHasher::new`.
    pub(super) _private: (),
}
