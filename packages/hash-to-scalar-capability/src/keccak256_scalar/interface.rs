//! Public constructor-parameters struct and stateless `Keccak-256` scalar-field mapping capability type.

/// Typed constructor parameters for [`Keccak256ScalarHasher::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Keccak256ScalarHasherConstructorParams;

/// Stateless deterministic `Keccak-256` (`0x01`-padded) and constant-time `U256` modular-reduction implementation of
/// [`crate::scalar_hash_trait::IHashToScalarCapability`].
///
/// # Examples
///
/// ```
/// // Covers: CR-08, CR-10, CR-11, E93, BRANCH-HASHER-NEW, BRANCH-ALGORITHM-ID, BRANCH-HASH-BYTES-SUCCESS
/// // Contract: Keccak256ScalarHasher::new constructs a stateless Keccak-256 scalar hasher reporting HashToScalarAlgorithmId::Keccak256 and reducing domain-tagged raw byte slices modulo the params-selected prime order.
/// // Arrange: Keccak256ScalarHasherConstructorParams, AlgorithmIdParams, AlgorithmIdPayload, validated domain tag "ct/v1", raw payload [0xAA, 0xBB], HashBytesToScalarParams for ScalarFieldModulusId::Bn254, and independent frozen reduced BN254 Keccak-256 scalar bytes.
/// // Act: construct Keccak256ScalarHasher via Keccak256ScalarHasher::new, query algorithm_id, and invoke hash_bytes_to_scalar.
/// // Assert: algorithm equals HashToScalarAlgorithmId::Keccak256, outcome.scalar.modulus_id() equals ScalarFieldModulusId::Bn254, outcome.scalar.as_be_bytes() equals &expected_bn254_be, and *outcome.scalar.as_be_bytes() is strictly less than BN254_SCALAR_MODULUS_BE.
/// use hash_to_scalar_capability::keccak256_scalar::{
///     Keccak256ScalarHasher, Keccak256ScalarHasherConstructorParams,
/// };
/// use hash_to_scalar_capability::scalar_hash_trait::{
///     AlgorithmIdParams, AlgorithmIdPayload, BN254_SCALAR_MODULUS_BE, HashBytesToScalarParams,
///     HashBytesToScalarPayload, HashToScalarAlgorithmId, IHashToScalarCapability,
///     SCALAR_FIELD_BYTE_LENGTH, ScalarFieldModulusId, ScalarHashDomainTag,
///     ScalarHashDomainTagConstructorParams, ScalarHashError,
/// };
///
/// // Arrange
/// let constructor_params = Keccak256ScalarHasherConstructorParams;
/// let algorithm_params = AlgorithmIdParams;
/// let algorithm_payload = AlgorithmIdPayload;
/// let domain_tag = ScalarHashDomainTag::try_new(ScalarHashDomainTagConstructorParams {
///     tag: String::from("ct/v1"),
/// })?;
/// let raw_bytes: [u8; 2] = [0xAA, 0xBB];
/// let hash_params = HashBytesToScalarParams {
///     modulus_id: ScalarFieldModulusId::Bn254,
///     domain_tag,
/// };
/// let hash_payload = HashBytesToScalarPayload { bytes: &raw_bytes };
/// let expected_bn254_be: [u8; SCALAR_FIELD_BYTE_LENGTH] = [
///     0x19, 0xB8, 0x7B, 0x79, 0xFE, 0xD8, 0xCE, 0x01, 0x1B, 0xA1, 0x97, 0xB2, 0xAE, 0x2F, 0x32,
///     0xC1, 0xE1, 0x1A, 0xF2, 0x3C, 0x17, 0xB1, 0xC0, 0x40, 0x9E, 0x2F, 0xCF, 0x5A, 0x72, 0x4E,
///     0xB5, 0xCA,
/// ];
///
/// // Act
/// let hasher = Keccak256ScalarHasher::new(constructor_params);
/// let algorithm = hasher.algorithm_id(algorithm_params, algorithm_payload);
/// let outcome = hasher.hash_bytes_to_scalar(hash_params, hash_payload)?;
///
/// // Assert
/// assert_eq!(algorithm, HashToScalarAlgorithmId::Keccak256);
/// assert_eq!(outcome.scalar.modulus_id(), ScalarFieldModulusId::Bn254);
/// assert_eq!(outcome.scalar.as_be_bytes(), &expected_bn254_be);
/// assert!(*outcome.scalar.as_be_bytes() < BN254_SCALAR_MODULUS_BE);
/// # Ok::<(), ScalarHashError>(())
/// ```
///
/// ```
/// // Covers: CR-08, CR-10, CR-11, E93, BRANCH-HASH-FRAME-SUCCESS
/// // Contract: Keccak256ScalarHasher::hash_frame_to_scalar validates and frames a structured FieldFrame under mode 0x01 and reduces its Keccak-256 digest modulo the requested prime order without colliding with raw bytes equal to the serialized inner frame.
/// // Arrange: Keccak256ScalarHasher, validated domain tag "ct/v1", 2-field FieldFrameSchema [Bool, Uint16] (max_encoded_bytes 64), FieldFrame [Bool(true), Uint16(0x1234)], raw inner bytes [0x00, 0x02, 0x01, 0x01, 0x03, 0x12, 0x34], and independent frozen reduced BLS12-381 Keccak-256 scalar bytes.
/// // Act: invoke hash_frame_to_scalar on the structured frame and hash_bytes_to_scalar on the identical serialized inner byte slice under ScalarFieldModulusId::Bls12381.
/// // Assert: frame_outcome.scalar.modulus_id() equals ScalarFieldModulusId::Bls12381, frame_outcome.scalar.as_be_bytes() equals &expected_bls_be, *frame_outcome.scalar.as_be_bytes() is strictly less than BLS12_381_SCALAR_MODULUS_BE, and frame_outcome.scalar does not equal raw_outcome.scalar.
/// use canonical_codec::field_frame::{
///     FieldDescriptor, FieldFrame, FieldFrameConstructorParams, FieldFrameSchema,
///     FieldFrameSchemaConstructorParams, FieldValue,
/// };
/// use hash_to_scalar_capability::keccak256_scalar::{
///     Keccak256ScalarHasher, Keccak256ScalarHasherConstructorParams,
/// };
/// use hash_to_scalar_capability::scalar_hash_trait::{
///     BLS12_381_SCALAR_MODULUS_BE, HashBytesToScalarParams, HashBytesToScalarPayload,
///     HashFrameToScalarParams, HashFrameToScalarPayload, IHashToScalarCapability,
///     SCALAR_FIELD_BYTE_LENGTH, ScalarFieldModulusId, ScalarHashDomainTag,
///     ScalarHashDomainTagConstructorParams, ScalarHashError,
/// };
///
/// // Arrange
/// let hasher = Keccak256ScalarHasher::new(Keccak256ScalarHasherConstructorParams);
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
/// let frame_params = HashFrameToScalarParams {
///     modulus_id: ScalarFieldModulusId::Bls12381,
///     domain_tag: domain_tag.clone(),
/// };
/// let frame_payload = HashFrameToScalarPayload {
///     schema: &schema,
///     frame: &frame,
/// };
/// let raw_inner_bytes: [u8; 7] = [0x00, 0x02, 0x01, 0x01, 0x03, 0x12, 0x34];
/// let raw_params = HashBytesToScalarParams {
///     modulus_id: ScalarFieldModulusId::Bls12381,
///     domain_tag,
/// };
/// let raw_payload = HashBytesToScalarPayload {
///     bytes: &raw_inner_bytes,
/// };
/// let expected_bls_be: [u8; SCALAR_FIELD_BYTE_LENGTH] = [
///     0x18, 0xBA, 0x41, 0x21, 0xE4, 0xA5, 0xF4, 0xD0, 0xDB, 0xC2, 0x6C, 0xAC, 0xD5, 0x7D, 0xE5,
///     0x31, 0x18, 0x2A, 0xBC, 0x3F, 0xED, 0x14, 0xAF, 0xCB, 0x89, 0x6B, 0x01, 0x8F, 0xE2, 0xA9,
///     0xF2, 0xDC,
/// ];
///
/// // Act
/// let frame_outcome = hasher.hash_frame_to_scalar(frame_params, frame_payload)?;
/// let raw_outcome = hasher.hash_bytes_to_scalar(raw_params, raw_payload)?;
///
/// // Assert
/// assert_eq!(frame_outcome.scalar.modulus_id(), ScalarFieldModulusId::Bls12381);
/// assert_eq!(frame_outcome.scalar.as_be_bytes(), &expected_bls_be);
/// assert!(*frame_outcome.scalar.as_be_bytes() < BLS12_381_SCALAR_MODULUS_BE);
/// assert_ne!(frame_outcome.scalar, raw_outcome.scalar);
/// # Ok::<(), ScalarHashError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Keccak256ScalarHasher {
    /// Private unit field enforcing construction exclusively via `Keccak256ScalarHasher::new`.
    pub(super) _private: (),
}
