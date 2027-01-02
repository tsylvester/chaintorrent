//! Public constants, `Digest64`, closed `KeyCommitmentSchemeId`, `KeyCommitment64`, incremental
//! sponge/hash states, and `CryptoPrimitivesError` surface for [`super`].

use ct_boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapperError};
use ct_canonical_frame::field_frame::ByteLengthBounds;

/// Fixed byte length of a `512`-bit digest or key commitment (`64`).
pub const BYTES64_DIGEST_BYTES: usize = 64;

/// Standard empty `NIST SP 800-185` `cSHAKE256` function-name `N` (`b""`).
pub const CSHAKE_EMPTY_FUNCTION_NAME: &[u8] = b"";

/// Maximum admitted byte length of `NIST SP 800-185` `cSHAKE256` function-name `N` (`256`).
pub const MAX_CSHAKE_FUNCTION_NAME_BYTES: usize = 256;

/// Maximum admitted byte length of `cSHAKE256` or `KMAC256` customization string `S` (`256`).
pub const MAX_CUSTOMIZATION_BYTES: usize = 256;

/// Minimum admitted extendable-output (`XOF`) byte length (`1`).
pub const MIN_XOF_OUTPUT_BYTES: usize = 1;

/// Maximum admitted extendable-output (`XOF`) byte length per call (`262_144`, `256 KiB`).
pub const MAX_XOF_OUTPUT_BYTES: usize = 262_144;

/// Minimum admitted `NIST SP 800-185` `KMAC256` key byte length (`16`, `128` bits).
pub const MIN_KMAC_KEY_BYTES: usize = 16;

/// Maximum admitted `NIST SP 800-185` `KMAC256` key byte length (`1_024`, `1 KiB`).
pub const MAX_KMAC_KEY_BYTES: usize = 1_024;

/// Minimum admitted `NIST SP 800-185` `KMAC256` variable-length output width in bytes (`16`).
pub const MIN_KMAC_OUTPUT_BYTES: usize = 16;

/// Maximum admitted `NIST SP 800-185` `KMAC256` output width in bytes (`262_144`, `256 KiB`).
pub const MAX_KMAC_OUTPUT_BYTES: usize = 262_144;

/// Fixed `16`-byte ASCII domain tag (`b"CT-KEY-COMMIT-V1"`) for `S42` public-key commitments.
pub const KEY_COMMITMENT_DOMAIN_TAG: &[u8] = b"CT-KEY-COMMIT-V1";

/// Big-endian `u16` scheme wire-code width in `CT-KEY-COMMIT-V1` commitment preimages (`2`).
pub const KEY_COMMITMENT_PREIMAGE_SCHEME_BYTES: usize = 2;

/// Big-endian `u32` public-key length prefix width in `CT-KEY-COMMIT-V1` commitment preimages (`4`).
pub const KEY_COMMITMENT_PREIMAGE_LENGTH_BYTES: usize = 4;

/// Exact `FIPS 204` `ML-DSA-87` public-key byte length (`2_592`).
pub const ML_DSA_87_PUBLIC_KEY_BYTES: usize = 2_592;

/// Exact `FIPS 204` `ML-DSA-65` public-key byte length (`1_952`).
pub const ML_DSA_65_PUBLIC_KEY_BYTES: usize = 1_952;

/// Exact `RFC 10073` `ML-DSA-87 + ECDSA-P384-SHA512` composite public-key byte length (`2_689`).
pub const COMPOSITE_MLDSA87_P384_PUBLIC_KEY_BYTES: usize = 2_689;

/// Exact `RFC 10073` `ML-DSA-65 + ECDSA-P384-SHA512` composite public-key byte length (`2_049`).
pub const COMPOSITE_MLDSA65_P384_PUBLIC_KEY_BYTES: usize = 2_049;

/// Exact `RFC 8032` `Ed25519` public-key byte length (`32`).
pub const ED25519_PUBLIC_KEY_BYTES: usize = 32;

/// Exact `SEC1` compressed `secp256k1` public-key byte length (`33`).
pub const SECP256K1_COMPRESSED_PUBLIC_KEY_BYTES: usize = 33;

/// Exact raw `X || Y` coordinate `secp256k1` public-key byte length (`64`).
pub const SECP256K1_RAW_PUBLIC_KEY_BYTES: usize = 64;

/// Exact `SEC1` uncompressed `secp256k1` public-key byte length (`65`).
pub const SECP256K1_UNCOMPRESSED_PUBLIC_KEY_BYTES: usize = 65;

/// Exact `SEC1` compressed `ECDSA-P256` public-key byte length (`33`).
pub const ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES: usize = 33;

/// Exact `SEC1` uncompressed `ECDSA-P256` public-key byte length (`65`).
pub const ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_BYTES: usize = 65;

/// Exact `SEC1` compressed `ECDSA-P384` public-key byte length (`49`).
pub const ECDSA_P384_COMPRESSED_PUBLIC_KEY_BYTES: usize = 49;

/// Exact `SEC1` uncompressed `ECDSA-P384` public-key byte length (`97`).
pub const ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES: usize = 97;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PreimageDimensions {
    pub(super) pk_len_u32: u32,
    pub(super) capacity: usize,
}

pub(super) type InternalPreimageDimensionsReturn =
    Result<PreimageDimensions, CryptoPrimitivesError>;

/// Fixed `64`-byte (`512`-bit) digest value object comparing in constant time via
/// `subtle::ConstantTimeEq`.
///
/// # Examples
///
/// ```
/// // Covers: CR-11, BRANCH-DIGEST64-CONSTANT-TIME-EQUALITY, BRANCH-SHA512-AND-SHAKE256-DIGEST-SUCCESS
/// // Contract: Digest64 computes deterministic 64-byte SHA-512 and SHAKE256 digests and compares bytes in constant time.
/// // Arrange: empty input payloads for Digest64::sha512 and Digest64::shake256.
/// // Act: compute both 64-byte digests and test constant-time equality and all-zero detection.
/// // Assert: neither digest is all-zero, identical computations compare equal, and SHA-512 differs from SHAKE256.
/// use ct_crypto_merkle::primitives::{
///     BYTES64_DIGEST_BYTES, Digest64, Sha512DigestPayload, Shake256DigestPayload,
/// };
///
/// // Arrange
/// let sha_payload = Sha512DigestPayload { input_bytes: b"" };
/// let shake_payload = Shake256DigestPayload { input_bytes: b"" };
///
/// // Act
/// let sha_first = Digest64::sha512(sha_payload);
/// let sha_second = Digest64::sha512(sha_payload);
/// let shake_digest = Digest64::shake256(shake_payload);
///
/// // Assert
/// assert_eq!(sha_first.as_bytes().len(), BYTES64_DIGEST_BYTES);
/// assert!(!sha_first.is_all_zero());
/// assert!(!shake_digest.is_all_zero());
/// assert_eq!(sha_first, sha_second);
/// assert_ne!(sha_first, shake_digest);
/// assert!(sha_first.ct_eq_slice(sha_second.as_bytes()));
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialOrd, Ord)]
pub struct Digest64 {
    pub(super) bytes: [u8; BYTES64_DIGEST_BYTES],
}

/// Closed signature-scheme identifier governing `CT-KEY-COMMIT-V1` `bytes64` public-key
/// commitments (`S42`).
///
/// # Examples
///
/// ```
/// // Covers: S42, BRANCH-CLOSED-SET-SPELLING-CODE-AND-ORDER, BRANCH-SCHEME-ADMIT-KNOWN-NAME-AND-WIRE-CODE
/// // Contract: KeyCommitmentSchemeId maps closed schemes to canonical spellings and nonzero u16 wire codes and round-trips boundary admissions.
/// // Arrange: KeyCommitmentSchemeId::MlDsa87 and KeyCommitmentSchemeId::Secp256k1.
/// // Act: inspect name, wire_code, has_pq_rotation_authority, try_from_name, and try_from_wire_code.
/// // Assert: MlDsa87 maps to ("ml_dsa_87", 0x0001, true), Secp256k1 maps to ("secp256k1", 0x0006, false), and both round-trip.
/// use ct_crypto_merkle::primitives::{CryptoPrimitivesError, KeyCommitmentSchemeId};
///
/// // Arrange
/// let mldsa87 = KeyCommitmentSchemeId::MlDsa87;
/// let secp = KeyCommitmentSchemeId::Secp256k1;
///
/// // Act
/// let by_name = KeyCommitmentSchemeId::try_from_name(mldsa87.name())?;
/// let by_code = KeyCommitmentSchemeId::try_from_wire_code(secp.wire_code())?;
///
/// // Assert
/// assert_eq!(mldsa87.wire_code(), 0x0001);
/// assert!(mldsa87.has_pq_rotation_authority());
/// assert_eq!(secp.wire_code(), 0x0006);
/// assert!(!secp.has_pq_rotation_authority());
/// assert_eq!(by_name, KeyCommitmentSchemeId::MlDsa87);
/// assert_eq!(by_code, KeyCommitmentSchemeId::Secp256k1);
/// Ok::<(), CryptoPrimitivesError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyCommitmentSchemeId {
    /// Pure post-quantum `FIPS 204` Category 5 `ML-DSA-87` (`0x0001`, `2_592` B public key).
    MlDsa87,
    /// Pure post-quantum `FIPS 204` Category 3 `ML-DSA-65` (`0x0002`, `1_952` B public key).
    MlDsa65,
    /// `RFC 10073` `ML-DSA-87 + ECDSA-P384-SHA512` composite (`0x0003`, `2_689` B public key).
    CompositeMlDsa87EcdsaP384Sha512,
    /// `RFC 10073` `ML-DSA-65 + ECDSA-P384-SHA512` composite (`0x0004`, `2_049` B public key).
    CompositeMlDsa65EcdsaP384Sha512,
    /// Classical `RFC 8032` `Ed25519` (`0x0005`, `32` B public key).
    Ed25519,
    /// Classical `SEC1` / EVM `secp256k1` (`0x0006`, `33`, `64`, or `65` B public key).
    Secp256k1,
    /// Classical `SEC1` `ECDSA-P256` (`0x0007`, `33` or `65` B public key).
    EcdsaP256,
    /// Classical `SEC1` `ECDSA-P384` (`0x0008`, `49` or `97` B public key).
    EcdsaP384,
}

/// Two-arm boundary admission return type for [`KeyCommitmentSchemeId`].
pub type KeyCommitmentSchemeIdAdmissionReturn =
    Result<KeyCommitmentSchemeId, CryptoPrimitivesError>;

/// Two-arm return type for [`KeyCommitmentSchemeId::frame_commitment_preimage`].
pub type KeyCommitmentPreimageReturn = Result<Vec<u8>, CryptoPrimitivesError>;

/// Constructor parameters for [`KeyCommitment64::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyCommitment64ConstructorParams {
    /// Admitted signature-scheme identifier bound to the `64`-byte commitment.
    pub scheme_id: KeyCommitmentSchemeId,
    /// Candidate non-zero `64`-byte `CT-KEY-COMMIT-V1` commitment digest.
    pub bytes: [u8; BYTES64_DIGEST_BYTES],
}

/// Scheme-selection parameters for [`KeyCommitment64::derive`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeriveKeyCommitmentParams {
    /// Target signature scheme whose canonical public-key width and `u16be` wire code are bound.
    pub scheme_id: KeyCommitmentSchemeId,
}

/// Borrowed public-key payload for [`KeyCommitment64::derive`] and
/// [`KeyCommitment64::verify_public_key`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DeriveKeyCommitmentPayload<'a> {
    /// Raw canonical public-key bytes for the target scheme (zero secret material).
    pub public_key_bytes: &'a [u8],
}

/// Non-zero scheme-bound `64`-byte `CT-KEY-COMMIT-V1` (`cSHAKE256-512`) public-key commitment
/// (`S42`).
///
/// # Examples
///
/// ```
/// // Covers: CR-11, S42, BRANCH-KEY-COMMITMENT-DERIVE-AND-VERIFY-SUCCESS
/// // Contract: KeyCommitment64::derive computes non-zero scheme-bound cSHAKE256-512 commitments over CT-KEY-COMMIT-V1 preimages and verifies matching public keys in constant time.
/// // Arrange: KeyCommitmentSchemeId::MlDsa87 and a 2,592-byte public key.
/// // Act: derive KeyCommitment64 and call verify_public_key on the matching public key.
/// // Assert: derived commitment is non-zero, carries MlDsa87, and verify_public_key succeeds.
/// use ct_crypto_merkle::primitives::{
///     CryptoPrimitivesError, DeriveKeyCommitmentParams, DeriveKeyCommitmentPayload,
///     KeyCommitment64, KeyCommitmentSchemeId, ML_DSA_87_PUBLIC_KEY_BYTES,
/// };
///
/// // Arrange
/// let pk = vec![0x42_u8; ML_DSA_87_PUBLIC_KEY_BYTES];
///
/// // Act
/// let commitment = KeyCommitment64::derive(
///     DeriveKeyCommitmentParams {
///         scheme_id: KeyCommitmentSchemeId::MlDsa87,
///     },
///     DeriveKeyCommitmentPayload {
///         public_key_bytes: &pk,
///     },
/// )?;
/// commitment.verify_public_key(DeriveKeyCommitmentPayload {
///     public_key_bytes: &pk,
/// })?;
///
/// // Assert
/// assert_eq!(commitment.scheme_id(), KeyCommitmentSchemeId::MlDsa87);
/// assert!(!commitment.to_digest64().is_all_zero());
/// Ok::<(), CryptoPrimitivesError>(())
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialOrd, Ord)]
pub struct KeyCommitment64 {
    pub(super) scheme_id: KeyCommitmentSchemeId,
    pub(super) bytes: [u8; BYTES64_DIGEST_BYTES],
}

/// Two-arm return type for [`KeyCommitment64::try_new`] and [`KeyCommitment64::derive`].
pub type KeyCommitment64Return = Result<KeyCommitment64, CryptoPrimitivesError>;

/// Two-arm verification outcome for [`KeyCommitment64::verify_public_key`].
pub type VerifyKeyCommitmentReturn = Result<(), CryptoPrimitivesError>;

/// Secret-free thread-safe error enumerating sponge, `KMAC256`, and `CT-KEY-COMMIT-V1` refusals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CryptoPrimitivesError {
    /// Underlying [`ct_boundary_wrappers::secret_wrapper::SecretWrapper`] output custody refusal.
    SecretWrapper(SecretWrapperError),
    /// Both `function_name` and `customization` were empty on domain-separated `cSHAKE256`.
    EmptyCshakeDomainSeparation,
    /// `cSHAKE256` `function_name` exceeded [`MAX_CSHAKE_FUNCTION_NAME_BYTES`].
    CshakeFunctionNameTooLong {
        /// Actual `function_name` byte length supplied.
        actual_bytes: usize,
        /// Maximum admitted `function_name` byte length.
        max_bytes: usize,
    },
    /// `cSHAKE256` or `KMAC256` `customization` exceeded [`MAX_CUSTOMIZATION_BYTES`].
    CustomizationTooLong {
        /// Actual `customization` byte length supplied.
        actual_bytes: usize,
        /// Maximum admitted `customization` byte length.
        max_bytes: usize,
    },
    /// Domain-separated `KMAC256` customization string was empty.
    EmptyKmacCustomization,
    /// `KMAC256` key byte length fell outside [`MIN_KMAC_KEY_BYTES`]..=[`MAX_KMAC_KEY_BYTES`].
    KmacKeyLengthOutOfRange {
        /// Minimum admitted key byte length.
        min_bytes: usize,
        /// Maximum admitted key byte length.
        max_bytes: usize,
        /// Actual key byte length supplied.
        actual_bytes: usize,
    },
    /// `SHAKE256` or `cSHAKE256` XOF output length fell outside
    /// [`MIN_XOF_OUTPUT_BYTES`]..=[`MAX_XOF_OUTPUT_BYTES`].
    XofOutputLengthOutOfRange {
        /// Minimum admitted XOF byte length.
        min_bytes: usize,
        /// Maximum admitted XOF byte length.
        max_bytes: usize,
        /// Actual XOF byte length requested.
        actual_bytes: usize,
    },
    /// `KMAC256` output length fell outside
    /// [`MIN_KMAC_OUTPUT_BYTES`]..=[`MAX_KMAC_OUTPUT_BYTES`].
    KmacOutputLengthOutOfRange {
        /// Minimum admitted `KMAC256` output byte length.
        min_bytes: usize,
        /// Maximum admitted `KMAC256` output byte length.
        max_bytes: usize,
        /// Actual `KMAC256` output byte length requested.
        actual_bytes: usize,
    },
    /// Boundary scheme name matched no spelling in [`KeyCommitmentSchemeId::ALL`].
    UnknownKeyCommitmentSchemeName {
        /// Unrecognized boundary scheme text.
        unrecognized_name: String,
    },
    /// Boundary `u16` scheme wire code matched no variant in [`KeyCommitmentSchemeId::ALL`].
    UnknownKeyCommitmentSchemeWireCode {
        /// Unrecognized `u16` wire code.
        wire_code: u16,
    },
    /// Public-key byte length fell outside [`KeyCommitmentSchemeId::public_key_byte_bounds`].
    PublicKeyLengthOutOfBounds {
        /// Target signature scheme.
        scheme_id: KeyCommitmentSchemeId,
        /// Minimum canonical public-key byte length (`ByteLengthBounds::min_bytes`).
        min_bytes: usize,
        /// Maximum canonical public-key byte length (`ByteLengthBounds::max_bytes`).
        max_bytes: usize,
        /// Actual public-key byte length supplied.
        actual_bytes: usize,
    },
    /// Elliptic-curve public-key byte length lay inside `[min_bytes, max_bytes]` at a non-SEC1
    /// interior width.
    InvalidEllipticCurvePublicKeyWidth {
        /// Target elliptic-curve signature scheme.
        scheme_id: KeyCommitmentSchemeId,
        /// Rejected interior byte length.
        actual_bytes: usize,
    },
    /// Checked `u32` conversion or `usize` capacity addition overflowed while framing a preimage.
    PreimageLengthOverflow {
        /// Public-key byte length that triggered checked overflow.
        public_key_bytes: usize,
    },
    /// Candidate `64`-byte `CT-KEY-COMMIT-V1` commitment was all zeros (`[0_u8; 64]`).
    AllZeroKeyCommitment,
    /// Derived `CT-KEY-COMMIT-V1` commitment for `public_key_bytes` disagreed in constant time.
    KeyCommitmentMismatch {
        /// Scheme under which verification failed.
        scheme_id: KeyCommitmentSchemeId,
    },
}

/// Closed output destination selector for variable-width sponge and `KMAC256` derivations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SpongeOutputTarget {
    /// Emit a public `Vec<u8>` of `output_byte_length` bytes.
    PublicBytes {
        /// Requested output byte length.
        output_byte_length: usize,
    },
    /// Emit derived bytes wrapped directly inside [`ct_boundary_wrappers::secret_wrapper::SecretWrapper`].
    SecretWrapped {
        /// Target [`SecretFormDescriptor`] declaring custody classification and exact byte length.
        output_secret_form: SecretFormDescriptor,
    },
}

/// Helper struct returning inclusive [`ByteLengthBounds`] for a [`KeyCommitmentSchemeId`].
pub type SchemePublicKeyBounds = ByteLengthBounds;
