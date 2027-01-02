//! Incremental sponge/hash state wrappers, typed operation payloads, and four-slot dispatch
//! signature types for [`super`].

use ct_boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use sha2::Sha512;
use tiny_keccak::{CShake, Kmac, Shake};

use super::interface::{
    CryptoPrimitivesError, Digest64, KeyCommitment64, KeyCommitmentSchemeId, SpongeOutputTarget,
};

/// Borrowed input payload for one-shot [`Digest64::sha512`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Sha512DigestPayload<'a> {
    /// Input byte slice hashed with `FIPS 180-4` `SHA-512`.
    pub input_bytes: &'a [u8],
}

/// Borrowed input payload for one-shot [`Digest64::shake256`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Shake256DigestPayload<'a> {
    /// Input byte slice absorbed into uncustomized `FIPS 202` `SHAKE256`.
    pub input_bytes: &'a [u8],
}

/// Domain-separation parameters for `NIST SP 800-185` `cSHAKE256`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cshake256Params<'a> {
    /// `NIST SP 800-185` function-name `N` (`0..=MAX_CSHAKE_FUNCTION_NAME_BYTES`, typically `b""`).
    pub function_name: &'a [u8],
    /// `NIST SP 800-185` customization string `S` (`0..=MAX_CUSTOMIZATION_BYTES`; at least one of
    /// `function_name` or `customization` must be non-empty).
    pub customization: &'a [u8],
}

/// Borrowed input payload for one-shot [`Digest64::cshake256`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Cshake256Payload<'a> {
    /// Input byte slice absorbed into domain-separated `cSHAKE256`.
    pub input_bytes: &'a [u8],
}

/// Two-arm return type for [`Digest64::cshake256`].
pub type Cshake256DigestReturn = Result<Digest64, CryptoPrimitivesError>;

/// Closed customization-string policy for `NIST SP 800-185` `KMAC256`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KmacCustomizationMode<'a> {
    /// Standard domain-separated `KMAC256` requiring a non-empty customization tag
    /// (`1..=MAX_CUSTOMIZATION_BYTES`).
    DomainSeparated(&'a [u8]),
    /// Explicit `0`-byte customization (`S = b""`) for `NIST SP 800-185` CAVP Sample #5 parity.
    UnlabeledCavp,
}

/// Closed borrowed key source for `NIST SP 800-185` `KMAC256`.
#[derive(Clone, Copy)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum Kmac256KeySource<'a> {
    /// Borrowed [`SecretWrapper`] keeping raw key bytes under zeroize-on-drop custody.
    WrappedSecret(&'a SecretWrapper),
    /// Borrowed key slice bounded to `MIN_KMAC_KEY_BYTES..=MAX_KMAC_KEY_BYTES`.
    RawKeySlice(&'a [u8]),
}

/// Initialization parameters for `NIST SP 800-185` `KMAC256`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Kmac256InitParams<'a> {
    /// Customization-string policy (`DomainSeparated` or `UnlabeledCavp`).
    pub customization_mode: KmacCustomizationMode<'a>,
}

/// Single-key payload for [`Kmac256State::try_new`].
#[derive(Clone, Copy)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct Kmac256KeyPayload<'a> {
    /// Primary `KMAC256` key source (`16..=1_024` bytes).
    pub key: Kmac256KeySource<'a>,
}

/// Two-key payload for [`Kmac256State::try_new_dual_prf`].
#[derive(Clone, Copy)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct Kmac256DualPrfKeyPayload<'a> {
    /// Primary `KMAC256` key half (`16..=1_024` bytes), framed in slot `0`.
    pub primary_key: Kmac256KeySource<'a>,
    /// Secondary `KMAC256` key half (`16..=1_024` bytes), framed in slot `1`.
    pub secondary_key: Kmac256KeySource<'a>,
}

/// Borrowed input payload for one-shot [`Digest64::kmac256`].
#[derive(Clone, Copy)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct Kmac256Payload<'a> {
    /// Primary `KMAC256` key source (`16..=1_024` bytes).
    pub key: Kmac256KeySource<'a>,
    /// Message byte slice `X` absorbed into `KMAC256(K, X, 512, S)`.
    pub input_bytes: &'a [u8],
}

/// Two-arm return type for [`Digest64::kmac256`].
pub type Kmac256DigestReturn = Result<Digest64, CryptoPrimitivesError>;

/// Fieldless initialization parameters for [`Sha512State::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sha512StateParams;

/// Fieldless initialization parameters for [`Shake256Xof::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Shake256StateParams;

/// Borrowed chunk payload absorbed into [`Sha512State`], [`Shake256Xof`], [`Cshake256Xof`], or
/// [`Kmac256State`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SpongeChunkPayload<'a> {
    /// Next input byte chunk absorbed without intermediate concatenation.
    pub chunk_bytes: &'a [u8],
}

/// Requested output width for [`Shake256Xof::squeeze_bytes`] and [`Cshake256Xof::squeeze_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct XofOutputParams {
    /// Requested output byte count (`MIN_XOF_OUTPUT_BYTES..=MAX_XOF_OUTPUT_BYTES`).
    pub output_byte_length: usize,
}

/// Requested secret-wrapped output descriptor for [`Shake256Xof::squeeze_secret`] and
/// [`Cshake256Xof::squeeze_secret`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecretXofOutputParams {
    /// Target [`SecretFormDescriptor`] (`declared_byte_length` in `1..=262_144`).
    pub output_secret_form: SecretFormDescriptor,
}

/// Requested output width for [`Kmac256State::finalize_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KmacOutputParams {
    /// Requested derived output byte count (`MIN_KMAC_OUTPUT_BYTES..=MAX_KMAC_OUTPUT_BYTES`).
    pub output_byte_length: usize,
}

/// Requested secret-wrapped output descriptor for [`Kmac256State::finalize_secret`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecretKmacOutputParams {
    /// Target [`SecretFormDescriptor`] (`declared_byte_length` in `16..=262_144`).
    pub output_secret_form: SecretFormDescriptor,
}

/// Two-arm public byte vector return type for XOF squeezing.
pub type XofBytesReturn = Result<Vec<u8>, CryptoPrimitivesError>;

/// Two-arm [`SecretWrapper`] return type for secret-wrapped XOF squeezing.
pub type SecretXofReturn = Result<SecretWrapper, CryptoPrimitivesError>;

/// Two-arm public byte vector return type for `KMAC256` finalization.
pub type KmacBytesReturn = Result<Vec<u8>, CryptoPrimitivesError>;

/// Two-arm [`SecretWrapper`] return type for secret-wrapped `KMAC256` finalization.
pub type SecretKmacReturn = Result<SecretWrapper, CryptoPrimitivesError>;

/// Incremental `FIPS 180-4` `SHA-512` state hiding private `sha2` vendor types.
#[derive(Clone)]
pub struct Sha512State {
    pub(super) inner: Sha512,
    pub(super) absorbed_bytes: u64,
}

/// Incremental `FIPS 202` `SHAKE256` extendable-output sponge state hiding private `tiny-keccak`
/// vendor types.
#[derive(Clone)]
pub struct Shake256Xof {
    pub(super) inner: Shake,
    pub(super) absorbed_bytes: u64,
}

/// Incremental `NIST SP 800-185` `cSHAKE256` extendable-output sponge state hiding private
/// `tiny-keccak` vendor types.
#[derive(Clone)]
pub struct Cshake256Xof {
    pub(super) inner: CShake,
    pub(super) absorbed_bytes: u64,
}

/// Two-arm return type for [`Cshake256Xof::try_new`].
pub type Cshake256XofReturn = Result<Cshake256Xof, CryptoPrimitivesError>;

/// Incremental `NIST SP 800-185` `KMAC256` state hiding private `tiny-keccak` vendor types.
#[derive(Clone)]
pub struct Kmac256State {
    pub(super) inner: Kmac,
    pub(super) absorbed_bytes: u64,
}

/// Two-arm return type for [`Kmac256State::try_new`] and [`Kmac256State::try_new_dual_prf`].
pub type Kmac256StateReturn = Result<Kmac256State, CryptoPrimitivesError>;

/// Payload for `Shake256Stream` in [`super::evaluate_crypto_primitive`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Shake256XofPayload<'a> {
    /// Input byte slice absorbed into `SHAKE256`.
    pub input_bytes: &'a [u8],
    /// Target public byte width or [`SecretWrapper`] descriptor.
    pub output_target: SpongeOutputTarget,
}

/// Payload for `Cshake256Digest` in [`super::evaluate_crypto_primitive`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Cshake256DigestOpPayload<'a> {
    /// `cSHAKE256` function-name `N` and customization `S`.
    pub domain_params: Cshake256Params<'a>,
    /// Input byte slice absorbed into `cSHAKE256-512`.
    pub input_bytes: &'a [u8],
}

/// Payload for `Cshake256Stream` in [`super::evaluate_crypto_primitive`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Cshake256XofOpPayload<'a> {
    /// `cSHAKE256` function-name `N` and customization `S`.
    pub domain_params: Cshake256Params<'a>,
    /// Input byte slice absorbed into `cSHAKE256`.
    pub input_bytes: &'a [u8],
    /// Target public byte width or [`SecretWrapper`] descriptor.
    pub output_target: SpongeOutputTarget,
}

/// Payload for `Kmac256SingleKey` in [`super::evaluate_crypto_primitive`].
#[derive(Clone, Copy)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct Kmac256SingleKeyPayload<'a> {
    /// `KMAC256` customization policy.
    pub init_params: Kmac256InitParams<'a>,
    /// Primary `KMAC256` key source.
    pub key: Kmac256KeySource<'a>,
    /// Message byte slice `X` absorbed into `KMAC256`.
    pub input_bytes: &'a [u8],
    /// Target public byte width or [`SecretWrapper`] descriptor.
    pub output_target: SpongeOutputTarget,
}

/// Payload for `Kmac256DualPrf` in [`super::evaluate_crypto_primitive`].
#[derive(Clone, Copy)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct Kmac256DualPrfOpPayload<'a> {
    /// `KMAC256` customization policy.
    pub init_params: Kmac256InitParams<'a>,
    /// Canonical two-key `(primary_key, secondary_key)` payload zeroized after initialization.
    pub keys: Kmac256DualPrfKeyPayload<'a>,
    /// Message byte slice `X` absorbed into `KMAC256`.
    pub input_bytes: &'a [u8],
    /// Target public byte width or [`SecretWrapper`] descriptor.
    pub output_target: SpongeOutputTarget,
}

/// Payload for `DeriveCommitment` in [`super::evaluate_crypto_primitive`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DeriveKeyCommitmentOpPayload<'a> {
    /// Target signature scheme.
    pub scheme_id: KeyCommitmentSchemeId,
    /// Raw canonical public-key bytes.
    pub public_key_bytes: &'a [u8],
}

/// Payload for `VerifyCommitment` in [`super::evaluate_crypto_primitive`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct VerifyKeyCommitmentOpPayload<'a> {
    /// Expected non-zero scheme-bound `CT-KEY-COMMIT-V1` commitment.
    pub expected_commitment: KeyCommitment64,
    /// Candidate raw canonical public-key bytes.
    pub public_key_bytes: &'a [u8],
}

/// Payload for `CompareConstantTime` in [`super::evaluate_crypto_primitive`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ConstantTimeComparePayload<'a> {
    /// Left byte slice operand.
    pub left_bytes: &'a [u8],
    /// Right byte slice operand.
    pub right_bytes: &'a [u8],
}

/// Fieldless collaborator dependency slot for [`super::evaluate_crypto_primitive`] (pure `L0`
/// deterministic kernel holding zero port handles).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvaluateCryptoPrimitiveDeps;

/// Fieldless control parameter slot for [`super::evaluate_crypto_primitive`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvaluateCryptoPrimitiveParams;

/// Closed operation payload dispatched by [`super::evaluate_crypto_primitive`].
#[derive(Clone, Copy)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum EvaluateCryptoPrimitivePayload<'a> {
    /// Compute a `64`-byte `FIPS 180-4` `SHA-512` digest.
    Sha512(Sha512DigestPayload<'a>),
    /// Compute a `64`-byte uncustomized `FIPS 202` `SHAKE256` digest.
    Shake256Digest(Shake256DigestPayload<'a>),
    /// Expand an uncustomized `FIPS 202` `SHAKE256` XOF stream.
    Shake256Stream(Shake256XofPayload<'a>),
    /// Compute a `64`-byte domain-separated `NIST SP 800-185` `cSHAKE256-512` digest.
    Cshake256Digest(Cshake256DigestOpPayload<'a>),
    /// Expand a domain-separated `NIST SP 800-185` `cSHAKE256` XOF stream.
    Cshake256Stream(Cshake256XofOpPayload<'a>),
    /// Derive bytes or a [`SecretWrapper`] from single-key `NIST SP 800-185` `KMAC256`.
    Kmac256SingleKey(Kmac256SingleKeyPayload<'a>),
    /// Derive bytes or a [`SecretWrapper`] from two-key zeroizing dual-PRF `KMAC256`.
    Kmac256DualPrf(Kmac256DualPrfOpPayload<'a>),
    /// Derive a `64`-byte `CT-KEY-COMMIT-V1` public-key commitment (`S42`).
    DeriveCommitment(DeriveKeyCommitmentOpPayload<'a>),
    /// Verify a candidate public key against a `CT-KEY-COMMIT-V1` [`KeyCommitment64`] in constant
    /// time.
    VerifyCommitment(VerifyKeyCommitmentOpPayload<'a>),
    /// Compare two byte slices in constant time via `subtle::ConstantTimeEq`.
    CompareConstantTime(ConstantTimeComparePayload<'a>),
}

/// Closed success output returned by [`super::evaluate_crypto_primitive`].
#[derive(Clone)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum EvaluateCryptoPrimitiveSuccessReturn {
    /// Fixed `64`-byte digest output (`SHA-512`, `SHAKE256-512`, or `cSHAKE256-512`).
    Digested64(Digest64),
    /// Public variable-length byte stream output (`SHAKE256`, `cSHAKE256`, or `KMAC256`).
    ExpandedStream(Vec<u8>),
    /// Secret-wrapped output under [`SecretWrapper`] zeroize-on-drop custody.
    WrappedSecretOutput(SecretWrapper),
    /// Non-zero scheme-bound `64`-byte `CT-KEY-COMMIT-V1` public-key commitment.
    DerivedCommitment(KeyCommitment64),
    /// Confirmed constant-time `CT-KEY-COMMIT-V1` public-key commitment verification.
    VerifiedCommitment,
    /// Constant-time slice comparison verdict (`true` iff equal length and equal bytes).
    ComparedConstantTime(bool),
}

/// Two-arm return type for [`super::evaluate_crypto_primitive`].
pub type EvaluateCryptoPrimitiveReturn =
    Result<EvaluateCryptoPrimitiveSuccessReturn, CryptoPrimitivesError>;

/// Four-slot standalone function type for [`super::evaluate_crypto_primitive`].
pub type EvaluateCryptoPrimitiveFn = for<'a> fn(
    &EvaluateCryptoPrimitiveDeps,
    EvaluateCryptoPrimitiveParams,
    EvaluateCryptoPrimitivePayload<'a>,
) -> EvaluateCryptoPrimitiveReturn;
