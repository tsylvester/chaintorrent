//! Secret-free uniquely owned [`KeyCommitmentError`] surface and `test-support` strategy/conformance types for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use canonical_codec::field_frame::CanonicalCodecError;
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;

use super::interface::{
    DidDocumentAnchorFormDescriptor, DidKeyAgreementSuiteIdentifier, DidVerificationMethodEncoding,
    HandshakeKeyCommitmentFormDescriptor, KeyCommitmentDomain, PqKeyCommitmentFormDescriptor,
    SignatureSchemeId, TlsKeyExchangeGroupIdentifier, TlsPeerAuthenticationMode,
    TlsProfileDescriptorFormDescriptor,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface_products::{
    DidDocumentAnchor, HandshakeKeyCommitment, PqKeyCommitment, TlsProfileDescriptor,
};

/// Uniquely owned thread-safe secret-free error surface for [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyCommitmentError {
    /// Underlying canonical `FieldFrameSchema`, `FieldFrame`, or `EvmAbiCodec` error carried unchanged.
    CanonicalCodec(CanonicalCodecError),
    /// Underlying `SecretWrapper::keyed_digest` error carried unchanged.
    SecretWrapper(SecretWrapperError),
    /// Product wrapper carried an empty byte slice lacking the `1`-byte [`super::KeyCommitmentEncodingVersion`] prefix (`XA-01@v2`).
    EmptyProductEncoding,
    /// Product wrapper carried an unrecognized or unsupported leading encoding-version wire byte (`XA-01@v2`).
    UnsupportedEncodingVersion {
        /// Unrecognized leading `u8` encoding-version wire code.
        wire_code: u8,
    },
    /// Unrecognized identifier or form-descriptor boundary spelling.
    UnknownIdentifierName {
        /// Closed domain owning the target identifier set.
        domain: KeyCommitmentDomain,
        /// Unrecognized boundary spelling supplied by the caller.
        unrecognized_name: String,
    },
    /// Unrecognized `u8` boundary wire code.
    UnknownU8WireCode {
        /// Closed domain owning the target `u8` wire-code set.
        domain: KeyCommitmentDomain,
        /// Unrecognized `u8` wire code.
        wire_code: u8,
    },
    /// Unrecognized `u16` boundary wire code.
    UnknownU16WireCode {
        /// Closed domain owning the target `u16` wire-code set.
        domain: KeyCommitmentDomain,
        /// Unrecognized `u16` wire code.
        wire_code: u16,
    },
    /// Caller-supplied `keyed_digest` context exceeded `MAX_PRODUCT_DIGEST_CONTEXT_BYTES`.
    DigestContextExceedsMaximum {
        /// Actual byte length supplied.
        actual_bytes: usize,
        /// Maximum permitted context byte length (`32_768`).
        max_bytes: usize,
    },
    /// Checked `u32::try_from` or `usize::checked_add` overflowed while sizing a `keyed_digest` transcript.
    DigestTranscriptLengthOverflow {
        /// Caller-supplied context byte length.
        context_bytes: usize,
        /// Product wrapper encoding byte length.
        encoding_bytes: usize,
    },
    /// Checked `u32::try_from` or `usize::checked_add` overflowed while sizing a commitment preimage frame.
    PreimageFrameLengthOverflow {
        /// Public-key byte length supplied.
        public_key_bytes: usize,
    },
    /// Public-key slice length fell outside `SignatureSchemeId::public_key_byte_bounds`.
    PublicKeyLengthOutOfBounds {
        /// Target signature scheme.
        scheme_id: SignatureSchemeId,
        /// Minimum permitted public-key byte length for `scheme_id`.
        min_bytes: usize,
        /// Maximum permitted public-key byte length for `scheme_id`.
        max_bytes: usize,
        /// Actual public-key byte length supplied.
        actual_bytes: usize,
    },
    /// Elliptic-curve public-key slice had an invalid interior byte width (non-`SEC1` / non-coordinate).
    InvalidEllipticCurvePublicKeyWidth {
        /// Target elliptic-curve signature scheme.
        scheme_id: SignatureSchemeId,
        /// Actual interior byte length supplied.
        actual_bytes: usize,
    },
    /// Handshake key-commitment form descriptor did not match the accepted form.
    HandshakeKeyCommitmentFormMismatch {
        /// Expected handshake commitment form descriptor.
        expected_form: HandshakeKeyCommitmentFormDescriptor,
        /// Actual handshake commitment form descriptor.
        actual_form: HandshakeKeyCommitmentFormDescriptor,
    },
    /// Signature scheme is excluded by the target [`HandshakeKeyCommitmentFormDescriptor`].
    SignatureSchemeDisallowedForHandshakeForm {
        /// Handshake commitment form descriptor enforcing scheme admission.
        form_descriptor: HandshakeKeyCommitmentFormDescriptor,
        /// Rejected signature scheme.
        scheme_id: SignatureSchemeId,
    },
    /// All-zero `bytes64` handshake key commitment was refused.
    ZeroHandshakeKeyCommitment,
    /// Post-quantum anchor form descriptor did not match the view or accepted form.
    PqKeyCommitmentFormMismatch {
        /// Expected post-quantum commitment form descriptor.
        expected_form: PqKeyCommitmentFormDescriptor,
        /// Actual post-quantum commitment form descriptor.
        actual_form: PqKeyCommitmentFormDescriptor,
    },
    /// Non-`ML-DSA-87` signature scheme was supplied for `pq_key_commitment` (`IW-03`, `X33`).
    NonMlDsa87PqAnchorScheme {
        /// Disallowed signature scheme lacking post-quantum anchor authority.
        actual_scheme: SignatureSchemeId,
    },
    /// All-zero `bytes64` initial or rotated `pq_key_commitment` was refused.
    ZeroPqKeyCommitment,
    /// All-zero `bytes64` `previous_commitment` in a rotated `pq_key_commitment` was refused.
    ZeroPreviousPqKeyCommitment,
    /// `previous_commitment == new_commitment` self-rotation in `pq_key_commitment` was refused.
    UnchangedRotatedPqKeyCommitment,
    /// `explicit_rotation_nonce == 0` in a rotated `pq_key_commitment` was refused (`X33`).
    ZeroExplicitRotationNonce,
    /// Rotation-guard `ML-DSA-87` authorizing public key violated exact `2,592`-byte width.
    InvalidRotationMlDsa87PublicKeyLength {
        /// Required `FIPS 204` `ML-DSA-87` public-key byte length (`2_592`).
        expected_bytes: usize,
        /// Actual byte length supplied.
        actual_bytes: usize,
    },
    /// All-zero `ML-DSA-87` rotation authorizing public key was refused.
    ZeroRotationMlDsa87PublicKey,
    /// Rotation-guard `ML-DSA-87` self-signature violated exact `4,627`-byte width.
    InvalidRotationMlDsa87SignatureLength {
        /// Required `FIPS 204` `ML-DSA-87` signature byte length (`4_627`).
        expected_bytes: usize,
        /// Actual byte length supplied.
        actual_bytes: usize,
    },
    /// All-zero `ML-DSA-87` rotation self-signature was refused.
    ZeroRotationMlDsa87Signature,
    /// DID-document anchor form descriptor did not match the view or accepted form.
    DidDocumentAnchorFormMismatch {
        /// Expected DID-document anchor form descriptor.
        expected_form: DidDocumentAnchorFormDescriptor,
        /// Actual DID-document anchor form descriptor.
        actual_form: DidDocumentAnchorFormDescriptor,
    },
    /// All-zero `bytes64` RFC 8785 JCS DID-document anchor digest was refused.
    ZeroDidDocumentAnchorDigest,
    /// Non-`ML-DSA` signature scheme (`outside {MlDsa87, MlDsa65}`) was supplied for DID authentication.
    InvalidDidAuthenticationScheme {
        /// Rejected signature scheme.
        scheme_id: SignatureSchemeId,
    },
    /// Verification-method key-encoding tag disagreed with [`DidDocumentAnchorFormDescriptor`].
    DidVerificationMethodEncodingMismatch {
        /// Expected verification-method encoding for the DID-document form.
        expected_encoding: DidVerificationMethodEncoding,
        /// Actual verification-method encoding observed.
        actual_encoding: DidVerificationMethodEncoding,
    },
    /// All-zero `64`-byte `RFC 9964` `SHA-512` `AKP` JWK thumbprint was refused.
    ZeroRfc9964AkpThumbprint,
    /// `Multikey` multicodec prefix disagreed with `0x1212` (`MlDsa87`) or `0x1211` (`MlDsa65`).
    InvalidMultikeyMulticodecPrefix {
        /// Declared `ML-DSA` authentication scheme.
        scheme_id: SignatureSchemeId,
        /// Expected multicodec public-key code for `scheme_id`.
        expected_prefix: u16,
        /// Actual multicodec prefix supplied.
        actual_prefix: u16,
    },
    /// DID `keyAgreement` suite was not `ChainTorrentModuleLweEnvelopeKey2026` (`IW-03`, `S42`).
    UnsupportedDidKeyAgreementSuite {
        /// Unsupported key-agreement suite identifier.
        actual_suite: DidKeyAgreementSuiteIdentifier,
    },
    /// Wire dynamic `Bytes` payload for JCS DID document was not valid UTF-8.
    InvalidDidDocumentJcsUtf8 {
        /// Byte length of the invalid UTF-8 payload.
        byte_length: usize,
    },
    /// JCS DID document violated `2..=24_576` byte bounds, whitespace-free `{...}` framing, or RFC 8785 key ordering.
    NonCanonicalDidDocumentJcs {
        /// UTF-8 byte length of the non-canonical JCS payload.
        byte_length: usize,
    },
    /// JCS DID document leaked `"priv"` private key material (`RFC 9964`, `XA-01`).
    DidDocumentContainsPrivateKeyMaterial,
    /// Verification method mixed `publicKeyJwk` and `publicKeyMultibase` representations (`W3C CID v1.0`, `S42`).
    DidVerificationMethodMixesRepresentations,
    /// JCS DID document omitted required `W3C CID v1.0` / `RFC 9964` / `ChainTorrentModuleLweEnvelopeKey2026` claims.
    DidDocumentMissingRequiredProfileClaims,
    /// TLS-profile form descriptor did not match the view or accepted form.
    TlsProfileDescriptorFormMismatch {
        /// Expected TLS-profile form descriptor.
        expected_form: TlsProfileDescriptorFormDescriptor,
        /// Actual TLS-profile form descriptor.
        actual_form: TlsProfileDescriptorFormDescriptor,
    },
    /// `TlsPeerAuthenticationMode` disagreed with [`TlsProfileDescriptorFormDescriptor::peer_authentication_mode`].
    TlsPeerAuthenticationModeMismatch {
        /// Expected peer-authentication mode for the TLS-profile form.
        expected_mode: TlsPeerAuthenticationMode,
        /// Actual peer-authentication mode observed.
        actual_mode: TlsPeerAuthenticationMode,
    },
    /// Primary TLS key-exchange group was not `SecP384r1MlKem1024` (`0x11ED`, `XA-11`).
    NonCategory5PrimaryTlsGroup {
        /// Non-Category-5 group supplied in the primary slot.
        actual_group: TlsKeyExchangeGroupIdentifier,
    },
    /// Classical-only ECDHE groups were enabled in violation of `XA-11`.
    ClassicalOnlyEcdheEnabled,
    /// Obsoleted `Kyber768Draft00` groups were enabled in violation of `XA-11`.
    KyberDraftEnabled,
    /// Mandatory `FIPS 203` Section 7.2 encapsulation-key validation was disabled (`XA-11`).
    Fips203EkValidationDisabled,
    /// Mandatory `RFC 10024` hedged encapsulation randomness was disabled (`XA-11@v2`, `X33@v2`).
    HedgedEncapsulationRngDisabled,
    /// Replayable TLS 1.3 `0-RTT` early data was enabled in violation of `XA-11@v2` and `X33@v2`.
    ZeroRttEarlyDataEnabled,
    /// Pinned TLS channel peer scheme was not pure `ML-DSA-87` (`XA-11@v2`).
    NonMlDsa87PinnedTlsPeerScheme {
        /// Non-`ML-DSA-87` scheme supplied on a pinned channel profile.
        actual_scheme: SignatureSchemeId,
    },
    /// All-zero `bytes64` pinned `ML-DSA-87` TLS peer key commitment was refused.
    ZeroPinnedTlsPeerKeyCommitment,
}

/// Named `proptest` strategy type for [`HandshakeKeyCommitment`].
#[cfg(any(test, feature = "test-support"))]
pub type HandshakeKeyCommitmentStrategy = BoxedStrategy<HandshakeKeyCommitment>;

/// Named `proptest` strategy type for [`PqKeyCommitment`].
#[cfg(any(test, feature = "test-support"))]
pub type PqKeyCommitmentStrategy = BoxedStrategy<PqKeyCommitment>;

/// Named `proptest` strategy type for [`DidDocumentAnchor`].
#[cfg(any(test, feature = "test-support"))]
pub type DidDocumentAnchorStrategy = BoxedStrategy<DidDocumentAnchor>;

/// Named `proptest` strategy type for [`TlsProfileDescriptor`].
#[cfg(any(test, feature = "test-support"))]
pub type TlsProfileDescriptorStrategy = BoxedStrategy<TlsProfileDescriptor>;

/// Closed identifier naming every valid round-trip and malformed-refusal conformance check across [`super`]'s four boundary products.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyCommitmentConformanceCheck {
    /// Valid [`HandshakeKeyCommitment`] decode round-trip and deterministic re-encoding check.
    HandshakeKeyCommitmentValidRoundTrip,
    /// Malformed [`HandshakeKeyCommitment`] receipt-decoder refusal check.
    HandshakeKeyCommitmentMalformedRefusal,
    /// Valid [`PqKeyCommitment`] decode round-trip and deterministic re-encoding check.
    PqKeyCommitmentValidRoundTrip,
    /// Malformed [`PqKeyCommitment`] receipt-decoder refusal check.
    PqKeyCommitmentMalformedRefusal,
    /// Valid [`DidDocumentAnchor`] decode round-trip and deterministic re-encoding check.
    DidDocumentAnchorValidRoundTrip,
    /// Malformed [`DidDocumentAnchor`] receipt-decoder refusal check.
    DidDocumentAnchorMalformedRefusal,
    /// Valid [`TlsProfileDescriptor`] decode round-trip and deterministic re-encoding check.
    TlsProfileDescriptorValidRoundTrip,
    /// Malformed [`TlsProfileDescriptor`] receipt-decoder refusal check.
    TlsProfileDescriptorMalformedRefusal,
}

/// Closed boundary-product sample carried inside a [`KeyCommitmentRegressionCase`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum KeyCommitmentProductSample {
    /// Owned [`HandshakeKeyCommitment`] fixture.
    HandshakeKeyCommitment(HandshakeKeyCommitment),
    /// Owned [`PqKeyCommitment`] fixture.
    PqKeyCommitment(PqKeyCommitment),
    /// Owned [`DidDocumentAnchor`] fixture.
    DidDocumentAnchor(DidDocumentAnchor),
    /// Owned [`TlsProfileDescriptor`] fixture.
    TlsProfileDescriptor(TlsProfileDescriptor),
}

/// Persisted product-form regression fixture replayed ahead of seeded `proptest` generation in [`super::run_key_commitment_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct KeyCommitmentRegressionCase {
    /// Target [`KeyCommitmentConformanceCheck`] governing expected round-trip vs refusal behavior.
    pub check: KeyCommitmentConformanceCheck,
    /// Product wrapper instance replayed against `check`.
    pub sample: KeyCommitmentProductSample,
}

/// Stateless collaborator dependencies slot for [`super::run_key_commitment_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyCommitmentConformanceDeps;

/// Seed and sample-count control parameters for [`super::run_key_commitment_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyCommitmentConformanceParams {
    /// Number of seeded `proptest` cases executed per closed form-descriptor strategy.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` generation.
    pub seed: [u8; 32],
}

/// Persisted regression-replay payload for [`super::run_key_commitment_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyCommitmentConformancePayload {
    /// In-package persisted regression fixtures replayed before `proptest` generation.
    pub regression_cases: Vec<KeyCommitmentRegressionCase>,
}

/// Success return value of [`super::run_key_commitment_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyCommitmentConformanceSuccessReturn {
    /// Total number of persisted regressions, boundary fixtures, and `proptest` samples verified.
    pub cases_verified: usize,
}

/// Typed conformance violation returned by [`super::run_key_commitment_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyCommitmentConformanceError {
    /// A valid-form sample failed `decode_receipt` or `try_new` re-encoding.
    ValidSampleDecodeFailed {
        /// Violated [`KeyCommitmentConformanceCheck`].
        check: KeyCommitmentConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: KeyCommitmentRegressionCase,
        /// Underlying [`KeyCommitmentError`] returned by `decode_receipt` or `try_new`.
        error: KeyCommitmentError,
    },
    /// Re-encoding the decoded typed view produced different canonical bytes.
    NonDeterministicReencode {
        /// Violated [`KeyCommitmentConformanceCheck`].
        check: KeyCommitmentConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: KeyCommitmentRegressionCase,
        /// Original encoded byte length.
        first_byte_length: usize,
        /// Re-encoded byte length.
        second_byte_length: usize,
    },
    /// A malformed-encoding sample unexpectedly succeeded under `decode_receipt` (or mismatched check vs sample variant).
    MalformedSampleAccepted {
        /// Violated [`KeyCommitmentConformanceCheck`].
        check: KeyCommitmentConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: KeyCommitmentRegressionCase,
    },
}

/// Two-arm return type for [`super::run_key_commitment_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type KeyCommitmentConformanceReturn =
    Result<KeyCommitmentConformanceSuccessReturn, KeyCommitmentConformanceError>;

/// Four-slot standalone function type for [`super::run_key_commitment_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type KeyCommitmentConformanceFn = fn(
    &KeyCommitmentConformanceDeps,
    KeyCommitmentConformanceParams,
    KeyCommitmentConformancePayload,
) -> KeyCommitmentConformanceReturn;
