//! Secret-free uniquely owned [`IntentAndVoucherFormsError`] surface and `test-support` strategy/conformance/fuzz-regression types for [`super`].

use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use canonical_codec::field_frame::CanonicalCodecError;
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;

use crate::deployment_identity::DeploymentIdentityError;
use crate::key_commitment::{KeyCommitmentError, ReplayKeyingModeIdentifier, SignatureSchemeId};
use crate::merkle_commitment::{CommitmentSchemeId, MerkleCommitmentError};

use super::interface::{
    ClaimVoucherFormDescriptor, IntentAndVoucherDomain, SignedIntentFormDescriptor,
};
use super::interface_caip2::Caip2ChainNamespace;
#[cfg(any(test, feature = "test-support"))]
use super::interface_caip2::{Caip2ChainId, ChainPqCaip2ChainId, Eip155Caip2ChainId};
#[cfg(any(test, feature = "test-support"))]
use super::interface_products::{
    ClaimVoucherProduct, ClaimVoucherView, SignedIntentProduct, SignedIntentView,
};

/// Uniquely owned thread-safe secret-free error surface for [`super`].
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v3, BRANCH-ERROR-DISPLAY-SECRET-FREE@v2
/// // Contract: Display on IntentAndVoucherFormsError renders canonical scheme spellings and byte bounds with zero raw secret or signature bytes.
/// // Arrange: IntentAndVoucherFormsError::SignatureLengthOutOfBounds for Ed25519 (64..=64, actual 63).
/// // Act: format the error via std::fmt::Display.
/// // Assert: rendered text names "ed25519", "64", and "63".
/// use protocol_products::intent_and_voucher_forms::IntentAndVoucherFormsError;
/// use protocol_products::key_commitment::SignatureSchemeId;
///
/// // Arrange
/// let error = IntentAndVoucherFormsError::SignatureLengthOutOfBounds {
///     scheme_id: SignatureSchemeId::Ed25519,
///     min_bytes: 64,
///     max_bytes: 64,
///     actual_bytes: 63,
/// };
///
/// // Act
/// let message = error.to_string();
///
/// // Assert
/// assert!(message.contains("ed25519"));
/// assert!(message.contains("64"));
/// assert!(message.contains("63"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IntentAndVoucherFormsError {
    /// Underlying canonical `FieldFrameSchema`, `FieldFrame`, or `EvmAbiCodec` error carried unchanged.
    CanonicalCodec(CanonicalCodecError),
    /// Underlying [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] error carried unchanged.
    SingleUseWrapper(SingleUseWrapperError),
    /// Underlying [`crate::deployment_identity::DeploymentIdentityError`] carried unchanged.
    DeploymentIdentity(DeploymentIdentityError),
    /// Underlying [`crate::merkle_commitment::MerkleCommitmentError`] carried unchanged.
    MerkleCommitment(MerkleCommitmentError),
    /// Underlying [`crate::key_commitment::KeyCommitmentError`] carried unchanged.
    KeyCommitment(KeyCommitmentError),
    /// Product wrapper carried zero encoded bytes or a `1`-byte `V1` version header with zero ABI payload bytes (`XA-01@v2`).
    EmptyProductEncoding,
    /// Product wrapper carried an unrecognized or unsupported leading encoding-version wire code (`XA-01@v2`).
    UnsupportedEncodingVersion {
        /// Unrecognized `u8` encoding-version wire code.
        wire_code: u8,
    },
    /// Unrecognized identifier or form-descriptor boundary spelling.
    UnknownIdentifierName {
        /// Closed domain owning the target identifier set.
        domain: IntentAndVoucherDomain,
        /// Unrecognized boundary spelling supplied by the caller.
        unrecognized_name: String,
    },
    /// Unrecognized `u8` boundary wire code.
    UnknownU8WireCode {
        /// Closed domain owning the target `u8` wire-code set.
        domain: IntentAndVoucherDomain,
        /// Unrecognized `u8` wire code.
        wire_code: u8,
    },
    /// Boundary `CAIP-2` chain-ID text violated `5..=41`-byte `<namespace>:<reference>` ASCII grammar (`BS32`, `XA-01@v2`).
    InvalidCaip2ChainIdSyntax {
        /// Actual UTF-8 byte length of the rejected string.
        byte_length: usize,
    },
    /// Boundary `CAIP-2` `<reference>` violated canonical decimal `u64` encoding (`BS32`, `XA-01@v2`).
    InvalidCaip2ChainReference {
        /// Admitted `CAIP-2` chain namespace preceding `':'`.
        namespace: Caip2ChainNamespace,
        /// Actual byte length of the rejected `<reference>` segment.
        byte_length: usize,
    },
    /// Admitted `CAIP-2` chain namespace disagreed with [`SignedIntentFormDescriptor::caip2_namespace`] (`BS32`).
    Caip2NamespaceMismatch {
        /// Target signed-intent form descriptor.
        form_descriptor: SignedIntentFormDescriptor,
        /// Expected `CAIP-2` chain namespace for `form_descriptor`.
        expected_namespace: Caip2ChainNamespace,
        /// Actual `CAIP-2` chain namespace parsed from input.
        actual_namespace: Caip2ChainNamespace,
    },
    /// Caller-supplied `keyed_digest` context exceeded [`crate::deployment_identity::MAX_PRODUCT_DIGEST_CONTEXT_BYTES`].
    DigestContextExceedsMaximum {
        /// Actual byte length supplied.
        actual_bytes: usize,
        /// Maximum permitted context byte length (`32_768`).
        max_bytes: usize,
    },
    /// Checked `u32::try_from` or `usize::checked_add` digest-context transcript framing overflowed (`XA-01@v2`).
    DigestTranscriptLengthOverflow {
        /// Caller context byte length that overflowed transcript framing.
        context_bytes: usize,
    },
    /// Non-`IntentCounter` replay-keying mode supplied to [`super::IntentNonce::try_new`] (`X33`).
    InvalidIntentReplayKeyingMode {
        /// Rejected replay-keying mode.
        actual_mode: ReplayKeyingModeIdentifier,
    },
    /// [`super::IntentNonce::checked_next`] refused `u64::MAX` sequence wraparound.
    IntentNonceOverflow,
    /// Non-`VoucherIdentifier` replay-keying mode supplied to [`super::VoucherNonce::try_new`] (`X33`).
    InvalidVoucherReplayKeyingMode {
        /// Rejected replay-keying mode.
        actual_mode: ReplayKeyingModeIdentifier,
    },
    /// Uninitialized `0` voucher identifier supplied to [`super::VoucherNonce::try_new`] (`XA-01`, `X33`).
    ZeroVoucherNonce,
    /// Re-encoding a decoded frame disagreed with the stored canonical wire bytes.
    NonCanonicalReencoding,
    /// Signed-intent form descriptor disagreed with the view variant or accepted receipt form.
    SignedIntentFormMismatch {
        /// Expected signed-intent form descriptor.
        expected_form: SignedIntentFormDescriptor,
        /// Actual signed-intent form descriptor.
        actual_form: SignedIntentFormDescriptor,
    },
    /// Uninitialized `chain_id == 0` was refused (`XA-01`).
    ZeroChainId,
    /// Uninitialized `expires_at_unix_seconds == 0` on a signed intent was refused.
    ZeroIntentExpiry,
    /// All-zero `32`-byte `eip712_domain_separator` was refused.
    ZeroEip712DomainSeparator,
    /// All-zero `32`-byte `eip712_struct_hash` was refused.
    ZeroEip712StructHash,
    /// All-zero `64`-byte `unsigned_intent_digest` was refused.
    ZeroUnsignedIntentDigest,
    /// Signed-intent `call_payload` byte length fell outside `MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES`.
    IntentCallPayloadLengthOutOfBounds {
        /// Minimum permitted call-payload byte length (`1`).
        min_bytes: usize,
        /// Maximum permitted call-payload byte length (`1_572_864`).
        max_bytes: usize,
        /// Actual call-payload byte length supplied.
        actual_bytes: usize,
    },
    /// Non-`ML-DSA-87` signer scheme supplied for a `PqNativeMlDsa87` signed intent (`X33`).
    NonMlDsa87PqIntentSigner {
        /// Disallowed signature scheme lacking post-quantum account authority.
        actual_scheme: SignatureSchemeId,
    },
    /// All-zero `64`-byte signed-intent `signer_key_commitment` was refused (`LC-13`).
    ZeroSignerKeyCommitment,
    /// Signature byte length fell outside `signature_byte_bounds_for_scheme(scheme_id)` (`XA-01`).
    SignatureLengthOutOfBounds {
        /// Target signature scheme.
        scheme_id: SignatureSchemeId,
        /// Minimum permitted signature byte length for `scheme_id`.
        min_bytes: usize,
        /// Maximum permitted signature byte length for `scheme_id`.
        max_bytes: usize,
        /// Actual signature byte length supplied.
        actual_bytes: usize,
    },
    /// All-zero signature payload was refused for `scheme_id` (`XA-01`).
    ZeroSignatureBytes {
        /// Signature scheme whose signature bytes were all zero.
        scheme_id: SignatureSchemeId,
    },
    /// Claim-voucher form descriptor disagreed with the view variant or accepted receipt form.
    ClaimVoucherFormMismatch {
        /// Expected claim-voucher form descriptor.
        expected_form: ClaimVoucherFormDescriptor,
        /// Actual claim-voucher form descriptor.
        actual_form: ClaimVoucherFormDescriptor,
    },
    /// All-zero `64`-byte claim-voucher `verifier_key_id` was refused (`PC-03`, `X33`).
    ZeroVerifierKeyId,
    /// `claimant_identity` equaled `registry_contract` on a claim voucher (`XA-01`).
    ClaimantMatchesRegistryContract,
    /// Claim-voucher `claim_set_root` carried a non-`CtMerkle512_4kV1` commitment scheme (`PC-03`).
    NonCtMerkle512ClaimSetRoot {
        /// Disallowed commitment scheme carried by `claim_set_root`.
        actual_scheme_id: CommitmentSchemeId,
    },
    /// Claim-voucher validity window violated `0 < issued_at_unix_seconds < expires_at_unix_seconds`.
    InvalidVoucherValidityWindow {
        /// Issued-at Unix timestamp in seconds.
        issued_at_unix_seconds: u64,
        /// Expiration Unix timestamp in seconds.
        expires_at_unix_seconds: u64,
    },
    /// Non-`ML-DSA-87` primary post-quantum attestor scheme supplied on a claim voucher (`PC-03`, `X33`).
    NonMlDsa87VoucherAttestor {
        /// Disallowed signature scheme supplied in `pq_verifier_scheme`.
        actual_scheme: SignatureSchemeId,
    },
    /// All-zero `64`-byte `pq_verifier_key_commitment` or `classical_verifier_key_commitment` was refused.
    ZeroVoucherVerifierKeyCommitment,
    /// Post-quantum or hybrid scheme supplied for the classical dual signature slot on `BaseDualSigned` (`PC-03`).
    NonClassicalDualVoucherScheme {
        /// Disallowed post-quantum or hybrid scheme supplied in `classical_verifier_scheme`.
        actual_scheme: SignatureSchemeId,
    },
    /// All-zero `64`-byte `classical_verifier_key_id` was refused on `BaseDualSigned`.
    ZeroClassicalVerifierKeyId,
    /// `classical_verifier_key_commitment == pq_verifier_key_commitment` on `BaseDualSigned` was refused.
    DuplicateDualVoucherKeyCommitment,
}

/// Named `proptest` strategy type for [`Caip2ChainId`].
#[cfg(any(test, feature = "test-support"))]
pub type Caip2ChainIdStrategy = BoxedStrategy<Caip2ChainId>;

/// Named `proptest` strategy type for [`Eip155Caip2ChainId`].
#[cfg(any(test, feature = "test-support"))]
pub type Eip155Caip2ChainIdStrategy = BoxedStrategy<Eip155Caip2ChainId>;

/// Named `proptest` strategy type for [`ChainPqCaip2ChainId`].
#[cfg(any(test, feature = "test-support"))]
pub type ChainPqCaip2ChainIdStrategy = BoxedStrategy<ChainPqCaip2ChainId>;

/// Named `proptest` strategy type for [`SignedIntentProduct`].
#[cfg(any(test, feature = "test-support"))]
pub type SignedIntentProductStrategy = BoxedStrategy<SignedIntentProduct>;

/// Named `proptest` strategy type for [`ClaimVoucherProduct`].
#[cfg(any(test, feature = "test-support"))]
pub type ClaimVoucherProductStrategy = BoxedStrategy<ClaimVoucherProduct>;

/// Cloneable raw wire-byte sample paired with a [`SignedIntentFormDescriptor`] for persisted regression replay of move-only [`SignedIntentProduct`] cases.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MalformedSignedIntentSample {
    /// Target valid [`SignedIntentFormDescriptor`] under which `raw_encoding` is wrapped.
    pub form_descriptor: SignedIntentFormDescriptor,
    /// Non-empty raw wire byte vector wrapped inside `SingleUseWrapper` for conformance replay.
    pub raw_encoding: Vec<u8>,
}

/// Cloneable raw wire-byte sample paired with a [`ClaimVoucherFormDescriptor`] for persisted regression replay of move-only [`ClaimVoucherProduct`] cases.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MalformedClaimVoucherSample {
    /// Target valid [`ClaimVoucherFormDescriptor`] under which `raw_encoding` is wrapped.
    pub form_descriptor: ClaimVoucherFormDescriptor,
    /// Non-empty raw wire byte vector wrapped inside `SingleUseWrapper` for conformance replay.
    pub raw_encoding: Vec<u8>,
}

/// Closed cloneable boundary-product sample carried inside an [`IntentVoucherRegressionCase`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IntentVoucherProductSample {
    /// Valid [`SignedIntentView`] encoded via [`SignedIntentProduct::try_new`] during replay.
    ValidSignedIntent(Box<SignedIntentView>),
    /// Raw [`MalformedSignedIntentSample`] wrapped into [`SignedIntentProduct`] during replay.
    MalformedSignedIntent(MalformedSignedIntentSample),
    /// Valid [`ClaimVoucherView`] encoded via [`ClaimVoucherProduct::try_new`] during replay.
    ValidClaimVoucher(Box<ClaimVoucherView>),
    /// Raw [`MalformedClaimVoucherSample`] wrapped into [`ClaimVoucherProduct`] during replay.
    MalformedClaimVoucher(MalformedClaimVoucherSample),
}

/// Closed identifier naming every valid round-trip, `X33` unsigned-transcript invariance, and malformed-refusal conformance check across [`SignedIntentProduct`] and [`ClaimVoucherProduct`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IntentVoucherConformanceCheck {
    /// Valid [`SignedIntentProduct`] decode round-trip and deterministic canonical re-encoding check.
    SignedIntentValidRoundTrip,
    /// Signature-byte-independent [`SignedIntentView::encode_unsigned_frame`] invariance check (`X33`).
    SignedIntentUnsignedFrameInvariance,
    /// Malformed [`SignedIntentProduct`] receipt-decoder refusal check.
    SignedIntentMalformedRefusal,
    /// Valid [`ClaimVoucherProduct`] decode round-trip and deterministic canonical re-encoding check.
    ClaimVoucherValidRoundTrip,
    /// Signature-byte-independent [`ClaimVoucherView::encode_unsigned_voucher_preimage`] invariance check (`X33`).
    ClaimVoucherUnsignedPreimageInvariance,
    /// Malformed [`ClaimVoucherProduct`] receipt-decoder refusal check.
    ClaimVoucherMalformedRefusal,
}

/// Persisted product-form regression fixture replayed ahead of seeded `proptest` generation in [`super::run_intent_and_voucher_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntentVoucherRegressionCase {
    /// Target [`IntentVoucherConformanceCheck`] governing expected round-trip, invariance, or refusal behavior.
    pub check: IntentVoucherConformanceCheck,
    /// Cloneable product sample replayed against `check`.
    pub sample: IntentVoucherProductSample,
}

/// Reduced fuzz-persisted regression input replayed against untrusted [`super`] boundary intakes.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct IntentAndVoucherFormsRegressionCase {
    /// Reduced raw fuzz input byte vector replayed by the unit tests.
    pub raw_input: Vec<u8>,
}

/// Stateless collaborator dependencies slot for [`super::run_intent_and_voucher_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntentVoucherConformanceDeps;

/// Seed and sample-count control parameters for [`super::run_intent_and_voucher_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntentVoucherConformanceParams {
    /// Number of seeded `proptest` cases executed per closed form-descriptor strategy.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` generation.
    pub seed: [u8; 32],
}

/// Persisted regression-replay payload for [`super::run_intent_and_voucher_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntentVoucherConformancePayload {
    /// In-package persisted regression fixtures replayed before `proptest` generation.
    pub regression_cases: Vec<IntentVoucherRegressionCase>,
}

/// Success return value of [`super::run_intent_and_voucher_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntentVoucherConformanceSuccessReturn {
    /// Total number of persisted regressions, boundary fixtures, and `proptest` samples verified.
    pub cases_verified: usize,
}

/// Typed conformance violation returned by [`super::run_intent_and_voucher_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IntentVoucherConformanceError {
    /// A valid-form sample failed `decode_receipt`, `try_new`, or unsigned transcript framing.
    ValidSampleDecodeFailed {
        /// Violated [`IntentVoucherConformanceCheck`].
        check: IntentVoucherConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: IntentVoucherRegressionCase,
        /// Underlying [`IntentAndVoucherFormsError`] returned during verification.
        error: IntentAndVoucherFormsError,
    },
    /// Re-encoding the decoded typed view produced different canonical bytes.
    NonDeterministicReencode {
        /// Violated [`IntentVoucherConformanceCheck`].
        check: IntentVoucherConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: IntentVoucherRegressionCase,
        /// Original encoded byte length.
        first_byte_length: usize,
        /// Re-encoded byte length.
        second_byte_length: usize,
    },
    /// Mutating signature bytes altered the unsigned intent frame or claim-voucher preimage (`X33`).
    UnsignedTranscriptMutatedBySignature {
        /// Violated [`IntentVoucherConformanceCheck`].
        check: IntentVoucherConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: IntentVoucherRegressionCase,
    },
    /// A malformed-encoding sample unexpectedly succeeded under `decode_receipt` (or mismatched check vs sample variant).
    MalformedSampleAccepted {
        /// Violated [`IntentVoucherConformanceCheck`].
        check: IntentVoucherConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: IntentVoucherRegressionCase,
    },
}

/// Two-arm return type for [`super::run_intent_and_voucher_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type IntentVoucherConformanceReturn =
    Result<IntentVoucherConformanceSuccessReturn, IntentVoucherConformanceError>;

#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalConformanceMapReturn<T> = Result<T, IntentVoucherConformanceError>;

/// Four-slot standalone function type for [`super::run_intent_and_voucher_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type IntentVoucherConformanceFn = fn(
    &IntentVoucherConformanceDeps,
    IntentVoucherConformanceParams,
    IntentVoucherConformancePayload,
) -> IntentVoucherConformanceReturn;
