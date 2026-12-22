//! Secret-free typed error surface and `test-support` conformance/strategy types for [`super`].

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapperError};
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;
use protocol_products::compatibility_suite::{
    CompatibilitySuiteError, DeploymentAuthorityPosture, UpstreamAttestationPresence,
};
use protocol_products::deployment_identity::{DeploymentIdentityError, PrincipalIdFormDescriptor};
use protocol_products::intent_and_voucher_forms::{
    ClaimProofClassIdentifier, IntentAndVoucherFormsError,
};
use protocol_products::key_commitment::{KeyCommitmentError, SignatureSchemeId};
use protocol_products::merkle_commitment::MerkleCommitmentError;

use super::interface::{
    OAuthProviderScope, PublisherProofDomain, PublisherProofEvidenceFormDescriptor,
    PublisherProofPurpose, PublisherProofUtf8Field, PublisherProofVerdictFormDescriptor,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface_products::{
    PublisherProofEvidenceProduct, PublisherProofEvidenceView, PublisherProofVerdictProduct,
    PublisherProofVerdictView,
};

/// Uniquely owned secret-free typed error surface for `publisher-proof-port/declaration`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublisherProofDeclarationError {
    /// Upstream error from [`boundary_wrappers::secret_wrapper`].
    SecretWrapper(SecretWrapperError),
    /// Upstream error from [`protocol_products::deployment_identity`].
    DeploymentIdentity(DeploymentIdentityError),
    /// Upstream error from [`protocol_products::merkle_commitment`].
    MerkleCommitment(MerkleCommitmentError),
    /// Upstream error from [`protocol_products::key_commitment`].
    KeyCommitment(KeyCommitmentError),
    /// Upstream error from [`protocol_products::intent_and_voucher_forms`].
    IntentAndVoucherForms(IntentAndVoucherFormsError),
    /// Upstream error from [`protocol_products::compatibility_suite`].
    CompatibilitySuite(CompatibilitySuiteError),
    /// Unrecognized boundary text spelling for a closed identifier domain.
    UnknownIdentifierName {
        /// Closed identifier domain whose spelling lookup failed.
        domain: PublisherProofDomain,
        /// Unrecognized text spelling supplied at the boundary.
        unrecognized_name: String,
    },
    /// Unrecognized `u8` wire code (`0_u8` or out-of-range) for a closed identifier domain.
    UnknownU8WireCode {
        /// Closed identifier domain whose wire-code lookup failed.
        domain: PublisherProofDomain,
        /// Unrecognized wire code byte.
        wire_code: u8,
    },
    /// Product canonical encoding byte slice was empty.
    EmptyProductEncoding,
    /// Leading encoding-version byte was unsupported.
    UnsupportedEncodingVersion {
        /// Unsupported leading encoding-version wire byte.
        wire_code: u8,
    },
    /// Encoded byte length exceeded the form descriptor's maximum ceiling.
    EncodingLengthExceedsMaximum {
        /// Actual encoded byte length encountered.
        actual_bytes: usize,
        /// Inclusive maximum permitted encoded byte length.
        max_bytes: usize,
    },
    /// Checked buffer sizing or `u32` length-prefix conversion overflowed.
    EncodingLengthOverflow,
    /// Binary frame terminated before reading required bytes.
    TruncatedEncodingFrame {
        /// Required remaining byte count for the next field.
        expected_remaining_bytes: usize,
        /// Actual remaining byte count available in the frame.
        actual_remaining_bytes: usize,
    },
    /// Extra unread bytes remained after decoding all canonical fields.
    TrailingEncodingBytes {
        /// Count of unexpected trailing bytes after EOF.
        trailing_bytes: usize,
    },
    /// Length-prefixed text field did not contain valid UTF-8.
    InvalidUtf8Field {
        /// Closed UTF-8 field identifier that failed decoding.
        field: PublisherProofUtf8Field,
    },
    /// Re-encoding the decoded typed view differed byte-for-byte from the input frame.
    NonCanonicalReencoding,
    /// Deployment authority posture disagreed with the required posture for `purpose`.
    AuthorityPostureMismatch {
        /// Verification purpose governing the required authority posture.
        purpose: PublisherProofPurpose,
        /// Expected authority posture (`purpose.required_authority_posture()`).
        expected_posture: DeploymentAuthorityPosture,
        /// Actual authority posture supplied.
        actual_posture: DeploymentAuthorityPosture,
    },
    /// Plan or member validity window fell outside `MIN_PROOF_VALIDITY_WINDOW_SECONDS..=MAX_PROOF_VALIDITY_WINDOW_SECONDS`.
    ValidityWindowOutOfBounds {
        /// Supplied validity window in seconds.
        actual_seconds: u64,
        /// Inclusive minimum permitted validity window in seconds.
        min_seconds: u64,
        /// Inclusive maximum permitted validity window in seconds.
        max_seconds: u64,
    },
    /// Declared accepted evidence or emitted verdict form set was empty.
    EmptyDeclaredFormSet,
    /// Declared accepted evidence or emitted verdict form set exceeded `MAX_DECLARED_FORMS_PER_MEMBER`.
    DeclaredFormCountExceedsMaximum {
        /// Actual number of forms declared.
        actual_count: usize,
        /// Inclusive maximum permitted form count per member.
        max_count: usize,
    },
    /// Emitted verdict forms did not form a 1-to-1 bijection with accepted evidence forms.
    EmittedVerdictFormBijectionMismatch,
    /// Member declaration claimed an irreversible side effect in a non-irreversible family.
    IrreversibleSideEffectForbidden,
    /// Member declaration claimed it cannot raise post-admission refusal.
    PostAdmissionRefusalRequired,
    /// Member declaration claimed refusal can follow its own irreversible effect.
    RefusalAfterOwnEffectForbidden,
    /// Member declaration claimed fixed inner family selections.
    InnerFamilySelectionsForbidden,
    /// Evidence form descriptor disagreed with view or accepted receipt form.
    EvidenceFormMismatch {
        /// Expected evidence form descriptor.
        expected_form: PublisherProofEvidenceFormDescriptor,
        /// Actual evidence form descriptor encountered.
        actual_form: PublisherProofEvidenceFormDescriptor,
    },
    /// Verdict form descriptor disagreed with view or accepted receipt form.
    VerdictFormMismatch {
        /// Expected verdict form descriptor.
        expected_form: PublisherProofVerdictFormDescriptor,
        /// Actual verdict form descriptor encountered.
        actual_form: PublisherProofVerdictFormDescriptor,
    },
    /// Principal identifier form descriptor disagreed with expected principal form.
    PrincipalFormMismatch {
        /// Expected principal identifier form descriptor.
        expected_form: PrincipalIdFormDescriptor,
        /// Actual principal identifier form descriptor encountered.
        actual_form: PrincipalIdFormDescriptor,
    },
    /// Proof class disagreed with member or form proof class.
    ProofClassMismatch {
        /// Expected claim proof class.
        expected_class: ClaimProofClassIdentifier,
        /// Actual claim proof class encountered.
        actual_class: ClaimProofClassIdentifier,
    },
    /// Package namespace failed byte-length or `[a-z0-9._-]` validation.
    InvalidPackageNamespace {
        /// Byte length of the rejected namespace.
        byte_length: usize,
    },
    /// Package name failed byte-length or printable non-whitespace ASCII validation.
    InvalidPackageName {
        /// Byte length of the rejected package name.
        byte_length: usize,
    },
    /// Repository URI failed byte-length, `https://` prefix, or printable non-whitespace ASCII validation.
    InvalidRepositoryUri {
        /// Byte length of the rejected repository URI.
        byte_length: usize,
    },
    /// Provenance evidence or verdict carried a non-`SignedSourceStatement` attestation presence.
    ProvenanceRequiresSignedSourceStatement {
        /// Actual attestation presence supplied.
        actual_presence: UpstreamAttestationPresence,
    },
    /// Sigstore provenance evidence carried an unadmitted signature scheme.
    UnadmittedSigstoreSignatureScheme {
        /// Unadmitted signature scheme identifier.
        scheme_id: SignatureSchemeId,
    },
    /// Sigstore bundle payload byte length fell outside `MIN_SIGSTORE_BUNDLE_BYTES..=MAX_SIGSTORE_BUNDLE_BYTES`.
    SigstoreBundleLengthOutOfBounds {
        /// Actual Sigstore bundle byte length.
        actual_bytes: usize,
        /// Inclusive minimum permitted bundle byte length.
        min_bytes: usize,
        /// Inclusive maximum permitted bundle byte length.
        max_bytes: usize,
    },
    /// OAuth provider scope disagreed with the required scope for this evidence form.
    InvalidOAuthProviderScope {
        /// Expected OAuth provider scope.
        expected_scope: OAuthProviderScope,
        /// Actual OAuth provider scope supplied.
        actual_scope: OAuthProviderScope,
    },
    /// OAuth token secret wrapper did not hold `SecretFormDescriptor::VerificationSecret`.
    InvalidOAuthTokenSecretForm {
        /// Actual secret form descriptor carried by the wrapper.
        actual_form: SecretFormDescriptor,
    },
    /// OAuth token secret byte length fell outside `MIN_OAUTH_TOKEN_BYTES..=MAX_OAUTH_TOKEN_BYTES`.
    OAuthTokenLengthOutOfBounds {
        /// Actual OAuth token byte length.
        actual_bytes: usize,
        /// Inclusive minimum permitted OAuth token byte length.
        min_bytes: usize,
        /// Inclusive maximum permitted OAuth token byte length.
        max_bytes: usize,
    },
    /// Presentation or verification Unix timestamp was zero.
    ZeroTimestamp,
    /// Verdict validity span (`expires_at_unix_seconds - verified_at_unix_seconds`) was zero, negative, or exceeded maximum.
    InvalidVerdictValidityWindow {
        /// Verification Unix timestamp in seconds.
        verified_at_unix_seconds: u64,
        /// Expiration Unix timestamp in seconds.
        expires_at_unix_seconds: u64,
    },
    /// Verdict `covered_version_count` fell outside purpose-specific bounds.
    CoveredVersionCountOutOfBounds {
        /// Verification purpose governing covered-version bounds.
        purpose: PublisherProofPurpose,
        /// Actual covered version count supplied.
        actual_count: u32,
        /// Inclusive minimum permitted covered version count.
        min_count: u32,
        /// Inclusive maximum permitted covered version count.
        max_count: u32,
    },
    /// Keyed-digest caller context exceeded `MAX_PRODUCT_DIGEST_CONTEXT_BYTES`.
    DigestContextExceedsMaximum {
        /// Actual context byte length supplied.
        actual_bytes: usize,
        /// Inclusive maximum permitted context byte length.
        max_bytes: usize,
    },
    /// Checked transcript sizing overflowed while constructing a keyed-digest transcript.
    DigestTranscriptLengthOverflow {
        /// Context byte length supplied when sizing overflowed.
        context_bytes: usize,
    },
}

/// Named `proptest` strategy type producing [`PublisherProofEvidenceProduct`] values.
#[cfg(any(test, feature = "test-support"))]
pub type PublisherProofEvidenceProductStrategy = BoxedStrategy<PublisherProofEvidenceProduct>;

/// Named `proptest` strategy type producing [`PublisherProofVerdictProduct`] values.
#[cfg(any(test, feature = "test-support"))]
pub type PublisherProofVerdictProductStrategy = BoxedStrategy<PublisherProofVerdictProduct>;

/// Closed identifier naming every conformance check run by [`super::run_publisher_proof_declaration_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublisherProofConformanceCheck {
    /// Valid evidence product decode round-trip and deterministic re-encoding (`"evidence_valid_round_trip"`, `1`).
    EvidenceValidRoundTrip,
    /// Malformed evidence product fail-closed refusal (`"evidence_malformed_refusal"`, `2`).
    EvidenceMalformedRefusal,
    /// Valid verdict product decode round-trip and deterministic re-encoding (`"verdict_valid_round_trip"`, `3`).
    VerdictValidRoundTrip,
    /// Malformed verdict product fail-closed refusal (`"verdict_malformed_refusal"`, `4`).
    VerdictMalformedRefusal,
}

/// Raw malformed evidence product sample paired with a target [`PublisherProofEvidenceFormDescriptor`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MalformedEvidenceSample {
    /// Target evidence form descriptor under which `raw_encoding` is wrapped.
    pub form_descriptor: PublisherProofEvidenceFormDescriptor,
    /// Non-empty raw encoding byte vector wrapped inside `VerificationSecret` custody during replay.
    pub raw_encoding: Vec<u8>,
}

/// Raw malformed verdict product sample paired with a target [`PublisherProofVerdictFormDescriptor`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MalformedVerdictSample {
    /// Target verdict form descriptor under which `raw_encoding` is wrapped.
    pub form_descriptor: PublisherProofVerdictFormDescriptor,
    /// Raw encoding byte vector wrapped into [`PublisherProofVerdictProduct`] during replay.
    pub raw_encoding: Vec<u8>,
}

/// Closed cloneable conformance sample carried by [`PublisherProofConformanceRegressionCase`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublisherProofConformanceSample {
    /// Valid evidence view encoded via [`PublisherProofEvidenceProduct::try_new`] during replay.
    ValidEvidence(Box<PublisherProofEvidenceView>),
    /// Malformed evidence sample wrapped directly for fail-closed refusal replay.
    MalformedEvidence(MalformedEvidenceSample),
    /// Valid verdict view encoded via [`PublisherProofVerdictProduct::try_new`] during replay.
    ValidVerdict(Box<PublisherProofVerdictView>),
    /// Malformed verdict sample wrapped directly for fail-closed refusal replay.
    MalformedVerdict(MalformedVerdictSample),
}

/// Persisted conformance regression fixture replayed ahead of seeded `proptest` generation.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublisherProofConformanceRegressionCase {
    /// Target conformance check governing expected round-trip or refusal behavior.
    pub check: PublisherProofConformanceCheck,
    /// Sample payload replayed against `check`.
    pub sample: PublisherProofConformanceSample,
}

/// Reduced fuzz-persisted regression input replayed against untrusted [`super`] boundary intakes.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PublisherProofDeclarationFuzzRegressionCase {
    /// Reduced raw fuzz input byte vector replayed by the unit tests.
    pub raw_input: Vec<u8>,
}

/// Stateless collaborator slot for [`super::run_publisher_proof_declaration_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PublisherProofConformanceDeps;

/// Seed and sample-count control parameters for [`super::run_publisher_proof_declaration_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PublisherProofConformanceParams {
    /// Number of seeded `proptest` samples executed per form strategy.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` generation.
    pub seed: [u8; 32],
}

/// Persisted regression-replay payload for [`super::run_publisher_proof_declaration_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublisherProofConformancePayload {
    /// Persisted regression fixtures replayed ahead of seeded `proptest` cases.
    pub regression_cases: Vec<PublisherProofConformanceRegressionCase>,
}

/// Success return value of [`super::run_publisher_proof_declaration_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PublisherProofConformanceSuccessReturn {
    /// Total count of verified regression fixtures and generated samples.
    pub cases_verified: usize,
}

/// Typed conformance violation returned by [`super::run_publisher_proof_declaration_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublisherProofConformanceError {
    /// A valid evidence or verdict sample failed `decode_receipt` under its declared form descriptor.
    ValidSampleDecodeFailed {
        /// Failing conformance check.
        check: PublisherProofConformanceCheck,
        /// Underlying declaration error returned by decoding or encoding.
        error: PublisherProofDeclarationError,
    },
    /// Re-encoding a decoded valid evidence or verdict view failed or differed from the original product.
    NonDeterministicReencode {
        /// Failing conformance check.
        check: PublisherProofConformanceCheck,
    },
    /// A malformed evidence or verdict sample unexpectedly succeeded in `decode_receipt`.
    MalformedSampleAccepted {
        /// Failing conformance check.
        check: PublisherProofConformanceCheck,
    },
}

/// Two-arm return type of [`super::run_publisher_proof_declaration_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type PublisherProofConformanceReturn =
    Result<PublisherProofConformanceSuccessReturn, PublisherProofConformanceError>;

/// Standalone function pointer type for [`super::run_publisher_proof_declaration_form_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type PublisherProofConformanceFn = fn(
    &PublisherProofConformanceDeps,
    PublisherProofConformanceParams,
    PublisherProofConformancePayload,
) -> PublisherProofConformanceReturn;
