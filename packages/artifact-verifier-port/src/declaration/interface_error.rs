//! Public thread-safe secret-free error surface and `test-support` conformance-runner types for [`super`].

#[cfg(any(test, feature = "test-support"))]
use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::key_commitment::KeyCommitmentError;

use super::interface::{
    ArtifactProvenanceFormDescriptor, ArtifactTargetOs, ArtifactVerifierDomain,
    ArtifactVerifierIdentifier, ArtifactVerifierRequiredSlotSet, NativeArtifactRole,
    SignedArtifactBundleFormDescriptor, VerifiedArtifactAttestationFormDescriptor,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface_products::{
    ArtifactProvenanceBundle, SignedArtifactBundle, VerifiedArtifactAttestation,
};

/// Uniquely owned thread-safe secret-free error returned across [`super`] boundary admissions, form encoders, receipt decoders, fingerprinters, plan parameters, and member declarations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArtifactVerifierDeclarationError {
    /// Upstream `SecretWrapper` refusal surfaced unchanged.
    SecretWrapper(SecretWrapperError),
    /// Upstream `SingleUseWrapper` refusal surfaced unchanged.
    SingleUseWrapper(SingleUseWrapperError),
    /// Upstream `IdempotencyPrimitiveError` refusal surfaced unchanged.
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Upstream `DeploymentIdentityError` refusal surfaced unchanged.
    DeploymentIdentity(DeploymentIdentityError),
    /// Upstream `KeyCommitmentError` refusal surfaced unchanged.
    KeyCommitment(KeyCommitmentError),
    /// Canonical product byte encoding was empty (`0` bytes).
    EmptyProductEncoding,
    /// Canonical product byte encoding exceeded its pre-parse maximum ceiling.
    ProductEncodingExceedsMaximum {
        /// Inclusive protocol maximum byte length.
        max_bytes: usize,
        /// Presented byte length.
        actual_bytes: usize,
    },
    /// Canonical product byte encoding was shorter than its declared header or payload length.
    TruncatedEncodingFrame {
        /// Minimum required frame byte length.
        expected_min_bytes: usize,
        /// Presented byte length.
        actual_bytes: usize,
    },
    /// Canonical product byte encoding carried unexpected trailing bytes past the declared frame end.
    TrailingEncodingBytes {
        /// Exact expected canonical frame byte length.
        expected_bytes: usize,
        /// Presented byte length.
        actual_bytes: usize,
    },
    /// Checked integer conversion or addition overflowed while computing canonical frame dimensions.
    EncodingLengthOverflow,
    /// Leading canonical encoding-version wire byte was unrecognized.
    UnsupportedEncodingVersion {
        /// Unrecognized leading `u8` encoding-version wire code.
        wire_code: u8,
    },
    /// Boundary string did not match any canonical spelling in `domain`.
    UnknownIdentifierName {
        /// Closed identifier or form-descriptor domain queried.
        domain: ArtifactVerifierDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code did not match any closed variant in `domain`.
    UnknownWireCode {
        /// Closed identifier or form-descriptor domain queried.
        domain: ArtifactVerifierDomain,
        /// Unrecognized `u8` wire code.
        wire_code: u8,
    },
    /// Caller-supplied `keyed_digest` context exceeded `MAX_PRODUCT_DIGEST_CONTEXT_BYTES`.
    DigestContextExceedsMaximum {
        /// Presented caller context length in bytes.
        actual_bytes: usize,
        /// Inclusive maximum context length in bytes.
        max_bytes: usize,
    },
    /// Checked `keyed_digest` transcript sizing overflowed `u32` or `usize`.
    DigestTranscriptLengthOverflow {
        /// Presented caller context byte length.
        context_bytes: usize,
        /// Presented product encoding byte length.
        encoding_bytes: usize,
    },
    /// All-zero `0.0.0+0` release version was refused.
    ZeroReleaseVersion,
    /// All-zero `64`-byte trusted signer key commitment was refused.
    ZeroTrustedSignerKeyCommitment,
    /// Zero Unix millisecond timestamp in a [`super::SignerKeyTrustRuleSpec`] was refused.
    ZeroKeyValidityTimestamp,
    /// Retired signer key rule had `retired_at_unix_millis < valid_from_unix_millis`.
    KeyRetirementPrecedesValidity {
        /// Declared validity start timestamp in Unix milliseconds.
        valid_from_unix_millis: u64,
        /// Declared retirement timestamp in Unix milliseconds.
        retired_at_unix_millis: u64,
    },
    /// `SagaRun`-scoped idempotency key was refused at an artifact-verifier stage execution boundary.
    SagaRunScopeKeyRefused,
    /// Presented [`super::SignedArtifactBundle`] carried a different form descriptor than `accepted_form`.
    SignedBundleFormMismatch {
        /// Form descriptor required by the consumer.
        expected_form: SignedArtifactBundleFormDescriptor,
        /// Form descriptor carried on the bundle.
        actual_form: SignedArtifactBundleFormDescriptor,
    },
    /// Presented [`super::ArtifactProvenanceBundle`] carried a different form descriptor than `accepted_form`.
    ProvenanceFormMismatch {
        /// Form descriptor required by the consumer.
        expected_form: ArtifactProvenanceFormDescriptor,
        /// Form descriptor carried on the provenance bundle.
        actual_form: ArtifactProvenanceFormDescriptor,
    },
    /// Presented [`super::VerifiedArtifactAttestation`] carried a different form descriptor than `accepted_form`.
    VerifiedAttestationFormMismatch {
        /// Form descriptor required by the consumer.
        expected_form: VerifiedArtifactAttestationFormDescriptor,
        /// Form descriptor carried on the attestation.
        actual_form: VerifiedArtifactAttestationFormDescriptor,
    },
    /// Target host OS is not admitted by `verifier`.
    TargetOsUnsupportedByVerifier {
        /// Verifier member identifier.
        verifier: ArtifactVerifierIdentifier,
        /// Unsupported target host operating system.
        target_os: ArtifactTargetOs,
    },
    /// Native artifact role is incompatible with `form_descriptor`.
    ArtifactRoleDisallowedForAttestationForm {
        /// Verified-attestation form descriptor.
        form_descriptor: VerifiedArtifactAttestationFormDescriptor,
        /// Incompatible native artifact role.
        artifact_role: NativeArtifactRole,
    },
    /// Candidate binary byte length lay outside `min_bytes..=max_bytes`.
    ArtifactByteLengthOutOfBounds {
        /// Inclusive minimum byte length.
        min_bytes: u64,
        /// Inclusive maximum byte length.
        max_bytes: u64,
        /// Presented byte length.
        actual_bytes: u64,
    },
    /// Raw signature-bundle payload length lay outside `min_bytes..=max_bytes`.
    SignatureBundleLengthOutOfBounds {
        /// Inclusive minimum byte length.
        min_bytes: usize,
        /// Inclusive maximum byte length.
        max_bytes: usize,
        /// Presented byte length.
        actual_bytes: usize,
    },
    /// Raw provenance payload length lay outside `min_bytes..=max_bytes`.
    ProvenancePayloadLengthOutOfBounds {
        /// Inclusive minimum byte length.
        min_bytes: usize,
        /// Inclusive maximum byte length.
        max_bytes: usize,
        /// Presented byte length.
        actual_bytes: usize,
    },
    /// All-zero `64`-byte candidate artifact `SHA-512` digest was refused.
    ZeroArtifactDigest,
    /// All-zero `64`-byte bundle or attestation signer key commitment was refused.
    ZeroBundleSignerCommitment,
    /// All-zero `64`-byte provenance signed-bundle digest was refused.
    ZeroProvenanceBundleDigest,
    /// All-zero `64`-byte compatibility-suite digest was refused.
    ZeroCompatibilitySuiteDigest,
    /// Zero signing timestamp in a provenance bundle was refused.
    ZeroSigningTimestamp,
    /// Zero transparency-log or stapled-ticket sequence in a provenance bundle was refused.
    ZeroProvenanceSequence,
    /// Zero pre-execution verification timestamp in an attestation was refused.
    ZeroVerificationTimestamp,
    /// Revoked signer key lifecycle state was refused inside a [`super::VerifiedArtifactAttestation`].
    RevokedSignerInVerifiedAttestation,
    /// `RequireStrictUpgrade` downgrade policy was supplied without an `installed_version_floor`.
    StrictUpgradeRequiresInstalledFloor,
    /// `ArtifactVerifierPlanParams::trusted_signers` was empty.
    EmptyTrustedSignerMap,
    /// `ArtifactVerifierPlanParams::trusted_signers` exceeded `MAX_TRUSTED_SIGNER_KEYS`.
    TrustedSignerCountExceedsMaximum {
        /// Inclusive maximum trusted signer count.
        max_keys: usize,
        /// Presented trusted signer count.
        actual_keys: usize,
    },
    /// Every entry in `ArtifactVerifierPlanParams::trusted_signers` was `Revoked`.
    TrustedSignerMapContainsOnlyRevokedKeys,
    /// Stage plan `max_artifact_bytes` lay outside `MIN_VERIFIED_ARTIFACT_BYTES..=MAX_VERIFIED_ARTIFACT_BYTES`.
    PlanArtifactCeilingOutOfBounds {
        /// Protocol upper bound.
        max_allowed: u64,
        /// Presented stage ceiling.
        actual_bytes: u64,
    },
    /// Stage plan `max_signature_bundle_bytes` lay outside `MIN_SIGNATURE_BUNDLE_BYTES..=MAX_SIGNATURE_BUNDLE_BYTES`.
    PlanSignatureBundleCeilingOutOfBounds {
        /// Protocol upper bound.
        max_allowed: usize,
        /// Presented stage ceiling.
        actual_bytes: usize,
    },
    /// Stage plan `max_provenance_payload_bytes` lay outside `MIN_PROVENANCE_PAYLOAD_BYTES..=MAX_PROVENANCE_PAYLOAD_BYTES`.
    PlanProvenanceCeilingOutOfBounds {
        /// Protocol upper bound.
        max_allowed: usize,
        /// Presented stage ceiling.
        actual_bytes: usize,
    },
    /// Required slot or relation set in [`super::ArtifactVerifierDeclaration`] was empty.
    EmptyDeclarationSlotSet {
        /// Closed identifier of the empty required declaration set.
        required_set: ArtifactVerifierRequiredSlotSet,
    },
    /// Declared bundle form requires a different [`ArtifactVerifierIdentifier`] than `declared_verifier`.
    BundleFormBelongsToDifferentVerifier {
        /// Verifier identifier declared on the member declaration.
        declared_verifier: ArtifactVerifierIdentifier,
        /// Incompatible bundle form descriptor.
        bundle_form: SignedArtifactBundleFormDescriptor,
    },
    /// Declared provenance form's compatible bundle form was absent from `accepted_bundle_forms`.
    ProvenanceFormLacksAcceptedBundleForm {
        /// Declared provenance form descriptor.
        provenance_form: ArtifactProvenanceFormDescriptor,
        /// Compatible bundle form missing from `accepted_bundle_forms`.
        required_bundle_form: SignedArtifactBundleFormDescriptor,
    },
    /// Member declaration supplied a non-canonical [`super::VerifiedAttestationSlotInheritance`].
    NonCanonicalOutputInheritance,
}

/// Closed identifier naming every conformance check executed by [`super::run_artifact_verifier_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactVerifierConformanceCheck {
    /// Valid product `decode_receipt` round-trip check.
    ValidRoundTrip,
    /// Deterministic canonical re-encoding byte-equality check.
    DeterministicReencode,
    /// Domain-separated `keyed_digest` uniqueness across products and form descriptors.
    DomainSeparatedKeyedDigest,
    /// Malformed canonical encoding refusal check.
    MalformedRejected,
}

/// Closed boundary-product sample carried inside an [`ArtifactVerifierDeclarationRegressionCase`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ArtifactVerifierProductSample {
    /// Owned [`SignedArtifactBundle`] sample.
    SignedBundle(SignedArtifactBundle),
    /// Owned [`ArtifactProvenanceBundle`] sample.
    ProvenanceBundle(ArtifactProvenanceBundle),
    /// Owned [`VerifiedArtifactAttestation`] sample.
    VerifiedAttestation(VerifiedArtifactAttestation),
}

/// Persisted product-form regression fixture replayed ahead of seeded `proptest` generation.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ArtifactVerifierDeclarationRegressionCase {
    /// Target conformance check governing expected outcome.
    pub check: ArtifactVerifierConformanceCheck,
    /// Product wrapper instance replayed against `check`.
    pub sample: ArtifactVerifierProductSample,
}

/// Stateless collaborator dependencies slot for [`super::run_artifact_verifier_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArtifactVerifierDeclarationConformanceDeps;

/// Seed, sample-count, and check-selection parameters for [`super::run_artifact_verifier_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactVerifierDeclarationConformanceParams {
    /// Number of seeded `proptest` cases executed per closed form-descriptor strategy.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` generation.
    pub seed: [u8; 32],
    /// Ordered set of conformance checks executed in deterministic `BTreeSet` order.
    pub checks: BTreeSet<ArtifactVerifierConformanceCheck>,
}

/// Persisted regression-replay payload for [`super::run_artifact_verifier_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactVerifierDeclarationConformancePayload {
    /// Persisted regression fixtures replayed before `proptest` generation.
    pub regression_cases: Vec<ArtifactVerifierDeclarationRegressionCase>,
}

/// Success return value of [`super::run_artifact_verifier_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArtifactVerifierDeclarationConformanceSuccessReturn {
    /// Total number of persisted regressions, boundary fixtures, and seeded `proptest` samples verified.
    pub cases_verified: usize,
}

/// Typed conformance violation returned by [`super::run_artifact_verifier_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArtifactVerifierDeclarationConformanceError {
    /// A valid-form sample failed `decode_receipt`, `try_new`, or `keyed_digest`.
    ValidSampleDecodeFailed {
        /// Violated conformance check.
        check: ArtifactVerifierConformanceCheck,
        /// Failing or minimized regression fixture.
        minimized_regression: ArtifactVerifierDeclarationRegressionCase,
        /// Underlying typed declaration error.
        error: ArtifactVerifierDeclarationError,
    },
    /// Re-encoding the decoded typed view produced different canonical bytes.
    NonDeterministicReencode {
        /// Violated conformance check.
        check: ArtifactVerifierConformanceCheck,
        /// Failing or minimized regression fixture.
        minimized_regression: ArtifactVerifierDeclarationRegressionCase,
        /// Original encoded byte length.
        first_byte_length: usize,
        /// Re-encoded byte length.
        second_byte_length: usize,
    },
    /// Distinct caller contexts or distinct products produced colliding `keyed_digest` outputs.
    KeyedDigestDomainCollision {
        /// Violated conformance check.
        check: ArtifactVerifierConformanceCheck,
        /// Failing or minimized regression fixture.
        minimized_regression: ArtifactVerifierDeclarationRegressionCase,
    },
    /// A malformed-encoding sample unexpectedly succeeded under `decode_receipt`.
    MalformedSampleAccepted {
        /// Violated conformance check.
        check: ArtifactVerifierConformanceCheck,
        /// Failing or minimized regression fixture.
        minimized_regression: ArtifactVerifierDeclarationRegressionCase,
    },
    /// Checked sample counter overflowed `usize`.
    SampleCounterOverflow {
        /// Active conformance check when counter overflow occurred.
        check: ArtifactVerifierConformanceCheck,
    },
}

/// Two-arm return type for [`super::run_artifact_verifier_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type ArtifactVerifierDeclarationConformanceReturn = Result<
    ArtifactVerifierDeclarationConformanceSuccessReturn,
    ArtifactVerifierDeclarationConformanceError,
>;

/// Standalone function-pointer type matching [`super::run_artifact_verifier_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type ArtifactVerifierDeclarationConformanceFn =
    fn(
        &ArtifactVerifierDeclarationConformanceDeps,
        ArtifactVerifierDeclarationConformanceParams,
        ArtifactVerifierDeclarationConformancePayload,
    ) -> ArtifactVerifierDeclarationConformanceReturn;
