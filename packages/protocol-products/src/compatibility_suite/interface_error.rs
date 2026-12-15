//! Uniquely owned thread-safe secret-free [`CompatibilitySuiteError`] surface and `test-support` strategy, relational-pair, and four-slot conformance types for [`super`].

use canonical_codec::field_frame::CanonicalCodecError;
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;

use crate::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, CredentialFormsError, IdentityScope,
};
use crate::delivery_statements::{DeliveryStatementVersion, DeliveryStatementsError, VerifierForm};
use crate::deployment_identity::{
    CompatibilitySuiteId, ContentTermsFormDescriptor, DeploymentIdentityError, ParameterSetDigest,
    PrincipalIdFormDescriptor,
};
use crate::envelope_and_pop_forms::{EnvelopeAlgebraIdentifier, EnvelopeFormsError};
use crate::key_commitment::{KeyCommitmentError, PqKeyCommitmentFormDescriptor, SignatureSchemeId};
use crate::merkle_commitment::{
    CommitmentSchemeId, MerkleCommitmentError, PlaintextRootDisclosureMode,
};
use crate::piece_geometry::{CounterLayout, PieceGeometryError};
use crate::swarm_locators::SwarmLocatorsError;

use super::interface::{
    CompatibilityStatementFormDescriptor, CompatibilitySuiteDomain, DeploymentAuthorityPosture,
    DeploymentHashCardFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
    SuiteChainFormsIdentifier, SuiteEnvelopeConstructionIdentifier, SuiteHashToScalarIdentifier,
    SuiteKdfIdentifier, SuiteKemConstructionIdentifier, SuiteProofConstructionIdentifier,
    SuiteTargetGroupEncodingIdentifier,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface_hash_card::DeploymentHashCardProduct;
#[cfg(any(test, feature = "test-support"))]
use super::interface_products::{CompatibilityStatementProduct, ReleaseCompatibilitySetProduct};

/// Uniquely owned thread-safe secret-free error surface for [`super`] (`Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw untrusted payload bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompatibilitySuiteError {
    /// Underlying canonical `FieldFrameSchema`, `FieldFrame`, or `EvmAbiCodec` error carried unchanged.
    CanonicalCodec(CanonicalCodecError),
    /// Underlying [`crate::deployment_identity`] product or tier error carried unchanged.
    DeploymentIdentity(DeploymentIdentityError),
    /// Underlying [`crate::piece_geometry`] product or geometry error carried unchanged.
    PieceGeometry(PieceGeometryError),
    /// Underlying [`crate::merkle_commitment`] commitment or Option C1 error carried unchanged.
    MerkleCommitment(MerkleCommitmentError),
    /// Underlying [`crate::key_commitment`] anchor or signature-scheme error carried unchanged.
    KeyCommitment(KeyCommitmentError),
    /// Underlying [`crate::swarm_locators`] locator error carried unchanged.
    SwarmLocators(SwarmLocatorsError),
    /// Underlying [`crate::credential_forms`] identifier error carried unchanged.
    CredentialForms(CredentialFormsError),
    /// Underlying [`crate::envelope_and_pop_forms`] identifier error carried unchanged.
    EnvelopeForms(EnvelopeFormsError),
    /// Underlying [`crate::delivery_statements`] identifier error carried unchanged.
    DeliveryStatements(DeliveryStatementsError),
    /// Product encoding buffer was empty (`0` bytes), lacking the `1`-byte [`super::CompatibilitySuiteEncodingVersion`] wire tag (`XA-01@v2`).
    EmptyProductEncoding,
    /// Leading `1`-byte [`super::CompatibilitySuiteEncodingVersion`] wire code was `0_u8` or unsupported (`XA-01@v2`).
    UnsupportedEncodingVersion {
        /// Rejected leading encoding-version wire byte.
        wire_code: u8,
    },
    /// Unrecognized identifier or form-descriptor boundary spelling.
    UnknownIdentifierName {
        /// Closed domain owning the target identifier set.
        domain: CompatibilitySuiteDomain,
        /// Unrecognized boundary spelling supplied by the caller.
        unrecognized_name: String,
    },
    /// Unrecognized `u8` boundary wire code.
    UnknownU8WireCode {
        /// Closed domain owning the target `u8` wire-code set.
        domain: CompatibilitySuiteDomain,
        /// Unrecognized `u8` wire code.
        wire_code: u8,
    },
    /// Compatibility-statement form descriptor disagreed with the view or accepted receipt form.
    CompatibilityStatementFormMismatch {
        /// Expected [`CompatibilityStatementFormDescriptor`].
        expected_form: CompatibilityStatementFormDescriptor,
        /// Actual [`CompatibilityStatementFormDescriptor`] encountered.
        actual_form: CompatibilityStatementFormDescriptor,
    },
    /// KEM construction or [`CredentialForm`] is incompatible with the target statement form (`IC-05`, `CR-06`).
    IncompatibleKemForStatementForm {
        /// Target compatibility-statement form descriptor.
        statement_form: CompatibilityStatementFormDescriptor,
        /// Rejected KEM construction identifier.
        kem_construction: SuiteKemConstructionIdentifier,
        /// Rejected credential form.
        credential_form: CredentialForm,
    },
    /// Statement [`IdentityScope`] disagreed with `credential_form.identity_scope()`.
    IdentityScopeMismatch {
        /// Expected [`IdentityScope`] projected from `credential_form`.
        expected_scope: IdentityScope,
        /// Actual [`IdentityScope`] encountered.
        actual_scope: IdentityScope,
    },
    /// Statement [`AlgebraicCapabilityChoice`] disagreed with `credential_form.capability_choice()`.
    CapabilityChoiceMismatch {
        /// Expected [`AlgebraicCapabilityChoice`] projected from `credential_form`.
        expected_choice: AlgebraicCapabilityChoice,
        /// Actual [`AlgebraicCapabilityChoice`] encountered.
        actual_choice: AlgebraicCapabilityChoice,
    },
    /// Envelope construction or [`EnvelopeAlgebraIdentifier`] (including `Q17g` pairwise channels) is incompatible with `credential_form` (`IC-05`, `CR-06`).
    IncompatibleEnvelopeForCredentialForm {
        /// Envelope construction identifier encountered.
        envelope_construction: SuiteEnvelopeConstructionIdentifier,
        /// Envelope algebra identifier encountered.
        envelope_algebra: EnvelopeAlgebraIdentifier,
        /// Target credential form.
        credential_form: CredentialForm,
    },
    /// Proof construction, [`VerifierForm`], or [`DeliveryStatementVersion`] is incompatible with `credential_form` (`IC-05`, `CR-06`).
    IncompatibleProofForCredentialForm {
        /// Proof construction identifier encountered.
        proof_construction: SuiteProofConstructionIdentifier,
        /// Verifier form encountered.
        verifier_form: VerifierForm,
        /// Delivery-statement version encountered.
        statement_version: DeliveryStatementVersion,
        /// Target credential form.
        credential_form: CredentialForm,
    },
    /// KDF is disallowed for `capability_choice` under Option H1 (`Blake3Keyed` on lattice/hybrid suites).
    DisallowedKdfForCapabilityChoice {
        /// Disallowed [`SuiteKdfIdentifier`].
        kdf: SuiteKdfIdentifier,
        /// Suite [`AlgebraicCapabilityChoice`].
        capability_choice: AlgebraicCapabilityChoice,
    },
    /// Commitment scheme is disallowed for `capability_choice` under Option H1 (`Blake3Bao1k` on lattice/hybrid suites).
    DisallowedCommitmentSchemeForCapabilityChoice {
        /// Disallowed [`CommitmentSchemeId`].
        commitment_scheme: CommitmentSchemeId,
        /// Suite [`AlgebraicCapabilityChoice`].
        capability_choice: AlgebraicCapabilityChoice,
    },
    /// Chain-forms profile is disallowed for `capability_choice` (`ChainPq` on purely classical `Bls12_381`/`Bn254` suites).
    DisallowedChainFormsForCapabilityChoice {
        /// Disallowed [`SuiteChainFormsIdentifier`].
        chain_forms: SuiteChainFormsIdentifier,
        /// Suite [`AlgebraicCapabilityChoice`].
        capability_choice: AlgebraicCapabilityChoice,
    },
    /// Pairing hash-to-scalar collaborator is disallowed for `capability_choice` (`Keccak256` on `HybridDualCombiner` or `CShake256Wide` on `ClassicalPairingLaunch`, `IC-05@v2`, `CR-06@v2`).
    DisallowedHashToScalarForCapabilityChoice {
        /// Disallowed [`SuiteHashToScalarIdentifier`].
        hash_to_scalar: SuiteHashToScalarIdentifier,
        /// Suite [`AlgebraicCapabilityChoice`].
        capability_choice: AlgebraicCapabilityChoice,
    },
    /// Pairing `Fp12` target-group encoding disagreed with the suite's pairing curve (`BLS12-381` vs `BN254`).
    IncompatibleTargetGroupEncoding {
        /// Mismatched [`SuiteTargetGroupEncodingIdentifier`].
        target_group_encoding: SuiteTargetGroupEncodingIdentifier,
        /// Suite [`AlgebraicCapabilityChoice`].
        capability_choice: AlgebraicCapabilityChoice,
    },
    /// Release compatibility-set form descriptor disagreed with the view or accepted receipt form.
    ReleaseCompatibilitySetFormMismatch {
        /// Expected [`ReleaseCompatibilitySetFormDescriptor`].
        expected_form: ReleaseCompatibilitySetFormDescriptor,
        /// Actual [`ReleaseCompatibilitySetFormDescriptor`] encountered.
        actual_form: ReleaseCompatibilitySetFormDescriptor,
    },
    /// Release compatibility-set `bytes64` `release_set_digest` was all-zero (`IC-09`, `XA-01`).
    ZeroReleaseSetDigest,
    /// Release compatibility-set statement count fell outside `1..=MAX_RELEASE_ADMITTED_SUITES`.
    ReleaseSuiteCountOutOfBounds {
        /// Inclusive minimum admitted statement count (`1`).
        min_suites: usize,
        /// Inclusive maximum admitted statement count (`64`).
        max_suites: usize,
        /// Actual statement count encountered.
        actual_suites: usize,
    },
    /// Two entries in a release compatibility set shared the same [`CompatibilitySuiteId`] (`IC-09`).
    DuplicateSuiteIdInReleaseSet {
        /// Duplicated [`CompatibilitySuiteId`].
        suite_id: CompatibilitySuiteId,
    },
    /// Release compatibility-set entries were not ordered in strictly ascending `suite_id` byte order.
    UnsortedReleaseCompatibilitySet,
    /// `DualStage` lacked either an admitted classical `Evm` statement or an admitted post-quantum `ChainPq` statement (`IC-09@v2`).
    ReleaseSetMissingRequiredStageCoverage {
        /// Release-set form whose stage-coverage requirement failed.
        release_form: ReleaseCompatibilitySetFormDescriptor,
    },
    /// `PostQuantumOnly` included a classical pairing-only suite (`IC-09@v2`).
    ClassicalSuiteDisallowedInPostQuantumRelease {
        /// Disallowed classical suite's [`CompatibilitySuiteId`].
        suite_id: CompatibilitySuiteId,
    },
    /// Candidate compatibility statement's `suite_id` is absent from the release's admitted compatibility set (`IC-09`).
    StatementNotAdmittedByRelease {
        /// Rejected candidate [`CompatibilitySuiteId`].
        rejected_suite_id: CompatibilitySuiteId,
        /// Rejected candidate [`CompatibilityStatementFormDescriptor`].
        statement_form: CompatibilityStatementFormDescriptor,
    },
    /// Candidate statement matched a release `suite_id` with differing form descriptor, member identifier, or value identifier (`IC-09`).
    ReleaseSetSuiteIdCollision {
        /// Colliding candidate [`CompatibilitySuiteId`].
        rejected_suite_id: CompatibilitySuiteId,
        /// Colliding candidate [`CompatibilityStatementFormDescriptor`].
        statement_form: CompatibilityStatementFormDescriptor,
    },
    /// Deployment hash-card form descriptor disagreed with the view or accepted receipt form.
    DeploymentHashCardFormMismatch {
        /// Expected [`DeploymentHashCardFormDescriptor`].
        expected_form: DeploymentHashCardFormDescriptor,
        /// Actual [`DeploymentHashCardFormDescriptor`] encountered.
        actual_form: DeploymentHashCardFormDescriptor,
    },
    /// Deployment authority posture disagreed with `hash_card_form.authority_posture()`.
    AuthorityPostureMismatch {
        /// Expected [`DeploymentAuthorityPosture`].
        expected_posture: DeploymentAuthorityPosture,
        /// Actual [`DeploymentAuthorityPosture`] encountered.
        actual_posture: DeploymentAuthorityPosture,
    },
    /// `FirstFinderEscrowPublic` carried a non-`IdentityScope::Asset` compatibility statement (`CR-06@v2`, `LI-01@v2`).
    FirstFinderEscrowRequiresAssetScope {
        /// Disallowed [`IdentityScope`] (`IdentityScope::Entitlement`).
        actual_scope: IdentityScope,
    },
    /// `FirstFinderEscrowPublic` had `is_priced == true` instead of `$0.00` free escrow (`LI-01@v2`).
    FirstFinderEscrowMustBeZeroPrice,
    /// Option C1 plaintext-root disclosure mode is disallowed by `form_descriptor`.
    DisclosureModeDisallowedForHashCardForm {
        /// Target [`DeploymentHashCardFormDescriptor`].
        form_descriptor: DeploymentHashCardFormDescriptor,
        /// Disallowed [`PlaintextRootDisclosureMode`].
        actual_mode: PlaintextRootDisclosureMode,
    },
    /// Confidential `Keyed` or `Absent` disclosure was paired with non-`ChainPq` chain forms or non-lattice capability choice (`CR-06@v2`, `IC-05@v2`).
    ConfidentialDisclosureRequiresPostQuantumChainAndLattice {
        /// Attempted confidential [`PlaintextRootDisclosureMode`].
        actual_mode: PlaintextRootDisclosureMode,
        /// Suite [`SuiteChainFormsIdentifier`].
        chain_forms: SuiteChainFormsIdentifier,
        /// Suite [`AlgebraicCapabilityChoice`].
        capability_choice: AlgebraicCapabilityChoice,
    },
    /// Priced classical `Base` (`!uses_lattice_algebra()`) deployment did not carry [`ContentTermsFormDescriptor::ProjectPackage`] (`LI-01@v2`).
    ClassicalBasePricedDeploymentRequiresProjectTerms {
        /// Rejected [`ContentTermsFormDescriptor`].
        content_terms_form: ContentTermsFormDescriptor,
    },
    /// `ContentTermsFormDescriptor` is disallowed by `hash_card_form` (`LI-01`).
    ContentTermsFormDisallowedForHashCardForm {
        /// Target [`DeploymentHashCardFormDescriptor`].
        hash_card_form: DeploymentHashCardFormDescriptor,
        /// Disallowed [`ContentTermsFormDescriptor`].
        content_terms_form: ContentTermsFormDescriptor,
    },
    /// Cipher counter layout disagreed across `counter_layout`, `initialization_vector`, or `piece_geometry`.
    CounterLayoutMismatch {
        /// Expected [`CounterLayout`].
        expected_layout: CounterLayout,
        /// Actual [`CounterLayout`] encountered.
        actual_layout: CounterLayout,
    },
    /// Initialization-vector slice byte length disagreed with `counter_layout` (`8` vs `12` B).
    InvalidInitializationVectorLength {
        /// Governing [`CounterLayout`].
        counter_layout: CounterLayout,
        /// Required IV byte width (`8` or `12`).
        expected_bytes: usize,
        /// Actual slice byte length supplied.
        actual_bytes: usize,
    },
    /// Initialization vector was all-zero (`CR-06`, `XA-01`).
    ZeroInitializationVector,
    /// Deployment or object `CommitmentSchemeId` disagreed with the compatibility statement's commitment scheme.
    CommitmentSchemeMismatch {
        /// Statement [`CommitmentSchemeId`].
        statement_scheme: CommitmentSchemeId,
        /// Mismatched [`CommitmentSchemeId`] encountered.
        actual_scheme: CommitmentSchemeId,
    },
    /// `tau_soft_seconds` or `tau_wallet_seconds` fell outside `1..=MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS`.
    AttemptFreshnessWindowOutOfBounds {
        /// Rejected freshness window in seconds.
        window_seconds: u32,
        /// Inclusive upper bound (`MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS`, `86_400`).
        max_seconds: u32,
    },
    /// Contract or authority [`PrincipalIdFormDescriptor`] disagreed with `statement.chain_forms().principal_form()`.
    PrincipalFormMismatch {
        /// Expected [`PrincipalIdFormDescriptor`].
        expected_form: PrincipalIdFormDescriptor,
        /// Mismatched [`PrincipalIdFormDescriptor`] encountered.
        actual_form: PrincipalIdFormDescriptor,
    },
    /// Decoded wire principal byte slice violated exact `20`-byte (`EvmBytes20`) or `64`-byte (`ProtocolBytes64`) width.
    InvalidPrincipalByteWidth {
        /// Declared [`PrincipalIdFormDescriptor`].
        form_descriptor: PrincipalIdFormDescriptor,
        /// Actual decoded byte length (`21..=63` or mismatched endpoint).
        actual_bytes: usize,
    },
    /// `authority_pq_key_commitment` carried a rotated rather than compact [`PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`] form.
    NonInitialPqAnchorForm {
        /// Non-initial [`PqKeyCommitmentFormDescriptor`] encountered.
        actual_form: PqKeyCommitmentFormDescriptor,
    },
    /// Ciphertext or sidecar swarm-locator count fell outside `1..=MAX_LOCATORS_PER_SWARM_OBJECT`.
    SwarmLocatorCountOutOfBounds {
        /// Inclusive minimum locator count (`1`).
        min_locators: usize,
        /// Inclusive maximum locator count (`8`).
        max_locators: usize,
        /// Actual locator count encountered.
        actual_locators: usize,
    },
    /// Duplicate swarm locator appeared within the same ciphertext or sidecar locator list.
    DuplicateSwarmLocator,
    /// Ciphertext locator did not bind `DeploymentCiphertext { deployment_id, object_root: ciphertext_root }` under `deployment_commitment_scheme`.
    CiphertextLocatorTargetMismatch,
    /// Live parameter-set sidecar count fell outside `1..=MAX_HASH_CARD_LIVE_PARAMETER_SETS`.
    LiveSidecarCountOutOfBounds {
        /// Inclusive minimum sidecar count (`1`).
        min_sidecars: usize,
        /// Inclusive maximum sidecar count (`32`).
        max_sidecars: usize,
        /// Actual sidecar count encountered.
        actual_sidecars: usize,
    },
    /// Two live sidecar bindings shared the same [`ParameterSetDigest`].
    DuplicateLiveParameterSetSidecar {
        /// Duplicated [`ParameterSetDigest`].
        parameter_set_digest: ParameterSetDigest,
    },
    /// Sidecar locator did not bind `DeploymentSidecar { deployment_id, parameter_set_digest, object_root: sidecar_root }`.
    SidecarLocatorTargetMismatch {
        /// Owning sidecar [`ParameterSetDigest`].
        parameter_set_digest: ParameterSetDigest,
    },
    /// Signed upstream attestation carried an all-zero `64`-byte `source_key_id`.
    ZeroUpstreamSourceKeyId,
    /// Signed upstream attestation `attested_statement_bytes` was empty, exceeded `4_096` bytes, or was all-zero.
    InvalidUpstreamAttestationPayload {
        /// Observed payload byte length.
        byte_length: usize,
    },
    /// Signed upstream attestation `signature_bytes` violated the per-[`SignatureSchemeId`] width bound.
    InvalidUpstreamSignatureLength {
        /// Attestation [`SignatureSchemeId`].
        scheme_id: SignatureSchemeId,
        /// Actual signature byte length encountered.
        actual_bytes: usize,
    },
    /// Signed upstream attestation `signature_bytes` was all-zero.
    ZeroUpstreamAttestationSignature,
    /// `Anchored` advisory backlink carried an all-zero `64`-byte `advisory_root`.
    ZeroAnchoredAdvisoryRoot,
    /// Wire `Unanchored` advisory backlink carried non-zero `advisory_root_or_zero` bytes.
    NonZeroUnanchoredAdvisoryRoot,
    /// An embedded statement, geometry, content-terms, attestation, locator, or sidecar sub-frame failed `EvmAbiCodec` decoding or canonical re-encoding byte equality.
    NonCanonicalEmbeddedSubframe,
}

/// Relational `(ReleaseCompatibilitySetProduct, DeploymentHashCardProduct)` pair used across `test-support` builders, `proptest` generators, and `IC-09` conformance replay.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RelatedReleaseAndHashCardPair {
    /// Per-release admitted compatibility-statement set (`IC-09`).
    pub release_set: ReleaseCompatibilitySetProduct,
    /// Candidate deployment hash card evaluated against `release_set`.
    pub hash_card: DeploymentHashCardProduct,
}

/// Seeded `proptest` strategy alias for [`CompatibilityStatementProduct`].
#[cfg(any(test, feature = "test-support"))]
pub type CompatibilityStatementProductStrategy = BoxedStrategy<CompatibilityStatementProduct>;

/// Seeded `proptest` strategy alias for [`ReleaseCompatibilitySetProduct`].
#[cfg(any(test, feature = "test-support"))]
pub type ReleaseCompatibilitySetProductStrategy = BoxedStrategy<ReleaseCompatibilitySetProduct>;

/// Seeded `proptest` strategy alias for [`DeploymentHashCardProduct`].
#[cfg(any(test, feature = "test-support"))]
pub type DeploymentHashCardProductStrategy = BoxedStrategy<DeploymentHashCardProduct>;

/// Seeded `proptest` strategy alias for [`RelatedReleaseAndHashCardPair`].
#[cfg(any(test, feature = "test-support"))]
pub type RelatedReleaseAndHashCardPairStrategy = BoxedStrategy<RelatedReleaseAndHashCardPair>;

/// Closed identifier naming every valid round-trip, malformed-refusal, versioned-encoding, and `IC-09@v2` release-admission conformance check in [`super::run_compatibility_suite_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CompatibilitySuiteConformanceCheck {
    /// Valid [`CompatibilityStatementProduct`] decode round-trip and deterministic re-encoding check.
    StatementValidRoundTrip,
    /// Malformed [`CompatibilityStatementProduct`] receipt-decoder refusal check.
    StatementMalformedRefusal,
    /// Valid [`ReleaseCompatibilitySetProduct`] decode round-trip and deterministic re-encoding check.
    ReleaseSetValidRoundTrip,
    /// Malformed [`ReleaseCompatibilitySetProduct`] receipt-decoder refusal check.
    ReleaseSetMalformedRefusal,
    /// Valid [`DeploymentHashCardProduct`] standalone decode round-trip and deterministic re-encoding check.
    HashCardValidRoundTrip,
    /// Malformed [`DeploymentHashCardProduct`] standalone receipt-decoder refusal check.
    HashCardMalformedRefusal,
    /// Empty `0`-byte product encoding refusal check (`EmptyProductEncoding`).
    EmptyEncodingRefused,
    /// Unsupported `1`-byte encoding-version refusal check (`UnsupportedEncodingVersion`).
    UnsupportedVersionRefused,
    /// Admitted [`RelatedReleaseAndHashCardPair`] `IC-09@v2` `decode_receipt` and `admit_hash_card` check.
    AdmittedReleasePairValid,
    /// Unadmitted or colliding [`RelatedReleaseAndHashCardPair`] `IC-09@v2` refusal check.
    UnadmittedReleasePairRefused,
}

/// Closed boundary-product or relational-pair sample carried inside [`CompatibilitySuiteRegressionCase`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum CompatibilitySuiteProductSample {
    /// Owned [`CompatibilityStatementProduct`] sample.
    Statement(CompatibilityStatementProduct),
    /// Owned [`ReleaseCompatibilitySetProduct`] sample.
    ReleaseSet(ReleaseCompatibilitySetProduct),
    /// Owned [`DeploymentHashCardProduct`] sample.
    HashCard(DeploymentHashCardProduct),
    /// Owned relational [`RelatedReleaseAndHashCardPair`] sample.
    ReleaseAndHashCardPair(RelatedReleaseAndHashCardPair),
}

/// Persisted product-form or `IC-09` admission regression fixture replayed ahead of seeded `proptest` generation in [`super::run_compatibility_suite_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CompatibilitySuiteRegressionCase {
    /// Target [`CompatibilitySuiteConformanceCheck`] governing expected round-trip vs refusal behavior.
    pub check: CompatibilitySuiteConformanceCheck,
    /// Product or relational-pair sample replayed against `check`.
    pub sample: CompatibilitySuiteProductSample,
}

/// Stateless collaborator dependencies slot for [`super::run_compatibility_suite_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CompatibilitySuiteConformanceDeps;

/// Seed and sample-count control parameters for [`super::run_compatibility_suite_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CompatibilitySuiteConformanceParams {
    /// Number of seeded `proptest` cases executed per closed form-descriptor strategy.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` generation.
    pub seed: [u8; 32],
}

/// Persisted regression-replay payload for [`super::run_compatibility_suite_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CompatibilitySuiteConformancePayload {
    /// In-package persisted regression fixtures replayed before `proptest` generation.
    pub regression_cases: Vec<CompatibilitySuiteRegressionCase>,
}

/// Success return value of [`super::run_compatibility_suite_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CompatibilitySuiteConformanceSuccessReturn {
    /// Total number of persisted regressions, boundary fixtures, and `proptest` samples verified.
    pub cases_verified: usize,
}

/// Typed conformance violation returned by [`super::run_compatibility_suite_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompatibilitySuiteConformanceError {
    /// A valid-form sample or admitted `(release_set, hash_card)` pair failed `decode_receipt`, `admit_hash_card`, or `try_new` re-encoding.
    ValidSampleDecodeFailed {
        /// Violated [`CompatibilitySuiteConformanceCheck`].
        check: CompatibilitySuiteConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: Box<CompatibilitySuiteRegressionCase>,
        /// Underlying [`CompatibilitySuiteError`] returned by `decode_receipt`, `admit_hash_card`, or `try_new`.
        error: CompatibilitySuiteError,
    },
    /// Re-encoding a decoded typed view produced different canonical bytes.
    NonDeterministicReencode {
        /// Violated [`CompatibilitySuiteConformanceCheck`].
        check: CompatibilitySuiteConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: Box<CompatibilitySuiteRegressionCase>,
        /// Original encoded byte length.
        first_byte_length: usize,
        /// Re-encoded byte length.
        second_byte_length: usize,
    },
    /// An empty or unsupported-version product encoding failed to return [`CompatibilitySuiteError::EmptyProductEncoding`] or [`CompatibilitySuiteError::UnsupportedEncodingVersion`].
    EmptyOrUnsupportedVersionAccepted {
        /// Violated [`CompatibilitySuiteConformanceCheck`].
        check: CompatibilitySuiteConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: Box<CompatibilitySuiteRegressionCase>,
    },
    /// A malformed-encoding or unadmitted-release sample unexpectedly succeeded under `decode_receipt` / `admit_hash_card` (or mismatched check vs sample variant).
    MalformedOrUnadmittedSampleAccepted {
        /// Violated [`CompatibilitySuiteConformanceCheck`].
        check: CompatibilitySuiteConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: Box<CompatibilitySuiteRegressionCase>,
    },
}

/// Two-arm return type for [`super::run_compatibility_suite_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type CompatibilitySuiteConformanceReturn =
    Result<CompatibilitySuiteConformanceSuccessReturn, CompatibilitySuiteConformanceError>;

/// Four-slot standalone function type for [`super::run_compatibility_suite_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type CompatibilitySuiteConformanceFn = fn(
    &CompatibilitySuiteConformanceDeps,
    CompatibilitySuiteConformanceParams,
    CompatibilitySuiteConformancePayload,
) -> CompatibilitySuiteConformanceReturn;
