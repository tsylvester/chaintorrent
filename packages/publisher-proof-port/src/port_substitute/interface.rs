//! Public substitute constants, closed service-mode/scenario/check identifiers, owned state/key/snapshot structs, error enums, return aliases, and [`InMemoryPublisherProofPortSubstitute`] surface for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretFormDescriptor, SecretWrapperError};
use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::deployment_identity::PrincipalId;
use protocol_products::merkle_commitment::{CtMerkle512Root, MerkleCommitmentError};

use crate::declaration::{
    MAX_PROOF_VALIDITY_WINDOW_SECONDS, PublisherProofEvidenceFormDescriptor,
    PublisherProofIdentifier, PublisherProofMemberDeclaration, PublisherProofPurpose,
};

/// Inclusive minimum configured verification Unix timestamp in seconds (`1`).
pub const MIN_SUBSTITUTE_TIMESTAMP_SECONDS: u64 = 1_u64;

/// Inclusive maximum configured verification Unix timestamp in seconds (`u64::MAX - MAX_PROOF_VALIDITY_WINDOW_SECONDS`), ensuring `verified_at + effective_window` never overflows `u64`.
pub const MAX_SUBSTITUTE_TIMESTAMP_SECONDS: u64 = u64::MAX - MAX_PROOF_VALIDITY_WINDOW_SECONDS;

/// Maximum number of invocation entries retained in [`PublisherProofSubstituteSnapshot::recorded_invocations`] (`4_096`), while `total_invocations` advances via `u64::saturating_add(1)`.
pub const MAX_RECORDED_INVOCATIONS: usize = 4_096_usize;

/// Minimum OAuth token byte length checked for raw UTF-8 or lowercase-hex diagnostic leakage (`8`) so short tokens never trigger false positives on struct field names.
pub const MIN_DIAGNOSTIC_LEAK_CHECK_TOKEN_BYTES: usize = 8_usize;

/// Deterministic non-secret `KMAC256` key used by [`InMemoryPublisherProofPortSubstitute`] fingerprinting helpers.
pub const PUBLISHER_PROOF_SUBSTITUTE_DIGEST_KEY: &[u8] =
    b"chaintorrent.publisher-proof.substitute.key.v1";

/// `KMAC256` domain customization isolating revoked OAuth token fingerprints.
pub const PUBLISHER_PROOF_SUBSTITUTE_OAUTH_TOKEN_CUSTOMIZATION: &[u8] =
    b"chaintorrent.publisher-proof.substitute.oauth-token.v1";

/// `KMAC256` domain customization isolating Sigstore bundle digests.
pub const PUBLISHER_PROOF_SUBSTITUTE_BUNDLE_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.publisher-proof.substitute.sigstore-bundle.v1";

/// `KMAC256` domain customization isolating non-secret maintainer-OAuth verification digests.
pub const PUBLISHER_PROOF_SUBSTITUTE_MAINTAINER_VERDICT_CUSTOMIZATION: &[u8] =
    b"chaintorrent.publisher-proof.substitute.maintainer-verdict.v1";

/// Closed operational mode governing [`InMemoryPublisherProofPortSubstitute`] responses including dedicated outer-edge outages and authoritative refusals (`PC-01`, `PC-02`, `PC-03`).
///
/// # Examples
///
/// ```
/// // Covers: PC-01, PC-02, PC-03, BRANCH-CLOSED-SET-ORDER-SPELLING-AND-CODE
/// // Contract: PublisherProofSubstituteServiceMode exposes all 5 modes in strictly ascending Ord and nonzero wire_code order with canonical snake-case spellings.
/// // Arrange: take PublisherProofSubstituteServiceMode::ALL and insert reversed items into a BTreeSet.
/// // Act: collect the BTreeSet into a Vec and inspect adjacent Ord/wire_code pairs and boundary spellings.
/// // Assert: BTreeSet iteration matches ALL, wire codes ascend 1..=5, and Healthy/AuthoritativeServiceRefusal spellings match.
/// use std::collections::BTreeSet;
///
/// use publisher_proof_port::port_substitute::PublisherProofSubstituteServiceMode;
///
/// // Arrange
/// let all = PublisherProofSubstituteServiceMode::ALL;
///
/// // Act
/// let ordered: Vec<PublisherProofSubstituteServiceMode> = all
///     .iter()
///     .copied()
///     .rev()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
///
/// // Assert
/// assert_eq!(all.len(), 5);
/// assert_eq!(ordered.as_slice(), &all);
/// assert_eq!(all[0].wire_code(), 1_u8);
/// assert_eq!(all[4].wire_code(), 5_u8);
/// for pair in all.windows(2) {
///     assert!(pair[0] < pair[1]);
///     assert!(pair[0].wire_code() < pair[1].wire_code());
/// }
/// assert_eq!(PublisherProofSubstituteServiceMode::Healthy.name(), "healthy");
/// assert_eq!(
///     PublisherProofSubstituteServiceMode::AuthoritativeServiceRefusal.name(),
///     "authoritative_service_refusal"
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublisherProofSubstituteServiceMode {
    /// Normal healthy verification mode (`"healthy"`, `1`).
    Healthy,
    /// Simulated outer-edge upstream service unavailability (`"upstream_unavailable"`, `2`).
    UpstreamUnavailable,
    /// Simulated outer-edge call deadline expiration (`"deadline_exceeded"`, `3`).
    DeadlineExceeded,
    /// Simulated outer-edge response size ceiling breach (`"response_size_limit_exceeded"`, `4`).
    ResponseSizeLimitExceeded,
    /// Simulated outer-edge authoritative service refusal (`"authoritative_service_refusal"`, `5`).
    AuthoritativeServiceRefusal,
}

/// Closed outcome classification recorded per invocation in [`PublisherProofRecordedInvocation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublisherProofSubstituteOutcomeKind {
    /// Verification succeeded and emitted a `PublisherProofVerdictProduct` (`"verified"`, `1`).
    Verified,
    /// Verification failed with `PublisherProofDisposition::ValueRefusal` (`"value_refused"`, `2`).
    ValueRefused,
    /// Verification failed with `PublisherProofDisposition::PreEffectFailure` (`"pre_effect_failed"`, `3`).
    PreEffectFailed,
}

/// Closed outer-edge service failure scenario required by [`super::run_publisher_proof_port_contract`] (`PC-01`, `PC-02`, `PC-03`).
///
/// # Examples
///
/// ```
/// // Covers: PC-01, PC-02, PC-03, BRANCH-OUTER-EDGE-EXPECTED-DISPOSITION
/// // Contract: UpstreamUnavailable and DeadlineExceeded map to PreEffectFailure while AuthoritativeRefusal maps to ValueRefusal.
/// // Arrange: all three PublisherProofOuterEdgeScenario variants.
/// // Act: call expected_disposition() on each variant.
/// // Assert: UpstreamUnavailable and DeadlineExceeded return PreEffectFailure; AuthoritativeRefusal returns ValueRefusal.
/// use publisher_proof_port::error::PublisherProofDisposition;
/// use publisher_proof_port::port_substitute::PublisherProofOuterEdgeScenario;
///
/// // Arrange
/// let unavailable = PublisherProofOuterEdgeScenario::UpstreamUnavailable;
/// let deadline = PublisherProofOuterEdgeScenario::DeadlineExceeded;
/// let refusal = PublisherProofOuterEdgeScenario::AuthoritativeRefusal;
///
/// // Act
/// let unavailable_disp = unavailable.expected_disposition();
/// let deadline_disp = deadline.expected_disposition();
/// let refusal_disp = refusal.expected_disposition();
///
/// // Assert
/// assert_eq!(unavailable_disp, PublisherProofDisposition::PreEffectFailure);
/// assert_eq!(deadline_disp, PublisherProofDisposition::PreEffectFailure);
/// assert_eq!(refusal_disp, PublisherProofDisposition::ValueRefusal);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublisherProofOuterEdgeScenario {
    /// Transient upstream outage before payload inspection (`"upstream_unavailable"`, `1`).
    UpstreamUnavailable,
    /// Call deadline expiration before payload inspection (`"deadline_exceeded"`, `2`).
    DeadlineExceeded,
    /// Authoritative remote service refusal (`"authoritative_refusal"`, `3`).
    AuthoritativeRefusal,
}

/// Closed refusal fixture category exercised by [`super::run_publisher_proof_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublisherProofPortRefusalScenario {
    /// Revoked ephemeral GitHub or npm OAuth token (`"revoked_oauth_token"`, `1`).
    RevokedOAuthToken,
    /// Revoked package, principal, or publisher authority binding (`"revoked_authority"`, `2`).
    RevokedAuthority,
    /// Forged or revoked Sigstore bundle or repository authority evidence (`"forged_evidence"`, `3`).
    ForgedEvidence,
    /// Malformed or non-canonical evidence encoding (`"malformed_encoding"`, `4`).
    MalformedEncoding,
}

/// Closed check identifier naming every obligation enforced by [`super::run_publisher_proof_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublisherProofPortContractCheck {
    /// Valid evidence verification and verdict invariants (`"valid_verification"`, `1`).
    ValidVerification,
    /// Repeat call idempotency under identical evidence and plan (`"idempotent_repeatability"`, `2`).
    IdempotentRepeatability,
    /// Proof-strength and Sigstore provenance-availability precedence (`"strength_and_availability_enforcement"`, `3`).
    StrengthAndAvailabilityEnforcement,
    /// Explicit-publisher versus First Finder escrow authority-posture separation (`"authority_posture_separation"`, `4`).
    AuthorityPostureSeparation,
    /// Refusal of revoked tokens, revoked authorities, forged evidence, and malformed encodings (`"revoked_and_invalid_refusal"`, `5`).
    RevokedAndInvalidRefusal,
    /// Outer-edge outage, deadline, and authoritative refusal handling (`"outer_edge_scenario_handling"`, `6`).
    OuterEdgeScenarioHandling,
    /// Unselected sibling member refusal (`"unselected_identifier_refusal"`, `7`).
    UnselectedIdentifierRefusal,
    /// Cancel-safe drop of unpolled verification futures (`"cancel_safe_drop"`, `8`).
    CancelSafeDrop,
}

/// Deterministic package key pairing canonical lowercase namespace with package name.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherProofPackageKey {
    /// Canonical lowercase package namespace (`[a-z0-9._-]`, `1..=64` bytes).
    pub package_namespace: String,
    /// Canonical printable non-whitespace ASCII package name (`1..=214` bytes).
    pub package_name: String,
}

/// Deterministic authority binding key pairing a [`PublisherProofPackageKey`] with a claimant [`PrincipalId`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherProofPrincipalAuthorityKey {
    /// Target package key.
    pub package: PublisherProofPackageKey,
    /// Claimant principal identifier bound to `package`.
    pub claimant_principal: PrincipalId,
}

/// Per-package override supplying a custom `claim_set_root` and multi-version `EscrowClaim` coverage count (`PC-01`, `PC-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherProofClaimSetOverride {
    /// Override `CT-MERKLE-512-4K-V1` claim set commitment root emitted in verdicts.
    pub claim_set_root: CtMerkle512Root,
    /// Covered version count emitted for `EscrowClaim` verdicts (`1..=MAX_COVERED_VERSION_COUNT`); `ExplicitPublishing` always emits `1`.
    pub escrow_covered_version_count: u32,
}

/// Control parameter bundle associating a [`PublisherProofPackageKey`] with a [`PublisherProofClaimSetOverride`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherProofClaimSetOverrideParams {
    /// Target package key receiving the override.
    pub package: PublisherProofPackageKey,
    /// Override `CT-MERKLE-512-4K-V1` claim set commitment root.
    pub claim_set_root: CtMerkle512Root,
    /// Covered version count emitted for `EscrowClaim` verdicts (`1..=MAX_COVERED_VERSION_COUNT`).
    pub escrow_covered_version_count: u32,
}

/// Explicit initial service state constructed into [`InMemoryPublisherProofPortSubstitute`] using deterministic ordered maps/sets and zero raw OAuth bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublisherProofSubstituteInitialState {
    /// Initial operational or outer-edge refusal mode.
    pub service_mode: PublisherProofSubstituteServiceMode,
    /// Deterministic set of `KMAC256` fingerprints for revoked OAuth tokens.
    pub revoked_oauth_token_digests: BTreeSet<KeyedDigest>,
    /// Deterministic set of revoked canonical `https://` repository URIs.
    pub revoked_repository_uris: BTreeSet<String>,
    /// Deterministic set of forged or revoked Sigstore bundle digests.
    pub revoked_sigstore_bundle_digests: BTreeSet<CtMerkle512Root>,
    /// Deterministic set of revoked packages.
    pub revoked_packages: BTreeSet<PublisherProofPackageKey>,
    /// Deterministic set of revoked `(package, claimant_principal)` authority bindings.
    pub revoked_principal_authorities: BTreeSet<PublisherProofPrincipalAuthorityKey>,
    /// Deterministic set of revoked claimant principals.
    pub revoked_principals: BTreeSet<PrincipalId>,
    /// Deterministic set of packages for which upstream Sigstore provenance is dynamically available (`PC-01`, `PC-03`).
    pub provenance_available_packages: BTreeSet<PublisherProofPackageKey>,
    /// Deterministic map of per-package claim-set root and escrow version-count overrides.
    pub package_claim_set_overrides:
        BTreeMap<PublisherProofPackageKey, PublisherProofClaimSetOverride>,
    /// Optional fixed verification timestamp in Unix seconds (`MIN_SUBSTITUTE_TIMESTAMP_SECONDS..=MAX_SUBSTITUTE_TIMESTAMP_SECONDS`).
    pub fixed_verified_at_unix_seconds: Option<u64>,
    /// Optional override verdict validity window in seconds (`MIN_PROOF_VALIDITY_WINDOW_SECONDS..=MAX_PROOF_VALIDITY_WINDOW_SECONDS`), capped by accepted plan window.
    pub verdict_validity_window_seconds: Option<u64>,
}

/// Constructor parameters pairing a validated [`PublisherProofMemberDeclaration`] with an explicit [`PublisherProofSubstituteInitialState`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublisherProofSubstituteConstructorParams {
    /// Validated `publisher-proof-port` member declaration served by this substitute.
    pub declaration: PublisherProofMemberDeclaration,
    /// Explicit initial operational, revocation, availability, and deterministic timestamp/window state.
    pub initial_state: PublisherProofSubstituteInitialState,
}

/// Secret-free invocation observation recorded inside [`PublisherProofSubstituteSnapshot::recorded_invocations`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherProofRecordedInvocation {
    /// Execution-scoped idempotency key forwarded by the caller.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Closed evidence form descriptor presented in the call.
    pub evidence_form: PublisherProofEvidenceFormDescriptor,
    /// Stage proof purpose from `params.plan_params`.
    pub proof_purpose: PublisherProofPurpose,
    /// Stage authority posture from `params.plan_params`.
    pub authority_posture: DeploymentAuthorityPosture,
    /// Closed outcome classification of the verification call.
    pub outcome_kind: PublisherProofSubstituteOutcomeKind,
}

/// Secret-free point-in-time snapshot of [`InMemoryPublisherProofPortSubstitute`] mutable state and bounded invocation history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublisherProofSubstituteSnapshot {
    /// Closed `publisher-proof-port` member identifier served by the substitute.
    pub identifier: PublisherProofIdentifier,
    /// Active operational or outer-edge refusal mode.
    pub service_mode: PublisherProofSubstituteServiceMode,
    /// Revoked OAuth token `KMAC256` fingerprints.
    pub revoked_oauth_token_digests: BTreeSet<KeyedDigest>,
    /// Revoked canonical `https://` repository URIs.
    pub revoked_repository_uris: BTreeSet<String>,
    /// Revoked or forged Sigstore bundle digests.
    pub revoked_sigstore_bundle_digests: BTreeSet<CtMerkle512Root>,
    /// Revoked package keys.
    pub revoked_packages: BTreeSet<PublisherProofPackageKey>,
    /// Revoked `(package, claimant_principal)` authority keys.
    pub revoked_principal_authorities: BTreeSet<PublisherProofPrincipalAuthorityKey>,
    /// Revoked claimant principals.
    pub revoked_principals: BTreeSet<PrincipalId>,
    /// Packages with dynamically available upstream Sigstore provenance.
    pub provenance_available_packages: BTreeSet<PublisherProofPackageKey>,
    /// Active per-package claim-set root and escrow version-count overrides.
    pub package_claim_set_overrides:
        BTreeMap<PublisherProofPackageKey, PublisherProofClaimSetOverride>,
    /// Optional fixed verification timestamp in Unix seconds.
    pub fixed_verified_at_unix_seconds: Option<u64>,
    /// Optional verdict validity window override in seconds.
    pub verdict_validity_window_seconds: Option<u64>,
    /// Bounded chronological invocation history (capped at [`MAX_RECORDED_INVOCATIONS`]).
    pub recorded_invocations: Vec<PublisherProofRecordedInvocation>,
    /// Saturating count of all `verify_proof` invocations observed since construction.
    pub total_invocations: u64,
}

/// Uniquely owned thread-safe opaque member error boxed into [`crate::error::PublisherProofError::from_member_source`] and recoverable via `downcast_member_source_ref`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublisherProofSubstituteMemberError {
    /// Simulated upstream verification service unavailable (`"upstream_service_unavailable"`, `1`).
    UpstreamServiceUnavailable,
    /// Simulated remote service deadline exceeded (`"service_deadline_exceeded"`, `2`).
    ServiceDeadlineExceeded,
    /// Simulated remote response exceeded configured byte ceiling (`"response_size_limit_exceeded"`, `3`).
    ResponseSizeLimitExceeded,
    /// Simulated authoritative remote service refusal (`"authoritative_service_refusal"`, `4`).
    AuthoritativeServiceRefusal,
    /// Presented OAuth token fingerprint matched a revoked token (`"oauth_token_revoked"`, `5`).
    OAuthTokenRevoked,
    /// Presented repository URI matched a revoked repository (`"repository_revoked"`, `6`).
    RepositoryRevoked,
    /// Presented Sigstore bundle digest matched a forged or revoked bundle (`"forged_or_revoked_sigstore_bundle"`, `7`).
    ForgedOrRevokedSigstoreBundle,
    /// Presented package or `(package, claimant_principal)` authority binding was revoked (`"publisher_authority_revoked"`, `8`).
    PublisherAuthorityRevoked,
    /// Presented claimant principal was revoked (`"claimant_principal_revoked"`, `9`).
    ClaimantPrincipalRevoked,
    /// Maintainer OAuth fallback was refused because upstream Sigstore provenance is available for the package (`"upstream_provenance_precedence_required"`, `10`).
    UpstreamProvenancePrecedenceRequired,
    /// Internal substitute mutex was poisoned (`"state_lock_poisoned"`, `11`).
    StateLockPoisoned,
}

/// Secret-free construction, digest-helper, control-setter, and snapshot error for [`InMemoryPublisherProofPortSubstitute`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublisherProofSubstituteError {
    /// Configured `fixed_verified_at_unix_seconds` fell outside `MIN_SUBSTITUTE_TIMESTAMP_SECONDS..=MAX_SUBSTITUTE_TIMESTAMP_SECONDS`.
    InvalidFixedTimestamp {
        /// Rejected Unix timestamp in seconds.
        actual_seconds: u64,
        /// Inclusive minimum permitted timestamp in seconds.
        min_seconds: u64,
        /// Inclusive maximum permitted timestamp in seconds.
        max_seconds: u64,
    },
    /// Configured `verdict_validity_window_seconds` fell outside `MIN_PROOF_VALIDITY_WINDOW_SECONDS..=MAX_PROOF_VALIDITY_WINDOW_SECONDS`.
    ValidityWindowOutOfBounds {
        /// Rejected validity window in seconds.
        actual_seconds: u64,
        /// Inclusive minimum permitted window in seconds.
        min_seconds: u64,
        /// Inclusive maximum permitted window in seconds.
        max_seconds: u64,
    },
    /// Repository URI failed length, `https://` prefix, or printable non-whitespace ASCII validation.
    InvalidRepositoryUri {
        /// Byte length of the rejected URI.
        byte_length: usize,
    },
    /// Package namespace failed length or `[a-z0-9._-]` validation.
    InvalidPackageNamespace {
        /// Byte length of the rejected namespace.
        byte_length: usize,
    },
    /// Package name failed length or printable non-whitespace ASCII validation.
    InvalidPackageName {
        /// Byte length of the rejected package name.
        byte_length: usize,
    },
    /// Configured `escrow_covered_version_count` fell outside `MIN_COVERED_VERSION_COUNT..=MAX_COVERED_VERSION_COUNT`.
    CoveredVersionCountOutOfBounds {
        /// Rejected covered version count.
        actual_count: u32,
        /// Inclusive minimum permitted count.
        min_count: u32,
        /// Inclusive maximum permitted count.
        max_count: u32,
    },
    /// Sigstore bundle byte slice was empty.
    EmptySigstoreBundleBytes,
    /// Sigstore bundle byte slice exceeded `MAX_SIGSTORE_BUNDLE_BYTES`.
    SigstoreBundleLengthExceedsMaximum {
        /// Actual byte length supplied.
        actual_bytes: usize,
        /// Inclusive maximum permitted bundle length in bytes.
        max_bytes: usize,
    },
    /// OAuth token wrapper did not carry `SecretFormDescriptor::VerificationSecret`.
    InvalidOAuthTokenSecretForm {
        /// Actual secret form descriptor encountered.
        actual_form: SecretFormDescriptor,
    },
    /// OAuth token length fell outside `MIN_OAUTH_TOKEN_BYTES..=MAX_OAUTH_TOKEN_BYTES`.
    OAuthTokenLengthOutOfBounds {
        /// Actual token byte length encountered.
        actual_bytes: usize,
        /// Inclusive minimum permitted token length in bytes.
        min_bytes: usize,
        /// Inclusive maximum permitted token length in bytes.
        max_bytes: usize,
    },
    /// Underlying error from [`boundary_wrappers::secret_wrapper`].
    SecretWrapper(SecretWrapperError),
    /// Underlying error from [`protocol_products::merkle_commitment`].
    MerkleCommitment(MerkleCommitmentError),
    /// Internal substitute mutex was poisoned.
    StateLockPoisoned,
}

/// Two-arm return alias for [`InMemoryPublisherProofPortSubstitute::try_new`].
pub type PublisherProofSubstituteTryNewReturn =
    Result<InMemoryPublisherProofPortSubstitute, PublisherProofSubstituteError>;

/// Two-arm return alias for [`InMemoryPublisherProofPortSubstitute`] control mutation methods.
pub type PublisherProofSubstituteControlReturn = Result<(), PublisherProofSubstituteError>;

/// Two-arm return alias for [`InMemoryPublisherProofPortSubstitute::snapshot`].
pub type PublisherProofSubstituteSnapshotReturn =
    Result<PublisherProofSubstituteSnapshot, PublisherProofSubstituteError>;

/// Two-arm return alias for [`InMemoryPublisherProofPortSubstitute::oauth_token_digest`].
pub type PublisherProofSubstituteTokenDigestReturn =
    Result<KeyedDigest, PublisherProofSubstituteError>;

/// Two-arm return alias for [`InMemoryPublisherProofPortSubstitute::sigstore_bundle_digest`].
pub type PublisherProofSubstituteBundleDigestReturn =
    Result<CtMerkle512Root, PublisherProofSubstituteError>;

pub(super) struct PublisherProofSubstituteState {
    pub(super) service_mode: PublisherProofSubstituteServiceMode,
    pub(super) revoked_oauth_token_digests: BTreeSet<KeyedDigest>,
    pub(super) revoked_repository_uris: BTreeSet<String>,
    pub(super) revoked_sigstore_bundle_digests: BTreeSet<CtMerkle512Root>,
    pub(super) revoked_packages: BTreeSet<PublisherProofPackageKey>,
    pub(super) revoked_principal_authorities: BTreeSet<PublisherProofPrincipalAuthorityKey>,
    pub(super) revoked_principals: BTreeSet<PrincipalId>,
    pub(super) provenance_available_packages: BTreeSet<PublisherProofPackageKey>,
    pub(super) package_claim_set_overrides:
        BTreeMap<PublisherProofPackageKey, PublisherProofClaimSetOverride>,
    pub(super) fixed_verified_at_unix_seconds: Option<u64>,
    pub(super) verdict_validity_window_seconds: Option<u64>,
    pub(super) recorded_invocations: Vec<PublisherProofRecordedInvocation>,
    pub(super) total_invocations: u64,
}

/// Thread-safe stateful in-memory [`crate::port::IPublisherProofPort`] substitute simulating Sigstore provenance and maintainer OAuth verification, revocations, upstream provenance precedence, and outer-edge service failures (`PC-01`, `PC-02`, `PC-03`).
pub struct InMemoryPublisherProofPortSubstitute {
    pub(super) declaration: PublisherProofMemberDeclaration,
    pub(super) state: Mutex<PublisherProofSubstituteState>,
}
