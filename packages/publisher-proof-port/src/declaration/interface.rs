//! Public constants, closed parameterless identifiers, form descriptors, plan parameters, member declarations, and admission return aliases for [`super`].

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;

use super::interface_error::PublisherProofDeclarationError;

/// Domain-separation `NIST SP 800-185` `KMAC256` customization string (`50` bytes) isolating `publisher-proof-port/declaration` keyed digests from sibling domains.
pub const PUBLISHER_PROOF_KEYED_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.publisher-proof.declaration.digest.v1";

/// Inclusive minimum ASCII byte length of a `package_namespace` (`1`).
pub const MIN_PACKAGE_NAMESPACE_BYTES: usize = 1;

/// Inclusive maximum ASCII byte length of a `package_namespace` (`64`).
pub const MAX_PACKAGE_NAMESPACE_BYTES: usize = 64;

/// Inclusive minimum ASCII byte length of a `package_name` (`1`).
pub const MIN_PACKAGE_NAME_BYTES: usize = 1;

/// Inclusive maximum ASCII byte length of a `package_name` (`214`, matching the npm package-name ceiling).
pub const MAX_PACKAGE_NAME_BYTES: usize = 214;

/// Inclusive minimum ASCII byte length of an `https://` repository URI (`9`, shortest valid `https://a`).
pub const MIN_REPOSITORY_URI_BYTES: usize = 9;

/// Inclusive maximum ASCII byte length of an `https://` repository URI (`512`).
pub const MAX_REPOSITORY_URI_BYTES: usize = 512;

/// Inclusive minimum byte length of a Sigstore bundle payload (`1`).
pub const MIN_SIGSTORE_BUNDLE_BYTES: usize = 1;

/// Inclusive maximum byte length of a Sigstore bundle payload (`65_536`, `64 KiB` pre-parse ceiling).
pub const MAX_SIGSTORE_BUNDLE_BYTES: usize = 65_536;

/// Inclusive minimum byte length of an ephemeral OAuth bearer token held in `MemoryOnly` [`boundary_wrappers::secret_wrapper::SecretWrapper`] custody (`1`).
pub const MIN_OAUTH_TOKEN_BYTES: usize = 1;

/// Inclusive maximum byte length of an ephemeral OAuth bearer token held in `MemoryOnly` [`boundary_wrappers::secret_wrapper::SecretWrapper`] custody (`4_096`, `4 KiB`).
pub const MAX_OAUTH_TOKEN_BYTES: usize = 4_096;

/// Inclusive minimum covered version count on a verification verdict (`1`).
pub const MIN_COVERED_VERSION_COUNT: u32 = 1;

/// Inclusive maximum covered version count on an escrow-claim verification verdict (`65_536`).
pub const MAX_COVERED_VERSION_COUNT: u32 = 65_536;

/// Inclusive minimum verification verdict validity window in seconds (`1`).
pub const MIN_PROOF_VALIDITY_WINDOW_SECONDS: u64 = 1;

/// Inclusive maximum verification verdict validity window in seconds (`86_400`, one day).
pub const MAX_PROOF_VALIDITY_WINDOW_SECONDS: u64 = 86_400;

/// Inclusive maximum number of evidence or verdict form descriptors declared per member (`8`).
pub const MAX_DECLARED_FORMS_PER_MEMBER: usize = 8;

/// Exact `1`-byte-version-prefixed canonical encoded byte ceiling for a `SigstoreProvenance` evidence product (`70_586`).
pub const MAX_PROVENANCE_EVIDENCE_ENCODED_BYTES: usize = 70_586;

/// Exact `1`-byte-version-prefixed canonical encoded byte ceiling for an `NpmMaintainerOauth` evidence product (`4_528`).
pub const MAX_MAINTAINER_OAUTH_EVIDENCE_ENCODED_BYTES: usize = 4_528;

/// Exact `1`-byte-version-prefixed canonical encoded byte ceiling for a `Provenance` verdict product (`1_022`).
pub const MAX_PROVENANCE_VERDICT_ENCODED_BYTES: usize = 1_022;

/// Exact `1`-byte-version-prefixed canonical encoded byte ceiling for a `MaintainerOauth` verdict product (`505`).
pub const MAX_MAINTAINER_OAUTH_VERDICT_ENCODED_BYTES: usize = 505;

/// Closed identifier naming every closed domain in [`super`] for typed unknown-spelling and unknown-wire-code refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublisherProofDomain {
    /// Domain of [`PublisherProofDomain`] (`"domain"`, `1`).
    Domain,
    /// Domain of [`PublisherProofEncodingVersion`] (`"encoding_version"`, `2`).
    EncodingVersion,
    /// Domain of [`PublisherProofIdentifier`] (`"member_identifier"`, `3`).
    MemberIdentifier,
    /// Domain of [`PublisherProofPurpose`] (`"proof_purpose"`, `4`).
    ProofPurpose,
    /// Domain of [`PackageProvenanceAvailability`] (`"provenance_availability"`, `5`).
    ProvenanceAvailability,
    /// Domain of [`PublisherProofEvidenceFormDescriptor`] (`"evidence_form"`, `6`).
    EvidenceForm,
    /// Domain of [`PublisherProofVerdictFormDescriptor`] (`"verdict_form"`, `7`).
    VerdictForm,
    /// Domain of [`PublisherProofInputSlot`] (`"input_slot"`, `8`).
    InputSlot,
    /// Domain of [`PublisherProofInheritedField`] (`"inherited_field"`, `9`).
    InheritedField,
    /// Domain of [`PublisherProofFinalityMode`] (`"finality_mode"`, `10`).
    FinalityMode,
    /// Domain of [`PublisherProofCrashRepetitionPolicy`] (`"crash_repetition_policy"`, `11`).
    CrashRepetitionPolicy,
    /// Domain of [`SigstoreTransparencyPolicy`] (`"sigstore_transparency_policy"`, `12`).
    SigstoreTransparencyPolicy,
    /// Domain of [`OAuthProviderScope`] (`"oauth_provider_scope"`, `13`).
    OAuthProviderScope,
    /// Domain of [`PublisherProofUtf8Field`] (`"utf8_field"`, `14`).
    Utf8Field,
}

/// Two-arm boundary admission return type for [`PublisherProofDomain`].
pub type PublisherProofDomainAdmissionReturn =
    Result<PublisherProofDomain, PublisherProofDeclarationError>;

/// Closed identifier naming every UTF-8 text field decoded from binary frames in [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublisherProofUtf8Field {
    /// Package namespace text field (`"package_namespace"`, `1`).
    PackageNamespace,
    /// Package name text field (`"package_name"`, `2`).
    PackageName,
    /// HTTPS repository URI text field (`"repository_uri"`, `3`).
    RepositoryUri,
}

/// Two-arm boundary admission return type for [`PublisherProofUtf8Field`].
pub type PublisherProofUtf8FieldAdmissionReturn =
    Result<PublisherProofUtf8Field, PublisherProofDeclarationError>;

/// Closed additive canonical encoding-version identifier prepended ahead of every product wrapper frame in [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublisherProofEncodingVersion {
    /// Initial `1`-byte versioned canonical binary framing (`"v1"`, `1`).
    V1,
}

/// Two-arm boundary admission return type for [`PublisherProofEncodingVersion`].
pub type PublisherProofEncodingVersionAdmissionReturn =
    Result<PublisherProofEncodingVersion, PublisherProofDeclarationError>;

/// Closed `publisher-proof-port` family member identifier enforcing Sigstore provenance precedence over maintainer OAuth (`PC-01`, `PC-03`).
///
/// # Examples
///
/// ```
/// // Covers: PC-01, PC-03, BRANCH-PROOF-CLASS-MAPPING, BRANCH-STRENGTH-RANK-AND-MINIMUM, BRANCH-AVAILABILITY-PROVENANCE-ADMITTED, BRANCH-AVAILABILITY-OAUTH-FALLBACK-ADMITTED, BRANCH-AVAILABILITY-OAUTH-LAUNDERING-REFUSED
/// // Contract: Provenance outranks MaintainerOauth and satisfies both availability postures while MaintainerOauth is refused whenever provenance is available.
/// // Arrange: PublisherProofIdentifier::Provenance and PublisherProofIdentifier::MaintainerOauth across Available and Absent availability.
/// // Act: project proof_class, strength_rank, is_at_least_as_strong_as, and satisfies_availability.
/// // Assert: Provenance rank (2) > MaintainerOauth rank (1), MaintainerOauth fails minimum Provenance and Available posture, and passes Absent posture.
/// use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;
/// use publisher_proof_port::declaration::{
///     PackageProvenanceAvailability, PublisherProofIdentifier,
/// };
///
/// // Arrange
/// let provenance = PublisherProofIdentifier::Provenance;
/// let oauth = PublisherProofIdentifier::MaintainerOauth;
///
/// // Act
/// let prov_rank = provenance.strength_rank();
/// let oauth_rank = oauth.strength_rank();
/// let oauth_meets_prov = oauth.is_at_least_as_strong_as(ClaimProofClassIdentifier::Provenance);
/// let oauth_when_available =
///     oauth.satisfies_availability(PackageProvenanceAvailability::Available);
/// let oauth_when_absent = oauth.satisfies_availability(PackageProvenanceAvailability::Absent);
/// let prov_when_available =
///     provenance.satisfies_availability(PackageProvenanceAvailability::Available);
///
/// // Assert
/// assert_eq!(provenance.proof_class(), ClaimProofClassIdentifier::Provenance);
/// assert_eq!(oauth.proof_class(), ClaimProofClassIdentifier::MaintainerOauth);
/// assert_eq!(prov_rank, 2);
/// assert_eq!(oauth_rank, 1);
/// assert!(!oauth_meets_prov);
/// assert!(!oauth_when_available);
/// assert!(oauth_when_absent);
/// assert!(prov_when_available);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublisherProofIdentifier {
    /// Sigstore provenance plus repository-control verification (`"provenance"`, `1`).
    Provenance,
    /// Ephemeral npm maintainer OAuth fallback verification (`"maintainer_oauth"`, `2`).
    MaintainerOauth,
}

/// Two-arm boundary admission return type for [`PublisherProofIdentifier`].
pub type PublisherProofIdentifierAdmissionReturn =
    Result<PublisherProofIdentifier, PublisherProofDeclarationError>;

/// Closed verification purpose distinguishing explicit publisher deployments from First Finder escrow claims (`PC-01`, `PC-02`, `PC-03`).
///
/// # Examples
///
/// ```
/// // Covers: PC-01, PC-02, PC-03, BRANCH-PURPOSE-AUTHORITY-POSTURE-EXPLICIT, BRANCH-PURPOSE-AUTHORITY-POSTURE-ESCROW
/// // Contract: ExplicitPublishing requires ExplicitPublisher while EscrowClaim requires FirstFinderEscrow.
/// // Arrange: PublisherProofPurpose::ExplicitPublishing and PublisherProofPurpose::EscrowClaim.
/// // Act: project required_authority_posture on both variants.
/// // Assert: ExplicitPublishing maps to ExplicitPublisher and EscrowClaim maps to FirstFinderEscrow.
/// use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
/// use publisher_proof_port::declaration::PublisherProofPurpose;
///
/// // Arrange
/// let explicit = PublisherProofPurpose::ExplicitPublishing;
/// let escrow = PublisherProofPurpose::EscrowClaim;
///
/// // Act
/// let explicit_posture = explicit.required_authority_posture();
/// let escrow_posture = escrow.required_authority_posture();
///
/// // Assert
/// assert_eq!(explicit_posture, DeploymentAuthorityPosture::ExplicitPublisher);
/// assert_eq!(escrow_posture, DeploymentAuthorityPosture::FirstFinderEscrow);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublisherProofPurpose {
    /// Explicit publisher deployment authority proof (`"explicit_publishing"`, `1`).
    ExplicitPublishing,
    /// First Finder escrow claim authority proof (`"escrow_claim"`, `2`).
    EscrowClaim,
}

/// Two-arm boundary admission return type for [`PublisherProofPurpose`].
pub type PublisherProofPurposeAdmissionReturn =
    Result<PublisherProofPurpose, PublisherProofDeclarationError>;

/// Closed per-package Sigstore provenance availability posture fixed in plan parameters prior to execution (`PC-01`, `PC-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackageProvenanceAvailability {
    /// Sigstore provenance applies to the package (`"provenance_available"`, `1`).
    Available,
    /// Sigstore provenance does not apply to the package (`"provenance_absent"`, `2`).
    Absent,
}

/// Two-arm boundary admission return type for [`PackageProvenanceAvailability`].
pub type PackageProvenanceAvailabilityAdmissionReturn =
    Result<PackageProvenanceAvailability, PublisherProofDeclarationError>;

/// Closed Sigstore transparency verification policy for provenance evidence and verdict forms.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SigstoreTransparencyPolicy {
    /// Fulcio certificate chain and Rekor transparency-log inclusion verified (`"fulcio_and_rekor_verified"`, `1`).
    FulcioAndRekorVerified,
}

/// Two-arm boundary admission return type for [`SigstoreTransparencyPolicy`].
pub type SigstoreTransparencyPolicyAdmissionReturn =
    Result<SigstoreTransparencyPolicy, PublisherProofDeclarationError>;

/// Closed OAuth provider scope binding GitHub repository control to provenance and npm maintainer listings to maintainer OAuth.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OAuthProviderScope {
    /// GitHub repository-control verification scope paired strictly with `Provenance` (`"github_repository_control"`, `1`).
    GithubRepositoryControl,
    /// npm maintainer-listing verification scope paired strictly with `MaintainerOauth` (`"npm_maintainer_listing"`, `2`).
    NpmMaintainerListing,
}

/// Two-arm boundary admission return type for [`OAuthProviderScope`].
pub type OAuthProviderScopeAdmissionReturn =
    Result<OAuthProviderScope, PublisherProofDeclarationError>;

/// Closed input-slot identifier for `publisher-proof-port` verdict inheritance rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublisherProofInputSlot {
    /// Evidence boundary-product input slot (`"evidence"`, `1`).
    Evidence,
}

/// Two-arm boundary admission return type for [`PublisherProofInputSlot`].
pub type PublisherProofInputSlotAdmissionReturn =
    Result<PublisherProofInputSlot, PublisherProofDeclarationError>;

/// Closed output-verdict field identifier declaring properties inherited from [`PublisherProofInputSlot::Evidence`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublisherProofInheritedField {
    /// Inherited [`PrincipalIdFormDescriptor`] (`"principal_form"`, `1`).
    PrincipalForm,
    /// Inherited [`PublisherProofPurpose`] (`"proof_purpose"`, `2`).
    ProofPurpose,
    /// Inherited [`ClaimProofClassIdentifier`] (`"proof_class"`, `3`).
    ProofClass,
    /// Inherited [`protocol_products::compatibility_suite::UpstreamAttestationPresence`] (`"upstream_attestation_presence"`, `4`).
    UpstreamAttestationPresence,
}

/// Two-arm boundary admission return type for [`PublisherProofInheritedField`].
pub type PublisherProofInheritedFieldAdmissionReturn =
    Result<PublisherProofInheritedField, PublisherProofDeclarationError>;

/// Static inheritance binding pairing an output verdict field with its source input slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherProofFieldInheritance {
    /// Output verdict field whose form property is inherited.
    pub output_field: PublisherProofInheritedField,
    /// Input slot supplying the inherited form property.
    pub source_slot: PublisherProofInputSlot,
}

/// Closed finality mode locking `publisher-proof-port` to non-irreversible outside-service verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublisherProofFinalityMode {
    /// Non-irreversible outside-service verification with zero `reconcile` surface (`"non_irreversible"`, `1`).
    NonIrreversible,
}

/// Two-arm boundary admission return type for [`PublisherProofFinalityMode`].
pub type PublisherProofFinalityModeAdmissionReturn =
    Result<PublisherProofFinalityMode, PublisherProofDeclarationError>;

/// Closed crash-repetition policy locking `publisher-proof-port` to safe idempotent verification retries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublisherProofCrashRepetitionPolicy {
    /// Safe idempotent retry across process restarts (`"safe_idempotent_retry"`, `1`).
    SafeIdempotentRetry,
}

/// Two-arm boundary admission return type for [`PublisherProofCrashRepetitionPolicy`].
pub type PublisherProofCrashRepetitionPolicyAdmissionReturn =
    Result<PublisherProofCrashRepetitionPolicy, PublisherProofDeclarationError>;

/// Closed bounded evidence form descriptor computable strictly from declarations and plan parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublisherProofEvidenceFormDescriptor {
    /// Sigstore provenance plus GitHub repository-control evidence form (`"sigstore_provenance"`, `1`).
    SigstoreProvenance {
        /// Explicit publishing or escrow claim verification purpose.
        purpose: PublisherProofPurpose,
        /// Closed claimant principal identifier form.
        principal_form: PrincipalIdFormDescriptor,
        /// Required Fulcio + Rekor transparency verification policy.
        transparency_policy: SigstoreTransparencyPolicy,
    },
    /// Ephemeral npm maintainer OAuth fallback evidence form (`"npm_maintainer_oauth"`, `2`).
    NpmMaintainerOauth {
        /// Explicit publishing or escrow claim verification purpose.
        purpose: PublisherProofPurpose,
        /// Closed claimant principal identifier form.
        principal_form: PrincipalIdFormDescriptor,
    },
}

/// Closed bounded verdict form descriptor computable strictly from declarations and plan parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublisherProofVerdictFormDescriptor {
    /// Verified Sigstore provenance verdict form (`"verified_provenance"`, `1`).
    Provenance {
        /// Explicit publishing or escrow claim verification purpose.
        purpose: PublisherProofPurpose,
        /// Closed claimant principal identifier form.
        principal_form: PrincipalIdFormDescriptor,
        /// Required Fulcio + Rekor transparency verification policy.
        transparency_policy: SigstoreTransparencyPolicy,
    },
    /// Verified maintainer OAuth verdict form (`"verified_maintainer_oauth"`, `2`).
    MaintainerOauth {
        /// Explicit publishing or escrow claim verification purpose.
        purpose: PublisherProofPurpose,
        /// Closed claimant principal identifier form.
        principal_form: PrincipalIdFormDescriptor,
    },
}

/// Constructor parameters for [`PublisherProofPlanParams::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PublisherProofPlanParamsConstructorParams {
    /// Verification purpose (`ExplicitPublishing` or `EscrowClaim`).
    pub proof_purpose: PublisherProofPurpose,
    /// Deployment authority posture required to match `proof_purpose.required_authority_posture()`.
    pub authority_posture: DeploymentAuthorityPosture,
    /// Closed claimant principal identifier form.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Per-package Sigstore provenance availability posture fixed ahead of execution.
    pub provenance_availability: PackageProvenanceAvailability,
    /// Minimum admissible proof class for member selection.
    pub minimum_proof_class: ClaimProofClassIdentifier,
    /// Maximum verification verdict validity window bounded to `MIN_PROOF_VALIDITY_WINDOW_SECONDS..=MAX_PROOF_VALIDITY_WINDOW_SECONDS`.
    pub max_proof_validity_window_seconds: u64,
}

/// Two-arm return type for [`PublisherProofPlanParams::try_new`].
pub type PublisherProofPlanParamsTryNewReturn =
    Result<PublisherProofPlanParams, PublisherProofDeclarationError>;

/// Validated stage plan parameters gating authority posture, validity window, and member strength admission (`PC-01`, `PC-02`, `PC-03`).
///
/// # Examples
///
/// ```
/// // Covers: PC-01, PC-02, PC-03, BRANCH-PLAN-PARAMS-ADMITTED, BRANCH-PLAN-PARAMS-ADMITS-MEMBER-PASS, BRANCH-PLAN-PARAMS-ADMITS-MEMBER-REFUSED
/// // Contract: PublisherProofPlanParams admits valid explicit-publishing plans and enforces provenance precedence over maintainer OAuth.
/// // Arrange: valid ExplicitPublishing plan parameters with Provenance available and minimum class MaintainerOauth.
/// // Act: construct via try_new and query admits_member for Provenance and MaintainerOauth.
/// // Assert: try_new succeeds, Provenance is admitted, and MaintainerOauth is refused while provenance is available.
/// use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
/// use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;
/// use publisher_proof_port::declaration::{
///     PackageProvenanceAvailability, PublisherProofDeclarationError, PublisherProofIdentifier,
///     PublisherProofPlanParams, PublisherProofPlanParamsConstructorParams, PublisherProofPurpose,
/// };
///
/// // Arrange
/// let params = PublisherProofPlanParamsConstructorParams {
///     proof_purpose: PublisherProofPurpose::ExplicitPublishing,
///     authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
///     principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
///     provenance_availability: PackageProvenanceAvailability::Available,
///     minimum_proof_class: ClaimProofClassIdentifier::MaintainerOauth,
///     max_proof_validity_window_seconds: 3_600,
/// };
///
/// // Act
/// let plan = PublisherProofPlanParams::try_new(params)?;
/// let provenance_ok = plan.admits_member(PublisherProofIdentifier::Provenance);
/// let oauth_ok = plan.admits_member(PublisherProofIdentifier::MaintainerOauth);
///
/// // Assert
/// assert_eq!(plan.proof_purpose(), PublisherProofPurpose::ExplicitPublishing);
/// assert!(provenance_ok);
/// assert!(!oauth_ok);
/// # Ok::<(), PublisherProofDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherProofPlanParams {
    pub(super) proof_purpose: PublisherProofPurpose,
    pub(super) authority_posture: DeploymentAuthorityPosture,
    pub(super) principal_form: PrincipalIdFormDescriptor,
    pub(super) provenance_availability: PackageProvenanceAvailability,
    pub(super) minimum_proof_class: ClaimProofClassIdentifier,
    pub(super) max_proof_validity_window_seconds: u64,
}

/// Constructor parameters for [`PublisherProofMemberDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublisherProofMemberDeclarationConstructorParams {
    /// Closed family member identifier declared by this member.
    pub identifier: PublisherProofIdentifier,
    /// Non-empty bounded set of evidence forms accepted by this member.
    pub accepted_evidence_forms: BTreeSet<PublisherProofEvidenceFormDescriptor>,
    /// Non-empty bounded set of verdict forms emitted in 1-to-1 bijection with `accepted_evidence_forms`.
    pub emitted_verdict_forms: BTreeSet<PublisherProofVerdictFormDescriptor>,
    /// Finality mode (`NonIrreversible`).
    pub finality_mode: PublisherProofFinalityMode,
    /// Crash-repetition policy (`SafeIdempotentRetry`).
    pub crash_repetition_policy: PublisherProofCrashRepetitionPolicy,
    /// Must be `false` for non-irreversible outside-service verification.
    pub performs_irreversible_side_effect: bool,
    /// Must be `true` because verification can refuse invalid proofs after admission.
    pub can_raise_post_admission_refusal: bool,
    /// Must be `false` because no irreversible own effect precedes refusal.
    pub refusal_can_follow_own_effect: bool,
    /// Must be `false` because `publisher-proof-port` members declare zero fixed inner family selections.
    pub has_inner_family_selections: bool,
    /// Maximum supported verdict validity window bounded to `MIN_PROOF_VALIDITY_WINDOW_SECONDS..=MAX_PROOF_VALIDITY_WINDOW_SECONDS`.
    pub max_supported_validity_window_seconds: u64,
}

/// Two-arm return type for [`PublisherProofMemberDeclaration::try_new`].
pub type PublisherProofMemberDeclarationTryNewReturn =
    Result<PublisherProofMemberDeclaration, PublisherProofDeclarationError>;

/// Validated member capability declaration for a `publisher-proof-port` member.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherProofMemberDeclaration {
    pub(super) identifier: PublisherProofIdentifier,
    pub(super) accepted_evidence_forms: BTreeSet<PublisherProofEvidenceFormDescriptor>,
    pub(super) emitted_verdict_forms: BTreeSet<PublisherProofVerdictFormDescriptor>,
    pub(super) finality_mode: PublisherProofFinalityMode,
    pub(super) crash_repetition_policy: PublisherProofCrashRepetitionPolicy,
    pub(super) performs_irreversible_side_effect: bool,
    pub(super) can_raise_post_admission_refusal: bool,
    pub(super) refusal_can_follow_own_effect: bool,
    pub(super) has_inner_family_selections: bool,
    pub(super) max_supported_validity_window_seconds: u64,
}
