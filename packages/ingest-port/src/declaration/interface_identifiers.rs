//! Public width, ceiling, deadline, retry, signature, customization constants, closed identifiers, and admission return aliases for [`super`].

use super::interface_error::IngestDeclarationError;

/// Inclusive minimum upstream tarball response byte ceiling (`1_024`, 1 KiB).
pub const MIN_UPSTREAM_TARBALL_CEILING_BYTES: u32 = 1_024;

/// Inclusive maximum upstream tarball response byte ceiling (`524_288`, 512 KiB).
pub const MAX_UPSTREAM_TARBALL_CEILING_BYTES: u32 = 524_288;

/// Inclusive minimum process-boundary ingest deadline in milliseconds (`100`, 100 ms).
pub const MIN_INGEST_DEADLINE_MILLIS: u64 = 100;

/// Inclusive maximum process-boundary ingest deadline in milliseconds (`120_000`, 120 s).
pub const MAX_INGEST_DEADLINE_MILLIS: u64 = 120_000;

/// Inclusive maximum total upstream fetch attempts including initial try (`5`).
pub const MAX_INGEST_RETRY_ATTEMPTS: u8 = 5;

/// Inclusive minimum single-step retry backoff in milliseconds (`25`, 25 ms).
pub const MIN_INGEST_RETRY_BACKOFF_MILLIS: u64 = 25;

/// Inclusive maximum single-step retry backoff in milliseconds (`30_000`, 30 s).
pub const MAX_INGEST_RETRY_BACKOFF_MILLIS: u64 = 30_000;

/// Inclusive minimum raw fixed-width `r || s` `ECDSA P-256` signature byte length (`64`).
pub const MIN_ECDSA_SIGNATURE_BYTES: usize = 64;

/// Inclusive maximum `ECDSA P-256`/`P-384` raw or ASN.1 DER release-attestation signature byte length (`128`).
pub const MAX_INGEST_ATTESTATION_SIGNATURE_BYTES: usize = 128;

/// Inclusive maximum canonical `"<package_name>@<version>:<sri_integrity>"` release-attestation statement preimage byte length (`640`).
pub const MAX_ATTESTATION_STATEMENT_PREIMAGE_BYTES: usize = 640;

/// Inclusive maximum outer [`super::UpstreamTarballProduct`] encoded frame byte ceiling (`557_056`, 544 KiB).
pub const MAX_UPSTREAM_TARBALL_ENCODED_BYTES: usize = 557_056;

/// Inclusive maximum outer [`super::ReleaseAttestationProduct`] encoded frame byte ceiling (`65_536`, 64 KiB).
pub const MAX_RELEASE_ATTESTATION_ENCODED_BYTES: usize = 65_536;

/// Inclusive maximum outer [`super::EscrowProvenanceProduct`] encoded frame byte ceiling (`98_304`, 96 KiB).
pub const MAX_ESCROW_PROVENANCE_ENCODED_BYTES: usize = 98_304;

/// Fingerprint transcript header width `[product_kind_tag, form_descriptor.wire_code()]` (`2`).
pub const PRODUCT_FINGERPRINT_HEADER_BYTES: usize = 2;

/// Maximum fixed-width canonical form-descriptor parameter bytes appended to fingerprint transcripts (`25`).
pub const MAX_PRODUCT_FINGERPRINT_DESCRIPTOR_PARAM_BYTES: usize = 25;

/// Target-width-independent `u32` little-endian length prefix width in fingerprint transcripts (`4`).
pub const PRODUCT_FINGERPRINT_LENGTH_PREFIX_BYTES: usize = 4;

/// Maximum caller-supplied fingerprint `context` byte length (`32_768`, 32 KiB).
pub const MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES: usize = 32_768;

/// Domain-separation `KMAC256` customization string for `ingest-port` composite product fingerprints.
pub const INGEST_FINGERPRINT_CUSTOMIZATION: &[u8] = b"chaintorrent.ingest.fingerprint.v1";

/// Domain-separation `KMAC256` customization string for `ingest-port` secret-wrapper digests.
pub const INGEST_SECRET_DIGEST_CUSTOMIZATION: &[u8] = b"chaintorrent.ingest.secret-digest.v1";

/// Closed domain identifier typing unknown-spelling and unknown-wire-code refusals across [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IngestDomain {
    /// Domain identifier set itself.
    Domain,
    /// Selectable upstream ingest family member identifier set.
    MemberIdentifier,
    /// Additive private canonical encoding version identifier set.
    EncodingVersion,
    /// External upstream attestation signature-scheme policy set.
    AttestationSchemePolicy,
    /// Validated release-attestation presence classification set.
    AttestationPresenceKind,
    /// Upstream tarball mutability posture set.
    MutabilityPosture,
    /// Bounded-retry transient failure classification set.
    TransientFailureKind,
    /// First Finder escrow authority posture set.
    EscrowAuthorityPosture,
    /// Ingest family operation kind identifier set.
    OperationKind,
    /// Ingest stage input slot identifier set.
    InputSlot,
    /// Ingest stage output slot identifier set.
    OutputSlot,
    /// Inherited output-slot property identifier set.
    InheritedProperty,
    /// Cross-slot consistency relation identifier set.
    CrossSlotRelation,
    /// Acyclic fixed inner family selection identifier set.
    InnerSelection,
    /// Read-only side-effect posture identifier set.
    EffectPosture,
    /// Crash-repetition safety posture identifier set.
    CrashRepetition,
}

/// Two-arm boundary admission return type for [`IngestDomain`].
pub type IngestDomainAdmissionReturn = Result<IngestDomain, IngestDeclarationError>;

/// Closed selectable upstream ingest family member identifier (`FF-01`, `PC-02`).
///
/// # Examples
///
/// ```
/// // Covers: FF-01, PC-02, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-SOURCE-NAMESPACE-AND-POSTURE-PROJECTIONS
/// // Contract: IngestIdentifier::Npm maps to spelling "npm", wire code 1_u8, and PackageNamespaceIdentifier::Npm and round-trips name/wire admission.
/// // Arrange: IngestIdentifier::Npm.
/// // Act: read name(), wire_code(), and namespace(), then re-admit via try_from_name and try_from_wire_code.
/// // Assert: spelling is "npm", wire_code is 1_u8, namespace is Npm, and both admissions return Ok(IngestIdentifier::Npm).
/// use ingest_port::declaration::{IngestDeclarationError, IngestIdentifier};
/// use package_host_port::declaration::PackageNamespaceIdentifier;
///
/// // Arrange
/// let source = IngestIdentifier::Npm;
///
/// // Act
/// let spelling = source.name();
/// let wire_code = source.wire_code();
/// let namespace = source.namespace();
/// let from_name = IngestIdentifier::try_from_name(spelling)?;
/// let from_code = IngestIdentifier::try_from_wire_code(wire_code)?;
///
/// // Assert
/// assert_eq!(spelling, "npm");
/// assert_eq!(wire_code, 1_u8);
/// assert_eq!(namespace, PackageNamespaceIdentifier::Npm);
/// assert_eq!(from_name, IngestIdentifier::Npm);
/// assert_eq!(from_code, IngestIdentifier::Npm);
/// # Ok::<(), IngestDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IngestIdentifier {
    /// Upstream npm registry ingest source (`"npm"`, wire code `1_u8`).
    Npm,
}

/// Two-arm boundary admission return type for [`IngestIdentifier`].
pub type IngestIdentifierAdmissionReturn = Result<IngestIdentifier, IngestDeclarationError>;

/// Closed additive canonical encoding version prepended ahead of every owned boundary product wrapper.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IngestEncodingVersion {
    /// Initial deterministic length-framed version (`"v1"`, wire code `1_u8`).
    V1,
}

/// Two-arm boundary admission return type for [`IngestEncodingVersion`].
pub type IngestEncodingVersionAdmissionReturn =
    Result<IngestEncodingVersion, IngestDeclarationError>;

/// Closed upstream registry `SourceKey` attestation signature-scheme policy (`LC08`, `S30`).
///
/// # Examples
///
/// ```
/// // Covers: LC08, S30, BRANCH-ATTESTATION-POLICY-ADMITS-SCHEME, BRANCH-ATTESTATION-POLICY-REFUSES-DISALLOWED-SCHEME
/// // Contract: EcdsaP256Only admits solely EcdsaP256 while EcdsaP256OrP384 admits EcdsaP256 and EcdsaP384 and refuses protocol-owned MlDsa87.
/// // Arrange: EcdsaP256Only and EcdsaP256OrP384 policies.
/// // Act: evaluate admits_signature_scheme across EcdsaP256, EcdsaP384, and MlDsa87.
/// // Assert: EcdsaP256Only admits only EcdsaP256; EcdsaP256OrP384 admits EcdsaP256 and EcdsaP384; both refuse MlDsa87.
/// use ingest_port::declaration::IngestAttestationSchemePolicy;
/// use protocol_products::key_commitment::SignatureSchemeId;
///
/// // Arrange
/// let base_policy = IngestAttestationSchemePolicy::EcdsaP256Only;
/// let pq_chain_policy = IngestAttestationSchemePolicy::EcdsaP256OrP384;
///
/// // Act & Assert
/// assert!(base_policy.admits_signature_scheme(SignatureSchemeId::EcdsaP256));
/// assert!(!base_policy.admits_signature_scheme(SignatureSchemeId::EcdsaP384));
/// assert!(!base_policy.admits_signature_scheme(SignatureSchemeId::MlDsa87));
/// assert!(pq_chain_policy.admits_signature_scheme(SignatureSchemeId::EcdsaP256));
/// assert!(pq_chain_policy.admits_signature_scheme(SignatureSchemeId::EcdsaP384));
/// assert!(!pq_chain_policy.admits_signature_scheme(SignatureSchemeId::MlDsa87));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IngestAttestationSchemePolicy {
    /// `Base` (`RIP-7212`) policy confining upstream attestations strictly to `ECDSA P-256` (`"ecdsa_p256_only"`, wire code `1_u8`).
    EcdsaP256Only,
    /// `Chain_PQ` (`0x0B` contract-only `p256Verify`/`p384Verify`) policy admitting `ECDSA P-256` and `ECDSA P-384` (`"ecdsa_p256_or_p384"`, wire code `2_u8`).
    EcdsaP256OrP384,
}

/// Two-arm boundary admission return type for [`IngestAttestationSchemePolicy`].
pub type IngestAttestationSchemePolicyAdmissionReturn =
    Result<IngestAttestationSchemePolicy, IngestDeclarationError>;

/// Closed validated release-attestation presence kind carrying zero unverified-signature arm (`FF-01`, `PC-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AttestationPresenceKind {
    /// Cryptographically verified upstream registry release attestation (`"verified_signature"`, wire code `1_u8`).
    VerifiedSignature,
    /// Explicitly recorded absence of an upstream registry signature (`"recorded_absence"`, wire code `2_u8`).
    RecordedAbsence,
}

/// Two-arm boundary admission return type for [`AttestationPresenceKind`].
pub type AttestationPresenceKindAdmissionReturn =
    Result<AttestationPresenceKind, IngestDeclarationError>;

/// Closed upstream tarball mutability posture forbidding in-place tarball modification (`FF-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TarballMutabilityPosture {
    /// Immutable upstream tarball bytes stored unmodified (`"immutable_bytes_required"`, wire code `1_u8`).
    ImmutableBytesRequired,
}

/// Two-arm boundary admission return type for [`TarballMutabilityPosture`].
pub type TarballMutabilityPostureAdmissionReturn =
    Result<TarballMutabilityPosture, IngestDeclarationError>;

/// Closed set of transient upstream failures eligible for bounded retry (`FF-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IngestTransientFailureKind {
    /// TCP/TLS connect timeout before receiving upstream headers (`"connect_timeout"`, wire code `1_u8`).
    ConnectTimeout,
    /// Upstream read deadline elapsed during body transfer (`"read_deadline_elapsed"`, wire code `2_u8`).
    ReadDeadlineElapsed,
    /// Upstream HTTP `429` rate limit (`"upstream_rate_limited"`, wire code `3_u8`).
    UpstreamRateLimited,
    /// Upstream HTTP `502`/`503`/`504` gateway unavailability (`"upstream_gateway_unavailable"`, wire code `4_u8`).
    UpstreamGatewayUnavailable,
}

/// Two-arm boundary admission return type for [`IngestTransientFailureKind`].
pub type IngestTransientFailureKindAdmissionReturn =
    Result<IngestTransientFailureKind, IngestDeclarationError>;

/// Closed First Finder escrow authority posture recording zero maintainer commitment and zero publisher grant (`PC-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EscrowAuthorityPosture {
    /// Zero commitment to any maintainer identity and zero finder publisher rights (`"zero_maintainer_commitment_no_publisher_grant"`, wire code `1_u8`).
    ZeroMaintainerCommitmentNoPublisherGrant,
}

/// Two-arm boundary admission return type for [`EscrowAuthorityPosture`].
pub type EscrowAuthorityPostureAdmissionReturn =
    Result<EscrowAuthorityPosture, IngestDeclarationError>;

/// Closed upstream ingest family operation kind identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IngestOperationKind {
    /// Bounded upstream tarball fetch and integrity check (`"fetch_upstream_tarball"`, wire code `1_u8`).
    FetchUpstreamTarball,
    /// Upstream `SourceKey` release-attestation evaluation (`"verify_release_attestation"`, wire code `2_u8`).
    VerifyReleaseAttestation,
    /// First Finder zero-maintainer-commitment escrow provenance binding (`"bind_escrow_provenance"`, wire code `3_u8`).
    BindEscrowProvenance,
}

/// Two-arm boundary admission return type for [`IngestOperationKind`].
pub type IngestOperationKindAdmissionReturn = Result<IngestOperationKind, IngestDeclarationError>;

/// Closed ingest stage input slot identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IngestInputSlot {
    /// Upstream tarball fetch request input slot (`"tarball_fetch_request"`, wire code `1_u8`).
    TarballFetchRequest,
    /// Release-attestation verification query input slot (`"attestation_verification_query"`, wire code `2_u8`).
    AttestationVerificationQuery,
    /// Escrow provenance binding input slot (`"escrow_provenance_binding_input"`, wire code `3_u8`).
    EscrowProvenanceBindingInput,
}

/// Two-arm boundary admission return type for [`IngestInputSlot`].
pub type IngestInputSlotAdmissionReturn = Result<IngestInputSlot, IngestDeclarationError>;

/// Closed ingest stage output slot identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IngestOutputSlot {
    /// Verified upstream tarball output slot (`"verified_upstream_tarball"`, wire code `1_u8`).
    VerifiedUpstreamTarball,
    /// Validated release attestation output slot (`"validated_release_attestation"`, wire code `2_u8`).
    ValidatedReleaseAttestation,
    /// First Finder escrow provenance record output slot (`"escrow_provenance_record"`, wire code `3_u8`).
    EscrowProvenanceRecord,
}

/// Two-arm boundary admission return type for [`IngestOutputSlot`].
pub type IngestOutputSlotAdmissionReturn = Result<IngestOutputSlot, IngestDeclarationError>;

/// Closed output-slot inherited property identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IngestInheritedProperty {
    /// Upstream ingest source identifier (`"source_identifier"`, wire code `1_u8`).
    SourceIdentifier,
    /// Target package namespace (`"namespace"`, wire code `2_u8`).
    Namespace,
    /// Upstream release-attestation signature-scheme policy (`"attestation_scheme_policy"`, wire code `3_u8`).
    AttestationSchemePolicy,
    /// Upstream tarball response byte ceiling (`"tarball_ceiling"`, wire code `4_u8`).
    TarballCeiling,
    /// Process-boundary deadline and retry call budget (`"deadline_budget"`, wire code `5_u8`).
    DeadlineBudget,
    /// Immutable tarball bytes mutability posture (`"mutability_posture"`, wire code `6_u8`).
    MutabilityPosture,
    /// WebPKI `0-RTT`-rejecting TLS 1.3 transport profile (`"tls_transport_profile"`, wire code `7_u8`).
    TlsTransportProfile,
    /// Universal Option C1 `CT-MERKLE-512-4K-V1` commitment scheme (`"commitment_scheme"`, wire code `8_u8`).
    CommitmentScheme,
    /// Canonical `64`-byte `DeploymentId` form descriptor (`"deployment_id_form"`, wire code `9_u8`).
    DeploymentIdForm,
    /// Canonical `64`-byte `ParameterSetDigest` form descriptor (`"parameter_set_form"`, wire code `10_u8`).
    ParameterSetForm,
    /// Zero-maintainer-commitment escrow authority posture (`"authority_posture"`, wire code `11_u8`).
    AuthorityPosture,
}

/// Two-arm boundary admission return type for [`IngestInheritedProperty`].
pub type IngestInheritedPropertyAdmissionReturn =
    Result<IngestInheritedProperty, IngestDeclarationError>;

/// Closed cross-slot consistency relation identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IngestCrossSlotRelation {
    /// Source identifier and namespace alignment (`"source_and_namespace_alignment"`, wire code `1_u8`).
    SourceAndNamespaceAlignment,
    /// Attestation scheme policy alignment (`"attestation_scheme_policy_alignment"`, wire code `2_u8`).
    AttestationSchemePolicyAlignment,
    /// Option C1 plaintext `CtMerkle512_4kV1` commitment alignment (`"plaintext_ct_merkle_512_commitment_alignment"`, wire code `3_u8`).
    PlaintextCtMerkle512CommitmentAlignment,
    /// Verified tarball digest to release-attestation binding (`"tarball_digest_to_attestation_binding"`, wire code `4_u8`).
    TarballDigestToAttestationBinding,
    /// WebPKI `0-RTT`-rejecting TLS 1.3 transport binding (`"web_pki_zero_rtt_rejecting_tls_binding"`, wire code `5_u8`).
    WebPkiZeroRttRejectingTlsBinding,
    /// Canonical `DeploymentId` and `ParameterSetDigest` forms (`"canonical_deployment_and_parameter_set_forms"`, wire code `6_u8`).
    CanonicalDeploymentAndParameterSetForms,
    /// Zero-maintainer-commitment escrow posture (`"zero_maintainer_commitment_escrow_posture"`, wire code `7_u8`).
    ZeroMaintainerCommitmentEscrowPosture,
}

/// Two-arm boundary admission return type for [`IngestCrossSlotRelation`].
pub type IngestCrossSlotRelationAdmissionReturn =
    Result<IngestCrossSlotRelation, IngestDeclarationError>;

/// Closed acyclic fixed inner family selection identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IngestInnerSelection {
    /// `hashing-port` inner family selection (`"hashing"`, wire code `1_u8`).
    Hashing,
    /// `signature-port` inner family selection (`"signature"`, wire code `2_u8`).
    Signature,
}

/// Two-arm boundary admission return type for [`IngestInnerSelection`].
pub type IngestInnerSelectionAdmissionReturn = Result<IngestInnerSelection, IngestDeclarationError>;

/// Closed read-only side-effect posture identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IngestEffectPosture {
    /// Strictly read-only upstream fetch and verification with zero irreversible effects (`"read_only_non_irreversible"`, wire code `1_u8`).
    ReadOnlyNonIrreversible,
}

/// Two-arm boundary admission return type for [`IngestEffectPosture`].
pub type IngestEffectPostureAdmissionReturn = Result<IngestEffectPosture, IngestDeclarationError>;

/// Closed crash-repetition safety posture identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IngestCrashRepetition {
    /// Safe read-only repeatable invocation under crash recovery (`"safe_read_only_repeatable"`, wire code `1_u8`).
    SafeReadOnlyRepeatable,
}

/// Two-arm boundary admission return type for [`IngestCrashRepetition`].
pub type IngestCrashRepetitionAdmissionReturn =
    Result<IngestCrashRepetition, IngestDeclarationError>;
