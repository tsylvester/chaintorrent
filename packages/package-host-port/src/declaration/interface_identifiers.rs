//! Public width, ceiling, customization constants, closed identifiers, and admission return aliases for [`super`].

use super::interface_error::PackageHostDeclarationError;

/// Leading nonzero `u8` `PackageHostEncodingVersion` wire tag byte width (`1`).
pub const ENCODING_VERSION_TAG_BYTES: usize = 1;

/// Fixed `bytes32` on-chain `AliasRecord` namespace-identifier byte width (`32`).
pub const NAMESPACE_ID_BYTE_LENGTH: usize = 32;

/// Fixed `512`-bit W3C Subresource Integrity `sha512` digest byte width (`64`).
pub const INTEGRITY_SHA512_BYTE_LENGTH: usize = 64;

/// Inclusive minimum pre-parse loopback HTTP request byte ceiling (`256`).
pub const MIN_PRE_PARSE_REQUEST_CEILING_BYTES: u32 = 256;

/// Inclusive maximum pre-parse loopback HTTP request byte ceiling (`65_536`, 64 KiB).
pub const MAX_PRE_PARSE_REQUEST_CEILING_BYTES: u32 = 65_536;

/// Inclusive minimum npm package-name byte length (`1`).
pub const MIN_PACKAGE_NAME_BYTES: usize = 1;

/// Inclusive maximum npm package-name byte length (`214`).
pub const MAX_PACKAGE_NAME_BYTES: usize = 214;

/// Inclusive minimum canonical SemVer 2.0.0 package-version byte length (`5`, `"0.0.0"`).
pub const MIN_PACKAGE_VERSION_BYTES: usize = 5;

/// Inclusive maximum canonical SemVer 2.0.0 package-version byte length (`256`).
pub const MAX_PACKAGE_VERSION_BYTES: usize = 256;

/// Inclusive minimum npm dist-tag byte length (`1`).
pub const MIN_DIST_TAG_BYTES: usize = 1;

/// Inclusive maximum npm dist-tag byte length (`128`).
pub const MAX_DIST_TAG_BYTES: usize = 128;

/// Inclusive maximum W3C SRI `sha512-...` string byte length (`128`).
pub const MAX_SRI_INTEGRITY_STRING_BYTES: usize = 128;

/// Inclusive minimum canonical HTTPS registry-host byte length (`11`, `"https://a.b"`).
pub const MIN_CANONICAL_REGISTRY_HOST_BYTES: usize = 11;

/// Inclusive maximum canonical HTTPS registry-host byte length (`256`).
pub const MAX_CANONICAL_REGISTRY_HOST_BYTES: usize = 256;

/// Inclusive maximum canonical portable tarball URL byte length (`1_024`).
pub const MAX_CANONICAL_TARBALL_URL_BYTES: usize = 1_024;

/// Inclusive maximum append-only ledger alias entries evaluated per `name@version` lookup (`64`).
pub const MAX_ALIAS_CANDIDATE_ENTRIES: usize = 64;

/// Inclusive maximum client-trusted `SourceKey` commitments per lookup (`32`).
pub const MAX_TRUSTED_SOURCE_KEYS: usize = 32;

/// Inclusive maximum release-statement signature byte length (`512`).
pub const MAX_ALIAS_SIGNATURE_BYTES: usize = 512;

/// Inclusive maximum outer `ClientEvidenceAliasProduct` encoded frame bytes (`131_072`, 128 KiB).
pub const MAX_CLIENT_EVIDENCE_ALIAS_ENCODED_BYTES: usize = 131_072;

/// Inclusive maximum per-tarball `package.json` manifest byte length (`65_536`, 64 KiB).
pub const MAX_PACKAGE_JSON_BYTES: usize = 65_536;

/// Inclusive maximum version entries in a portable packument (`128`).
pub const MAX_PACKUMENT_VERSIONS: usize = 128;

/// Inclusive maximum `dist-tags` entries in a portable packument (`64`).
pub const MAX_PACKUMENT_DIST_TAGS: usize = 64;

/// Inclusive maximum outer `PortablePackumentProduct` encoded frame bytes (`524_288`, 512 KiB).
pub const MAX_PORTABLE_PACKUMENT_ENCODED_BYTES: usize = 524_288;

/// Inclusive maximum inline verified tarball response bytes on `LoopbackRegistryProduct` (`262_144`, 256 KiB).
pub const MAX_TARBALL_RESPONSE_BYTES: usize = 262_144;

/// Inclusive maximum outer `LoopbackRegistryProduct` encoded frame bytes (`786_432`, 768 KiB).
pub const MAX_LOOPBACK_REGISTRY_ENCODED_BYTES: usize = 786_432;

/// Fingerprint transcript header width `[product_kind_tag, form_descriptor.wire_code()]` (`2`).
pub const PRODUCT_FINGERPRINT_HEADER_BYTES: usize = 2;

/// Maximum fixed-width canonical form-descriptor parameter bytes appended to fingerprint transcripts (`6`).
pub const MAX_PRODUCT_FINGERPRINT_DESCRIPTOR_PARAM_BYTES: usize = 6;

/// Target-width-independent `u32` little-endian length prefix width in fingerprint transcripts (`4`).
pub const PRODUCT_FINGERPRINT_LENGTH_PREFIX_BYTES: usize = 4;

/// Maximum caller-supplied fingerprint `context` byte length (`32_768`, 32 KiB).
pub const MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES: usize = 32_768;

/// Domain-separation `KMAC256` customization string for `package-host-port` composite product fingerprints.
pub const PACKAGE_HOST_FINGERPRINT_CUSTOMIZATION: &[u8] =
    b"chaintorrent.package-host.fingerprint.v1";

/// Domain-separation `KMAC256` customization string for `package-host-port` secret-wrapper digests.
pub const PACKAGE_HOST_SECRET_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.package-host.secret-digest.v1";

/// Closed domain identifier typing unknown-spelling and unknown-wire-code refusals across [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackageHostDomain {
    /// Domain identifier set itself.
    Domain,
    /// Selectable package-host family member identifier set.
    MemberIdentifier,
    /// Additive private canonical encoding version identifier set.
    EncodingVersion,
    /// Package namespace identifier set.
    Namespace,
    /// Read-only loopback HTTP method identifier set.
    HttpMethod,
    /// Read-only least-authority scope identifier set.
    AuthorityScope,
    /// Fail-closed client-evidence alias selection policy set.
    AliasEvidencePolicy,
    /// Client-held alias verification evidence kind set.
    AliasEvidenceKind,
    /// Metadata-store portability policy identifier set.
    MetadataStorePolicy,
    /// Mutable `dist-tags` trust classification identifier set.
    DistTagsTrustClass,
    /// Upstream registry availability mode identifier set.
    UpstreamAvailability,
    /// Subresource Integrity digest algorithm identifier set.
    IntegrityAlgorithm,
    /// Package-host family operation kind identifier set.
    OperationKind,
    /// Package-host stage input slot identifier set.
    InputSlot,
    /// Package-host stage output slot identifier set.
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

/// Two-arm boundary admission return type for [`PackageHostDomain`].
pub type PackageHostDomainAdmissionReturn = Result<PackageHostDomain, PackageHostDeclarationError>;

/// Closed selectable package-host family member identifier (`PR-01`).
///
/// # Examples
///
/// ```
/// // Covers: PR-01, XA-01, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// // Contract: PackageHostIdentifier::Npm maps to spelling "npm" and wire code 1_u8 and round-trips through name and wire-code admission.
/// // Arrange: PackageHostIdentifier::Npm.
/// // Act: read name() and wire_code(), then re-admit via try_from_name and try_from_wire_code.
/// // Assert: spelling is "npm", wire_code is 1_u8, and both admissions return Ok(PackageHostIdentifier::Npm).
/// use package_host_port::declaration::{PackageHostDeclarationError, PackageHostIdentifier};
///
/// // Arrange
/// let member = PackageHostIdentifier::Npm;
///
/// // Act
/// let spelling = member.name();
/// let wire_code = member.wire_code();
/// let from_name = PackageHostIdentifier::try_from_name(spelling)?;
/// let from_code = PackageHostIdentifier::try_from_wire_code(wire_code)?;
///
/// // Assert
/// assert_eq!(spelling, "npm");
/// assert_eq!(wire_code, 1_u8);
/// assert_eq!(from_name, PackageHostIdentifier::Npm);
/// assert_eq!(from_code, PackageHostIdentifier::Npm);
/// # Ok::<(), PackageHostDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackageHostIdentifier {
    /// Loopback npm registry package-host member (`"npm"`, wire code `1_u8`).
    Npm,
}

/// Two-arm boundary admission return type for [`PackageHostIdentifier`].
pub type PackageHostIdentifierAdmissionReturn =
    Result<PackageHostIdentifier, PackageHostDeclarationError>;

/// Closed additive canonical encoding version prepended ahead of every owned boundary product wrapper (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackageHostEncodingVersion {
    /// Initial deterministic length-framed version (`"v1"`, wire code `1_u8`).
    V1,
}

/// Two-arm boundary admission return type for [`PackageHostEncodingVersion`].
pub type PackageHostEncodingVersionAdmissionReturn =
    Result<PackageHostEncodingVersion, PackageHostDeclarationError>;

/// Closed package namespace identifier shared across `package-host-port` and `ingest-port` (`PR-01`, `PR-02`).
///
/// # Examples
///
/// ```
/// // Covers: PR-01, PR-02, BRANCH-NAMESPACE-AND-POSTURE-PROJECTIONS
/// // Contract: PackageNamespaceIdentifier::Npm projects onto the fixed 32-byte domain tag without deriving asset identity from package names.
/// // Arrange: PackageNamespaceIdentifier::Npm.
/// // Act: call namespace_id_bytes32().
/// // Assert: returns *b"chaintorrent.namespace.npm\0\0\0\0\0\0".
/// use package_host_port::declaration::PackageNamespaceIdentifier;
///
/// // Arrange
/// let namespace = PackageNamespaceIdentifier::Npm;
///
/// // Act
/// let bytes = namespace.namespace_id_bytes32();
///
/// // Assert
/// assert_eq!(bytes, *b"chaintorrent.namespace.npm\0\0\0\0\0\0");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackageNamespaceIdentifier {
    /// npm registry package namespace (`"npm"`, wire code `1_u8`).
    Npm,
}

/// Two-arm boundary admission return type for [`PackageNamespaceIdentifier`].
pub type PackageNamespaceIdentifierAdmissionReturn =
    Result<PackageNamespaceIdentifier, PackageHostDeclarationError>;

/// Closed read-only HTTP method identifier for loopback npm registry requests (`XA-02`, `PR-01`).
///
/// # Examples
///
/// ```
/// // Covers: XA-02, PR-01, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// // Contract: LoopbackHttpMethod admits read-only "get" and "head" and refuses mutating verbs like "put" fail-closed.
/// // Arrange: "get", "head", and mutating verb "put".
/// // Act: admit each spelling through LoopbackHttpMethod::try_from_name.
/// // Assert: "get" -> Ok(Get), "head" -> Ok(Head), and "put" -> Err(UnknownIdentifierName).
/// use package_host_port::declaration::{
///     LoopbackHttpMethod, PackageHostDeclarationError, PackageHostDomain,
/// };
///
/// // Arrange
/// let get_str = "get";
/// let head_str = "head";
/// let put_str = "put";
///
/// // Act
/// let get_res = LoopbackHttpMethod::try_from_name(get_str);
/// let head_res = LoopbackHttpMethod::try_from_name(head_str);
/// let put_res = LoopbackHttpMethod::try_from_name(put_str);
///
/// // Assert
/// assert_eq!(get_res, Ok(LoopbackHttpMethod::Get));
/// assert_eq!(head_res, Ok(LoopbackHttpMethod::Head));
/// assert_eq!(
///     put_res,
///     Err(PackageHostDeclarationError::UnknownIdentifierName {
///         domain: PackageHostDomain::HttpMethod,
///         unrecognized_name: "put".to_owned(),
///     })
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LoopbackHttpMethod {
    /// HTTP `GET` (`"get"`, wire code `1_u8`).
    Get,
    /// HTTP `HEAD` (`"head"`, wire code `2_u8`).
    Head,
}

/// Two-arm boundary admission return type for [`LoopbackHttpMethod`].
pub type LoopbackHttpMethodAdmissionReturn =
    Result<LoopbackHttpMethod, PackageHostDeclarationError>;

/// Closed least-authority capability scope for loopback package-host callers (`XA-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackageHostAuthorityScope {
    /// Strictly read-only package resolution and verified CAS serving (`"read_only_resolution_and_cas_serve"`, wire code `1_u8`).
    ReadOnlyResolutionAndCasServe,
}

/// Two-arm boundary admission return type for [`PackageHostAuthorityScope`].
pub type PackageHostAuthorityScopeAdmissionReturn =
    Result<PackageHostAuthorityScope, PackageHostDeclarationError>;

/// Closed fail-closed client-evidence alias selection policy carrying zero unverified or peer-testimony variant (`PR-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AliasEvidencePolicy {
    /// Admits verified signed statements or verified decrypted-root lockfile integrity matches (`"signed_statement_or_decrypted_integrity"`, wire code `1_u8`).
    SignedStatementOrDecryptedIntegrity,
    /// Admits verified signed release statements only (`"signed_statement_only"`, wire code `2_u8`).
    SignedStatementOnly,
}

/// Two-arm boundary admission return type for [`AliasEvidencePolicy`].
pub type AliasEvidencePolicyAdmissionReturn =
    Result<AliasEvidencePolicy, PackageHostDeclarationError>;

/// Closed client-held evidence kind proving alias selection (`PR-02`).
///
/// # Examples
///
/// ```
/// // Covers: PR-02, BRANCH-EVIDENCE-KIND-SATISFIES-POLICY, BRANCH-EVIDENCE-KIND-REFUSED-BY-STRICT-POLICY
/// // Contract: VerifiedSignedStatement satisfies every AliasEvidencePolicy, while VerifiedDecryptedIntegrity is refused by SignedStatementOnly.
/// // Arrange: both AliasEvidenceKind variants and both AliasEvidencePolicy variants.
/// // Act: evaluate satisfies_policy across all four combinations.
/// // Assert: only (VerifiedDecryptedIntegrity, SignedStatementOnly) returns false.
/// use package_host_port::declaration::{AliasEvidenceKind, AliasEvidencePolicy};
///
/// // Arrange
/// let signed = AliasEvidenceKind::VerifiedSignedStatement;
/// let decrypted = AliasEvidenceKind::VerifiedDecryptedIntegrity;
///
/// // Act
/// let signed_lenient =
///     signed.satisfies_policy(AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity);
/// let signed_strict = signed.satisfies_policy(AliasEvidencePolicy::SignedStatementOnly);
/// let decrypted_lenient =
///     decrypted.satisfies_policy(AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity);
/// let decrypted_strict = decrypted.satisfies_policy(AliasEvidencePolicy::SignedStatementOnly);
///
/// // Assert
/// assert!(signed_lenient);
/// assert!(signed_strict);
/// assert!(decrypted_lenient);
/// assert!(!decrypted_strict);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AliasEvidenceKind {
    /// Release statement verified under a client-trusted `SourceKey` (`"verified_signed_statement"`, wire code `1_u8`).
    VerifiedSignedStatement,
    /// Decrypted-root tarball integrity matched against client lockfile integrity (`"verified_decrypted_integrity"`, wire code `2_u8`).
    VerifiedDecryptedIntegrity,
}

/// Two-arm boundary admission return type for [`AliasEvidenceKind`].
pub type AliasEvidenceKindAdmissionReturn = Result<AliasEvidenceKind, PackageHostDeclarationError>;

/// Closed metadata-store portability policy (`PR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MetadataStorePolicy {
    /// Zero persistent local package-metadata database (`"zero_local_metadata_store"`, wire code `1_u8`).
    ZeroLocalMetadataStore,
}

/// Two-arm boundary admission return type for [`MetadataStorePolicy`].
pub type MetadataStorePolicyAdmissionReturn =
    Result<MetadataStorePolicy, PackageHostDeclarationError>;

/// Closed trust classification for upstream mutable `dist-tags` (`PR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DistTagsTrustClass {
    /// Best-effort mutable upstream source state that may be pruned during upstream outage (`"best_effort_mutable_source_state"`, wire code `1_u8`).
    BestEffortMutableSourceState,
}

/// Two-arm boundary admission return type for [`DistTagsTrustClass`].
pub type DistTagsTrustClassAdmissionReturn =
    Result<DistTagsTrustClass, PackageHostDeclarationError>;

/// Closed upstream registry availability mode governing `dist-tags` handling during packument synthesis (`PR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UpstreamRegistryAvailability {
    /// Upstream registry is reachable; dangling `dist-tags` are refused (`"available"`, wire code `1_u8`).
    Available,
    /// Upstream registry is in outage; `dist-tags` targeting non-decryptable versions are pruned (`"outage"`, wire code `2_u8`).
    Outage,
}

/// Two-arm boundary admission return type for [`UpstreamRegistryAvailability`].
pub type UpstreamRegistryAvailabilityAdmissionReturn =
    Result<UpstreamRegistryAvailability, PackageHostDeclarationError>;

/// Closed W3C Subresource Integrity digest algorithm identifier (`PR-02`, `PR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IntegrityAlgorithmIdentifier {
    /// `512`-bit SHA-512 SRI algorithm (`"sha512"`, wire code `1_u8`).
    Sha512,
}

/// Two-arm boundary admission return type for [`IntegrityAlgorithmIdentifier`].
pub type IntegrityAlgorithmIdentifierAdmissionReturn =
    Result<IntegrityAlgorithmIdentifier, PackageHostDeclarationError>;

/// Closed package-host family operation kind identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackageHostOperationKind {
    /// Serve a read-only loopback npm registry request (`"serve_loopback_request"`, wire code `1_u8`).
    ServeLoopbackRequest,
    /// Resolve a `name@version` alias strictly via client-held evidence (`"resolve_client_evidence_alias"`, wire code `2_u8`).
    ResolveClientEvidenceAlias,
    /// Synthesize a portable zero-metadata-store packument (`"synthesize_portable_packument"`, wire code `3_u8`).
    SynthesizePortablePackument,
}

/// Two-arm boundary admission return type for [`PackageHostOperationKind`].
pub type PackageHostOperationKindAdmissionReturn =
    Result<PackageHostOperationKind, PackageHostDeclarationError>;

/// Closed package-host stage input slot identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackageHostInputSlot {
    /// Inbound loopback HTTP request slot (`"loopback_inbound_request"`, wire code `1_u8`).
    LoopbackInboundRequest,
    /// Client-evidence alias lookup query slot (`"alias_lookup_query"`, wire code `2_u8`).
    AliasLookupQuery,
    /// Portable packument synthesis input slot (`"packument_synthesis_input"`, wire code `3_u8`).
    PackumentSynthesisInput,
}

/// Two-arm boundary admission return type for [`PackageHostInputSlot`].
pub type PackageHostInputSlotAdmissionReturn =
    Result<PackageHostInputSlot, PackageHostDeclarationError>;

/// Closed package-host stage output slot identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackageHostOutputSlot {
    /// Outbound loopback HTTP response slot (`"loopback_outbound_response"`, wire code `1_u8`).
    LoopbackOutboundResponse,
    /// Client-evidence alias resolution record slot (`"alias_resolution_record"`, wire code `2_u8`).
    AliasResolutionRecord,
    /// Assembled portable packument output slot (`"assembled_portable_packument"`, wire code `3_u8`).
    AssembledPortablePackument,
}

/// Two-arm boundary admission return type for [`PackageHostOutputSlot`].
pub type PackageHostOutputSlotAdmissionReturn =
    Result<PackageHostOutputSlot, PackageHostDeclarationError>;

/// Closed property identifier inherited from an input slot to an output slot in member declarations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackageHostInheritedProperty {
    /// Package namespace property (`"namespace"`, wire code `1_u8`).
    Namespace,
    /// Read-only authority scope property (`"authority_scope"`, wire code `2_u8`).
    AuthorityScope,
    /// Client-evidence alias policy property (`"evidence_policy"`, wire code `3_u8`).
    EvidencePolicy,
    /// Zero-metadata-store policy property (`"metadata_store_policy"`, wire code `4_u8`).
    MetadataStorePolicy,
    /// Mutable `dist-tags` trust-class property (`"dist_tags_trust_class"`, wire code `5_u8`).
    DistTagsTrustClass,
    /// Upstream availability mode property (`"upstream_availability"`, wire code `6_u8`).
    UpstreamAvailability,
    /// Option C1 commitment scheme property (`"commitment_scheme"`, wire code `7_u8`).
    CommitmentScheme,
    /// Canonical `DeploymentId` form property (`"deployment_id_form"`, wire code `8_u8`).
    DeploymentIdForm,
}

/// Two-arm boundary admission return type for [`PackageHostInheritedProperty`].
pub type PackageHostInheritedPropertyAdmissionReturn =
    Result<PackageHostInheritedProperty, PackageHostDeclarationError>;

/// Closed cross-slot invariant relation identifier declared by package-host members.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackageHostCrossSlotRelation {
    /// Namespace agreement across slots (`"namespace_agreement"`, wire code `1_u8`).
    NamespaceAgreement,
    /// Authority-scope agreement across slots (`"authority_scope_agreement"`, wire code `2_u8`).
    AuthorityScopeAgreement,
    /// Option C1 `CtMerkle512_4kV1` plaintext commitment agreement (`"plaintext_ct_merkle_512_commitment_agreement"`, wire code `3_u8`).
    PlaintextCtMerkle512CommitmentAgreement,
    /// Canonical `DeploymentIdFormDescriptor::CanonicalBytes64` agreement (`"canonical_deployment_id_form_agreement"`, wire code `4_u8`).
    CanonicalDeploymentIdFormAgreement,
    /// Alias evidence-policy agreement (`"evidence_policy_agreement"`, wire code `5_u8`).
    EvidencePolicyAgreement,
    /// Zero-metadata-store portability agreement (`"zero_metadata_store_portability_agreement"`, wire code `6_u8`).
    ZeroMetadataStorePortabilityAgreement,
}

/// Two-arm boundary admission return type for [`PackageHostCrossSlotRelation`].
pub type PackageHostCrossSlotRelationAdmissionReturn =
    Result<PackageHostCrossSlotRelation, PackageHostDeclarationError>;

/// Closed acyclic inner family selection permitted for package-host members (`XA-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackageHostInnerSelection {
    /// Upstream `hashing-port` family (`"hashing"`, wire code `1_u8`).
    Hashing,
    /// Upstream `storage-port` family (`"storage"`, wire code `2_u8`).
    Storage,
    /// Upstream `cas-port` family (`"cas"`, wire code `3_u8`).
    Cas,
}

/// Two-arm boundary admission return type for [`PackageHostInnerSelection`].
pub type PackageHostInnerSelectionAdmissionReturn =
    Result<PackageHostInnerSelection, PackageHostDeclarationError>;

/// Closed side-effect posture for package-host members (`XA-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackageHostEffectPosture {
    /// Strictly read-only, non-irreversible posture (`"read_only_non_irreversible"`, wire code `1_u8`).
    ReadOnlyNonIrreversible,
}

/// Two-arm boundary admission return type for [`PackageHostEffectPosture`].
pub type PackageHostEffectPostureAdmissionReturn =
    Result<PackageHostEffectPosture, PackageHostDeclarationError>;

/// Closed crash-repetition behavior for package-host members.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackageHostCrashRepetition {
    /// Read-only calls are safely repeatable after crashes (`"safe_read_only_repeatable"`, wire code `1_u8`).
    SafeReadOnlyRepeatable,
}

/// Two-arm boundary admission return type for [`PackageHostCrashRepetition`].
pub type PackageHostCrashRepetitionAdmissionReturn =
    Result<PackageHostCrashRepetition, PackageHostDeclarationError>;

/// Closed SemVer 2.0.0 release rank ordering prereleases strictly ahead of stable releases (`Prerelease < Stable`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackageVersionReleaseRank {
    /// Version carrying one or more `-<prerelease>` identifiers (`"prerelease"`, wire code `1_u8`).
    Prerelease,
    /// Stable version carrying no `-<prerelease>` identifiers (`"stable"`, wire code `2_u8`).
    Stable,
}
