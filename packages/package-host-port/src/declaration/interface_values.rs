//! Public validated value objects, constructor parameters, form descriptors, and return aliases for [`super`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, CtMerkle512Root};

use super::interface_error::PackageHostDeclarationError;
use super::interface_identifiers::{
    AliasEvidencePolicy, DistTagsTrustClass, INTEGRITY_SHA512_BYTE_LENGTH,
    IntegrityAlgorithmIdentifier, MetadataStorePolicy, PackageHostAuthorityScope,
    PackageNamespaceIdentifier, PackageVersionReleaseRank, UpstreamRegistryAvailability,
};

/// Constructor parameters for [`PreParseRequestCeiling::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PreParseRequestCeilingConstructorParams {
    /// Declared pre-parse inbound byte limit in `MIN_PRE_PARSE_REQUEST_CEILING_BYTES..=MAX_PRE_PARSE_REQUEST_CEILING_BYTES`.
    pub max_bytes: u32,
}

/// Validated pre-parse loopback HTTP request byte ceiling (`XA-01`, `XA-02`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, XA-02, BRANCH-PRE-PARSE-CEILING-VALID, BRANCH-ADMIT-RAW-BYTES-WITHIN-CEILING, BRANCH-ADMIT-RAW-BYTES-EXCEEDS-CEILING
/// // Contract: PreParseRequestCeiling admits non-empty raw bytes up to max_bytes and refuses oversized payloads ahead of parsing.
/// // Arrange: ceiling of 256 bytes, a 26-byte request line, and a 257-byte payload.
/// // Act: call admit_raw_bytes on both slices.
/// // Assert: the 26-byte slice is admitted unchanged and the 257-byte slice returns RawRequestExceedsPreParseCeiling.
/// use package_host_port::declaration::{
///     PackageHostDeclarationError, PreParseRequestCeiling, PreParseRequestCeilingConstructorParams,
/// };
///
/// // Arrange
/// let ceiling = PreParseRequestCeiling::try_new(PreParseRequestCeilingConstructorParams {
///     max_bytes: 256,
/// })?;
/// let small = b"GET /-/ping HTTP/1.1\r\n\r\n";
/// let oversized = [b'A'; 257];
///
/// // Act
/// let ok = ceiling.admit_raw_bytes(small);
/// let err = ceiling.admit_raw_bytes(&oversized);
///
/// // Assert
/// assert_eq!(ok, Ok(small.as_slice()));
/// assert_eq!(
///     err,
///     Err(PackageHostDeclarationError::RawRequestExceedsPreParseCeiling {
///         actual_bytes: 257,
///         ceiling_bytes: 256,
///     })
/// );
/// # Ok::<(), PackageHostDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PreParseRequestCeiling {
    pub(super) max_bytes: u32,
}

/// Two-arm return type for [`PreParseRequestCeiling::try_new`].
pub type PreParseRequestCeilingReturn = Result<PreParseRequestCeiling, PackageHostDeclarationError>;

/// Two-arm return type for [`PreParseRequestCeiling::admit_raw_bytes`].
pub type RawRequestBytesAdmissionReturn<'a> = Result<&'a [u8], PackageHostDeclarationError>;

/// Constructor parameters for [`PackageName::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageNameConstructorParams {
    /// Candidate unscoped `<name>` or scoped `@<scope>/<name>` lowercase npm package name.
    pub name: String,
}

/// Validated canonical npm package name (`PR-01`, `XA-01`).
///
/// # Examples
///
/// ```
/// // Covers: PR-01, XA-01, BRANCH-PACKAGE-NAME-VALID-UNSCOPED-OR-SCOPED
/// // Contract: PackageName admits canonical scoped @scope/name and projects scope, unscoped_name, and PackageNamespaceIdentifier::Npm.
/// // Arrange: "@chaintorrent/registry-pkg".
/// // Act: construct via PackageName::try_new and inspect projections.
/// // Assert: as_str, scope, unscoped_name, and namespace match expected values.
/// use package_host_port::declaration::{
///     PackageHostDeclarationError, PackageName, PackageNameConstructorParams,
///     PackageNamespaceIdentifier,
/// };
///
/// // Arrange
/// let params = PackageNameConstructorParams {
///     name: "@chaintorrent/registry-pkg".to_owned(),
/// };
///
/// // Act
/// let pkg = PackageName::try_new(params)?;
///
/// // Assert
/// assert_eq!(pkg.as_str(), "@chaintorrent/registry-pkg");
/// assert_eq!(pkg.scope(), Some("chaintorrent"));
/// assert_eq!(pkg.unscoped_name(), "registry-pkg");
/// assert_eq!(pkg.namespace(), PackageNamespaceIdentifier::Npm);
/// # Ok::<(), PackageHostDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageName {
    pub(super) name: String,
    pub(super) slash_index: Option<usize>,
}

/// Two-arm return type for [`PackageName::try_new`].
pub type PackageNameReturn = Result<PackageName, PackageHostDeclarationError>;

/// SemVer 2.0.0 prerelease identifier ordering numeric identifiers strictly ahead of alphanumeric identifiers.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SemverPreIdentifier {
    /// Non-negative decimal integer identifier without leading zeros.
    Numeric(u64),
    /// Alphanumeric `[0-9A-Za-z-]+` identifier containing at least one non-digit.
    Alphanumeric(String),
}

/// Constructor parameters for [`PackageVersion::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageVersionConstructorParams {
    /// Candidate canonical SemVer 2.0.0 string in `MIN_PACKAGE_VERSION_BYTES..=MAX_PACKAGE_VERSION_BYTES`.
    pub version: String,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct PackageVersionInner {
    pub(super) major: u64,
    pub(super) minor: u64,
    pub(super) patch: u64,
    pub(super) release_rank: PackageVersionReleaseRank,
    pub(super) prerelease_identifiers: Vec<SemverPreIdentifier>,
    pub(super) build_metadata: Option<String>,
    pub(super) canonical_text: String,
}

/// Validated canonical SemVer 2.0.0 version whose derived `Ord` matches SemVer 2.0.0 §11 precedence (`PR-01`, `PR-09`).
///
/// # Examples
///
/// ```
/// // Covers: PR-01, PR-09, BRANCH-PACKAGE-VERSION-VALID-AND-SEMVER-ORDER
/// // Contract: PackageVersion parses SemVer 2.0.0 strings and orders prereleases ahead of stable releases and numeric tokens ahead of alphanumeric tokens.
/// // Arrange: "1.2.3-1", "1.2.3-alpha", and "1.2.3".
/// // Act: construct all three via PackageVersion::try_new and compare with Ord.
/// // Assert: 1.2.3-1 < 1.2.3-alpha < 1.2.3.
/// use package_host_port::declaration::{
///     PackageHostDeclarationError, PackageVersion, PackageVersionConstructorParams,
/// };
///
/// // Arrange
/// let params_num = PackageVersionConstructorParams {
///     version: "1.2.3-1".to_owned(),
/// };
/// let params_alpha = PackageVersionConstructorParams {
///     version: "1.2.3-alpha".to_owned(),
/// };
/// let params_stable = PackageVersionConstructorParams {
///     version: "1.2.3".to_owned(),
/// };
///
/// // Act
/// let v_num = PackageVersion::try_new(params_num)?;
/// let v_alpha = PackageVersion::try_new(params_alpha)?;
/// let v_stable = PackageVersion::try_new(params_stable)?;
///
/// // Assert
/// assert!(v_num < v_alpha);
/// assert!(v_alpha < v_stable);
/// assert!(v_num.is_prerelease());
/// assert!(!v_stable.is_prerelease());
/// # Ok::<(), PackageHostDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageVersion {
    pub(super) inner: Box<PackageVersionInner>,
}

/// Two-arm return type for [`PackageVersion::try_new`].
pub type PackageVersionReturn = Result<PackageVersion, PackageHostDeclarationError>;

/// Untrusted text constructor parameters for [`PackageAliasKey::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageAliasKeyConstructorParams {
    /// Candidate `<name>@<version>` or `@<scope>/<name>@<version>` alias specifier.
    pub specifier: String,
}

/// Validated component parameters for infallible [`PackageAliasKey::from_validated`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedPackageAliasKeyParams {
    /// Validated package namespace identifier.
    pub namespace: PackageNamespaceIdentifier,
    /// Validated canonical package name.
    pub package_name: PackageName,
    /// Validated canonical SemVer version.
    pub version: PackageVersion,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct PackageAliasKeyInner {
    pub(super) namespace: PackageNamespaceIdentifier,
    pub(super) package_name: PackageName,
    pub(super) version: PackageVersion,
}

/// Validated `(namespace, package_name, version)` alias lookup key (`PR-01`, `PR-02`, `PR-09`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageAliasKey {
    pub(super) inner: Box<PackageAliasKeyInner>,
}

/// Two-arm return type for [`PackageAliasKey::try_new`].
pub type PackageAliasKeyReturn = Result<PackageAliasKey, PackageHostDeclarationError>;

/// Constructor parameters for [`DistTagName::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DistTagNameConstructorParams {
    /// Candidate non-SemVer npm dist-tag label in `MIN_DIST_TAG_BYTES..=MAX_DIST_TAG_BYTES`.
    pub tag: String,
}

/// Validated non-SemVer npm `dist-tags` label (`PR-09`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DistTagName {
    pub(super) tag: String,
}

/// Two-arm return type for [`DistTagName::try_new`].
pub type DistTagNameReturn = Result<DistTagName, PackageHostDeclarationError>;

/// Constructor parameters for [`PackageIntegrityDigest::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageIntegrityDigestConstructorParams {
    /// Closed SRI algorithm identifier.
    pub algorithm: IntegrityAlgorithmIdentifier,
    /// Non-zero `64`-byte `sha512` digest bytes.
    pub digest_bytes: [u8; INTEGRITY_SHA512_BYTE_LENGTH],
}

/// Validated non-zero `512`-bit W3C Subresource Integrity digest (`PR-02`, `PR-09`, `XA-01`).
///
/// # Examples
///
/// ```
/// // Covers: PR-02, PR-09, XA-01, BRANCH-INTEGRITY-DIGEST-VALID-AND-SRI-ROUNDTRIP
/// // Contract: PackageIntegrityDigest formats canonical sha512 Base64 SRI strings that round-trip through try_from_sri_str.
/// // Arrange: non-zero 64-byte SHA-512 digest.
/// // Act: construct via try_new, render to_sri_string(), and re-parse via try_from_sri_str.
/// // Assert: parsed digest equals original and SRI string starts with "sha512-".
/// use package_host_port::declaration::{
///     INTEGRITY_SHA512_BYTE_LENGTH, IntegrityAlgorithmIdentifier, PackageHostDeclarationError,
///     PackageIntegrityDigest, PackageIntegrityDigestConstructorParams,
/// };
///
/// // Arrange
/// let digest = PackageIntegrityDigest::try_new(PackageIntegrityDigestConstructorParams {
///     algorithm: IntegrityAlgorithmIdentifier::Sha512,
///     digest_bytes: [0x5A_u8; INTEGRITY_SHA512_BYTE_LENGTH],
/// })?;
///
/// // Act
/// let sri = digest.to_sri_string();
/// let reparsed = PackageIntegrityDigest::try_from_sri_str(&sri)?;
///
/// // Assert
/// assert!(sri.starts_with("sha512-"));
/// assert_eq!(reparsed, digest);
/// # Ok::<(), PackageHostDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageIntegrityDigest {
    pub(super) algorithm: IntegrityAlgorithmIdentifier,
    pub(super) digest_bytes: [u8; INTEGRITY_SHA512_BYTE_LENGTH],
}

/// Two-arm return type for [`PackageIntegrityDigest::try_new`] and [`PackageIntegrityDigest::try_from_sri_str`].
pub type PackageIntegrityDigestReturn = Result<PackageIntegrityDigest, PackageHostDeclarationError>;

/// Constructor parameters for [`CanonicalRegistryHost::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalRegistryHostConstructorParams {
    /// Candidate portable `"https://<dns-host>"` origin without port, credentials, path, or loopback TLD.
    pub origin: String,
}

/// Validated portable canonical HTTPS registry origin containing zero loopback address or port (`PR-09`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalRegistryHost {
    pub(super) origin: String,
}

/// Two-arm return type for [`CanonicalRegistryHost::try_new`].
pub type CanonicalRegistryHostReturn = Result<CanonicalRegistryHost, PackageHostDeclarationError>;

/// Validated parameters for infallible [`CanonicalTarballUrl::from_host_and_alias`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CanonicalTarballUrlFromAliasParams<'a> {
    /// Validated canonical portable registry host origin.
    pub canonical_host: &'a CanonicalRegistryHost,
    /// Validated `(namespace, package_name, version)` alias key.
    pub alias_key: &'a PackageAliasKey,
}

/// Boundary constructor parameters for [`CanonicalTarballUrl::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalTarballUrlConstructorParams {
    /// Candidate canonical `"<canonical_host>/<package_name>/-/<unscoped_name>-<version>.tgz"` URL.
    pub url: String,
}

/// Validated portable canonical tarball URL for lockfile portability across machines and loopback ports (`PR-09`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalTarballUrl {
    pub(super) canonical_host: CanonicalRegistryHost,
    pub(super) alias_key: PackageAliasKey,
    pub(super) url: String,
}

/// Two-arm return type for [`CanonicalTarballUrl::try_new`].
pub type CanonicalTarballUrlReturn = Result<CanonicalTarballUrl, PackageHostDeclarationError>;

/// Constructor parameters for [`SignedAliasStatement::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignedAliasStatementConstructorParams {
    /// Non-zero `64`-byte `SourceKey` commitment identifier.
    pub source_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Alias key covered by the release statement.
    pub covered_alias: PackageAliasKey,
    /// W3C SRI `sha512` tarball integrity covered by the release statement.
    pub covered_integrity: PackageIntegrityDigest,
    /// Release-statement signature bytes bounded to `1..=MAX_ALIAS_SIGNATURE_BYTES`.
    pub signature_bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct SignedAliasStatementInner {
    pub(super) source_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) covered_alias: PackageAliasKey,
    pub(super) covered_integrity: PackageIntegrityDigest,
    pub(super) signature_bytes: Vec<u8>,
}

/// Validated signed upstream release statement binding `(source_key_id, covered_alias, covered_integrity)` (`PR-02`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignedAliasStatement {
    pub(super) inner: Box<SignedAliasStatementInner>,
}

/// Two-arm return type for [`SignedAliasStatement::try_new`].
pub type SignedAliasStatementReturn = Result<SignedAliasStatement, PackageHostDeclarationError>;

/// Closed record representing either a signed upstream alias statement or its recorded absence (`PR-02`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AliasStatementRecord {
    /// Signed release statement carried by the ledger candidate or version entry.
    SignedStatement(SignedAliasStatement),
    /// Explicitly recorded absence of a signed upstream release statement.
    RecordedAbsence,
}

/// Constructor parameters for [`CompetingAssetRoots::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CompetingAssetRootsConstructorParams {
    /// Non-empty set of competing or unverified `CtMerkle512Root` values bounded to `1..=MAX_ALIAS_CANDIDATE_ENTRIES`.
    pub roots: BTreeSet<CtMerkle512Root>,
}

/// Validated non-empty canonical ordered set of competing or unverified asset roots (`PR-02`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CompetingAssetRoots {
    pub(super) roots: BTreeSet<CtMerkle512Root>,
}

/// Two-arm return type for [`CompetingAssetRoots::try_new`].
pub type CompetingAssetRootsReturn = Result<CompetingAssetRoots, PackageHostDeclarationError>;

/// Closed read-only loopback npm registry route parsed from an HTTP request target (`PR-01`, `XA-01`, `XA-02`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LoopbackRegistryRoute {
    /// Readiness probe `/-/ping`.
    ReadinessPing,
    /// Packument lookup `/<package>` (including `/@<scope>%2f<name>`).
    Packument {
        /// Validated canonical npm package name.
        package_name: PackageName,
    },
    /// Verified tarball fetch `/<package>/-/<unscoped>-<version>.tgz`.
    Tarball {
        /// Validated `(namespace, package_name, version)` alias key.
        alias_key: PackageAliasKey,
    },
}

/// Two-arm return type for [`LoopbackRegistryRoute::try_from_request_target`].
pub type LoopbackRegistryRouteReturn = Result<LoopbackRegistryRoute, PackageHostDeclarationError>;

/// Closed bounded form descriptor for [`super::LoopbackRegistryProduct`] (`PR-01`, `XA-01`, `XA-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LoopbackRegistryFormDescriptor {
    /// Inbound read-only loopback HTTP request form (`wire_code == 1_u8`).
    InboundRequest {
        /// Declared package namespace.
        namespace: PackageNamespaceIdentifier,
        /// Declared read-only authority scope.
        authority_scope: PackageHostAuthorityScope,
        /// Declared pre-parse inbound byte ceiling.
        pre_parse_ceiling: PreParseRequestCeiling,
    },
    /// Outbound loopback HTTP response form (`wire_code == 2_u8`).
    OutboundResponse {
        /// Declared package namespace.
        namespace: PackageNamespaceIdentifier,
        /// Declared read-only authority scope.
        authority_scope: PackageHostAuthorityScope,
    },
}

/// Closed bounded form descriptor for [`super::ClientEvidenceAliasProduct`] (`PR-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClientEvidenceAliasFormDescriptor {
    /// Client-evidence alias lookup query form (`wire_code == 1_u8`).
    LookupQuery {
        /// Declared package namespace.
        namespace: PackageNamespaceIdentifier,
        /// Declared fail-closed evidence policy.
        evidence_policy: AliasEvidencePolicy,
        /// Declared Option C1 plaintext commitment scheme (`CtMerkle512_4kV1`).
        commitment_scheme: CommitmentSchemeId,
        /// Declared canonical `DeploymentId` form.
        deployment_id_form: DeploymentIdFormDescriptor,
    },
    /// Client-evidence alias resolution record form (`wire_code == 2_u8`).
    ResolutionRecord {
        /// Declared package namespace.
        namespace: PackageNamespaceIdentifier,
        /// Declared fail-closed evidence policy.
        evidence_policy: AliasEvidencePolicy,
        /// Declared Option C1 plaintext commitment scheme (`CtMerkle512_4kV1`).
        commitment_scheme: CommitmentSchemeId,
        /// Declared canonical `DeploymentId` form.
        deployment_id_form: DeploymentIdFormDescriptor,
    },
}

/// Closed bounded form descriptor for [`super::PortablePackumentProduct`] (`PR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PortablePackumentFormDescriptor {
    /// Packument synthesis input form (`wire_code == 1_u8`).
    SynthesisInput {
        /// Declared package namespace.
        namespace: PackageNamespaceIdentifier,
        /// Declared zero-metadata-store policy.
        metadata_store_policy: MetadataStorePolicy,
        /// Declared mutable `dist-tags` trust class.
        dist_tags_trust: DistTagsTrustClass,
        /// Declared upstream registry availability mode.
        upstream_availability: UpstreamRegistryAvailability,
        /// Declared Option C1 plaintext commitment scheme (`CtMerkle512_4kV1`).
        commitment_scheme: CommitmentSchemeId,
        /// Declared canonical `DeploymentId` form.
        deployment_id_form: DeploymentIdFormDescriptor,
    },
    /// Assembled portable packument form (`wire_code == 2_u8`).
    AssembledPackument {
        /// Declared package namespace.
        namespace: PackageNamespaceIdentifier,
        /// Declared zero-metadata-store policy.
        metadata_store_policy: MetadataStorePolicy,
        /// Declared mutable `dist-tags` trust class.
        dist_tags_trust: DistTagsTrustClass,
        /// Declared upstream registry availability mode.
        upstream_availability: UpstreamRegistryAvailability,
        /// Declared Option C1 plaintext commitment scheme (`CtMerkle512_4kV1`).
        commitment_scheme: CommitmentSchemeId,
        /// Declared canonical `DeploymentId` form.
        deployment_id_form: DeploymentIdFormDescriptor,
    },
}
