//! Secret-free uniquely owned thread-safe typed error surface for [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCommitmentError};

use super::interface_identifiers::{
    AliasEvidenceKind, AliasEvidencePolicy, PackageHostDomain, PackageHostInputSlot,
};
use super::interface_values::{CompetingAssetRoots, DistTagName, PackageAliasKey, PackageVersion};

/// Secret-free uniquely owned thread-safe error covering every admission, framing, alias, packument, and declaration refusal in [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PackageHostDeclarationError {
    /// Underlying [`SecretWrapperError`] surfaced unchanged via `Error::source`.
    SecretWrapper(SecretWrapperError),
    /// Underlying [`IdempotencyPrimitiveError`] surfaced unchanged via `Error::source`.
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Underlying [`DeploymentIdentityError`] surfaced unchanged via `Error::source`.
    DeploymentIdentity(DeploymentIdentityError),
    /// Underlying [`MerkleCommitmentError`] surfaced unchanged via `Error::source`.
    MerkleCommitment(MerkleCommitmentError),
    /// Product wrapper carried an empty canonical byte encoding.
    EmptyProductEncoding,
    /// Product wrapper carried an unrecognized `PackageHostEncodingVersion` wire code.
    UnsupportedEncodingVersion {
        /// Unrecognized leading encoding-version wire byte.
        wire_code: u8,
    },
    /// Product wrapper canonical encoding exceeded its declared `MAX_*_ENCODED_BYTES` ceiling.
    ProductEncodingExceedsMaximum {
        /// Observed encoded byte count.
        actual_bytes: usize,
        /// Inclusive maximum encoded byte ceiling.
        max_bytes: usize,
    },
    /// Canonical `V1` wire frame was truncated, had trailing bytes, non-ascending keys, or unrecognized arm tags.
    MalformedCanonicalFrame,
    /// Re-encoding the decoded view under `PackageHostEncodingVersion::V1` differed from the wrapped bytes.
    NonCanonicalReencoding,
    /// Boundary text matched no closed variant spelling in `domain`.
    UnknownIdentifierName {
        /// Target closed identifier domain.
        domain: PackageHostDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Boundary wire byte matched no closed variant code in `domain` (including reserved `0_u8`).
    UnknownWireCode {
        /// Target closed identifier domain.
        domain: PackageHostDomain,
        /// Unrecognized boundary wire byte.
        wire_code: u8,
    },
    /// Caller fingerprint context exceeded `MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES`.
    FingerprintContextExceedsMaximum {
        /// Observed context byte count.
        actual_bytes: usize,
        /// Inclusive maximum context byte count.
        max_bytes: usize,
    },
    /// Checked `u32::try_from` or `usize::checked_add` fingerprint transcript sizing overflowed.
    FingerprintTranscriptOverflow,
    /// Pre-parse request byte ceiling lay outside `MIN_PRE_PARSE_REQUEST_CEILING_BYTES..=MAX_PRE_PARSE_REQUEST_CEILING_BYTES`.
    PreParseCeilingOutOfBounds {
        /// Attempted ceiling in bytes.
        attempted_bytes: u32,
        /// Inclusive minimum admitted ceiling in bytes.
        min_bytes: u32,
        /// Inclusive maximum admitted ceiling in bytes.
        max_bytes: u32,
    },
    /// Inbound raw loopback HTTP request slice was empty (`0` bytes).
    EmptyRawRequest,
    /// Inbound raw loopback HTTP request slice exceeded the configured pre-parse ceiling.
    RawRequestExceedsPreParseCeiling {
        /// Observed raw request byte count.
        actual_bytes: usize,
        /// Enforced pre-parse byte ceiling.
        ceiling_bytes: u32,
    },
    /// Inbound loopback HTTP request was invalid UTF-8 or lacked canonical `<METHOD> <TARGET> HTTP/1.1` framing.
    MalformedHttpRequestLine,
    /// Candidate npm package name violated syntax or length invariants.
    InvalidPackageName {
        /// Byte length of the rejected package name.
        byte_length: usize,
    },
    /// Candidate SemVer 2.0.0 version violated grammar, length, or `u64` bounds.
    InvalidPackageVersion {
        /// Byte length of the rejected version string.
        byte_length: usize,
    },
    /// Candidate `<package>@<version>` alias specifier lacked a separating `@` after byte `0`.
    InvalidPackageAliasSpecifier {
        /// Byte length of the rejected specifier string.
        byte_length: usize,
    },
    /// Candidate npm dist-tag violated syntax, length, or collided with a valid SemVer version.
    InvalidDistTagName {
        /// Byte length of the rejected dist-tag string.
        byte_length: usize,
    },
    /// Candidate `512`-bit SRI integrity digest was all zeros.
    AllZeroIntegrityDigest,
    /// Candidate W3C SRI `sha512-...` string violated prefix, length, or canonical Base64 decoding.
    InvalidSriIntegrity {
        /// Byte length of the rejected SRI string.
        byte_length: usize,
    },
    /// Candidate canonical HTTPS registry host violated syntax, portability, or non-loopback invariants.
    InvalidCanonicalRegistryHost {
        /// Byte length of the rejected host origin string.
        byte_length: usize,
    },
    /// Candidate canonical tarball URL violated length, host, or exact path invariants.
    InvalidCanonicalTarballUrl {
        /// Byte length of the rejected tarball URL string.
        byte_length: usize,
    },
    /// Candidate loopback HTTP request target violated read-only route grammar or path-safety invariants.
    InvalidLoopbackRegistryRoute {
        /// Byte length of the rejected request target string.
        byte_length: usize,
    },
    /// Inline tarball payload byte length lay outside `1..=MAX_TARBALL_RESPONSE_BYTES`.
    InvalidTarballPayloadLength {
        /// Observed tarball payload byte count.
        actual_bytes: usize,
        /// Inclusive maximum inline tarball payload byte ceiling.
        max_bytes: usize,
    },
    /// Source key identifier was `[0_u8; BYTES64_IDENTIFIER_BYTES]`.
    AllZeroSourceKeyId,
    /// Release-statement signature length lay outside `1..=MAX_ALIAS_SIGNATURE_BYTES`.
    InvalidAliasSignatureLength {
        /// Observed signature byte count.
        actual_bytes: usize,
        /// Inclusive maximum signature byte ceiling.
        max_bytes: usize,
    },
    /// Competing-roots set was empty.
    EmptyCompetingRoots,
    /// Ledger alias candidate or decrypted-root entry count exceeded `MAX_ALIAS_CANDIDATE_ENTRIES`.
    TooManyAliasCandidates {
        /// Observed entry count.
        actual_count: usize,
        /// Inclusive maximum entry count.
        max_count: usize,
    },
    /// Trusted `SourceKey` count exceeded `MAX_TRUSTED_SOURCE_KEYS`.
    TooManyTrustedSourceKeys {
        /// Observed source key count.
        actual_count: usize,
        /// Inclusive maximum source key count.
        max_count: usize,
    },
    /// Signed alias statement covered a different `PackageAliasKey` than the enclosing entry.
    AliasStatementKeyMismatch {
        /// Expected enclosing alias key.
        expected_alias: PackageAliasKey,
        /// Alias key carried inside the signed statement.
        covered_alias: PackageAliasKey,
    },
    /// Selected alias evidence kind failed to satisfy the declared `AliasEvidencePolicy`.
    AliasEvidenceViolatesPolicy {
        /// Enforced client-evidence policy.
        policy: AliasEvidencePolicy,
        /// Rejected evidence kind.
        evidence_kind: AliasEvidenceKind,
    },
    /// Fail-closed alias refusal when client-held evidence matched zero candidates or multiple distinct roots (`PR-02`).
    CompetingOrUnverifiedAliasRoots {
        /// Target alias key whose resolution failed closed.
        alias_key: PackageAliasKey,
        /// Deterministic canonical set of competing or unverified roots.
        competing_roots: CompetingAssetRoots,
    },
    /// Receipt-decoder accepted form descriptor differed from the product's carried descriptor.
    FormDescriptorMismatch,
    /// Typed view arm or metadata disagreed with the product's form descriptor.
    ViewDoesNotMatchForm,
    /// Option C1 public plaintext commitment required `CommitmentSchemeId::CtMerkle512_4kV1`.
    PublicPlaintextRequiresCtMerkle512 {
        /// Rejected commitment scheme.
        actual_scheme: CommitmentSchemeId,
    },
    /// Portable packument carried zero version entries.
    EmptyPackumentVersions,
    /// Portable packument version map exceeded `MAX_PACKUMENT_VERSIONS`.
    TooManyPackumentVersions {
        /// Observed version entry count.
        actual_count: usize,
        /// Inclusive maximum version entry count.
        max_count: usize,
    },
    /// Portable packument `dist-tags` map exceeded `MAX_PACKUMENT_DIST_TAGS`.
    TooManyPackumentDistTags {
        /// Observed dist-tag entry count.
        actual_count: usize,
        /// Inclusive maximum dist-tag entry count.
        max_count: usize,
    },
    /// Decrypted tarball `package.json` slice was empty, oversized, non-UTF-8, or not a trimmed `{...}` JSON object.
    InvalidTarballPackageJson {
        /// Observed `package.json` byte length.
        byte_length: usize,
    },
    /// Assembled packument version carried a `canonical_tarball_url` disagreeing with `CanonicalTarballUrl::from_host_and_alias`.
    TarballUrlMismatch,
    /// Signed alias statement carried an integrity digest disagreeing with the version entry's `integrity`.
    AliasStatementIntegrityMismatch,
    /// `dist-tags` entry referenced a `PackageVersion` absent from the packument's versions map.
    DistTagReferencesMissingVersion {
        /// Offending dist-tag name.
        dist_tag: DistTagName,
        /// Missing referenced package version.
        referenced_version: PackageVersion,
    },
    /// Member declaration carried `min_pre_parse_ceiling > max_pre_parse_ceiling`.
    InvertedDeclarationCeilingRange {
        /// Declared minimum pre-parse ceiling bytes.
        min_bytes: u32,
        /// Declared maximum pre-parse ceiling bytes.
        max_bytes: u32,
    },
    /// Member declaration violated `XA-02` least-authority isolation by claiming a single-use slot form.
    LeastAuthorityForbidsSingleUseSlot {
        /// Offending package-host input slot.
        slot: PackageHostInputSlot,
        /// Forbidden single-use form descriptor claimed on `slot`.
        forbidden_form: SingleUseFormDescriptor,
    },
    /// Member declaration omitted mandatory capabilities, slots, inheritances, relations, or refusal posture.
    IncompleteMemberDeclaration,
}
