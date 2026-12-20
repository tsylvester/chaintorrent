//! Public validated value objects, constructor parameters, form descriptors, and return aliases for [`super`].

use package_host_port::declaration::{
    PackageAliasKey, PackageIntegrityDigest, PackageNamespaceIdentifier, SignedAliasStatement,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::key_commitment::{SignatureSchemeId, TlsProfileDescriptorFormDescriptor};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::interface_error::IngestDeclarationError;
use super::interface_identifiers::{
    EscrowAuthorityPosture, IngestAttestationSchemePolicy, IngestIdentifier,
    TarballMutabilityPosture,
};

/// Constructor parameters for [`UpstreamTarballSizeCeiling::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UpstreamTarballSizeCeilingConstructorParams {
    /// Declared upstream tarball byte ceiling in `MIN_UPSTREAM_TARBALL_CEILING_BYTES..=MAX_UPSTREAM_TARBALL_CEILING_BYTES`.
    pub max_bytes: u32,
}

/// Validated upstream tarball response byte ceiling (`FF-01`).
///
/// # Examples
///
/// ```
/// // Covers: FF-01, BRANCH-TARBALL-CEILING-VALID, BRANCH-ADMIT-TARBALL-BYTES-VALID, BRANCH-ADMIT-TARBALL-BYTES-CONTENT-LENGTH-MISMATCH
/// // Contract: UpstreamTarballSizeCeiling admits non-empty tarball payloads matching Content-Length within max_bytes and refuses truncated transfers.
/// // Arrange: ceiling of 1024 bytes and a 16-byte tarball payload.
/// // Act: call admit_tarball_bytes with matching Content-Length 16 and mismatched Content-Length 32.
/// // Assert: matching call returns Ok(payload) and mismatched call returns TarballContentLengthMismatch.
/// use ingest_port::declaration::{
///     AdmitTarballBytesParams, IngestDeclarationError, UpstreamTarballSizeCeiling,
///     UpstreamTarballSizeCeilingConstructorParams,
/// };
///
/// // Arrange
/// let ceiling = UpstreamTarballSizeCeiling::try_new(
///     UpstreamTarballSizeCeilingConstructorParams { max_bytes: 1_024 },
/// )?;
/// let payload = [0x1F_u8; 16];
///
/// // Act
/// let ok = ceiling.admit_tarball_bytes(AdmitTarballBytesParams {
///     raw_bytes: &payload,
///     declared_content_length: Some(16),
/// });
/// let err = ceiling.admit_tarball_bytes(AdmitTarballBytesParams {
///     raw_bytes: &payload,
///     declared_content_length: Some(32),
/// });
///
/// // Assert
/// assert_eq!(ok, Ok(payload.as_slice()));
/// assert_eq!(
///     err,
///     Err(IngestDeclarationError::TarballContentLengthMismatch {
///         declared_content_length: 32,
///         actual_bytes: 16,
///     })
/// );
/// # Ok::<(), IngestDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UpstreamTarballSizeCeiling {
    pub(super) max_bytes: u32,
}

/// Two-arm return type for [`UpstreamTarballSizeCeiling::try_new`].
pub type UpstreamTarballSizeCeilingReturn =
    Result<UpstreamTarballSizeCeiling, IngestDeclarationError>;

/// Parameters consumed by [`UpstreamTarballSizeCeiling::admit_tarball_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AdmitTarballBytesParams<'a> {
    /// Borrowed upstream HTTP tarball payload bytes.
    pub raw_bytes: &'a [u8],
    /// Optional declared HTTP `Content-Length` header value.
    pub declared_content_length: Option<u64>,
}

/// Two-arm return type for [`UpstreamTarballSizeCeiling::admit_tarball_bytes`].
pub type TarballBytesAdmissionReturn<'a> = Result<&'a [u8], IngestDeclarationError>;

/// Constructor parameters for [`IngestCallBudget::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IngestCallBudgetConstructorParams {
    /// Process-boundary call deadline in `MIN_INGEST_DEADLINE_MILLIS..=MAX_INGEST_DEADLINE_MILLIS`.
    pub deadline_millis: u64,
    /// Total upstream fetch attempts including initial try in `1..=MAX_INGEST_RETRY_ATTEMPTS`.
    pub max_attempts: u8,
    /// Single-step retry base backoff in `MIN_INGEST_RETRY_BACKOFF_MILLIS..=MAX_INGEST_RETRY_BACKOFF_MILLIS`.
    pub base_backoff_millis: u64,
}

/// Validated process-boundary deadline and bounded retry budget (`FF-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IngestCallBudget {
    pub(super) deadline_millis: u64,
    pub(super) max_attempts: u8,
    pub(super) base_backoff_millis: u64,
}

/// Two-arm return type for [`IngestCallBudget::try_new`].
pub type IngestCallBudgetReturn = Result<IngestCallBudget, IngestDeclarationError>;

/// Constructor parameters for [`PublishedSourceKey::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublishedSourceKeyConstructorParams {
    /// Owning upstream ingest source identifier.
    pub source_id: IngestIdentifier,
    /// External upstream attestation signature scheme (`EcdsaP256` or `EcdsaP384`).
    pub scheme_id: SignatureSchemeId,
    /// Non-zero `64`-byte `SourceKey` commitment identifier.
    pub key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero canonical `SEC1` compressed or uncompressed elliptic-curve public-key bytes.
    pub public_key_bytes: Vec<u8>,
    /// Key activation timestamp in Unix milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub active_from_unix_millis: u64,
    /// Optional key revocation timestamp in Unix milliseconds (`>= active_from_unix_millis` when `Some`).
    pub revoked_at_unix_millis: Option<u64>,
}

/// Validated governance-published upstream registry `SourceKey` record (`LC08`, `PC-02`, `S30`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublishedSourceKey {
    pub(super) source_id: IngestIdentifier,
    pub(super) scheme_id: SignatureSchemeId,
    pub(super) key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) public_key_bytes: Vec<u8>,
    pub(super) active_from_unix_millis: u64,
    pub(super) revoked_at_unix_millis: Option<u64>,
}

/// Two-arm return type for [`PublishedSourceKey::try_new`].
pub type PublishedSourceKeyReturn = Result<PublishedSourceKey, IngestDeclarationError>;

/// Validated component parameters for infallible [`AttestationStatementPreimage::from_alias_and_integrity`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AttestationStatementFromPartsParams {
    /// Validated `(namespace, package_name, version)` alias key.
    pub alias_key: PackageAliasKey,
    /// Validated W3C SRI `sha512` tarball integrity digest.
    pub covered_integrity: PackageIntegrityDigest,
}

/// Untrusted text boundary parameters for [`AttestationStatementPreimage::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AttestationStatementConstructorParams {
    /// Candidate canonical `"<package_name>@<version>:sha512-<88-char-base64>"` attestation preimage.
    pub statement: String,
}

/// Validated canonical `"<package_name>@<version>:<sri_integrity>"` release-attestation preimage (`FF-01`, `LC08`).
///
/// # Examples
///
/// ```
/// // Covers: FF-01, LC08, BRANCH-STATEMENT-PREIMAGE-VALID-AND-INFALLIBLE
/// // Contract: AttestationStatementPreimage formats "<alias>:<sri>" infallibly and round-trips through try_new.
/// // Arrange: validated PackageAliasKey "lodash@1.0.0" and non-zero SHA-512 PackageIntegrityDigest.
/// // Act: build via from_alias_and_integrity and re-parse via try_new.
/// // Assert: parsed preimage equals original and as_str starts with "lodash@1.0.0:sha512-".
/// use ingest_port::declaration::{
///     AttestationStatementConstructorParams, AttestationStatementFromPartsParams,
///     AttestationStatementPreimage, IngestDeclarationError,
/// };
/// use package_host_port::declaration::{
///     INTEGRITY_SHA512_BYTE_LENGTH, IntegrityAlgorithmIdentifier, PackageAliasKey,
///     PackageAliasKeyConstructorParams, PackageIntegrityDigest,
///     PackageIntegrityDigestConstructorParams,
/// };
///
/// // Arrange
/// let alias_key = PackageAliasKey::try_new(PackageAliasKeyConstructorParams {
///     specifier: "lodash@1.0.0".to_owned(),
/// })
/// .map_err(IngestDeclarationError::PackageHostDeclaration)?;
/// let covered_integrity = PackageIntegrityDigest::try_new(
///     PackageIntegrityDigestConstructorParams {
///         algorithm: IntegrityAlgorithmIdentifier::Sha512,
///         digest_bytes: [0x5A_u8; INTEGRITY_SHA512_BYTE_LENGTH],
///     },
/// )
/// .map_err(IngestDeclarationError::PackageHostDeclaration)?;
///
/// // Act
/// let preimage = AttestationStatementPreimage::from_alias_and_integrity(
///     AttestationStatementFromPartsParams {
///         alias_key,
///         covered_integrity,
///     },
/// );
/// let reparsed = AttestationStatementPreimage::try_new(AttestationStatementConstructorParams {
///     statement: preimage.as_str().to_owned(),
/// })?;
///
/// // Assert
/// assert!(preimage.as_str().starts_with("lodash@1.0.0:sha512-"));
/// assert_eq!(reparsed, preimage);
/// # Ok::<(), IngestDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AttestationStatementPreimage {
    pub(super) alias_key: PackageAliasKey,
    pub(super) covered_integrity: PackageIntegrityDigest,
    pub(super) canonical_statement: String,
}

/// Two-arm return type for [`AttestationStatementPreimage::try_new`].
pub type AttestationStatementReturn = Result<AttestationStatementPreimage, IngestDeclarationError>;

/// Untrusted candidate upstream release-attestation intake alongside cryptographic verification verdict (`FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CandidateUpstreamAttestation {
    /// Candidate signed upstream release statement paired with the `signature-port` verification verdict.
    Signed {
        /// Signature scheme claimed by the upstream attestation.
        scheme_id: SignatureSchemeId,
        /// Candidate signed release statement.
        signed_statement: SignedAliasStatement,
        /// Cryptographic verification verdict produced by `signature-port`.
        signature_verified_by_cryptography: bool,
    },
    /// Upstream registry supplied no release attestation signature for this release.
    Absent,
}

/// Validated release-attestation outcome carrying zero unverified-signature variant (`FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UpstreamReleaseAttestation {
    /// Cryptographically verified upstream release attestation bound to an active `PublishedSourceKey`.
    VerifiedSignature {
        /// Verified signature scheme (`EcdsaP256` or `EcdsaP384`).
        scheme_id: SignatureSchemeId,
        /// Verified signed release statement.
        signed_statement: SignedAliasStatement,
    },
    /// Explicitly recorded absence of an upstream release attestation signature.
    RecordedAbsence,
}

/// Closed bounded form descriptor for [`super::UpstreamTarballProduct`] (`FF-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UpstreamTarballFormDescriptor {
    /// Upstream tarball fetch request form (`wire_code == 1_u8`).
    FetchRequest {
        /// Declared upstream ingest source identifier.
        source_id: IngestIdentifier,
        /// Declared target package namespace.
        namespace: PackageNamespaceIdentifier,
        /// Declared upstream tarball byte ceiling.
        tarball_ceiling: UpstreamTarballSizeCeiling,
        /// Declared process-boundary call deadline and retry budget.
        call_budget: IngestCallBudget,
        /// Declared immutable-bytes mutability posture.
        mutability_posture: TarballMutabilityPosture,
        /// Declared `0-RTT`-rejecting WebPKI TLS 1.3 profile form (`WebPkiBrowserEndpoint`).
        tls_profile_form: TlsProfileDescriptorFormDescriptor,
    },
    /// Verified upstream tarball output form (`wire_code == 2_u8`).
    VerifiedTarball {
        /// Declared upstream ingest source identifier.
        source_id: IngestIdentifier,
        /// Declared target package namespace.
        namespace: PackageNamespaceIdentifier,
        /// Declared upstream tarball byte ceiling.
        tarball_ceiling: UpstreamTarballSizeCeiling,
        /// Declared immutable-bytes mutability posture.
        mutability_posture: TarballMutabilityPosture,
        /// Declared Option C1 plaintext commitment scheme (`CtMerkle512_4kV1`).
        commitment_scheme: CommitmentSchemeId,
    },
}

/// Closed bounded form descriptor for [`super::ReleaseAttestationProduct`] (`FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReleaseAttestationFormDescriptor {
    /// Release-attestation verification query form (`wire_code == 1_u8`).
    VerificationQuery {
        /// Declared upstream ingest source identifier.
        source_id: IngestIdentifier,
        /// Declared target package namespace.
        namespace: PackageNamespaceIdentifier,
        /// Declared upstream signature-scheme policy.
        scheme_policy: IngestAttestationSchemePolicy,
        /// Declared Option C1 plaintext commitment scheme (`CtMerkle512_4kV1`).
        commitment_scheme: CommitmentSchemeId,
    },
    /// Validated release-attestation record form (`wire_code == 2_u8`).
    ValidatedAttestation {
        /// Declared upstream ingest source identifier.
        source_id: IngestIdentifier,
        /// Declared target package namespace.
        namespace: PackageNamespaceIdentifier,
        /// Declared upstream signature-scheme policy.
        scheme_policy: IngestAttestationSchemePolicy,
        /// Declared Option C1 plaintext commitment scheme (`CtMerkle512_4kV1`).
        commitment_scheme: CommitmentSchemeId,
    },
}

/// Closed bounded form descriptor for [`super::EscrowProvenanceProduct`] (`PC-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EscrowProvenanceFormDescriptor {
    /// Escrow provenance binding input form (`wire_code == 1_u8`).
    BindingInput {
        /// Declared upstream ingest source identifier.
        source_id: IngestIdentifier,
        /// Declared target package namespace.
        namespace: PackageNamespaceIdentifier,
        /// Declared upstream signature-scheme policy.
        scheme_policy: IngestAttestationSchemePolicy,
        /// Declared Option C1 plaintext commitment scheme (`CtMerkle512_4kV1`).
        commitment_scheme: CommitmentSchemeId,
        /// Declared canonical `DeploymentId` form descriptor.
        deployment_id_form: DeploymentIdFormDescriptor,
        /// Declared canonical `ParameterSetDigest` form descriptor.
        parameter_set_form: ParameterSetDigestFormDescriptor,
        /// Declared zero-maintainer-commitment escrow authority posture.
        authority_posture: EscrowAuthorityPosture,
    },
    /// Sealed First Finder escrow provenance record form (`wire_code == 2_u8`).
    EscrowRecord {
        /// Declared upstream ingest source identifier.
        source_id: IngestIdentifier,
        /// Declared target package namespace.
        namespace: PackageNamespaceIdentifier,
        /// Declared upstream signature-scheme policy.
        scheme_policy: IngestAttestationSchemePolicy,
        /// Declared Option C1 plaintext commitment scheme (`CtMerkle512_4kV1`).
        commitment_scheme: CommitmentSchemeId,
        /// Declared canonical `DeploymentId` form descriptor.
        deployment_id_form: DeploymentIdFormDescriptor,
        /// Declared canonical `ParameterSetDigest` form descriptor.
        parameter_set_form: ParameterSetDigestFormDescriptor,
        /// Declared zero-maintainer-commitment escrow authority posture.
        authority_posture: EscrowAuthorityPosture,
    },
}
