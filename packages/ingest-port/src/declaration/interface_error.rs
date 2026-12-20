//! Secret-free uniquely owned thread-safe typed error surface for [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use package_host_port::declaration::{
    PackageAliasKey, PackageHostDeclarationError, PackageNamespaceIdentifier,
};
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, DeploymentIdentityError};
use protocol_products::key_commitment::{
    KeyCommitmentError, SignatureSchemeId, TlsProfileDescriptorFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512Root, MerkleCommitmentError,
};

use super::interface_identifiers::{
    IngestAttestationSchemePolicy, IngestDomain, IngestIdentifier, IngestInputSlot,
};

/// Secret-free uniquely owned thread-safe error covering every admission, framing, tarball-ceiling, call-budget, source-key, attestation, escrow-provenance, and declaration refusal in [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IngestDeclarationError {
    /// Underlying [`PackageHostDeclarationError`] surfaced unchanged via `Error::source`.
    PackageHostDeclaration(PackageHostDeclarationError),
    /// Underlying [`SecretWrapperError`] surfaced unchanged via `Error::source`.
    SecretWrapper(SecretWrapperError),
    /// Underlying [`IdempotencyPrimitiveError`] surfaced unchanged via `Error::source`.
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Underlying [`DeploymentIdentityError`] surfaced unchanged via `Error::source`.
    DeploymentIdentity(DeploymentIdentityError),
    /// Underlying [`MerkleCommitmentError`] surfaced unchanged via `Error::source`.
    MerkleCommitment(MerkleCommitmentError),
    /// Underlying [`KeyCommitmentError`] surfaced unchanged via `Error::source`.
    KeyCommitment(KeyCommitmentError),
    /// Product wrapper carried an empty canonical byte encoding.
    EmptyProductEncoding,
    /// Product wrapper carried an unrecognized `IngestEncodingVersion` wire code.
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
    /// Re-encoding the decoded view under `IngestEncodingVersion::V1` differed from the wrapped bytes.
    NonCanonicalReencoding,
    /// Boundary text matched no closed variant spelling in `domain`.
    UnknownIdentifierName {
        /// Target closed identifier domain.
        domain: IngestDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Boundary wire byte matched no closed variant code in `domain` (including reserved `0_u8`).
    UnknownWireCode {
        /// Target closed identifier domain.
        domain: IngestDomain,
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
    /// Upstream tarball byte ceiling lay outside `MIN_UPSTREAM_TARBALL_CEILING_BYTES..=MAX_UPSTREAM_TARBALL_CEILING_BYTES`.
    TarballCeilingOutOfBounds {
        /// Attempted ceiling in bytes.
        attempted_bytes: u32,
        /// Inclusive minimum admitted ceiling in bytes.
        min_bytes: u32,
        /// Inclusive maximum admitted ceiling in bytes.
        max_bytes: u32,
    },
    /// Upstream HTTP tarball body was empty (`0` bytes).
    EmptyTarballPayload,
    /// Upstream HTTP tarball header or body exceeded the declared byte ceiling.
    TarballExceedsCeiling {
        /// Observed or declared tarball byte count.
        actual_bytes: u64,
        /// Enforced upstream tarball byte ceiling.
        ceiling_bytes: u32,
    },
    /// Upstream HTTP tarball body length disagreed with declared `Content-Length`.
    TarballContentLengthMismatch {
        /// Declared HTTP `Content-Length` header value.
        declared_content_length: u64,
        /// Observed raw tarball payload byte count.
        actual_bytes: u64,
    },
    /// Upstream process-boundary deadline lay outside `MIN_INGEST_DEADLINE_MILLIS..=MAX_INGEST_DEADLINE_MILLIS`.
    DeadlineOutOfBounds {
        /// Attempted deadline in milliseconds.
        attempted_millis: u64,
        /// Inclusive minimum deadline in milliseconds.
        min_millis: u64,
        /// Inclusive maximum deadline in milliseconds.
        max_millis: u64,
    },
    /// Retry attempt ceiling lay outside `1..=MAX_INGEST_RETRY_ATTEMPTS`.
    RetryAttemptsOutOfBounds {
        /// Attempted maximum attempt count.
        attempted_count: u8,
        /// Inclusive maximum admitted attempt count.
        max_count: u8,
    },
    /// Retry base backoff lay outside declared bounds or exceeded `deadline_millis` when retrying.
    RetryBackoffOutOfBounds {
        /// Attempted base backoff in milliseconds.
        attempted_millis: u64,
        /// Inclusive minimum backoff in milliseconds.
        min_millis: u64,
        /// Inclusive maximum backoff in milliseconds.
        max_millis: u64,
        /// Enclosing call deadline in milliseconds.
        deadline_millis: u64,
    },
    /// Canonical tarball URL disagreed with `CanonicalTarballUrl::from_host_and_alias`.
    CanonicalTarballUrlDisagreesWithAlias,
    /// Fetched tarball `sha512` integrity disagreed with `expected_lockfile_integrity`.
    TarballIntegrityMismatch,
    /// Upstream fetch profile form was not `TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint`.
    InvalidUpstreamTlsProfileForm {
        /// Rejected TLS profile form descriptor.
        actual_form: TlsProfileDescriptorFormDescriptor,
    },
    /// Signature scheme was excluded by the active `IngestAttestationSchemePolicy`.
    DisallowedAttestationScheme {
        /// Enforced attestation scheme policy.
        policy: IngestAttestationSchemePolicy,
        /// Disallowed cryptographic signature scheme.
        scheme_id: SignatureSchemeId,
    },
    /// Source key identifier was `[0_u8; BYTES64_IDENTIFIER_BYTES]`.
    AllZeroSourceKeyId,
    /// Source public-key byte slice consisted solely of zero bytes.
    AllZeroSourcePublicKey,
    /// Source key activation timestamp was below `MIN_ISSUED_AT_UNIX_MILLIS`.
    ZeroSourceKeyActivationTimestamp,
    /// Source key revocation timestamp preceded its activation timestamp.
    RevocationPrecedesActivation {
        /// Activation timestamp in Unix milliseconds.
        active_from_unix_millis: u64,
        /// Earlier revocation timestamp in Unix milliseconds.
        revoked_at_unix_millis: u64,
    },
    /// Published `SourceKey` map exceeded `MAX_TRUSTED_SOURCE_KEYS`.
    TooManyPublishedSourceKeys {
        /// Observed key entry count.
        actual_count: usize,
        /// Inclusive maximum key entry count.
        max_count: usize,
    },
    /// Published `SourceKey` map key disagreed with `source_key.key_id()`.
    SourceKeyMapIdMismatch,
    /// Published `SourceKey` belonged to a different `IngestIdentifier` than the query.
    SourceKeySourceMismatch {
        /// Expected upstream ingest source identifier.
        expected_source: IngestIdentifier,
        /// Actual source identifier carried by the key.
        actual_source: IngestIdentifier,
    },
    /// Candidate release-attestation statement preimage violated bounds, delimiter, or canonical formatting.
    InvalidAttestationStatementPreimage {
        /// Byte length of the rejected statement string.
        byte_length: usize,
    },
    /// Release-attestation signature length lay outside `MIN_ECDSA_SIGNATURE_BYTES..=MAX_INGEST_ATTESTATION_SIGNATURE_BYTES`.
    InvalidAttestationSignatureLength {
        /// Observed signature byte count.
        actual_bytes: usize,
        /// Inclusive minimum admitted signature byte count.
        min_bytes: usize,
        /// Inclusive maximum admitted signature byte count.
        max_bytes: usize,
    },
    /// Signed release attestation covered a different `PackageAliasKey` than the target alias.
    AttestationAliasMismatch {
        /// Expected target alias key.
        expected_alias: PackageAliasKey,
        /// Alias key covered by the signed statement.
        covered_alias: PackageAliasKey,
    },
    /// Signed release attestation covered a different `PackageIntegrityDigest` than the verified tarball.
    AttestationIntegrityMismatch,
    /// Observation timestamp was below `MIN_ISSUED_AT_UNIX_MILLIS`.
    ZeroObservationTimestamp,
    /// Candidate signed attestation referenced a `source_key_id` absent from `published_source_keys`.
    UnknownPublishedSourceKey {
        /// Unrecognized `64`-byte `SourceKey` identifier.
        source_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    },
    /// Candidate signed attestation scheme disagreed with the published `SourceKey`'s scheme.
    SourceKeySchemeMismatch {
        /// Signature scheme declared by the published `SourceKey`.
        expected_scheme: SignatureSchemeId,
        /// Signature scheme claimed by the candidate attestation.
        actual_scheme: SignatureSchemeId,
    },
    /// Published `SourceKey` was not active at `observed_at_unix_millis` (not yet active or revoked).
    InactiveOrRevokedSourceKey {
        /// Observation timestamp in Unix milliseconds.
        observed_at_unix_millis: u64,
        /// Key activation timestamp in Unix milliseconds.
        active_from_unix_millis: u64,
        /// Optional key revocation timestamp in Unix milliseconds.
        revoked_at_unix_millis: Option<u64>,
    },
    /// Cryptographic verification rejected the candidate upstream release attestation signature.
    ForgedOrInvalidAttestationSignature,
    /// Validated `RecordedAbsence` attestation unexpectedly carried a `verifying_key_commitment`.
    RecordedAbsenceCarriesKeyCommitment,
    /// Validated `VerifiedSignature` attestation omitted `verifying_key_commitment`.
    VerifiedSignatureMissingKeyCommitment,
    /// Validated `verifying_key_commitment` disagreed with `(scheme_id, source_key_id)`.
    VerifyingKeyCommitmentMismatch,
    /// Superseded dead-root set exceeded `MAX_ALIAS_CANDIDATE_ENTRIES`.
    TooManySupersededDeadRoots {
        /// Observed dead-root count.
        actual_count: usize,
        /// Inclusive maximum dead-root count.
        max_count: usize,
    },
    /// Superseded dead-root set contained the live `asset_root` being bound.
    LiveAssetRootListedAsDead {
        /// Live Option C1 plaintext root erroneously listed as dead.
        asset_root: CtMerkle512Root,
    },
    /// Receipt-decoder accepted form descriptor differed from the product's carried descriptor.
    FormDescriptorMismatch,
    /// Typed view arm or metadata disagreed with the product's form descriptor.
    ViewDoesNotMatchForm,
    /// Declared `IngestIdentifier` namespace disagreed with `namespace`.
    SourceNamespaceMismatch {
        /// Upstream ingest source identifier.
        source_id: IngestIdentifier,
        /// Conflicting package namespace identifier.
        namespace: PackageNamespaceIdentifier,
    },
    /// Option C1 public plaintext commitment required `CommitmentSchemeId::CtMerkle512_4kV1`.
    PublicPlaintextRequiresCtMerkle512 {
        /// Rejected commitment scheme.
        actual_scheme: CommitmentSchemeId,
    },
    /// Member declaration carried `min_tarball_ceiling > max_tarball_ceiling`.
    InvertedDeclarationTarballCeilingRange {
        /// Declared minimum tarball ceiling in bytes.
        min_bytes: u32,
        /// Declared maximum tarball ceiling in bytes.
        max_bytes: u32,
    },
    /// Member declaration carried `min_deadline_millis > max_deadline_millis`.
    InvertedDeclarationDeadlineRange {
        /// Declared minimum deadline in milliseconds.
        min_millis: u64,
        /// Declared maximum deadline in milliseconds.
        max_millis: u64,
    },
    /// Member declaration violated least-authority isolation by claiming a single-use slot form.
    LeastAuthorityForbidsSingleUseSlot {
        /// Offending ingest input slot.
        slot: IngestInputSlot,
        /// Forbidden single-use form descriptor claimed on `slot`.
        forbidden_form: SingleUseFormDescriptor,
    },
    /// Member declaration omitted mandatory capabilities, slots, inheritances, relations, or refusal posture.
    IncompleteMemberDeclaration,
}
