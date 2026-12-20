//! Secret-free `Display` and `std::error::Error` implementations for [`IngestDeclarationError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::IngestDeclarationError;

impl Display for IngestDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PackageHostDeclaration(inner) => {
                write!(f, "package-host declaration error: {inner}")
            }
            Self::SecretWrapper(inner) => write!(f, "secret wrapper error: {inner}"),
            Self::IdempotencyPrimitive(inner) => {
                write!(f, "idempotency primitive error: {inner}")
            }
            Self::DeploymentIdentity(inner) => write!(f, "deployment identity error: {inner}"),
            Self::MerkleCommitment(inner) => write!(f, "merkle commitment error: {inner}"),
            Self::KeyCommitment(inner) => write!(f, "key commitment error: {inner}"),
            Self::EmptyProductEncoding => write!(f, "product canonical byte encoding is empty"),
            Self::UnsupportedEncodingVersion { wire_code } => write!(
                f,
                "unsupported ingest encoding version wire code {wire_code}"
            ),
            Self::ProductEncodingExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "product canonical encoding length {actual_bytes} exceeds maximum {max_bytes} bytes"
            ),
            Self::MalformedCanonicalFrame => write!(f, "malformed canonical V1 product frame"),
            Self::NonCanonicalReencoding => write!(
                f,
                "decoded product failed canonical V1 re-encoding equality"
            ),
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unknown identifier spelling '{unrecognized_name}' for domain {}",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unknown wire code {wire_code} for domain {}",
                domain.name()
            ),
            Self::FingerprintContextExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "fingerprint context length {actual_bytes} exceeds maximum {max_bytes} bytes"
            ),
            Self::FingerprintTranscriptOverflow => {
                write!(f, "fingerprint transcript sizing overflowed checked bounds")
            }
            Self::TarballCeilingOutOfBounds {
                attempted_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "upstream tarball ceiling {attempted_bytes} bytes lies outside {min_bytes}..={max_bytes}"
            ),
            Self::EmptyTarballPayload => write!(f, "upstream HTTP tarball payload is empty"),
            Self::TarballExceedsCeiling {
                actual_bytes,
                ceiling_bytes,
            } => write!(
                f,
                "upstream tarball length {actual_bytes} exceeds ceiling {ceiling_bytes} bytes"
            ),
            Self::TarballContentLengthMismatch {
                declared_content_length,
                actual_bytes,
            } => write!(
                f,
                "upstream tarball body length {actual_bytes} disagrees with Content-Length {declared_content_length}"
            ),
            Self::DeadlineOutOfBounds {
                attempted_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "ingest deadline {attempted_millis} ms lies outside {min_millis}..={max_millis}"
            ),
            Self::RetryAttemptsOutOfBounds {
                attempted_count,
                max_count,
            } => write!(
                f,
                "ingest retry attempt count {attempted_count} lies outside 1..={max_count}"
            ),
            Self::RetryBackoffOutOfBounds {
                attempted_millis,
                min_millis,
                max_millis,
                deadline_millis,
            } => write!(
                f,
                "ingest retry backoff {attempted_millis} ms violates {min_millis}..={max_millis} or deadline {deadline_millis} ms"
            ),
            Self::CanonicalTarballUrlDisagreesWithAlias => write!(
                f,
                "canonical tarball URL disagrees with canonical registry host and alias key"
            ),
            Self::TarballIntegrityMismatch => write!(
                f,
                "fetched tarball sha512 integrity disagrees with expected lockfile integrity"
            ),
            Self::InvalidUpstreamTlsProfileForm { actual_form } => write!(
                f,
                "upstream ingest requires WebPkiBrowserEndpoint TLS profile form, got {}",
                actual_form.name()
            ),
            Self::DisallowedAttestationScheme { policy, scheme_id } => write!(
                f,
                "signature scheme {} is disallowed under attestation policy {}",
                scheme_id.name(),
                policy.name()
            ),
            Self::AllZeroSourceKeyId => write!(f, "all-zero 64-byte source key ID is refused"),
            Self::AllZeroSourcePublicKey => {
                write!(f, "all-zero source public key bytes are refused")
            }
            Self::ZeroSourceKeyActivationTimestamp => {
                write!(f, "source key activation timestamp must be nonzero")
            }
            Self::RevocationPrecedesActivation {
                active_from_unix_millis,
                revoked_at_unix_millis,
            } => write!(
                f,
                "source key revocation timestamp {revoked_at_unix_millis} precedes activation {active_from_unix_millis}"
            ),
            Self::TooManyPublishedSourceKeys {
                actual_count,
                max_count,
            } => write!(
                f,
                "published source key count {actual_count} exceeds maximum {max_count}"
            ),
            Self::SourceKeyMapIdMismatch => {
                write!(
                    f,
                    "published source key map entry key disagrees with key_id"
                )
            }
            Self::SourceKeySourceMismatch {
                expected_source,
                actual_source,
            } => write!(
                f,
                "published source key belongs to {} instead of expected {}",
                actual_source.name(),
                expected_source.name()
            ),
            Self::InvalidAttestationStatementPreimage { byte_length } => write!(
                f,
                "invalid release attestation statement preimage of {byte_length} bytes"
            ),
            Self::InvalidAttestationSignatureLength {
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "attestation signature length {actual_bytes} lies outside {min_bytes}..={max_bytes} bytes"
            ),
            Self::AttestationAliasMismatch {
                expected_alias,
                covered_alias,
            } => write!(
                f,
                "signed release attestation covers '{}' instead of expected '{}'",
                covered_alias.opaque_key_string(),
                expected_alias.opaque_key_string()
            ),
            Self::AttestationIntegrityMismatch => write!(
                f,
                "signed release attestation integrity disagrees with verified tarball integrity"
            ),
            Self::ZeroObservationTimestamp => {
                write!(f, "attestation observation timestamp must be nonzero")
            }
            Self::UnknownPublishedSourceKey { .. } => {
                write!(f, "candidate attestation references unpublished source key")
            }
            Self::SourceKeySchemeMismatch {
                expected_scheme,
                actual_scheme,
            } => write!(
                f,
                "candidate attestation scheme {} disagrees with published source key scheme {}",
                actual_scheme.name(),
                expected_scheme.name()
            ),
            Self::InactiveOrRevokedSourceKey {
                observed_at_unix_millis,
                active_from_unix_millis,
                revoked_at_unix_millis,
            } => write!(
                f,
                "published source key is inactive at {observed_at_unix_millis} (active from {active_from_unix_millis}, revoked at {revoked_at_unix_millis:?})"
            ),
            Self::ForgedOrInvalidAttestationSignature => {
                write!(
                    f,
                    "cryptographic verification rejected candidate attestation"
                )
            }
            Self::RecordedAbsenceCarriesKeyCommitment => {
                write!(
                    f,
                    "recorded absence attestation must not carry key commitment"
                )
            }
            Self::VerifiedSignatureMissingKeyCommitment => {
                write!(
                    f,
                    "verified signature attestation requires verifying key commitment"
                )
            }
            Self::VerifyingKeyCommitmentMismatch => write!(
                f,
                "verifying key commitment disagrees with verified attestation scheme or key_id"
            ),
            Self::TooManySupersededDeadRoots {
                actual_count,
                max_count,
            } => write!(
                f,
                "superseded dead root count {actual_count} exceeds maximum {max_count}"
            ),
            Self::LiveAssetRootListedAsDead { .. } => {
                write!(
                    f,
                    "live asset root cannot appear in superseded dead roots set"
                )
            }
            Self::FormDescriptorMismatch => {
                write!(f, "product form descriptor disagrees with accepted form")
            }
            Self::ViewDoesNotMatchForm => {
                write!(
                    f,
                    "product view arm or metadata disagrees with form descriptor"
                )
            }
            Self::SourceNamespaceMismatch {
                source_id,
                namespace,
            } => write!(
                f,
                "ingest source {} disagrees with package namespace {}",
                source_id.name(),
                namespace.name()
            ),
            Self::PublicPlaintextRequiresCtMerkle512 { actual_scheme } => write!(
                f,
                "Option C1 public plaintext commitment requires ct_merkle_512_4k_v1, got {}",
                actual_scheme.name()
            ),
            Self::InvertedDeclarationTarballCeilingRange {
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "member declaration tarball ceiling range {min_bytes}..={max_bytes} is inverted"
            ),
            Self::InvertedDeclarationDeadlineRange {
                min_millis,
                max_millis,
            } => write!(
                f,
                "member declaration deadline range {min_millis}..={max_millis} is inverted"
            ),
            Self::LeastAuthorityForbidsSingleUseSlot {
                slot,
                forbidden_form,
            } => write!(
                f,
                "least authority forbids single-use form {forbidden_form} on slot {}",
                slot.name()
            ),
            Self::IncompleteMemberDeclaration => {
                write!(
                    f,
                    "ingest member declaration omits mandatory capabilities or slots"
                )
            }
        }
    }
}

impl Error for IngestDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::PackageHostDeclaration(inner) => Some(inner),
            Self::SecretWrapper(inner) => Some(inner),
            Self::IdempotencyPrimitive(inner) => Some(inner),
            Self::DeploymentIdentity(inner) => Some(inner),
            Self::MerkleCommitment(inner) => Some(inner),
            Self::KeyCommitment(inner) => Some(inner),
            Self::EmptyProductEncoding
            | Self::UnsupportedEncodingVersion { .. }
            | Self::ProductEncodingExceedsMaximum { .. }
            | Self::MalformedCanonicalFrame
            | Self::NonCanonicalReencoding
            | Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::FingerprintContextExceedsMaximum { .. }
            | Self::FingerprintTranscriptOverflow
            | Self::TarballCeilingOutOfBounds { .. }
            | Self::EmptyTarballPayload
            | Self::TarballExceedsCeiling { .. }
            | Self::TarballContentLengthMismatch { .. }
            | Self::DeadlineOutOfBounds { .. }
            | Self::RetryAttemptsOutOfBounds { .. }
            | Self::RetryBackoffOutOfBounds { .. }
            | Self::CanonicalTarballUrlDisagreesWithAlias
            | Self::TarballIntegrityMismatch
            | Self::InvalidUpstreamTlsProfileForm { .. }
            | Self::DisallowedAttestationScheme { .. }
            | Self::AllZeroSourceKeyId
            | Self::AllZeroSourcePublicKey
            | Self::ZeroSourceKeyActivationTimestamp
            | Self::RevocationPrecedesActivation { .. }
            | Self::TooManyPublishedSourceKeys { .. }
            | Self::SourceKeyMapIdMismatch
            | Self::SourceKeySourceMismatch { .. }
            | Self::InvalidAttestationStatementPreimage { .. }
            | Self::InvalidAttestationSignatureLength { .. }
            | Self::AttestationAliasMismatch { .. }
            | Self::AttestationIntegrityMismatch
            | Self::ZeroObservationTimestamp
            | Self::UnknownPublishedSourceKey { .. }
            | Self::SourceKeySchemeMismatch { .. }
            | Self::InactiveOrRevokedSourceKey { .. }
            | Self::ForgedOrInvalidAttestationSignature
            | Self::RecordedAbsenceCarriesKeyCommitment
            | Self::VerifiedSignatureMissingKeyCommitment
            | Self::VerifyingKeyCommitmentMismatch
            | Self::TooManySupersededDeadRoots { .. }
            | Self::LiveAssetRootListedAsDead { .. }
            | Self::FormDescriptorMismatch
            | Self::ViewDoesNotMatchForm
            | Self::SourceNamespaceMismatch { .. }
            | Self::PublicPlaintextRequiresCtMerkle512 { .. }
            | Self::InvertedDeclarationTarballCeilingRange { .. }
            | Self::InvertedDeclarationDeadlineRange { .. }
            | Self::LeastAuthorityForbidsSingleUseSlot { .. }
            | Self::IncompleteMemberDeclaration => None,
        }
    }
}
