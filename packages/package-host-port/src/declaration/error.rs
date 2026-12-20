//! Secret-free `Display` and `std::error::Error` implementations for [`PackageHostDeclarationError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::PackageHostDeclarationError;

impl Display for PackageHostDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SecretWrapper(inner) => write!(f, "secret wrapper error: {inner}"),
            Self::IdempotencyPrimitive(inner) => {
                write!(f, "idempotency primitive error: {inner}")
            }
            Self::DeploymentIdentity(inner) => write!(f, "deployment identity error: {inner}"),
            Self::MerkleCommitment(inner) => write!(f, "merkle commitment error: {inner}"),
            Self::EmptyProductEncoding => write!(f, "product canonical byte encoding is empty"),
            Self::UnsupportedEncodingVersion { wire_code } => {
                write!(
                    f,
                    "unsupported package-host encoding version wire code {wire_code}"
                )
            }
            Self::ProductEncodingExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "product canonical encoding length {actual_bytes} exceeds maximum {max_bytes} bytes"
            ),
            Self::MalformedCanonicalFrame => write!(f, "malformed canonical V1 product frame"),
            Self::NonCanonicalReencoding => {
                write!(
                    f,
                    "decoded product failed canonical V1 re-encoding equality"
                )
            }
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
            Self::PreParseCeilingOutOfBounds {
                attempted_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "pre-parse request ceiling {attempted_bytes} bytes lies outside {min_bytes}..={max_bytes}"
            ),
            Self::EmptyRawRequest => write!(f, "inbound raw loopback request is empty"),
            Self::RawRequestExceedsPreParseCeiling {
                actual_bytes,
                ceiling_bytes,
            } => write!(
                f,
                "inbound raw loopback request length {actual_bytes} exceeds pre-parse ceiling {ceiling_bytes} bytes"
            ),
            Self::MalformedHttpRequestLine => {
                write!(f, "malformed UTF-8 or HTTP/1.1 loopback request line")
            }
            Self::InvalidPackageName { byte_length } => {
                write!(f, "invalid npm package name of {byte_length} bytes")
            }
            Self::InvalidPackageVersion { byte_length } => {
                write!(
                    f,
                    "invalid SemVer 2.0.0 package version of {byte_length} bytes"
                )
            }
            Self::InvalidPackageAliasSpecifier { byte_length } => {
                write!(f, "invalid package alias specifier of {byte_length} bytes")
            }
            Self::InvalidDistTagName { byte_length } => {
                write!(f, "invalid npm dist-tag name of {byte_length} bytes")
            }
            Self::AllZeroIntegrityDigest => {
                write!(f, "all-zero 512-bit package integrity digest is refused")
            }
            Self::InvalidSriIntegrity { byte_length } => {
                write!(f, "invalid W3C SRI sha512 string of {byte_length} bytes")
            }
            Self::InvalidCanonicalRegistryHost { byte_length } => {
                write!(
                    f,
                    "invalid canonical HTTPS registry host of {byte_length} bytes"
                )
            }
            Self::InvalidCanonicalTarballUrl { byte_length } => {
                write!(
                    f,
                    "invalid canonical portable tarball URL of {byte_length} bytes"
                )
            }
            Self::InvalidLoopbackRegistryRoute { byte_length } => {
                write!(
                    f,
                    "invalid read-only loopback registry route of {byte_length} bytes"
                )
            }
            Self::InvalidTarballPayloadLength {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "inline tarball payload length {actual_bytes} lies outside 1..={max_bytes} bytes"
            ),
            Self::AllZeroSourceKeyId => write!(f, "all-zero 64-byte source key ID is refused"),
            Self::InvalidAliasSignatureLength {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "alias signature length {actual_bytes} lies outside 1..={max_bytes} bytes"
            ),
            Self::EmptyCompetingRoots => write!(f, "competing asset root set cannot be empty"),
            Self::TooManyAliasCandidates {
                actual_count,
                max_count,
            } => write!(
                f,
                "alias candidate or root count {actual_count} exceeds maximum {max_count}"
            ),
            Self::TooManyTrustedSourceKeys {
                actual_count,
                max_count,
            } => write!(
                f,
                "trusted source key count {actual_count} exceeds maximum {max_count}"
            ),
            Self::AliasStatementKeyMismatch {
                expected_alias,
                covered_alias,
            } => write!(
                f,
                "signed alias statement covers '{}' instead of expected '{}'",
                covered_alias.opaque_key_string(),
                expected_alias.opaque_key_string()
            ),
            Self::AliasEvidenceViolatesPolicy {
                policy,
                evidence_kind,
            } => write!(
                f,
                "alias evidence kind {} violates policy {}",
                evidence_kind.name(),
                policy.name()
            ),
            Self::CompetingOrUnverifiedAliasRoots {
                alias_key,
                competing_roots,
            } => write!(
                f,
                "fail-closed refusal for alias '{}' across {} competing or unverified root(s)",
                alias_key.opaque_key_string(),
                competing_roots.roots().len()
            ),
            Self::FormDescriptorMismatch => {
                write!(f, "product form descriptor disagrees with accepted form")
            }
            Self::ViewDoesNotMatchForm => {
                write!(
                    f,
                    "product view arm or metadata disagrees with form descriptor"
                )
            }
            Self::PublicPlaintextRequiresCtMerkle512 { actual_scheme } => write!(
                f,
                "Option C1 public plaintext commitment requires ct_merkle_512_4k_v1, got {}",
                actual_scheme.name()
            ),
            Self::EmptyPackumentVersions => {
                write!(f, "portable packument must carry at least one version")
            }
            Self::TooManyPackumentVersions {
                actual_count,
                max_count,
            } => write!(
                f,
                "packument version count {actual_count} exceeds maximum {max_count}"
            ),
            Self::TooManyPackumentDistTags {
                actual_count,
                max_count,
            } => write!(
                f,
                "packument dist-tag count {actual_count} exceeds maximum {max_count}"
            ),
            Self::InvalidTarballPackageJson { byte_length } => {
                write!(
                    f,
                    "invalid decrypted tarball package.json of {byte_length} bytes"
                )
            }
            Self::TarballUrlMismatch => {
                write!(
                    f,
                    "packument version tarball URL disagrees with canonical origin and alias"
                )
            }
            Self::AliasStatementIntegrityMismatch => {
                write!(
                    f,
                    "signed alias statement integrity disagrees with version integrity"
                )
            }
            Self::DistTagReferencesMissingVersion {
                dist_tag,
                referenced_version,
            } => write!(
                f,
                "dist-tag '{}' references missing version '{}'",
                dist_tag.as_str(),
                referenced_version.as_str()
            ),
            Self::InvertedDeclarationCeilingRange {
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "member declaration ceiling range {min_bytes}..={max_bytes} is inverted"
            ),
            Self::LeastAuthorityForbidsSingleUseSlot {
                slot,
                forbidden_form,
            } => write!(
                f,
                "XA-02 least authority forbids single-use form {forbidden_form} on slot {}",
                slot.name()
            ),
            Self::IncompleteMemberDeclaration => {
                write!(
                    f,
                    "package-host member declaration omits mandatory capabilities or slots"
                )
            }
        }
    }
}

impl Error for PackageHostDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretWrapper(inner) => Some(inner),
            Self::IdempotencyPrimitive(inner) => Some(inner),
            Self::DeploymentIdentity(inner) => Some(inner),
            Self::MerkleCommitment(inner) => Some(inner),
            Self::EmptyProductEncoding
            | Self::UnsupportedEncodingVersion { .. }
            | Self::ProductEncodingExceedsMaximum { .. }
            | Self::MalformedCanonicalFrame
            | Self::NonCanonicalReencoding
            | Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::FingerprintContextExceedsMaximum { .. }
            | Self::FingerprintTranscriptOverflow
            | Self::PreParseCeilingOutOfBounds { .. }
            | Self::EmptyRawRequest
            | Self::RawRequestExceedsPreParseCeiling { .. }
            | Self::MalformedHttpRequestLine
            | Self::InvalidPackageName { .. }
            | Self::InvalidPackageVersion { .. }
            | Self::InvalidPackageAliasSpecifier { .. }
            | Self::InvalidDistTagName { .. }
            | Self::AllZeroIntegrityDigest
            | Self::InvalidSriIntegrity { .. }
            | Self::InvalidCanonicalRegistryHost { .. }
            | Self::InvalidCanonicalTarballUrl { .. }
            | Self::InvalidLoopbackRegistryRoute { .. }
            | Self::InvalidTarballPayloadLength { .. }
            | Self::AllZeroSourceKeyId
            | Self::InvalidAliasSignatureLength { .. }
            | Self::EmptyCompetingRoots
            | Self::TooManyAliasCandidates { .. }
            | Self::TooManyTrustedSourceKeys { .. }
            | Self::AliasStatementKeyMismatch { .. }
            | Self::AliasEvidenceViolatesPolicy { .. }
            | Self::CompetingOrUnverifiedAliasRoots { .. }
            | Self::FormDescriptorMismatch
            | Self::ViewDoesNotMatchForm
            | Self::PublicPlaintextRequiresCtMerkle512 { .. }
            | Self::EmptyPackumentVersions
            | Self::TooManyPackumentVersions { .. }
            | Self::TooManyPackumentDistTags { .. }
            | Self::InvalidTarballPackageJson { .. }
            | Self::TarballUrlMismatch
            | Self::AliasStatementIntegrityMismatch
            | Self::DistTagReferencesMissingVersion { .. }
            | Self::InvertedDeclarationCeilingRange { .. }
            | Self::LeastAuthorityForbidsSingleUseSlot { .. }
            | Self::IncompleteMemberDeclaration => None,
        }
    }
}
