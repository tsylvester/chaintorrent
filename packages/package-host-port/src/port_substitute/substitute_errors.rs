//! `Display` and `std::error::Error` implementations for [`SubstituteMemberAdapterError`] and [`PackageHostSubstituteError`], plus shared validation and packument-error mapping helpers for [`super::substitute`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, DeploymentIdReceiptParams,
};

use crate::declaration::{
    AliasStatementRecord, CanonicalRegistryHost, LedgerAliasCandidate, MAX_ALIAS_CANDIDATE_ENTRIES,
    MAX_PACKAGE_JSON_BYTES, MAX_PACKUMENT_DIST_TAGS, MAX_TARBALL_RESPONSE_BYTES, PackageAliasKey,
    PackageHostDeclarationError, PackageName, PackageNamespaceIdentifier,
    UpstreamRegistryAvailability,
};
use crate::error::{PackumentSynthesisFailureReason, PreEffectPackageHostRefusalDetail};

use super::interface::{
    PackageDistTagMap, PackageHostSubstituteError, PackageHostSubstituteOuterEdgeRefusal,
    PackageHostSubstituteUpdateReturn, SeededPackageTarballRecord, SubstituteMemberAdapterError,
};

impl Display for SubstituteMemberAdapterError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error for SubstituteMemberAdapterError {}

impl Display for PackageHostSubstituteError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Declaration(err) => write!(f, "substitute declaration error: {err}"),
            Self::DeploymentIdentity(err) => {
                write!(f, "substitute deployment identity error: {err}")
            }
            Self::SeededTarballLimitExceeded {
                actual_count,
                max_count,
            } => write!(
                f,
                "seeded tarball count {actual_count} exceeds substitute maximum {max_count}"
            ),
            Self::SeededPackageLimitExceeded {
                actual_count,
                max_count,
            } => write!(
                f,
                "seeded dist-tags package count {actual_count} exceeds substitute maximum {max_count}"
            ),
            Self::SeededAliasLimitExceeded {
                actual_count,
                max_count,
            } => write!(
                f,
                "seeded alias key count {actual_count} exceeds substitute maximum {max_count}"
            ),
            Self::TooManySeededDistTags {
                package_name,
                actual_count,
                max_count,
            } => write!(
                f,
                "seeded dist-tags for '{}' ({actual_count}) exceed maximum {max_count}",
                package_name.as_str()
            ),
            Self::TooManySeededAliasCandidates {
                alias_key,
                actual_count,
                max_count,
            } => write!(
                f,
                "seeded alias candidates for '{}' ({actual_count}) exceed maximum {max_count}",
                alias_key.opaque_key_string()
            ),
            Self::NamespaceMismatch { expected, actual } => write!(
                f,
                "substitute namespace mismatch: expected '{}', got '{}'",
                expected.name(),
                actual.name()
            ),
            Self::InvalidTarballBytesLength {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "seeded tarball byte length {actual_bytes} outside valid range 1..={max_bytes}"
            ),
            Self::InvalidSeededPackageJson { byte_length } => write!(
                f,
                "seeded package.json ({byte_length} bytes) must be valid UTF-8 trimmed JSON object within 1..={MAX_PACKAGE_JSON_BYTES} bytes"
            ),
            Self::SeededStatementMismatch { alias_key } => write!(
                f,
                "seeded signed alias statement disagreed with alias key or integrity for '{}'",
                alias_key.opaque_key_string()
            ),
            Self::EmptyMemberFailureMessage => write!(
                f,
                "outer-edge member failure refusal requires a non-blank diagnostic message"
            ),
        }
    }
}

impl Error for PackageHostSubstituteError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(err) => Some(err),
            Self::DeploymentIdentity(err) => Some(err),
            Self::SeededTarballLimitExceeded { .. }
            | Self::SeededPackageLimitExceeded { .. }
            | Self::SeededAliasLimitExceeded { .. }
            | Self::TooManySeededDistTags { .. }
            | Self::TooManySeededAliasCandidates { .. }
            | Self::NamespaceMismatch { .. }
            | Self::InvalidTarballBytesLength { .. }
            | Self::InvalidSeededPackageJson { .. }
            | Self::SeededStatementMismatch { .. }
            | Self::EmptyMemberFailureMessage => None,
        }
    }
}

pub(super) fn validate_outer_edge_refusal(
    refusal: Option<&PackageHostSubstituteOuterEdgeRefusal>,
) -> PackageHostSubstituteUpdateReturn {
    match refusal {
        None
        | Some(
            PackageHostSubstituteOuterEdgeRefusal::PreEffectRefusal(_)
            | PackageHostSubstituteOuterEdgeRefusal::ReplayedOutcome(_),
        ) => Ok(()),
        Some(
            PackageHostSubstituteOuterEdgeRefusal::PreEffectMember { message, .. }
            | PackageHostSubstituteOuterEdgeRefusal::PostCustodyMember { message, .. },
        ) => {
            if message.trim().is_empty() {
                Err(PackageHostSubstituteError::EmptyMemberFailureMessage)
            } else {
                Ok(())
            }
        }
    }
}

fn validate_seeded_package_json(bytes: &[u8]) -> PackageHostSubstituteUpdateReturn {
    let len = bytes.len();
    if len == 0 || len > MAX_PACKAGE_JSON_BYTES {
        return Err(PackageHostSubstituteError::InvalidSeededPackageJson { byte_length: len });
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Err(PackageHostSubstituteError::InvalidSeededPackageJson { byte_length: len });
    };
    let trimmed = text.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Err(PackageHostSubstituteError::InvalidSeededPackageJson { byte_length: len });
    }
    Ok(())
}

pub(super) fn validate_tarball_entry(
    expected_namespace: PackageNamespaceIdentifier,
    alias_key: &PackageAliasKey,
    record: &SeededPackageTarballRecord,
) -> PackageHostSubstituteUpdateReturn {
    if alias_key.namespace() != expected_namespace {
        return Err(PackageHostSubstituteError::NamespaceMismatch {
            expected: expected_namespace,
            actual: alias_key.namespace(),
        });
    }
    if record.tarball_bytes.is_empty() || record.tarball_bytes.len() > MAX_TARBALL_RESPONSE_BYTES {
        return Err(PackageHostSubstituteError::InvalidTarballBytesLength {
            actual_bytes: record.tarball_bytes.len(),
            max_bytes: MAX_TARBALL_RESPONSE_BYTES,
        });
    }
    validate_seeded_package_json(&record.package_json_bytes)?;
    record
        .deployment_id
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        })
        .map_err(PackageHostSubstituteError::DeploymentIdentity)?;
    match &record.statement {
        AliasStatementRecord::SignedStatement(signed) => {
            if signed.covered_alias() != alias_key || signed.covered_integrity() != record.integrity
            {
                return Err(PackageHostSubstituteError::SeededStatementMismatch {
                    alias_key: alias_key.clone(),
                });
            }
        }
        AliasStatementRecord::RecordedAbsence => {}
    }
    Ok(())
}

pub(super) fn validate_alias_candidate_entry(
    expected_namespace: PackageNamespaceIdentifier,
    alias_key: &PackageAliasKey,
    candidates: &[LedgerAliasCandidate],
) -> PackageHostSubstituteUpdateReturn {
    if alias_key.namespace() != expected_namespace {
        return Err(PackageHostSubstituteError::NamespaceMismatch {
            expected: expected_namespace,
            actual: alias_key.namespace(),
        });
    }
    if candidates.len() > MAX_ALIAS_CANDIDATE_ENTRIES {
        return Err(PackageHostSubstituteError::TooManySeededAliasCandidates {
            alias_key: alias_key.clone(),
            actual_count: candidates.len(),
            max_count: MAX_ALIAS_CANDIDATE_ENTRIES,
        });
    }
    for candidate in candidates {
        candidate
            .deployment_id
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            })
            .map_err(PackageHostSubstituteError::DeploymentIdentity)?;
        match &candidate.statement {
            AliasStatementRecord::SignedStatement(signed) => {
                if signed.covered_alias() != alias_key {
                    return Err(PackageHostSubstituteError::SeededStatementMismatch {
                        alias_key: alias_key.clone(),
                    });
                }
            }
            AliasStatementRecord::RecordedAbsence => {}
        }
    }
    Ok(())
}

pub(super) fn validate_dist_tags_entry(
    expected_namespace: PackageNamespaceIdentifier,
    package_name: &PackageName,
    dist_tags: &PackageDistTagMap,
) -> PackageHostSubstituteUpdateReturn {
    if package_name.namespace() != expected_namespace {
        return Err(PackageHostSubstituteError::NamespaceMismatch {
            expected: expected_namespace,
            actual: package_name.namespace(),
        });
    }
    if dist_tags.len() > MAX_PACKUMENT_DIST_TAGS {
        return Err(PackageHostSubstituteError::TooManySeededDistTags {
            package_name: package_name.clone(),
            actual_count: dist_tags.len(),
            max_count: MAX_PACKUMENT_DIST_TAGS,
        });
    }
    Ok(())
}

pub(super) fn map_packument_synthesis_error(
    err: PackageHostDeclarationError,
    package_name: &PackageName,
    canonical_registry_host: &CanonicalRegistryHost,
    upstream_availability: UpstreamRegistryAvailability,
) -> PreEffectPackageHostRefusalDetail {
    match err {
        PackageHostDeclarationError::EmptyPackumentVersions => {
            PreEffectPackageHostRefusalDetail::PackumentSynthesis {
                package_name: package_name.clone(),
                upstream_availability,
                reason: PackumentSynthesisFailureReason::NoDecryptableVersions,
            }
        }
        PackageHostDeclarationError::DistTagReferencesMissingVersion {
            dist_tag,
            referenced_version,
        } => PreEffectPackageHostRefusalDetail::PackumentSynthesis {
            package_name: package_name.clone(),
            upstream_availability,
            reason: PackumentSynthesisFailureReason::DanglingDistTag {
                dist_tag,
                referenced_version,
            },
        },
        PackageHostDeclarationError::InvalidCanonicalRegistryHost { .. }
        | PackageHostDeclarationError::InvalidCanonicalTarballUrl { .. }
        | PackageHostDeclarationError::TarballUrlMismatch => {
            PreEffectPackageHostRefusalDetail::PackumentSynthesis {
                package_name: package_name.clone(),
                upstream_availability,
                reason: PackumentSynthesisFailureReason::NonCanonicalTarballHost {
                    expected_host: canonical_registry_host.clone(),
                },
            }
        }
        PackageHostDeclarationError::SecretWrapper(_)
        | PackageHostDeclarationError::IdempotencyPrimitive(_)
        | PackageHostDeclarationError::DeploymentIdentity(_)
        | PackageHostDeclarationError::MerkleCommitment(_)
        | PackageHostDeclarationError::EmptyProductEncoding
        | PackageHostDeclarationError::UnsupportedEncodingVersion { .. }
        | PackageHostDeclarationError::ProductEncodingExceedsMaximum { .. }
        | PackageHostDeclarationError::MalformedCanonicalFrame
        | PackageHostDeclarationError::NonCanonicalReencoding
        | PackageHostDeclarationError::UnknownIdentifierName { .. }
        | PackageHostDeclarationError::UnknownWireCode { .. }
        | PackageHostDeclarationError::FingerprintContextExceedsMaximum { .. }
        | PackageHostDeclarationError::FingerprintTranscriptOverflow
        | PackageHostDeclarationError::PreParseCeilingOutOfBounds { .. }
        | PackageHostDeclarationError::EmptyRawRequest
        | PackageHostDeclarationError::RawRequestExceedsPreParseCeiling { .. }
        | PackageHostDeclarationError::MalformedHttpRequestLine
        | PackageHostDeclarationError::InvalidPackageName { .. }
        | PackageHostDeclarationError::InvalidPackageVersion { .. }
        | PackageHostDeclarationError::InvalidPackageAliasSpecifier { .. }
        | PackageHostDeclarationError::InvalidDistTagName { .. }
        | PackageHostDeclarationError::AllZeroIntegrityDigest
        | PackageHostDeclarationError::InvalidSriIntegrity { .. }
        | PackageHostDeclarationError::InvalidLoopbackRegistryRoute { .. }
        | PackageHostDeclarationError::InvalidTarballPayloadLength { .. }
        | PackageHostDeclarationError::AllZeroSourceKeyId
        | PackageHostDeclarationError::InvalidAliasSignatureLength { .. }
        | PackageHostDeclarationError::EmptyCompetingRoots
        | PackageHostDeclarationError::TooManyAliasCandidates { .. }
        | PackageHostDeclarationError::TooManyTrustedSourceKeys { .. }
        | PackageHostDeclarationError::AliasStatementKeyMismatch { .. }
        | PackageHostDeclarationError::AliasEvidenceViolatesPolicy { .. }
        | PackageHostDeclarationError::CompetingOrUnverifiedAliasRoots { .. }
        | PackageHostDeclarationError::FormDescriptorMismatch
        | PackageHostDeclarationError::ViewDoesNotMatchForm
        | PackageHostDeclarationError::PublicPlaintextRequiresCtMerkle512 { .. }
        | PackageHostDeclarationError::TooManyPackumentVersions { .. }
        | PackageHostDeclarationError::TooManyPackumentDistTags { .. }
        | PackageHostDeclarationError::InvalidTarballPackageJson { .. }
        | PackageHostDeclarationError::AliasStatementIntegrityMismatch
        | PackageHostDeclarationError::InvertedDeclarationCeilingRange { .. }
        | PackageHostDeclarationError::LeastAuthorityForbidsSingleUseSlot { .. }
        | PackageHostDeclarationError::IncompleteMemberDeclaration => {
            PreEffectPackageHostRefusalDetail::Declaration(err)
        }
    }
}
