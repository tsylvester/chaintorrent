//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`PublisherProofDeclarationError`] in [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface_error::PublisherProofDeclarationError;

impl Display for PublisherProofDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SecretWrapper(inner) => write!(f, "secret wrapper error: {inner}"),
            Self::DeploymentIdentity(inner) => write!(f, "deployment identity error: {inner}"),
            Self::MerkleCommitment(inner) => write!(f, "merkle commitment error: {inner}"),
            Self::KeyCommitment(inner) => write!(f, "key commitment error: {inner}"),
            Self::IntentAndVoucherForms(inner) => {
                write!(f, "intent and voucher forms error: {inner}")
            }
            Self::CompatibilitySuite(inner) => write!(f, "compatibility suite error: {inner}"),
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unknown {} identifier spelling: {unrecognized_name}",
                domain.name()
            ),
            Self::UnknownU8WireCode { domain, wire_code } => {
                write!(f, "unknown {} u8 wire code: {wire_code}", domain.name())
            }
            Self::EmptyProductEncoding => write!(f, "publisher proof product encoding is empty"),
            Self::UnsupportedEncodingVersion { wire_code } => {
                write!(
                    f,
                    "unsupported publisher proof encoding version: {wire_code}"
                )
            }
            Self::EncodingLengthExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "publisher proof encoding length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::EncodingLengthOverflow => {
                write!(f, "publisher proof encoding length calculation overflowed")
            }
            Self::TruncatedEncodingFrame {
                expected_remaining_bytes,
                actual_remaining_bytes,
            } => write!(
                f,
                "truncated publisher proof frame: expected {expected_remaining_bytes}B, found {actual_remaining_bytes}B"
            ),
            Self::TrailingEncodingBytes { trailing_bytes } => {
                write!(
                    f,
                    "unexpected {trailing_bytes} trailing bytes after frame EOF"
                )
            }
            Self::InvalidUtf8Field { field } => {
                write!(f, "invalid UTF-8 in field {}", field.name())
            }
            Self::NonCanonicalReencoding => {
                write!(
                    f,
                    "decoded publisher proof product failed canonical re-encoding check"
                )
            }
            Self::AuthorityPostureMismatch {
                purpose,
                expected_posture,
                actual_posture,
            } => write!(
                f,
                "purpose {} requires authority posture {}, found {}",
                purpose.name(),
                expected_posture.name(),
                actual_posture.name()
            ),
            Self::ValidityWindowOutOfBounds {
                actual_seconds,
                min_seconds,
                max_seconds,
            } => write!(
                f,
                "proof validity window {actual_seconds}s outside {min_seconds}s..={max_seconds}s"
            ),
            Self::EmptyDeclaredFormSet => {
                write!(
                    f,
                    "publisher proof member declaration form set cannot be empty"
                )
            }
            Self::DeclaredFormCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "declared form count {actual_count} exceeds maximum {max_count}"
            ),
            Self::EmittedVerdictFormBijectionMismatch => write!(
                f,
                "emitted verdict forms do not match 1-to-1 bijection of accepted evidence forms"
            ),
            Self::IrreversibleSideEffectForbidden => write!(
                f,
                "publisher-proof-port members cannot declare irreversible side effects"
            ),
            Self::PostAdmissionRefusalRequired => write!(
                f,
                "publisher-proof-port members must be able to raise post-admission refusal"
            ),
            Self::RefusalAfterOwnEffectForbidden => write!(
                f,
                "publisher-proof-port members cannot declare refusal after own effect"
            ),
            Self::InnerFamilySelectionsForbidden => write!(
                f,
                "publisher-proof-port members cannot declare fixed inner family selections"
            ),
            Self::EvidenceFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "evidence form mismatch: expected {} ({}/{}), found {} ({}/{})",
                expected_form.variant_name(),
                expected_form.purpose().name(),
                expected_form.principal_form().name(),
                actual_form.variant_name(),
                actual_form.purpose().name(),
                actual_form.principal_form().name()
            ),
            Self::VerdictFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "verdict form mismatch: expected {} ({}/{}), found {} ({}/{})",
                expected_form.variant_name(),
                expected_form.purpose().name(),
                expected_form.principal_form().name(),
                actual_form.variant_name(),
                actual_form.purpose().name(),
                actual_form.principal_form().name()
            ),
            Self::PrincipalFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "principal form mismatch: expected {}, found {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::ProofClassMismatch {
                expected_class,
                actual_class,
            } => write!(
                f,
                "proof class mismatch: expected {}, found {}",
                expected_class.name(),
                actual_class.name()
            ),
            Self::InvalidPackageNamespace { byte_length } => {
                write!(f, "invalid package namespace ({byte_length} bytes)")
            }
            Self::InvalidPackageName { byte_length } => {
                write!(f, "invalid package name ({byte_length} bytes)")
            }
            Self::InvalidRepositoryUri { byte_length } => {
                write!(f, "invalid https repository URI ({byte_length} bytes)")
            }
            Self::ProvenanceRequiresSignedSourceStatement { actual_presence } => write!(
                f,
                "provenance requires signed_source_statement attestation presence, found {}",
                actual_presence.name()
            ),
            Self::UnadmittedSigstoreSignatureScheme { scheme_id } => write!(
                f,
                "unadmitted Sigstore signature scheme {}",
                scheme_id.name()
            ),
            Self::SigstoreBundleLengthOutOfBounds {
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "Sigstore bundle length {actual_bytes}B outside {min_bytes}B..={max_bytes}B"
            ),
            Self::InvalidOAuthProviderScope {
                expected_scope,
                actual_scope,
            } => write!(
                f,
                "OAuth provider scope mismatch: expected {}, found {}",
                expected_scope.name(),
                actual_scope.name()
            ),
            Self::InvalidOAuthTokenSecretForm { actual_form } => {
                write!(
                    f,
                    "OAuth token requires VerificationSecret form, found {actual_form}"
                )
            }
            Self::OAuthTokenLengthOutOfBounds {
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "OAuth token length {actual_bytes}B outside {min_bytes}B..={max_bytes}B"
            ),
            Self::ZeroTimestamp => write!(f, "Unix timestamp cannot be zero"),
            Self::InvalidVerdictValidityWindow {
                verified_at_unix_seconds,
                expires_at_unix_seconds,
            } => write!(
                f,
                "invalid verdict validity window from {verified_at_unix_seconds} to {expires_at_unix_seconds}"
            ),
            Self::CoveredVersionCountOutOfBounds {
                purpose,
                actual_count,
                min_count,
                max_count,
            } => write!(
                f,
                "covered_version_count {actual_count} for {} outside {min_count}..={max_count}",
                purpose.name()
            ),
            Self::DigestContextExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "digest context length {actual_bytes}B exceeds maximum {max_bytes}B"
            ),
            Self::DigestTranscriptLengthOverflow { context_bytes } => write!(
                f,
                "digest transcript sizing overflowed for {context_bytes}B context"
            ),
        }
    }
}

impl Error for PublisherProofDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretWrapper(inner) => Some(inner),
            Self::DeploymentIdentity(inner) => Some(inner),
            Self::MerkleCommitment(inner) => Some(inner),
            Self::KeyCommitment(inner) => Some(inner),
            Self::IntentAndVoucherForms(inner) => Some(inner),
            Self::CompatibilitySuite(inner) => Some(inner),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownU8WireCode { .. }
            | Self::EmptyProductEncoding
            | Self::UnsupportedEncodingVersion { .. }
            | Self::EncodingLengthExceedsMaximum { .. }
            | Self::EncodingLengthOverflow
            | Self::TruncatedEncodingFrame { .. }
            | Self::TrailingEncodingBytes { .. }
            | Self::InvalidUtf8Field { .. }
            | Self::NonCanonicalReencoding
            | Self::AuthorityPostureMismatch { .. }
            | Self::ValidityWindowOutOfBounds { .. }
            | Self::EmptyDeclaredFormSet
            | Self::DeclaredFormCountExceedsMaximum { .. }
            | Self::EmittedVerdictFormBijectionMismatch
            | Self::IrreversibleSideEffectForbidden
            | Self::PostAdmissionRefusalRequired
            | Self::RefusalAfterOwnEffectForbidden
            | Self::InnerFamilySelectionsForbidden
            | Self::EvidenceFormMismatch { .. }
            | Self::VerdictFormMismatch { .. }
            | Self::PrincipalFormMismatch { .. }
            | Self::ProofClassMismatch { .. }
            | Self::InvalidPackageNamespace { .. }
            | Self::InvalidPackageName { .. }
            | Self::InvalidRepositoryUri { .. }
            | Self::ProvenanceRequiresSignedSourceStatement { .. }
            | Self::UnadmittedSigstoreSignatureScheme { .. }
            | Self::SigstoreBundleLengthOutOfBounds { .. }
            | Self::InvalidOAuthProviderScope { .. }
            | Self::InvalidOAuthTokenSecretForm { .. }
            | Self::OAuthTokenLengthOutOfBounds { .. }
            | Self::ZeroTimestamp
            | Self::InvalidVerdictValidityWindow { .. }
            | Self::CoveredVersionCountOutOfBounds { .. }
            | Self::DigestContextExceedsMaximum { .. }
            | Self::DigestTranscriptLengthOverflow { .. } => None,
        }
    }
}
