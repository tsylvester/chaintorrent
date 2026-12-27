//! Secret-free `Display` and `std::error::Error` implementations for [`super::AuthenticodeVerifierSettingsError`].

use std::error::Error;
use std::fmt::{Display, Formatter, Result as FmtResult};

use super::interface::AuthenticodeVerifierSettingsError;

impl Display for AuthenticodeVerifierSettingsError {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        match self {
            Self::EmptySettingsDocument => {
                write!(f, "authenticode settings document must not be empty")
            }
            Self::SettingsDocumentExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "authenticode settings document length {actual_bytes} exceeds maximum {max_bytes} bytes"
            ),
            Self::MalformedJsonDocument => {
                write!(f, "authenticode settings document is not valid UTF-8 JSON")
            }
            Self::RootMustBeJsonObject => {
                write!(f, "authenticode settings root must be a JSON object")
            }
            Self::UnknownSettingsField => {
                write!(
                    f,
                    "authenticode settings document contains an unknown field"
                )
            }
            Self::MissingRequiredField { field } => write!(
                f,
                "authenticode settings missing required field '{}'",
                field.name()
            ),
            Self::UnsupportedSchemaVersion => {
                write!(f, "authenticode settings schema_version is unsupported")
            }
            Self::UnsupportedRevocationCheckMode => {
                write!(
                    f,
                    "authenticode settings revocation_check_mode is unsupported"
                )
            }
            Self::InvalidFieldType { field, expected } => write!(
                f,
                "authenticode settings field '{}' expects JSON {}",
                field.name(),
                expected.name()
            ),
            Self::IntegerOutOfTypeRange { field } => write!(
                f,
                "authenticode settings field '{}' integer is out of admitted type range",
                field.name()
            ),
            Self::DuplicateListEntry { field } => write!(
                f,
                "authenticode settings field '{}' contains a duplicate entry",
                field.name()
            ),
            Self::EmptyAllowedSet { field } => write!(
                f,
                "authenticode settings field '{}' must not be empty",
                field.name()
            ),
            Self::ArtifactByteCeilingOutOfRange {
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "max_artifact_bytes {actual_bytes} is outside {min_bytes}..={max_bytes}"
            ),
            Self::SignatureBundleByteCeilingOutOfRange {
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "max_signature_bundle_bytes {actual_bytes} is outside {min_bytes}..={max_bytes}"
            ),
            Self::ProvenancePayloadByteCeilingOutOfRange {
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "max_provenance_payload_bytes {actual_bytes} is outside {min_bytes}..={max_bytes}"
            ),
            Self::TrustedSignerKeyBoundOutOfRange {
                count,
                min_count,
                max_count,
            } => write!(
                f,
                "max_trusted_signer_keys {count} is outside {min_count}..={max_count}"
            ),
            Self::TrustedRootCertBoundOutOfRange {
                count,
                min_count,
                max_count,
            } => write!(
                f,
                "max_trusted_root_certs {count} is outside {min_count}..={max_count}"
            ),
            Self::CertificateChainDepthOutOfRange {
                depth,
                min_depth,
                max_depth,
            } => write!(
                f,
                "max_certificate_chain_depth {depth} is outside {min_depth}..={max_depth}"
            ),
            Self::CountersignatureClockSkewOutOfRange {
                seconds,
                max_seconds,
            } => write!(
                f,
                "max_countersignature_clock_skew_seconds {seconds} exceeds maximum {max_seconds}"
            ),
            Self::CallDeadlineOutOfRange {
                millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "call_deadline_millis {millis} is outside {min_millis}..={max_millis}"
            ),
            Self::RetryAttemptsOutOfRange {
                attempts,
                max_attempts,
            } => write!(
                f,
                "max_retry_attempts {attempts} exceeds maximum {max_attempts}"
            ),
            Self::UnexpectedRetryBackoffWithoutRetries => write!(
                f,
                "retry backoff fields must be omitted when max_retry_attempts is 0"
            ),
            Self::MissingRetryBackoffForRetries { field } => write!(
                f,
                "authenticode settings field '{}' is required when max_retry_attempts > 0",
                field.name()
            ),
            Self::RetryBaseBackoffOutOfRange {
                millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "retry_base_backoff_millis {millis} is outside {min_millis}..={max_millis}"
            ),
            Self::RetryMaxBackoffOutOfRange {
                millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "retry_max_backoff_millis {millis} is outside {min_millis}..={max_millis}"
            ),
            Self::RetryMaxBackoffPrecedesBase {
                base_millis,
                max_millis,
            } => write!(
                f,
                "retry_max_backoff_millis {max_millis} precedes retry_base_backoff_millis {base_millis}"
            ),
            Self::RetryMaxBackoffExceedsDeadline {
                max_backoff_millis,
                call_deadline_millis,
            } => write!(
                f,
                "retry_max_backoff_millis {max_backoff_millis} exceeds call_deadline_millis {call_deadline_millis}"
            ),
            Self::Declaration(inner) => {
                write!(f, "authenticode declaration identifier error: {inner}")
            }
        }
    }
}

impl Error for AuthenticodeVerifierSettingsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(inner) => Some(inner),
            Self::EmptySettingsDocument
            | Self::SettingsDocumentExceedsMaximum { .. }
            | Self::MalformedJsonDocument
            | Self::RootMustBeJsonObject
            | Self::UnknownSettingsField
            | Self::MissingRequiredField { .. }
            | Self::UnsupportedSchemaVersion
            | Self::UnsupportedRevocationCheckMode
            | Self::InvalidFieldType { .. }
            | Self::IntegerOutOfTypeRange { .. }
            | Self::DuplicateListEntry { .. }
            | Self::EmptyAllowedSet { .. }
            | Self::ArtifactByteCeilingOutOfRange { .. }
            | Self::SignatureBundleByteCeilingOutOfRange { .. }
            | Self::ProvenancePayloadByteCeilingOutOfRange { .. }
            | Self::TrustedSignerKeyBoundOutOfRange { .. }
            | Self::TrustedRootCertBoundOutOfRange { .. }
            | Self::CertificateChainDepthOutOfRange { .. }
            | Self::CountersignatureClockSkewOutOfRange { .. }
            | Self::CallDeadlineOutOfRange { .. }
            | Self::RetryAttemptsOutOfRange { .. }
            | Self::UnexpectedRetryBackoffWithoutRetries
            | Self::MissingRetryBackoffForRetries { .. }
            | Self::RetryBaseBackoffOutOfRange { .. }
            | Self::RetryMaxBackoffOutOfRange { .. }
            | Self::RetryMaxBackoffPrecedesBase { .. }
            | Self::RetryMaxBackoffExceedsDeadline { .. } => None,
        }
    }
}
