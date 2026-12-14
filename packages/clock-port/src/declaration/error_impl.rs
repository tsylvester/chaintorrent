//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`ClockDeclarationError`].

use std::error::Error;
use std::fmt;

use super::interface_error::ClockDeclarationError;

impl fmt::Display for ClockDeclarationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownClockIdentifierName => {
                write!(f, "unrecognized clock identifier spelling")
            }
            Self::UnknownClockAuthorityScopeName => {
                write!(f, "unrecognized clock authority scope spelling")
            }
            Self::UnknownClockOperationKindTag { tag } => {
                write!(f, "unrecognized clock operation framing tag {tag}")
            }
            Self::UnsupportedEncodingVersion { version_tag } => {
                write!(
                    f,
                    "unsupported clock product encoding version tag {version_tag}"
                )
            }
            Self::UnknownClockFreshnessVerdictTag { tag } => {
                write!(f, "unrecognized clock freshness verdict framing tag {tag}")
            }
            Self::ZeroFreshnessWindow => {
                write!(f, "declared freshness window must be at least 1 ms")
            }
            Self::FreshnessWindowExceedsMaximum {
                actual_millis,
                max_millis,
            } => write!(
                f,
                "declared freshness window {actual_millis} ms exceeds maximum {max_millis} ms"
            ),
            Self::ZeroLocalPolicyCap => {
                write!(
                    f,
                    "stricter local policy cap must be at least 1 ms when enabled"
                )
            }
            Self::LocalPolicyCapExceedsDeclaredWindow {
                local_cap_millis,
                declared_window_millis,
            } => write!(
                f,
                "local policy cap {local_cap_millis} ms exceeds declared window {declared_window_millis} ms"
            ),
            Self::ZeroWallClockTimestamp => {
                write!(f, "wall-clock Unix timestamp must be at least 1 ms")
            }
            Self::TimestampExceedsMaximum {
                actual_millis,
                max_millis,
            } => write!(
                f,
                "clock timestamp {actual_millis} ms exceeds maximum {max_millis} ms"
            ),
            Self::TimestampArithmeticOverflow => {
                write!(f, "checked clock timestamp arithmetic overflow")
            }
            Self::ZeroRetryDelay => {
                write!(f, "retry delay and backoff ceiling must be at least 1 ms")
            }
            Self::RetryCeilingExceedsMaximum {
                actual_millis,
                max_millis,
            } => write!(
                f,
                "retry backoff ceiling {actual_millis} ms exceeds maximum {max_millis} ms"
            ),
            Self::RetryBaseDelayExceedsCeiling {
                base_delay_millis,
                max_ceiling_millis,
            } => write!(
                f,
                "retry base delay {base_delay_millis} ms exceeds ceiling {max_ceiling_millis} ms"
            ),
            Self::InvalidRetryMaxAttempts {
                actual_attempts,
                max_attempts,
            } => write!(
                f,
                "retry max_attempts {actual_attempts} lies outside 1..={max_attempts}"
            ),
            Self::RetryAttemptExceedsMaxAttempts {
                attempt_index,
                max_attempts,
            } => write!(
                f,
                "retry attempt_index {attempt_index} meets or exceeds max_attempts {max_attempts}"
            ),
            Self::RetryJitterExceedsCeiling {
                jitter_millis,
                max_ceiling_millis,
            } => write!(
                f,
                "retry jitter {jitter_millis} ms exceeds ceiling {max_ceiling_millis} ms"
            ),
            Self::EmptyAcceptedRequestForms => {
                write!(
                    f,
                    "clock declaration accepted_request_forms must not be empty"
                )
            }
            Self::AcceptedRequestFormsExceedMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "clock declaration accepted_request_forms count {actual_count} exceeds maximum {max_count}"
            ),
            Self::NonAscendingOrDuplicateAcceptedForms => write!(
                f,
                "clock declaration accepted_request_forms must be strictly ascending without duplicates"
            ),
            Self::AcceptedFormExceedsAuthorityScope {
                granted_scope,
                offending_operation,
            } => write!(
                f,
                "accepted form operation {} exceeds granted authority scope {}",
                offending_operation.name(),
                granted_scope.name()
            ),
            Self::PostAdmissionFailureFlagRequired => write!(
                f,
                "process-boundary clock declaration requires post-admission failure flag"
            ),
            Self::FormViewOperationMismatch {
                form_operation,
                view_operation,
            } => write!(
                f,
                "form operation {} mismatches view operation {}",
                form_operation.name(),
                view_operation.name()
            ),
            Self::ComputedBackoffMismatch {
                expected_wait_millis,
                actual_wait_millis,
            } => write!(
                f,
                "computed backoff wait {actual_wait_millis} ms differs from expected {expected_wait_millis} ms"
            ),
            Self::RetryWaitOutOfBounds {
                actual_wait_millis,
                max_ceiling_millis,
            } => write!(
                f,
                "completed retry wait {actual_wait_millis} ms lies outside 1..={max_ceiling_millis} ms"
            ),
            Self::MonotonicCompletionRegression {
                min_expected_millis,
                actual_completed_millis,
            } => write!(
                f,
                "completed monotonic timestamp {actual_completed_millis} ms regressed below minimum {min_expected_millis} ms"
            ),
            Self::FreshnessEvaluationMismatch { expected, actual } => write!(
                f,
                "freshness evaluation ({}, {} ms) differs from expected ({}, {} ms)",
                actual.verdict.name(),
                actual.delta_millis,
                expected.verdict.name(),
                expected.delta_millis
            ),
            Self::EncodingExceedsMaxByteLength {
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "encoded clock product length {actual_byte_length} B exceeds ceiling {max_byte_length} B"
            ),
            Self::TruncatedProductHeader { actual_byte_length } => write!(
                f,
                "truncated clock product header length {actual_byte_length} B (< 4 B)"
            ),
            Self::RequestFormDescriptorMismatch { expected, actual } => write!(
                f,
                "request form descriptor ({}) differs from accepted form ({})",
                actual.operation_kind().name(),
                expected.operation_kind().name()
            ),
            Self::TimestampFormDescriptorMismatch { expected, actual } => write!(
                f,
                "timestamp form descriptor ({}) differs from accepted form ({})",
                actual.operation_kind().name(),
                expected.operation_kind().name()
            ),
            Self::InvalidDomainMagic { actual_magic } => write!(
                f,
                "invalid clock product domain magic [{}, {}]",
                actual_magic[0], actual_magic[1]
            ),
            Self::InvalidFrameByteLength {
                expected_byte_length,
                actual_byte_length,
            } => write!(
                f,
                "clock product frame length {actual_byte_length} B differs from expected {expected_byte_length} B"
            ),
            Self::InvalidBooleanFlagByte { byte } => {
                write!(f, "non-canonical boolean flag byte {byte}")
            }
            Self::NonCanonicalDisabledCapField { non_zero_value } => write!(
                f,
                "disabled local policy cap field carried non-zero value {non_zero_value}"
            ),
            Self::EncodedFormBoundsMismatch => {
                write!(
                    f,
                    "encoded clock product operation or form bounds mismatch accepted form"
                )
            }
        }
    }
}

impl Error for ClockDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::UnknownClockIdentifierName
            | Self::UnknownClockAuthorityScopeName
            | Self::UnknownClockOperationKindTag { .. }
            | Self::UnsupportedEncodingVersion { .. }
            | Self::UnknownClockFreshnessVerdictTag { .. }
            | Self::ZeroFreshnessWindow
            | Self::FreshnessWindowExceedsMaximum { .. }
            | Self::ZeroLocalPolicyCap
            | Self::LocalPolicyCapExceedsDeclaredWindow { .. }
            | Self::ZeroWallClockTimestamp
            | Self::TimestampExceedsMaximum { .. }
            | Self::TimestampArithmeticOverflow
            | Self::ZeroRetryDelay
            | Self::RetryCeilingExceedsMaximum { .. }
            | Self::RetryBaseDelayExceedsCeiling { .. }
            | Self::InvalidRetryMaxAttempts { .. }
            | Self::RetryAttemptExceedsMaxAttempts { .. }
            | Self::RetryJitterExceedsCeiling { .. }
            | Self::EmptyAcceptedRequestForms
            | Self::AcceptedRequestFormsExceedMaximum { .. }
            | Self::NonAscendingOrDuplicateAcceptedForms
            | Self::AcceptedFormExceedsAuthorityScope { .. }
            | Self::PostAdmissionFailureFlagRequired
            | Self::FormViewOperationMismatch { .. }
            | Self::ComputedBackoffMismatch { .. }
            | Self::RetryWaitOutOfBounds { .. }
            | Self::MonotonicCompletionRegression { .. }
            | Self::FreshnessEvaluationMismatch { .. }
            | Self::EncodingExceedsMaxByteLength { .. }
            | Self::TruncatedProductHeader { .. }
            | Self::RequestFormDescriptorMismatch { .. }
            | Self::TimestampFormDescriptorMismatch { .. }
            | Self::InvalidDomainMagic { .. }
            | Self::InvalidFrameByteLength { .. }
            | Self::InvalidBooleanFlagByte { .. }
            | Self::NonCanonicalDisabledCapField { .. }
            | Self::EncodedFormBoundsMismatch => None,
        }
    }
}
