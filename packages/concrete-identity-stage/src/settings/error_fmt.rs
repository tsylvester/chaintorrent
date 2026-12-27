//! Secret-free `Display` and `std::error::Error` implementations for [`super::IdentityStageSettingsError`].

use std::error::Error;
use std::fmt;

use super::interface::IdentityStageSettingsError;

impl fmt::Display for IdentityStageSettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::JsonBytesExceedMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "settings JSON byte length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::InvalidUtf8Json => write!(f, "settings JSON bytes are not valid UTF-8"),
            Self::JsonDepthExceedsMaximum { max_depth } => {
                write!(f, "settings JSON nesting depth exceeds maximum {max_depth}")
            }
            Self::JsonKeyCountExceedsMaximum {
                actual_keys,
                max_keys,
            } => write!(
                f,
                "settings JSON key count {actual_keys} exceeds maximum {max_keys}"
            ),
            Self::DuplicateJsonKey { key } => {
                write!(f, "duplicate settings JSON object key '{key}'")
            }
            Self::MalformedJsonSyntax => write!(f, "settings JSON document has malformed syntax"),
            Self::ExpectedJsonObject => write!(f, "settings JSON document root must be an object"),
            Self::MissingRequiredField { field } => {
                write!(f, "missing required settings field '{}'", field.name())
            }
            Self::MissingRequiredArgon2idField { field } => write!(
                f,
                "missing required argon2id_override field '{}'",
                field.name()
            ),
            Self::UnknownTopLevelField { field_name } => {
                write!(f, "unknown top-level settings field '{field_name}'")
            }
            Self::UnknownArgon2idField { field_name } => {
                write!(f, "unknown argon2id_override field '{field_name}'")
            }
            Self::InvalidFieldType { field } => {
                write!(f, "invalid JSON value type for field '{}'", field.name())
            }
            Self::InvalidArgon2idFieldType { field } => write!(
                f,
                "invalid JSON value type for argon2id_override field '{}'",
                field.name()
            ),
            Self::IntegerOutOfRange { field } => {
                write!(f, "integer value out of range for field '{}'", field.name())
            }
            Self::Argon2idIntegerOutOfRange { field } => write!(
                f,
                "integer value out of range for argon2id_override field '{}'",
                field.name()
            ),
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unknown {} identifier '{unrecognized_name}'",
                domain.name()
            ),
            Self::UnsupportedSchemaVersion { version_text } => {
                write!(f, "unsupported settings schema_version '{version_text}'")
            }
            Self::InvalidMinimumRevocationTier { unrecognized_name } => {
                write!(f, "invalid minimum_revocation_tier '{unrecognized_name}'")
            }
            Self::InvalidDefaultSubmissionMode { unrecognized_name } => {
                write!(f, "invalid default_submission_mode '{unrecognized_name}'")
            }
            Self::Argon2idMemoryOutOfBounds {
                memory_kib,
                min_kib,
                max_kib,
            } => write!(
                f,
                "argon2id memory_kib {memory_kib} out of bounds [{min_kib}, {max_kib}]"
            ),
            Self::Argon2idTimeCostOutOfBounds {
                time_cost,
                min_time,
                max_time,
            } => write!(
                f,
                "argon2id time_cost {time_cost} out of bounds [{min_time}, {max_time}]"
            ),
            Self::Argon2idLanesOutOfBounds {
                lanes,
                min_lanes,
                max_lanes,
            } => write!(
                f,
                "argon2id lanes {lanes} out of bounds [{min_lanes}, {max_lanes}]"
            ),
            Self::Argon2idMemoryBelowLaneMinimum {
                memory_kib,
                lanes,
                min_required_kib,
            } => write!(
                f,
                "argon2id memory_kib {memory_kib} is below 8 * lanes ({lanes} -> {min_required_kib})"
            ),
            Self::Argon2idMemoryTimeProductOutOfBounds {
                product_kib,
                min_product_kib,
                max_product_kib,
            } => write!(
                f,
                "argon2id memory*time product {product_kib} out of bounds [{min_product_kib}, {max_product_kib}]"
            ),
            Self::TauSoftFreshnessOutOfBounds {
                seconds,
                min_seconds,
                max_seconds,
            } => write!(
                f,
                "tau_soft_freshness_seconds {seconds} out of bounds [{min_seconds}, {max_seconds}]"
            ),
            Self::QuorumEndpointCountOutOfBounds {
                count,
                min_count,
                max_count,
            } => write!(
                f,
                "quorum_endpoint_count {count} out of bounds [{min_count}, {max_count}]"
            ),
            Self::QuorumAgreementThresholdInvalid {
                threshold,
                endpoint_count,
            } => write!(
                f,
                "quorum_agreement_threshold {threshold} is not a strict majority >= 2 of {endpoint_count} endpoints"
            ),
            Self::OverflowChunkSizeOutOfBounds {
                chunk_size,
                min_size,
                max_size,
            } => write!(
                f,
                "overflow_envelope_chunk_size {chunk_size} out of bounds [{min_size}, {max_size}]"
            ),
            Self::MaxOverflowChunksOutOfBounds {
                requested_chunks,
                min_chunks,
                max_chunks,
            } => write!(
                f,
                "max_overflow_envelope_chunks {requested_chunks} out of bounds [{min_chunks}, {max_chunks}]"
            ),
            Self::OverflowEnvelopeCountExceedsCapacity {
                overflow_count,
                max_overflow_capacity,
            } => write!(
                f,
                "overflow envelope count {overflow_count} exceeds configured capacity {max_overflow_capacity}"
            ),
            Self::RevocationViewAgeOutOfBounds {
                seconds,
                min_seconds,
                max_seconds,
            } => write!(
                f,
                "max_revocation_view_age_seconds {seconds} out of bounds [{min_seconds}, {max_seconds}]"
            ),
            Self::CheckpointLeaseTtlOutOfBounds {
                seconds,
                min_seconds,
                max_seconds,
            } => write!(
                f,
                "default_checkpoint_lease_ttl_seconds {seconds} out of bounds [{min_seconds}, {max_seconds}]"
            ),
            Self::CustodyAdapterVersionBoundsInvalid {
                min_version,
                max_target_version,
                floor_version,
                ceiling_version,
            } => write!(
                f,
                "custody adapter version window [{min_version}, {max_target_version}] violates [{floor_version}, {ceiling_version}] or strict advancement"
            ),
            Self::CustodyUpgradeVersionRefused {
                policy,
                previous_version,
                target_version,
                min_version,
                max_target_version,
            } => write!(
                f,
                "custody upgrade {previous_version} -> {target_version} refused under policy '{}' for window [{min_version}, {max_target_version}]",
                policy.name()
            ),
        }
    }
}

impl Error for IdentityStageSettingsError {}
