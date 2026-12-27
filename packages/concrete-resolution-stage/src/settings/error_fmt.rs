//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`super::ResolutionSettingsError`].

use std::error::Error;
use std::fmt::{Display, Formatter, Result as FmtResult};

use super::interface::ResolutionSettingsError;

impl Display for ResolutionSettingsError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> FmtResult {
        match self {
            Self::EmptyJsonInput => {
                write!(
                    formatter,
                    "resolution settings JSON input must not be empty"
                )
            }
            Self::JsonByteLengthExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                formatter,
                "resolution settings JSON input length {actual_bytes} exceeds maximum {max_bytes} bytes"
            ),
            Self::JsonSyntaxInvalid { line, column } => write!(
                formatter,
                "resolution settings JSON syntax invalid at line {line}, column {column}"
            ),
            Self::JsonDepthExceedsMaximum { max_depth } => write!(
                formatter,
                "resolution settings JSON nesting depth exceeds maximum {max_depth}"
            ),
            Self::JsonRootNotObject => {
                write!(formatter, "resolution settings JSON root must be an object")
            }
            Self::JsonFieldCountExceedsMaximum {
                actual_fields,
                max_fields,
            } => write!(
                formatter,
                "resolution settings JSON object field count {actual_fields} exceeds maximum {max_fields}"
            ),
            Self::UnknownField { unrecognized_field } => write!(
                formatter,
                "unrecognized resolution settings JSON field '{unrecognized_field}'"
            ),
            Self::UnsupportedSchemaVersion {
                actual_version,
                expected_version,
            } => write!(
                formatter,
                "unsupported resolution settings schema_version {actual_version}; expected {expected_version}"
            ),
            Self::FieldTypeMismatch {
                field,
                expected_kind,
            } => write!(
                formatter,
                "resolution settings field '{}' expected JSON kind '{}'",
                field.name(),
                expected_kind.name()
            ),
            Self::FieldValueOutOfRange { field } => write!(
                formatter,
                "resolution settings field '{}' value is out of range",
                field.name()
            ),
            Self::FieldStringLengthExceedsMaximum {
                field,
                actual_bytes,
                max_bytes,
            } => write!(
                formatter,
                "resolution settings field '{}' string length {actual_bytes} exceeds maximum {max_bytes} bytes",
                field.name()
            ),
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                formatter,
                "unrecognized identifier name '{unrecognized_name}' in resolution settings domain '{}'",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                formatter,
                "unrecognized wire code {wire_code} in resolution settings domain '{}'",
                domain.name()
            ),
            Self::DuplicateHealthProbeComponent { component } => write!(
                formatter,
                "duplicate required_health_probe_components entry '{}'",
                component.name()
            ),
            Self::FieldDisallowedInCacheOnlyMode { field } => write!(
                formatter,
                "resolution settings field '{}' is disallowed in cache_only mode",
                field.name()
            ),
            Self::CacheOnlyForbidsGrantOrPrefetchPolicy => write!(
                formatter,
                "cache_only operating mode forbids grant_batch and prefetch policies"
            ),
            Self::DefaultHedgedRequiresGrantAndPrefetchPolicy => write!(
                formatter,
                "default_hedged operating mode requires both grant_batch and prefetch policies"
            ),
            Self::OutagePackumentVersionLimitOutOfBounds {
                actual_limit,
                min_limit,
                max_limit,
            } => write!(
                formatter,
                "outage_packument_max_versions {actual_limit} outside {min_limit}..={max_limit}"
            ),
            Self::InvalidCaip2Namespace(inner) => {
                write!(
                    formatter,
                    "invalid caip2_namespace in resolution settings: {inner}"
                )
            }
            Self::DeclarationPolicy(inner) => {
                write!(
                    formatter,
                    "resolution settings declaration policy error: {inner}"
                )
            }
        }
    }
}

impl Error for ResolutionSettingsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidCaip2Namespace(inner) => Some(inner),
            Self::DeclarationPolicy(inner) => Some(inner),
            Self::EmptyJsonInput
            | Self::JsonByteLengthExceedsMaximum { .. }
            | Self::JsonSyntaxInvalid { .. }
            | Self::JsonDepthExceedsMaximum { .. }
            | Self::JsonRootNotObject
            | Self::JsonFieldCountExceedsMaximum { .. }
            | Self::UnknownField { .. }
            | Self::UnsupportedSchemaVersion { .. }
            | Self::FieldTypeMismatch { .. }
            | Self::FieldValueOutOfRange { .. }
            | Self::FieldStringLengthExceedsMaximum { .. }
            | Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::DuplicateHealthProbeComponent { .. }
            | Self::FieldDisallowedInCacheOnlyMode { .. }
            | Self::CacheOnlyForbidsGrantOrPrefetchPolicy
            | Self::DefaultHedgedRequiresGrantAndPrefetchPolicy
            | Self::OutagePackumentVersionLimitOutOfBounds { .. } => None,
        }
    }
}
