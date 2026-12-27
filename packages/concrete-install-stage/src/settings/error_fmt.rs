//! Redacted [`std::fmt::Display`] and [`std::error::Error`] implementations for [`InstallSettingsError`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use super::interface::InstallSettingsError;

impl Display for InstallSettingsError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyJsonDocument => write!(f, "install settings JSON document is empty"),
            Self::JsonByteLengthExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "install settings JSON document byte length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::InvalidUtf8 { valid_up_to } => write!(
                f,
                "install settings JSON document contains invalid UTF-8 at byte offset {valid_up_to}"
            ),
            Self::MalformedJson { message } => {
                write!(f, "install settings JSON document is malformed: {message}")
            }
            Self::JsonDepthExceedsMaximum { max_depth } => write!(
                f,
                "install settings JSON document exceeds maximum nesting depth {max_depth}"
            ),
            Self::ExpectedJsonObject => {
                write!(f, "install settings JSON root must be a JSON object")
            }
            Self::UnknownField { field_name } => {
                write!(f, "unrecognized install settings field '{field_name}'")
            }
            Self::InvalidFieldType {
                field,
                expected_type,
            } => write!(
                f,
                "install settings field '{}' must have type {expected_type}",
                field.name()
            ),
            Self::UnknownIdentifierValue {
                field,
                unrecognized_value,
            } => write!(
                f,
                "unrecognized identifier '{unrecognized_value}' for install settings field '{}'",
                field.name()
            ),
            Self::UnknownStoreRootKey { unrecognized_key } => write!(
                f,
                "unrecognized store root key '{unrecognized_key}' in store_root_scopes"
            ),
            Self::InvalidStoreRootScopeType { root } => write!(
                f,
                "store_root_scopes entry for '{}' must be a string",
                root.name()
            ),
            Self::UnsupportedSchemaVersion {
                expected_version,
                actual_version,
            } => write!(
                f,
                "unsupported install settings schema version {actual_version}; expected {expected_version}"
            ),
            Self::ActiveProbeTimeoutOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "active_probe_timeout_millis {actual_millis} is outside [{min_millis}, {max_millis}]"
            ),
            Self::CheckpointLeaseTtlOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "checkpoint_lease_ttl_millis {actual_millis} is outside [{min_millis}, {max_millis}]"
            ),
            Self::MaxInstallArtifactBytesOutOfBounds {
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "max_install_artifact_bytes {actual_bytes} is outside [{min_bytes}, {max_bytes}]"
            ),
            Self::CacheOnlyForbidsIdentityOnboarding {
                identity_onboarding,
            } => write!(
                f,
                "cache_only operating mode forbids identity onboarding mode '{}'",
                identity_onboarding.name()
            ),
            Self::FullNetworkedRequiresIdentityOnboarding => write!(
                f,
                "full_networked operating mode requires identity onboarding (create_new_identity or import_existing_identity)"
            ),
            Self::UserOnlyElevationForbidsServicePrincipalScope { target } => write!(
                f,
                "require_user_service_only policy forbids service_principal_scoped permission on '{target}'"
            ),
            Self::Declaration(error) => {
                write!(f, "install settings declaration validation failed: {error}")
            }
        }
    }
}

impl Error for InstallSettingsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(error) => Some(error),
            Self::EmptyJsonDocument
            | Self::JsonByteLengthExceedsMaximum { .. }
            | Self::InvalidUtf8 { .. }
            | Self::MalformedJson { .. }
            | Self::JsonDepthExceedsMaximum { .. }
            | Self::ExpectedJsonObject
            | Self::UnknownField { .. }
            | Self::InvalidFieldType { .. }
            | Self::UnknownIdentifierValue { .. }
            | Self::UnknownStoreRootKey { .. }
            | Self::InvalidStoreRootScopeType { .. }
            | Self::UnsupportedSchemaVersion { .. }
            | Self::ActiveProbeTimeoutOutOfBounds { .. }
            | Self::CheckpointLeaseTtlOutOfBounds { .. }
            | Self::MaxInstallArtifactBytesOutOfBounds { .. }
            | Self::CacheOnlyForbidsIdentityOnboarding { .. }
            | Self::FullNetworkedRequiresIdentityOnboarding
            | Self::UserOnlyElevationForbidsServicePrincipalScope { .. } => None,
        }
    }
}
