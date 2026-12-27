//! Secret-free [`std::fmt::Display`] and [`std::error::Error`] implementations for [`super::WindowsPlatformPathsSettingsError`].

use std::error::Error;
use std::fmt;

use super::interface::WindowsPlatformPathsSettingsError;

impl fmt::Display for WindowsPlatformPathsSettingsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownIdentifierName { domain } => {
                write!(
                    formatter,
                    "unrecognized identifier name in Windows platform-paths settings domain {}",
                    domain.name()
                )
            }
            Self::UnknownWireCode { domain, wire_code } => {
                write!(
                    formatter,
                    "unrecognized wire code {wire_code} in Windows platform-paths settings domain {}",
                    domain.name()
                )
            }
            Self::JsonDocumentBytesExceedLimit {
                actual_bytes,
                max_allowed,
            } => {
                write!(
                    formatter,
                    "Windows platform-paths settings JSON byte length {actual_bytes} exceeds limit {max_allowed}"
                )
            }
            Self::JsonDocumentDepthExceedsLimit { max_allowed } => {
                write!(
                    formatter,
                    "Windows platform-paths settings JSON nesting depth exceeds limit {max_allowed}"
                )
            }
            Self::JsonDocumentNodesExceedLimit { max_allowed } => {
                write!(
                    formatter,
                    "Windows platform-paths settings JSON node count exceeds limit {max_allowed}"
                )
            }
            Self::JsonObjectKeysExceedLimit {
                actual_keys,
                max_allowed,
            } => {
                write!(
                    formatter,
                    "Windows platform-paths settings JSON object key count {actual_keys} exceeds limit {max_allowed}"
                )
            }
            Self::JsonStringBytesExceedLimit {
                actual_bytes,
                max_allowed,
            } => {
                write!(
                    formatter,
                    "Windows platform-paths settings JSON string byte length {actual_bytes} exceeds limit {max_allowed}"
                )
            }
            Self::JsonArrayLengthExceedsLimit {
                actual_len,
                max_allowed,
            } => {
                write!(
                    formatter,
                    "Windows platform-paths settings JSON array length {actual_len} exceeds limit {max_allowed}"
                )
            }
            Self::InvalidJsonSyntax => {
                write!(
                    formatter,
                    "Windows platform-paths settings payload is not valid UTF-8 JSON"
                )
            }
            Self::RootDocumentMustBeObject => {
                write!(
                    formatter,
                    "Windows platform-paths settings root JSON document must be an object"
                )
            }
            Self::UnknownTopLevelKey => {
                write!(
                    formatter,
                    "Windows platform-paths settings document contains an unrecognized top-level key"
                )
            }
            Self::MissingSchemaVersion => {
                write!(
                    formatter,
                    "Windows platform-paths settings document omits required schema_version"
                )
            }
            Self::UnsupportedSchemaVersion {
                schema_version,
                supported_version,
            } => {
                write!(
                    formatter,
                    "Windows platform-paths settings schema_version {schema_version} is unsupported (expected {supported_version})"
                )
            }
            Self::InvalidFieldType { key } => {
                write!(
                    formatter,
                    "Windows platform-paths settings top-level field {} has an invalid JSON type",
                    key.name()
                )
            }
            Self::UnknownCallBoundsKey => {
                write!(
                    formatter,
                    "Windows platform-paths settings call_bounds object contains an unrecognized key"
                )
            }
            Self::InvalidCallBoundsFieldType { key } => {
                write!(
                    formatter,
                    "Windows platform-paths settings call_bounds field {} has an invalid JSON type",
                    key.name()
                )
            }
            Self::UnknownTransientFailureClassName => {
                write!(
                    formatter,
                    "Windows platform-paths settings retryable_transient_failures contains an unrecognized class name"
                )
            }
            Self::DuplicateTransientFailureClass { failure_class } => {
                write!(
                    formatter,
                    "Windows platform-paths settings retryable_transient_failures duplicates {}",
                    failure_class.name()
                )
            }
            Self::UnknownStoreRootKey => {
                write!(
                    formatter,
                    "Windows platform-paths settings store_root_overrides contains an unrecognized store-root key"
                )
            }
            Self::InvalidStoreRootOverrideValueType { store_root } => {
                write!(
                    formatter,
                    "Windows platform-paths settings store_root_overrides entry for {} must be a string",
                    store_root.name()
                )
            }
            Self::InvalidPathByteLimit(inner) => {
                write!(
                    formatter,
                    "Windows platform-paths settings max_path_bytes refused: {inner}"
                )
            }
            Self::InvalidCallBounds(inner) => {
                write!(
                    formatter,
                    "Windows platform-paths settings call_bounds refused: {inner}"
                )
            }
            Self::InvalidStoreRootOverridePath { store_root, reason } => {
                write!(
                    formatter,
                    "Windows platform-paths settings override path for {} refused: {}",
                    store_root.name(),
                    reason.name()
                )
            }
            Self::CoincidingStoreRootOverrides {
                first_root,
                second_root,
            } => {
                write!(
                    formatter,
                    "Windows platform-paths settings store-root overrides {} and {} coincide under ASCII case-folding",
                    first_root.name(),
                    second_root.name()
                )
            }
            Self::OverlappingStoreRootOverrides {
                ancestor_root,
                descendant_root,
            } => {
                write!(
                    formatter,
                    "Windows platform-paths settings store-root override {} is an ancestor of {} under ASCII case-folding",
                    ancestor_root.name(),
                    descendant_root.name()
                )
            }
        }
    }
}

impl Error for WindowsPlatformPathsSettingsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidPathByteLimit(inner) | Self::InvalidCallBounds(inner) => Some(inner),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::JsonDocumentBytesExceedLimit { .. }
            | Self::JsonDocumentDepthExceedsLimit { .. }
            | Self::JsonDocumentNodesExceedLimit { .. }
            | Self::JsonObjectKeysExceedLimit { .. }
            | Self::JsonStringBytesExceedLimit { .. }
            | Self::JsonArrayLengthExceedsLimit { .. }
            | Self::InvalidJsonSyntax
            | Self::RootDocumentMustBeObject
            | Self::UnknownTopLevelKey
            | Self::MissingSchemaVersion
            | Self::UnsupportedSchemaVersion { .. }
            | Self::InvalidFieldType { .. }
            | Self::UnknownCallBoundsKey
            | Self::InvalidCallBoundsFieldType { .. }
            | Self::UnknownTransientFailureClassName
            | Self::DuplicateTransientFailureClass { .. }
            | Self::UnknownStoreRootKey
            | Self::InvalidStoreRootOverrideValueType { .. }
            | Self::InvalidStoreRootOverridePath { .. }
            | Self::CoincidingStoreRootOverrides { .. }
            | Self::OverlappingStoreRootOverrides { .. } => None,
        }
    }
}
