//! Validated value-type constructors, accessors, pre-admission JSON structural guards, and pre-fold settings admission entrypoints for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use platform_paths_port::declaration::{
    PlatformPathsCallBounds, PlatformPathsCallBoundsConstructorParams,
    PlatformPathsTransientFailureClass, StoreRootKind, StoreRootPathByteLimit,
    StoreRootPathByteLimitConstructorParams,
};
use serde_json::{Map, Value};

use super::interface::{
    AdmitLinuxPlatformPathsSettingsBytesDeps, AdmitLinuxPlatformPathsSettingsBytesParams,
    AdmitLinuxPlatformPathsSettingsDeps, AdmitLinuxPlatformPathsSettingsParams,
    DEFAULT_LINUX_DISCOVERY_DEADLINE_MILLIS, DEFAULT_LINUX_MAX_PATH_BYTES,
    DEFAULT_LINUX_MAX_RETRY_ATTEMPTS, DEFAULT_LINUX_RETRY_BASE_BACKOFF_MILLIS,
    LINUX_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION, LinuxCallBoundsKey,
    LinuxOverridePathRejectionReason, LinuxPlatformPathsSettings,
    LinuxPlatformPathsSettingsConstructorParams, LinuxPlatformPathsSettingsError,
    LinuxPlatformPathsSettingsReturn, LinuxSettingsTopLevelKey, LinuxStoreRootOverridePath,
    LinuxStoreRootOverridePathConstructorParams, LinuxStoreRootOverridePathReturn,
    MAX_SETTINGS_JSON_ARRAY_LEN, MAX_SETTINGS_JSON_BYTES, MAX_SETTINGS_JSON_DEPTH,
    MAX_SETTINGS_JSON_KEYS_PER_OBJECT, MAX_SETTINGS_JSON_NODES, MAX_SETTINGS_JSON_STRING_BYTES,
    ValidatedLinuxPlatformPathsSettingsNoOverridesParams,
};

impl LinuxStoreRootOverridePath {
    /// Admits a canonical non-root Linux POSIX absolute override path bounded within `params.path_byte_limit`.
    pub fn try_new(
        params: LinuxStoreRootOverridePathConstructorParams,
    ) -> LinuxStoreRootOverridePathReturn {
        let store_root = params.store_root;
        if params.raw_path.is_empty() {
            return Err(
                LinuxPlatformPathsSettingsError::InvalidStoreRootOverridePath {
                    store_root,
                    reason: LinuxOverridePathRejectionReason::EmptyPath,
                },
            );
        }
        if !params.raw_path.starts_with('/') {
            return Err(
                LinuxPlatformPathsSettingsError::InvalidStoreRootOverridePath {
                    store_root,
                    reason: LinuxOverridePathRejectionReason::NotPosixAbsolute,
                },
            );
        }
        if params.raw_path.as_bytes().contains(&0_u8) {
            return Err(
                LinuxPlatformPathsSettingsError::InvalidStoreRootOverridePath {
                    store_root,
                    reason: LinuxOverridePathRejectionReason::ContainsNulByte,
                },
            );
        }
        if params
            .raw_path
            .bytes()
            .any(|byte| byte < 0x20_u8 || byte == 0x7F_u8)
        {
            return Err(
                LinuxPlatformPathsSettingsError::InvalidStoreRootOverridePath {
                    store_root,
                    reason: LinuxOverridePathRejectionReason::ContainsControlCharacter,
                },
            );
        }
        if params.raw_path == "/" {
            return Err(
                LinuxPlatformPathsSettingsError::InvalidStoreRootOverridePath {
                    store_root,
                    reason: LinuxOverridePathRejectionReason::RootDirectoryForbidden,
                },
            );
        }
        if params.raw_path.ends_with('/') || has_non_canonical_posix_segment(&params.raw_path) {
            return Err(
                LinuxPlatformPathsSettingsError::InvalidStoreRootOverridePath {
                    store_root,
                    reason: LinuxOverridePathRejectionReason::ContainsNonCanonicalSegment,
                },
            );
        }
        if params.raw_path.len() > usize::from(params.path_byte_limit.as_u16()) {
            return Err(
                LinuxPlatformPathsSettingsError::InvalidStoreRootOverridePath {
                    store_root,
                    reason: LinuxOverridePathRejectionReason::ExceedsPathByteLimit,
                },
            );
        }
        Ok(Self {
            canonical_posix_path: params.raw_path,
        })
    }

    /// Returns the admitted canonical non-root POSIX absolute path slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.canonical_posix_path.as_str()
    }

    /// Returns the UTF-8 byte length of the admitted canonical POSIX path.
    #[must_use]
    pub fn byte_len(&self) -> u16 {
        u16::try_from(self.canonical_posix_path.len()).unwrap_or(u16::MAX)
    }
}

fn has_non_canonical_posix_segment(path: &str) -> bool {
    let remainder = path.strip_prefix('/').unwrap_or("");
    remainder
        .split('/')
        .any(|segment| segment.is_empty() || segment == "." || segment == "..")
}

fn is_strict_posix_ancestor(ancestor: &str, descendant: &str) -> bool {
    descendant
        .strip_prefix(ancestor)
        .is_some_and(|rest| rest.starts_with('/'))
}

impl LinuxPlatformPathsSettings {
    /// Constructs [`LinuxPlatformPathsSettings`] directly from already-validated bounds with zero store-root overrides and zero runtime checks.
    #[must_use]
    pub fn from_validated_no_overrides(
        params: ValidatedLinuxPlatformPathsSettingsNoOverridesParams,
    ) -> Self {
        Self {
            schema_version: LINUX_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION,
            path_byte_limit: params.path_byte_limit,
            call_bounds: params.call_bounds,
            store_root_overrides: BTreeMap::new(),
        }
    }

    /// Admits [`LinuxPlatformPathsSettings`] at typed boundaries, enforcing schema version, path-byte ceiling, call bounds, canonical POSIX override paths, and pairwise non-coincidence and non-overlap.
    pub fn try_new(
        params: LinuxPlatformPathsSettingsConstructorParams,
    ) -> LinuxPlatformPathsSettingsReturn {
        if params.schema_version != LINUX_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION {
            return Err(LinuxPlatformPathsSettingsError::UnsupportedSchemaVersion {
                schema_version: params.schema_version,
                supported_version: LINUX_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION,
            });
        }
        let path_byte_limit =
            StoreRootPathByteLimit::try_new(StoreRootPathByteLimitConstructorParams {
                max_path_bytes: params.max_path_bytes,
            })
            .map_err(LinuxPlatformPathsSettingsError::InvalidPathByteLimit)?;
        let call_bounds = PlatformPathsCallBounds::try_new(params.call_bounds)
            .map_err(LinuxPlatformPathsSettingsError::InvalidCallBounds)?;

        let mut admitted_overrides = BTreeMap::new();
        for (store_root, raw_path) in params.store_root_overrides {
            let validated_path =
                LinuxStoreRootOverridePath::try_new(LinuxStoreRootOverridePathConstructorParams {
                    store_root,
                    raw_path,
                    path_byte_limit,
                })?;
            let _ = admitted_overrides.insert(store_root, validated_path);
        }

        enforce_pairwise_non_coincidence_and_non_overlap(&admitted_overrides)?;

        Ok(Self {
            schema_version: params.schema_version,
            path_byte_limit,
            call_bounds,
            store_root_overrides: admitted_overrides,
        })
    }

    /// Returns the admitted configuration schema version.
    #[must_use]
    pub fn schema_version(&self) -> u16 {
        self.schema_version
    }

    /// Returns the admitted store-root path-byte ceiling wrapper.
    #[must_use]
    pub fn path_byte_limit(&self) -> StoreRootPathByteLimit {
        self.path_byte_limit
    }

    /// Returns the admitted store-root path-byte ceiling in bytes.
    #[must_use]
    pub fn max_path_bytes(&self) -> u16 {
        self.path_byte_limit.as_u16()
    }

    /// Returns the admitted operational adapter call bounds.
    #[must_use]
    pub fn call_bounds(&self) -> &PlatformPathsCallBounds {
        &self.call_bounds
    }

    /// Returns the admitted map of `ST-02` store-root override paths.
    #[must_use]
    pub fn store_root_overrides(&self) -> &BTreeMap<StoreRootKind, LinuxStoreRootOverridePath> {
        &self.store_root_overrides
    }

    /// Returns the admitted override path for `store_root`, if configured.
    #[must_use]
    pub fn override_for(&self, store_root: StoreRootKind) -> Option<&LinuxStoreRootOverridePath> {
        self.store_root_overrides.get(&store_root)
    }
}

fn enforce_pairwise_non_coincidence_and_non_overlap(
    overrides: &BTreeMap<StoreRootKind, LinuxStoreRootOverridePath>,
) -> Result<(), LinuxPlatformPathsSettingsError> {
    let entries: Vec<(StoreRootKind, &str)> = overrides
        .iter()
        .map(|(&root, path)| (root, path.as_str()))
        .collect();

    for (first_idx, &(first_root, first_path)) in entries.iter().enumerate() {
        let next_start = first_idx.checked_add(1).unwrap_or(entries.len());
        if let Some(remaining) = entries.get(next_start..) {
            for &(second_root, second_path) in remaining {
                if first_path == second_path {
                    return Err(
                        LinuxPlatformPathsSettingsError::CoincidingStoreRootOverrides {
                            first_root,
                            second_root,
                        },
                    );
                }
            }
        }
    }

    for (first_idx, &(first_root, first_path)) in entries.iter().enumerate() {
        let next_start = first_idx.checked_add(1).unwrap_or(entries.len());
        if let Some(remaining) = entries.get(next_start..) {
            for &(second_root, second_path) in remaining {
                if is_strict_posix_ancestor(first_path, second_path) {
                    return Err(
                        LinuxPlatformPathsSettingsError::OverlappingStoreRootOverrides {
                            ancestor_root: first_root,
                            descendant_root: second_root,
                        },
                    );
                }
                if is_strict_posix_ancestor(second_path, first_path) {
                    return Err(
                        LinuxPlatformPathsSettingsError::OverlappingStoreRootOverrides {
                            ancestor_root: second_root,
                            descendant_root: first_root,
                        },
                    );
                }
            }
        }
    }

    Ok(())
}

fn enforce_json_structural_ceilings(
    value: &Value,
    depth: usize,
    node_count: &mut usize,
) -> Result<(), LinuxPlatformPathsSettingsError> {
    if depth > MAX_SETTINGS_JSON_DEPTH {
        return Err(
            LinuxPlatformPathsSettingsError::JsonDocumentDepthExceedsLimit {
                max_allowed: MAX_SETTINGS_JSON_DEPTH,
            },
        );
    }
    let updated_nodes = node_count.checked_add(1).ok_or(
        LinuxPlatformPathsSettingsError::JsonDocumentNodesExceedLimit {
            max_allowed: MAX_SETTINGS_JSON_NODES,
        },
    )?;
    if updated_nodes > MAX_SETTINGS_JSON_NODES {
        return Err(
            LinuxPlatformPathsSettingsError::JsonDocumentNodesExceedLimit {
                max_allowed: MAX_SETTINGS_JSON_NODES,
            },
        );
    }
    *node_count = updated_nodes;

    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
        Value::String(text) => {
            if text.len() > MAX_SETTINGS_JSON_STRING_BYTES {
                return Err(
                    LinuxPlatformPathsSettingsError::JsonStringBytesExceedLimit {
                        actual_bytes: text.len(),
                        max_allowed: MAX_SETTINGS_JSON_STRING_BYTES,
                    },
                );
            }
            Ok(())
        }
        Value::Array(items) => {
            if items.len() > MAX_SETTINGS_JSON_ARRAY_LEN {
                return Err(
                    LinuxPlatformPathsSettingsError::JsonArrayLengthExceedsLimit {
                        actual_len: items.len(),
                        max_allowed: MAX_SETTINGS_JSON_ARRAY_LEN,
                    },
                );
            }
            let child_depth = depth.checked_add(1).ok_or(
                LinuxPlatformPathsSettingsError::JsonDocumentDepthExceedsLimit {
                    max_allowed: MAX_SETTINGS_JSON_DEPTH,
                },
            )?;
            for item in items {
                enforce_json_structural_ceilings(item, child_depth, node_count)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            if map.len() > MAX_SETTINGS_JSON_KEYS_PER_OBJECT {
                return Err(LinuxPlatformPathsSettingsError::JsonObjectKeysExceedLimit {
                    actual_keys: map.len(),
                    max_allowed: MAX_SETTINGS_JSON_KEYS_PER_OBJECT,
                });
            }
            let child_depth = depth.checked_add(1).ok_or(
                LinuxPlatformPathsSettingsError::JsonDocumentDepthExceedsLimit {
                    max_allowed: MAX_SETTINGS_JSON_DEPTH,
                },
            )?;
            for (key, child) in map {
                if key.len() > MAX_SETTINGS_JSON_STRING_BYTES {
                    return Err(
                        LinuxPlatformPathsSettingsError::JsonStringBytesExceedLimit {
                            actual_bytes: key.len(),
                            max_allowed: MAX_SETTINGS_JSON_STRING_BYTES,
                        },
                    );
                }
                enforce_json_structural_ceilings(child, child_depth, node_count)?;
            }
            Ok(())
        }
    }
}

fn decode_top_level_u16(
    value: &Value,
    key: LinuxSettingsTopLevelKey,
) -> Result<u16, LinuxPlatformPathsSettingsError> {
    value
        .as_u64()
        .and_then(|raw| u16::try_from(raw).ok())
        .ok_or(LinuxPlatformPathsSettingsError::InvalidFieldType { key })
}

fn decode_call_bounds(
    root_map: &Map<String, Value>,
) -> Result<PlatformPathsCallBoundsConstructorParams, LinuxPlatformPathsSettingsError> {
    let Some(raw_call_bounds) = root_map.get(LinuxSettingsTopLevelKey::CallBounds.name()) else {
        return Ok(PlatformPathsCallBoundsConstructorParams {
            deadline_millis: DEFAULT_LINUX_DISCOVERY_DEADLINE_MILLIS,
            max_retry_attempts: DEFAULT_LINUX_MAX_RETRY_ATTEMPTS,
            retry_base_backoff_millis: DEFAULT_LINUX_RETRY_BASE_BACKOFF_MILLIS,
            retryable_transient_failures: PlatformPathsTransientFailureClass::ALL
                .into_iter()
                .collect(),
        });
    };
    let Value::Object(cb_map) = raw_call_bounds else {
        return Err(LinuxPlatformPathsSettingsError::InvalidFieldType {
            key: LinuxSettingsTopLevelKey::CallBounds,
        });
    };

    for key in cb_map.keys() {
        let _ = LinuxCallBoundsKey::try_from_name(key)
            .map_err(|_| LinuxPlatformPathsSettingsError::UnknownCallBoundsKey)?;
    }

    let deadline_millis = match cb_map.get(LinuxCallBoundsKey::DeadlineMillis.name()) {
        Some(value) => value.as_u64().ok_or(
            LinuxPlatformPathsSettingsError::InvalidCallBoundsFieldType {
                key: LinuxCallBoundsKey::DeadlineMillis,
            },
        )?,
        None => DEFAULT_LINUX_DISCOVERY_DEADLINE_MILLIS,
    };

    let max_retry_attempts = match cb_map.get(LinuxCallBoundsKey::MaxRetryAttempts.name()) {
        Some(value) => value
            .as_u64()
            .and_then(|raw| u8::try_from(raw).ok())
            .ok_or(
                LinuxPlatformPathsSettingsError::InvalidCallBoundsFieldType {
                    key: LinuxCallBoundsKey::MaxRetryAttempts,
                },
            )?,
        None => DEFAULT_LINUX_MAX_RETRY_ATTEMPTS,
    };

    let retry_base_backoff_millis =
        match cb_map.get(LinuxCallBoundsKey::RetryBaseBackoffMillis.name()) {
            Some(value) => value.as_u64().ok_or(
                LinuxPlatformPathsSettingsError::InvalidCallBoundsFieldType {
                    key: LinuxCallBoundsKey::RetryBaseBackoffMillis,
                },
            )?,
            None => {
                if max_retry_attempts == 0 {
                    0
                } else {
                    DEFAULT_LINUX_RETRY_BASE_BACKOFF_MILLIS
                }
            }
        };

    let retryable_transient_failures =
        match cb_map.get(LinuxCallBoundsKey::RetryableTransientFailures.name()) {
            Some(value) => {
                let Value::Array(items) = value else {
                    return Err(
                        LinuxPlatformPathsSettingsError::InvalidCallBoundsFieldType {
                            key: LinuxCallBoundsKey::RetryableTransientFailures,
                        },
                    );
                };
                let mut set = BTreeSet::new();
                for item in items {
                    let Value::String(text) = item else {
                        return Err(
                            LinuxPlatformPathsSettingsError::InvalidCallBoundsFieldType {
                                key: LinuxCallBoundsKey::RetryableTransientFailures,
                            },
                        );
                    };
                    let failure_class = PlatformPathsTransientFailureClass::try_from_name(text)
                        .map_err(|_| {
                            LinuxPlatformPathsSettingsError::UnknownTransientFailureClassName
                        })?;
                    if !set.insert(failure_class) {
                        return Err(
                            LinuxPlatformPathsSettingsError::DuplicateTransientFailureClass {
                                failure_class,
                            },
                        );
                    }
                }
                set
            }
            None => {
                if max_retry_attempts == 0 {
                    BTreeSet::new()
                } else {
                    PlatformPathsTransientFailureClass::ALL
                        .into_iter()
                        .collect()
                }
            }
        };

    Ok(PlatformPathsCallBoundsConstructorParams {
        deadline_millis,
        max_retry_attempts,
        retry_base_backoff_millis,
        retryable_transient_failures,
    })
}

fn decode_store_root_overrides(
    root_map: &Map<String, Value>,
) -> Result<BTreeMap<StoreRootKind, String>, LinuxPlatformPathsSettingsError> {
    let Some(raw_overrides) = root_map.get(LinuxSettingsTopLevelKey::StoreRootOverrides.name())
    else {
        return Ok(BTreeMap::new());
    };
    let Value::Object(overrides_map) = raw_overrides else {
        return Err(LinuxPlatformPathsSettingsError::InvalidFieldType {
            key: LinuxSettingsTopLevelKey::StoreRootOverrides,
        });
    };

    for key in overrides_map.keys() {
        let _ = StoreRootKind::try_from_name(key)
            .map_err(|_| LinuxPlatformPathsSettingsError::UnknownStoreRootKey)?;
    }

    let mut overrides = BTreeMap::new();
    for (key, value) in overrides_map {
        let store_root = StoreRootKind::try_from_name(key)
            .map_err(|_| LinuxPlatformPathsSettingsError::UnknownStoreRootKey)?;
        let Value::String(path_text) = value else {
            return Err(
                LinuxPlatformPathsSettingsError::InvalidStoreRootOverrideValueType { store_root },
            );
        };
        let _ = overrides.insert(store_root, path_text.clone());
    }
    Ok(overrides)
}

/// Pre-fold JSON-value settings admission enforcing pre-decode structural ceilings, schema version admission, closed-key narrowing, Linux defaults, and [`LinuxPlatformPathsSettings::try_new`] invariants (`XA-01`, `SI-03`, `SI-05`, `ST-02`).
pub fn admit_linux_platform_paths_settings(
    deps: &AdmitLinuxPlatformPathsSettingsDeps,
    params: AdmitLinuxPlatformPathsSettingsParams,
    payload: Value,
) -> LinuxPlatformPathsSettingsReturn {
    let AdmitLinuxPlatformPathsSettingsDeps {} = deps;
    let AdmitLinuxPlatformPathsSettingsParams {} = params;

    let mut node_count: usize = 0;
    enforce_json_structural_ceilings(&payload, 1, &mut node_count)?;

    let Value::Object(root_map) = payload else {
        return Err(LinuxPlatformPathsSettingsError::RootDocumentMustBeObject);
    };

    for key in root_map.keys() {
        let _ = LinuxSettingsTopLevelKey::try_from_name(key)
            .map_err(|_| LinuxPlatformPathsSettingsError::UnknownTopLevelKey)?;
    }

    let raw_schema_version = root_map
        .get(LinuxSettingsTopLevelKey::SchemaVersion.name())
        .ok_or(LinuxPlatformPathsSettingsError::MissingSchemaVersion)?;
    let schema_version =
        decode_top_level_u16(raw_schema_version, LinuxSettingsTopLevelKey::SchemaVersion)?;
    if schema_version != LINUX_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION {
        return Err(LinuxPlatformPathsSettingsError::UnsupportedSchemaVersion {
            schema_version,
            supported_version: LINUX_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION,
        });
    }

    let max_path_bytes = match root_map.get(LinuxSettingsTopLevelKey::MaxPathBytes.name()) {
        Some(value) => decode_top_level_u16(value, LinuxSettingsTopLevelKey::MaxPathBytes)?,
        None => DEFAULT_LINUX_MAX_PATH_BYTES,
    };

    let call_bounds = decode_call_bounds(&root_map)?;
    let store_root_overrides = decode_store_root_overrides(&root_map)?;

    LinuxPlatformPathsSettings::try_new(LinuxPlatformPathsSettingsConstructorParams {
        schema_version,
        max_path_bytes,
        call_bounds,
        store_root_overrides,
    })
}

/// Pre-fold raw-byte settings admission enforcing [`MAX_SETTINGS_JSON_BYTES`] prior to `serde_json::from_slice`, refusing invalid UTF-8 or JSON syntax, and delegating to [`admit_linux_platform_paths_settings`] (`XA-01`).
pub fn admit_linux_platform_paths_settings_bytes(
    deps: &AdmitLinuxPlatformPathsSettingsBytesDeps,
    params: AdmitLinuxPlatformPathsSettingsBytesParams,
    payload: &[u8],
) -> LinuxPlatformPathsSettingsReturn {
    let AdmitLinuxPlatformPathsSettingsBytesDeps {} = deps;
    let AdmitLinuxPlatformPathsSettingsBytesParams {} = params;

    if payload.len() > MAX_SETTINGS_JSON_BYTES {
        return Err(
            LinuxPlatformPathsSettingsError::JsonDocumentBytesExceedLimit {
                actual_bytes: payload.len(),
                max_allowed: MAX_SETTINGS_JSON_BYTES,
            },
        );
    }
    let document: Value = serde_json::from_slice(payload)
        .map_err(|_| LinuxPlatformPathsSettingsError::InvalidJsonSyntax)?;
    admit_linux_platform_paths_settings(
        &AdmitLinuxPlatformPathsSettingsDeps {},
        AdmitLinuxPlatformPathsSettingsParams {},
        document,
    )
}
