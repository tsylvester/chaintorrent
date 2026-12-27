//! Validated Windows drive-letter store-root override path and [`super::WindowsPlatformPathsSettings`] constructors and accessors.

use std::collections::BTreeMap;

use platform_paths_port::declaration::{
    PlatformPathsCallBounds, StoreRootKind, StoreRootPathByteLimit,
    StoreRootPathByteLimitConstructorParams,
};

use super::interface::{
    ValidatedWindowsPlatformPathsSettingsNoOverridesParams,
    WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION, WindowsOverridePathRejectionReason,
    WindowsPlatformPathsSettings, WindowsPlatformPathsSettingsConstructorParams,
    WindowsPlatformPathsSettingsError, WindowsPlatformPathsSettingsReturn,
    WindowsStoreRootOverridePath, WindowsStoreRootOverridePathConstructorParams,
    WindowsStoreRootOverridePathReturn,
};

const WINDOWS_RESERVED_DOS_NAMES: [&str; 22] = [
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

fn is_windows_drive_letter_prefix(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    matches!(
        (bytes.first(), bytes.get(1), bytes.get(2)),
        (Some(drive), Some(b':'), Some(b'\\')) if drive.is_ascii_alphabetic()
    )
}

fn is_forbidden_windows_segment_char(ch: char) -> bool {
    matches!(ch, '<' | '>' | ':' | '"' | '|' | '?' | '*')
}

fn is_windows_reserved_dos_name(segment: &str) -> bool {
    let base_stem = segment.split('.').next().unwrap_or(segment);
    WINDOWS_RESERVED_DOS_NAMES
        .iter()
        .any(|reserved| base_stem.eq_ignore_ascii_case(reserved))
}

fn has_non_canonical_windows_segment(rest: &str) -> bool {
    if rest.ends_with('\\') || rest.contains('/') {
        return true;
    }
    for segment in rest.split('\\') {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || segment.chars().any(is_forbidden_windows_segment_char)
            || segment.ends_with(' ')
            || segment.ends_with('.')
            || is_windows_reserved_dos_name(segment)
        {
            return true;
        }
    }
    false
}

fn is_strict_windows_ancestor(ancestor: &str, descendant: &str) -> bool {
    let ancestor_bytes = ancestor.as_bytes();
    let descendant_bytes = descendant.as_bytes();
    descendant_bytes.len() > ancestor_bytes.len()
        && descendant_bytes
            .get(..ancestor_bytes.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(ancestor_bytes))
        && descendant_bytes.get(ancestor_bytes.len()) == Some(&b'\\')
}

impl WindowsStoreRootOverridePath {
    /// Validates and admits a canonical non-root Windows drive-letter absolute path within `params.path_byte_limit`.
    pub fn try_new(
        params: WindowsStoreRootOverridePathConstructorParams,
    ) -> WindowsStoreRootOverridePathReturn {
        let store_root = params.store_root;
        if params.raw_path.is_empty() {
            return Err(
                WindowsPlatformPathsSettingsError::InvalidStoreRootOverridePath {
                    store_root,
                    reason: WindowsOverridePathRejectionReason::EmptyPath,
                },
            );
        }
        if !is_windows_drive_letter_prefix(&params.raw_path) {
            return Err(
                WindowsPlatformPathsSettingsError::InvalidStoreRootOverridePath {
                    store_root,
                    reason: WindowsOverridePathRejectionReason::NotWindowsAbsolute,
                },
            );
        }
        if params.raw_path.as_bytes().contains(&0_u8) {
            return Err(
                WindowsPlatformPathsSettingsError::InvalidStoreRootOverridePath {
                    store_root,
                    reason: WindowsOverridePathRejectionReason::ContainsNulByte,
                },
            );
        }
        if params
            .raw_path
            .as_bytes()
            .iter()
            .any(|byte| *byte < 0x20_u8 || *byte == 0x7F_u8)
        {
            return Err(
                WindowsPlatformPathsSettingsError::InvalidStoreRootOverridePath {
                    store_root,
                    reason: WindowsOverridePathRejectionReason::ContainsControlCharacter,
                },
            );
        }
        if params.raw_path.len() == 3 {
            return Err(
                WindowsPlatformPathsSettingsError::InvalidStoreRootOverridePath {
                    store_root,
                    reason: WindowsOverridePathRejectionReason::RootDirectoryForbidden,
                },
            );
        }
        let rest = params.raw_path.get(3..).unwrap_or("");
        if has_non_canonical_windows_segment(rest) {
            return Err(
                WindowsPlatformPathsSettingsError::InvalidStoreRootOverridePath {
                    store_root,
                    reason: WindowsOverridePathRejectionReason::ContainsNonCanonicalSegment,
                },
            );
        }
        if params.raw_path.len() > usize::from(params.path_byte_limit.as_u16()) {
            return Err(
                WindowsPlatformPathsSettingsError::InvalidStoreRootOverridePath {
                    store_root,
                    reason: WindowsOverridePathRejectionReason::ExceedsPathByteLimit,
                },
            );
        }
        Ok(Self {
            canonical_windows_path: params.raw_path,
        })
    }

    /// Returns the validated canonical Windows drive-letter absolute path slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.canonical_windows_path.as_str()
    }

    /// Returns the UTF-8 byte length of the validated canonical Windows path.
    #[must_use]
    pub fn byte_len(&self) -> u16 {
        u16::try_from(self.canonical_windows_path.len()).unwrap_or(u16::MAX)
    }
}

impl WindowsPlatformPathsSettings {
    /// Constructs [`WindowsPlatformPathsSettings`] infallibly from already-validated path-byte ceiling and call bounds with zero overrides.
    #[must_use]
    pub fn from_validated_no_overrides(
        params: ValidatedWindowsPlatformPathsSettingsNoOverridesParams,
    ) -> Self {
        Self {
            schema_version: WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION,
            path_byte_limit: params.path_byte_limit,
            call_bounds: params.call_bounds,
            store_root_overrides: BTreeMap::new(),
        }
    }

    /// Validates and admits [`WindowsPlatformPathsSettings`] enforcing schema version, byte ceiling, call bounds, canonical override paths, and ASCII case-folded non-coincidence and non-overlap.
    pub fn try_new(
        params: WindowsPlatformPathsSettingsConstructorParams,
    ) -> WindowsPlatformPathsSettingsReturn {
        if params.schema_version != WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION {
            return Err(
                WindowsPlatformPathsSettingsError::UnsupportedSchemaVersion {
                    schema_version: params.schema_version,
                    supported_version: WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION,
                },
            );
        }
        let path_byte_limit =
            StoreRootPathByteLimit::try_new(StoreRootPathByteLimitConstructorParams {
                max_path_bytes: params.max_path_bytes,
            })
            .map_err(WindowsPlatformPathsSettingsError::InvalidPathByteLimit)?;
        let call_bounds = PlatformPathsCallBounds::try_new(params.call_bounds)
            .map_err(WindowsPlatformPathsSettingsError::InvalidCallBounds)?;

        let mut validated_overrides = BTreeMap::new();
        for (store_root, raw_path) in params.store_root_overrides {
            let validated = WindowsStoreRootOverridePath::try_new(
                WindowsStoreRootOverridePathConstructorParams {
                    store_root,
                    raw_path,
                    path_byte_limit,
                },
            )?;
            validated_overrides.insert(store_root, validated);
        }

        let entries: Vec<(StoreRootKind, &WindowsStoreRootOverridePath)> = validated_overrides
            .iter()
            .map(|(root, path)| (*root, path))
            .collect();

        for (idx, (first_root, first_path)) in entries.iter().enumerate() {
            if let Some(next_idx) = idx.checked_add(1) {
                for (second_root, second_path) in entries.get(next_idx..).unwrap_or(&[]) {
                    if first_path
                        .as_str()
                        .eq_ignore_ascii_case(second_path.as_str())
                    {
                        return Err(
                            WindowsPlatformPathsSettingsError::CoincidingStoreRootOverrides {
                                first_root: *first_root,
                                second_root: *second_root,
                            },
                        );
                    }
                }
            }
        }

        for (idx, (first_root, first_path)) in entries.iter().enumerate() {
            if let Some(next_idx) = idx.checked_add(1) {
                for (second_root, second_path) in entries.get(next_idx..).unwrap_or(&[]) {
                    if is_strict_windows_ancestor(first_path.as_str(), second_path.as_str()) {
                        return Err(
                            WindowsPlatformPathsSettingsError::OverlappingStoreRootOverrides {
                                ancestor_root: *first_root,
                                descendant_root: *second_root,
                            },
                        );
                    }
                    if is_strict_windows_ancestor(second_path.as_str(), first_path.as_str()) {
                        return Err(
                            WindowsPlatformPathsSettingsError::OverlappingStoreRootOverrides {
                                ancestor_root: *second_root,
                                descendant_root: *first_root,
                            },
                        );
                    }
                }
            }
        }

        Ok(Self {
            schema_version: params.schema_version,
            path_byte_limit,
            call_bounds,
            store_root_overrides: validated_overrides,
        })
    }

    /// Returns the admitted settings schema version.
    #[must_use]
    pub const fn schema_version(&self) -> u16 {
        self.schema_version
    }

    /// Returns the admitted [`StoreRootPathByteLimit`].
    #[must_use]
    pub const fn path_byte_limit(&self) -> StoreRootPathByteLimit {
        self.path_byte_limit
    }

    /// Returns the admitted path-byte ceiling as `u16`.
    #[must_use]
    pub const fn max_path_bytes(&self) -> u16 {
        self.path_byte_limit.as_u16()
    }

    /// Returns a reference to the admitted [`PlatformPathsCallBounds`].
    #[must_use]
    pub const fn call_bounds(&self) -> &PlatformPathsCallBounds {
        &self.call_bounds
    }

    /// Returns a reference to the admitted `ST-02` store-root override map.
    #[must_use]
    pub const fn store_root_overrides(
        &self,
    ) -> &BTreeMap<StoreRootKind, WindowsStoreRootOverridePath> {
        &self.store_root_overrides
    }

    /// Returns the admitted override path for `store_root`, if configured.
    #[must_use]
    pub fn override_for(&self, store_root: StoreRootKind) -> Option<&WindowsStoreRootOverridePath> {
        self.store_root_overrides.get(&store_root)
    }
}
