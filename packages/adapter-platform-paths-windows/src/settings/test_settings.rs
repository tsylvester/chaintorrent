//! Unit tests covering [`super::WindowsStoreRootOverridePath`] and [`super::WindowsPlatformPathsSettings`] constructors and invariants.

use std::collections::BTreeMap;

use platform_paths_port::declaration::{
    MAX_DISCOVERY_DEADLINE_MILLIS, MAX_STORE_ROOT_PATH_BYTES, MIN_DISCOVERY_DEADLINE_MILLIS,
    MIN_STORE_ROOT_PATH_BYTES, PlatformPathsCallBoundsConstructorParamsOverrides,
    PlatformPathsDeclarationError, StoreRootKind, StoreRootPathByteLimitConstructorParamsOverrides,
    build_platform_paths_call_bounds_constructor_params, build_store_root_path_byte_limit,
};

use super::{
    DEFAULT_WINDOWS_MAX_PATH_BYTES,
    ValidatedWindowsPlatformPathsSettingsNoOverridesParamsOverrides,
    WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION, WindowsOverridePathRejectionReason,
    WindowsPlatformPathsSettings, WindowsPlatformPathsSettingsConstructorParamsOverrides,
    WindowsPlatformPathsSettingsError, WindowsStoreRootOverridePath,
    WindowsStoreRootOverridePathConstructorParamsOverrides,
    build_validated_windows_platform_paths_settings_no_overrides_params,
    build_windows_platform_paths_settings_constructor_params,
    build_windows_store_root_override_path_constructor_params,
};

/// Covers: XA-01, SI-03, SI-05, ST-02, BRANCH-OVERRIDE-PATH-EMPTY, BRANCH-OVERRIDE-PATH-NOT-WINDOWS-ABSOLUTE, BRANCH-OVERRIDE-PATH-NUL-BYTE, BRANCH-OVERRIDE-PATH-CONTROL-CHAR, BRANCH-OVERRIDE-PATH-ROOT-DIR-FORBIDDEN
/// Contract: WindowsStoreRootOverridePath::try_new refuses empty, non-Windows-absolute, NUL-bearing, control-character-bearing, and bare drive-root paths with exact rejection reasons.
/// Arrange: table of malformed candidate paths paired with their expected WindowsOverridePathRejectionReason.
/// Act: invoke WindowsStoreRootOverridePath::try_new for each case.
/// Assert: every call returns Err(InvalidStoreRootOverridePath { store_root, reason }) matching the expected reason.
#[test]
fn override_path_refuses_empty_non_windows_nul_control_and_bare_root_paths() {
    // Arrange
    let cases = [
        ("", WindowsOverridePathRejectionReason::EmptyPath),
        (
            "/var/lib/chaintorrent",
            WindowsOverridePathRejectionReason::NotWindowsAbsolute,
        ),
        (
            r"relative\dir",
            WindowsOverridePathRejectionReason::NotWindowsAbsolute,
        ),
        (
            r"C:relative",
            WindowsOverridePathRejectionReason::NotWindowsAbsolute,
        ),
        (
            r"C:/forward/slash",
            WindowsOverridePathRejectionReason::NotWindowsAbsolute,
        ),
        (
            r"\\server\share\dir",
            WindowsOverridePathRejectionReason::NotWindowsAbsolute,
        ),
        (
            r"\\?\C:\ChainTorrent\Data",
            WindowsOverridePathRejectionReason::NotWindowsAbsolute,
        ),
        (
            r"\\.\pipe\chaintorrent",
            WindowsOverridePathRejectionReason::NotWindowsAbsolute,
        ),
        (
            r"1:\NumericDrive",
            WindowsOverridePathRejectionReason::NotWindowsAbsolute,
        ),
        (
            "C:\\ChainTorrent\\bad\0dir",
            WindowsOverridePathRejectionReason::ContainsNulByte,
        ),
        (
            "C:\\ChainTorrent\\bad\ndir",
            WindowsOverridePathRejectionReason::ContainsControlCharacter,
        ),
        (
            "C:\\ChainTorrent\\bad\x7Fdir",
            WindowsOverridePathRejectionReason::ContainsControlCharacter,
        ),
        (
            r"C:\",
            WindowsOverridePathRejectionReason::RootDirectoryForbidden,
        ),
        (
            r"d:\",
            WindowsOverridePathRejectionReason::RootDirectoryForbidden,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(raw_path, expected_reason)| {
            let params = build_windows_store_root_override_path_constructor_params(
                WindowsStoreRootOverridePathConstructorParamsOverrides {
                    store_root: Some(StoreRootKind::PlaintextCas),
                    raw_path: Some(String::from(raw_path)),
                    ..Default::default()
                },
            );
            (
                WindowsStoreRootOverridePath::try_new(params),
                expected_reason,
            )
        })
        .collect();

    // Assert
    for (result, expected_reason) in results {
        assert_eq!(
            result,
            Err(
                WindowsPlatformPathsSettingsError::InvalidStoreRootOverridePath {
                    store_root: StoreRootKind::PlaintextCas,
                    reason: expected_reason,
                }
            )
        );
    }
} // override_path_refuses_empty_non_windows_nul_control_and_bare_root_paths

/// Covers: XA-01, SI-03, SI-05, ST-02, BRANCH-OVERRIDE-PATH-NON-CANONICAL-SEGMENT, BRANCH-OVERRIDE-PATH-EXCEEDS-BYTE-LIMIT, BRANCH-OVERRIDE-PATH-VALID
/// Contract: WindowsStoreRootOverridePath::try_new refuses non-canonical/forbidden/DOS-reserved segments and over-limit paths, and admits canonical Windows paths within limit.
/// Arrange: table of non-canonical segment paths, an over-limit path under a 16-byte limit, and a valid 16-byte boundary path.
/// Act: invoke WindowsStoreRootOverridePath::try_new on each case.
/// Assert: non-canonical cases return ContainsNonCanonicalSegment, over-limit returns ExceedsPathByteLimit, and the valid path returns Ok with exact as_str() and byte_len().
#[test]
fn override_path_enforces_canonical_segments_and_byte_limit() {
    // Arrange
    let non_canonical = [
        r"C:\ChainTorrent\Trailing\",
        r"C:\ChainTorrent/Mixed",
        r"C:\ChainTorrent\\Empty",
        r"C:\ChainTorrent\.\Current",
        r"C:\ChainTorrent\..\Parent",
        r"C:\ChainTorrent\Bad<Char",
        r"C:\ChainTorrent\Bad>Char",
        r"C:\ChainTorrent\Bad:Char",
        r#"C:\ChainTorrent\Bad"Char"#,
        r"C:\ChainTorrent\Bad|Char",
        r"C:\ChainTorrent\Bad?Char",
        r"C:\ChainTorrent\Bad*Char",
        r"C:\ChainTorrent\SpaceEnd ",
        r"C:\ChainTorrent\DotEnd.",
        r"C:\ChainTorrent\CON",
        r"C:\ChainTorrent\prn.txt",
        r"C:\ChainTorrent\Aux.dat",
        r"C:\ChainTorrent\nul",
        r"C:\ChainTorrent\COM1",
        r"C:\ChainTorrent\com9.log",
        r"C:\ChainTorrent\LPT1",
        r"C:\ChainTorrent\lpt9.cfg",
    ];
    let tight_limit =
        build_store_root_path_byte_limit(StoreRootPathByteLimitConstructorParamsOverrides {
            max_path_bytes: Some(16),
        });

    let too_long = build_windows_store_root_override_path_constructor_params(
        WindowsStoreRootOverridePathConstructorParamsOverrides {
            store_root: Some(StoreRootKind::Temporary),
            raw_path: Some(String::from(r"C:\ChainTorrent\X")),
            path_byte_limit: Some(tight_limit),
        },
    );
    let exact_fit = build_windows_store_root_override_path_constructor_params(
        WindowsStoreRootOverridePathConstructorParamsOverrides {
            store_root: Some(StoreRootKind::Config),
            raw_path: Some(String::from(r"C:\ChainTorrent1")),
            path_byte_limit: Some(tight_limit),
        },
    );

    // Act
    let non_canonical_results: Vec<_> = non_canonical
        .into_iter()
        .map(|bad| {
            let params = build_windows_store_root_override_path_constructor_params(
                WindowsStoreRootOverridePathConstructorParamsOverrides {
                    store_root: Some(StoreRootKind::JobStore),
                    raw_path: Some(String::from(bad)),
                    ..Default::default()
                },
            );
            WindowsStoreRootOverridePath::try_new(params)
        })
        .collect();
    let too_long_res = WindowsStoreRootOverridePath::try_new(too_long);
    let admitted = WindowsStoreRootOverridePath::try_new(exact_fit);

    // Assert
    for res in non_canonical_results {
        assert_eq!(
            res,
            Err(
                WindowsPlatformPathsSettingsError::InvalidStoreRootOverridePath {
                    store_root: StoreRootKind::JobStore,
                    reason: WindowsOverridePathRejectionReason::ContainsNonCanonicalSegment,
                }
            )
        );
    }
    assert_eq!(
        too_long_res,
        Err(
            WindowsPlatformPathsSettingsError::InvalidStoreRootOverridePath {
                store_root: StoreRootKind::Temporary,
                reason: WindowsOverridePathRejectionReason::ExceedsPathByteLimit,
            }
        )
    );
    assert_eq!(
        admitted.as_ref().map(WindowsStoreRootOverridePath::as_str),
        Ok(r"C:\ChainTorrent1")
    );
    assert_eq!(
        admitted
            .as_ref()
            .map(WindowsStoreRootOverridePath::byte_len),
        Ok(16_u16)
    );
} // override_path_enforces_canonical_segments_and_byte_limit

/// Covers: XA-01, SI-03, SI-05, ST-02, BRANCH-SETTINGS-FROM-VALIDATED-NO-OVERRIDES, BRANCH-SETTINGS-TRY-NEW-VALID
/// Contract: from_validated_no_overrides constructs default-version settings with zero overrides infallibly, and try_new admits valid non-overlapping overrides exposing all accessors.
/// Arrange: ValidatedWindowsPlatformPathsSettingsNoOverridesParams and WindowsPlatformPathsSettingsConstructorParams with distinct sibling Windows paths (including prefix-similar non-overlapping names like C:\Data\Cas and C:\Data\Cas2).
/// Act: construct both settings values and query all accessors.
/// Assert: both return expected schema_version, path_byte_limit, max_path_bytes, call_bounds, store_root_overrides, and override_for results.
#[test]
fn settings_from_validated_and_try_new_admit_valid_configurations() {
    // Arrange
    let no_override_params = build_validated_windows_platform_paths_settings_no_overrides_params(
        ValidatedWindowsPlatformPathsSettingsNoOverridesParamsOverrides::default(),
    );
    let mut overrides = BTreeMap::new();
    overrides.insert(StoreRootKind::Config, String::from(r"C:\Data\Cas"));
    overrides.insert(StoreRootKind::PlaintextCas, String::from(r"C:\Data\Cas2"));
    let try_new_params = build_windows_platform_paths_settings_constructor_params(
        WindowsPlatformPathsSettingsConstructorParamsOverrides {
            store_root_overrides: Some(overrides),
            ..Default::default()
        },
    );

    // Act
    let validated = WindowsPlatformPathsSettings::from_validated_no_overrides(no_override_params);
    let admitted = WindowsPlatformPathsSettings::try_new(try_new_params);

    // Assert
    assert_eq!(
        validated.schema_version(),
        WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION
    );
    assert_eq!(validated.max_path_bytes(), DEFAULT_WINDOWS_MAX_PATH_BYTES);
    assert_eq!(
        validated.path_byte_limit().as_u16(),
        DEFAULT_WINDOWS_MAX_PATH_BYTES
    );
    assert!(validated.store_root_overrides().is_empty());
    for root in StoreRootKind::ALL {
        assert_eq!(validated.override_for(root), None);
    }

    assert!(admitted.is_ok());
    if let Ok(settings) = admitted {
        assert_eq!(
            settings.schema_version(),
            WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION
        );
        assert_eq!(settings.store_root_overrides().len(), 2);
        assert_eq!(
            settings
                .override_for(StoreRootKind::Config)
                .map(WindowsStoreRootOverridePath::as_str),
            Some(r"C:\Data\Cas")
        );
        assert_eq!(
            settings
                .override_for(StoreRootKind::PlaintextCas)
                .map(WindowsStoreRootOverridePath::as_str),
            Some(r"C:\Data\Cas2")
        );
        assert_eq!(settings.override_for(StoreRootKind::Temporary), None);
    }
} // settings_from_validated_and_try_new_admit_valid_configurations

/// Covers: XA-01, SI-03, SI-05, ST-02, BRANCH-SETTINGS-UNSUPPORTED-SCHEMA-VERSION, BRANCH-SETTINGS-INVALID-PATH-BYTE-LIMIT, BRANCH-SETTINGS-INVALID-CALL-BOUNDS, BRANCH-SETTINGS-INVALID-OVERRIDE-PATH
/// Contract: WindowsPlatformPathsSettings::try_new refuses unsupported schema versions, invalid path-byte limits, invalid call bounds, and invalid override paths with exact typed errors.
/// Arrange: four parameter sets isolating each refusal condition.
/// Act: invoke WindowsPlatformPathsSettings::try_new on each parameter set.
/// Assert: each returns the exact expected WindowsPlatformPathsSettingsError variant.
#[test]
fn settings_try_new_refuses_schema_limit_bounds_and_override_path_errors() {
    // Arrange
    let bad_schema = build_windows_platform_paths_settings_constructor_params(
        WindowsPlatformPathsSettingsConstructorParamsOverrides {
            schema_version: Some(2),
            ..Default::default()
        },
    );
    let bad_limit = build_windows_platform_paths_settings_constructor_params(
        WindowsPlatformPathsSettingsConstructorParamsOverrides {
            max_path_bytes: Some(8),
            ..Default::default()
        },
    );
    let bad_bounds = build_windows_platform_paths_settings_constructor_params(
        WindowsPlatformPathsSettingsConstructorParamsOverrides {
            call_bounds: Some(build_platform_paths_call_bounds_constructor_params(
                PlatformPathsCallBoundsConstructorParamsOverrides {
                    deadline_millis: Some(1),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let mut bad_overrides = BTreeMap::new();
    bad_overrides.insert(StoreRootKind::LogsAndMetrics, String::from(r"C:\"));
    let bad_override_params = build_windows_platform_paths_settings_constructor_params(
        WindowsPlatformPathsSettingsConstructorParamsOverrides {
            store_root_overrides: Some(bad_overrides),
            ..Default::default()
        },
    );

    // Act
    let schema_res = WindowsPlatformPathsSettings::try_new(bad_schema);
    let limit_res = WindowsPlatformPathsSettings::try_new(bad_limit);
    let bounds_res = WindowsPlatformPathsSettings::try_new(bad_bounds);
    let override_res = WindowsPlatformPathsSettings::try_new(bad_override_params);

    // Assert
    assert_eq!(
        schema_res,
        Err(
            WindowsPlatformPathsSettingsError::UnsupportedSchemaVersion {
                schema_version: 2,
                supported_version: WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION,
            }
        )
    );
    assert_eq!(
        limit_res,
        Err(WindowsPlatformPathsSettingsError::InvalidPathByteLimit(
            PlatformPathsDeclarationError::PathBytesOutOfBounds {
                max_path_bytes: 8,
                min_allowed: MIN_STORE_ROOT_PATH_BYTES,
                max_allowed: MAX_STORE_ROOT_PATH_BYTES,
            }
        ))
    );
    assert_eq!(
        bounds_res,
        Err(WindowsPlatformPathsSettingsError::InvalidCallBounds(
            PlatformPathsDeclarationError::DeadlineMillisOutOfBounds {
                deadline_millis: 1,
                min_allowed: MIN_DISCOVERY_DEADLINE_MILLIS,
                max_allowed: MAX_DISCOVERY_DEADLINE_MILLIS,
            }
        ))
    );
    assert_eq!(
        override_res,
        Err(
            WindowsPlatformPathsSettingsError::InvalidStoreRootOverridePath {
                store_root: StoreRootKind::LogsAndMetrics,
                reason: WindowsOverridePathRejectionReason::RootDirectoryForbidden,
            }
        )
    );
} // settings_try_new_refuses_schema_limit_bounds_and_override_path_errors

/// Covers: SI-05, ST-02, BRANCH-SETTINGS-COINCIDING-OVERRIDES, BRANCH-SETTINGS-OVERLAPPING-OVERRIDES
/// Contract: WindowsPlatformPathsSettings::try_new refuses ASCII case-folded coinciding and ancestor/descendant overlapping ST-02 store-root overrides.
/// Arrange: one override map with Config="C:\App\Store" and Temporary="c:\app\store", and another with JobStore="D:\App\Root\Nested" and Config="d:\app\root".
/// Act: invoke WindowsPlatformPathsSettings::try_new on both maps.
/// Assert: coinciding map returns CoincidingStoreRootOverrides { first_root: Config, second_root: Temporary }, and overlapping map returns OverlappingStoreRootOverrides { ancestor_root: Config, descendant_root: JobStore }.
#[test]
fn settings_try_new_refuses_case_folded_coinciding_and_overlapping_overrides() {
    // Arrange
    let mut coinciding = BTreeMap::new();
    coinciding.insert(StoreRootKind::Config, String::from(r"C:\App\Store"));
    coinciding.insert(StoreRootKind::Temporary, String::from(r"c:\app\store"));
    let coinciding_params = build_windows_platform_paths_settings_constructor_params(
        WindowsPlatformPathsSettingsConstructorParamsOverrides {
            store_root_overrides: Some(coinciding),
            ..Default::default()
        },
    );

    let mut overlapping = BTreeMap::new();
    overlapping.insert(StoreRootKind::Config, String::from(r"d:\app\root"));
    overlapping.insert(StoreRootKind::JobStore, String::from(r"D:\App\Root\Nested"));
    let overlapping_params = build_windows_platform_paths_settings_constructor_params(
        WindowsPlatformPathsSettingsConstructorParamsOverrides {
            store_root_overrides: Some(overlapping),
            ..Default::default()
        },
    );

    // Act
    let coinciding_res = WindowsPlatformPathsSettings::try_new(coinciding_params);
    let overlapping_res = WindowsPlatformPathsSettings::try_new(overlapping_params);

    // Assert
    assert_eq!(
        coinciding_res,
        Err(
            WindowsPlatformPathsSettingsError::CoincidingStoreRootOverrides {
                first_root: StoreRootKind::Config,
                second_root: StoreRootKind::Temporary,
            }
        )
    );
    assert_eq!(
        overlapping_res,
        Err(
            WindowsPlatformPathsSettingsError::OverlappingStoreRootOverrides {
                ancestor_root: StoreRootKind::Config,
                descendant_root: StoreRootKind::JobStore,
            }
        )
    );
} // settings_try_new_refuses_case_folded_coinciding_and_overlapping_overrides
