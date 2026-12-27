//! Unit tests for `LinuxStoreRootOverridePath` and `LinuxPlatformPathsSettings` construction, validation, and accessors in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use platform_paths_port::declaration::{
    MAX_STORE_ROOT_PATH_BYTES, MIN_DISCOVERY_DEADLINE_MILLIS, MIN_STORE_ROOT_PATH_BYTES,
    PlatformPathsCallBoundsConstructorParamsOverrides, PlatformPathsDeclarationError,
    StoreRootKind, StoreRootPathByteLimitConstructorParamsOverrides,
    build_platform_paths_call_bounds_constructor_params, build_store_root_path_byte_limit,
};

use super::{
    DEFAULT_LINUX_MAX_PATH_BYTES, LINUX_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION,
    LinuxOverridePathRejectionReason, LinuxPlatformPathsSettings,
    LinuxPlatformPathsSettingsConstructorParamsOverrides, LinuxPlatformPathsSettingsError,
    LinuxStoreRootOverridePath, LinuxStoreRootOverridePathConstructorParamsOverrides,
    ValidatedLinuxPlatformPathsSettingsNoOverridesParamsOverrides,
    build_linux_platform_paths_settings_constructor_params,
    build_linux_store_root_override_path_constructor_params,
    build_validated_linux_platform_paths_settings_no_overrides_params,
};

/// Covers: XA-01, SI-03, SI-05, ST-02, BRANCH-OVERRIDE-PATH-EMPTY, BRANCH-OVERRIDE-PATH-NOT-POSIX-ABSOLUTE, BRANCH-OVERRIDE-PATH-NUL-BYTE, BRANCH-OVERRIDE-PATH-CONTROL-CHAR, BRANCH-OVERRIDE-PATH-ROOT-DIR-FORBIDDEN, BRANCH-OVERRIDE-PATH-NON-CANONICAL-SEGMENT, BRANCH-OVERRIDE-PATH-EXCEEDS-BYTE-LIMIT
/// Contract: LinuxStoreRootOverridePath::try_new refuses empty, relative, NUL-containing, control-char, root `/`, non-canonical, and over-limit paths with exact typed LinuxOverridePathRejectionReason.
/// Arrange: override-path constructor params for each syntax and byte-ceiling failure class with a 16-byte StoreRootPathByteLimit.
/// Act: invoke LinuxStoreRootOverridePath::try_new on each malformed candidate path.
/// Assert: every call returns Err(InvalidStoreRootOverridePath { store_root, reason }) matching the exact rejection reason.
#[test]
fn override_path_try_new_refuses_every_invalid_syntax_and_length_case() {
    // Arrange
    let limit =
        build_store_root_path_byte_limit(StoreRootPathByteLimitConstructorParamsOverrides {
            max_path_bytes: Some(MIN_STORE_ROOT_PATH_BYTES),
        });
    let cases = [
        ("", LinuxOverridePathRejectionReason::EmptyPath),
        (
            "var/lib/ct",
            LinuxOverridePathRejectionReason::NotPosixAbsolute,
        ),
        (
            "C:\\ct\\cfg",
            LinuxOverridePathRejectionReason::NotPosixAbsolute,
        ),
        (
            "/var/\0/ct",
            LinuxOverridePathRejectionReason::ContainsNulByte,
        ),
        (
            "/var/\x1f/ct",
            LinuxOverridePathRejectionReason::ContainsControlCharacter,
        ),
        (
            "/var/\x7f/ct",
            LinuxOverridePathRejectionReason::ContainsControlCharacter,
        ),
        (
            "/",
            LinuxOverridePathRejectionReason::RootDirectoryForbidden,
        ),
        (
            "/var/ct/",
            LinuxOverridePathRejectionReason::ContainsNonCanonicalSegment,
        ),
        (
            "/var//ct",
            LinuxOverridePathRejectionReason::ContainsNonCanonicalSegment,
        ),
        (
            "/var/./ct",
            LinuxOverridePathRejectionReason::ContainsNonCanonicalSegment,
        ),
        (
            "/var/../ct",
            LinuxOverridePathRejectionReason::ContainsNonCanonicalSegment,
        ),
        (
            "/var/lib/chaintorrent/too-long",
            LinuxOverridePathRejectionReason::ExceedsPathByteLimit,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(raw, expected_reason)| {
            let params = build_linux_store_root_override_path_constructor_params(
                LinuxStoreRootOverridePathConstructorParamsOverrides {
                    store_root: Some(StoreRootKind::PlaintextCas),
                    raw_path: Some(raw.to_owned()),
                    path_byte_limit: Some(limit),
                },
            );
            (LinuxStoreRootOverridePath::try_new(params), expected_reason)
        })
        .collect();

    // Assert
    for (result, expected_reason) in results {
        assert_eq!(
            result,
            Err(
                LinuxPlatformPathsSettingsError::InvalidStoreRootOverridePath {
                    store_root: StoreRootKind::PlaintextCas,
                    reason: expected_reason,
                }
            )
        );
    }
} // override_path_try_new_refuses_every_invalid_syntax_and_length_case

/// Covers: XA-01, SI-03, SI-05, ST-02, BRANCH-OVERRIDE-PATH-VALID
/// Contract: LinuxStoreRootOverridePath::try_new admits canonical non-root POSIX paths up to path_byte_limit and exposes as_str and byte_len infallibly.
/// Arrange: a 16-byte StoreRootPathByteLimit and an exact 16-byte canonical path "/var/lib/ct/conf".
/// Act: construct LinuxStoreRootOverridePath::try_new and call as_str() and byte_len().
/// Assert: construction succeeds with as_str() == "/var/lib/ct/conf" and byte_len() == 16.
#[test]
fn override_path_try_new_admits_canonical_path_at_exact_limit() {
    // Arrange
    let limit =
        build_store_root_path_byte_limit(StoreRootPathByteLimitConstructorParamsOverrides {
            max_path_bytes: Some(MIN_STORE_ROOT_PATH_BYTES),
        });
    let params = build_linux_store_root_override_path_constructor_params(
        LinuxStoreRootOverridePathConstructorParamsOverrides {
            store_root: Some(StoreRootKind::Config),
            raw_path: Some("/var/lib/ct/conf".to_owned()),
            path_byte_limit: Some(limit),
        },
    );

    // Act
    let admitted = LinuxStoreRootOverridePath::try_new(params)
        .expect("16-byte canonical POSIX path fits exact 16-byte limit");

    // Assert
    assert_eq!(admitted.as_str(), "/var/lib/ct/conf");
    assert_eq!(admitted.byte_len(), 16);
} // override_path_try_new_admits_canonical_path_at_exact_limit

/// Covers: XA-01, SI-03, SI-05, ST-02, BRANCH-SETTINGS-FROM-VALIDATED-NO-OVERRIDES
/// Contract: LinuxPlatformPathsSettings::from_validated_no_overrides constructs settings directly with schema_version 1 and empty store_root_overrides.
/// Arrange: ValidatedLinuxPlatformPathsSettingsNoOverridesParams from builder.
/// Act: call LinuxPlatformPathsSettings::from_validated_no_overrides and inspect all accessors.
/// Assert: schema_version is 1, max_path_bytes equals path_byte_limit.as_u16(), call_bounds matches input, and override_for returns None for all StoreRootKind members.
#[test]
fn settings_from_validated_no_overrides_exposes_accessors() {
    // Arrange
    let params = build_validated_linux_platform_paths_settings_no_overrides_params(
        ValidatedLinuxPlatformPathsSettingsNoOverridesParamsOverrides::default(),
    );
    let expected_limit = params.path_byte_limit;
    let expected_bounds = params.call_bounds.clone();

    // Act
    let settings = LinuxPlatformPathsSettings::from_validated_no_overrides(params);

    // Assert
    assert_eq!(
        settings.schema_version(),
        LINUX_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION
    );
    assert_eq!(settings.path_byte_limit(), expected_limit);
    assert_eq!(settings.max_path_bytes(), DEFAULT_LINUX_MAX_PATH_BYTES);
    assert_eq!(settings.call_bounds(), &expected_bounds);
    assert!(settings.store_root_overrides().is_empty());
    for root in StoreRootKind::ALL {
        assert_eq!(settings.override_for(root), None);
    }
} // settings_from_validated_no_overrides_exposes_accessors

/// Covers: XA-01, BRANCH-SETTINGS-UNSUPPORTED-SCHEMA-VERSION
/// Contract: LinuxPlatformPathsSettings::try_new refuses schema_version != 1 with UnsupportedSchemaVersion.
/// Arrange: constructor params with schema_version overridden to 2.
/// Act: call LinuxPlatformPathsSettings::try_new.
/// Assert: returns Err(UnsupportedSchemaVersion { schema_version: 2, supported_version: 1 }).
#[test]
fn settings_try_new_refuses_unsupported_schema_version() {
    // Arrange
    let params = build_linux_platform_paths_settings_constructor_params(
        LinuxPlatformPathsSettingsConstructorParamsOverrides {
            schema_version: Some(2),
            ..Default::default()
        },
    );

    // Act
    let result = LinuxPlatformPathsSettings::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(LinuxPlatformPathsSettingsError::UnsupportedSchemaVersion {
            schema_version: 2,
            supported_version: LINUX_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION,
        })
    );
} // settings_try_new_refuses_unsupported_schema_version

/// Covers: XA-01, SI-03, BRANCH-SETTINGS-INVALID-PATH-BYTE-LIMIT
/// Contract: LinuxPlatformPathsSettings::try_new delegates max_path_bytes validation to StoreRootPathByteLimit::try_new and wraps the refusal.
/// Arrange: constructor params with max_path_bytes set to MIN_STORE_ROOT_PATH_BYTES - 1.
/// Act: call LinuxPlatformPathsSettings::try_new.
/// Assert: returns Err(InvalidPathByteLimit(PathBytesOutOfBounds { .. })).
#[test]
fn settings_try_new_refuses_invalid_path_byte_limit() {
    // Arrange
    let bad_limit = MIN_STORE_ROOT_PATH_BYTES.saturating_sub(1);
    let params = build_linux_platform_paths_settings_constructor_params(
        LinuxPlatformPathsSettingsConstructorParamsOverrides {
            max_path_bytes: Some(bad_limit),
            ..Default::default()
        },
    );

    // Act
    let result = LinuxPlatformPathsSettings::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(LinuxPlatformPathsSettingsError::InvalidPathByteLimit(
            PlatformPathsDeclarationError::PathBytesOutOfBounds {
                max_path_bytes: bad_limit,
                min_allowed: MIN_STORE_ROOT_PATH_BYTES,
                max_allowed: MAX_STORE_ROOT_PATH_BYTES,
            }
        ))
    );
} // settings_try_new_refuses_invalid_path_byte_limit

/// Covers: XA-01, BRANCH-SETTINGS-INVALID-CALL-BOUNDS
/// Contract: LinuxPlatformPathsSettings::try_new delegates call_bounds validation to PlatformPathsCallBounds::try_new and wraps the refusal.
/// Arrange: constructor params with deadline_millis below MIN_DISCOVERY_DEADLINE_MILLIS.
/// Act: call LinuxPlatformPathsSettings::try_new.
/// Assert: returns Err(InvalidCallBounds(DeadlineMillisOutOfBounds { .. })).
#[test]
fn settings_try_new_refuses_invalid_call_bounds() {
    // Arrange
    let bad_deadline = MIN_DISCOVERY_DEADLINE_MILLIS.saturating_sub(1);
    let call_bounds = build_platform_paths_call_bounds_constructor_params(
        PlatformPathsCallBoundsConstructorParamsOverrides {
            deadline_millis: Some(bad_deadline),
            ..Default::default()
        },
    );
    let params = build_linux_platform_paths_settings_constructor_params(
        LinuxPlatformPathsSettingsConstructorParamsOverrides {
            call_bounds: Some(call_bounds),
            ..Default::default()
        },
    );

    // Act
    let result = LinuxPlatformPathsSettings::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(LinuxPlatformPathsSettingsError::InvalidCallBounds(
            PlatformPathsDeclarationError::DeadlineMillisOutOfBounds {
                deadline_millis: bad_deadline,
                min_allowed: MIN_DISCOVERY_DEADLINE_MILLIS,
                max_allowed: platform_paths_port::declaration::MAX_DISCOVERY_DEADLINE_MILLIS,
            }
        ))
    );
} // settings_try_new_refuses_invalid_call_bounds

/// Covers: XA-01, SI-03, SI-05, ST-02, BRANCH-SETTINGS-INVALID-OVERRIDE-PATH
/// Contract: LinuxPlatformPathsSettings::try_new validates every override path in canonical StoreRootKind order and fails closed on the first invalid entry.
/// Arrange: constructor params with an invalid relative override path on StoreRootKind::Temporary.
/// Act: call LinuxPlatformPathsSettings::try_new.
/// Assert: returns Err(InvalidStoreRootOverridePath { store_root: Temporary, reason: NotPosixAbsolute }).
#[test]
fn settings_try_new_refuses_invalid_override_path() {
    // Arrange
    let mut overrides = BTreeMap::new();
    let _ = overrides.insert(StoreRootKind::Config, "/var/lib/ct/config".to_owned());
    let _ = overrides.insert(StoreRootKind::Temporary, "relative/tmp".to_owned());
    let params = build_linux_platform_paths_settings_constructor_params(
        LinuxPlatformPathsSettingsConstructorParamsOverrides {
            store_root_overrides: Some(overrides),
            ..Default::default()
        },
    );

    // Act
    let result = LinuxPlatformPathsSettings::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            LinuxPlatformPathsSettingsError::InvalidStoreRootOverridePath {
                store_root: StoreRootKind::Temporary,
                reason: LinuxOverridePathRejectionReason::NotPosixAbsolute,
            }
        )
    );
} // settings_try_new_refuses_invalid_override_path

/// Covers: SI-05, ST-02, BRANCH-SETTINGS-COINCIDING-OVERRIDES
/// Contract: LinuxPlatformPathsSettings::try_new refuses two distinct StoreRootKind entries mapped to the same canonical POSIX path.
/// Arrange: constructor params mapping Config and JobStore both to "/var/lib/ct/shared".
/// Act: call LinuxPlatformPathsSettings::try_new.
/// Assert: returns Err(CoincidingStoreRootOverrides { first_root: Config, second_root: JobStore }).
#[test]
fn settings_try_new_refuses_coinciding_store_root_overrides() {
    // Arrange
    let mut overrides = BTreeMap::new();
    let _ = overrides.insert(StoreRootKind::Config, "/var/lib/ct/shared".to_owned());
    let _ = overrides.insert(StoreRootKind::JobStore, "/var/lib/ct/shared".to_owned());
    let params = build_linux_platform_paths_settings_constructor_params(
        LinuxPlatformPathsSettingsConstructorParamsOverrides {
            store_root_overrides: Some(overrides),
            ..Default::default()
        },
    );

    // Act
    let result = LinuxPlatformPathsSettings::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            LinuxPlatformPathsSettingsError::CoincidingStoreRootOverrides {
                first_root: StoreRootKind::Config,
                second_root: StoreRootKind::JobStore,
            }
        )
    );
} // settings_try_new_refuses_coinciding_store_root_overrides

/// Covers: SI-05, ST-02, BRANCH-SETTINGS-OVERLAPPING-OVERRIDES
/// Contract: LinuxPlatformPathsSettings::try_new refuses nested store-root overrides in either ancestor/descendant direction while permitting sibling prefixes like `/var/lib/ct` and `/var/lib/ct2`.
/// Arrange: constructor params with Config nested under JobStore ("/var/lib/ct/root/config" vs "/var/lib/ct/root").
/// Act: call LinuxPlatformPathsSettings::try_new.
/// Assert: returns Err(OverlappingStoreRootOverrides { ancestor_root: JobStore, descendant_root: Config }).
#[test]
fn settings_try_new_refuses_overlapping_store_root_overrides() {
    // Arrange
    let mut overrides = BTreeMap::new();
    let _ = overrides.insert(StoreRootKind::Config, "/var/lib/ct/root/config".to_owned());
    let _ = overrides.insert(StoreRootKind::JobStore, "/var/lib/ct/root".to_owned());
    let params = build_linux_platform_paths_settings_constructor_params(
        LinuxPlatformPathsSettingsConstructorParamsOverrides {
            store_root_overrides: Some(overrides),
            ..Default::default()
        },
    );

    // Act
    let result = LinuxPlatformPathsSettings::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            LinuxPlatformPathsSettingsError::OverlappingStoreRootOverrides {
                ancestor_root: StoreRootKind::JobStore,
                descendant_root: StoreRootKind::Config,
            }
        )
    );
} // settings_try_new_refuses_overlapping_store_root_overrides

/// Covers: XA-01, SI-03, SI-05, ST-02, BRANCH-SETTINGS-TRY-NEW-VALID
/// Contract: LinuxPlatformPathsSettings::try_new admits valid settings with pairwise distinct non-overlapping sibling paths (including shared string prefixes like `/var/lib/ct` and `/var/lib/ct2`).
/// Arrange: constructor params with Config = "/var/lib/ct" and JobStore = "/var/lib/ct2".
/// Act: call LinuxPlatformPathsSettings::try_new and inspect override_for and store_root_overrides.
/// Assert: returns Ok(settings) with both overrides accessible and other roots returning None.
#[test]
fn settings_try_new_admits_non_overlapping_sibling_prefix_overrides() {
    // Arrange
    let mut overrides = BTreeMap::new();
    let _ = overrides.insert(StoreRootKind::Config, "/var/lib/ct".to_owned());
    let _ = overrides.insert(StoreRootKind::JobStore, "/var/lib/ct2".to_owned());
    let params = build_linux_platform_paths_settings_constructor_params(
        LinuxPlatformPathsSettingsConstructorParamsOverrides {
            store_root_overrides: Some(overrides),
            ..Default::default()
        },
    );

    // Act
    let settings = LinuxPlatformPathsSettings::try_new(params)
        .expect("sibling prefix paths do not overlap as directory ancestors");

    // Assert
    assert_eq!(settings.store_root_overrides().len(), 2);
    assert_eq!(
        settings
            .override_for(StoreRootKind::Config)
            .map(|p| p.as_str()),
        Some("/var/lib/ct")
    );
    assert_eq!(
        settings
            .override_for(StoreRootKind::JobStore)
            .map(|p| p.as_str()),
        Some("/var/lib/ct2")
    );
    assert_eq!(settings.override_for(StoreRootKind::Temporary), None);
} // settings_try_new_admits_non_overlapping_sibling_prefix_overrides
