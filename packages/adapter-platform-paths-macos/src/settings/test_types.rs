//! Unit tests covering closed-set identifiers, `MacosStoreRootOverridePath`, `MacosPlatformPathsSettings`, and `MacosPlatformPathsSettingsError` `Display`/`Error::source` contracts for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use platform_paths_port::declaration::{
    MAX_DISCOVERY_DEADLINE_MILLIS, MAX_STORE_ROOT_PATH_BYTES, MIN_DISCOVERY_DEADLINE_MILLIS,
    MIN_STORE_ROOT_PATH_BYTES, PlatformPathsCallBoundsConstructorParams,
    PlatformPathsDeclarationError, StoreRootKind, StoreRootPathByteLimit,
    StoreRootPathByteLimitConstructorParams,
};

use super::{
    DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS, DEFAULT_MACOS_MAX_PATH_BYTES,
    DEFAULT_MACOS_MAX_RETRY_ATTEMPTS, DEFAULT_MACOS_RETRY_BASE_BACKOFF_MILLIS,
    MACOS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION, MacosCallBoundsKey,
    MacosOverridePathRejectionReason, MacosPlatformPathsSettings,
    MacosPlatformPathsSettingsConstructorParamsOverrides, MacosPlatformPathsSettingsDomain,
    MacosPlatformPathsSettingsError, MacosSettingsTopLevelKey, MacosStoreRootOverridePath,
    MacosStoreRootOverridePathConstructorParamsOverrides,
    ValidatedMacosPlatformPathsSettingsNoOverridesParamsOverrides,
    build_macos_platform_paths_settings_constructor_params,
    build_macos_store_root_override_path_constructor_params,
    build_validated_macos_platform_paths_settings_no_overrides_params,
};

struct ClosedSetSpec<'a, T: Copy> {
    all: &'a [T],
    expected: &'a [(T, &'static str, u8)],
    domain: MacosPlatformPathsSettingsDomain,
    name_fn: fn(T) -> &'static str,
    code_fn: fn(T) -> u8,
    from_name: fn(&str) -> Result<T, MacosPlatformPathsSettingsError>,
    from_code: fn(u8) -> Result<T, MacosPlatformPathsSettingsError>,
    bad_names: &'a [&'a str],
    bad_codes: &'a [u8],
}

fn assert_closed_set_contract<T>(spec: ClosedSetSpec<'_, T>)
where
    T: Copy
        + Ord
        + std::fmt::Debug
        + for<'a> TryFrom<&'a str, Error = MacosPlatformPathsSettingsError>
        + TryFrom<u8, Error = MacosPlatformPathsSettingsError>,
{
    let ordered: Vec<T> = spec
        .all
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    assert_eq!(ordered, spec.all);
    assert_eq!(spec.all.len(), spec.expected.len());
    for &(variant, spelling, code) in spec.expected {
        assert_eq!((spec.name_fn)(variant), spelling);
        assert_eq!((spec.code_fn)(variant), code);
        assert_eq!((spec.from_name)(spelling), Ok(variant));
        assert_eq!(T::try_from(spelling), Ok(variant));
        assert_eq!((spec.from_code)(code), Ok(variant));
        assert_eq!(T::try_from(code), Ok(variant));
    }
    for &bad_name in spec.bad_names {
        assert_eq!(
            (spec.from_name)(bad_name),
            Err(MacosPlatformPathsSettingsError::UnknownIdentifierName {
                domain: spec.domain,
            })
        );
    }
    for &bad_code in spec.bad_codes {
        assert_eq!(
            (spec.from_code)(bad_code),
            Err(MacosPlatformPathsSettingsError::UnknownWireCode {
                domain: spec.domain,
                wire_code: bad_code,
            })
        );
    }
}

// Covers: XA-01, BRANCH-MACOS-SETTINGS-CLOSED-SET-ORDER, BRANCH-MACOS-SETTINGS-IDENTIFIER-SPELLING, BRANCH-MACOS-SETTINGS-IDENTIFIER-WIRE-CODE, BRANCH-MACOS-SETTINGS-ADMIT-NAME-VALID, BRANCH-MACOS-SETTINGS-ADMIT-NAME-UNKNOWN, BRANCH-MACOS-SETTINGS-ADMIT-WIRE-CODE-VALID, BRANCH-MACOS-SETTINGS-ADMIT-WIRE-CODE-UNKNOWN
// Contract: Every settings closed-set identifier maintains strictly ascending ALL/Ord/wire_code order, distinct canonical snake-case names, and fail-closed try_from_name/TryFrom<&str>/try_from_wire_code/TryFrom<u8> admission.
// Arrange: All members of MacosPlatformPathsSettingsDomain, MacosSettingsTopLevelKey, MacosCallBoundsKey, and MacosOverridePathRejectionReason alongside invalid names and wire codes.
// Act: Verify ALL ordering, BTreeSet ordering, name/wire_code roundtrips, and invalid name/wire_code refusals across all four closed-set enums.
// Assert: Valid members roundtrip through both methods and TryFrom impls; unknown names and wire codes (0 and max+1) fail closed with exact domain-typed errors.
#[test]
fn closed_set_identifiers_enforce_canonical_order_and_fail_closed_admission() {
    // Arrange
    let domain_spec = ClosedSetSpec {
        all: &MacosPlatformPathsSettingsDomain::ALL,
        expected: &[
            (
                MacosPlatformPathsSettingsDomain::SettingsDomain,
                "settings_domain",
                1_u8,
            ),
            (
                MacosPlatformPathsSettingsDomain::TopLevelKey,
                "top_level_key",
                2_u8,
            ),
            (
                MacosPlatformPathsSettingsDomain::CallBoundsKey,
                "call_bounds_key",
                3_u8,
            ),
            (
                MacosPlatformPathsSettingsDomain::OverridePathRejectionReason,
                "override_path_rejection_reason",
                4_u8,
            ),
        ],
        domain: MacosPlatformPathsSettingsDomain::SettingsDomain,
        name_fn: MacosPlatformPathsSettingsDomain::name,
        code_fn: MacosPlatformPathsSettingsDomain::wire_code,
        from_name: MacosPlatformPathsSettingsDomain::try_from_name,
        from_code: MacosPlatformPathsSettingsDomain::try_from_wire_code,
        bad_names: &["", "SettingsDomain", " settings_domain", "schema_version"],
        bad_codes: &[0_u8, 5_u8, u8::MAX],
    };
    let top_level_spec = ClosedSetSpec {
        all: &MacosSettingsTopLevelKey::ALL,
        expected: &[
            (
                MacosSettingsTopLevelKey::SchemaVersion,
                "schema_version",
                1_u8,
            ),
            (
                MacosSettingsTopLevelKey::MaxPathBytes,
                "max_path_bytes",
                2_u8,
            ),
            (MacosSettingsTopLevelKey::CallBounds, "call_bounds", 3_u8),
            (
                MacosSettingsTopLevelKey::StoreRootOverrides,
                "store_root_overrides",
                4_u8,
            ),
        ],
        domain: MacosPlatformPathsSettingsDomain::TopLevelKey,
        name_fn: MacosSettingsTopLevelKey::name,
        code_fn: MacosSettingsTopLevelKey::wire_code,
        from_name: MacosSettingsTopLevelKey::try_from_name,
        from_code: MacosSettingsTopLevelKey::try_from_wire_code,
        bad_names: &["", "deadline_millis", "SCHEMA_VERSION"],
        bad_codes: &[0_u8, 5_u8],
    };
    let call_bounds_spec = ClosedSetSpec {
        all: &MacosCallBoundsKey::ALL,
        expected: &[
            (MacosCallBoundsKey::DeadlineMillis, "deadline_millis", 1_u8),
            (
                MacosCallBoundsKey::MaxRetryAttempts,
                "max_retry_attempts",
                2_u8,
            ),
            (
                MacosCallBoundsKey::RetryBaseBackoffMillis,
                "retry_base_backoff_millis",
                3_u8,
            ),
            (
                MacosCallBoundsKey::RetryableTransientFailures,
                "retryable_transient_failures",
                4_u8,
            ),
        ],
        domain: MacosPlatformPathsSettingsDomain::CallBoundsKey,
        name_fn: MacosCallBoundsKey::name,
        code_fn: MacosCallBoundsKey::wire_code,
        from_name: MacosCallBoundsKey::try_from_name,
        from_code: MacosCallBoundsKey::try_from_wire_code,
        bad_names: &["", "schema_version"],
        bad_codes: &[0_u8, 5_u8],
    };
    let rejection_reason_spec = ClosedSetSpec {
        all: &MacosOverridePathRejectionReason::ALL,
        expected: &[
            (
                MacosOverridePathRejectionReason::EmptyPath,
                "empty_path",
                1_u8,
            ),
            (
                MacosOverridePathRejectionReason::NotPosixAbsolute,
                "not_posix_absolute",
                2_u8,
            ),
            (
                MacosOverridePathRejectionReason::ContainsNulByte,
                "contains_nul_byte",
                3_u8,
            ),
            (
                MacosOverridePathRejectionReason::ContainsControlCharacter,
                "contains_control_character",
                4_u8,
            ),
            (
                MacosOverridePathRejectionReason::ContainsNonCanonicalSegment,
                "contains_non_canonical_segment",
                5_u8,
            ),
            (
                MacosOverridePathRejectionReason::RootDirectoryForbidden,
                "root_directory_forbidden",
                6_u8,
            ),
            (
                MacosOverridePathRejectionReason::ExceedsPathByteLimit,
                "exceeds_path_byte_limit",
                7_u8,
            ),
        ],
        domain: MacosPlatformPathsSettingsDomain::OverridePathRejectionReason,
        name_fn: MacosOverridePathRejectionReason::name,
        code_fn: MacosOverridePathRejectionReason::wire_code,
        from_name: MacosOverridePathRejectionReason::try_from_name,
        from_code: MacosOverridePathRejectionReason::try_from_wire_code,
        bad_names: &["", "EMPTY_PATH"],
        bad_codes: &[0_u8, 8_u8],
    };

    // Act
    let verified_domains = 4_usize;
    assert_closed_set_contract(domain_spec);
    assert_closed_set_contract(top_level_spec);
    assert_closed_set_contract(call_bounds_spec);
    assert_closed_set_contract(rejection_reason_spec);

    // Assert
    assert_eq!(
        verified_domains,
        MacosPlatformPathsSettingsDomain::ALL.len()
    );
} // closed_set_identifiers_enforce_canonical_order_and_fail_closed_admission

// Covers: XA-01, SI-03, SI-05, ST-02, BRANCH-OVERRIDE-PATH-EMPTY, BRANCH-OVERRIDE-PATH-NOT-POSIX-ABSOLUTE, BRANCH-OVERRIDE-PATH-NUL-BYTE, BRANCH-OVERRIDE-PATH-CONTROL-CHAR, BRANCH-OVERRIDE-PATH-ROOT-DIR-FORBIDDEN, BRANCH-OVERRIDE-PATH-NON-CANONICAL-SEGMENT, BRANCH-OVERRIDE-PATH-EXCEEDS-BYTE-LIMIT, BRANCH-OVERRIDE-PATH-VALID
// Contract: MacosStoreRootOverridePath::try_new refuses empty, relative, NUL-bearing, control-character, root `/`, non-canonical, and over-limit paths in declared precedence order, and admits canonical non-root POSIX paths within path_byte_limit.
// Arrange: Table of invalid raw paths covering every rejection reason plus a canonical POSIX path at exact byte limit.
// Act: Invoke MacosStoreRootOverridePath::try_new on each case and inspect as_str/byte_len on the valid case.
// Assert: Every invalid case returns the exact InvalidStoreRootOverridePath { store_root, reason }; valid case returns Ok with exact as_str and byte_len.
#[test]
fn override_path_validation_enforces_all_macos_posix_invariants() {
    // Arrange
    let limit_16 = StoreRootPathByteLimit::try_new(StoreRootPathByteLimitConstructorParams {
        max_path_bytes: MIN_STORE_ROOT_PATH_BYTES,
    })
    .expect("MIN_STORE_ROOT_PATH_BYTES is valid");

    let invalid_cases = [
        ("", MacosOverridePathRejectionReason::EmptyPath),
        (
            "Users/holder/app",
            MacosOverridePathRejectionReason::NotPosixAbsolute,
        ),
        (
            "C:\\Users\\holder",
            MacosOverridePathRejectionReason::NotPosixAbsolute,
        ),
        (
            "/tmp/a\0b",
            MacosOverridePathRejectionReason::ContainsNulByte,
        ),
        (
            "/tmp/a\nb",
            MacosOverridePathRejectionReason::ContainsControlCharacter,
        ),
        (
            "/tmp/a\x7Fb",
            MacosOverridePathRejectionReason::ContainsControlCharacter,
        ),
        (
            "/",
            MacosOverridePathRejectionReason::RootDirectoryForbidden,
        ),
        (
            "/tmp/app/",
            MacosOverridePathRejectionReason::ContainsNonCanonicalSegment,
        ),
        (
            "/tmp//app",
            MacosOverridePathRejectionReason::ContainsNonCanonicalSegment,
        ),
        (
            "/tmp/./app",
            MacosOverridePathRejectionReason::ContainsNonCanonicalSegment,
        ),
        (
            "/tmp/../app",
            MacosOverridePathRejectionReason::ContainsNonCanonicalSegment,
        ),
        (
            "/tmp/abcdefghijkl",
            MacosOverridePathRejectionReason::ExceedsPathByteLimit,
        ),
    ];

    let valid_params = build_macos_store_root_override_path_constructor_params(
        MacosStoreRootOverridePathConstructorParamsOverrides {
            store_root: Some(StoreRootKind::PlaintextCas),
            raw_path: Some("/tmp/abcdefghijk".to_owned()),
            path_byte_limit: Some(limit_16),
        },
    );

    // Act
    let invalid_outcomes: Vec<_> = invalid_cases
        .into_iter()
        .map(|(raw, expected_reason)| {
            let params = build_macos_store_root_override_path_constructor_params(
                MacosStoreRootOverridePathConstructorParamsOverrides {
                    store_root: StoreRootKind::PlaintextCas.into(),
                    raw_path: Some(raw.to_owned()),
                    path_byte_limit: Some(limit_16),
                },
            );
            (MacosStoreRootOverridePath::try_new(params), expected_reason)
        })
        .collect();
    let admitted = MacosStoreRootOverridePath::try_new(valid_params)
        .expect("16-byte canonical POSIX path fits within 16-byte limit");

    // Assert
    for (outcome, expected_reason) in invalid_outcomes {
        assert_eq!(
            outcome,
            Err(
                MacosPlatformPathsSettingsError::InvalidStoreRootOverridePath {
                    store_root: StoreRootKind::PlaintextCas,
                    reason: expected_reason,
                }
            )
        );
    }
    assert_eq!(admitted.as_str(), "/tmp/abcdefghijk");
    assert_eq!(admitted.byte_len(), 16_u16);
} // override_path_validation_enforces_all_macos_posix_invariants

// Covers: XA-01, SI-03, SI-05, ST-02, BRANCH-SETTINGS-FROM-VALIDATED-NO-OVERRIDES, BRANCH-SETTINGS-TRY-NEW-VALID
// Contract: MacosPlatformPathsSettings::from_validated_no_overrides constructs default-schema zero-override settings infallibly, and try_new admits valid settings with pairwise distinct non-overlapping overrides.
// Arrange: Validated no-overrides params and try_new params carrying distinct non-overlapping POSIX overrides including sibling prefix paths `/var/ct/app` and `/var/ct/app2`.
// Act: Construct via from_validated_no_overrides and try_new, then query all accessors.
// Assert: All accessors return exact admitted schema_version, path_byte_limit, max_path_bytes, call_bounds, store_root_overrides, and override_for values.
#[test]
fn settings_constructors_admit_validated_no_overrides_and_non_overlapping_overrides() {
    // Arrange
    let no_override_params = build_validated_macos_platform_paths_settings_no_overrides_params(
        ValidatedMacosPlatformPathsSettingsNoOverridesParamsOverrides::default(),
    );
    let expected_limit = no_override_params.path_byte_limit;
    let expected_bounds = no_override_params.call_bounds.clone();

    // Act
    let from_validated =
        MacosPlatformPathsSettings::from_validated_no_overrides(no_override_params);

    // Assert
    assert_eq!(
        from_validated.schema_version(),
        MACOS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION
    );
    assert_eq!(from_validated.path_byte_limit(), expected_limit);
    assert_eq!(
        from_validated.max_path_bytes(),
        DEFAULT_MACOS_MAX_PATH_BYTES
    );
    assert_eq!(from_validated.call_bounds(), &expected_bounds);
    assert!(from_validated.store_root_overrides().is_empty());
    for root in StoreRootKind::ALL {
        assert_eq!(from_validated.override_for(root), None);
    }

    // Arrange: sibling prefix `/var/ct/app` vs `/var/ct/app2` must NOT be treated as overlapping
    let mut overrides = BTreeMap::new();
    overrides.insert(StoreRootKind::Config, "/var/ct/app".to_owned());
    overrides.insert(StoreRootKind::Temporary, "/var/ct/app2".to_owned());
    let try_new_params = build_macos_platform_paths_settings_constructor_params(
        MacosPlatformPathsSettingsConstructorParamsOverrides {
            store_root_overrides: Some(overrides),
            ..MacosPlatformPathsSettingsConstructorParamsOverrides::default()
        },
    );

    // Act
    let admitted = MacosPlatformPathsSettings::try_new(try_new_params)
        .expect("distinct sibling prefix overrides are valid");

    // Assert
    assert_eq!(admitted.schema_version(), 1_u16);
    assert_eq!(admitted.max_path_bytes(), DEFAULT_MACOS_MAX_PATH_BYTES);
    assert_eq!(
        admitted.call_bounds().deadline_millis(),
        DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS
    );
    assert_eq!(
        admitted.call_bounds().max_retry_attempts(),
        DEFAULT_MACOS_MAX_RETRY_ATTEMPTS
    );
    assert_eq!(
        admitted.call_bounds().retry_base_backoff_millis(),
        DEFAULT_MACOS_RETRY_BASE_BACKOFF_MILLIS
    );
    assert_eq!(admitted.store_root_overrides().len(), 2);
    assert_eq!(
        admitted
            .override_for(StoreRootKind::Config)
            .map(MacosStoreRootOverridePath::as_str),
        Some("/var/ct/app")
    );
    assert_eq!(
        admitted
            .override_for(StoreRootKind::Temporary)
            .map(MacosStoreRootOverridePath::as_str),
        Some("/var/ct/app2")
    );
    assert_eq!(admitted.override_for(StoreRootKind::JobStore), None);
} // settings_constructors_admit_validated_no_overrides_and_non_overlapping_overrides

// Covers: XA-01, SI-03, SI-05, ST-02, BRANCH-SETTINGS-UNSUPPORTED-SCHEMA-VERSION, BRANCH-SETTINGS-INVALID-PATH-BYTE-LIMIT, BRANCH-SETTINGS-INVALID-CALL-BOUNDS, BRANCH-SETTINGS-INVALID-OVERRIDE-PATH, BRANCH-SETTINGS-COINCIDING-OVERRIDES, BRANCH-SETTINGS-OVERLAPPING-OVERRIDES
// Contract: MacosPlatformPathsSettings::try_new refuses unsupported schema versions, invalid path byte limits, invalid call bounds, invalid override paths, coinciding overrides, and overlapping ancestor/descendant overrides fail-closed.
// Arrange: Constructor parameter sets violating each settings invariant individually.
// Act: Invoke MacosPlatformPathsSettings::try_new on each invalid parameter set.
// Assert: Each call returns the exact expected MacosPlatformPathsSettingsError variant and payload.
#[test]
fn settings_try_new_refuses_each_invalid_domain_condition_fail_closed() {
    // Arrange
    let mut bad_path_map = BTreeMap::new();
    bad_path_map.insert(StoreRootKind::JobStore, "relative/jobs".to_owned());
    let mut coinciding = BTreeMap::new();
    coinciding.insert(StoreRootKind::LogsAndMetrics, "/var/ct/shared".to_owned());
    coinciding.insert(StoreRootKind::Config, "/var/ct/shared".to_owned());
    let mut overlap_forward = BTreeMap::new();
    overlap_forward.insert(StoreRootKind::Config, "/var/ct".to_owned());
    overlap_forward.insert(StoreRootKind::Temporary, "/var/ct/tmp".to_owned());
    let mut overlap_reverse = BTreeMap::new();
    overlap_reverse.insert(StoreRootKind::Config, "/var/ct/cfg".to_owned());
    overlap_reverse.insert(StoreRootKind::Temporary, "/var/ct".to_owned());

    let cases = [
        (
            build_macos_platform_paths_settings_constructor_params(
                MacosPlatformPathsSettingsConstructorParamsOverrides {
                    schema_version: Some(9_u16),
                    ..MacosPlatformPathsSettingsConstructorParamsOverrides::default()
                },
            ),
            MacosPlatformPathsSettingsError::UnsupportedSchemaVersion {
                schema_version: 9_u16,
                supported_version: MACOS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION,
            },
        ),
        (
            build_macos_platform_paths_settings_constructor_params(
                MacosPlatformPathsSettingsConstructorParamsOverrides {
                    max_path_bytes: Some(15_u16),
                    ..MacosPlatformPathsSettingsConstructorParamsOverrides::default()
                },
            ),
            MacosPlatformPathsSettingsError::InvalidPathByteLimit(
                PlatformPathsDeclarationError::PathBytesOutOfBounds {
                    max_path_bytes: 15_u16,
                    min_allowed: MIN_STORE_ROOT_PATH_BYTES,
                    max_allowed: MAX_STORE_ROOT_PATH_BYTES,
                },
            ),
        ),
        (
            build_macos_platform_paths_settings_constructor_params(
                MacosPlatformPathsSettingsConstructorParamsOverrides {
                    call_bounds: Some(PlatformPathsCallBoundsConstructorParams {
                        deadline_millis: 10_u64,
                        max_retry_attempts: 0_u8,
                        retry_base_backoff_millis: 0_u64,
                        retryable_transient_failures: BTreeSet::new(),
                    }),
                    ..MacosPlatformPathsSettingsConstructorParamsOverrides::default()
                },
            ),
            MacosPlatformPathsSettingsError::InvalidCallBounds(
                PlatformPathsDeclarationError::DeadlineMillisOutOfBounds {
                    deadline_millis: 10_u64,
                    min_allowed: MIN_DISCOVERY_DEADLINE_MILLIS,
                    max_allowed: MAX_DISCOVERY_DEADLINE_MILLIS,
                },
            ),
        ),
        (
            build_macos_platform_paths_settings_constructor_params(
                MacosPlatformPathsSettingsConstructorParamsOverrides {
                    store_root_overrides: Some(bad_path_map),
                    ..MacosPlatformPathsSettingsConstructorParamsOverrides::default()
                },
            ),
            MacosPlatformPathsSettingsError::InvalidStoreRootOverridePath {
                store_root: StoreRootKind::JobStore,
                reason: MacosOverridePathRejectionReason::NotPosixAbsolute,
            },
        ),
        (
            build_macos_platform_paths_settings_constructor_params(
                MacosPlatformPathsSettingsConstructorParamsOverrides {
                    store_root_overrides: Some(coinciding),
                    ..MacosPlatformPathsSettingsConstructorParamsOverrides::default()
                },
            ),
            MacosPlatformPathsSettingsError::CoincidingStoreRootOverrides {
                first_root: StoreRootKind::Config,
                second_root: StoreRootKind::LogsAndMetrics,
            },
        ),
        (
            build_macos_platform_paths_settings_constructor_params(
                MacosPlatformPathsSettingsConstructorParamsOverrides {
                    store_root_overrides: Some(overlap_forward),
                    ..MacosPlatformPathsSettingsConstructorParamsOverrides::default()
                },
            ),
            MacosPlatformPathsSettingsError::OverlappingStoreRootOverrides {
                ancestor_root: StoreRootKind::Config,
                descendant_root: StoreRootKind::Temporary,
            },
        ),
        (
            build_macos_platform_paths_settings_constructor_params(
                MacosPlatformPathsSettingsConstructorParamsOverrides {
                    store_root_overrides: Some(overlap_reverse),
                    ..MacosPlatformPathsSettingsConstructorParamsOverrides::default()
                },
            ),
            MacosPlatformPathsSettingsError::OverlappingStoreRootOverrides {
                ancestor_root: StoreRootKind::Temporary,
                descendant_root: StoreRootKind::Config,
            },
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(params, expected)| (MacosPlatformPathsSettings::try_new(params), expected))
        .collect();

    // Assert
    for (outcome, expected) in outcomes {
        assert_eq!(outcome, Err(expected));
    }
} // settings_try_new_refuses_each_invalid_domain_condition_fail_closed
