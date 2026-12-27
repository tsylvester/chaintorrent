//! Unit tests for closed-set diagnostic enums and bounded value objects in [`super`].

use std::collections::BTreeSet;
use std::time::Duration;

use super::{
    DEFAULT_CAS_CALL_DEADLINE_MILLIS, DEFAULT_CAS_MAX_CONCURRENT_COMMITS,
    DEFAULT_CAS_MAX_PINNED_PROJECTS_PER_ROOT, DEFAULT_CAS_STAGING_SUBDIR_NAME,
    FilesystemCasCallDeadline, FilesystemCasCallDeadlineParamsOverrides,
    FilesystemCasConcurrencyLimit, FilesystemCasConcurrencyLimitParamsOverrides,
    FilesystemCasJsonExpectedType, FilesystemCasPathRejectionReason,
    FilesystemCasPinCardinalityLimit, FilesystemCasPinCardinalityLimitParamsOverrides,
    FilesystemCasRootPath, FilesystemCasRootPathParamsOverrides, FilesystemCasSettingsError,
    FilesystemCasSettingsField, FilesystemCasStagingSubdir,
    FilesystemCasStagingSubdirParamsOverrides, MAX_CAS_CALL_DEADLINE_MILLIS,
    MAX_CAS_MAX_CONCURRENT_COMMITS, MAX_CAS_MAX_PINNED_PROJECTS_PER_ROOT, MAX_CAS_ROOT_PATH_BYTES,
    MAX_CAS_STAGING_SUBDIR_BYTES, MIN_CAS_CALL_DEADLINE_MILLIS, MIN_CAS_MAX_CONCURRENT_COMMITS,
    MIN_CAS_MAX_PINNED_PROJECTS_PER_ROOT, build_filesystem_cas_call_deadline_params,
    build_filesystem_cas_concurrency_limit_params,
    build_filesystem_cas_pin_cardinality_limit_params, build_filesystem_cas_root_path_params,
    build_filesystem_cas_staging_subdir_params,
};

/// Covers: XA-01, BRANCH-SETTINGS-CLOSED-SET-ORDER-AND-NAME
/// Contract: `ALL` on `FilesystemCasSettingsField`, `FilesystemCasJsonExpectedType`, and `FilesystemCasPathRejectionReason` is strictly ascending under `Ord`, matches `BTreeSet` order, and maps every variant to a distinct snake-case `name()`.
/// Arrange: the three closed-set `ALL` slices.
/// Act: collect each `ALL` slice into a `BTreeSet` and collect each variant's `name()` into a `BTreeSet`.
/// Assert: each `ALL` slice is strictly ascending, equals its `BTreeSet` iteration order, and produces distinct non-empty spellings matching canonical names.
#[test]
fn closed_set_enums_preserve_ascending_order_and_distinct_names() {
    // Arrange
    let fields = FilesystemCasSettingsField::ALL;
    let json_types = FilesystemCasJsonExpectedType::ALL;
    let path_reasons = FilesystemCasPathRejectionReason::ALL;

    // Act
    let field_set: BTreeSet<_> = fields.iter().copied().collect();
    let field_names: BTreeSet<_> = fields.iter().map(|v| v.name()).collect();
    let json_type_set: BTreeSet<_> = json_types.iter().copied().collect();
    let json_type_names: BTreeSet<_> = json_types.iter().map(|v| v.name()).collect();
    let reason_set: BTreeSet<_> = path_reasons.iter().copied().collect();
    let reason_names: BTreeSet<_> = path_reasons.iter().map(|v| v.name()).collect();

    // Assert
    assert!(fields.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(json_types.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(path_reasons.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(field_set.into_iter().collect::<Vec<_>>(), fields);
    assert_eq!(json_type_set.into_iter().collect::<Vec<_>>(), json_types);
    assert_eq!(reason_set.into_iter().collect::<Vec<_>>(), path_reasons);
    assert_eq!(field_names.len(), fields.len());
    assert_eq!(json_type_names.len(), json_types.len());
    assert_eq!(reason_names.len(), path_reasons.len());
    assert_eq!(
        FilesystemCasSettingsField::SchemaVersion.name(),
        "schema_version"
    );
    assert_eq!(
        FilesystemCasSettingsField::HitAccessBoundary.name(),
        "hit_access_boundary"
    );
    assert_eq!(FilesystemCasJsonExpectedType::Object.name(), "object");
    assert_eq!(
        FilesystemCasJsonExpectedType::UnsignedInteger.name(),
        "unsigned_integer"
    );
    assert_eq!(FilesystemCasPathRejectionReason::Empty.name(), "empty");
    assert_eq!(
        FilesystemCasPathRejectionReason::ReservedDotSegment.name(),
        "reserved_dot_segment"
    );
}

/// Covers: XA-01, PR-04, PR-05, BRANCH-ROOT-PATH-REJECT-EMPTY-OR-OVERSIZED
/// Contract: `FilesystemCasRootPath::try_new` refuses empty and over-`MAX_CAS_ROOT_PATH_BYTES` paths with `Empty` and `ExceedsMaxLength`.
/// Arrange: an empty path and an absolute path of length `MAX_CAS_ROOT_PATH_BYTES + 1`.
/// Act: call `FilesystemCasRootPath::try_new` on both parameter structs.
/// Assert: empty returns `InvalidPath { CasRootPath, Empty }` and oversized returns `InvalidPath { CasRootPath, ExceedsMaxLength }`.
#[test]
fn root_path_rejects_empty_and_oversized() {
    // Arrange
    let empty_params =
        build_filesystem_cas_root_path_params(FilesystemCasRootPathParamsOverrides {
            raw: Some(String::new()),
        });
    let oversized_raw = format!("/{}", "a".repeat(MAX_CAS_ROOT_PATH_BYTES));
    let oversized_params =
        build_filesystem_cas_root_path_params(FilesystemCasRootPathParamsOverrides {
            raw: Some(oversized_raw),
        });

    // Act
    let empty_result = FilesystemCasRootPath::try_new(empty_params);
    let oversized_result = FilesystemCasRootPath::try_new(oversized_params);

    // Assert
    assert_eq!(
        empty_result,
        Err(FilesystemCasSettingsError::InvalidPath {
            field: FilesystemCasSettingsField::CasRootPath,
            reason: FilesystemCasPathRejectionReason::Empty,
        })
    );
    assert_eq!(
        oversized_result,
        Err(FilesystemCasSettingsError::InvalidPath {
            field: FilesystemCasSettingsField::CasRootPath,
            reason: FilesystemCasPathRejectionReason::ExceedsMaxLength,
        })
    );
}

/// Covers: PR-04, PR-05, BRANCH-ROOT-PATH-REJECT-NUL-RELATIVE-OR-TRAVERSAL
/// Contract: `FilesystemCasRootPath::try_new` refuses NUL bytes, relative paths, and parent-traversal (`..`) segments.
/// Arrange: root path cases containing an embedded NUL, a relative path, a drive-relative path, and POSIX/Windows `..` segments.
/// Act: call `FilesystemCasRootPath::try_new` on each case.
/// Assert: each case returns the exact expected `InvalidPath` rejection reason.
#[test]
fn root_path_rejects_nul_relative_and_parent_traversal() {
    // Arrange
    let cases = [
        (
            "/var/cas\0extra",
            FilesystemCasPathRejectionReason::ContainsNulByte,
        ),
        (
            "relative/cas/root",
            FilesystemCasPathRejectionReason::NotAbsolute,
        ),
        ("C:relative", FilesystemCasPathRejectionReason::NotAbsolute),
        (
            "/var/lib/../cas",
            FilesystemCasPathRejectionReason::ContainsParentTraversal,
        ),
        (
            "C:\\cas\\..\\escape",
            FilesystemCasPathRejectionReason::ContainsParentTraversal,
        ),
    ];

    for (raw, expected_reason) in cases {
        let params = build_filesystem_cas_root_path_params(FilesystemCasRootPathParamsOverrides {
            raw: Some(raw.to_owned()),
        });

        // Act
        let result = FilesystemCasRootPath::try_new(params);

        // Assert
        assert_eq!(
            result,
            Err(FilesystemCasSettingsError::InvalidPath {
                field: FilesystemCasSettingsField::CasRootPath,
                reason: expected_reason,
            })
        );
    }
}

/// Covers: PR-04, PR-05, BRANCH-ROOT-PATH-ADMIT-VALID
/// Contract: `FilesystemCasRootPath::try_new` admits valid POSIX, Windows drive (`X:\` and `X:/`), and UNC (`\\`) absolute paths up to `MAX_CAS_ROOT_PATH_BYTES`.
/// Arrange: valid POSIX, Windows backslash/slash drive, UNC, and max-length absolute paths.
/// Act: call `FilesystemCasRootPath::try_new` on each case.
/// Assert: every case succeeds and `as_str()` returns the exact input string.
#[test]
fn root_path_admits_valid_absolute_platform_paths() {
    // Arrange
    let max_len_path = format!("/{}", "a".repeat(MAX_CAS_ROOT_PATH_BYTES.saturating_sub(1)));
    let cases = [
        "/var/lib/chaintorrent/cas".to_owned(),
        "C:\\ProgramData\\ChainTorrent\\cas".to_owned(),
        "D:/chaintorrent/cas".to_owned(),
        "\\\\server\\share\\cas".to_owned(),
        max_len_path,
    ];

    for raw in cases {
        let params = build_filesystem_cas_root_path_params(FilesystemCasRootPathParamsOverrides {
            raw: Some(raw.clone()),
        });

        // Act
        let result = FilesystemCasRootPath::try_new(params);

        // Assert
        assert!(result.is_ok());
        if let Ok(path) = result {
            assert_eq!(path.as_str(), raw);
        }
    }
}

/// Covers: PR-04, BRANCH-STAGING-SUBDIR-REJECT-INVALID
/// Contract: `FilesystemCasStagingSubdir::try_new` refuses empty, oversized, NUL-bearing, separator-bearing, and reserved dot segments.
/// Arrange: invalid staging subdirectory names covering all five rejection reasons.
/// Act: call `FilesystemCasStagingSubdir::try_new` on each case.
/// Assert: each case returns `InvalidPath { StagingSubdirName, expected_reason }`.
#[test]
fn staging_subdir_rejects_invalid_names() {
    // Arrange
    let oversized = "s".repeat(MAX_CAS_STAGING_SUBDIR_BYTES.saturating_add(1));
    let cases = [
        (String::new(), FilesystemCasPathRejectionReason::Empty),
        (
            oversized,
            FilesystemCasPathRejectionReason::ExceedsMaxLength,
        ),
        (
            "tmp\0stage".to_owned(),
            FilesystemCasPathRejectionReason::ContainsNulByte,
        ),
        (
            "a/b".to_owned(),
            FilesystemCasPathRejectionReason::ContainsPathSeparator,
        ),
        (
            "a\\b".to_owned(),
            FilesystemCasPathRejectionReason::ContainsPathSeparator,
        ),
        (
            ".".to_owned(),
            FilesystemCasPathRejectionReason::ReservedDotSegment,
        ),
        (
            "..".to_owned(),
            FilesystemCasPathRejectionReason::ReservedDotSegment,
        ),
    ];

    for (name, expected_reason) in cases {
        let params =
            build_filesystem_cas_staging_subdir_params(FilesystemCasStagingSubdirParamsOverrides {
                name: Some(name),
            });

        // Act
        let result = FilesystemCasStagingSubdir::try_new(params);

        // Assert
        assert_eq!(
            result,
            Err(FilesystemCasSettingsError::InvalidPath {
                field: FilesystemCasSettingsField::StagingSubdirName,
                reason: expected_reason,
            })
        );
    }
}

/// Covers: PR-04, BRANCH-STAGING-SUBDIR-ADMIT-OR-DEFAULT
/// Contract: `FilesystemCasStagingSubdir::try_new` admits valid single-segment names and `default_staging()` returns `DEFAULT_CAS_STAGING_SUBDIR_NAME`.
/// Arrange: a valid max-length single-segment staging name.
/// Act: call `FilesystemCasStagingSubdir::try_new` and `FilesystemCasStagingSubdir::default_staging()`.
/// Assert: both return expected `as_str()` values.
#[test]
fn staging_subdir_admits_valid_and_exposes_default() {
    // Arrange
    let max_name = "t".repeat(MAX_CAS_STAGING_SUBDIR_BYTES);
    let params =
        build_filesystem_cas_staging_subdir_params(FilesystemCasStagingSubdirParamsOverrides {
            name: Some(max_name.clone()),
        });

    // Act
    let admitted = FilesystemCasStagingSubdir::try_new(params);
    let default_dir = FilesystemCasStagingSubdir::default_staging();

    // Assert
    assert!(admitted.is_ok());
    if let Ok(subdir) = admitted {
        assert_eq!(subdir.as_str(), max_name);
    }
    assert_eq!(default_dir.as_str(), DEFAULT_CAS_STAGING_SUBDIR_NAME);
}

/// Covers: XA-01, PR-04, PR-06, BRANCH-CALL-DEADLINE-REJECT-OUT-OF-BOUNDS, BRANCH-CALL-DEADLINE-ADMIT-OR-DEFAULT
/// Contract: `FilesystemCasCallDeadline::try_new` refuses values outside `[MIN_CAS_CALL_DEADLINE_MILLIS, MAX_CAS_CALL_DEADLINE_MILLIS]`, admits boundary values, and `default_deadline()` returns `DEFAULT_CAS_CALL_DEADLINE_MILLIS`.
/// Arrange: below-min, above-max, min, and max millisecond values.
/// Act: invoke `try_new` on each value and `default_deadline()`.
/// Assert: out-of-bounds values return `CallDeadlineOutOfBounds`, in-bounds values expose matching `as_millis()` and `as_duration()`, and default equals `DEFAULT_CAS_CALL_DEADLINE_MILLIS`.
#[test]
fn call_deadline_enforces_bounds_and_default() {
    // Arrange
    let low = MIN_CAS_CALL_DEADLINE_MILLIS.saturating_sub(1);
    let high = MAX_CAS_CALL_DEADLINE_MILLIS.saturating_add(1);

    // Act
    let low_res = FilesystemCasCallDeadline::try_new(build_filesystem_cas_call_deadline_params(
        FilesystemCasCallDeadlineParamsOverrides { millis: Some(low) },
    ));
    let high_res = FilesystemCasCallDeadline::try_new(build_filesystem_cas_call_deadline_params(
        FilesystemCasCallDeadlineParamsOverrides { millis: Some(high) },
    ));
    let min_res = FilesystemCasCallDeadline::try_new(build_filesystem_cas_call_deadline_params(
        FilesystemCasCallDeadlineParamsOverrides {
            millis: Some(MIN_CAS_CALL_DEADLINE_MILLIS),
        },
    ));
    let max_res = FilesystemCasCallDeadline::try_new(build_filesystem_cas_call_deadline_params(
        FilesystemCasCallDeadlineParamsOverrides {
            millis: Some(MAX_CAS_CALL_DEADLINE_MILLIS),
        },
    ));
    let default_val = FilesystemCasCallDeadline::default_deadline();

    // Assert
    assert_eq!(
        low_res,
        Err(FilesystemCasSettingsError::CallDeadlineOutOfBounds {
            declared_millis: low,
            min_millis: MIN_CAS_CALL_DEADLINE_MILLIS,
            max_millis: MAX_CAS_CALL_DEADLINE_MILLIS,
        })
    );
    assert_eq!(
        high_res,
        Err(FilesystemCasSettingsError::CallDeadlineOutOfBounds {
            declared_millis: high,
            min_millis: MIN_CAS_CALL_DEADLINE_MILLIS,
            max_millis: MAX_CAS_CALL_DEADLINE_MILLIS,
        })
    );
    assert!(min_res.is_ok());
    if let Ok(val) = min_res {
        assert_eq!(val.as_millis(), MIN_CAS_CALL_DEADLINE_MILLIS);
        assert_eq!(
            val.as_duration(),
            Duration::from_millis(MIN_CAS_CALL_DEADLINE_MILLIS)
        );
    }
    assert!(max_res.is_ok());
    if let Ok(val) = max_res {
        assert_eq!(val.as_millis(), MAX_CAS_CALL_DEADLINE_MILLIS);
    }
    assert_eq!(default_val.as_millis(), DEFAULT_CAS_CALL_DEADLINE_MILLIS);
    assert_eq!(
        default_val.as_duration(),
        Duration::from_millis(DEFAULT_CAS_CALL_DEADLINE_MILLIS)
    );
}

/// Covers: PR-04, BRANCH-CONCURRENCY-LIMIT-REJECT-OUT-OF-BOUNDS, BRANCH-CONCURRENCY-LIMIT-ADMIT-OR-DEFAULT
/// Contract: `FilesystemCasConcurrencyLimit::try_new` refuses values outside `[MIN_CAS_MAX_CONCURRENT_COMMITS, MAX_CAS_MAX_CONCURRENT_COMMITS]`, admits boundary values, and `default_limit()` returns `DEFAULT_CAS_MAX_CONCURRENT_COMMITS`.
/// Arrange: zero, above-max, min, and max concurrency values.
/// Act: invoke `try_new` on each value and `default_limit()`.
/// Assert: out-of-bounds values return `ConcurrencyLimitOutOfBounds`, in-bounds values expose `get()`, and default equals `DEFAULT_CAS_MAX_CONCURRENT_COMMITS`.
#[test]
fn concurrency_limit_enforces_bounds_and_default() {
    // Arrange
    let high = MAX_CAS_MAX_CONCURRENT_COMMITS.saturating_add(1);

    // Act
    let zero_res =
        FilesystemCasConcurrencyLimit::try_new(build_filesystem_cas_concurrency_limit_params(
            FilesystemCasConcurrencyLimitParamsOverrides {
                max_concurrent_commits: Some(0),
            },
        ));
    let high_res =
        FilesystemCasConcurrencyLimit::try_new(build_filesystem_cas_concurrency_limit_params(
            FilesystemCasConcurrencyLimitParamsOverrides {
                max_concurrent_commits: Some(high),
            },
        ));
    let min_res =
        FilesystemCasConcurrencyLimit::try_new(build_filesystem_cas_concurrency_limit_params(
            FilesystemCasConcurrencyLimitParamsOverrides {
                max_concurrent_commits: Some(MIN_CAS_MAX_CONCURRENT_COMMITS),
            },
        ));
    let max_res =
        FilesystemCasConcurrencyLimit::try_new(build_filesystem_cas_concurrency_limit_params(
            FilesystemCasConcurrencyLimitParamsOverrides {
                max_concurrent_commits: Some(MAX_CAS_MAX_CONCURRENT_COMMITS),
            },
        ));
    let default_val = FilesystemCasConcurrencyLimit::default_limit();

    // Assert
    assert_eq!(
        zero_res,
        Err(FilesystemCasSettingsError::ConcurrencyLimitOutOfBounds {
            declared_limit: 0,
            min_limit: MIN_CAS_MAX_CONCURRENT_COMMITS,
            max_limit: MAX_CAS_MAX_CONCURRENT_COMMITS,
        })
    );
    assert_eq!(
        high_res,
        Err(FilesystemCasSettingsError::ConcurrencyLimitOutOfBounds {
            declared_limit: u64::from(high),
            min_limit: MIN_CAS_MAX_CONCURRENT_COMMITS,
            max_limit: MAX_CAS_MAX_CONCURRENT_COMMITS,
        })
    );
    assert!(min_res.is_ok());
    if let Ok(val) = min_res {
        assert_eq!(val.get(), MIN_CAS_MAX_CONCURRENT_COMMITS);
    }
    assert!(max_res.is_ok());
    if let Ok(val) = max_res {
        assert_eq!(val.get(), MAX_CAS_MAX_CONCURRENT_COMMITS);
    }
    assert_eq!(default_val.get(), DEFAULT_CAS_MAX_CONCURRENT_COMMITS);
}

/// Covers: PR-05, BRANCH-PIN-CARDINALITY-REJECT-OUT-OF-BOUNDS, BRANCH-PIN-CARDINALITY-ADMIT-OR-DEFAULT
/// Contract: `FilesystemCasPinCardinalityLimit::try_new` refuses values outside `[MIN_CAS_MAX_PINNED_PROJECTS_PER_ROOT, MAX_CAS_MAX_PINNED_PROJECTS_PER_ROOT]`, admits boundary values, and `default_limit()` returns `DEFAULT_CAS_MAX_PINNED_PROJECTS_PER_ROOT`.
/// Arrange: zero, above-max, min, and max pin cardinality values.
/// Act: invoke `try_new` on each value and `default_limit()`.
/// Assert: out-of-bounds values return `PinCardinalityLimitOutOfBounds`, in-bounds values expose `get()`, and default equals `DEFAULT_CAS_MAX_PINNED_PROJECTS_PER_ROOT`.
#[test]
fn pin_cardinality_limit_enforces_bounds_and_default() {
    // Arrange
    let high = MAX_CAS_MAX_PINNED_PROJECTS_PER_ROOT.saturating_add(1);

    // Act
    let zero_res = FilesystemCasPinCardinalityLimit::try_new(
        build_filesystem_cas_pin_cardinality_limit_params(
            FilesystemCasPinCardinalityLimitParamsOverrides {
                max_pinned_projects_per_root: Some(0),
            },
        ),
    );
    let high_res = FilesystemCasPinCardinalityLimit::try_new(
        build_filesystem_cas_pin_cardinality_limit_params(
            FilesystemCasPinCardinalityLimitParamsOverrides {
                max_pinned_projects_per_root: Some(high),
            },
        ),
    );
    let min_res = FilesystemCasPinCardinalityLimit::try_new(
        build_filesystem_cas_pin_cardinality_limit_params(
            FilesystemCasPinCardinalityLimitParamsOverrides {
                max_pinned_projects_per_root: Some(MIN_CAS_MAX_PINNED_PROJECTS_PER_ROOT),
            },
        ),
    );
    let max_res = FilesystemCasPinCardinalityLimit::try_new(
        build_filesystem_cas_pin_cardinality_limit_params(
            FilesystemCasPinCardinalityLimitParamsOverrides {
                max_pinned_projects_per_root: Some(MAX_CAS_MAX_PINNED_PROJECTS_PER_ROOT),
            },
        ),
    );
    let default_val = FilesystemCasPinCardinalityLimit::default_limit();

    // Assert
    assert_eq!(
        zero_res,
        Err(FilesystemCasSettingsError::PinCardinalityLimitOutOfBounds {
            declared_limit: 0,
            min_limit: MIN_CAS_MAX_PINNED_PROJECTS_PER_ROOT,
            max_limit: MAX_CAS_MAX_PINNED_PROJECTS_PER_ROOT,
        })
    );
    assert_eq!(
        high_res,
        Err(FilesystemCasSettingsError::PinCardinalityLimitOutOfBounds {
            declared_limit: u64::from(high),
            min_limit: MIN_CAS_MAX_PINNED_PROJECTS_PER_ROOT,
            max_limit: MAX_CAS_MAX_PINNED_PROJECTS_PER_ROOT,
        })
    );
    assert!(min_res.is_ok());
    if let Ok(val) = min_res {
        assert_eq!(val.get(), MIN_CAS_MAX_PINNED_PROJECTS_PER_ROOT);
    }
    assert!(max_res.is_ok());
    if let Ok(val) = max_res {
        assert_eq!(val.get(), MAX_CAS_MAX_PINNED_PROJECTS_PER_ROOT);
    }
    assert_eq!(default_val.get(), DEFAULT_CAS_MAX_PINNED_PROJECTS_PER_ROOT);
}
