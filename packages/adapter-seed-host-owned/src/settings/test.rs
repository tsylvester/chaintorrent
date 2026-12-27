//! Unit tests for closed-set identifiers, validated value types, and error contracts in [`super`].

use std::collections::BTreeSet;
use std::error::Error as _;

use seed_host_port::declaration::SeedHostDeclarationError;

use super::{
    BandwidthLimit, BandwidthLimitConstructorParams, BandwidthLimitMode, CiphertextStoreRoot,
    CiphertextStoreRootConstructorParams, IdleCpuLimit, IdleCpuLimitConstructorParams,
    IdleCpuLimitMode, MAX_BANDWIDTH_BYTES_PER_SEC, MAX_IDLE_CPU_PERCENT, MAX_SETTINGS_STRING_BYTES,
    MIN_BANDWIDTH_BYTES_PER_SEC, MIN_IDLE_CPU_PERCENT, MINUTES_PER_DAY,
    OwnedSeedHostSettingsDomain, OwnedSeedHostSettingsError, OwnedSeedHostSettingsField,
    OwnedSeedHostSettingsSchemaVersion, ScheduleDayOfWeek, SeedingScheduleWindow,
    SeedingScheduleWindowConstructorParams,
};

fn assert_identifier_closed_set<T>(
    all: &[T],
    domain: OwnedSeedHostSettingsDomain,
    name_fn: fn(T) -> &'static str,
    wire_fn: fn(T) -> u8,
    from_name: fn(&str) -> Result<T, OwnedSeedHostSettingsError>,
    from_wire: fn(u8) -> Result<T, OwnedSeedHostSettingsError>,
) where
    T: Copy
        + std::fmt::Debug
        + std::fmt::Display
        + Ord
        + TryFrom<&'static str, Error = OwnedSeedHostSettingsError>
        + TryFrom<u8, Error = OwnedSeedHostSettingsError>,
{
    let mut seen_names = BTreeSet::new();
    let mut seen_wires = BTreeSet::new();
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(wire_fn(pair[0]) < wire_fn(pair[1]));
    }
    for &variant in all {
        let canonical = name_fn(variant);
        let code = wire_fn(variant);
        assert!(code > 0);
        assert!(seen_names.insert(canonical));
        assert!(seen_wires.insert(code));
        assert_eq!(variant.to_string(), canonical);
        assert_eq!(from_name(canonical), Ok(variant));
        assert_eq!(T::try_from(canonical), Ok(variant));
        assert_eq!(from_wire(code), Ok(variant));
        assert_eq!(T::try_from(code), Ok(variant));
    }
    assert_eq!(
        from_name("unrecognized_spelling"),
        Err(OwnedSeedHostSettingsError::UnknownIdentifierName {
            domain,
            unrecognized_name: String::from("unrecognized_spelling"),
        })
    );
    assert_eq!(
        T::try_from("unrecognized_spelling"),
        Err(OwnedSeedHostSettingsError::UnknownIdentifierName {
            domain,
            unrecognized_name: String::from("unrecognized_spelling"),
        })
    );
    assert_eq!(
        from_wire(0_u8),
        Err(OwnedSeedHostSettingsError::UnknownWireCode {
            domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        T::try_from(u8::MAX),
        Err(OwnedSeedHostSettingsError::UnknownWireCode {
            domain,
            wire_code: u8::MAX,
        })
    );
}

/// Covers: XA-01, ST-06, RO-07, BRANCH-IDENTIFIER-CANONICAL-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: every closed-set identifier enum exposes strictly ascending ALL, distinct canonical names and nonzero wire codes, Display delegating to name, round-tripping try_from_name/try_from_wire_code and TryFrom impls, and fail-closed unknown-name/wire-code refusals.
/// Arrange: ALL slices for all six closed-set identifier enums in settings.
/// Act: run assert_identifier_closed_set across all six identifier enums.
/// Assert: every variant round-trips and unknown names and wire codes (0 and 255) fail closed under each enum's domain.
#[test]
fn closed_set_identifiers_round_trip_and_fail_closed() {
    // Arrange
    let domain_all = &OwnedSeedHostSettingsDomain::ALL;
    let version_all = &OwnedSeedHostSettingsSchemaVersion::ALL;
    let field_all = &OwnedSeedHostSettingsField::ALL;
    let day_all = &ScheduleDayOfWeek::ALL;
    let bw_all = &BandwidthLimitMode::ALL;
    let cpu_all = &IdleCpuLimitMode::ALL;

    // Act
    let checked_all = [
        OwnedSeedHostSettingsDomain::ALL.len(),
        OwnedSeedHostSettingsSchemaVersion::ALL.len(),
        OwnedSeedHostSettingsField::ALL.len(),
        ScheduleDayOfWeek::ALL.len(),
        BandwidthLimitMode::ALL.len(),
        IdleCpuLimitMode::ALL.len(),
    ];

    // Assert
    assert_eq!(checked_all, [6, 1, 27, 7, 2, 2]);
    assert_identifier_closed_set(
        domain_all,
        OwnedSeedHostSettingsDomain::Domain,
        OwnedSeedHostSettingsDomain::name,
        OwnedSeedHostSettingsDomain::wire_code,
        OwnedSeedHostSettingsDomain::try_from_name,
        OwnedSeedHostSettingsDomain::try_from_wire_code,
    );
    assert_identifier_closed_set(
        version_all,
        OwnedSeedHostSettingsDomain::SchemaVersion,
        OwnedSeedHostSettingsSchemaVersion::name,
        OwnedSeedHostSettingsSchemaVersion::wire_code,
        OwnedSeedHostSettingsSchemaVersion::try_from_name,
        OwnedSeedHostSettingsSchemaVersion::try_from_wire_code,
    );
    assert_identifier_closed_set(
        field_all,
        OwnedSeedHostSettingsDomain::Field,
        OwnedSeedHostSettingsField::name,
        OwnedSeedHostSettingsField::wire_code,
        OwnedSeedHostSettingsField::try_from_name,
        OwnedSeedHostSettingsField::try_from_wire_code,
    );
    assert_identifier_closed_set(
        day_all,
        OwnedSeedHostSettingsDomain::ScheduleDay,
        ScheduleDayOfWeek::name,
        ScheduleDayOfWeek::wire_code,
        ScheduleDayOfWeek::try_from_name,
        ScheduleDayOfWeek::try_from_wire_code,
    );
    assert_identifier_closed_set(
        bw_all,
        OwnedSeedHostSettingsDomain::BandwidthLimitMode,
        BandwidthLimitMode::name,
        BandwidthLimitMode::wire_code,
        BandwidthLimitMode::try_from_name,
        BandwidthLimitMode::try_from_wire_code,
    );
    assert_identifier_closed_set(
        cpu_all,
        OwnedSeedHostSettingsDomain::IdleCpuLimitMode,
        IdleCpuLimitMode::name,
        IdleCpuLimitMode::wire_code,
        IdleCpuLimitMode::try_from_name,
        IdleCpuLimitMode::try_from_wire_code,
    );
} // closed_set_identifiers_round_trip_and_fail_closed

/// Covers: SW-05@v2, BRANCH-STORE-ROOT-EMPTY-OR-TOO-LONG-REFUSED, BRANCH-STORE-ROOT-FORBIDDEN-CHAR-OR-TRAVERSAL-REFUSED, BRANCH-STORE-ROOT-TRY-NEW-VALID
/// Contract: CiphertextStoreRoot::try_new rejects empty, over-length, control-character, edge-whitespace, and parent-traversal paths, and admits valid bounded paths.
/// Arrange: valid, empty, over-length, NUL, newline, edge-whitespace, and `..` traversal store-root candidate strings.
/// Act: pass each candidate to CiphertextStoreRoot::try_new.
/// Assert: each invalid candidate returns its exact OwnedSeedHostSettingsError variant and the valid path returns Ok with matching as_str.
#[test]
fn ciphertext_store_root_enforces_length_character_and_traversal_invariants() {
    // Arrange
    let over_max = "a".repeat(MAX_SETTINGS_STRING_BYTES + 1);
    let exact_max = "a".repeat(MAX_SETTINGS_STRING_BYTES);

    // Act
    let empty_res = CiphertextStoreRoot::try_new(CiphertextStoreRootConstructorParams {
        path: String::new(),
    });
    let over_max_res =
        CiphertextStoreRoot::try_new(CiphertextStoreRootConstructorParams { path: over_max });
    let nul_res = CiphertextStoreRoot::try_new(CiphertextStoreRootConstructorParams {
        path: String::from("/var/lib\0/store"),
    });
    let ctrl_res = CiphertextStoreRoot::try_new(CiphertextStoreRootConstructorParams {
        path: String::from("/var/lib\n/store"),
    });
    let leading_ws_res = CiphertextStoreRoot::try_new(CiphertextStoreRootConstructorParams {
        path: String::from(" /var/lib/store"),
    });
    let trailing_ws_res = CiphertextStoreRoot::try_new(CiphertextStoreRootConstructorParams {
        path: String::from("/var/lib/store\t"),
    });
    let unix_trav_res = CiphertextStoreRoot::try_new(CiphertextStoreRootConstructorParams {
        path: String::from("/var/lib/../escape"),
    });
    let win_trav_res = CiphertextStoreRoot::try_new(CiphertextStoreRootConstructorParams {
        path: String::from(r"C:\seed\..\escape"),
    });
    let valid_res = CiphertextStoreRoot::try_new(CiphertextStoreRootConstructorParams {
        path: exact_max.clone(),
    });

    // Assert
    assert_eq!(
        empty_res,
        Err(OwnedSeedHostSettingsError::EmptyStoreRootPath)
    );
    assert_eq!(
        over_max_res,
        Err(OwnedSeedHostSettingsError::StoreRootPathExceedsMaximum {
            actual_bytes: MAX_SETTINGS_STRING_BYTES + 1,
            max_bytes: MAX_SETTINGS_STRING_BYTES,
        })
    );
    assert_eq!(
        nul_res,
        Err(OwnedSeedHostSettingsError::StoreRootPathContainsForbiddenCharacter)
    );
    assert_eq!(
        ctrl_res,
        Err(OwnedSeedHostSettingsError::StoreRootPathContainsForbiddenCharacter)
    );
    assert_eq!(
        leading_ws_res,
        Err(OwnedSeedHostSettingsError::StoreRootPathContainsForbiddenCharacter)
    );
    assert_eq!(
        trailing_ws_res,
        Err(OwnedSeedHostSettingsError::StoreRootPathContainsForbiddenCharacter)
    );
    assert_eq!(
        unix_trav_res,
        Err(OwnedSeedHostSettingsError::StoreRootPathContainsParentTraversal)
    );
    assert_eq!(
        win_trav_res,
        Err(OwnedSeedHostSettingsError::StoreRootPathContainsParentTraversal)
    );
    assert_eq!(
        valid_res.as_ref().map(CiphertextStoreRoot::as_str),
        Ok(exact_max.as_str())
    );
} // ciphertext_store_root_enforces_length_character_and_traversal_invariants

/// Covers: ST-06, RO-07, BRANCH-BANDWIDTH-LIMIT-UNBOUNDED-WITH-RATE-REFUSED, BRANCH-BANDWIDTH-LIMIT-OUT-OF-BOUNDS-REFUSED, BRANCH-BANDWIDTH-LIMIT-TRY-NEW-VALID
/// Contract: BandwidthLimit::try_new refuses rates under Unlimited, refuses None or out-of-range rates under BoundedBytesPerSec, and admits Unlimited(None) and bounded rates in MIN..=MAX.
/// Arrange: valid and invalid BandwidthLimitConstructorParams covering Unlimited and BoundedBytesPerSec boundary values.
/// Act: invoke BandwidthLimit::try_new across all cases.
/// Assert: invalid cases return exact error variants and valid cases expose matching mode() and bytes_per_sec().
#[test]
fn bandwidth_limit_enforces_mode_and_rate_bounds() {
    // Arrange
    let upload = OwnedSeedHostSettingsField::UploadBandwidthLimit;
    let download = OwnedSeedHostSettingsField::DownloadBandwidthLimit;

    // Act
    let unbounded_with_rate = BandwidthLimit::try_new(BandwidthLimitConstructorParams {
        field: upload,
        mode: BandwidthLimitMode::Unlimited,
        bytes_per_sec: Some(MIN_BANDWIDTH_BYTES_PER_SEC),
    });
    let bounded_missing = BandwidthLimit::try_new(BandwidthLimitConstructorParams {
        field: download,
        mode: BandwidthLimitMode::BoundedBytesPerSec,
        bytes_per_sec: None,
    });
    let bounded_below = BandwidthLimit::try_new(BandwidthLimitConstructorParams {
        field: upload,
        mode: BandwidthLimitMode::BoundedBytesPerSec,
        bytes_per_sec: Some(MIN_BANDWIDTH_BYTES_PER_SEC - 1),
    });
    let bounded_above = BandwidthLimit::try_new(BandwidthLimitConstructorParams {
        field: download,
        mode: BandwidthLimitMode::BoundedBytesPerSec,
        bytes_per_sec: Some(MAX_BANDWIDTH_BYTES_PER_SEC + 1),
    });
    let valid_unlimited = BandwidthLimit::try_new(BandwidthLimitConstructorParams {
        field: upload,
        mode: BandwidthLimitMode::Unlimited,
        bytes_per_sec: None,
    });
    let valid_min = BandwidthLimit::try_new(BandwidthLimitConstructorParams {
        field: upload,
        mode: BandwidthLimitMode::BoundedBytesPerSec,
        bytes_per_sec: Some(MIN_BANDWIDTH_BYTES_PER_SEC),
    });
    let valid_max = BandwidthLimit::try_new(BandwidthLimitConstructorParams {
        field: download,
        mode: BandwidthLimitMode::BoundedBytesPerSec,
        bytes_per_sec: Some(MAX_BANDWIDTH_BYTES_PER_SEC),
    });

    // Assert
    assert_eq!(
        unbounded_with_rate,
        Err(
            OwnedSeedHostSettingsError::UnboundedBandwidthCarriesRateLimit {
                field: upload,
                unexpected_bytes_per_sec: MIN_BANDWIDTH_BYTES_PER_SEC,
            }
        )
    );
    assert_eq!(
        bounded_missing,
        Err(OwnedSeedHostSettingsError::BandwidthRateOutOfBounds {
            field: download,
            actual_bytes_per_sec: None,
            min_bytes_per_sec: MIN_BANDWIDTH_BYTES_PER_SEC,
            max_bytes_per_sec: MAX_BANDWIDTH_BYTES_PER_SEC,
        })
    );
    assert_eq!(
        bounded_below,
        Err(OwnedSeedHostSettingsError::BandwidthRateOutOfBounds {
            field: upload,
            actual_bytes_per_sec: Some(MIN_BANDWIDTH_BYTES_PER_SEC - 1),
            min_bytes_per_sec: MIN_BANDWIDTH_BYTES_PER_SEC,
            max_bytes_per_sec: MAX_BANDWIDTH_BYTES_PER_SEC,
        })
    );
    assert_eq!(
        bounded_above,
        Err(OwnedSeedHostSettingsError::BandwidthRateOutOfBounds {
            field: download,
            actual_bytes_per_sec: Some(MAX_BANDWIDTH_BYTES_PER_SEC + 1),
            min_bytes_per_sec: MIN_BANDWIDTH_BYTES_PER_SEC,
            max_bytes_per_sec: MAX_BANDWIDTH_BYTES_PER_SEC,
        })
    );
    let unlimited = valid_unlimited.expect("Unlimited with None is valid");
    assert_eq!(
        (unlimited.mode(), unlimited.bytes_per_sec()),
        (BandwidthLimitMode::Unlimited, None)
    );
    let min = valid_min.expect("MIN_BANDWIDTH_BYTES_PER_SEC is valid");
    assert_eq!(
        (min.mode(), min.bytes_per_sec()),
        (
            BandwidthLimitMode::BoundedBytesPerSec,
            Some(MIN_BANDWIDTH_BYTES_PER_SEC)
        )
    );
    let max = valid_max.expect("MAX_BANDWIDTH_BYTES_PER_SEC is valid");
    assert_eq!(
        (max.mode(), max.bytes_per_sec()),
        (
            BandwidthLimitMode::BoundedBytesPerSec,
            Some(MAX_BANDWIDTH_BYTES_PER_SEC)
        )
    );
} // bandwidth_limit_enforces_mode_and_rate_bounds

/// Covers: RO-07, BRANCH-IDLE-CPU-LIMIT-UNBOUNDED-WITH-PERCENT-REFUSED, BRANCH-IDLE-CPU-LIMIT-OUT-OF-BOUNDS-REFUSED, BRANCH-IDLE-CPU-LIMIT-TRY-NEW-VALID
/// Contract: IdleCpuLimit::try_new refuses percentages under Unlimited, refuses None or out-of-range percentages under BoundedPercent, and admits Unlimited(None) and 1..=100.
/// Arrange: valid and invalid IdleCpuLimitConstructorParams covering Unlimited and BoundedPercent boundaries.
/// Act: invoke IdleCpuLimit::try_new across all cases.
/// Assert: invalid cases return exact error variants and valid cases expose matching mode() and max_percent().
#[test]
fn idle_cpu_limit_enforces_mode_and_percent_bounds() {
    // Arrange
    let unbounded_params = IdleCpuLimitConstructorParams {
        mode: IdleCpuLimitMode::Unlimited,
        max_percent: Some(50),
    };

    // Act
    let unbounded_with_pct = IdleCpuLimit::try_new(unbounded_params);
    let bounded_missing = IdleCpuLimit::try_new(IdleCpuLimitConstructorParams {
        mode: IdleCpuLimitMode::BoundedPercent,
        max_percent: None,
    });
    let bounded_zero = IdleCpuLimit::try_new(IdleCpuLimitConstructorParams {
        mode: IdleCpuLimitMode::BoundedPercent,
        max_percent: Some(0),
    });
    let bounded_above = IdleCpuLimit::try_new(IdleCpuLimitConstructorParams {
        mode: IdleCpuLimitMode::BoundedPercent,
        max_percent: Some(MAX_IDLE_CPU_PERCENT + 1),
    });
    let valid_unlimited = IdleCpuLimit::try_new(IdleCpuLimitConstructorParams {
        mode: IdleCpuLimitMode::Unlimited,
        max_percent: None,
    });
    let valid_min = IdleCpuLimit::try_new(IdleCpuLimitConstructorParams {
        mode: IdleCpuLimitMode::BoundedPercent,
        max_percent: Some(MIN_IDLE_CPU_PERCENT),
    });
    let valid_max = IdleCpuLimit::try_new(IdleCpuLimitConstructorParams {
        mode: IdleCpuLimitMode::BoundedPercent,
        max_percent: Some(MAX_IDLE_CPU_PERCENT),
    });

    // Assert
    assert_eq!(
        unbounded_with_pct,
        Err(
            OwnedSeedHostSettingsError::UnboundedIdleCpuCarriesPercentLimit {
                unexpected_percent: 50,
            }
        )
    );
    assert_eq!(
        bounded_missing,
        Err(OwnedSeedHostSettingsError::IdleCpuPercentOutOfBounds {
            actual_percent: None,
            min_percent: MIN_IDLE_CPU_PERCENT,
            max_percent: MAX_IDLE_CPU_PERCENT,
        })
    );
    assert_eq!(
        bounded_zero,
        Err(OwnedSeedHostSettingsError::IdleCpuPercentOutOfBounds {
            actual_percent: Some(0),
            min_percent: MIN_IDLE_CPU_PERCENT,
            max_percent: MAX_IDLE_CPU_PERCENT,
        })
    );
    assert_eq!(
        bounded_above,
        Err(OwnedSeedHostSettingsError::IdleCpuPercentOutOfBounds {
            actual_percent: Some(MAX_IDLE_CPU_PERCENT + 1),
            min_percent: MIN_IDLE_CPU_PERCENT,
            max_percent: MAX_IDLE_CPU_PERCENT,
        })
    );
    let unlimited = valid_unlimited.expect("Unlimited with None is valid");
    assert_eq!(
        (unlimited.mode(), unlimited.max_percent()),
        (IdleCpuLimitMode::Unlimited, None)
    );
    let min = valid_min.expect("MIN_IDLE_CPU_PERCENT is valid");
    assert_eq!(
        (min.mode(), min.max_percent()),
        (IdleCpuLimitMode::BoundedPercent, Some(MIN_IDLE_CPU_PERCENT))
    );
    let max = valid_max.expect("MAX_IDLE_CPU_PERCENT is valid");
    assert_eq!(
        (max.mode(), max.max_percent()),
        (IdleCpuLimitMode::BoundedPercent, Some(MAX_IDLE_CPU_PERCENT))
    );
} // idle_cpu_limit_enforces_mode_and_percent_bounds

/// Covers: ST-06, BRANCH-SCHEDULE-WINDOW-EMPTY-DAYS-REFUSED, BRANCH-SCHEDULE-WINDOW-INVALID-RANGE-REFUSED, BRANCH-SCHEDULE-WINDOW-TRY-NEW-VALID
/// Contract: SeedingScheduleWindow::try_new refuses empty days, start >= end, and end > MINUTES_PER_DAY, and admits non-empty half-open UTC intervals [start, end).
/// Arrange: empty-days, equal-bounds, reversed-bounds, over-day-bounds, and valid full-day schedule window params.
/// Act: invoke SeedingScheduleWindow::try_new across all cases.
/// Assert: invalid cases return exact error variants and the valid window exposes matching days(), start_minute_utc(), and end_minute_utc().
#[test]
fn schedule_window_enforces_days_and_utc_minute_interval() {
    // Arrange
    let monday = BTreeSet::from([ScheduleDayOfWeek::Monday]);

    // Act
    let empty_days = SeedingScheduleWindow::try_new(SeedingScheduleWindowConstructorParams {
        days: BTreeSet::new(),
        start_minute_utc: 0,
        end_minute_utc: 60,
    });
    let equal_range = SeedingScheduleWindow::try_new(SeedingScheduleWindowConstructorParams {
        days: monday.clone(),
        start_minute_utc: 120,
        end_minute_utc: 120,
    });
    let reversed_range = SeedingScheduleWindow::try_new(SeedingScheduleWindowConstructorParams {
        days: monday.clone(),
        start_minute_utc: 240,
        end_minute_utc: 120,
    });
    let over_day = SeedingScheduleWindow::try_new(SeedingScheduleWindowConstructorParams {
        days: monday.clone(),
        start_minute_utc: 0,
        end_minute_utc: MINUTES_PER_DAY + 1,
    });
    let valid = SeedingScheduleWindow::try_new(SeedingScheduleWindowConstructorParams {
        days: monday.clone(),
        start_minute_utc: 0,
        end_minute_utc: MINUTES_PER_DAY,
    });

    // Assert
    assert_eq!(
        empty_days,
        Err(OwnedSeedHostSettingsError::EmptyScheduleWindowDays)
    );
    assert_eq!(
        equal_range,
        Err(OwnedSeedHostSettingsError::InvalidScheduleWindowRange {
            start_minute_utc: 120,
            end_minute_utc: 120,
            minutes_per_day: MINUTES_PER_DAY,
        })
    );
    assert_eq!(
        reversed_range,
        Err(OwnedSeedHostSettingsError::InvalidScheduleWindowRange {
            start_minute_utc: 240,
            end_minute_utc: 120,
            minutes_per_day: MINUTES_PER_DAY,
        })
    );
    assert_eq!(
        over_day,
        Err(OwnedSeedHostSettingsError::InvalidScheduleWindowRange {
            start_minute_utc: 0,
            end_minute_utc: MINUTES_PER_DAY + 1,
            minutes_per_day: MINUTES_PER_DAY,
        })
    );
    let window = valid.expect("full-day window [0, 1440) is valid");
    assert_eq!(window.days(), &monday);
    assert_eq!(window.start_minute_utc(), 0);
    assert_eq!(window.end_minute_utc(), MINUTES_PER_DAY);
} // schedule_window_enforces_days_and_utc_minute_interval

/// Covers: XA-01
/// Contract: OwnedSeedHostSettingsError is Send + Sync + 'static, implements Display, surfaces SeedHostDeclarationError unchanged via Error::source, and returns None from Error::source on local refusal variants.
/// Arrange: a Declaration(EmptyAdmittedOperations) error and a RootDocumentNotObject error.
/// Act: check Send + Sync + 'static trait bounds, format via Display, and inspect Error::source.
/// Assert: Declaration source downcasts to the exact SeedHostDeclarationError, local variant source is None, and Display strings are non-empty.
#[test]
fn settings_error_is_thread_safe_and_preserves_declaration_source() {
    // Arrange
    fn assert_thread_safe<E: std::error::Error + Send + Sync + 'static>() {}
    let decl_err =
        OwnedSeedHostSettingsError::Declaration(SeedHostDeclarationError::EmptyAdmittedOperations);
    let local_err = OwnedSeedHostSettingsError::RootDocumentNotObject;

    // Act
    assert_thread_safe::<OwnedSeedHostSettingsError>();
    let decl_source = decl_err
        .source()
        .and_then(|src| src.downcast_ref::<SeedHostDeclarationError>());
    let local_source = local_err.source();
    let decl_display = decl_err.to_string();
    let local_display = local_err.to_string();

    // Assert
    assert_eq!(
        decl_source,
        Some(&SeedHostDeclarationError::EmptyAdmittedOperations)
    );
    assert!(local_source.is_none());
    assert!(!decl_display.is_empty());
    assert!(!local_display.is_empty());
} // settings_error_is_thread_safe_and_preserves_declaration_source
