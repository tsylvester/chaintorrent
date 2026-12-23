//! Unit tests covering `RO-07` limit descriptors, `SeedingScheduleWindow`, `SettingsLoopbackPort`, and `SettingsQuorumEndpointCount` in [`super`].

use chain_port::declaration::MIN_QUORUM_ENDPOINT_COUNT;
use redirect_port::declaration::{MAX_REDIRECT_LOOPBACK_PORT, MIN_REDIRECT_LOOPBACK_PORT};

use super::{
    BandwidthLimitDescriptor, BandwidthLimitMode, BytesPerSecondLimit,
    BytesPerSecondLimitConstructorParamsOverrides, IdleCpuLimitDescriptor, IdleCpuLimitMode,
    IdleCpuPercentLimit, IdleCpuPercentLimitConstructorParamsOverrides,
    MAX_BANDWIDTH_LIMIT_BYTES_PER_SEC, MAX_IDLE_CPU_PERCENT, MIN_BANDWIDTH_LIMIT_BYTES_PER_SEC,
    MIN_IDLE_CPU_PERCENT, MINUTES_PER_DAY, SeedingScheduleWindow,
    SeedingScheduleWindowConstructorParamsOverrides, SettingsBoundFieldKind,
    SettingsDeclarationError, SettingsLoopbackPort, SettingsLoopbackPortConstructorParamsOverrides,
    SettingsQuorumEndpointCount, SettingsQuorumEndpointCountConstructorParamsOverrides,
    build_bytes_per_second_limit, build_bytes_per_second_limit_constructor_params,
    build_idle_cpu_percent_limit, build_idle_cpu_percent_limit_constructor_params,
    build_seeding_schedule_window, build_seeding_schedule_window_constructor_params,
    build_settings_loopback_port, build_settings_loopback_port_constructor_params,
    build_settings_quorum_endpoint_count, build_settings_quorum_endpoint_count_constructor_params,
};

/// Covers: RO-07, BRANCH-BANDWIDTH-LIMIT-BELOW-MIN, BRANCH-BANDWIDTH-LIMIT-ABOVE-MAX, BRANCH-BANDWIDTH-LIMIT-VALID, BRANCH-BANDWIDTH-DESCRIPTOR-PROJECTIONS
/// Contract: BytesPerSecondLimit::try_new admits MIN_BANDWIDTH_LIMIT_BYTES_PER_SEC..=MAX_BANDWIDTH_LIMIT_BYTES_PER_SEC and refuses out-of-range values with exact BoundBelowMinimum/BoundExceedsMaximum errors; BandwidthLimitDescriptor projects Unlimited vs BoundedBytesPerSecond mode and optional limit.
/// Arrange: below-min, above-max, min-edge, max-edge, and default builder parameters plus Unlimited and BoundedBytesPerSecond descriptors.
/// Act: invoke BytesPerSecondLimit::try_new, get(), BandwidthLimitDescriptor::mode(), and max_bytes_per_second().
/// Assert: out-of-range inputs return exact whole errors, valid inputs expose exact get() values, and descriptors project exact mode and Option<BytesPerSecondLimit>.
#[test]
fn bandwidth_limit_and_descriptor_enforce_ro07_bounds_and_projections() {
    // Arrange
    let below_params = build_bytes_per_second_limit_constructor_params(
        BytesPerSecondLimitConstructorParamsOverrides {
            max_bytes_per_second: Some(MIN_BANDWIDTH_LIMIT_BYTES_PER_SEC - 1),
        },
    );
    let above_params = build_bytes_per_second_limit_constructor_params(
        BytesPerSecondLimitConstructorParamsOverrides {
            max_bytes_per_second: Some(MAX_BANDWIDTH_LIMIT_BYTES_PER_SEC + 1),
        },
    );
    let min_params = build_bytes_per_second_limit_constructor_params(
        BytesPerSecondLimitConstructorParamsOverrides {
            max_bytes_per_second: Some(MIN_BANDWIDTH_LIMIT_BYTES_PER_SEC),
        },
    );
    let max_params = build_bytes_per_second_limit_constructor_params(
        BytesPerSecondLimitConstructorParamsOverrides {
            max_bytes_per_second: Some(MAX_BANDWIDTH_LIMIT_BYTES_PER_SEC),
        },
    );
    let built = build_bytes_per_second_limit(Default::default());

    // Act
    let below_res = BytesPerSecondLimit::try_new(below_params);
    let above_res = BytesPerSecondLimit::try_new(above_params);
    let min_res = BytesPerSecondLimit::try_new(min_params);
    let max_res = BytesPerSecondLimit::try_new(max_params);
    let unlimited = BandwidthLimitDescriptor::Unlimited;
    let bounded = BandwidthLimitDescriptor::BoundedBytesPerSecond {
        max_bytes_per_second: built,
    };

    // Assert
    assert_eq!(
        below_res,
        Err(SettingsDeclarationError::BoundBelowMinimum {
            field: SettingsBoundFieldKind::BandwidthBytesPerSecond,
            actual: MIN_BANDWIDTH_LIMIT_BYTES_PER_SEC - 1,
            min_allowed: MIN_BANDWIDTH_LIMIT_BYTES_PER_SEC,
        })
    );
    assert_eq!(
        above_res,
        Err(SettingsDeclarationError::BoundExceedsMaximum {
            field: SettingsBoundFieldKind::BandwidthBytesPerSecond,
            actual: MAX_BANDWIDTH_LIMIT_BYTES_PER_SEC + 1,
            max_allowed: MAX_BANDWIDTH_LIMIT_BYTES_PER_SEC,
        })
    );
    assert_eq!(
        min_res.expect("min edge valid").get(),
        MIN_BANDWIDTH_LIMIT_BYTES_PER_SEC
    );
    assert_eq!(
        max_res.expect("max edge valid").get(),
        MAX_BANDWIDTH_LIMIT_BYTES_PER_SEC
    );
    assert_eq!(unlimited.mode(), BandwidthLimitMode::Unlimited);
    assert_eq!(unlimited.max_bytes_per_second(), None);
    assert_eq!(bounded.mode(), BandwidthLimitMode::BoundedBytesPerSecond);
    assert_eq!(bounded.max_bytes_per_second(), Some(built));
} // bandwidth_limit_and_descriptor_enforce_ro07_bounds_and_projections

/// Covers: RO-07, BRANCH-IDLE-CPU-PERCENT-BELOW-MIN, BRANCH-IDLE-CPU-PERCENT-ABOVE-MAX, BRANCH-IDLE-CPU-PERCENT-VALID, BRANCH-IDLE-CPU-DESCRIPTOR-PROJECTIONS
/// Contract: IdleCpuPercentLimit::try_new admits 1..=100 and refuses 0 or >100 with exact BoundBelowMinimum/BoundExceedsMaximum errors; IdleCpuLimitDescriptor projects Unlimited vs BoundedPercent.
/// Arrange: 0%, 101%, 1%, 100%, and default built limit plus Unlimited and BoundedPercent descriptors.
/// Act: invoke IdleCpuPercentLimit::try_new, get(), IdleCpuLimitDescriptor::mode(), and max_percent().
/// Assert: out-of-range inputs return exact whole errors, valid inputs expose exact get() values, and descriptors project exact mode and Option<IdleCpuPercentLimit>.
#[test]
fn idle_cpu_limit_and_descriptor_enforce_ro07_bounds_and_projections() {
    // Arrange
    let zero_params = build_idle_cpu_percent_limit_constructor_params(
        IdleCpuPercentLimitConstructorParamsOverrides {
            max_percent: Some(0),
        },
    );
    let over_params = build_idle_cpu_percent_limit_constructor_params(
        IdleCpuPercentLimitConstructorParamsOverrides {
            max_percent: Some(101),
        },
    );
    let min_params = build_idle_cpu_percent_limit_constructor_params(
        IdleCpuPercentLimitConstructorParamsOverrides {
            max_percent: Some(MIN_IDLE_CPU_PERCENT),
        },
    );
    let max_params = build_idle_cpu_percent_limit_constructor_params(
        IdleCpuPercentLimitConstructorParamsOverrides {
            max_percent: Some(MAX_IDLE_CPU_PERCENT),
        },
    );
    let built = build_idle_cpu_percent_limit(Default::default());

    // Act
    let zero_res = IdleCpuPercentLimit::try_new(zero_params);
    let over_res = IdleCpuPercentLimit::try_new(over_params);
    let min_res = IdleCpuPercentLimit::try_new(min_params);
    let max_res = IdleCpuPercentLimit::try_new(max_params);
    let unlimited = IdleCpuLimitDescriptor::Unlimited;
    let bounded = IdleCpuLimitDescriptor::BoundedPercent { max_percent: built };

    // Assert
    assert_eq!(
        zero_res,
        Err(SettingsDeclarationError::BoundBelowMinimum {
            field: SettingsBoundFieldKind::IdleCpuPercent,
            actual: 0,
            min_allowed: u64::from(MIN_IDLE_CPU_PERCENT),
        })
    );
    assert_eq!(
        over_res,
        Err(SettingsDeclarationError::BoundExceedsMaximum {
            field: SettingsBoundFieldKind::IdleCpuPercent,
            actual: 101,
            max_allowed: u64::from(MAX_IDLE_CPU_PERCENT),
        })
    );
    assert_eq!(min_res.expect("min edge valid").get(), MIN_IDLE_CPU_PERCENT);
    assert_eq!(max_res.expect("max edge valid").get(), MAX_IDLE_CPU_PERCENT);
    assert_eq!(unlimited.mode(), IdleCpuLimitMode::Unlimited);
    assert_eq!(unlimited.max_percent(), None);
    assert_eq!(bounded.mode(), IdleCpuLimitMode::BoundedPercent);
    assert_eq!(bounded.max_percent(), Some(built));
} // idle_cpu_limit_and_descriptor_enforce_ro07_bounds_and_projections

/// Covers: ST-01, BRANCH-SCHEDULE-WINDOW-EXCEEDS-DAY, BRANCH-SCHEDULE-WINDOW-INVALID-ORDER, BRANCH-SCHEDULE-WINDOW-VALID
/// Contract: SeedingScheduleWindow::try_new refuses end_minute_of_day > MINUTES_PER_DAY with ScheduleWindowExceedsDay, refuses start >= end with ScheduleWindowInvalidOrder, and admits valid windows exposing exact start, end, and duration_minutes.
/// Arrange: exceeds-day params (end = 1441), equal-order params (60..60), inverted-order params (420..60), full-day valid params (0..1440), and default built window.
/// Act: invoke SeedingScheduleWindow::try_new and getters on each case.
/// Assert: invalid cases return exact whole errors and valid windows return exact start_minute_of_day, end_minute_of_day, and duration_minutes.
#[test]
fn seeding_schedule_window_enforces_day_bounds_and_strict_ordering() {
    // Arrange
    let exceeds_day = build_seeding_schedule_window_constructor_params(
        SeedingScheduleWindowConstructorParamsOverrides {
            start_minute_of_day: Some(0),
            end_minute_of_day: Some(MINUTES_PER_DAY + 1),
        },
    );
    let empty_window = build_seeding_schedule_window_constructor_params(
        SeedingScheduleWindowConstructorParamsOverrides {
            start_minute_of_day: Some(120),
            end_minute_of_day: Some(120),
        },
    );
    let inverted_window = build_seeding_schedule_window_constructor_params(
        SeedingScheduleWindowConstructorParamsOverrides {
            start_minute_of_day: Some(300),
            end_minute_of_day: Some(120),
        },
    );
    let full_day = build_seeding_schedule_window_constructor_params(
        SeedingScheduleWindowConstructorParamsOverrides {
            start_minute_of_day: Some(0),
            end_minute_of_day: Some(MINUTES_PER_DAY),
        },
    );

    // Act
    let exceeds_res = SeedingScheduleWindow::try_new(exceeds_day);
    let empty_res = SeedingScheduleWindow::try_new(empty_window);
    let inverted_res = SeedingScheduleWindow::try_new(inverted_window);
    let full_res = SeedingScheduleWindow::try_new(full_day);
    let built = build_seeding_schedule_window(Default::default());

    // Assert
    assert_eq!(
        exceeds_res,
        Err(SettingsDeclarationError::ScheduleWindowExceedsDay {
            end_minute_of_day: MINUTES_PER_DAY + 1,
            max_minutes: MINUTES_PER_DAY,
        })
    );
    assert_eq!(
        empty_res,
        Err(SettingsDeclarationError::ScheduleWindowInvalidOrder {
            start_minute_of_day: 120,
            end_minute_of_day: 120,
        })
    );
    assert_eq!(
        inverted_res,
        Err(SettingsDeclarationError::ScheduleWindowInvalidOrder {
            start_minute_of_day: 300,
            end_minute_of_day: 120,
        })
    );
    let full = full_res.expect("full day window valid");
    assert_eq!(full.start_minute_of_day(), 0);
    assert_eq!(full.end_minute_of_day(), MINUTES_PER_DAY);
    assert_eq!(full.duration_minutes(), MINUTES_PER_DAY);
    assert_eq!(built.start_minute_of_day(), 60);
    assert_eq!(built.end_minute_of_day(), 420);
    assert_eq!(built.duration_minutes(), 360);
} // seeding_schedule_window_enforces_day_bounds_and_strict_ordering

/// Covers: ST-01, BRANCH-LOOPBACK-PORT-OUT-OF-BOUNDS, BRANCH-LOOPBACK-PORT-VALID, BRANCH-QUORUM-ENDPOINT-COUNT-BELOW-MIN, BRANCH-QUORUM-ENDPOINT-COUNT-ABOVE-MAX, BRANCH-QUORUM-ENDPOINT-COUNT-VALID
/// Contract: SettingsLoopbackPort enforces MIN_REDIRECT_LOOPBACK_PORT..=MAX_REDIRECT_LOOPBACK_PORT and SettingsQuorumEndpointCount enforces MIN_QUORUM_ENDPOINT_COUNT..=16.
/// Arrange: out-of-bounds and boundary values for loopback port (0, 1023, 1024, 65535) and quorum endpoint count (2, 17, 3, 16).
/// Act: invoke SettingsLoopbackPort::try_new and SettingsQuorumEndpointCount::try_new plus builders.
/// Assert: out-of-bounds inputs return exact BoundBelowMinimum/BoundExceedsMaximum errors and valid inputs expose exact get() values.
#[test]
fn loopback_port_and_quorum_endpoint_count_enforce_upstream_bounds() {
    // Arrange
    let port_zero = build_settings_loopback_port_constructor_params(
        SettingsLoopbackPortConstructorParamsOverrides { port: Some(0) },
    );
    let port_priv = build_settings_loopback_port_constructor_params(
        SettingsLoopbackPortConstructorParamsOverrides {
            port: Some(MIN_REDIRECT_LOOPBACK_PORT - 1),
        },
    );
    let port_min = build_settings_loopback_port_constructor_params(
        SettingsLoopbackPortConstructorParamsOverrides {
            port: Some(MIN_REDIRECT_LOOPBACK_PORT),
        },
    );
    let port_max = build_settings_loopback_port_constructor_params(
        SettingsLoopbackPortConstructorParamsOverrides {
            port: Some(MAX_REDIRECT_LOOPBACK_PORT),
        },
    );
    let quorum_low = build_settings_quorum_endpoint_count_constructor_params(
        SettingsQuorumEndpointCountConstructorParamsOverrides {
            endpoint_count: Some(MIN_QUORUM_ENDPOINT_COUNT - 1),
        },
    );
    let quorum_high = build_settings_quorum_endpoint_count_constructor_params(
        SettingsQuorumEndpointCountConstructorParamsOverrides {
            endpoint_count: Some(17),
        },
    );
    let quorum_max = build_settings_quorum_endpoint_count_constructor_params(
        SettingsQuorumEndpointCountConstructorParamsOverrides {
            endpoint_count: Some(16),
        },
    );

    // Act
    let port_zero_res = SettingsLoopbackPort::try_new(port_zero);
    let port_priv_res = SettingsLoopbackPort::try_new(port_priv);
    let port_min_res = SettingsLoopbackPort::try_new(port_min);
    let port_max_res = SettingsLoopbackPort::try_new(port_max);
    let built_port = build_settings_loopback_port(Default::default());
    let quorum_low_res = SettingsQuorumEndpointCount::try_new(quorum_low);
    let quorum_high_res = SettingsQuorumEndpointCount::try_new(quorum_high);
    let quorum_max_res = SettingsQuorumEndpointCount::try_new(quorum_max);
    let built_quorum = build_settings_quorum_endpoint_count(Default::default());

    // Assert
    assert_eq!(
        port_zero_res,
        Err(SettingsDeclarationError::BoundBelowMinimum {
            field: SettingsBoundFieldKind::LoopbackPort,
            actual: 0,
            min_allowed: u64::from(MIN_REDIRECT_LOOPBACK_PORT),
        })
    );
    assert_eq!(
        port_priv_res,
        Err(SettingsDeclarationError::BoundBelowMinimum {
            field: SettingsBoundFieldKind::LoopbackPort,
            actual: u64::from(MIN_REDIRECT_LOOPBACK_PORT - 1),
            min_allowed: u64::from(MIN_REDIRECT_LOOPBACK_PORT),
        })
    );
    assert_eq!(
        port_min_res.expect("min port valid").get(),
        MIN_REDIRECT_LOOPBACK_PORT
    );
    assert_eq!(
        port_max_res.expect("max port valid").get(),
        MAX_REDIRECT_LOOPBACK_PORT
    );
    assert_eq!(built_port.get(), 18_080);
    assert_eq!(
        quorum_low_res,
        Err(SettingsDeclarationError::BoundBelowMinimum {
            field: SettingsBoundFieldKind::QuorumEndpointCount,
            actual: u64::from(MIN_QUORUM_ENDPOINT_COUNT - 1),
            min_allowed: u64::from(MIN_QUORUM_ENDPOINT_COUNT),
        })
    );
    assert_eq!(
        quorum_high_res,
        Err(SettingsDeclarationError::BoundExceedsMaximum {
            field: SettingsBoundFieldKind::QuorumEndpointCount,
            actual: 17,
            max_allowed: 16,
        })
    );
    assert_eq!(quorum_max_res.expect("max quorum valid").get(), 16);
    assert_eq!(built_quorum.get(), MIN_QUORUM_ENDPOINT_COUNT);
} // loopback_port_and_quorum_endpoint_count_enforce_upstream_bounds
