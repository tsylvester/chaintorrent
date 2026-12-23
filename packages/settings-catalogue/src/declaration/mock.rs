//! Reusable `test-support` builders (`*Overrides` and `build_*`) and standalone function mocks for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use platform_paths_port::declaration::StoreRootKind;

use super::interface::{
    AdapterDeadlinesAndRetriesConfig, AdapterDeadlinesAndRetriesConfigConstructorParams,
    BytesPerSecondLimit, BytesPerSecondLimitConstructorParams, ConsentItemIdentifier,
    HedgedResolutionTimingConfig, HedgedResolutionTimingConfigConstructorParams,
    IdleCpuPercentLimit, IdleCpuPercentLimitConstructorParams, PeerConnectionLimitsConfig,
    PeerConnectionLimitsConfigConstructorParams, PreParseIntakeBoundsConfig,
    PreParseIntakeBoundsConfigConstructorParams, SETTINGS_CATALOGUE_COUNT, SeedingScheduleWindow,
    SeedingScheduleWindowConstructorParams, SettingApplyModeIdentifier, SettingCatalogueEntry,
    SettingCategoryIdentifier, SettingDefaultValue, SettingExposureIdentifier, SettingIdentifier,
    SettingScopeIdentifier, SettingValueDomainKind, SettingsLoopbackPort,
    SettingsLoopbackPortConstructorParams, SettingsQuorumEndpointCount,
    SettingsQuorumEndpointCountConstructorParams, WorkerPoolSizesConfig,
    WorkerPoolSizesConfigConstructorParams,
};
use super::{build_default_settings_catalogue_snapshot, catalogue_entries};

const DEFAULT_BANDWIDTH_BYTES_PER_SEC: u64 = 1_048_576;
const DEFAULT_IDLE_CPU_PERCENT: u8 = 25;
const DEFAULT_SCHEDULE_START_MINUTE: u16 = 60;
const DEFAULT_SCHEDULE_END_MINUTE: u16 = 420;
const DEFAULT_LOOPBACK_PORT: u16 = 18_080;
const DEFAULT_QUORUM_ENDPOINT_COUNT: u8 = 3;
const DEFAULT_HEDGED_STAGE_DELAY_MILLIS: u64 = 150;
const DEFAULT_HEDGED_SOURCE_DEADLINE_MILLIS: u64 = 5_000;
const DEFAULT_STAGE_FIVE_GRANT_WAIT_MILLIS: u64 = 15_000;
const DEFAULT_MAX_GLOBAL_PEERS: u16 = 128;
const DEFAULT_MAX_PEERS_PER_SWARM: u16 = 32;
const DEFAULT_ATTEMPT_WORKERS: u16 = 8;
const DEFAULT_DECRYPTION_WORKERS: u16 = 4;
const DEFAULT_MAX_CONCURRENT_JOBS: u16 = 16;
const DEFAULT_SETTINGS_DOCUMENT_MAX_BYTES: u32 = 262_144;
const DEFAULT_IPC_FRAME_MAX_BYTES: u32 = 262_144;
const DEFAULT_LOOPBACK_REQUEST_MAX_BYTES: u32 = 32_768;
const DEFAULT_ADAPTER_DEADLINE_MILLIS: u64 = 10_000;
const DEFAULT_ADAPTER_MAX_RETRY_ATTEMPTS: u8 = 3;
const DEFAULT_ADAPTER_RETRY_BASE_BACKOFF_MILLIS: u64 = 250;
const DEFAULT_SHUTDOWN_DRAIN_DEADLINE_MILLIS: u64 = 15_000;

/// Optional field overrides for [`build_bytes_per_second_limit_constructor_params`] and [`build_bytes_per_second_limit`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BytesPerSecondLimitConstructorParamsOverrides {
    /// Optional replacement bytes-per-second ceiling.
    pub max_bytes_per_second: Option<u64>,
}

/// Builds a valid [`BytesPerSecondLimitConstructorParams`] defaulting to `1_048_576` B/s.
#[must_use]
pub fn build_bytes_per_second_limit_constructor_params(
    overrides: BytesPerSecondLimitConstructorParamsOverrides,
) -> BytesPerSecondLimitConstructorParams {
    BytesPerSecondLimitConstructorParams {
        max_bytes_per_second: overrides
            .max_bytes_per_second
            .unwrap_or(DEFAULT_BANDWIDTH_BYTES_PER_SEC),
    }
}

/// Builds a validated [`BytesPerSecondLimit`] via [`BytesPerSecondLimit::try_new`].
#[must_use]
pub fn build_bytes_per_second_limit(
    overrides: BytesPerSecondLimitConstructorParamsOverrides,
) -> BytesPerSecondLimit {
    BytesPerSecondLimit::try_new(build_bytes_per_second_limit_constructor_params(overrides))
        .expect("built BytesPerSecondLimitConstructorParams satisfy declared bandwidth bounds")
}

/// Optional field overrides for [`build_idle_cpu_percent_limit_constructor_params`] and [`build_idle_cpu_percent_limit`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdleCpuPercentLimitConstructorParamsOverrides {
    /// Optional replacement idle-CPU percentage ceiling.
    pub max_percent: Option<u8>,
}

/// Builds a valid [`IdleCpuPercentLimitConstructorParams`] defaulting to `25%`.
#[must_use]
pub fn build_idle_cpu_percent_limit_constructor_params(
    overrides: IdleCpuPercentLimitConstructorParamsOverrides,
) -> IdleCpuPercentLimitConstructorParams {
    IdleCpuPercentLimitConstructorParams {
        max_percent: overrides.max_percent.unwrap_or(DEFAULT_IDLE_CPU_PERCENT),
    }
}

/// Builds a validated [`IdleCpuPercentLimit`] via [`IdleCpuPercentLimit::try_new`].
#[must_use]
pub fn build_idle_cpu_percent_limit(
    overrides: IdleCpuPercentLimitConstructorParamsOverrides,
) -> IdleCpuPercentLimit {
    IdleCpuPercentLimit::try_new(build_idle_cpu_percent_limit_constructor_params(overrides))
        .expect("built IdleCpuPercentLimitConstructorParams satisfy declared percentage bounds")
}

/// Optional field overrides for [`build_seeding_schedule_window_constructor_params`] and [`build_seeding_schedule_window`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedingScheduleWindowConstructorParamsOverrides {
    /// Optional replacement start minute of day.
    pub start_minute_of_day: Option<u16>,
    /// Optional replacement end minute of day.
    pub end_minute_of_day: Option<u16>,
}

/// Builds a valid [`SeedingScheduleWindowConstructorParams`] defaulting to `01:00..07:00` (`60..420`).
#[must_use]
pub fn build_seeding_schedule_window_constructor_params(
    overrides: SeedingScheduleWindowConstructorParamsOverrides,
) -> SeedingScheduleWindowConstructorParams {
    SeedingScheduleWindowConstructorParams {
        start_minute_of_day: overrides
            .start_minute_of_day
            .unwrap_or(DEFAULT_SCHEDULE_START_MINUTE),
        end_minute_of_day: overrides
            .end_minute_of_day
            .unwrap_or(DEFAULT_SCHEDULE_END_MINUTE),
    }
}

/// Builds a validated [`SeedingScheduleWindow`] via [`SeedingScheduleWindow::try_new`].
#[must_use]
pub fn build_seeding_schedule_window(
    overrides: SeedingScheduleWindowConstructorParamsOverrides,
) -> SeedingScheduleWindow {
    SeedingScheduleWindow::try_new(build_seeding_schedule_window_constructor_params(overrides))
        .expect("built SeedingScheduleWindowConstructorParams satisfy declared day-window bounds")
}

/// Optional field overrides for [`build_settings_loopback_port_constructor_params`] and [`build_settings_loopback_port`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SettingsLoopbackPortConstructorParamsOverrides {
    /// Optional replacement unprivileged loopback port.
    pub port: Option<u16>,
}

/// Builds a valid [`SettingsLoopbackPortConstructorParams`] defaulting to port `18_080`.
#[must_use]
pub fn build_settings_loopback_port_constructor_params(
    overrides: SettingsLoopbackPortConstructorParamsOverrides,
) -> SettingsLoopbackPortConstructorParams {
    SettingsLoopbackPortConstructorParams {
        port: overrides.port.unwrap_or(DEFAULT_LOOPBACK_PORT),
    }
}

/// Builds a validated [`SettingsLoopbackPort`] via [`SettingsLoopbackPort::try_new`].
#[must_use]
pub fn build_settings_loopback_port(
    overrides: SettingsLoopbackPortConstructorParamsOverrides,
) -> SettingsLoopbackPort {
    SettingsLoopbackPort::try_new(build_settings_loopback_port_constructor_params(overrides))
        .expect("built SettingsLoopbackPortConstructorParams satisfy declared loopback port bounds")
}

/// Optional field overrides for [`build_settings_quorum_endpoint_count_constructor_params`] and [`build_settings_quorum_endpoint_count`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SettingsQuorumEndpointCountConstructorParamsOverrides {
    /// Optional replacement quorum endpoint count.
    pub endpoint_count: Option<u8>,
}

/// Builds a valid [`SettingsQuorumEndpointCountConstructorParams`] defaulting to `3` endpoints.
#[must_use]
pub fn build_settings_quorum_endpoint_count_constructor_params(
    overrides: SettingsQuorumEndpointCountConstructorParamsOverrides,
) -> SettingsQuorumEndpointCountConstructorParams {
    SettingsQuorumEndpointCountConstructorParams {
        endpoint_count: overrides
            .endpoint_count
            .unwrap_or(DEFAULT_QUORUM_ENDPOINT_COUNT),
    }
}

/// Builds a validated [`SettingsQuorumEndpointCount`] via [`SettingsQuorumEndpointCount::try_new`].
#[must_use]
pub fn build_settings_quorum_endpoint_count(
    overrides: SettingsQuorumEndpointCountConstructorParamsOverrides,
) -> SettingsQuorumEndpointCount {
    SettingsQuorumEndpointCount::try_new(build_settings_quorum_endpoint_count_constructor_params(
        overrides,
    ))
    .expect("built SettingsQuorumEndpointCountConstructorParams satisfy declared quorum bounds")
}

/// Optional field overrides for [`build_hedged_resolution_timing_config_constructor_params`] and [`build_hedged_resolution_timing_config`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HedgedResolutionTimingConfigConstructorParamsOverrides {
    /// Optional replacement stage delay in milliseconds.
    pub stage_delay_millis: Option<u64>,
    /// Optional replacement source deadline in milliseconds.
    pub source_deadline_millis: Option<u64>,
    /// Optional replacement Stage-5 grant wait in milliseconds.
    pub stage_five_grant_wait_millis: Option<u64>,
}

/// Builds a valid [`HedgedResolutionTimingConfigConstructorParams`].
#[must_use]
pub fn build_hedged_resolution_timing_config_constructor_params(
    overrides: HedgedResolutionTimingConfigConstructorParamsOverrides,
) -> HedgedResolutionTimingConfigConstructorParams {
    HedgedResolutionTimingConfigConstructorParams {
        stage_delay_millis: overrides
            .stage_delay_millis
            .unwrap_or(DEFAULT_HEDGED_STAGE_DELAY_MILLIS),
        source_deadline_millis: overrides
            .source_deadline_millis
            .unwrap_or(DEFAULT_HEDGED_SOURCE_DEADLINE_MILLIS),
        stage_five_grant_wait_millis: overrides
            .stage_five_grant_wait_millis
            .unwrap_or(DEFAULT_STAGE_FIVE_GRANT_WAIT_MILLIS),
    }
}

/// Builds a validated [`HedgedResolutionTimingConfig`] via [`HedgedResolutionTimingConfig::try_new`].
#[must_use]
pub fn build_hedged_resolution_timing_config(
    overrides: HedgedResolutionTimingConfigConstructorParamsOverrides,
) -> HedgedResolutionTimingConfig {
    HedgedResolutionTimingConfig::try_new(build_hedged_resolution_timing_config_constructor_params(
        overrides,
    ))
    .expect("built HedgedResolutionTimingConfigConstructorParams satisfy declared timing bounds")
}

/// Optional field overrides for [`build_peer_connection_limits_config_constructor_params`] and [`build_peer_connection_limits_config`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerConnectionLimitsConfigConstructorParamsOverrides {
    /// Optional replacement global peer connection limit.
    pub max_global_peers: Option<u16>,
    /// Optional replacement per-swarm peer connection limit.
    pub max_peers_per_swarm: Option<u16>,
}

/// Builds a valid [`PeerConnectionLimitsConfigConstructorParams`].
#[must_use]
pub fn build_peer_connection_limits_config_constructor_params(
    overrides: PeerConnectionLimitsConfigConstructorParamsOverrides,
) -> PeerConnectionLimitsConfigConstructorParams {
    PeerConnectionLimitsConfigConstructorParams {
        max_global_peers: overrides
            .max_global_peers
            .unwrap_or(DEFAULT_MAX_GLOBAL_PEERS),
        max_peers_per_swarm: overrides
            .max_peers_per_swarm
            .unwrap_or(DEFAULT_MAX_PEERS_PER_SWARM),
    }
}

/// Builds a validated [`PeerConnectionLimitsConfig`] via [`PeerConnectionLimitsConfig::try_new`].
#[must_use]
pub fn build_peer_connection_limits_config(
    overrides: PeerConnectionLimitsConfigConstructorParamsOverrides,
) -> PeerConnectionLimitsConfig {
    PeerConnectionLimitsConfig::try_new(build_peer_connection_limits_config_constructor_params(
        overrides,
    ))
    .expect("built PeerConnectionLimitsConfigConstructorParams satisfy declared peer bounds")
}

/// Optional field overrides for [`build_worker_pool_sizes_config_constructor_params`] and [`build_worker_pool_sizes_config`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorkerPoolSizesConfigConstructorParamsOverrides {
    /// Optional replacement attempt worker count.
    pub attempt_workers: Option<u16>,
    /// Optional replacement decryption worker count.
    pub decryption_workers: Option<u16>,
    /// Optional replacement maximum concurrent jobs.
    pub max_concurrent_jobs: Option<u16>,
}

/// Builds a valid [`WorkerPoolSizesConfigConstructorParams`].
#[must_use]
pub fn build_worker_pool_sizes_config_constructor_params(
    overrides: WorkerPoolSizesConfigConstructorParamsOverrides,
) -> WorkerPoolSizesConfigConstructorParams {
    WorkerPoolSizesConfigConstructorParams {
        attempt_workers: overrides.attempt_workers.unwrap_or(DEFAULT_ATTEMPT_WORKERS),
        decryption_workers: overrides
            .decryption_workers
            .unwrap_or(DEFAULT_DECRYPTION_WORKERS),
        max_concurrent_jobs: overrides
            .max_concurrent_jobs
            .unwrap_or(DEFAULT_MAX_CONCURRENT_JOBS),
    }
}

/// Builds a validated [`WorkerPoolSizesConfig`] via [`WorkerPoolSizesConfig::try_new`].
#[must_use]
pub fn build_worker_pool_sizes_config(
    overrides: WorkerPoolSizesConfigConstructorParamsOverrides,
) -> WorkerPoolSizesConfig {
    WorkerPoolSizesConfig::try_new(build_worker_pool_sizes_config_constructor_params(overrides))
        .expect("built WorkerPoolSizesConfigConstructorParams satisfy declared worker bounds")
}

/// Optional field overrides for [`build_pre_parse_intake_bounds_config_constructor_params`] and [`build_pre_parse_intake_bounds_config`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PreParseIntakeBoundsConfigConstructorParamsOverrides {
    /// Optional replacement settings document byte ceiling.
    pub settings_document_max_bytes: Option<u32>,
    /// Optional replacement IPC frame byte ceiling.
    pub ipc_frame_max_bytes: Option<u32>,
    /// Optional replacement loopback request byte ceiling.
    pub loopback_request_max_bytes: Option<u32>,
}

/// Builds a valid [`PreParseIntakeBoundsConfigConstructorParams`].
#[must_use]
pub fn build_pre_parse_intake_bounds_config_constructor_params(
    overrides: PreParseIntakeBoundsConfigConstructorParamsOverrides,
) -> PreParseIntakeBoundsConfigConstructorParams {
    PreParseIntakeBoundsConfigConstructorParams {
        settings_document_max_bytes: overrides
            .settings_document_max_bytes
            .unwrap_or(DEFAULT_SETTINGS_DOCUMENT_MAX_BYTES),
        ipc_frame_max_bytes: overrides
            .ipc_frame_max_bytes
            .unwrap_or(DEFAULT_IPC_FRAME_MAX_BYTES),
        loopback_request_max_bytes: overrides
            .loopback_request_max_bytes
            .unwrap_or(DEFAULT_LOOPBACK_REQUEST_MAX_BYTES),
    }
}

/// Builds a validated [`PreParseIntakeBoundsConfig`] via [`PreParseIntakeBoundsConfig::try_new`].
#[must_use]
pub fn build_pre_parse_intake_bounds_config(
    overrides: PreParseIntakeBoundsConfigConstructorParamsOverrides,
) -> PreParseIntakeBoundsConfig {
    PreParseIntakeBoundsConfig::try_new(build_pre_parse_intake_bounds_config_constructor_params(
        overrides,
    ))
    .expect("built PreParseIntakeBoundsConfigConstructorParams satisfy declared intake bounds")
}

/// Optional field overrides for [`build_adapter_deadlines_and_retries_config_constructor_params`] and [`build_adapter_deadlines_and_retries_config`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdapterDeadlinesAndRetriesConfigConstructorParamsOverrides {
    /// Optional replacement adapter deadline in milliseconds.
    pub adapter_deadline_millis: Option<u64>,
    /// Optional replacement maximum retry attempts.
    pub max_retry_attempts: Option<u8>,
    /// Optional replacement base retry backoff in milliseconds.
    pub retry_base_backoff_millis: Option<u64>,
    /// Optional replacement shutdown drain deadline in milliseconds.
    pub shutdown_drain_deadline_millis: Option<u64>,
}

/// Builds a valid [`AdapterDeadlinesAndRetriesConfigConstructorParams`].
#[must_use]
pub fn build_adapter_deadlines_and_retries_config_constructor_params(
    overrides: AdapterDeadlinesAndRetriesConfigConstructorParamsOverrides,
) -> AdapterDeadlinesAndRetriesConfigConstructorParams {
    AdapterDeadlinesAndRetriesConfigConstructorParams {
        adapter_deadline_millis: overrides
            .adapter_deadline_millis
            .unwrap_or(DEFAULT_ADAPTER_DEADLINE_MILLIS),
        max_retry_attempts: overrides
            .max_retry_attempts
            .unwrap_or(DEFAULT_ADAPTER_MAX_RETRY_ATTEMPTS),
        retry_base_backoff_millis: overrides
            .retry_base_backoff_millis
            .unwrap_or(DEFAULT_ADAPTER_RETRY_BASE_BACKOFF_MILLIS),
        shutdown_drain_deadline_millis: overrides
            .shutdown_drain_deadline_millis
            .unwrap_or(DEFAULT_SHUTDOWN_DRAIN_DEADLINE_MILLIS),
    }
}

/// Builds a validated [`AdapterDeadlinesAndRetriesConfig`] via [`AdapterDeadlinesAndRetriesConfig::try_new`].
#[must_use]
pub fn build_adapter_deadlines_and_retries_config(
    overrides: AdapterDeadlinesAndRetriesConfigConstructorParamsOverrides,
) -> AdapterDeadlinesAndRetriesConfig {
    AdapterDeadlinesAndRetriesConfig::try_new(
        build_adapter_deadlines_and_retries_config_constructor_params(overrides),
    )
    .expect("built AdapterDeadlinesAndRetriesConfigConstructorParams satisfy declared retry bounds")
}

/// Optional field overrides for [`build_setting_catalogue_entry`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SettingCatalogueEntryOverrides {
    /// Optional replacement [`SettingIdentifier`].
    pub identifier: Option<SettingIdentifier>,
    /// Optional replacement [`SettingCategoryIdentifier`].
    pub category: Option<SettingCategoryIdentifier>,
    /// Optional replacement [`SettingScopeIdentifier`].
    pub scope: Option<SettingScopeIdentifier>,
    /// Optional replacement [`SettingApplyModeIdentifier`].
    pub apply_mode: Option<SettingApplyModeIdentifier>,
    /// Optional replacement [`SettingExposureIdentifier`].
    pub exposure: Option<SettingExposureIdentifier>,
    /// Optional replacement `XA-02` presence requirement flag.
    pub presence_required: Option<bool>,
    /// Optional replacement [`SettingValueDomainKind`].
    pub value_domain: Option<SettingValueDomainKind>,
    /// Optional replacement linked [`ConsentItemIdentifier`].
    pub linked_consent_item: Option<Option<ConsentItemIdentifier>>,
    /// Optional replacement linked [`StoreRootKind`].
    pub linked_store_root: Option<Option<StoreRootKind>>,
}

/// Builds a valid [`SettingCatalogueEntry`] defaulting to [`SettingIdentifier::PlaintextCasQuota`].
#[must_use]
pub fn build_setting_catalogue_entry(
    overrides: SettingCatalogueEntryOverrides,
) -> SettingCatalogueEntry {
    SettingCatalogueEntry {
        identifier: overrides
            .identifier
            .unwrap_or(SettingIdentifier::PlaintextCasQuota),
        category: overrides
            .category
            .unwrap_or(SettingCategoryIdentifier::Storage),
        scope: overrides.scope.unwrap_or(SettingScopeIdentifier::Machine),
        apply_mode: overrides
            .apply_mode
            .unwrap_or(SettingApplyModeIdentifier::Live),
        exposure: overrides
            .exposure
            .unwrap_or(SettingExposureIdentifier::DefaultSurface),
        presence_required: overrides.presence_required.unwrap_or(false),
        value_domain: overrides
            .value_domain
            .unwrap_or(SettingValueDomainKind::CasQuota),
        linked_consent_item: overrides.linked_consent_item.unwrap_or(None),
        linked_store_root: overrides.linked_store_root.unwrap_or(None),
    }
}

/// Standalone function mock implementing [`super::CatalogueEntriesFn`].
#[must_use]
pub fn mock_catalogue_entries() -> &'static [SettingCatalogueEntry; SETTINGS_CATALOGUE_COUNT] {
    catalogue_entries()
}

/// Standalone function mock implementing [`super::BuildDefaultSettingsCatalogueSnapshotFn`].
#[must_use]
pub fn mock_build_default_settings_catalogue_snapshot()
-> BTreeMap<SettingIdentifier, SettingDefaultValue> {
    build_default_settings_catalogue_snapshot()
}
