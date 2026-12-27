//! Reusable `test-support` builders for [`super`] settings values, admission slots, and valid raw JSON documents.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use seed_host_port::declaration::{
    ObjectSeedingDirective, SeedHostAuthorityScope, SeedHostAuthorityScopeOverrides,
    SeedHostCapacityQuota, SeedHostCapacityQuotaOverrides, SeedHostEvictionPolicy,
    SeedHostQuotaMode, VoluntaryHoldingPolicy, build_seed_host_authority_scope,
    build_seed_host_capacity_quota,
};
use serde_json::{Map, Value, json};

pub use super::mock_generators::{
    malformed_owned_seed_host_settings_document_strategy,
    owned_seed_host_settings_document_strategy, owned_seed_host_settings_regression_fixtures,
};

use super::admit_owned_seed_host_settings;
use super::interface::{
    AdmitOwnedSeedHostSettingsDeps, AdmitOwnedSeedHostSettingsParams, BandwidthLimit,
    BandwidthLimitConstructorParams, BandwidthLimitMode, CiphertextStoreRoot,
    CiphertextStoreRootConstructorParams, DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_PAUSE_ON_BATTERY,
    DEFAULT_PAUSE_ON_METERED_CONNECTION, IdleCpuLimit, IdleCpuLimitConstructorParams,
    IdleCpuLimitMode, OwnedSeedHostSettings, OwnedSeedHostSettingsField,
    OwnedSeedHostSettingsSchemaVersion, ScheduleDayOfWeek, SeedingScheduleWindow,
    SeedingScheduleWindowConstructorParams,
};

const DEFAULT_STORE_ROOT_PATH: &str = "/var/lib/chaintorrent/owned-seed-host/ciphertext";
const DEFAULT_BANDWIDTH_RATE_BYTES_PER_SEC: u64 = 1_048_576;
const DEFAULT_IDLE_CPU_MAX_PERCENT: u8 = 25;
const DEFAULT_SCHEDULE_START_MINUTE_UTC: u16 = 60;
const DEFAULT_SCHEDULE_END_MINUTE_UTC: u16 = 360;

/// Optional field overrides for [`build_admit_owned_seed_host_settings_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AdmitOwnedSeedHostSettingsDepsOverrides {}

/// Builds valid [`AdmitOwnedSeedHostSettingsDeps`].
#[must_use]
pub const fn build_admit_owned_seed_host_settings_deps(
    _overrides: AdmitOwnedSeedHostSettingsDepsOverrides,
) -> AdmitOwnedSeedHostSettingsDeps {
    AdmitOwnedSeedHostSettingsDeps {}
}

/// Optional field overrides for [`build_admit_owned_seed_host_settings_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdmitOwnedSeedHostSettingsParamsOverrides {
    /// Optional replacement `holder_authority_scope`.
    pub holder_authority_scope: Option<SeedHostAuthorityScope>,
}

/// Builds valid [`AdmitOwnedSeedHostSettingsParams`] with an unbounded full-capability holder scope by default.
#[must_use]
pub fn build_admit_owned_seed_host_settings_params(
    overrides: AdmitOwnedSeedHostSettingsParamsOverrides,
) -> AdmitOwnedSeedHostSettingsParams {
    AdmitOwnedSeedHostSettingsParams {
        holder_authority_scope: overrides.holder_authority_scope.unwrap_or_else(|| {
            build_seed_host_authority_scope(SeedHostAuthorityScopeOverrides {
                max_capacity_quota: Some(build_seed_host_capacity_quota(
                    SeedHostCapacityQuotaOverrides {
                        mode: Some(SeedHostQuotaMode::Unbounded),
                        max_bytes: Some(None),
                    },
                )),
                ..SeedHostAuthorityScopeOverrides::default()
            })
        }),
    }
}

/// Optional field overrides for [`build_ciphertext_store_root_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CiphertextStoreRootConstructorParamsOverrides {
    /// Optional replacement store root `path`.
    pub path: Option<String>,
}

/// Builds valid [`CiphertextStoreRootConstructorParams`].
#[must_use]
pub fn build_ciphertext_store_root_constructor_params(
    overrides: CiphertextStoreRootConstructorParamsOverrides,
) -> CiphertextStoreRootConstructorParams {
    CiphertextStoreRootConstructorParams {
        path: overrides
            .path
            .unwrap_or_else(|| String::from(DEFAULT_STORE_ROOT_PATH)),
    }
}

/// Optional field overrides for [`build_ciphertext_store_root`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CiphertextStoreRootOverrides {
    /// Optional replacement store root `path`.
    pub path: Option<String>,
}

/// Builds a valid [`CiphertextStoreRoot`] via [`CiphertextStoreRoot::try_new`].
#[must_use]
pub fn build_ciphertext_store_root(overrides: CiphertextStoreRootOverrides) -> CiphertextStoreRoot {
    CiphertextStoreRoot::try_new(build_ciphertext_store_root_constructor_params(
        CiphertextStoreRootConstructorParamsOverrides {
            path: overrides.path,
        },
    ))
    .expect("built CiphertextStoreRootConstructorParams satisfy store-root invariants")
}

/// Optional field overrides for [`build_bandwidth_limit_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BandwidthLimitConstructorParamsOverrides {
    /// Optional replacement `field`.
    pub field: Option<OwnedSeedHostSettingsField>,
    /// Optional replacement `mode`.
    pub mode: Option<BandwidthLimitMode>,
    /// Optional replacement `bytes_per_sec`.
    pub bytes_per_sec: Option<Option<u64>>,
}

/// Builds valid [`BandwidthLimitConstructorParams`] (`BoundedBytesPerSec(1 MiB/s)` by default).
#[must_use]
pub fn build_bandwidth_limit_constructor_params(
    overrides: BandwidthLimitConstructorParamsOverrides,
) -> BandwidthLimitConstructorParams {
    let mode = overrides
        .mode
        .unwrap_or(BandwidthLimitMode::BoundedBytesPerSec);
    let bytes_per_sec = overrides.bytes_per_sec.unwrap_or(match mode {
        BandwidthLimitMode::Unlimited => None,
        BandwidthLimitMode::BoundedBytesPerSec => Some(DEFAULT_BANDWIDTH_RATE_BYTES_PER_SEC),
    });
    BandwidthLimitConstructorParams {
        field: overrides
            .field
            .unwrap_or(OwnedSeedHostSettingsField::UploadBandwidthLimit),
        mode,
        bytes_per_sec,
    }
}

/// Optional field overrides for [`build_bandwidth_limit`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BandwidthLimitOverrides {
    /// Optional replacement `field`.
    pub field: Option<OwnedSeedHostSettingsField>,
    /// Optional replacement `mode`.
    pub mode: Option<BandwidthLimitMode>,
    /// Optional replacement `bytes_per_sec`.
    pub bytes_per_sec: Option<Option<u64>>,
}

/// Builds a valid [`BandwidthLimit`] via [`BandwidthLimit::try_new`].
#[must_use]
pub fn build_bandwidth_limit(overrides: BandwidthLimitOverrides) -> BandwidthLimit {
    BandwidthLimit::try_new(build_bandwidth_limit_constructor_params(
        BandwidthLimitConstructorParamsOverrides {
            field: overrides.field,
            mode: overrides.mode,
            bytes_per_sec: overrides.bytes_per_sec,
        },
    ))
    .expect("built BandwidthLimitConstructorParams satisfy bandwidth-limit invariants")
}

/// Optional field overrides for [`build_idle_cpu_limit_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IdleCpuLimitConstructorParamsOverrides {
    /// Optional replacement `mode`.
    pub mode: Option<IdleCpuLimitMode>,
    /// Optional replacement `max_percent`.
    pub max_percent: Option<Option<u8>>,
}

/// Builds valid [`IdleCpuLimitConstructorParams`] (`BoundedPercent(25)` by default).
#[must_use]
pub fn build_idle_cpu_limit_constructor_params(
    overrides: IdleCpuLimitConstructorParamsOverrides,
) -> IdleCpuLimitConstructorParams {
    let mode = overrides.mode.unwrap_or(IdleCpuLimitMode::BoundedPercent);
    let max_percent = overrides.max_percent.unwrap_or(match mode {
        IdleCpuLimitMode::Unlimited => None,
        IdleCpuLimitMode::BoundedPercent => Some(DEFAULT_IDLE_CPU_MAX_PERCENT),
    });
    IdleCpuLimitConstructorParams { mode, max_percent }
}

/// Optional field overrides for [`build_idle_cpu_limit`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IdleCpuLimitOverrides {
    /// Optional replacement `mode`.
    pub mode: Option<IdleCpuLimitMode>,
    /// Optional replacement `max_percent`.
    pub max_percent: Option<Option<u8>>,
}

/// Builds a valid [`IdleCpuLimit`] via [`IdleCpuLimit::try_new`].
#[must_use]
pub fn build_idle_cpu_limit(overrides: IdleCpuLimitOverrides) -> IdleCpuLimit {
    IdleCpuLimit::try_new(build_idle_cpu_limit_constructor_params(
        IdleCpuLimitConstructorParamsOverrides {
            mode: overrides.mode,
            max_percent: overrides.max_percent,
        },
    ))
    .expect("built IdleCpuLimitConstructorParams satisfy idle-CPU invariants")
}

/// Optional field overrides for [`build_seeding_schedule_window_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedingScheduleWindowConstructorParamsOverrides {
    /// Optional replacement `days`.
    pub days: Option<BTreeSet<ScheduleDayOfWeek>>,
    /// Optional replacement `start_minute_utc`.
    pub start_minute_utc: Option<u16>,
    /// Optional replacement `end_minute_utc`.
    pub end_minute_utc: Option<u16>,
}

/// Builds valid [`SeedingScheduleWindowConstructorParams`] (`Monday`, `[60, 360)` UTC by default).
#[must_use]
pub fn build_seeding_schedule_window_constructor_params(
    overrides: SeedingScheduleWindowConstructorParamsOverrides,
) -> SeedingScheduleWindowConstructorParams {
    SeedingScheduleWindowConstructorParams {
        days: overrides
            .days
            .unwrap_or_else(|| BTreeSet::from([ScheduleDayOfWeek::Monday])),
        start_minute_utc: overrides
            .start_minute_utc
            .unwrap_or(DEFAULT_SCHEDULE_START_MINUTE_UTC),
        end_minute_utc: overrides
            .end_minute_utc
            .unwrap_or(DEFAULT_SCHEDULE_END_MINUTE_UTC),
    }
}

/// Optional field overrides for [`build_seeding_schedule_window`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedingScheduleWindowOverrides {
    /// Optional replacement `days`.
    pub days: Option<BTreeSet<ScheduleDayOfWeek>>,
    /// Optional replacement `start_minute_utc`.
    pub start_minute_utc: Option<u16>,
    /// Optional replacement `end_minute_utc`.
    pub end_minute_utc: Option<u16>,
}

/// Builds a valid [`SeedingScheduleWindow`] via [`SeedingScheduleWindow::try_new`].
#[must_use]
pub fn build_seeding_schedule_window(
    overrides: SeedingScheduleWindowOverrides,
) -> SeedingScheduleWindow {
    SeedingScheduleWindow::try_new(build_seeding_schedule_window_constructor_params(
        SeedingScheduleWindowConstructorParamsOverrides {
            days: overrides.days,
            start_minute_utc: overrides.start_minute_utc,
            end_minute_utc: overrides.end_minute_utc,
        },
    ))
    .expect("built SeedingScheduleWindowConstructorParams satisfy schedule-window invariants")
}

/// Optional field overrides for [`build_owned_seed_host_settings_document`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OwnedSeedHostSettingsDocumentOverrides {
    /// Optional replacement `schema_version`.
    pub schema_version: Option<OwnedSeedHostSettingsSchemaVersion>,
    /// Optional nested `authority_scope` override (`Some(Some(scope))` includes it; `None`/`Some(None)` omits it).
    pub authority_scope: Option<Option<SeedHostAuthorityScope>>,
    /// Optional replacement `ciphertext_store_root`.
    pub ciphertext_store_root: Option<CiphertextStoreRoot>,
    /// Optional nested `capacity_quota` override.
    pub capacity_quota: Option<Option<SeedHostCapacityQuota>>,
    /// Optional `eviction_policy` override.
    pub eviction_policy: Option<Option<SeedHostEvictionPolicy>>,
    /// Optional `voluntary_holding_policy` override.
    pub voluntary_holding_policy: Option<Option<VoluntaryHoldingPolicy>>,
    /// Optional `default_seeding_directive` override.
    pub default_seeding_directive: Option<Option<ObjectSeedingDirective>>,
    /// Optional `upload_bandwidth_limit` override.
    pub upload_bandwidth_limit: Option<Option<BandwidthLimit>>,
    /// Optional `download_bandwidth_limit` override.
    pub download_bandwidth_limit: Option<Option<BandwidthLimit>>,
    /// Optional `idle_cpu_limit` override.
    pub idle_cpu_limit: Option<Option<IdleCpuLimit>>,
    /// Optional `schedule_windows` override.
    pub schedule_windows: Option<Option<Vec<SeedingScheduleWindow>>>,
    /// Optional `pause_on_battery` override.
    pub pause_on_battery: Option<Option<bool>>,
    /// Optional `pause_on_metered_connection` override.
    pub pause_on_metered_connection: Option<Option<bool>>,
    /// Optional `call_deadline_millis` override.
    pub call_deadline_millis: Option<Option<u64>>,
}

pub(super) fn quota_to_json(quota: SeedHostCapacityQuota) -> Value {
    let mut obj = Map::new();
    obj.insert(
        String::from(OwnedSeedHostSettingsField::QuotaMode.name()),
        Value::String(String::from(quota.mode().name())),
    );
    if let Some(max_bytes) = quota.max_bytes() {
        obj.insert(
            String::from(OwnedSeedHostSettingsField::QuotaMaxBytes.name()),
            json!(max_bytes),
        );
    }
    Value::Object(obj)
}

pub(super) fn authority_scope_to_json(scope: &SeedHostAuthorityScope) -> Value {
    let operations: Vec<Value> = scope
        .admitted_operations()
        .iter()
        .map(|op| Value::String(String::from(op.name())))
        .collect();
    let roles: Vec<Value> = scope
        .admitted_object_roles()
        .iter()
        .map(|role| Value::String(String::from(role.name())))
        .collect();
    let holdings: Vec<Value> = scope
        .admitted_holding_kinds()
        .iter()
        .map(|kind| Value::String(String::from(kind.name())))
        .collect();
    let mut obj = Map::new();
    obj.insert(
        String::from(OwnedSeedHostSettingsField::AdmittedOperations.name()),
        Value::Array(operations),
    );
    obj.insert(
        String::from(OwnedSeedHostSettingsField::AdmittedObjectRoles.name()),
        Value::Array(roles),
    );
    obj.insert(
        String::from(OwnedSeedHostSettingsField::AdmittedHoldingKinds.name()),
        Value::Array(holdings),
    );
    obj.insert(
        String::from(OwnedSeedHostSettingsField::MaxCapacityQuota.name()),
        quota_to_json(scope.max_capacity_quota()),
    );
    Value::Object(obj)
}

pub(super) fn bandwidth_limit_to_json(limit: BandwidthLimit) -> Value {
    let mut obj = Map::new();
    obj.insert(
        String::from(OwnedSeedHostSettingsField::BandwidthMode.name()),
        Value::String(String::from(limit.mode().name())),
    );
    if let Some(rate) = limit.bytes_per_sec() {
        obj.insert(
            String::from(OwnedSeedHostSettingsField::BandwidthBytesPerSec.name()),
            json!(rate),
        );
    }
    Value::Object(obj)
}

pub(super) fn idle_cpu_limit_to_json(limit: IdleCpuLimit) -> Value {
    let mut obj = Map::new();
    obj.insert(
        String::from(OwnedSeedHostSettingsField::IdleCpuMode.name()),
        Value::String(String::from(limit.mode().name())),
    );
    if let Some(percent) = limit.max_percent() {
        obj.insert(
            String::from(OwnedSeedHostSettingsField::IdleCpuMaxPercent.name()),
            json!(percent),
        );
    }
    Value::Object(obj)
}

pub(super) fn schedule_window_to_json(window: &SeedingScheduleWindow) -> Value {
    let days: Vec<Value> = window
        .days()
        .iter()
        .map(|day| Value::String(String::from(day.name())))
        .collect();
    let mut obj = Map::new();
    obj.insert(
        String::from(OwnedSeedHostSettingsField::ScheduleDays.name()),
        Value::Array(days),
    );
    obj.insert(
        String::from(OwnedSeedHostSettingsField::ScheduleStartMinuteUtc.name()),
        json!(window.start_minute_utc()),
    );
    obj.insert(
        String::from(OwnedSeedHostSettingsField::ScheduleEndMinuteUtc.name()),
        json!(window.end_minute_utc()),
    );
    Value::Object(obj)
}

/// Builds a valid raw `serde_json::Value` configuration document for [`super::admit_owned_seed_host_settings`].
#[must_use]
pub fn build_owned_seed_host_settings_document(
    overrides: OwnedSeedHostSettingsDocumentOverrides,
) -> Value {
    let schema_version = overrides
        .schema_version
        .unwrap_or(OwnedSeedHostSettingsSchemaVersion::V1);
    let ciphertext_store_root = overrides
        .ciphertext_store_root
        .unwrap_or_else(|| build_ciphertext_store_root(CiphertextStoreRootOverrides::default()));

    let mut root = Map::new();
    root.insert(
        String::from(OwnedSeedHostSettingsField::SchemaVersion.name()),
        Value::String(String::from(schema_version.name())),
    );
    root.insert(
        String::from(OwnedSeedHostSettingsField::CiphertextStoreRoot.name()),
        Value::String(ciphertext_store_root.as_str().to_owned()),
    );
    if let Some(scope) = overrides.authority_scope.flatten() {
        root.insert(
            String::from(OwnedSeedHostSettingsField::AuthorityScope.name()),
            authority_scope_to_json(&scope),
        );
    }
    if let Some(quota) = overrides.capacity_quota.flatten() {
        root.insert(
            String::from(OwnedSeedHostSettingsField::CapacityQuota.name()),
            quota_to_json(quota),
        );
    }
    if let Some(policy) = overrides.eviction_policy.flatten() {
        root.insert(
            String::from(OwnedSeedHostSettingsField::EvictionPolicy.name()),
            Value::String(String::from(policy.name())),
        );
    }
    if let Some(policy) = overrides.voluntary_holding_policy.flatten() {
        root.insert(
            String::from(OwnedSeedHostSettingsField::VoluntaryHoldingPolicy.name()),
            Value::String(String::from(policy.name())),
        );
    }
    if let Some(directive) = overrides.default_seeding_directive.flatten() {
        root.insert(
            String::from(OwnedSeedHostSettingsField::DefaultSeedingDirective.name()),
            Value::String(String::from(directive.name())),
        );
    }
    if let Some(limit) = overrides.upload_bandwidth_limit.flatten() {
        root.insert(
            String::from(OwnedSeedHostSettingsField::UploadBandwidthLimit.name()),
            bandwidth_limit_to_json(limit),
        );
    }
    if let Some(limit) = overrides.download_bandwidth_limit.flatten() {
        root.insert(
            String::from(OwnedSeedHostSettingsField::DownloadBandwidthLimit.name()),
            bandwidth_limit_to_json(limit),
        );
    }
    if let Some(limit) = overrides.idle_cpu_limit.flatten() {
        root.insert(
            String::from(OwnedSeedHostSettingsField::IdleCpuLimit.name()),
            idle_cpu_limit_to_json(limit),
        );
    }
    if let Some(windows) = overrides.schedule_windows.flatten() {
        let encoded: Vec<Value> = windows.iter().map(schedule_window_to_json).collect();
        root.insert(
            String::from(OwnedSeedHostSettingsField::ScheduleWindows.name()),
            Value::Array(encoded),
        );
    }
    if let Some(flag) = overrides.pause_on_battery.flatten() {
        root.insert(
            String::from(OwnedSeedHostSettingsField::PauseOnBattery.name()),
            Value::Bool(flag),
        );
    }
    if let Some(flag) = overrides.pause_on_metered_connection.flatten() {
        root.insert(
            String::from(OwnedSeedHostSettingsField::PauseOnMeteredConnection.name()),
            Value::Bool(flag),
        );
    }
    if let Some(millis) = overrides.call_deadline_millis.flatten() {
        root.insert(
            String::from(OwnedSeedHostSettingsField::CallDeadlineMillis.name()),
            json!(millis),
        );
    }
    Value::Object(root)
}

/// Optional field overrides for [`build_owned_seed_host_settings`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OwnedSeedHostSettingsOverrides {
    /// Optional replacement `holder_authority_scope` passed to [`super::admit_owned_seed_host_settings`].
    pub holder_authority_scope: Option<SeedHostAuthorityScope>,
    /// Optional replacement `authority_scope` override in the admitted document.
    pub authority_scope: Option<SeedHostAuthorityScope>,
    /// Optional replacement `ciphertext_store_root`.
    pub ciphertext_store_root: Option<CiphertextStoreRoot>,
    /// Optional replacement `capacity_quota`.
    pub capacity_quota: Option<SeedHostCapacityQuota>,
    /// Optional replacement `eviction_policy`.
    pub eviction_policy: Option<SeedHostEvictionPolicy>,
    /// Optional replacement `voluntary_holding_policy`.
    pub voluntary_holding_policy: Option<VoluntaryHoldingPolicy>,
    /// Optional replacement `default_seeding_directive`.
    pub default_seeding_directive: Option<ObjectSeedingDirective>,
    /// Optional replacement `upload_bandwidth_limit`.
    pub upload_bandwidth_limit: Option<BandwidthLimit>,
    /// Optional replacement `download_bandwidth_limit`.
    pub download_bandwidth_limit: Option<BandwidthLimit>,
    /// Optional replacement `idle_cpu_limit`.
    pub idle_cpu_limit: Option<IdleCpuLimit>,
    /// Optional replacement `schedule_windows`.
    pub schedule_windows: Option<Vec<SeedingScheduleWindow>>,
    /// Optional replacement `pause_on_battery`.
    pub pause_on_battery: Option<bool>,
    /// Optional replacement `pause_on_metered_connection`.
    pub pause_on_metered_connection: Option<bool>,
    /// Optional replacement `call_deadline_millis`.
    pub call_deadline_millis: Option<u64>,
}

/// Builds a valid [`OwnedSeedHostSettings`] strictly through [`super::admit_owned_seed_host_settings`].
#[must_use]
pub fn build_owned_seed_host_settings(
    overrides: OwnedSeedHostSettingsOverrides,
) -> OwnedSeedHostSettings {
    let deps =
        build_admit_owned_seed_host_settings_deps(AdmitOwnedSeedHostSettingsDepsOverrides {});
    let params =
        build_admit_owned_seed_host_settings_params(AdmitOwnedSeedHostSettingsParamsOverrides {
            holder_authority_scope: overrides.holder_authority_scope,
        });
    let document =
        build_owned_seed_host_settings_document(OwnedSeedHostSettingsDocumentOverrides {
            schema_version: Some(OwnedSeedHostSettingsSchemaVersion::V1),
            authority_scope: Some(overrides.authority_scope),
            ciphertext_store_root: overrides.ciphertext_store_root,
            capacity_quota: Some(overrides.capacity_quota),
            eviction_policy: Some(overrides.eviction_policy),
            voluntary_holding_policy: Some(overrides.voluntary_holding_policy),
            default_seeding_directive: Some(overrides.default_seeding_directive),
            upload_bandwidth_limit: Some(overrides.upload_bandwidth_limit),
            download_bandwidth_limit: Some(overrides.download_bandwidth_limit),
            idle_cpu_limit: Some(overrides.idle_cpu_limit),
            schedule_windows: Some(overrides.schedule_windows),
            pause_on_battery: Some(Some(
                overrides
                    .pause_on_battery
                    .unwrap_or(DEFAULT_PAUSE_ON_BATTERY),
            )),
            pause_on_metered_connection: Some(Some(
                overrides
                    .pause_on_metered_connection
                    .unwrap_or(DEFAULT_PAUSE_ON_METERED_CONNECTION),
            )),
            call_deadline_millis: Some(Some(
                overrides
                    .call_deadline_millis
                    .unwrap_or(DEFAULT_CALL_DEADLINE_MILLIS),
            )),
        });
    admit_owned_seed_host_settings(&deps, params, document)
        .expect("built OwnedSeedHostSettingsOverrides satisfy admission invariants")
}
