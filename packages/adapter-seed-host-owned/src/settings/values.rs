//! Validated value-type constructors and borrow/copy accessors for [`super`].

use std::collections::BTreeSet;

use seed_host_port::declaration::{
    ObjectSeedingDirective, SeedHostAuthorityScope, SeedHostCapacityQuota, SeedHostEvictionPolicy,
    VoluntaryHoldingPolicy,
};

use super::interface::{
    BandwidthLimit, BandwidthLimitConstructorParams, BandwidthLimitMode,
    BandwidthLimitTryNewReturn, CiphertextStoreRoot, CiphertextStoreRootConstructorParams,
    CiphertextStoreRootTryNewReturn, IdleCpuLimit, IdleCpuLimitConstructorParams, IdleCpuLimitMode,
    IdleCpuLimitTryNewReturn, MAX_BANDWIDTH_BYTES_PER_SEC, MAX_IDLE_CPU_PERCENT,
    MAX_SETTINGS_STRING_BYTES, MIN_BANDWIDTH_BYTES_PER_SEC, MIN_IDLE_CPU_PERCENT, MINUTES_PER_DAY,
    OwnedSeedHostSettings, OwnedSeedHostSettingsError, OwnedSeedHostSettingsSchemaVersion,
    ScheduleDayOfWeek, SeedingScheduleWindow, SeedingScheduleWindowConstructorParams,
    SeedingScheduleWindowTryNewReturn,
};

impl CiphertextStoreRoot {
    /// Validates and constructs a [`CiphertextStoreRoot`].
    pub fn try_new(
        params: CiphertextStoreRootConstructorParams,
    ) -> CiphertextStoreRootTryNewReturn {
        if params.path.is_empty() {
            return Err(OwnedSeedHostSettingsError::EmptyStoreRootPath);
        }
        if params.path.len() > MAX_SETTINGS_STRING_BYTES {
            return Err(OwnedSeedHostSettingsError::StoreRootPathExceedsMaximum {
                actual_bytes: params.path.len(),
                max_bytes: MAX_SETTINGS_STRING_BYTES,
            });
        }
        let bytes = params.path.as_bytes();
        let has_edge_whitespace = bytes.first().is_some_and(u8::is_ascii_whitespace)
            || bytes.last().is_some_and(u8::is_ascii_whitespace);
        let has_control = bytes.iter().any(|&b| b == 0 || b.is_ascii_control());
        if has_edge_whitespace || has_control {
            return Err(OwnedSeedHostSettingsError::StoreRootPathContainsForbiddenCharacter);
        }
        if params
            .path
            .split(['/', '\\'])
            .any(|segment| segment == "..")
        {
            return Err(OwnedSeedHostSettingsError::StoreRootPathContainsParentTraversal);
        }
        Ok(Self { path: params.path })
    }

    /// Borrows the validated ciphertext store root path string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.path.as_str()
    }
}

impl BandwidthLimit {
    /// Validates and constructs a [`BandwidthLimit`].
    pub const fn try_new(params: BandwidthLimitConstructorParams) -> BandwidthLimitTryNewReturn {
        match (params.mode, params.bytes_per_sec) {
            (BandwidthLimitMode::Unlimited, None) => Ok(Self {
                mode: BandwidthLimitMode::Unlimited,
                bytes_per_sec: None,
            }),
            (BandwidthLimitMode::Unlimited, Some(unexpected_bytes_per_sec)) => Err(
                OwnedSeedHostSettingsError::UnboundedBandwidthCarriesRateLimit {
                    field: params.field,
                    unexpected_bytes_per_sec,
                },
            ),
            (BandwidthLimitMode::BoundedBytesPerSec, Some(rate))
                if rate >= MIN_BANDWIDTH_BYTES_PER_SEC && rate <= MAX_BANDWIDTH_BYTES_PER_SEC =>
            {
                Ok(Self {
                    mode: BandwidthLimitMode::BoundedBytesPerSec,
                    bytes_per_sec: Some(rate),
                })
            }
            (BandwidthLimitMode::BoundedBytesPerSec, actual_bytes_per_sec) => {
                Err(OwnedSeedHostSettingsError::BandwidthRateOutOfBounds {
                    field: params.field,
                    actual_bytes_per_sec,
                    min_bytes_per_sec: MIN_BANDWIDTH_BYTES_PER_SEC,
                    max_bytes_per_sec: MAX_BANDWIDTH_BYTES_PER_SEC,
                })
            }
        }
    }

    /// Returns the validated [`BandwidthLimitMode`].
    #[must_use]
    pub const fn mode(self) -> BandwidthLimitMode {
        self.mode
    }

    /// Returns the optional validated byte-per-second ceiling.
    #[must_use]
    pub const fn bytes_per_sec(self) -> Option<u64> {
        self.bytes_per_sec
    }
}

impl IdleCpuLimit {
    /// Validates and constructs an [`IdleCpuLimit`].
    pub const fn try_new(params: IdleCpuLimitConstructorParams) -> IdleCpuLimitTryNewReturn {
        match (params.mode, params.max_percent) {
            (IdleCpuLimitMode::Unlimited, None) => Ok(Self {
                mode: IdleCpuLimitMode::Unlimited,
                max_percent: None,
            }),
            (IdleCpuLimitMode::Unlimited, Some(unexpected_percent)) => Err(
                OwnedSeedHostSettingsError::UnboundedIdleCpuCarriesPercentLimit {
                    unexpected_percent,
                },
            ),
            (IdleCpuLimitMode::BoundedPercent, Some(pct))
                if pct >= MIN_IDLE_CPU_PERCENT && pct <= MAX_IDLE_CPU_PERCENT =>
            {
                Ok(Self {
                    mode: IdleCpuLimitMode::BoundedPercent,
                    max_percent: Some(pct),
                })
            }
            (IdleCpuLimitMode::BoundedPercent, actual_percent) => {
                Err(OwnedSeedHostSettingsError::IdleCpuPercentOutOfBounds {
                    actual_percent,
                    min_percent: MIN_IDLE_CPU_PERCENT,
                    max_percent: MAX_IDLE_CPU_PERCENT,
                })
            }
        }
    }

    /// Returns the validated [`IdleCpuLimitMode`].
    #[must_use]
    pub const fn mode(self) -> IdleCpuLimitMode {
        self.mode
    }

    /// Returns the optional validated idle-CPU percentage ceiling.
    #[must_use]
    pub const fn max_percent(self) -> Option<u8> {
        self.max_percent
    }
}

impl SeedingScheduleWindow {
    /// Validates and constructs a [`SeedingScheduleWindow`].
    pub fn try_new(
        params: SeedingScheduleWindowConstructorParams,
    ) -> SeedingScheduleWindowTryNewReturn {
        if params.days.is_empty() {
            return Err(OwnedSeedHostSettingsError::EmptyScheduleWindowDays);
        }
        if params.start_minute_utc >= params.end_minute_utc
            || params.end_minute_utc > MINUTES_PER_DAY
        {
            return Err(OwnedSeedHostSettingsError::InvalidScheduleWindowRange {
                start_minute_utc: params.start_minute_utc,
                end_minute_utc: params.end_minute_utc,
                minutes_per_day: MINUTES_PER_DAY,
            });
        }
        Ok(Self {
            days: params.days,
            start_minute_utc: params.start_minute_utc,
            end_minute_utc: params.end_minute_utc,
        })
    }

    /// Borrows the non-empty set of UTC weekdays covered by this window.
    #[must_use]
    pub const fn days(&self) -> &BTreeSet<ScheduleDayOfWeek> {
        &self.days
    }

    /// Returns the inclusive UTC start minute.
    #[must_use]
    pub const fn start_minute_utc(&self) -> u16 {
        self.start_minute_utc
    }

    /// Returns the exclusive UTC end minute.
    #[must_use]
    pub const fn end_minute_utc(&self) -> u16 {
        self.end_minute_utc
    }
}

impl OwnedSeedHostSettings {
    /// Returns the admitted configuration schema version.
    #[must_use]
    pub const fn schema_version(&self) -> OwnedSeedHostSettingsSchemaVersion {
        self.schema_version
    }

    /// Borrows the effective holder-scoped least-authority capability bounds.
    #[must_use]
    pub const fn authority_scope(&self) -> &SeedHostAuthorityScope {
        &self.authority_scope
    }

    /// Borrows the validated separate ciphertext store root path.
    #[must_use]
    pub const fn ciphertext_store_root(&self) -> &CiphertextStoreRoot {
        &self.ciphertext_store_root
    }

    /// Returns the validated byte-capacity quota ceiling.
    #[must_use]
    pub const fn capacity_quota(&self) -> SeedHostCapacityQuota {
        self.capacity_quota
    }

    /// Returns the validated over-quota eviction policy.
    #[must_use]
    pub const fn eviction_policy(&self) -> SeedHostEvictionPolicy {
        self.eviction_policy
    }

    /// Returns the validated voluntary post-use retention policy.
    #[must_use]
    pub const fn voluntary_holding_policy(&self) -> VoluntaryHoldingPolicy {
        self.voluntary_holding_policy
    }

    /// Returns the validated default per-object swarm seeding directive.
    #[must_use]
    pub const fn default_seeding_directive(&self) -> ObjectSeedingDirective {
        self.default_seeding_directive
    }

    /// Returns the validated upload bandwidth ceiling.
    #[must_use]
    pub const fn upload_bandwidth_limit(&self) -> BandwidthLimit {
        self.upload_bandwidth_limit
    }

    /// Returns the validated download bandwidth ceiling.
    #[must_use]
    pub const fn download_bandwidth_limit(&self) -> BandwidthLimit {
        self.download_bandwidth_limit
    }

    /// Returns the validated active idle-CPU throttling ceiling.
    #[must_use]
    pub const fn idle_cpu_limit(&self) -> IdleCpuLimit {
        self.idle_cpu_limit
    }

    /// Borrows the validated UTC seeding schedule windows (empty means unrestricted).
    #[must_use]
    pub fn schedule_windows(&self) -> &[SeedingScheduleWindow] {
        self.schedule_windows.as_slice()
    }

    /// Returns whether background seeding pauses on battery power.
    #[must_use]
    pub const fn pause_on_battery(&self) -> bool {
        self.pause_on_battery
    }

    /// Returns whether background seeding pauses on metered connections.
    #[must_use]
    pub const fn pause_on_metered_connection(&self) -> bool {
        self.pause_on_metered_connection
    }

    /// Returns the bounded per-call adapter deadline in milliseconds.
    #[must_use]
    pub const fn call_deadline_millis(&self) -> u64 {
        self.call_deadline_millis
    }
}
