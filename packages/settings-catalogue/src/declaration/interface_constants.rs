//! Local bounded settings-catalogue constants and pre-run declaration validation error for [`super`].

use super::interface_identifiers::{
    ChainNetworkProfileIdentifier, SettingsBoundFieldKind, SettingsDeclarationDomain,
};

pub(super) type InternalIdentifierAdmissionReturn<T> = Result<T, SettingsDeclarationError>;

/// Exact cardinality of [`super::SettingIdentifier::ALL`] (`ST-01`).
pub const SETTINGS_CATALOGUE_COUNT: usize = 70;

/// Minimum admitted `RO-07` upload/download bandwidth limit in bytes per second (`1 KiB/s`).
pub const MIN_BANDWIDTH_LIMIT_BYTES_PER_SEC: u64 = 1_024;

/// Maximum admitted `RO-07` upload/download bandwidth limit in bytes per second (`10 GB/s`).
pub const MAX_BANDWIDTH_LIMIT_BYTES_PER_SEC: u64 = 10_000_000_000;

/// Minimum admitted `RO-07` idle-CPU integer percentage (`1%`).
pub const MIN_IDLE_CPU_PERCENT: u8 = 1;

/// Maximum admitted `RO-07` idle-CPU integer percentage (`100%`).
pub const MAX_IDLE_CPU_PERCENT: u8 = 100;

/// Total minutes in a 24-hour day bounding seeding schedule windows (`ST-06`).
pub const MINUTES_PER_DAY: u16 = 1_440;

/// Maximum number of per-day seeding schedule windows admitted in configuration (`ST-06`).
pub const MAX_SEEDING_SCHEDULE_WINDOWS: usize = 16;

/// Maximum number of quorum RPC endpoints admitted in configuration (`XA-06`).
pub const MAX_QUORUM_RPC_ENDPOINTS: usize = 16;

/// Maximum number of discovery tracker URLs admitted in configuration.
pub const MAX_DISCOVERY_TRACKER_URLS: usize = 32;

/// Minimum pre-parse byte ceiling for JSON settings backup/export/import documents (`XA-01`).
pub const MIN_SETTINGS_DOCUMENT_BYTES: u32 = 256;

/// Maximum pre-parse byte ceiling for JSON settings backup/export/import documents (`1 MiB`, `XA-01`).
pub const MAX_SETTINGS_DOCUMENT_BYTES: u32 = 1_048_576;

/// Minimum per-stage delay in milliseconds for strict five-stage hedged `PR-03` resolution.
pub const MIN_HEDGED_DELAY_MILLIS: u64 = 10;

/// Maximum per-stage delay in milliseconds for strict five-stage hedged `PR-03` resolution.
pub const MAX_HEDGED_DELAY_MILLIS: u64 = 60_000;

/// Minimum per-source deadline in milliseconds for strict five-stage hedged `PR-03` resolution.
pub const MIN_HEDGED_SOURCE_DEADLINE_MILLIS: u64 = 100;

/// Maximum per-source deadline in milliseconds for strict five-stage hedged `PR-03` resolution.
pub const MAX_HEDGED_SOURCE_DEADLINE_MILLIS: u64 = 300_000;

/// Minimum bounded Stage-5 grant wait in milliseconds when `ingest-port` is unavailable.
pub const MIN_STAGE_FIVE_GRANT_WAIT_MILLIS: u64 = 100;

/// Maximum bounded Stage-5 grant wait in milliseconds when `ingest-port` is unavailable.
pub const MAX_STAGE_FIVE_GRANT_WAIT_MILLIS: u64 = 300_000;

/// Minimum admitted swarm peer connection limit.
pub const MIN_PEER_CONNECTIONS: u16 = 1;

/// Maximum admitted swarm peer connection limit.
pub const MAX_PEER_CONNECTIONS: u16 = 4_096;

/// Minimum admitted attempt or decryption worker pool thread count.
pub const MIN_WORKER_POOL_THREADS: u16 = 1;

/// Maximum admitted attempt or decryption worker pool thread count.
pub const MAX_WORKER_POOL_THREADS: u16 = 256;

/// Minimum admitted concurrent daemon job count.
pub const MIN_JOB_CONCURRENCY: u16 = 1;

/// Maximum admitted concurrent daemon job count.
pub const MAX_JOB_CONCURRENCY: u16 = 128;

/// Minimum admitted graceful shutdown drain deadline in milliseconds (`NF-R13`).
pub const MIN_SHUTDOWN_DRAIN_DEADLINE_MILLIS: u64 = 1_000;

/// Maximum admitted graceful shutdown drain deadline in milliseconds (`NF-R13`).
pub const MAX_SHUTDOWN_DRAIN_DEADLINE_MILLIS: u64 = 300_000;

/// Minimum admitted local metrics retention duration in hours.
pub const MIN_METRICS_RETENTION_HOURS: u32 = 1;

/// Maximum admitted local metrics retention duration in hours (`365` days).
pub const MAX_METRICS_RETENTION_HOURS: u32 = 8_760;

/// Default shipped chain network profile for Stage-1 `$0.00` public-plaintext launch (`ST-07`).
pub const DEFAULT_CHAIN_NETWORK_PROFILE: ChainNetworkProfileIdentifier =
    ChainNetworkProfileIdentifier::BaseMainnet;

/// Default canonical upstream npm registry host URL (`ST-07`, `PR-09`).
pub const DEFAULT_UPSTREAM_NPM_REGISTRY_HOST: &str = "https://registry.npmjs.org";

/// Secret-free, uniquely owned pre-run validation error returned by closed-set admissions and bounded operational constructors in [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsDeclarationError {
    /// Boundary text matched no canonical member spelling in `domain`.
    UnknownIdentifierName {
        /// Closed-set identifier domain whose boundary admission failed.
        domain: SettingsDeclarationDomain,
    },
    /// Boundary wire code (`0_u8` or above the domain's upper code) matched no member in `domain`.
    UnknownWireCode {
        /// Closed-set identifier domain whose wire-code decode failed.
        domain: SettingsDeclarationDomain,
        /// Unrecognized wire code supplied at the boundary.
        wire_code: u8,
    },
    /// Bounded numeric operational field fell below its declared minimum.
    BoundBelowMinimum {
        /// Bounded operational field that failed validation.
        field: SettingsBoundFieldKind,
        /// Actual numeric value supplied by the caller.
        actual: u64,
        /// Inclusive lower bound declared for `field`.
        min_allowed: u64,
    },
    /// Bounded numeric operational field exceeded its declared maximum.
    BoundExceedsMaximum {
        /// Bounded operational field that failed validation.
        field: SettingsBoundFieldKind,
        /// Actual numeric value supplied by the caller.
        actual: u64,
        /// Inclusive upper bound declared for `field`.
        max_allowed: u64,
    },
    /// Seeding schedule window start minute was greater than or equal to end minute.
    ScheduleWindowInvalidOrder {
        /// Starting minute of day supplied by the caller.
        start_minute_of_day: u16,
        /// Ending minute of day supplied by the caller.
        end_minute_of_day: u16,
    },
    /// Seeding schedule window end minute exceeded [`MINUTES_PER_DAY`].
    ScheduleWindowExceedsDay {
        /// Ending minute of day supplied by the caller.
        end_minute_of_day: u16,
        /// Maximum valid end minute of day (`1_440`).
        max_minutes: u16,
    },
    /// Hedged stage delay exceeded the per-source resolution deadline.
    HedgedDelayExceedsSourceDeadline {
        /// Per-stage hedged delay in milliseconds.
        stage_delay_millis: u64,
        /// Per-source deadline in milliseconds.
        source_deadline_millis: u64,
    },
    /// Per-swarm peer connection limit exceeded the global peer connection limit.
    SwarmPeerLimitExceedsGlobalLimit {
        /// Maximum peers per swarm supplied by the caller.
        max_peers_per_swarm: u16,
        /// Maximum global peers supplied by the caller.
        max_global_peers: u16,
    },
    /// Retry base backoff exceeded the adapter call deadline while retries were enabled.
    RetryBackoffExceedsAdapterDeadline {
        /// Base retry backoff in milliseconds.
        retry_base_backoff_millis: u64,
        /// Adapter call deadline in milliseconds.
        adapter_deadline_millis: u64,
    },
}
