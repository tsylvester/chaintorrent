//! Constructors and accessors for bounded `RO-07` limit descriptors and validated operational value objects in [`super`].

use chain_port::declaration::MIN_QUORUM_ENDPOINT_COUNT;
use claim_verifier_port::declaration::MAX_RETRY_ATTEMPTS;
use ingest_port::declaration::{
    MAX_INGEST_DEADLINE_MILLIS, MAX_INGEST_RETRY_BACKOFF_MILLIS, MIN_INGEST_DEADLINE_MILLIS,
    MIN_INGEST_RETRY_BACKOFF_MILLIS,
};
use ipc_port::declaration::{MAX_PRE_PARSE_FRAME_BYTES, MIN_PRE_PARSE_FRAME_BYTES};
use package_host_port::declaration::{
    MAX_PRE_PARSE_REQUEST_CEILING_BYTES, MIN_PRE_PARSE_REQUEST_CEILING_BYTES,
};
use redirect_port::declaration::{MAX_REDIRECT_LOOPBACK_PORT, MIN_REDIRECT_LOOPBACK_PORT};

use super::interface_constants::{
    MAX_BANDWIDTH_LIMIT_BYTES_PER_SEC, MAX_HEDGED_DELAY_MILLIS, MAX_HEDGED_SOURCE_DEADLINE_MILLIS,
    MAX_IDLE_CPU_PERCENT, MAX_JOB_CONCURRENCY, MAX_PEER_CONNECTIONS, MAX_QUORUM_RPC_ENDPOINTS,
    MAX_SETTINGS_DOCUMENT_BYTES, MAX_SHUTDOWN_DRAIN_DEADLINE_MILLIS,
    MAX_STAGE_FIVE_GRANT_WAIT_MILLIS, MAX_WORKER_POOL_THREADS, MIN_BANDWIDTH_LIMIT_BYTES_PER_SEC,
    MIN_HEDGED_DELAY_MILLIS, MIN_HEDGED_SOURCE_DEADLINE_MILLIS, MIN_IDLE_CPU_PERCENT,
    MIN_JOB_CONCURRENCY, MIN_PEER_CONNECTIONS, MIN_SETTINGS_DOCUMENT_BYTES,
    MIN_SHUTDOWN_DRAIN_DEADLINE_MILLIS, MIN_STAGE_FIVE_GRANT_WAIT_MILLIS, MIN_WORKER_POOL_THREADS,
    MINUTES_PER_DAY, SettingsDeclarationError,
};
use super::interface_descriptors::{
    AdapterDeadlinesAndRetriesConfig, AdapterDeadlinesAndRetriesConfigConstructorParams,
    AdapterDeadlinesAndRetriesConfigReturn, BandwidthLimitDescriptor, BytesPerSecondLimit,
    BytesPerSecondLimitConstructorParams, BytesPerSecondLimitReturn, HedgedResolutionTimingConfig,
    HedgedResolutionTimingConfigConstructorParams, HedgedResolutionTimingConfigReturn,
    IdleCpuLimitDescriptor, IdleCpuPercentLimit, IdleCpuPercentLimitConstructorParams,
    IdleCpuPercentLimitReturn, PeerConnectionLimitsConfig,
    PeerConnectionLimitsConfigConstructorParams, PeerConnectionLimitsConfigReturn,
    PreParseIntakeBoundsConfig, PreParseIntakeBoundsConfigConstructorParams,
    PreParseIntakeBoundsConfigReturn, SeedingScheduleWindow,
    SeedingScheduleWindowConstructorParams, SeedingScheduleWindowReturn, SettingsLoopbackPort,
    SettingsLoopbackPortConstructorParams, SettingsLoopbackPortReturn, SettingsQuorumEndpointCount,
    SettingsQuorumEndpointCountConstructorParams, SettingsQuorumEndpointCountReturn,
    WorkerPoolSizesConfig, WorkerPoolSizesConfigConstructorParams, WorkerPoolSizesConfigReturn,
};
use super::interface_identifiers::{BandwidthLimitMode, IdleCpuLimitMode, SettingsBoundFieldKind};

const MAX_QUORUM_RPC_ENDPOINTS_U64: u64 = 16;
const _: () = assert!(MAX_QUORUM_RPC_ENDPOINTS == 16);

const fn check_u64_bounds(
    field: SettingsBoundFieldKind,
    actual: u64,
    min_allowed: u64,
    max_allowed: u64,
) -> Result<(), SettingsDeclarationError> {
    if actual < min_allowed {
        return Err(SettingsDeclarationError::BoundBelowMinimum {
            field,
            actual,
            min_allowed,
        });
    }
    if actual > max_allowed {
        return Err(SettingsDeclarationError::BoundExceedsMaximum {
            field,
            actual,
            max_allowed,
        });
    }
    Ok(())
}

impl BytesPerSecondLimit {
    /// Admits a validated `RO-07` bandwidth ceiling in `MIN_BANDWIDTH_LIMIT_BYTES_PER_SEC..=MAX_BANDWIDTH_LIMIT_BYTES_PER_SEC`.
    pub const fn try_new(
        params: BytesPerSecondLimitConstructorParams,
    ) -> BytesPerSecondLimitReturn {
        if let Err(err) = check_u64_bounds(
            SettingsBoundFieldKind::BandwidthBytesPerSecond,
            params.max_bytes_per_second,
            MIN_BANDWIDTH_LIMIT_BYTES_PER_SEC,
            MAX_BANDWIDTH_LIMIT_BYTES_PER_SEC,
        ) {
            return Err(err);
        }
        Ok(Self {
            max_bytes_per_second: params.max_bytes_per_second,
        })
    }

    /// Returns the validated bytes-per-second ceiling.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.max_bytes_per_second
    }
}

impl BandwidthLimitDescriptor {
    /// Projects this descriptor onto its closed [`BandwidthLimitMode`].
    #[must_use]
    pub const fn mode(self) -> BandwidthLimitMode {
        match self {
            Self::Unlimited => BandwidthLimitMode::Unlimited,
            Self::BoundedBytesPerSecond { .. } => BandwidthLimitMode::BoundedBytesPerSecond,
        }
    }

    /// Returns the validated [`BytesPerSecondLimit`] when bounded, or `None` when unlimited.
    #[must_use]
    pub const fn max_bytes_per_second(self) -> Option<BytesPerSecondLimit> {
        match self {
            Self::Unlimited => None,
            Self::BoundedBytesPerSecond {
                max_bytes_per_second,
            } => Some(max_bytes_per_second),
        }
    }
}

impl IdleCpuPercentLimit {
    /// Admits a validated `RO-07` idle-CPU ceiling in `MIN_IDLE_CPU_PERCENT..=MAX_IDLE_CPU_PERCENT`.
    pub fn try_new(params: IdleCpuPercentLimitConstructorParams) -> IdleCpuPercentLimitReturn {
        check_u64_bounds(
            SettingsBoundFieldKind::IdleCpuPercent,
            u64::from(params.max_percent),
            u64::from(MIN_IDLE_CPU_PERCENT),
            u64::from(MAX_IDLE_CPU_PERCENT),
        )?;
        Ok(Self {
            max_percent: params.max_percent,
        })
    }

    /// Returns the validated idle-CPU percentage ceiling.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.max_percent
    }
}

impl IdleCpuLimitDescriptor {
    /// Projects this descriptor onto its closed [`IdleCpuLimitMode`].
    #[must_use]
    pub const fn mode(self) -> IdleCpuLimitMode {
        match self {
            Self::Unlimited => IdleCpuLimitMode::Unlimited,
            Self::BoundedPercent { .. } => IdleCpuLimitMode::BoundedPercent,
        }
    }

    /// Returns the validated [`IdleCpuPercentLimit`] when bounded, or `None` when unlimited.
    #[must_use]
    pub const fn max_percent(self) -> Option<IdleCpuPercentLimit> {
        match self {
            Self::Unlimited => None,
            Self::BoundedPercent { max_percent } => Some(max_percent),
        }
    }
}

impl SeedingScheduleWindow {
    /// Admits a validated per-day seeding schedule window satisfying `start_minute_of_day < end_minute_of_day <= MINUTES_PER_DAY`.
    pub const fn try_new(
        params: SeedingScheduleWindowConstructorParams,
    ) -> SeedingScheduleWindowReturn {
        if params.end_minute_of_day > MINUTES_PER_DAY {
            return Err(SettingsDeclarationError::ScheduleWindowExceedsDay {
                end_minute_of_day: params.end_minute_of_day,
                max_minutes: MINUTES_PER_DAY,
            });
        }
        if params.start_minute_of_day >= params.end_minute_of_day {
            return Err(SettingsDeclarationError::ScheduleWindowInvalidOrder {
                start_minute_of_day: params.start_minute_of_day,
                end_minute_of_day: params.end_minute_of_day,
            });
        }
        Ok(Self {
            start_minute_of_day: params.start_minute_of_day,
            end_minute_of_day: params.end_minute_of_day,
        })
    }

    /// Returns the inclusive starting minute of day.
    #[must_use]
    pub const fn start_minute_of_day(self) -> u16 {
        self.start_minute_of_day
    }

    /// Returns the exclusive ending minute of day.
    #[must_use]
    pub const fn end_minute_of_day(self) -> u16 {
        self.end_minute_of_day
    }

    /// Returns the exact window duration in minutes via `u16::saturating_sub` under the validated invariant `start_minute_of_day < end_minute_of_day`.
    #[must_use]
    pub const fn duration_minutes(self) -> u16 {
        self.end_minute_of_day
            .saturating_sub(self.start_minute_of_day)
    }
}

impl SettingsLoopbackPort {
    /// Admits an unprivileged loopback TCP port aligned with `MIN_REDIRECT_LOOPBACK_PORT..=MAX_REDIRECT_LOOPBACK_PORT`.
    pub fn try_new(params: SettingsLoopbackPortConstructorParams) -> SettingsLoopbackPortReturn {
        check_u64_bounds(
            SettingsBoundFieldKind::LoopbackPort,
            u64::from(params.port),
            u64::from(MIN_REDIRECT_LOOPBACK_PORT),
            u64::from(MAX_REDIRECT_LOOPBACK_PORT),
        )?;
        Ok(Self { port: params.port })
    }

    /// Returns the validated unprivileged loopback port.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.port
    }
}

impl SettingsQuorumEndpointCount {
    /// Admits a validated quorum RPC endpoint count in `MIN_QUORUM_ENDPOINT_COUNT..=MAX_QUORUM_RPC_ENDPOINTS`.
    pub fn try_new(
        params: SettingsQuorumEndpointCountConstructorParams,
    ) -> SettingsQuorumEndpointCountReturn {
        check_u64_bounds(
            SettingsBoundFieldKind::QuorumEndpointCount,
            u64::from(params.endpoint_count),
            u64::from(MIN_QUORUM_ENDPOINT_COUNT),
            MAX_QUORUM_RPC_ENDPOINTS_U64,
        )?;
        Ok(Self {
            endpoint_count: params.endpoint_count,
        })
    }

    /// Returns the validated quorum endpoint count.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.endpoint_count
    }
}

impl HedgedResolutionTimingConfig {
    /// Admits validated strict five-stage hedged `PR-03` timing parameters.
    pub fn try_new(
        params: HedgedResolutionTimingConfigConstructorParams,
    ) -> HedgedResolutionTimingConfigReturn {
        check_u64_bounds(
            SettingsBoundFieldKind::HedgedStageDelayMillis,
            params.stage_delay_millis,
            MIN_HEDGED_DELAY_MILLIS,
            MAX_HEDGED_DELAY_MILLIS,
        )?;
        check_u64_bounds(
            SettingsBoundFieldKind::HedgedSourceDeadlineMillis,
            params.source_deadline_millis,
            MIN_HEDGED_SOURCE_DEADLINE_MILLIS,
            MAX_HEDGED_SOURCE_DEADLINE_MILLIS,
        )?;
        if params.stage_delay_millis > params.source_deadline_millis {
            return Err(SettingsDeclarationError::HedgedDelayExceedsSourceDeadline {
                stage_delay_millis: params.stage_delay_millis,
                source_deadline_millis: params.source_deadline_millis,
            });
        }
        check_u64_bounds(
            SettingsBoundFieldKind::HedgedStageFiveGrantWaitMillis,
            params.stage_five_grant_wait_millis,
            MIN_STAGE_FIVE_GRANT_WAIT_MILLIS,
            MAX_STAGE_FIVE_GRANT_WAIT_MILLIS,
        )?;
        Ok(Self {
            stage_delay_millis: params.stage_delay_millis,
            source_deadline_millis: params.source_deadline_millis,
            stage_five_grant_wait_millis: params.stage_five_grant_wait_millis,
        })
    }

    /// Returns the per-stage hedged delay in milliseconds.
    #[must_use]
    pub const fn stage_delay_millis(self) -> u64 {
        self.stage_delay_millis
    }

    /// Returns the per-source resolution deadline in milliseconds.
    #[must_use]
    pub const fn source_deadline_millis(self) -> u64 {
        self.source_deadline_millis
    }

    /// Returns the Stage-5 bounded grant wait in milliseconds.
    #[must_use]
    pub const fn stage_five_grant_wait_millis(self) -> u64 {
        self.stage_five_grant_wait_millis
    }
}

impl PeerConnectionLimitsConfig {
    /// Admits validated swarm peer connection limits satisfying `max_peers_per_swarm <= max_global_peers`.
    pub fn try_new(
        params: PeerConnectionLimitsConfigConstructorParams,
    ) -> PeerConnectionLimitsConfigReturn {
        check_u64_bounds(
            SettingsBoundFieldKind::MaxPeerConnections,
            u64::from(params.max_global_peers),
            u64::from(MIN_PEER_CONNECTIONS),
            u64::from(MAX_PEER_CONNECTIONS),
        )?;
        check_u64_bounds(
            SettingsBoundFieldKind::MaxPeersPerSwarm,
            u64::from(params.max_peers_per_swarm),
            u64::from(MIN_PEER_CONNECTIONS),
            u64::from(MAX_PEER_CONNECTIONS),
        )?;
        if params.max_peers_per_swarm > params.max_global_peers {
            return Err(SettingsDeclarationError::SwarmPeerLimitExceedsGlobalLimit {
                max_peers_per_swarm: params.max_peers_per_swarm,
                max_global_peers: params.max_global_peers,
            });
        }
        Ok(Self {
            max_global_peers: params.max_global_peers,
            max_peers_per_swarm: params.max_peers_per_swarm,
        })
    }

    /// Returns the validated global peer connection limit.
    #[must_use]
    pub const fn max_global_peers(self) -> u16 {
        self.max_global_peers
    }

    /// Returns the validated per-swarm peer connection limit.
    #[must_use]
    pub const fn max_peers_per_swarm(self) -> u16 {
        self.max_peers_per_swarm
    }
}

impl WorkerPoolSizesConfig {
    /// Admits validated attempt/decryption worker pool thread counts and job concurrency ceiling.
    pub fn try_new(params: WorkerPoolSizesConfigConstructorParams) -> WorkerPoolSizesConfigReturn {
        check_u64_bounds(
            SettingsBoundFieldKind::WorkerPoolThreads,
            u64::from(params.attempt_workers),
            u64::from(MIN_WORKER_POOL_THREADS),
            u64::from(MAX_WORKER_POOL_THREADS),
        )?;
        check_u64_bounds(
            SettingsBoundFieldKind::WorkerPoolThreads,
            u64::from(params.decryption_workers),
            u64::from(MIN_WORKER_POOL_THREADS),
            u64::from(MAX_WORKER_POOL_THREADS),
        )?;
        check_u64_bounds(
            SettingsBoundFieldKind::MaxConcurrentJobs,
            u64::from(params.max_concurrent_jobs),
            u64::from(MIN_JOB_CONCURRENCY),
            u64::from(MAX_JOB_CONCURRENCY),
        )?;
        Ok(Self {
            attempt_workers: params.attempt_workers,
            decryption_workers: params.decryption_workers,
            max_concurrent_jobs: params.max_concurrent_jobs,
        })
    }

    /// Returns the validated attempt worker thread count.
    #[must_use]
    pub const fn attempt_workers(self) -> u16 {
        self.attempt_workers
    }

    /// Returns the validated decryption worker thread count.
    #[must_use]
    pub const fn decryption_workers(self) -> u16 {
        self.decryption_workers
    }

    /// Returns the validated concurrent daemon job ceiling.
    #[must_use]
    pub const fn max_concurrent_jobs(self) -> u16 {
        self.max_concurrent_jobs
    }
}

impl PreParseIntakeBoundsConfig {
    /// Admits validated pre-parse byte ceilings across settings documents, IPC frames, and loopback requests.
    pub fn try_new(
        params: PreParseIntakeBoundsConfigConstructorParams,
    ) -> PreParseIntakeBoundsConfigReturn {
        check_u64_bounds(
            SettingsBoundFieldKind::PreParseSettingsDocumentBytes,
            u64::from(params.settings_document_max_bytes),
            u64::from(MIN_SETTINGS_DOCUMENT_BYTES),
            u64::from(MAX_SETTINGS_DOCUMENT_BYTES),
        )?;
        check_u64_bounds(
            SettingsBoundFieldKind::PreParseIpcFrameBytes,
            u64::from(params.ipc_frame_max_bytes),
            u64::from(MIN_PRE_PARSE_FRAME_BYTES),
            u64::from(MAX_PRE_PARSE_FRAME_BYTES),
        )?;
        check_u64_bounds(
            SettingsBoundFieldKind::PreParseLoopbackRequestBytes,
            u64::from(params.loopback_request_max_bytes),
            u64::from(MIN_PRE_PARSE_REQUEST_CEILING_BYTES),
            u64::from(MAX_PRE_PARSE_REQUEST_CEILING_BYTES),
        )?;
        Ok(Self {
            settings_document_max_bytes: params.settings_document_max_bytes,
            ipc_frame_max_bytes: params.ipc_frame_max_bytes,
            loopback_request_max_bytes: params.loopback_request_max_bytes,
        })
    }

    /// Returns the validated JSON settings document pre-parse byte ceiling.
    #[must_use]
    pub const fn settings_document_max_bytes(self) -> u32 {
        self.settings_document_max_bytes
    }

    /// Returns the validated IPC frame pre-parse byte ceiling.
    #[must_use]
    pub const fn ipc_frame_max_bytes(self) -> u32 {
        self.ipc_frame_max_bytes
    }

    /// Returns the validated loopback package-host request pre-parse byte ceiling.
    #[must_use]
    pub const fn loopback_request_max_bytes(self) -> u32 {
        self.loopback_request_max_bytes
    }
}

impl AdapterDeadlinesAndRetriesConfig {
    /// Admits validated adapter deadline, retry budget, base backoff, and shutdown drain ceiling.
    pub fn try_new(
        params: AdapterDeadlinesAndRetriesConfigConstructorParams,
    ) -> AdapterDeadlinesAndRetriesConfigReturn {
        check_u64_bounds(
            SettingsBoundFieldKind::AdapterDeadlineMillis,
            params.adapter_deadline_millis,
            MIN_INGEST_DEADLINE_MILLIS,
            MAX_INGEST_DEADLINE_MILLIS,
        )?;
        check_u64_bounds(
            SettingsBoundFieldKind::AdapterRetryAttempts,
            u64::from(params.max_retry_attempts),
            0,
            u64::from(MAX_RETRY_ATTEMPTS),
        )?;
        check_u64_bounds(
            SettingsBoundFieldKind::AdapterRetryBackoffMillis,
            params.retry_base_backoff_millis,
            MIN_INGEST_RETRY_BACKOFF_MILLIS,
            MAX_INGEST_RETRY_BACKOFF_MILLIS,
        )?;
        if params.max_retry_attempts >= 1
            && params.retry_base_backoff_millis > params.adapter_deadline_millis
        {
            return Err(
                SettingsDeclarationError::RetryBackoffExceedsAdapterDeadline {
                    retry_base_backoff_millis: params.retry_base_backoff_millis,
                    adapter_deadline_millis: params.adapter_deadline_millis,
                },
            );
        }
        check_u64_bounds(
            SettingsBoundFieldKind::ShutdownDrainDeadlineMillis,
            params.shutdown_drain_deadline_millis,
            MIN_SHUTDOWN_DRAIN_DEADLINE_MILLIS,
            MAX_SHUTDOWN_DRAIN_DEADLINE_MILLIS,
        )?;
        Ok(Self {
            adapter_deadline_millis: params.adapter_deadline_millis,
            max_retry_attempts: params.max_retry_attempts,
            retry_base_backoff_millis: params.retry_base_backoff_millis,
            shutdown_drain_deadline_millis: params.shutdown_drain_deadline_millis,
        })
    }

    /// Returns the validated adapter call deadline in milliseconds.
    #[must_use]
    pub const fn adapter_deadline_millis(self) -> u64 {
        self.adapter_deadline_millis
    }

    /// Returns the validated maximum retry attempts.
    #[must_use]
    pub const fn max_retry_attempts(self) -> u8 {
        self.max_retry_attempts
    }

    /// Returns the validated retry base backoff in milliseconds.
    #[must_use]
    pub const fn retry_base_backoff_millis(self) -> u64 {
        self.retry_base_backoff_millis
    }

    /// Returns the validated shutdown drain deadline in milliseconds.
    #[must_use]
    pub const fn shutdown_drain_deadline_millis(self) -> u64 {
        self.shutdown_drain_deadline_millis
    }
}
