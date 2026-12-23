//! Unit tests covering `HedgedResolutionTimingConfig`, `PeerConnectionLimitsConfig`, and `WorkerPoolSizesConfig` in [`super`].

use super::{
    HedgedResolutionTimingConfig, HedgedResolutionTimingConfigConstructorParamsOverrides,
    MAX_HEDGED_DELAY_MILLIS, MAX_HEDGED_SOURCE_DEADLINE_MILLIS, MAX_JOB_CONCURRENCY,
    MAX_PEER_CONNECTIONS, MAX_STAGE_FIVE_GRANT_WAIT_MILLIS, MAX_WORKER_POOL_THREADS,
    MIN_HEDGED_DELAY_MILLIS, MIN_HEDGED_SOURCE_DEADLINE_MILLIS, MIN_JOB_CONCURRENCY,
    MIN_PEER_CONNECTIONS, MIN_STAGE_FIVE_GRANT_WAIT_MILLIS, MIN_WORKER_POOL_THREADS,
    PeerConnectionLimitsConfig, PeerConnectionLimitsConfigConstructorParamsOverrides,
    SettingsBoundFieldKind, SettingsDeclarationError, WorkerPoolSizesConfig,
    WorkerPoolSizesConfigConstructorParamsOverrides, build_hedged_resolution_timing_config,
    build_hedged_resolution_timing_config_constructor_params, build_peer_connection_limits_config,
    build_peer_connection_limits_config_constructor_params, build_worker_pool_sizes_config,
    build_worker_pool_sizes_config_constructor_params,
};

/// Covers: ST-01, BRANCH-HEDGED-TIMING-OUT-OF-BOUNDS, BRANCH-HEDGED-TIMING-VALID, BRANCH-PEER-LIMITS-OUT-OF-BOUNDS, BRANCH-PEER-LIMITS-VALID, BRANCH-WORKER-POOL-SIZES-OUT-OF-BOUNDS, BRANCH-WORKER-POOL-SIZES-VALID
/// Contract: HedgedResolutionTimingConfig, PeerConnectionLimitsConfig, and WorkerPoolSizesConfig refuse out-of-range and cross-field invariant violations fail-closed and admit valid bounds with exact getters.
/// Arrange: table of invalid cases, inclusive-equality boundary params (stage_delay == source_deadline, max_peers_per_swarm == max_global_peers), and valid default builders for hedged timing, peer limits, and worker pool sizes.
/// Act: invoke try_new on each invalid and inclusive-equality case plus valid builders.
/// Assert: every invalid case returns its exact whole SettingsDeclarationError and inclusive-equality plus valid builder configs expose exact getter values.
#[test]
fn hedged_timing_peer_limits_and_worker_pools_enforce_all_bounds() {
    // Arrange
    let hedged_invalid = [
        (
            "stage_delay_below_min",
            build_hedged_resolution_timing_config_constructor_params(
                HedgedResolutionTimingConfigConstructorParamsOverrides {
                    stage_delay_millis: Some(MIN_HEDGED_DELAY_MILLIS - 1),
                    ..Default::default()
                },
            ),
            SettingsDeclarationError::BoundBelowMinimum {
                field: SettingsBoundFieldKind::HedgedStageDelayMillis,
                actual: MIN_HEDGED_DELAY_MILLIS - 1,
                min_allowed: MIN_HEDGED_DELAY_MILLIS,
            },
        ),
        (
            "stage_delay_above_max",
            build_hedged_resolution_timing_config_constructor_params(
                HedgedResolutionTimingConfigConstructorParamsOverrides {
                    stage_delay_millis: Some(MAX_HEDGED_DELAY_MILLIS + 1),
                    source_deadline_millis: Some(MAX_HEDGED_SOURCE_DEADLINE_MILLIS),
                    ..Default::default()
                },
            ),
            SettingsDeclarationError::BoundExceedsMaximum {
                field: SettingsBoundFieldKind::HedgedStageDelayMillis,
                actual: MAX_HEDGED_DELAY_MILLIS + 1,
                max_allowed: MAX_HEDGED_DELAY_MILLIS,
            },
        ),
        (
            "source_deadline_below_min",
            build_hedged_resolution_timing_config_constructor_params(
                HedgedResolutionTimingConfigConstructorParamsOverrides {
                    stage_delay_millis: Some(MIN_HEDGED_DELAY_MILLIS),
                    source_deadline_millis: Some(MIN_HEDGED_SOURCE_DEADLINE_MILLIS - 1),
                    ..Default::default()
                },
            ),
            SettingsDeclarationError::BoundBelowMinimum {
                field: SettingsBoundFieldKind::HedgedSourceDeadlineMillis,
                actual: MIN_HEDGED_SOURCE_DEADLINE_MILLIS - 1,
                min_allowed: MIN_HEDGED_SOURCE_DEADLINE_MILLIS,
            },
        ),
        (
            "source_deadline_above_max",
            build_hedged_resolution_timing_config_constructor_params(
                HedgedResolutionTimingConfigConstructorParamsOverrides {
                    source_deadline_millis: Some(MAX_HEDGED_SOURCE_DEADLINE_MILLIS + 1),
                    ..Default::default()
                },
            ),
            SettingsDeclarationError::BoundExceedsMaximum {
                field: SettingsBoundFieldKind::HedgedSourceDeadlineMillis,
                actual: MAX_HEDGED_SOURCE_DEADLINE_MILLIS + 1,
                max_allowed: MAX_HEDGED_SOURCE_DEADLINE_MILLIS,
            },
        ),
        (
            "stage_delay_exceeds_deadline",
            build_hedged_resolution_timing_config_constructor_params(
                HedgedResolutionTimingConfigConstructorParamsOverrides {
                    stage_delay_millis: Some(2_000),
                    source_deadline_millis: Some(1_000),
                    ..Default::default()
                },
            ),
            SettingsDeclarationError::HedgedDelayExceedsSourceDeadline {
                stage_delay_millis: 2_000,
                source_deadline_millis: 1_000,
            },
        ),
        (
            "stage_five_wait_below_min",
            build_hedged_resolution_timing_config_constructor_params(
                HedgedResolutionTimingConfigConstructorParamsOverrides {
                    stage_five_grant_wait_millis: Some(MIN_STAGE_FIVE_GRANT_WAIT_MILLIS - 1),
                    ..Default::default()
                },
            ),
            SettingsDeclarationError::BoundBelowMinimum {
                field: SettingsBoundFieldKind::HedgedStageFiveGrantWaitMillis,
                actual: MIN_STAGE_FIVE_GRANT_WAIT_MILLIS - 1,
                min_allowed: MIN_STAGE_FIVE_GRANT_WAIT_MILLIS,
            },
        ),
        (
            "stage_five_wait_above_max",
            build_hedged_resolution_timing_config_constructor_params(
                HedgedResolutionTimingConfigConstructorParamsOverrides {
                    stage_five_grant_wait_millis: Some(MAX_STAGE_FIVE_GRANT_WAIT_MILLIS + 1),
                    ..Default::default()
                },
            ),
            SettingsDeclarationError::BoundExceedsMaximum {
                field: SettingsBoundFieldKind::HedgedStageFiveGrantWaitMillis,
                actual: MAX_STAGE_FIVE_GRANT_WAIT_MILLIS + 1,
                max_allowed: MAX_STAGE_FIVE_GRANT_WAIT_MILLIS,
            },
        ),
    ];
    let peer_invalid = [
        (
            "global_below_min",
            build_peer_connection_limits_config_constructor_params(
                PeerConnectionLimitsConfigConstructorParamsOverrides {
                    max_global_peers: Some(0),
                    ..Default::default()
                },
            ),
            SettingsDeclarationError::BoundBelowMinimum {
                field: SettingsBoundFieldKind::MaxPeerConnections,
                actual: 0,
                min_allowed: u64::from(MIN_PEER_CONNECTIONS),
            },
        ),
        (
            "global_above_max",
            build_peer_connection_limits_config_constructor_params(
                PeerConnectionLimitsConfigConstructorParamsOverrides {
                    max_global_peers: Some(MAX_PEER_CONNECTIONS + 1),
                    ..Default::default()
                },
            ),
            SettingsDeclarationError::BoundExceedsMaximum {
                field: SettingsBoundFieldKind::MaxPeerConnections,
                actual: u64::from(MAX_PEER_CONNECTIONS + 1),
                max_allowed: u64::from(MAX_PEER_CONNECTIONS),
            },
        ),
        (
            "swarm_below_min",
            build_peer_connection_limits_config_constructor_params(
                PeerConnectionLimitsConfigConstructorParamsOverrides {
                    max_peers_per_swarm: Some(0),
                    ..Default::default()
                },
            ),
            SettingsDeclarationError::BoundBelowMinimum {
                field: SettingsBoundFieldKind::MaxPeersPerSwarm,
                actual: 0,
                min_allowed: u64::from(MIN_PEER_CONNECTIONS),
            },
        ),
        (
            "swarm_above_max",
            build_peer_connection_limits_config_constructor_params(
                PeerConnectionLimitsConfigConstructorParamsOverrides {
                    max_global_peers: Some(MAX_PEER_CONNECTIONS),
                    max_peers_per_swarm: Some(MAX_PEER_CONNECTIONS + 1),
                },
            ),
            SettingsDeclarationError::BoundExceedsMaximum {
                field: SettingsBoundFieldKind::MaxPeersPerSwarm,
                actual: u64::from(MAX_PEER_CONNECTIONS + 1),
                max_allowed: u64::from(MAX_PEER_CONNECTIONS),
            },
        ),
        (
            "swarm_exceeds_global",
            build_peer_connection_limits_config_constructor_params(
                PeerConnectionLimitsConfigConstructorParamsOverrides {
                    max_global_peers: Some(32),
                    max_peers_per_swarm: Some(64),
                },
            ),
            SettingsDeclarationError::SwarmPeerLimitExceedsGlobalLimit {
                max_peers_per_swarm: 64,
                max_global_peers: 32,
            },
        ),
    ];
    let worker_invalid = [
        (
            "attempt_workers_below_min",
            build_worker_pool_sizes_config_constructor_params(
                WorkerPoolSizesConfigConstructorParamsOverrides {
                    attempt_workers: Some(0),
                    ..Default::default()
                },
            ),
            SettingsDeclarationError::BoundBelowMinimum {
                field: SettingsBoundFieldKind::WorkerPoolThreads,
                actual: 0,
                min_allowed: u64::from(MIN_WORKER_POOL_THREADS),
            },
        ),
        (
            "attempt_workers_above_max",
            build_worker_pool_sizes_config_constructor_params(
                WorkerPoolSizesConfigConstructorParamsOverrides {
                    attempt_workers: Some(MAX_WORKER_POOL_THREADS + 1),
                    ..Default::default()
                },
            ),
            SettingsDeclarationError::BoundExceedsMaximum {
                field: SettingsBoundFieldKind::WorkerPoolThreads,
                actual: u64::from(MAX_WORKER_POOL_THREADS + 1),
                max_allowed: u64::from(MAX_WORKER_POOL_THREADS),
            },
        ),
        (
            "decryption_workers_below_min",
            build_worker_pool_sizes_config_constructor_params(
                WorkerPoolSizesConfigConstructorParamsOverrides {
                    decryption_workers: Some(0),
                    ..Default::default()
                },
            ),
            SettingsDeclarationError::BoundBelowMinimum {
                field: SettingsBoundFieldKind::WorkerPoolThreads,
                actual: 0,
                min_allowed: u64::from(MIN_WORKER_POOL_THREADS),
            },
        ),
        (
            "decryption_workers_above_max",
            build_worker_pool_sizes_config_constructor_params(
                WorkerPoolSizesConfigConstructorParamsOverrides {
                    decryption_workers: Some(MAX_WORKER_POOL_THREADS + 1),
                    ..Default::default()
                },
            ),
            SettingsDeclarationError::BoundExceedsMaximum {
                field: SettingsBoundFieldKind::WorkerPoolThreads,
                actual: u64::from(MAX_WORKER_POOL_THREADS + 1),
                max_allowed: u64::from(MAX_WORKER_POOL_THREADS),
            },
        ),
        (
            "jobs_below_min",
            build_worker_pool_sizes_config_constructor_params(
                WorkerPoolSizesConfigConstructorParamsOverrides {
                    max_concurrent_jobs: Some(0),
                    ..Default::default()
                },
            ),
            SettingsDeclarationError::BoundBelowMinimum {
                field: SettingsBoundFieldKind::MaxConcurrentJobs,
                actual: 0,
                min_allowed: u64::from(MIN_JOB_CONCURRENCY),
            },
        ),
        (
            "jobs_above_max",
            build_worker_pool_sizes_config_constructor_params(
                WorkerPoolSizesConfigConstructorParamsOverrides {
                    max_concurrent_jobs: Some(MAX_JOB_CONCURRENCY + 1),
                    ..Default::default()
                },
            ),
            SettingsDeclarationError::BoundExceedsMaximum {
                field: SettingsBoundFieldKind::MaxConcurrentJobs,
                actual: u64::from(MAX_JOB_CONCURRENCY + 1),
                max_allowed: u64::from(MAX_JOB_CONCURRENCY),
            },
        ),
    ];

    let equal_hedged_params = build_hedged_resolution_timing_config_constructor_params(
        HedgedResolutionTimingConfigConstructorParamsOverrides {
            stage_delay_millis: Some(1_000),
            source_deadline_millis: Some(1_000),
            ..Default::default()
        },
    );
    let equal_peers_params = build_peer_connection_limits_config_constructor_params(
        PeerConnectionLimitsConfigConstructorParamsOverrides {
            max_global_peers: Some(64),
            max_peers_per_swarm: Some(64),
        },
    );

    // Act
    let hedged_results: Vec<_> = hedged_invalid
        .into_iter()
        .map(|(label, params, expected)| {
            (
                label,
                HedgedResolutionTimingConfig::try_new(params),
                expected,
            )
        })
        .collect();
    let peer_results: Vec<_> = peer_invalid
        .into_iter()
        .map(|(label, params, expected)| {
            (label, PeerConnectionLimitsConfig::try_new(params), expected)
        })
        .collect();
    let worker_results: Vec<_> = worker_invalid
        .into_iter()
        .map(|(label, params, expected)| (label, WorkerPoolSizesConfig::try_new(params), expected))
        .collect();
    let equal_hedged = HedgedResolutionTimingConfig::try_new(equal_hedged_params);
    let equal_peers = PeerConnectionLimitsConfig::try_new(equal_peers_params);
    let hedged = build_hedged_resolution_timing_config(Default::default());
    let peers = build_peer_connection_limits_config(Default::default());
    let workers = build_worker_pool_sizes_config(Default::default());

    // Assert
    for (label, actual, expected) in hedged_results {
        assert_eq!(actual, Err(expected), "{label}");
    }
    for (label, actual, expected) in peer_results {
        assert_eq!(actual, Err(expected), "{label}");
    }
    for (label, actual, expected) in worker_results {
        assert_eq!(actual, Err(expected), "{label}");
    }
    let equal_hedged_ok = equal_hedged.expect("stage_delay == source_deadline must be admitted");
    assert_eq!(equal_hedged_ok.stage_delay_millis(), 1_000);
    assert_eq!(equal_hedged_ok.source_deadline_millis(), 1_000);
    let equal_peers_ok =
        equal_peers.expect("max_peers_per_swarm == max_global_peers must be admitted");
    assert_eq!(equal_peers_ok.max_global_peers(), 64);
    assert_eq!(equal_peers_ok.max_peers_per_swarm(), 64);
    assert_eq!(hedged.stage_delay_millis(), 150);
    assert_eq!(hedged.source_deadline_millis(), 5_000);
    assert_eq!(hedged.stage_five_grant_wait_millis(), 15_000);
    assert_eq!(peers.max_global_peers(), 128);
    assert_eq!(peers.max_peers_per_swarm(), 32);
    assert_eq!(workers.attempt_workers(), 8);
    assert_eq!(workers.decryption_workers(), 4);
    assert_eq!(workers.max_concurrent_jobs(), 16);
} // hedged_timing_peer_limits_and_worker_pools_enforce_all_bounds
