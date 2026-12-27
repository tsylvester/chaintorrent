//! Unit tests covering monotonic [`DhtDiscoveryDeclaration::narrow_for_settings`] and pre-fold
//! [`DhtDiscoveryDeclaration::admits_plan_params`] for [`super`].

use std::collections::BTreeSet;

use discovery_port::declaration::{
    DiscoveryAdmittedPeerPolicy, DiscoveryIdentifier, DiscoveryPerSourceCandidateLimitOverrides,
    DiscoveryStagePlanParamsOverrides, build_discovery_per_source_candidate_limit,
    build_discovery_stage_plan_params,
};
use protocol_products::swarm_locators::SwarmCodecKind;

use crate::settings::{
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_MAX_CONCURRENT_LOOKUPS, DEFAULT_MAX_RETRY_ATTEMPTS,
    DEFAULT_MAX_UDP_DATAGRAM_BYTES, DEFAULT_QUERY_FAN_OUT, DEFAULT_RETRY_BACKOFF_CEILING_MILLIS,
    DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS, DhtDiscoverySettingsOverrides, DhtUdpBindScope,
    MIN_CALL_DEADLINE_MILLIS, MIN_MAX_CONCURRENT_LOOKUPS, MIN_MAX_RETRY_ATTEMPTS,
    MIN_QUERY_FAN_OUT, MIN_RETRY_BACKOFF_CEILING_MILLIS, MIN_RETRY_INITIAL_BACKOFF_MILLIS,
    MIN_UDP_DATAGRAM_BYTES, build_dht_discovery_settings,
};

use super::{
    DhtDiscoveryDeclarationError, DhtDiscoveryDeclarationScopeKind, build_dht_discovery_declaration,
};

/// Covers: SW-02@v2, BRANCH-NARROW-FOR-SETTINGS-WIDENING-REFUSED, BRANCH-NARROW-FOR-SETTINGS-VALID
/// Contract: narrow_for_settings enforces monotonic least-authority narrowing across all nine ordered operational bounds (udp_bind_scope, max_candidates_per_query, query_fan_out, max_concurrent_lookups, max_udp_datagram_bytes, call_deadline_millis, retry_initial_backoff_millis, retry_backoff_ceiling_millis, max_retry_attempts) and returns a SettingsScoped declaration on valid narrowing.
/// Arrange: a SettingsScoped parent declaration at default bounds (Ipv4Unspecified, 64 candidates) and ten child settings fixtures attempting each of the nine widenings plus one valid monotonic narrowing to LoopbackOnly and minimum bounds.
/// Act: invoke parent.narrow_for_settings on all ten child settings fixtures.
/// Assert: each widening attempt returns its exact *WideningRefused error with parent and requested values, while the monotonic child succeeds with narrowed SettingsScoped bounds.
#[test]
fn narrow_for_settings_enforces_monotonic_least_authority() {
    // Arrange
    let static_decl = build_dht_discovery_declaration(Default::default());
    let parent_settings = build_dht_discovery_settings(Default::default());
    let Ok(parent) = static_decl.narrow_for_settings(&parent_settings) else {
        panic!("default settings narrowing from static ceiling must succeed");
    };

    let widen_udp = build_dht_discovery_settings(DhtDiscoverySettingsOverrides {
        udp_bind_scope: Some(DhtUdpBindScope::DualStackUnspecified),
        ..Default::default()
    });
    let widen_candidates = build_dht_discovery_settings(DhtDiscoverySettingsOverrides {
        max_candidates_per_query: Some(build_discovery_per_source_candidate_limit(
            DiscoveryPerSourceCandidateLimitOverrides { limit: Some(128) },
        )),
        ..Default::default()
    });
    let widen_fan_out = build_dht_discovery_settings(DhtDiscoverySettingsOverrides {
        query_fan_out: Some(DEFAULT_QUERY_FAN_OUT + 1),
        ..Default::default()
    });
    let widen_lookups = build_dht_discovery_settings(DhtDiscoverySettingsOverrides {
        max_concurrent_lookups: Some(DEFAULT_MAX_CONCURRENT_LOOKUPS + 1),
        ..Default::default()
    });
    let widen_datagram = build_dht_discovery_settings(DhtDiscoverySettingsOverrides {
        max_udp_datagram_bytes: Some(DEFAULT_MAX_UDP_DATAGRAM_BYTES + 1),
        ..Default::default()
    });
    let widen_deadline = build_dht_discovery_settings(DhtDiscoverySettingsOverrides {
        call_deadline_millis: Some(DEFAULT_CALL_DEADLINE_MILLIS + 1),
        ..Default::default()
    });
    let widen_initial = build_dht_discovery_settings(DhtDiscoverySettingsOverrides {
        retry_initial_backoff_millis: Some(DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS + 1),
        ..Default::default()
    });
    let widen_ceiling = build_dht_discovery_settings(DhtDiscoverySettingsOverrides {
        retry_backoff_ceiling_millis: Some(DEFAULT_RETRY_BACKOFF_CEILING_MILLIS + 1),
        ..Default::default()
    });
    let widen_retries = build_dht_discovery_settings(DhtDiscoverySettingsOverrides {
        max_retry_attempts: Some(DEFAULT_MAX_RETRY_ATTEMPTS + 1),
        ..Default::default()
    });
    let valid_child = build_dht_discovery_settings(DhtDiscoverySettingsOverrides {
        udp_bind_scope: Some(DhtUdpBindScope::LoopbackOnly),
        max_candidates_per_query: Some(build_discovery_per_source_candidate_limit(
            DiscoveryPerSourceCandidateLimitOverrides { limit: Some(16) },
        )),
        query_fan_out: Some(MIN_QUERY_FAN_OUT),
        max_concurrent_lookups: Some(MIN_MAX_CONCURRENT_LOOKUPS),
        max_udp_datagram_bytes: Some(MIN_UDP_DATAGRAM_BYTES),
        call_deadline_millis: Some(MIN_CALL_DEADLINE_MILLIS),
        retry_initial_backoff_millis: Some(MIN_RETRY_INITIAL_BACKOFF_MILLIS),
        retry_backoff_ceiling_millis: Some(MIN_RETRY_BACKOFF_CEILING_MILLIS),
        max_retry_attempts: Some(MIN_MAX_RETRY_ATTEMPTS),
        ..Default::default()
    });

    // Act
    let udp_err = parent.narrow_for_settings(&widen_udp);
    let candidates_err = parent.narrow_for_settings(&widen_candidates);
    let fan_out_err = parent.narrow_for_settings(&widen_fan_out);
    let lookups_err = parent.narrow_for_settings(&widen_lookups);
    let datagram_err = parent.narrow_for_settings(&widen_datagram);
    let deadline_err = parent.narrow_for_settings(&widen_deadline);
    let initial_err = parent.narrow_for_settings(&widen_initial);
    let ceiling_err = parent.narrow_for_settings(&widen_ceiling);
    let retries_err = parent.narrow_for_settings(&widen_retries);
    let child_ok = parent.narrow_for_settings(&valid_child);

    // Assert
    assert_eq!(
        udp_err,
        Err(DhtDiscoveryDeclarationError::UdpBindScopeWideningRefused {
            parent_scope: DhtUdpBindScope::Ipv4Unspecified,
            requested_scope: DhtUdpBindScope::DualStackUnspecified,
        })
    );
    assert_eq!(
        candidates_err,
        Err(
            DhtDiscoveryDeclarationError::CandidateLimitWideningRefused {
                parent_limit: 64,
                requested_limit: 128,
            }
        )
    );
    assert_eq!(
        fan_out_err,
        Err(DhtDiscoveryDeclarationError::QueryFanOutWideningRefused {
            parent_fan_out: DEFAULT_QUERY_FAN_OUT,
            requested_fan_out: DEFAULT_QUERY_FAN_OUT + 1,
        })
    );
    assert_eq!(
        lookups_err,
        Err(
            DhtDiscoveryDeclarationError::MaxConcurrentLookupsWideningRefused {
                parent_lookups: DEFAULT_MAX_CONCURRENT_LOOKUPS,
                requested_lookups: DEFAULT_MAX_CONCURRENT_LOOKUPS + 1,
            }
        )
    );
    assert_eq!(
        datagram_err,
        Err(
            DhtDiscoveryDeclarationError::MaxUdpDatagramBytesWideningRefused {
                parent_bytes: DEFAULT_MAX_UDP_DATAGRAM_BYTES,
                requested_bytes: DEFAULT_MAX_UDP_DATAGRAM_BYTES + 1,
            }
        )
    );
    assert_eq!(
        deadline_err,
        Err(DhtDiscoveryDeclarationError::CallDeadlineWideningRefused {
            parent_deadline_millis: DEFAULT_CALL_DEADLINE_MILLIS,
            requested_deadline_millis: DEFAULT_CALL_DEADLINE_MILLIS + 1,
        })
    );
    assert_eq!(
        initial_err,
        Err(
            DhtDiscoveryDeclarationError::RetryInitialBackoffWideningRefused {
                parent_millis: DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS,
                requested_millis: DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS + 1,
            }
        )
    );
    assert_eq!(
        ceiling_err,
        Err(
            DhtDiscoveryDeclarationError::RetryBackoffCeilingWideningRefused {
                parent_millis: DEFAULT_RETRY_BACKOFF_CEILING_MILLIS,
                requested_millis: DEFAULT_RETRY_BACKOFF_CEILING_MILLIS + 1,
            }
        )
    );
    assert_eq!(
        retries_err,
        Err(
            DhtDiscoveryDeclarationError::MaxRetryAttemptsWideningRefused {
                parent_attempts: DEFAULT_MAX_RETRY_ATTEMPTS,
                requested_attempts: DEFAULT_MAX_RETRY_ATTEMPTS + 1,
            }
        )
    );
    let Ok(narrowed) = child_ok else {
        panic!("monotonic child narrowing must succeed");
    };
    assert_eq!(
        narrowed.scope_kind(),
        DhtDiscoveryDeclarationScopeKind::SettingsScoped
    );
    assert_eq!(narrowed.udp_bind_scope(), DhtUdpBindScope::LoopbackOnly);
    assert_eq!(narrowed.member_declaration().max_candidates_per_query(), 16);
    assert_eq!(narrowed.query_fan_out(), MIN_QUERY_FAN_OUT);
    assert_eq!(
        narrowed.max_concurrent_lookups(),
        MIN_MAX_CONCURRENT_LOOKUPS
    );
    assert_eq!(narrowed.max_udp_datagram_bytes(), MIN_UDP_DATAGRAM_BYTES);
    assert_eq!(narrowed.call_deadline_millis(), MIN_CALL_DEADLINE_MILLIS);
    assert_eq!(
        narrowed.retry_initial_backoff_millis(),
        MIN_RETRY_INITIAL_BACKOFF_MILLIS
    );
    assert_eq!(
        narrowed.retry_backoff_ceiling_millis(),
        MIN_RETRY_BACKOFF_CEILING_MILLIS
    );
    assert_eq!(narrowed.max_retry_attempts(), MIN_MAX_RETRY_ATTEMPTS);
} // narrow_for_settings_enforces_monotonic_least_authority

/// Covers: SW-02@v2, BRANCH-ADMITS-PLAN-PARAMS-REFUSED, BRANCH-ADMITS-PLAN-PARAMS-VALID
/// Contract: admits_plan_params admits stage plans including Dht with either admitted peer policy and either output codec within max_candidates_per_query, and refuses plans excluding Dht or exceeding the declared candidate ceiling.
/// Arrange: a SettingsScoped declaration capped at 32 candidates per query, two valid stage plans (LocalNetwork + FieldFrame at 32, GlobalUnicast + EvmAbi at 16), one plan excluding Dht, and one plan requesting 64 candidates.
/// Act: invoke admits_plan_params on all four stage plans.
/// Assert: both valid plans return Ok(()), excluding Dht returns PlanExcludesDhtSource, and requesting 64 returns PlanCandidatesPerSourceExceedsDeclaration { requested_limit: 64, declared_limit: 32 }.
#[test]
fn admits_plan_params_enforces_source_codec_and_candidate_ceiling() {
    // Arrange
    let static_decl = build_dht_discovery_declaration(Default::default());
    let capped_settings = build_dht_discovery_settings(DhtDiscoverySettingsOverrides {
        max_candidates_per_query: Some(build_discovery_per_source_candidate_limit(
            DiscoveryPerSourceCandidateLimitOverrides { limit: Some(32) },
        )),
        ..Default::default()
    });
    let Ok(capped_decl) = static_decl.narrow_for_settings(&capped_settings) else {
        panic!("32-candidate narrowing must succeed");
    };

    let valid_local_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([DiscoveryIdentifier::Dht])),
        admitted_peer_policy: Some(DiscoveryAdmittedPeerPolicy::LocalNetwork),
        output_codec_kind: Some(SwarmCodecKind::FieldFrame),
        max_candidates_per_source: Some(32),
        max_aggregated_candidates: Some(32),
        ..Default::default()
    });
    let valid_global_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([
            DiscoveryIdentifier::Dht,
            DiscoveryIdentifier::SeederMap,
        ])),
        admitted_peer_policy: Some(DiscoveryAdmittedPeerPolicy::GlobalUnicast),
        output_codec_kind: Some(SwarmCodecKind::EvmAbi),
        max_candidates_per_source: Some(16),
        max_aggregated_candidates: Some(16),
        ..Default::default()
    });
    let excludes_dht_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([
            DiscoveryIdentifier::Local,
            DiscoveryIdentifier::Tracker,
        ])),
        admitted_peer_policy: Some(DiscoveryAdmittedPeerPolicy::GlobalUnicast),
        output_codec_kind: Some(SwarmCodecKind::FieldFrame),
        max_candidates_per_source: Some(16),
        max_aggregated_candidates: Some(16),
        ..Default::default()
    });
    let exceeds_limit_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([DiscoveryIdentifier::Dht])),
        admitted_peer_policy: Some(DiscoveryAdmittedPeerPolicy::GlobalUnicast),
        output_codec_kind: Some(SwarmCodecKind::FieldFrame),
        max_candidates_per_source: Some(64),
        max_aggregated_candidates: Some(64),
        ..Default::default()
    });

    // Act
    let local_ok = capped_decl.admits_plan_params(&valid_local_plan);
    let global_ok = capped_decl.admits_plan_params(&valid_global_plan);
    let excluded_err = capped_decl.admits_plan_params(&excludes_dht_plan);
    let limit_err = capped_decl.admits_plan_params(&exceeds_limit_plan);

    // Assert
    assert_eq!(local_ok, Ok(()));
    assert_eq!(global_ok, Ok(()));
    assert_eq!(
        excluded_err,
        Err(DhtDiscoveryDeclarationError::PlanExcludesDhtSource)
    );
    assert_eq!(
        limit_err,
        Err(
            DhtDiscoveryDeclarationError::PlanCandidatesPerSourceExceedsDeclaration {
                requested_limit: 64,
                declared_limit: 32,
            }
        )
    );
} // admits_plan_params_enforces_source_codec_and_candidate_ceiling
