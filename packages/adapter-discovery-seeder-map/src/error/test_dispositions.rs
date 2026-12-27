//! Unit tests covering disposition classification, aggregation-policy projection, and
//! safe recovery-action projection across all six [`SeederMapDiscoveryError`] variants.

use chain_port::error::{
    ChainCauseInput, ChainDisposition, ChainErrorOverrides, SampleChainMemberErrorOverrides,
    build_chain_error, build_sample_chain_member_error,
};
use clock_port::error::{
    ClockDisposition, ClockErrorConstructorParamsOverrides, build_clock_error,
};
use discovery_port::error::{DiscoveryAggregationFailurePolicy, DiscoveryDisposition};

use crate::declaration::SEEDER_MAP_INNER_CHAIN_OPERATION;

use super::{
    SeederMapDiscoveryErrorKind, SeederMapDiscoveryErrorOverrides,
    SeederMapDiscoveryRecoveryAction, build_seeder_map_discovery_error,
};

/// Covers: SW-02@v2, BRANCH-DISPOSITION-LOCAL-VALUE-REFUSAL, BRANCH-DISPOSITION-CALL-DEADLINE-PRE-EFFECT
/// Contract: local query, settlement-tier floor, and locator-hint refusals classify as ValueRefusal while CallDeadlineExpired classifies as PreEffectFailure, all projecting IsolateNonAuthoritativeSource.
/// Arrange: all four local SeederMapDiscoveryError variants built via build_seeder_map_discovery_error.
/// Act: evaluate disposition() and aggregation_policy() on each local variant.
/// Assert: local refusals return ValueRefusal, CallDeadlineExpired returns PreEffectFailure, and all four project IsolateNonAuthoritativeSource.
#[test]
fn local_variants_classify_dispositions_and_isolate_non_authoritative_source() {
    // Arrange
    let local_cases = [
        (
            build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
                kind: Some(SeederMapDiscoveryErrorKind::DeploymentLocatorQuery),
                ..Default::default()
            }),
            DiscoveryDisposition::ValueRefusal,
        ),
        (
            build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
                kind: Some(SeederMapDiscoveryErrorKind::SettlementTierFloor),
                ..Default::default()
            }),
            DiscoveryDisposition::ValueRefusal,
        ),
        (
            build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
                kind: Some(SeederMapDiscoveryErrorKind::MalformedLocatorHint),
                ..Default::default()
            }),
            DiscoveryDisposition::ValueRefusal,
        ),
        (
            build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
                kind: Some(SeederMapDiscoveryErrorKind::CallDeadlineExpired),
                ..Default::default()
            }),
            DiscoveryDisposition::PreEffectFailure,
        ),
    ];

    // Act
    let results: Vec<_> = local_cases
        .iter()
        .map(|(err, expected)| (*expected, err.disposition(), err.aggregation_policy()))
        .collect();

    // Assert
    for (expected_disposition, actual_disposition, actual_policy) in results {
        assert_eq!(actual_disposition, expected_disposition);
        assert_eq!(
            actual_policy,
            DiscoveryAggregationFailurePolicy::IsolateNonAuthoritativeSource
        );
    }
} // local_variants_classify_dispositions_and_isolate_non_authoritative_source

/// Covers: SW-02@v2, BRANCH-DISPOSITION-INNER-CHAIN-MAPPED, BRANCH-DISPOSITION-INNER-CLOCK-MAPPED
/// Contract: InnerChain and InnerClock map all four ChainDisposition and ClockDisposition variants one-to-one to DiscoveryDisposition and delegate aggregation_policy() without masking post-effect or ambiguous failures.
/// Arrange: four InnerChain errors across all ChainDisposition variants and four InnerClock errors across all ClockDisposition variants.
/// Act: query disposition() and aggregation_policy() on every wrapped inner error.
/// Assert: ValueRefusal and PreEffectFailure project IsolateNonAuthoritativeSource while SettledPostEffectFailure and AmbiguousInFlightFailure project AbortStageImmediately.
#[test]
fn inner_chain_and_clock_errors_preserve_all_four_dispositions_and_policies() {
    // Arrange
    let chain_cases = [
        (
            ChainDisposition::ValueRefusal,
            DiscoveryDisposition::ValueRefusal,
            DiscoveryAggregationFailurePolicy::IsolateNonAuthoritativeSource,
        ),
        (
            ChainDisposition::PreEffectFailure,
            DiscoveryDisposition::PreEffectFailure,
            DiscoveryAggregationFailurePolicy::IsolateNonAuthoritativeSource,
        ),
        (
            ChainDisposition::SettledPostEffectFailure,
            DiscoveryDisposition::SettledPostEffectFailure,
            DiscoveryAggregationFailurePolicy::AbortStageImmediately,
        ),
        (
            ChainDisposition::AmbiguousInFlightFailure,
            DiscoveryDisposition::AmbiguousInFlightFailure,
            DiscoveryAggregationFailurePolicy::AbortStageImmediately,
        ),
    ];
    let clock_cases = [
        (
            ClockDisposition::ValueRefusal,
            DiscoveryDisposition::ValueRefusal,
            DiscoveryAggregationFailurePolicy::IsolateNonAuthoritativeSource,
        ),
        (
            ClockDisposition::PreEffectFailure,
            DiscoveryDisposition::PreEffectFailure,
            DiscoveryAggregationFailurePolicy::IsolateNonAuthoritativeSource,
        ),
        (
            ClockDisposition::SettledPostEffectFailure,
            DiscoveryDisposition::SettledPostEffectFailure,
            DiscoveryAggregationFailurePolicy::AbortStageImmediately,
        ),
        (
            ClockDisposition::AmbiguousInFlightFailure,
            DiscoveryDisposition::AmbiguousInFlightFailure,
            DiscoveryAggregationFailurePolicy::AbortStageImmediately,
        ),
    ];

    // Act
    let chain_results: Vec<_> = chain_cases
        .into_iter()
        .map(|(chain_disp, expected_disp, expected_policy)| {
            let err = build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
                kind: Some(SeederMapDiscoveryErrorKind::InnerChain),
                chain_error: Some(Box::new(build_chain_error(ChainErrorOverrides {
                    disposition: Some(chain_disp),
                    operation: Some(SEEDER_MAP_INNER_CHAIN_OPERATION),
                    cause: Some(ChainCauseInput::MemberSource(Box::new(
                        build_sample_chain_member_error(SampleChainMemberErrorOverrides {
                            operation: Some(SEEDER_MAP_INNER_CHAIN_OPERATION),
                            code: Some(11_u16),
                            ..Default::default()
                        }),
                    ))),
                    ..Default::default()
                }))),
                ..Default::default()
            });
            (
                expected_disp,
                expected_policy,
                err.disposition(),
                err.aggregation_policy(),
            )
        })
        .collect();
    let clock_results: Vec<_> = clock_cases
        .into_iter()
        .map(|(clock_disp, expected_disp, expected_policy)| {
            let err = build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
                kind: Some(SeederMapDiscoveryErrorKind::InnerClock),
                clock_error: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
                    disposition: Some(clock_disp),
                    cause: None,
                })),
                ..Default::default()
            });
            (
                expected_disp,
                expected_policy,
                err.disposition(),
                err.aggregation_policy(),
            )
        })
        .collect();

    // Assert
    for (expected_disp, expected_policy, actual_disp, actual_policy) in chain_results {
        assert_eq!(actual_disp, expected_disp);
        assert_eq!(actual_policy, expected_policy);
    }
    for (expected_disp, expected_policy, actual_disp, actual_policy) in clock_results {
        assert_eq!(actual_disp, expected_disp);
        assert_eq!(actual_policy, expected_policy);
    }
} // inner_chain_and_clock_errors_preserve_all_four_dispositions_and_policies

/// Covers: XA-04@v4, BRANCH-RECOVERY-ACTION-PROJECTION
/// Contract: recovery_action() projects each SeederMapDiscoveryError variant (and InnerClock disposition split) to its exact safe SeederMapDiscoveryRecoveryAction.
/// Arrange: errors covering DeploymentLocatorQuery, MalformedLocatorHint, SettlementTierFloor, CallDeadlineExpired, InnerChain, and all four ClockDisposition variants of InnerClock.
/// Act: evaluate recovery_action() on every variant.
/// Assert: each variant yields its exact documented safe SeederMapDiscoveryRecoveryAction.
#[test]
fn recovery_action_projects_safe_guidance_for_every_variant_and_clock_disposition() {
    // Arrange
    let cases = [
        (
            build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
                kind: Some(SeederMapDiscoveryErrorKind::DeploymentLocatorQuery),
                ..Default::default()
            }),
            SeederMapDiscoveryRecoveryAction::InspectQueryAndDeclaration,
        ),
        (
            build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
                kind: Some(SeederMapDiscoveryErrorKind::MalformedLocatorHint),
                ..Default::default()
            }),
            SeederMapDiscoveryRecoveryAction::InspectQueryAndDeclaration,
        ),
        (
            build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
                kind: Some(SeederMapDiscoveryErrorKind::SettlementTierFloor),
                ..Default::default()
            }),
            SeederMapDiscoveryRecoveryAction::AwaitMinimumSettlementTier,
        ),
        (
            build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
                kind: Some(SeederMapDiscoveryErrorKind::CallDeadlineExpired),
                ..Default::default()
            }),
            SeederMapDiscoveryRecoveryAction::RetryWithinDeadlineBudget,
        ),
        (
            build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
                kind: Some(SeederMapDiscoveryErrorKind::InnerChain),
                ..Default::default()
            }),
            SeederMapDiscoveryRecoveryAction::FollowChainQuorumGuidance,
        ),
        (
            build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
                kind: Some(SeederMapDiscoveryErrorKind::InnerClock),
                clock_error: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
                    disposition: Some(ClockDisposition::ValueRefusal),
                    cause: None,
                })),
                ..Default::default()
            }),
            SeederMapDiscoveryRecoveryAction::InspectClockAuthorityScope,
        ),
        (
            build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
                kind: Some(SeederMapDiscoveryErrorKind::InnerClock),
                clock_error: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
                    disposition: Some(ClockDisposition::PreEffectFailure),
                    cause: None,
                })),
                ..Default::default()
            }),
            SeederMapDiscoveryRecoveryAction::RetryWithinDeadlineBudget,
        ),
        (
            build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
                kind: Some(SeederMapDiscoveryErrorKind::InnerClock),
                clock_error: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
                    disposition: Some(ClockDisposition::SettledPostEffectFailure),
                    cause: None,
                })),
                ..Default::default()
            }),
            SeederMapDiscoveryRecoveryAction::RetryWithinDeadlineBudget,
        ),
        (
            build_seeder_map_discovery_error(SeederMapDiscoveryErrorOverrides {
                kind: Some(SeederMapDiscoveryErrorKind::InnerClock),
                clock_error: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
                    disposition: Some(ClockDisposition::AmbiguousInFlightFailure),
                    cause: None,
                })),
                ..Default::default()
            }),
            SeederMapDiscoveryRecoveryAction::RetryWithinDeadlineBudget,
        ),
    ];

    // Act
    let actual: Vec<_> = cases
        .iter()
        .map(|(err, expected)| (*expected, err.recovery_action()))
        .collect();

    // Assert
    for (expected, got) in actual {
        assert_eq!(got, expected);
    }
} // recovery_action_projects_safe_guidance_for_every_variant_and_clock_disposition
