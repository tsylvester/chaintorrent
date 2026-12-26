//! Unit tests for [`super::aggregate_discovery`] source-failure attribution conflicts and all-sources-exhausted synthesis (`SW-02`).

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use crate::declaration::{
    DiscoveryIdentifier, DiscoveryStagePlanParamsOverrides, build_discovery_stage_plan_params,
};
use crate::error::{
    DiscoveryDisposition, DiscoveryErrorCauseKind, DiscoveryErrorOverrides, DiscoveryRefusalDetail,
    DiscoveryRefusalDetailErrorParamsOverrides, DiscoverySourceAggregationError,
    NonEmptyDiscoverySourceFailuresOverrides, SampleOpaqueDiscoveryMemberError,
    SampleOpaqueDiscoveryMemberErrorOverrides, build_discovery_error,
    build_exhausted_discovery_error, build_refusal_discovery_error,
    build_sample_opaque_discovery_member_error,
};

use super::test::{ScriptedDiscoveryPort, ScriptedDiscoveryPortParams, poll_future_to_completion};
use super::{
    AggregateDiscoveryDepsOverrides, AggregateDiscoveryParamsOverrides,
    AggregateDiscoveryPayloadOverrides, DiscoveryMemberPortMap, aggregate_discovery,
    build_aggregate_discovery_deps, build_aggregate_discovery_params,
    build_aggregate_discovery_payload,
};

/// Covers: SW-02@v3, BRANCH-SOURCE-FAILURE-ATTRIBUTION-CONFLICT@v2
/// Contract: when a protocol-violating IDiscoveryPort returns an IsolateNonAuthoritativeSource DiscoveryError carrying NestedExhaustedSources or MemberKeyMismatch, aggregate_discovery fails closed with synthesized Ord::max DiscoveryDisposition, offending member attribution, and DiscoveryRefusalDetail::SourceAggregation.
/// Arrange: a nested-exhausted case with Dht returning an ExhaustedNonAuthoritativeSources ValueRefusal alongside Tracker returning a PreEffectFailure, and a key-mismatch case with Dht returning a ValueRefusal misattributed to Some(Pex) alongside Tracker returning a ValueRefusal.
/// Act: invoke aggregate_discovery on both attribution-conflict arrangements and poll to completion.
/// Assert: the nested-exhausted case returns Err equal to a PreEffectFailure (Ord::max across ValueRefusal and PreEffectFailure) attributed to Some(Dht) with SourceAggregation(NestedExhaustedSources { member: Dht }); the key-mismatch case returns Err equal to a ValueRefusal attributed to Some(Dht) with SourceAggregation(MemberKeyMismatch { expected_member: Dht, actual_member: Pex }).
#[test]
fn aggregate_discovery_refuses_nested_exhausted_and_misattributed_member_source_failures_fail_closed()
 {
    // Arrange
    let stage_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([
            DiscoveryIdentifier::Dht,
            DiscoveryIdentifier::Tracker,
        ])),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let params = build_aggregate_discovery_params(AggregateDiscoveryParamsOverrides {
        stage_plan: Some(stage_plan),
        ..AggregateDiscoveryParamsOverrides::default()
    });
    let payload = build_aggregate_discovery_payload(AggregateDiscoveryPayloadOverrides::default());

    let nested_deps = build_aggregate_discovery_deps(
        DiscoveryMemberPortMap::from([
            (
                DiscoveryIdentifier::Dht,
                ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
                    pending_polls: 0,
                    outcome_factory: Box::new(|| {
                        Err(build_exhausted_discovery_error(
                            NonEmptyDiscoverySourceFailuresOverrides {
                                failures: Some(BTreeMap::from([(
                                    DiscoveryIdentifier::Dht,
                                    build_refusal_discovery_error(
                                        DiscoveryRefusalDetailErrorParamsOverrides {
                                            disposition: Some(DiscoveryDisposition::ValueRefusal),
                                            member: Some(Some(DiscoveryIdentifier::Dht)),
                                            detail: None,
                                        },
                                    ),
                                )])),
                            },
                        ))
                    }),
                })
                .into_dyn_port(),
            ),
            (
                DiscoveryIdentifier::Tracker,
                ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
                    pending_polls: 0,
                    outcome_factory: Box::new(|| {
                        Err(build_discovery_error(DiscoveryErrorOverrides {
                            disposition: Some(DiscoveryDisposition::PreEffectFailure),
                            member: Some(DiscoveryIdentifier::Tracker),
                            source: None,
                        }))
                    }),
                })
                .into_dyn_port(),
            ),
        ]),
        AggregateDiscoveryDepsOverrides,
    );

    let mismatch_deps = build_aggregate_discovery_deps(
        DiscoveryMemberPortMap::from([
            (
                DiscoveryIdentifier::Dht,
                ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
                    pending_polls: 0,
                    outcome_factory: Box::new(|| {
                        Err(build_discovery_error(DiscoveryErrorOverrides {
                            disposition: Some(DiscoveryDisposition::ValueRefusal),
                            member: Some(DiscoveryIdentifier::Pex),
                            source: None,
                        }))
                    }),
                })
                .into_dyn_port(),
            ),
            (
                DiscoveryIdentifier::Tracker,
                ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
                    pending_polls: 0,
                    outcome_factory: Box::new(|| {
                        Err(build_refusal_discovery_error(
                            DiscoveryRefusalDetailErrorParamsOverrides {
                                disposition: Some(DiscoveryDisposition::ValueRefusal),
                                member: Some(Some(DiscoveryIdentifier::Tracker)),
                                detail: None,
                            },
                        ))
                    }),
                })
                .into_dyn_port(),
            ),
        ]),
        AggregateDiscoveryDepsOverrides,
    );

    // Act
    let (nested_outcome, _) = poll_future_to_completion(aggregate_discovery(
        &nested_deps,
        params.clone(),
        payload.clone(),
    ));
    let (mismatch_outcome, _) =
        poll_future_to_completion(aggregate_discovery(&mismatch_deps, params, payload));

    // Assert
    assert_eq!(
        nested_outcome,
        Err(build_refusal_discovery_error(
            DiscoveryRefusalDetailErrorParamsOverrides {
                disposition: Some(DiscoveryDisposition::PreEffectFailure),
                member: Some(Some(DiscoveryIdentifier::Dht)),
                detail: Some(DiscoveryRefusalDetail::SourceAggregation(
                    DiscoverySourceAggregationError::NestedExhaustedSources {
                        member: DiscoveryIdentifier::Dht,
                    },
                )),
            }
        ))
    );
    assert_eq!(
        mismatch_outcome,
        Err(build_refusal_discovery_error(
            DiscoveryRefusalDetailErrorParamsOverrides {
                disposition: Some(DiscoveryDisposition::ValueRefusal),
                member: Some(Some(DiscoveryIdentifier::Dht)),
                detail: Some(DiscoveryRefusalDetail::SourceAggregation(
                    DiscoverySourceAggregationError::MemberKeyMismatch {
                        expected_member: DiscoveryIdentifier::Dht,
                        actual_member: DiscoveryIdentifier::Pex,
                    },
                )),
            }
        ))
    );
} // aggregate_discovery_refuses_nested_exhausted_and_misattributed_member_source_failures_fail_closed

/// Covers: SW-02@v3, BRANCH-ALL-CONFIGURED-SOURCES-EXHAUSTED@v2
/// Contract: when every configured non-authoritative source fails with zero AbortStageImmediately failure, aggregate_discovery wraps NonEmptyDiscoverySourceFailures via DiscoveryError::from_exhausted_sources, synthesizing Ord::max disposition while preserving per-member opaque reference downcasting.
/// Arrange: a mixed opaque-source case where Dht raises ValueRefusal (sequence 10) and Tracker raises PreEffectFailure (sequence 20), and a refusal-only case where both Dht and Tracker raise UnselectedIdentifier ValueRefusal errors.
/// Act: invoke aggregate_discovery on both exhausted arrangements and poll to completion.
/// Assert: the mixed case equals the expected ExhaustedNonAuthoritativeSources DiscoveryError with PreEffectFailure disposition, ExhaustedNonAuthoritativeSources cause_kind, member() == None, exhausted_sources().is_some(), and downcast_source_member_error recovering both Dht (10) and Tracker (20) opaque errors; the refusal-only case equals the expected ExhaustedNonAuthoritativeSources DiscoveryError with ValueRefusal disposition and ExhaustedNonAuthoritativeSources cause_kind.
#[test]
fn aggregate_discovery_synthesizes_exhausted_non_authoritative_sources_error_with_opaque_downcasting()
 {
    // Arrange
    let stage_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([
            DiscoveryIdentifier::Dht,
            DiscoveryIdentifier::Tracker,
        ])),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let params = build_aggregate_discovery_params(AggregateDiscoveryParamsOverrides {
        stage_plan: Some(stage_plan),
        ..AggregateDiscoveryParamsOverrides::default()
    });
    let payload = build_aggregate_discovery_payload(AggregateDiscoveryPayloadOverrides::default());

    let mixed_deps = build_aggregate_discovery_deps(
        DiscoveryMemberPortMap::from([
            (
                DiscoveryIdentifier::Dht,
                ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
                    pending_polls: 0,
                    outcome_factory: Box::new(|| {
                        Err(build_discovery_error(DiscoveryErrorOverrides {
                            disposition: Some(DiscoveryDisposition::ValueRefusal),
                            member: Some(DiscoveryIdentifier::Dht),
                            source: Some(Box::new(build_sample_opaque_discovery_member_error(
                                SampleOpaqueDiscoveryMemberErrorOverrides {
                                    member: Some(DiscoveryIdentifier::Dht),
                                    sequence: Some(10),
                                },
                            ))),
                        }))
                    }),
                })
                .into_dyn_port(),
            ),
            (
                DiscoveryIdentifier::Tracker,
                ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
                    pending_polls: 1,
                    outcome_factory: Box::new(|| {
                        Err(build_discovery_error(DiscoveryErrorOverrides {
                            disposition: Some(DiscoveryDisposition::PreEffectFailure),
                            member: Some(DiscoveryIdentifier::Tracker),
                            source: Some(Box::new(build_sample_opaque_discovery_member_error(
                                SampleOpaqueDiscoveryMemberErrorOverrides {
                                    member: Some(DiscoveryIdentifier::Tracker),
                                    sequence: Some(20),
                                },
                            ))),
                        }))
                    }),
                })
                .into_dyn_port(),
            ),
        ]),
        AggregateDiscoveryDepsOverrides,
    );

    let refusal_only_deps = build_aggregate_discovery_deps(
        DiscoveryMemberPortMap::from([
            (
                DiscoveryIdentifier::Dht,
                ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
                    pending_polls: 0,
                    outcome_factory: Box::new(|| {
                        Err(build_refusal_discovery_error(
                            DiscoveryRefusalDetailErrorParamsOverrides {
                                disposition: Some(DiscoveryDisposition::ValueRefusal),
                                member: Some(Some(DiscoveryIdentifier::Dht)),
                                detail: Some(DiscoveryRefusalDetail::UnselectedIdentifier {
                                    identifier: DiscoveryIdentifier::Dht,
                                }),
                            },
                        ))
                    }),
                })
                .into_dyn_port(),
            ),
            (
                DiscoveryIdentifier::Tracker,
                ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
                    pending_polls: 0,
                    outcome_factory: Box::new(|| {
                        Err(build_refusal_discovery_error(
                            DiscoveryRefusalDetailErrorParamsOverrides {
                                disposition: Some(DiscoveryDisposition::ValueRefusal),
                                member: Some(Some(DiscoveryIdentifier::Tracker)),
                                detail: Some(DiscoveryRefusalDetail::UnselectedIdentifier {
                                    identifier: DiscoveryIdentifier::Tracker,
                                }),
                            },
                        ))
                    }),
                })
                .into_dyn_port(),
            ),
        ]),
        AggregateDiscoveryDepsOverrides,
    );

    // Act
    let (mixed_outcome, _) = poll_future_to_completion(aggregate_discovery(
        &mixed_deps,
        params.clone(),
        payload.clone(),
    ));
    let (refusal_only_outcome, _) =
        poll_future_to_completion(aggregate_discovery(&refusal_only_deps, params, payload));

    // Assert
    let mixed_err =
        mixed_outcome.expect_err("all failing sources return ExhaustedNonAuthoritativeSources");
    assert_eq!(
        mixed_err,
        build_exhausted_discovery_error(NonEmptyDiscoverySourceFailuresOverrides {
            failures: Some(BTreeMap::from([
                (
                    DiscoveryIdentifier::Dht,
                    build_discovery_error(DiscoveryErrorOverrides {
                        disposition: Some(DiscoveryDisposition::ValueRefusal),
                        member: Some(DiscoveryIdentifier::Dht),
                        source: None,
                    }),
                ),
                (
                    DiscoveryIdentifier::Tracker,
                    build_discovery_error(DiscoveryErrorOverrides {
                        disposition: Some(DiscoveryDisposition::PreEffectFailure),
                        member: Some(DiscoveryIdentifier::Tracker),
                        source: None,
                    }),
                ),
            ])),
        })
    );
    assert_eq!(
        mixed_err.cause_kind(),
        DiscoveryErrorCauseKind::ExhaustedNonAuthoritativeSources
    );
    assert_eq!(mixed_err.member(), None);
    assert!(mixed_err.exhausted_sources().is_some());
    assert_eq!(
        mixed_err.downcast_source_member_error::<SampleOpaqueDiscoveryMemberError>(
            DiscoveryIdentifier::Dht
        ),
        Some(&SampleOpaqueDiscoveryMemberError {
            member: DiscoveryIdentifier::Dht,
            sequence: 10,
        })
    );
    assert_eq!(
        mixed_err.downcast_source_member_error::<SampleOpaqueDiscoveryMemberError>(
            DiscoveryIdentifier::Tracker
        ),
        Some(&SampleOpaqueDiscoveryMemberError {
            member: DiscoveryIdentifier::Tracker,
            sequence: 20,
        })
    );

    let refusal_only_err =
        refusal_only_outcome.expect_err("all ValueRefusal sources synthesize ValueRefusal");
    assert_eq!(
        refusal_only_err,
        build_exhausted_discovery_error(NonEmptyDiscoverySourceFailuresOverrides {
            failures: Some(BTreeMap::from([
                (
                    DiscoveryIdentifier::Dht,
                    build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
                        disposition: Some(DiscoveryDisposition::ValueRefusal),
                        member: Some(Some(DiscoveryIdentifier::Dht)),
                        detail: Some(DiscoveryRefusalDetail::UnselectedIdentifier {
                            identifier: DiscoveryIdentifier::Dht,
                        }),
                    }),
                ),
                (
                    DiscoveryIdentifier::Tracker,
                    build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
                        disposition: Some(DiscoveryDisposition::ValueRefusal),
                        member: Some(Some(DiscoveryIdentifier::Tracker)),
                        detail: Some(DiscoveryRefusalDetail::UnselectedIdentifier {
                            identifier: DiscoveryIdentifier::Tracker,
                        }),
                    }),
                ),
            ])),
        })
    );
    assert_eq!(
        refusal_only_err.disposition(),
        DiscoveryDisposition::ValueRefusal
    );
    assert_eq!(
        refusal_only_err.cause_kind(),
        DiscoveryErrorCauseKind::ExhaustedNonAuthoritativeSources
    );
} // aggregate_discovery_synthesizes_exhausted_non_authoritative_sources_error_with_opaque_downcasting
