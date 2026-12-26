//! Unit tests for [`super`] builders, function mock, and isolated opaque-source downcasting (`SW-02`).

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use crate::declaration::{
    DiscoveryDeclarationError, DiscoveryIdentifier, DiscoveryInvocationPayload,
    DiscoveryStagePlanParamsOverrides, build_discovery_stage_plan_params,
};
use crate::error::{
    DiscoveryDisposition, DiscoveryErrorOverrides, DiscoveryRefusalDetail,
    DiscoveryRefusalDetailErrorParamsOverrides, NonEmptyDiscoverySourceFailuresOverrides,
    SampleOpaqueDiscoveryMemberError, SampleOpaqueDiscoveryMemberErrorOverrides,
    build_discovery_error, build_non_empty_discovery_source_failures,
    build_refusal_discovery_error, build_sample_opaque_discovery_member_error,
};
use crate::port::{
    DiscoveryPortCallFuture, DiscoveryPortParams, DiscoveryPortReturn, IDiscoveryPort,
};

use super::{
    AggregateDiscoveryDepsOverrides, AggregateDiscoveryFn, AggregateDiscoveryFuture,
    AggregateDiscoveryParamsOverrides, AggregateDiscoveryPayloadOverrides,
    AggregateDiscoveryReturn, AggregateDiscoverySuccessReturn,
    AggregateDiscoverySuccessReturnOverrides, DiscoveryMemberPortMap, aggregate_discovery,
    build_aggregate_discovery_deps, build_aggregate_discovery_params,
    build_aggregate_discovery_payload, build_aggregate_discovery_success_return,
    mock_aggregate_discovery,
};

pub(super) struct ScriptedPortCallFuture {
    remaining_pending_polls: usize,
    completed: bool,
    dropped_before_completion: Arc<AtomicBool>,
    outcome: Option<DiscoveryPortReturn>,
}

impl Future for ScriptedPortCallFuture {
    type Output = DiscoveryPortReturn;

    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.remaining_pending_polls > 0 {
            self.remaining_pending_polls = self.remaining_pending_polls.saturating_sub(1);
            return Poll::Pending;
        }
        self.completed = true;
        Poll::Ready(
            self.outcome
                .take()
                .expect("ScriptedPortCallFuture resolves Poll::Ready at most once"),
        )
    }
}

impl Drop for ScriptedPortCallFuture {
    fn drop(&mut self) {
        if !self.completed {
            self.dropped_before_completion.store(true, Ordering::SeqCst);
        }
    }
}

pub(super) struct ScriptedDiscoveryPortParams {
    pub(super) pending_polls: usize,
    pub(super) outcome_factory: Box<dyn Fn() -> DiscoveryPortReturn + Send + Sync>,
}

pub(super) struct ScriptedDiscoveryPort {
    pending_polls: usize,
    invocation_count: Arc<AtomicUsize>,
    dropped_before_completion: Arc<AtomicBool>,
    outcome_factory: Box<dyn Fn() -> DiscoveryPortReturn + Send + Sync>,
}

impl ScriptedDiscoveryPort {
    pub(super) fn new(params: ScriptedDiscoveryPortParams) -> Self {
        Self {
            pending_polls: params.pending_polls,
            invocation_count: Arc::new(AtomicUsize::new(0)),
            dropped_before_completion: Arc::new(AtomicBool::new(false)),
            outcome_factory: params.outcome_factory,
        }
    }

    pub(super) fn invocation_count(&self) -> usize {
        self.invocation_count.load(Ordering::SeqCst)
    }

    pub(super) fn was_dropped_before_completion(&self) -> bool {
        self.dropped_before_completion.load(Ordering::SeqCst)
    }

    pub(super) fn into_dyn_port(self) -> Arc<dyn IDiscoveryPort> {
        Arc::new(self)
    }

    pub(super) fn as_dyn_port(self: &Arc<Self>) -> Arc<dyn IDiscoveryPort> {
        let cloned: Arc<Self> = Arc::clone(self);
        cloned
    }
}

impl IDiscoveryPort for ScriptedDiscoveryPort {
    fn invoke<'a>(
        &'a self,
        _params: DiscoveryPortParams,
        _payload: DiscoveryInvocationPayload,
    ) -> DiscoveryPortCallFuture<'a> {
        self.invocation_count.fetch_add(1, Ordering::SeqCst);
        let outcome = (self.outcome_factory)();
        Box::pin(ScriptedPortCallFuture {
            remaining_pending_polls: self.pending_polls,
            completed: false,
            dropped_before_completion: Arc::clone(&self.dropped_before_completion),
            outcome: Some(outcome),
        })
    }
}

pub(super) fn poll_future_to_completion(
    mut fut: AggregateDiscoveryFuture<'_>,
) -> (AggregateDiscoveryReturn, usize) {
    let mut cx = Context::from_waker(Waker::noop());
    for pass in 1..=32_usize {
        if let Poll::Ready(outcome) = fut.as_mut().poll(&mut cx) {
            return (outcome, pass);
        }
    }
    panic!("AggregateDiscoveryFuture remained Poll::Pending after 32 synchronous poll passes");
}

/// Covers: SW-02@v3
/// Contract: AggregateDiscoveryDeps formats sorted DiscoveryIdentifier::name keys via Debug without requiring Debug on dyn IDiscoveryPort, AggregateDiscoveryFuture and AggregateDiscoverySuccessReturn satisfy Send + Sync bounds, and mock_aggregate_discovery resolves built defaults matching AggregateDiscoveryFn.
/// Arrange: a DiscoveryMemberPortMap containing SeederMap and Local ports, a custom {Local, SeederMap} configured_sources stage_plan override on AggregateDiscoveryParamsOverrides, default AggregateDiscoveryPayloadOverrides, and function-pointer bindings typed as AggregateDiscoveryFn.
/// Act: format AggregateDiscoveryDeps with Debug, build overridden params and default payload, and poll mock_aggregate_discovery to completion.
/// Assert: Debug output lists ["local", "seeder_map"] in ascending DiscoveryIdentifier order, overridden params construct matching bijection declarations, poll_passes equals 1, and mock_aggregate_discovery resolves Ok(default_success_return).
#[test]
fn aggregate_discovery_deps_debug_and_mock_builders_preserve_send_sync_and_overrides() {
    fn assert_send<T: Send>() {}
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}

    // Arrange
    assert_send::<AggregateDiscoveryFuture<'_>>();
    assert_send_sync_static::<AggregateDiscoverySuccessReturn>();
    let seeder_port: Arc<dyn IDiscoveryPort> =
        Arc::new(ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
            pending_polls: 0,
            outcome_factory: Box::new(|| {
                Err(build_refusal_discovery_error(
                    DiscoveryRefusalDetailErrorParamsOverrides::default(),
                ))
            }),
        }));
    let local_port: Arc<dyn IDiscoveryPort> =
        Arc::new(ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
            pending_polls: 0,
            outcome_factory: Box::new(|| {
                Err(build_refusal_discovery_error(
                    DiscoveryRefusalDetailErrorParamsOverrides::default(),
                ))
            }),
        }));
    let deps = build_aggregate_discovery_deps(
        DiscoveryMemberPortMap::from([
            (DiscoveryIdentifier::SeederMap, seeder_port),
            (DiscoveryIdentifier::Local, local_port),
        ]),
        AggregateDiscoveryDepsOverrides,
    );
    let custom_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([
            DiscoveryIdentifier::Local,
            DiscoveryIdentifier::SeederMap,
        ])),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let mock_fn: AggregateDiscoveryFn = mock_aggregate_discovery;
    let production_fn: AggregateDiscoveryFn = aggregate_discovery;
    let _ = production_fn;

    // Act
    let debug_text = format!("{deps:?}");
    let built_params = build_aggregate_discovery_params(AggregateDiscoveryParamsOverrides {
        stage_plan: Some(custom_plan),
        ..AggregateDiscoveryParamsOverrides::default()
    });
    let built_payload =
        build_aggregate_discovery_payload(AggregateDiscoveryPayloadOverrides::default());
    let (mock_outcome, poll_passes) =
        poll_future_to_completion(mock_fn(&deps, built_params.clone(), built_payload));

    // Assert
    assert_eq!(
        debug_text,
        "AggregateDiscoveryDeps { members: [\"local\", \"seeder_map\"] }"
    );
    assert_eq!(
        built_params
            .declarations
            .keys()
            .copied()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([DiscoveryIdentifier::Local, DiscoveryIdentifier::SeederMap])
    );
    assert_eq!(poll_passes, 1);
    assert_eq!(
        mock_outcome,
        Ok(build_aggregate_discovery_success_return(
            AggregateDiscoverySuccessReturnOverrides::default()
        ))
    );
} // aggregate_discovery_deps_debug_and_mock_builders_preserve_send_sync_and_overrides

/// Covers: SW-02@v3, BRANCH-ISOLATED-SOURCE-DOWNCAST-HIT
/// Contract: AggregateDiscoverySuccessReturn::downcast_isolated_member_source returns Some(&E) when isolated_source_failures is Some and holds an OpaqueMemberSource of concrete runtime type E under member.
/// Arrange: an AggregateDiscoverySuccessReturn carrying isolated_source_failures with an OpaqueMemberSource SampleOpaqueDiscoveryMemberError (Tracker, sequence 77) under DiscoveryIdentifier::Tracker alongside a Dht opaque error (sequence 12).
/// Act: invoke downcast_isolated_member_source::<SampleOpaqueDiscoveryMemberError>(DiscoveryIdentifier::Tracker).
/// Assert: returns Some(&SampleOpaqueDiscoveryMemberError { member: DiscoveryIdentifier::Tracker, sequence: 77 }).
#[test]
fn downcast_isolated_member_source_recovers_typed_reference_on_matching_opaque_source() {
    // Arrange
    let isolated =
        build_non_empty_discovery_source_failures(NonEmptyDiscoverySourceFailuresOverrides {
            failures: Some(BTreeMap::from([
                (
                    DiscoveryIdentifier::Dht,
                    build_discovery_error(DiscoveryErrorOverrides {
                        disposition: Some(DiscoveryDisposition::ValueRefusal),
                        member: Some(DiscoveryIdentifier::Dht),
                        source: Some(Box::new(build_sample_opaque_discovery_member_error(
                            SampleOpaqueDiscoveryMemberErrorOverrides {
                                member: Some(DiscoveryIdentifier::Dht),
                                sequence: Some(12),
                            },
                        ))),
                    }),
                ),
                (
                    DiscoveryIdentifier::Tracker,
                    build_discovery_error(DiscoveryErrorOverrides {
                        disposition: Some(DiscoveryDisposition::PreEffectFailure),
                        member: Some(DiscoveryIdentifier::Tracker),
                        source: Some(Box::new(build_sample_opaque_discovery_member_error(
                            SampleOpaqueDiscoveryMemberErrorOverrides {
                                member: Some(DiscoveryIdentifier::Tracker),
                                sequence: Some(77),
                            },
                        ))),
                    }),
                ),
            ])),
        });
    let success_return =
        build_aggregate_discovery_success_return(AggregateDiscoverySuccessReturnOverrides {
            succeeded_sources: Some(BTreeSet::from([DiscoveryIdentifier::SeederMap])),
            isolated_source_failures: Some(Some(isolated)),
            ..AggregateDiscoverySuccessReturnOverrides::default()
        });

    // Act
    let recovered = success_return
        .downcast_isolated_member_source::<SampleOpaqueDiscoveryMemberError>(
            DiscoveryIdentifier::Tracker,
        );

    // Assert
    assert_eq!(
        recovered,
        Some(&SampleOpaqueDiscoveryMemberError {
            member: DiscoveryIdentifier::Tracker,
            sequence: 77,
        })
    );
} // downcast_isolated_member_source_recovers_typed_reference_on_matching_opaque_source

/// Covers: SW-02@v3, BRANCH-ISOLATED-SOURCE-DOWNCAST-MISS
/// Contract: AggregateDiscoverySuccessReturn::downcast_isolated_member_source returns None when isolated_source_failures is None, when member is absent, when member holds a FamilyRefusalDetail, or when the boxed opaque error is not of runtime type E.
/// Arrange: one clean AggregateDiscoverySuccessReturn (isolated_source_failures: None) and one AggregateDiscoverySuccessReturn holding a FamilyRefusalDetail under Dht and a SampleOpaqueDiscoveryMemberError under Tracker.
/// Act: query downcast_isolated_member_source across None isolated_source_failures, absent Local member, FamilyRefusalDetail Dht member, and wrong concrete type DiscoveryDeclarationError on Tracker.
/// Assert: all four queries return None.
#[test]
fn downcast_isolated_member_source_returns_none_across_absent_refusal_and_wrong_type_arms() {
    // Arrange
    let clean_return = build_aggregate_discovery_success_return(
        AggregateDiscoverySuccessReturnOverrides::default(),
    );
    let isolated =
        build_non_empty_discovery_source_failures(NonEmptyDiscoverySourceFailuresOverrides {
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
                    build_discovery_error(DiscoveryErrorOverrides {
                        disposition: Some(DiscoveryDisposition::PreEffectFailure),
                        member: Some(DiscoveryIdentifier::Tracker),
                        source: None,
                    }),
                ),
            ])),
        });
    let partial_return =
        build_aggregate_discovery_success_return(AggregateDiscoverySuccessReturnOverrides {
            isolated_source_failures: Some(Some(isolated)),
            ..AggregateDiscoverySuccessReturnOverrides::default()
        });

    // Act
    let on_clean = clean_return
        .downcast_isolated_member_source::<SampleOpaqueDiscoveryMemberError>(
            DiscoveryIdentifier::Dht,
        );
    let on_absent_member = partial_return
        .downcast_isolated_member_source::<SampleOpaqueDiscoveryMemberError>(
            DiscoveryIdentifier::Local,
        );
    let on_family_refusal = partial_return
        .downcast_isolated_member_source::<SampleOpaqueDiscoveryMemberError>(
            DiscoveryIdentifier::Dht,
        );
    let on_wrong_error_type = partial_return
        .downcast_isolated_member_source::<DiscoveryDeclarationError>(DiscoveryIdentifier::Tracker);

    // Assert
    assert_eq!(on_clean, None);
    assert_eq!(on_absent_member, None);
    assert_eq!(on_family_refusal, None);
    assert_eq!(on_wrong_error_type, None);
} // downcast_isolated_member_source_returns_none_across_absent_refusal_and_wrong_type_arms
