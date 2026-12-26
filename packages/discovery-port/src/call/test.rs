//! Unit tests for [`super`] family-call and contract-runner builders, function mocks, `DiscoveryCallSelection` projections, closed-set ordering, isolated opaque-source downcasting, and contract check/error diagnostics (`SW-02`).

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use crate::aggregate::DiscoveryMemberPortMap;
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
    CallDiscoveryFn, DiscoveryCallDepsOverrides, DiscoveryCallFuture, DiscoveryCallParamsOverrides,
    DiscoveryCallPayloadOverrides, DiscoveryCallReturn, DiscoveryCallSelection,
    DiscoveryConsumerContractCheck, DiscoveryConsumerContractDepsOverrides,
    DiscoveryConsumerContractErrorOverrides, DiscoveryConsumerContractFn,
    DiscoveryConsumerContractFuture, DiscoveryConsumerContractParamsOverrides,
    DiscoveryConsumerContractPayloadOverrides, DiscoveryConsumerContractReturn,
    DiscoveryConsumerContractSuccessReturnOverrides, DiscoveryOutput, DiscoveryOutputOverrides,
    DiscoveryProducerContractCheck, DiscoveryProducerContractDepsOverrides,
    DiscoveryProducerContractErrorOverrides, DiscoveryProducerContractFn,
    DiscoveryProducerContractFuture, DiscoveryProducerContractParamsOverrides,
    DiscoveryProducerContractPayloadOverrides, DiscoveryProducerContractReturn,
    DiscoveryProducerContractSuccessReturnOverrides, IDiscoveryContractFixture,
    NoopDiscoveryContractFixtureOverrides, SeedDiscoveryContractQueryParamsOverrides,
    SeedDiscoveryContractQueryPayloadOverrides, build_discovery_call_deps,
    build_discovery_call_params, build_discovery_call_payload,
    build_discovery_consumer_contract_deps, build_discovery_consumer_contract_error,
    build_discovery_consumer_contract_params, build_discovery_consumer_contract_payload,
    build_discovery_consumer_contract_success_return, build_discovery_output,
    build_discovery_producer_contract_deps, build_discovery_producer_contract_error,
    build_discovery_producer_contract_params, build_discovery_producer_contract_payload,
    build_discovery_producer_contract_success_return, build_noop_discovery_contract_fixture,
    build_seed_discovery_contract_query_params, build_seed_discovery_contract_query_payload,
    call_discovery, mock_call_discovery, mock_run_discovery_consumer_contract,
    mock_run_discovery_producer_contract, run_discovery_consumer_contract,
    run_discovery_producer_contract,
};

struct ScriptedPortCallFuture {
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

pub(super) struct PolledCallCompletion {
    pub(super) outcome: DiscoveryCallReturn,
    pub(super) poll_passes: usize,
}

pub(super) fn poll_call_future(mut fut: DiscoveryCallFuture<'_>) -> PolledCallCompletion {
    let mut cx = Context::from_waker(Waker::noop());
    let mut resolved = None;
    for pass in 1..=64_usize {
        if let Poll::Ready(outcome) = fut.as_mut().poll(&mut cx) {
            resolved = Some(PolledCallCompletion {
                outcome,
                poll_passes: pass,
            });
            break;
        }
    }
    resolved.expect("DiscoveryCallFuture resolves within 64 synchronous poll passes")
}

pub(super) fn poll_producer_contract_future(
    mut fut: DiscoveryProducerContractFuture<'_>,
) -> DiscoveryProducerContractReturn {
    let mut cx = Context::from_waker(Waker::noop());
    let mut resolved = None;
    for _ in 1..=256_usize {
        if let Poll::Ready(outcome) = fut.as_mut().poll(&mut cx) {
            resolved = Some(outcome);
            break;
        }
    }
    resolved.expect("DiscoveryProducerContractFuture resolves within 256 poll passes")
}

pub(super) fn poll_consumer_contract_future(
    mut fut: DiscoveryConsumerContractFuture<'_>,
) -> DiscoveryConsumerContractReturn {
    let mut cx = Context::from_waker(Waker::noop());
    let mut resolved = None;
    for _ in 1..=256_usize {
        if let Poll::Ready(outcome) = fut.as_mut().poll(&mut cx) {
            resolved = Some(outcome);
            break;
        }
    }
    resolved.expect("DiscoveryConsumerContractFuture resolves within 256 poll passes")
}

/// Covers: SW-02@v2
/// Contract: DiscoveryCallDeps formats sorted DiscoveryIdentifier::name keys via Debug without requiring Debug on dyn IDiscoveryPort, DiscoveryCallFuture and DiscoveryOutput satisfy Send + Sync bounds, and mock_call_discovery resolves built defaults matching CallDiscoveryFn.
/// Arrange: a DiscoveryMemberPortMap containing SeederMap and Local ports, a custom {Local, SeederMap} configured_sources stage_plan override on DiscoveryCallParamsOverrides, default DiscoveryCallPayloadOverrides, and function-pointer bindings typed as CallDiscoveryFn.
/// Act: format DiscoveryCallDeps via Debug, build overridden params and default payload, and poll mock_call_discovery to completion.
/// Assert: Debug output lists ["local", "seeder_map"] in ascending DiscoveryIdentifier order, overridden params default selection to ConfiguredStageSources and build matching bijection declarations, poll_passes equals 1, and mock_call_discovery resolves Ok(default_discovery_output).
#[test]
fn discovery_call_deps_debug_and_mock_builders_preserve_send_sync_and_overrides() {
    fn assert_send<T: Send>() {}
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}

    // Arrange
    assert_send::<DiscoveryCallFuture<'_>>();
    assert_send::<DiscoveryProducerContractFuture<'_>>();
    assert_send::<DiscoveryConsumerContractFuture<'_>>();
    assert_send_sync_static::<DiscoveryOutput>();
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
    let deps = build_discovery_call_deps(
        DiscoveryMemberPortMap::from([
            (DiscoveryIdentifier::SeederMap, seeder_port),
            (DiscoveryIdentifier::Local, local_port),
        ]),
        DiscoveryCallDepsOverrides,
    );
    let custom_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([
            DiscoveryIdentifier::Local,
            DiscoveryIdentifier::SeederMap,
        ])),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let mock_fn: CallDiscoveryFn = mock_call_discovery;
    let production_fn: CallDiscoveryFn = call_discovery;
    let _ = production_fn;

    // Act
    let debug_text = format!("{deps:?}");
    let built_params = build_discovery_call_params(DiscoveryCallParamsOverrides {
        stage_plan: Some(custom_plan),
        ..DiscoveryCallParamsOverrides::default()
    });
    let built_payload = build_discovery_call_payload(DiscoveryCallPayloadOverrides::default());
    let completion = poll_call_future(mock_fn(&deps, built_params.clone(), built_payload));

    // Assert
    assert_eq!(
        debug_text,
        "DiscoveryCallDeps { members: [\"local\", \"seeder_map\"] }"
    );
    assert_eq!(
        built_params.selection,
        DiscoveryCallSelection::ConfiguredStageSources
    );
    assert_eq!(
        built_params
            .declarations
            .keys()
            .copied()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([DiscoveryIdentifier::Local, DiscoveryIdentifier::SeederMap])
    );
    assert_eq!(completion.poll_passes, 1);
    assert_eq!(
        completion.outcome,
        Ok(build_discovery_output(DiscoveryOutputOverrides::default()))
    );
} // discovery_call_deps_debug_and_mock_builders_preserve_send_sync_and_overrides

/// Covers: SW-02@v2, BRANCH-CALL-SELECTION-PROJECTIONS
/// Contract: DiscoveryCallSelection::mode_name and DiscoveryCallSelection::selected_member map ConfiguredStageSources to ("configured_stage_sources", None) and every SingleMember(member) across DiscoveryIdentifier::ALL to ("single_member", Some(member)).
/// Arrange: ConfiguredStageSources and SingleMember(member) for every member in DiscoveryIdentifier::ALL.
/// Act: evaluate mode_name() and selected_member() on ConfiguredStageSources and on each SingleMember variant.
/// Assert: ConfiguredStageSources returns ("configured_stage_sources", None) and each SingleMember(member) returns ("single_member", Some(member)).
#[test]
fn discovery_call_selection_projects_mode_name_and_selected_member() {
    // Arrange
    let stage_selection = DiscoveryCallSelection::ConfiguredStageSources;
    let single_selections: Vec<(DiscoveryIdentifier, DiscoveryCallSelection)> =
        DiscoveryIdentifier::ALL
            .into_iter()
            .map(|member| (member, DiscoveryCallSelection::SingleMember(member)))
            .collect();

    // Act
    let stage_projection = (
        stage_selection.mode_name(),
        stage_selection.selected_member(),
    );
    let single_projections: Vec<(&'static str, Option<DiscoveryIdentifier>)> = single_selections
        .iter()
        .map(|(_, selection)| (selection.mode_name(), selection.selected_member()))
        .collect();

    // Assert
    assert_eq!(stage_projection, ("configured_stage_sources", None));
    for (index, (expected_member, _)) in single_selections.iter().enumerate() {
        assert_eq!(
            single_projections[index],
            ("single_member", Some(*expected_member))
        );
    }
} // discovery_call_selection_projects_mode_name_and_selected_member

/// Covers: SW-02@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: DiscoveryCallSelection orders ConfiguredStageSources strictly before SingleMember across DiscoveryIdentifier::ALL, and DiscoveryProducerContractCheck::ALL and DiscoveryConsumerContractCheck::ALL are strictly ascending under Ord and reproduced by collecting their reversals into BTreeSet.
/// Arrange: canonical sequence [ConfiguredStageSources, SingleMember(Local..=SeederMap)], DiscoveryProducerContractCheck::ALL, and DiscoveryConsumerContractCheck::ALL alongside reversed vectors of each.
/// Act: compare adjacent pairs under Ord and collect each reversed vector into a BTreeSet.
/// Assert: every adjacent pair satisfies window[0] < window[1] and collecting each reversed sequence into BTreeSet reproduces the exact canonical sequence of lengths 6, 6, and 6.
#[test]
fn closed_set_ordering_holds_across_selection_and_contract_check_enums() {
    // Arrange
    let mut canonical_selections = vec![DiscoveryCallSelection::ConfiguredStageSources];
    canonical_selections.extend(
        DiscoveryIdentifier::ALL
            .into_iter()
            .map(DiscoveryCallSelection::SingleMember),
    );
    let mut reversed_selections = canonical_selections.clone();
    reversed_selections.reverse();

    let mut reversed_producer = DiscoveryProducerContractCheck::ALL.to_vec();
    reversed_producer.reverse();

    let mut reversed_consumer = DiscoveryConsumerContractCheck::ALL.to_vec();
    reversed_consumer.reverse();

    // Act
    let sorted_selections: Vec<DiscoveryCallSelection> = reversed_selections
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let sorted_producer: Vec<DiscoveryProducerContractCheck> = reversed_producer
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let sorted_consumer: Vec<DiscoveryConsumerContractCheck> = reversed_consumer
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(canonical_selections.len(), 6);
    for pair in canonical_selections.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert_eq!(sorted_selections, canonical_selections);

    assert_eq!(DiscoveryProducerContractCheck::ALL.len(), 6);
    for pair in DiscoveryProducerContractCheck::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert_eq!(
        sorted_producer,
        DiscoveryProducerContractCheck::ALL.to_vec()
    );

    assert_eq!(DiscoveryConsumerContractCheck::ALL.len(), 6);
    for pair in DiscoveryConsumerContractCheck::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert_eq!(
        sorted_consumer,
        DiscoveryConsumerContractCheck::ALL.to_vec()
    );
} // closed_set_ordering_holds_across_selection_and_contract_check_enums

/// Covers: SW-02@v2, BRANCH-OUTPUT-ISOLATED-SOURCE-DOWNCAST-HIT
/// Contract: DiscoveryOutput::downcast_isolated_member_source returns Some(&E) when isolated_source_failures is Some and holds an OpaqueMemberSource of concrete runtime type E under member.
/// Arrange: a DiscoveryOutput carrying isolated_source_failures with SampleOpaqueDiscoveryMemberError under Dht (sequence 19) and Tracker (sequence 84) while SeederMap succeeded.
/// Act: invoke downcast_isolated_member_source::<SampleOpaqueDiscoveryMemberError>(DiscoveryIdentifier::Tracker).
/// Assert: returns Some(&SampleOpaqueDiscoveryMemberError { member: DiscoveryIdentifier::Tracker, sequence: 84 }).
#[test]
fn discovery_output_downcast_isolated_member_source_recovers_typed_reference_on_hit() {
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
                                sequence: Some(19),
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
                                sequence: Some(84),
                            },
                        ))),
                    }),
                ),
            ])),
        });
    let output = build_discovery_output(DiscoveryOutputOverrides {
        succeeded_sources: Some(BTreeSet::from([DiscoveryIdentifier::SeederMap])),
        isolated_source_failures: Some(Some(isolated)),
        ..DiscoveryOutputOverrides::default()
    });

    // Act
    let recovered = output.downcast_isolated_member_source::<SampleOpaqueDiscoveryMemberError>(
        DiscoveryIdentifier::Tracker,
    );

    // Assert
    assert_eq!(
        recovered,
        Some(&SampleOpaqueDiscoveryMemberError {
            member: DiscoveryIdentifier::Tracker,
            sequence: 84,
        })
    );
} // discovery_output_downcast_isolated_member_source_recovers_typed_reference_on_hit

/// Covers: SW-02@v2, BRANCH-OUTPUT-ISOLATED-SOURCE-DOWNCAST-MISS
/// Contract: DiscoveryOutput::downcast_isolated_member_source returns None when isolated_source_failures is None, when member is absent, when member holds a FamilyRefusalDetail, or when the boxed opaque error is not of runtime type E.
/// Arrange: one clean DiscoveryOutput (isolated_source_failures: None) and one DiscoveryOutput holding a FamilyRefusalDetail under Dht and a SampleOpaqueDiscoveryMemberError under Tracker.
/// Act: query downcast_isolated_member_source across None isolated_source_failures, absent Local member, FamilyRefusalDetail Dht member, and wrong concrete type DiscoveryDeclarationError on Tracker.
/// Assert: all four queries return None.
#[test]
fn discovery_output_downcast_isolated_member_source_returns_none_on_miss_arms() {
    // Arrange
    let clean_output = build_discovery_output(DiscoveryOutputOverrides::default());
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
                        source: Some(Box::new(build_sample_opaque_discovery_member_error(
                            SampleOpaqueDiscoveryMemberErrorOverrides {
                                member: Some(DiscoveryIdentifier::Tracker),
                                sequence: Some(52),
                            },
                        ))),
                    }),
                ),
            ])),
        });
    let partial_output = build_discovery_output(DiscoveryOutputOverrides {
        succeeded_sources: Some(BTreeSet::from([DiscoveryIdentifier::SeederMap])),
        isolated_source_failures: Some(Some(isolated)),
        ..DiscoveryOutputOverrides::default()
    });

    // Act
    let miss_when_none = clean_output
        .downcast_isolated_member_source::<SampleOpaqueDiscoveryMemberError>(
            DiscoveryIdentifier::Dht,
        );
    let miss_when_absent = partial_output
        .downcast_isolated_member_source::<SampleOpaqueDiscoveryMemberError>(
            DiscoveryIdentifier::Local,
        );
    let miss_when_refusal_detail = partial_output
        .downcast_isolated_member_source::<SampleOpaqueDiscoveryMemberError>(
            DiscoveryIdentifier::Dht,
        );
    let miss_when_wrong_type = partial_output
        .downcast_isolated_member_source::<DiscoveryDeclarationError>(DiscoveryIdentifier::Tracker);

    // Assert
    assert_eq!(miss_when_none, None);
    assert_eq!(miss_when_absent, None);
    assert_eq!(miss_when_refusal_detail, None);
    assert_eq!(miss_when_wrong_type, None);
} // discovery_output_downcast_isolated_member_source_returns_none_on_miss_arms

/// Covers: SW-02@v2, BRANCH-CONTRACT-CHECK-SPELLING-AND-ERROR-DIAGNOSTIC
/// Contract: DiscoveryProducerContractCheck::name and DiscoveryConsumerContractCheck::name return distinct canonical lowercase snake-case spellings, DiscoveryProducerContractError and DiscoveryConsumerContractError format secret-free Display text with failed_check.name(), member.name(), and diagnostic while returning None from Error::source, and NoopDiscoveryContractFixture plus contract mocks conform to their dyn-compatible and four-slot signatures.
/// Arrange: all 6 DiscoveryProducerContractCheck variants, all 6 DiscoveryConsumerContractCheck variants, built producer and consumer contract errors, NoopDiscoveryContractFixture behind Arc<dyn IDiscoveryContractFixture>, and producer/consumer contract deps, params, payloads, and function mocks.
/// Act: evaluate name() across both check enums, format both contract errors with Display and query Error::source(), invoke seed_query with Some and None payloads, and poll both contract function mocks.
/// Assert: check spellings match the 12 declared snake-case literals, Display outputs include failed_check.name(), member.name(), and diagnostic with Error::source() == None, seed_query returns seeded: true on Some and seeded: false on None, deps Debug formats without requiring Debug on dyn collaborators, and both function mocks resolve Ok(cases_verified: 1).
#[test]
fn contract_check_spellings_error_diagnostics_and_fixture_builders_preserve_contracts() {
    // Arrange
    let port: Arc<dyn IDiscoveryPort> =
        Arc::new(ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
            pending_polls: 0,
            outcome_factory: Box::new(|| {
                Err(build_refusal_discovery_error(
                    DiscoveryRefusalDetailErrorParamsOverrides::default(),
                ))
            }),
        }));
    let noop_fixture = build_noop_discovery_contract_fixture(NoopDiscoveryContractFixtureOverrides);
    let dyn_fixture: Arc<dyn IDiscoveryContractFixture> = Arc::new(noop_fixture);
    let producer_error =
        build_discovery_producer_contract_error(DiscoveryProducerContractErrorOverrides {
            failed_check: Some(DiscoveryProducerContractCheck::SourceAndRootAttribution),
            member: Some(DiscoveryIdentifier::SeederMap),
            diagnostic: Some(String::from("candidate source tag disagreed")),
            ..DiscoveryProducerContractErrorOverrides::default()
        });
    let consumer_error =
        build_discovery_consumer_contract_error(DiscoveryConsumerContractErrorOverrides {
            failed_check: Some(DiscoveryConsumerContractCheck::MalformedLocatorValueRefusal),
            member: Some(DiscoveryIdentifier::Tracker),
            diagnostic: Some(String::from("malformed locator was not refused")),
            ..DiscoveryConsumerContractErrorOverrides::default()
        });
    let producer_deps = build_discovery_producer_contract_deps(
        Arc::clone(&port),
        Arc::clone(&dyn_fixture),
        DiscoveryProducerContractDepsOverrides,
    );
    let consumer_deps = build_discovery_consumer_contract_deps(
        Arc::clone(&port),
        Arc::clone(&dyn_fixture),
        DiscoveryConsumerContractDepsOverrides,
    );
    let producer_mock: DiscoveryProducerContractFn = mock_run_discovery_producer_contract;
    let producer_real: DiscoveryProducerContractFn = run_discovery_producer_contract;
    let consumer_mock: DiscoveryConsumerContractFn = mock_run_discovery_consumer_contract;
    let consumer_real: DiscoveryConsumerContractFn = run_discovery_consumer_contract;
    let _ = (producer_real, consumer_real);

    // Act
    let producer_names: Vec<&'static str> = DiscoveryProducerContractCheck::ALL
        .into_iter()
        .map(DiscoveryProducerContractCheck::name)
        .collect();
    let consumer_names: Vec<&'static str> = DiscoveryConsumerContractCheck::ALL
        .into_iter()
        .map(DiscoveryConsumerContractCheck::name)
        .collect();
    let producer_display = producer_error.to_string();
    let consumer_display = consumer_error.to_string();
    let seeded_some = dyn_fixture.seed_query(
        build_seed_discovery_contract_query_params(
            SeedDiscoveryContractQueryParamsOverrides::default(),
        ),
        build_seed_discovery_contract_query_payload(
            SeedDiscoveryContractQueryPayloadOverrides::default(),
        ),
    );
    let seeded_none = dyn_fixture.seed_query(
        build_seed_discovery_contract_query_params(
            SeedDiscoveryContractQueryParamsOverrides::default(),
        ),
        build_seed_discovery_contract_query_payload(SeedDiscoveryContractQueryPayloadOverrides {
            seed_query: Some(None),
        }),
    );
    let producer_mock_out = poll_producer_contract_future(producer_mock(
        &producer_deps,
        build_discovery_producer_contract_params(
            DiscoveryProducerContractParamsOverrides::default(),
        ),
        build_discovery_producer_contract_payload(
            DiscoveryProducerContractPayloadOverrides::default(),
        ),
    ));
    let consumer_mock_out = poll_consumer_contract_future(consumer_mock(
        &consumer_deps,
        build_discovery_consumer_contract_params(
            DiscoveryConsumerContractParamsOverrides::default(),
        ),
        build_discovery_consumer_contract_payload(
            DiscoveryConsumerContractPayloadOverrides::default(),
        ),
    ));

    // Assert
    assert_eq!(
        producer_names,
        vec![
            "pre_run_acceptance",
            "port_invoke_succeeded",
            "batch_receipt_accepted",
            "candidate_receipt_decoded",
            "source_and_root_attribution",
            "family_call_output_conformance",
        ]
    );
    assert_eq!(
        consumer_names,
        vec![
            "accepted_forms_succeed",
            "unaccepted_descriptor_refusal",
            "unselected_member_and_resume_guard",
            "declared_boundary_extremes",
            "malformed_locator_value_refusal",
            "divergent_multi_homed_root_rejected",
        ]
    );
    assert!(producer_display.contains("source_and_root_attribution"));
    assert!(producer_display.contains("seeder_map"));
    assert!(producer_display.contains("candidate source tag disagreed"));
    assert!(producer_error.source().is_none());
    assert!(consumer_display.contains("malformed_locator_value_refusal"));
    assert!(consumer_display.contains("tracker"));
    assert!(consumer_display.contains("malformed locator was not refused"));
    assert!(consumer_error.source().is_none());
    assert!(seeded_some.expect("noop Some seed succeeds").seeded);
    assert!(!seeded_none.expect("noop None seed succeeds").seeded);
    assert!(format!("{producer_deps:?}").contains("DiscoveryProducerContractDeps"));
    assert!(format!("{consumer_deps:?}").contains("DiscoveryConsumerContractDeps"));
    assert_eq!(
        producer_mock_out,
        Ok(build_discovery_producer_contract_success_return(
            DiscoveryProducerContractSuccessReturnOverrides::default()
        ))
    );
    assert_eq!(
        consumer_mock_out,
        Ok(build_discovery_consumer_contract_success_return(
            DiscoveryConsumerContractSuccessReturnOverrides::default()
        ))
    );
} // contract_check_spellings_error_diagnostics_and_fixture_builders_preserve_contracts
