//! Unit tests for [`super::aggregate_discovery`] configured-port completeness, upfront query and `existing_peer_set` validation, and immediate concurrent stage abort / cancellation (`SW-02`).

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRootConstructorParamsOverrides,
    build_merkle_root,
};
use protocol_products::swarm_locators::{
    DecodeSwarmLocatorParams, MerkleStreamLocatorViewOverrides, SwarmCodecKind, SwarmLocatorForm,
    SwarmLocatorKind, SwarmLocatorPayloadView, SwarmLocatorProductConstructorParamsOverrides,
    SwarmLocatorTargetView, SwarmLocatorViewOverrides,
    arb_malformed_swarm_locator_product_for_form, build_merkle_stream_locator_view,
    build_swarm_locator_product, build_swarm_locator_view,
};

use crate::declaration::{
    DiscoveryCandidatePeerSetForm, DiscoveryCandidatePeerSetOverrides, DiscoveryIdentifier,
    DiscoveryInvocationEnvelope, DiscoveryInvocationPayloadOverrides, DiscoveryLocatorQueryForm,
    DiscoveryLocatorQueryOverrides, DiscoveryMemberCandidateBatchOverrides, DiscoveryOutputSlot,
    DiscoveryStagePlanParamsOverrides, build_discovery_candidate_peer_set,
    build_discovery_invocation_payload, build_discovery_locator_query,
    build_discovery_member_candidate_batch, build_discovery_stage_plan_params,
};
use crate::error::{
    DiscoveryDisposition, DiscoveryErrorOverrides, DiscoveryReceiptSlotFormMismatch,
    DiscoveryRefusalDetail, DiscoveryRefusalDetailErrorParamsOverrides,
    SampleOpaqueDiscoveryMemberError, SampleOpaqueDiscoveryMemberErrorOverrides,
    build_discovery_error, build_refusal_discovery_error,
    build_sample_opaque_discovery_member_error,
};

use super::test::{ScriptedDiscoveryPort, ScriptedDiscoveryPortParams, poll_future_to_completion};
use super::{
    AggregateDiscoveryDepsOverrides, AggregateDiscoveryParamsOverrides,
    AggregateDiscoveryPayloadOverrides, AggregateDiscoveryReturn, DiscoveryMemberPortMap,
    aggregate_discovery, build_aggregate_discovery_deps, build_aggregate_discovery_params,
    build_aggregate_discovery_payload,
};

/// Covers: SW-02@v3, BRANCH-MISSING-CONFIGURED-MEMBER-PORT@v2
/// Contract: when accept_discovery succeeds and a configured member lacks an Arc<dyn IDiscoveryPort> entry in deps.members, aggregate_discovery fails in ascending DiscoveryIdentifier order with PreEffectFailure, Some(member), and UnselectedIdentifier before invoking any sibling port.
/// Arrange: a stage plan configuring {Dht, Pex, Tracker} and a deps.members map providing only Tracker plus an unconfigured Local adapter (omitting both Dht and Pex).
/// Act: invoke aggregate_discovery and poll its future to completion.
/// Assert: returns PreEffectFailure attributed to the earliest missing configured member (Dht, ahead of Pex) with UnselectedIdentifier { identifier: Dht }, and both Tracker and Local ports record 0 invocations.
#[test]
fn aggregate_discovery_refuses_earliest_missing_configured_member_port_without_partial_dispatch() {
    // Arrange
    let local_port = Arc::new(ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
        pending_polls: 0,
        outcome_factory: Box::new(|| {
            Ok(build_discovery_member_candidate_batch(
                DiscoveryMemberCandidateBatchOverrides::default(),
            ))
        }),
    }));
    let tracker_port = Arc::new(ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
        pending_polls: 0,
        outcome_factory: Box::new(|| {
            Ok(build_discovery_member_candidate_batch(
                DiscoveryMemberCandidateBatchOverrides::default(),
            ))
        }),
    }));
    let deps = build_aggregate_discovery_deps(
        DiscoveryMemberPortMap::from([
            (DiscoveryIdentifier::Local, local_port.as_dyn_port()),
            (DiscoveryIdentifier::Tracker, tracker_port.as_dyn_port()),
        ]),
        AggregateDiscoveryDepsOverrides,
    );
    let stage_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([
            DiscoveryIdentifier::Dht,
            DiscoveryIdentifier::Pex,
            DiscoveryIdentifier::Tracker,
        ])),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let params = build_aggregate_discovery_params(AggregateDiscoveryParamsOverrides {
        stage_plan: Some(stage_plan),
        ..AggregateDiscoveryParamsOverrides::default()
    });
    let payload = build_aggregate_discovery_payload(AggregateDiscoveryPayloadOverrides::default());

    // Act
    let (outcome, _) = poll_future_to_completion(aggregate_discovery(&deps, params, payload));

    // Assert
    assert_eq!(local_port.invocation_count(), 0);
    assert_eq!(tracker_port.invocation_count(), 0);
    assert_eq!(
        outcome,
        Err(build_refusal_discovery_error(
            DiscoveryRefusalDetailErrorParamsOverrides {
                disposition: Some(DiscoveryDisposition::PreEffectFailure),
                member: Some(Some(DiscoveryIdentifier::Dht)),
                detail: Some(DiscoveryRefusalDetail::UnselectedIdentifier {
                    identifier: DiscoveryIdentifier::Dht,
                }),
            }
        ))
    );
} // aggregate_discovery_refuses_earliest_missing_configured_member_port_without_partial_dispatch

/// Covers: SW-02@v3, BRANCH-PRE-DISPATCH-QUERY-OR-EXISTING-SET-REFUSAL@v2
/// Contract: when accept_discovery and configured port completeness succeed, upfront admit_peers validation refuses malformed query locators, divergent multi-homed query object roots, and mismatched existing_peer_set forms ahead of invoking any configured port.
/// Arrange: configured Dht and Tracker ports, paired with three preflight-invalid payloads (malformed primary locator, divergent multi-homed secondary MerkleRoot, and LocalNetwork existing_peer_set against a GlobalUnicast stage plan).
/// Act: invoke aggregate_discovery on all three payloads and poll each future to completion.
/// Assert: each call surfaces the exact upfront admit_peers ValueRefusal DiscoveryError unchanged and both Dht and Tracker ports record 0 invocations.
#[test]
fn aggregate_discovery_refuses_preflight_query_and_existing_peer_set_violations_before_dispatch() {
    // Arrange
    let dht_port = Arc::new(ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
        pending_polls: 0,
        outcome_factory: Box::new(|| {
            Ok(build_discovery_member_candidate_batch(
                DiscoveryMemberCandidateBatchOverrides::default(),
            ))
        }),
    }));
    let tracker_port = Arc::new(ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
        pending_polls: 0,
        outcome_factory: Box::new(|| {
            Ok(build_discovery_member_candidate_batch(
                DiscoveryMemberCandidateBatchOverrides::default(),
            ))
        }),
    }));
    let deps = build_aggregate_discovery_deps(
        DiscoveryMemberPortMap::from([
            (DiscoveryIdentifier::Dht, dht_port.as_dyn_port()),
            (DiscoveryIdentifier::Tracker, tracker_port.as_dyn_port()),
        ]),
        AggregateDiscoveryDepsOverrides,
    );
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
    let query_form = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let primary_form = query_form.swarm_locator_form();
    let mut runner = TestRunner::deterministic();
    let malformed_primary = arb_malformed_swarm_locator_product_for_form(primary_form)
        .new_tree(&mut runner)
        .expect("malformed locator strategy produces sample")
        .current();
    let expected_decode_err = malformed_primary
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: primary_form,
        })
        .expect_err("malformed locator fails decode_receipt");
    let malformed_payload = build_aggregate_discovery_payload(AggregateDiscoveryPayloadOverrides {
        invocation: Some(build_discovery_invocation_payload(
            DiscoveryInvocationPayloadOverrides {
                envelope: Some(DiscoveryInvocationEnvelope::Fresh(
                    build_discovery_locator_query(DiscoveryLocatorQueryOverrides {
                        query_form: Some(query_form),
                        locators: Some(vec![malformed_primary]),
                    }),
                )),
                ..DiscoveryInvocationPayloadOverrides::default()
            },
        )),
        existing_peer_set: Some(None),
    });

    let valid_primary =
        build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
            form: Some(primary_form),
            view: None,
        });
    let primary_root = *valid_primary
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: primary_form,
        })
        .expect("built primary locator decodes")
        .view
        .target
        .object_root();
    let conflicting_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0xE4_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let secondary_form = SwarmLocatorForm::MerkleStreamRootOnly {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let conflicting_secondary =
        build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
            form: Some(secondary_form),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                target: Some(SwarmLocatorTargetView::RootOnly {
                    object_root: conflicting_root,
                }),
                addressing: Some(SwarmLocatorPayloadView::MerkleStreamNative(
                    build_merkle_stream_locator_view(MerkleStreamLocatorViewOverrides {
                        relay_hint_uri: Some(None),
                    }),
                )),
            })),
        });
    let divergent_root_payload =
        build_aggregate_discovery_payload(AggregateDiscoveryPayloadOverrides {
            invocation: Some(build_discovery_invocation_payload(
                DiscoveryInvocationPayloadOverrides {
                    envelope: Some(DiscoveryInvocationEnvelope::Fresh(
                        build_discovery_locator_query(DiscoveryLocatorQueryOverrides {
                            query_form: Some(query_form),
                            locators: Some(vec![valid_primary, conflicting_secondary]),
                        }),
                    )),
                    ..DiscoveryInvocationPayloadOverrides::default()
                },
            )),
            existing_peer_set: Some(None),
        });

    let wrong_existing_form = DiscoveryCandidatePeerSetForm::LocalNetwork {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let expected_stage_form = DiscoveryCandidatePeerSetForm::GlobalUnicast {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let bad_existing_set_payload =
        build_aggregate_discovery_payload(AggregateDiscoveryPayloadOverrides {
            existing_peer_set: Some(Some(build_discovery_candidate_peer_set(
                DiscoveryCandidatePeerSetOverrides {
                    output_form: Some(wrong_existing_form),
                    contributing_sources: Some(BTreeSet::from([DiscoveryIdentifier::Dht])),
                    candidates: None,
                },
            ))),
            ..AggregateDiscoveryPayloadOverrides::default()
        });

    // Act
    let (malformed_outcome, _) = poll_future_to_completion(aggregate_discovery(
        &deps,
        params.clone(),
        malformed_payload,
    ));
    let (divergent_outcome, _) = poll_future_to_completion(aggregate_discovery(
        &deps,
        params.clone(),
        divergent_root_payload,
    ));
    let (existing_set_outcome, _) =
        poll_future_to_completion(aggregate_discovery(&deps, params, bad_existing_set_payload));

    // Assert
    assert_eq!(dht_port.invocation_count(), 0);
    assert_eq!(tracker_port.invocation_count(), 0);
    assert_eq!(
        malformed_outcome,
        Err(build_refusal_discovery_error(
            DiscoveryRefusalDetailErrorParamsOverrides {
                disposition: Some(DiscoveryDisposition::ValueRefusal),
                member: Some(None),
                detail: Some(DiscoveryRefusalDetail::SwarmLocators(expected_decode_err)),
            }
        ))
    );
    assert_eq!(
        divergent_outcome,
        Err(build_refusal_discovery_error(
            DiscoveryRefusalDetailErrorParamsOverrides {
                disposition: Some(DiscoveryDisposition::ValueRefusal),
                member: Some(None),
                detail: Some(DiscoveryRefusalDetail::QueryObjectRootMismatch {
                    expected_root: primary_root,
                    actual_root: conflicting_root,
                }),
            }
        ))
    );
    assert_eq!(
        existing_set_outcome,
        Err(build_refusal_discovery_error(
            DiscoveryRefusalDetailErrorParamsOverrides {
                disposition: Some(DiscoveryDisposition::ValueRefusal),
                member: Some(None),
                detail: Some(DiscoveryRefusalDetail::ReceiptFormRefusal {
                    mismatch: DiscoveryReceiptSlotFormMismatch::StageCandidatePeerSet {
                        slot: DiscoveryOutputSlot::CandidatePeerSet,
                        expected_form: expected_stage_form,
                        received_form: wrong_existing_form,
                    },
                }),
            }
        ))
    );
} // aggregate_discovery_refuses_preflight_query_and_existing_peer_set_violations_before_dispatch

/// Covers: SW-02@v3, BRANCH-CONCURRENT-MEMBER-IMMEDIATE-STAGE-ABORT@v2
/// Contract: when a polled member future resolves Err with AbortStageImmediately (SettledPostEffectFailure or AmbiguousInFlightFailure) or the caller drops AggregateDiscoveryFuture mid-flight, aggregate_discovery immediately drops all remaining in-flight member futures, preserves opaque member-source downcasting, and attributes unattributed FamilyRefusalDetail errors to Some(invoked_member).
/// Arrange: a post-effect abort case with Dht resolving SettledPostEffectFailure OpaqueMemberSource (sequence 91) after 1 pending poll alongside Tracker pending for 4 polls, an ambiguous abort case with Pex resolving unattributed AmbiguousInFlightFailure LiveLeaseConflict immediately alongside Tracker pending for 3 polls, and a caller-cancellation case with two 5-poll pending ports cancelled after 1 poll pass.
/// Act: poll both abort cases to completion and poll the cancellation case once before dropping AggregateDiscoveryFuture.
/// Assert: the post-effect abort case resolves in 2 poll passes, drops Tracker's in-flight future, equals the expected SettledPostEffectFailure Dht DiscoveryError, and recovers SampleOpaqueDiscoveryMemberError (sequence 91) via both downcast_member_source and downcast_source_member_error; the ambiguous abort case resolves in 1 poll pass, invokes and drops Tracker's in-flight future, and equals Err with AmbiguousInFlightFailure attributed to Some(Pex) and LiveLeaseConflict; and the cancellation case yields Poll::Pending on the initial poll and drops both in-flight member futures on drop.
#[test]
fn aggregate_discovery_aborts_immediately_on_post_effect_or_ambiguous_failure_and_cancels_siblings()
{
    // Arrange
    let dht_abort_port = Arc::new(ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
        pending_polls: 1,
        outcome_factory: Box::new(|| {
            Err(build_discovery_error(DiscoveryErrorOverrides {
                disposition: Some(DiscoveryDisposition::SettledPostEffectFailure),
                member: Some(DiscoveryIdentifier::Dht),
                source: Some(Box::new(build_sample_opaque_discovery_member_error(
                    SampleOpaqueDiscoveryMemberErrorOverrides {
                        member: Some(DiscoveryIdentifier::Dht),
                        sequence: Some(91),
                    },
                ))),
            }))
        }),
    }));
    let tracker_sibling_one = Arc::new(ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
        pending_polls: 4,
        outcome_factory: Box::new(|| {
            Ok(build_discovery_member_candidate_batch(
                DiscoveryMemberCandidateBatchOverrides::default(),
            ))
        }),
    }));
    let abort_deps_one = build_aggregate_discovery_deps(
        DiscoveryMemberPortMap::from([
            (DiscoveryIdentifier::Dht, dht_abort_port.as_dyn_port()),
            (
                DiscoveryIdentifier::Tracker,
                tracker_sibling_one.as_dyn_port(),
            ),
        ]),
        AggregateDiscoveryDepsOverrides,
    );
    let plan_one = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([
            DiscoveryIdentifier::Dht,
            DiscoveryIdentifier::Tracker,
        ])),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let params_one = build_aggregate_discovery_params(AggregateDiscoveryParamsOverrides {
        stage_plan: Some(plan_one.clone()),
        ..AggregateDiscoveryParamsOverrides::default()
    });
    let payload = build_aggregate_discovery_payload(AggregateDiscoveryPayloadOverrides::default());

    let pex_unattributed_abort_port =
        Arc::new(ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
            pending_polls: 0,
            outcome_factory: Box::new(|| {
                Err(build_refusal_discovery_error(
                    DiscoveryRefusalDetailErrorParamsOverrides {
                        disposition: Some(DiscoveryDisposition::AmbiguousInFlightFailure),
                        member: Some(None),
                        detail: Some(DiscoveryRefusalDetail::LiveLeaseConflict),
                    },
                ))
            }),
        }));
    let tracker_sibling_two = Arc::new(ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
        pending_polls: 3,
        outcome_factory: Box::new(|| {
            Ok(build_discovery_member_candidate_batch(
                DiscoveryMemberCandidateBatchOverrides::default(),
            ))
        }),
    }));
    let abort_deps_two = build_aggregate_discovery_deps(
        DiscoveryMemberPortMap::from([
            (
                DiscoveryIdentifier::Pex,
                pex_unattributed_abort_port.as_dyn_port(),
            ),
            (
                DiscoveryIdentifier::Tracker,
                tracker_sibling_two.as_dyn_port(),
            ),
        ]),
        AggregateDiscoveryDepsOverrides,
    );
    let plan_two = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([
            DiscoveryIdentifier::Pex,
            DiscoveryIdentifier::Tracker,
        ])),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let params_two = build_aggregate_discovery_params(AggregateDiscoveryParamsOverrides {
        stage_plan: Some(plan_two),
        ..AggregateDiscoveryParamsOverrides::default()
    });

    let cancel_dht = Arc::new(ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
        pending_polls: 5,
        outcome_factory: Box::new(|| {
            Ok(build_discovery_member_candidate_batch(
                DiscoveryMemberCandidateBatchOverrides::default(),
            ))
        }),
    }));
    let cancel_tracker = Arc::new(ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
        pending_polls: 5,
        outcome_factory: Box::new(|| {
            Ok(build_discovery_member_candidate_batch(
                DiscoveryMemberCandidateBatchOverrides::default(),
            ))
        }),
    }));
    let cancel_deps = build_aggregate_discovery_deps(
        DiscoveryMemberPortMap::from([
            (DiscoveryIdentifier::Dht, cancel_dht.as_dyn_port()),
            (DiscoveryIdentifier::Tracker, cancel_tracker.as_dyn_port()),
        ]),
        AggregateDiscoveryDepsOverrides,
    );
    let cancel_params = build_aggregate_discovery_params(AggregateDiscoveryParamsOverrides {
        stage_plan: Some(plan_one),
        ..AggregateDiscoveryParamsOverrides::default()
    });

    // Act
    let (abort_one, passes_one): (AggregateDiscoveryReturn, usize) = poll_future_to_completion(
        aggregate_discovery(&abort_deps_one, params_one, payload.clone()),
    );
    let (abort_two, passes_two) = poll_future_to_completion(aggregate_discovery(
        &abort_deps_two,
        params_two,
        payload.clone(),
    ));
    let mut cx = Context::from_waker(Waker::noop());
    let mut cancelled_future = aggregate_discovery(&cancel_deps, cancel_params, payload);
    let first_cancel_poll = cancelled_future.as_mut().poll(&mut cx);
    drop(cancelled_future);

    // Assert
    assert_eq!(passes_one, 2);
    assert!(tracker_sibling_one.was_dropped_before_completion());
    let abort_err_one = abort_one.expect_err("SettledPostEffectFailure aborts stage immediately");
    assert_eq!(
        abort_err_one,
        build_discovery_error(DiscoveryErrorOverrides {
            disposition: Some(DiscoveryDisposition::SettledPostEffectFailure),
            member: Some(DiscoveryIdentifier::Dht),
            source: None,
        })
    );
    assert_eq!(
        abort_err_one.downcast_member_source::<SampleOpaqueDiscoveryMemberError>(),
        Some(&SampleOpaqueDiscoveryMemberError {
            member: DiscoveryIdentifier::Dht,
            sequence: 91,
        })
    );
    assert_eq!(
        abort_err_one.downcast_source_member_error::<SampleOpaqueDiscoveryMemberError>(
            DiscoveryIdentifier::Dht
        ),
        Some(&SampleOpaqueDiscoveryMemberError {
            member: DiscoveryIdentifier::Dht,
            sequence: 91,
        })
    );

    assert_eq!(passes_two, 1);
    assert_eq!(tracker_sibling_two.invocation_count(), 1);
    assert!(tracker_sibling_two.was_dropped_before_completion());
    assert_eq!(
        abort_two,
        Err(build_refusal_discovery_error(
            DiscoveryRefusalDetailErrorParamsOverrides {
                disposition: Some(DiscoveryDisposition::AmbiguousInFlightFailure),
                member: Some(Some(DiscoveryIdentifier::Pex)),
                detail: Some(DiscoveryRefusalDetail::LiveLeaseConflict),
            }
        ))
    );

    assert_eq!(first_cancel_poll, Poll::Pending);
    assert!(cancel_dht.was_dropped_before_completion());
    assert!(cancel_tracker.was_dropped_before_completion());
} // aggregate_discovery_aborts_immediately_on_post_effect_or_ambiguous_failure_and_cancels_siblings
