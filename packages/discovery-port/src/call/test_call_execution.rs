//! Unit tests for [`super::call_discovery`] `ConfiguredStageSources` and `SingleMember` execution, error propagation, opaque member-source downcasting, and thread-routed `tracing` telemetry (`SW-02`).

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, CandidatePeerPolicy, CandidatePeerProductConstructorParamsOverrides,
    CandidatePeerViewOverrides, DecodeSwarmLocatorParams, DiscoverySourceId,
    Ipv4PeerEndpointOverrides, OverlayRelayPeerEndpointOverrides, SwarmCodecKind, SwarmLocatorKind,
    build_candidate_peer_product, build_candidate_peer_view, build_ipv4_peer_endpoint,
    build_overlay_relay_peer_endpoint,
};

use crate::acceptance::{
    SeederMapChainServiceFormsOverrides, build_seeder_map_chain_service_forms,
};
use crate::aggregate::DiscoveryMemberPortMap;
use crate::declaration::{
    DiscoveryAdmittedPeerPolicy, DiscoveryCandidatePeerSetForm, DiscoveryDeclarationOverrides,
    DiscoveryIdentifier, DiscoveryInnerServiceExpectation, DiscoveryInvocationEnvelope,
    DiscoveryInvocationPayloadOverrides, DiscoveryLocatorQueryForm, DiscoveryLocatorQueryOverrides,
    DiscoveryMemberCandidateBatchOverrides, DiscoveryMemberOutputForm,
    DiscoveryStagePlanParamsOverrides, SeederMapInnerChainReadExpectationOverrides,
    build_discovery_declaration, build_discovery_invocation_payload, build_discovery_locator_query,
    build_discovery_member_candidate_batch, build_discovery_stage_plan_params,
    build_seeder_map_inner_chain_read_expectation,
};
use crate::error::{
    DiscoveryDisposition, DiscoveryErrorOverrides, NonEmptyDiscoverySourceFailuresOverrides,
    SampleOpaqueDiscoveryMemberError, SampleOpaqueDiscoveryMemberErrorOverrides,
    build_discovery_error, build_exhausted_discovery_error,
    build_sample_opaque_discovery_member_error,
};

use super::test_telemetry_harness::{
    ScriptedDiscoveryPort, ScriptedDiscoveryPortParams, ThreadRoutedTelemetryGuard,
    poll_call_future,
};
use super::{
    DiscoveryCallDepsOverrides, DiscoveryCallParamsOverrides, DiscoveryCallPayloadOverrides,
    DiscoveryCallSelection, build_discovery_call_deps, build_discovery_call_params,
    build_discovery_call_payload, call_discovery,
};

/// Covers: SW-02, BRANCH-CALL-CONFIGURED-STAGE-PROPAGATE-ERROR
/// Contract: when params.selection is ConfiguredStageSources and aggregate_discovery fails (on concurrent AbortStageImmediately or ExhaustedNonAuthoritativeSources), call_discovery polls lock-free across Poll::Pending, cancels remaining sibling futures on immediate abort, emits an in-span error event, and propagates DiscoveryError with opaque member-source downcasting intact.
/// Arrange: a ThreadRoutedTelemetryGuard, a {Dht, Tracker} stage plan where Dht resolves SettledPostEffectFailure after 1 pending poll (sequence 61) while Tracker waits on 4 pending polls, plus a second ExhaustedNonAuthoritativeSources run where Dht fails with ValueRefusal (sequence 11) and Tracker fails with PreEffectFailure (sequence 22).
/// Act: invoke call_discovery for both error scenarios and poll each future to completion.
/// Assert: the abort run cancels Tracker before completion, equals the whole expected SettledPostEffectFailure DiscoveryError across 2 poll passes, and preserves downcast_member_source (sequence 61); the exhausted run equals the whole expected ExhaustedNonAuthoritativeSources DiscoveryError and preserves downcast_source_member_error for both Dht (11) and Tracker (22); and both discovery_port.call spans balance enter and exit counts and record in-span "configured_stage_propagate_error" error events.
#[test]
fn call_discovery_configured_stage_propagates_abort_and_exhausted_errors_with_opaque_sources() {
    // Arrange
    let telemetry = ThreadRoutedTelemetryGuard::install();
    let stage_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([
            DiscoveryIdentifier::Dht,
            DiscoveryIdentifier::Tracker,
        ])),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let params = build_discovery_call_params(DiscoveryCallParamsOverrides {
        selection: Some(DiscoveryCallSelection::ConfiguredStageSources),
        stage_plan: Some(stage_plan),
        ..DiscoveryCallParamsOverrides::default()
    });
    let payload = build_discovery_call_payload(DiscoveryCallPayloadOverrides::default());

    let aborting_dht = Arc::new(ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
        pending_polls: 1,
        outcome_factory: Box::new(|| {
            Err(build_discovery_error(DiscoveryErrorOverrides {
                disposition: Some(DiscoveryDisposition::SettledPostEffectFailure),
                member: Some(DiscoveryIdentifier::Dht),
                source: Some(Box::new(build_sample_opaque_discovery_member_error(
                    SampleOpaqueDiscoveryMemberErrorOverrides {
                        member: Some(DiscoveryIdentifier::Dht),
                        sequence: Some(61),
                    },
                ))),
            }))
        }),
    }));
    let slow_tracker = Arc::new(ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
        pending_polls: 4,
        outcome_factory: Box::new(|| {
            Ok(build_discovery_member_candidate_batch(
                DiscoveryMemberCandidateBatchOverrides::default(),
            ))
        }),
    }));
    let abort_deps = build_discovery_call_deps(
        DiscoveryMemberPortMap::from([
            (DiscoveryIdentifier::Dht, aborting_dht.as_dyn_port()),
            (DiscoveryIdentifier::Tracker, slow_tracker.as_dyn_port()),
        ]),
        DiscoveryCallDepsOverrides,
    );

    let failing_dht = Arc::new(ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
        pending_polls: 0,
        outcome_factory: Box::new(|| {
            Err(build_discovery_error(DiscoveryErrorOverrides {
                disposition: Some(DiscoveryDisposition::ValueRefusal),
                member: Some(DiscoveryIdentifier::Dht),
                source: Some(Box::new(build_sample_opaque_discovery_member_error(
                    SampleOpaqueDiscoveryMemberErrorOverrides {
                        member: Some(DiscoveryIdentifier::Dht),
                        sequence: Some(11),
                    },
                ))),
            }))
        }),
    }));
    let failing_tracker = Arc::new(ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
        pending_polls: 0,
        outcome_factory: Box::new(|| {
            Err(build_discovery_error(DiscoveryErrorOverrides {
                disposition: Some(DiscoveryDisposition::PreEffectFailure),
                member: Some(DiscoveryIdentifier::Tracker),
                source: Some(Box::new(build_sample_opaque_discovery_member_error(
                    SampleOpaqueDiscoveryMemberErrorOverrides {
                        member: Some(DiscoveryIdentifier::Tracker),
                        sequence: Some(22),
                    },
                ))),
            }))
        }),
    }));
    let exhausted_deps = build_discovery_call_deps(
        DiscoveryMemberPortMap::from([
            (DiscoveryIdentifier::Dht, failing_dht.as_dyn_port()),
            (DiscoveryIdentifier::Tracker, failing_tracker.as_dyn_port()),
        ]),
        DiscoveryCallDepsOverrides,
    );

    // Act
    let abort_completion =
        poll_call_future(call_discovery(&abort_deps, params.clone(), payload.clone()));
    let exhausted_completion = poll_call_future(call_discovery(&exhausted_deps, params, payload));
    let snapshot = telemetry.snapshot();

    // Assert
    assert_eq!(abort_completion.poll_passes, 2);
    assert!(slow_tracker.was_dropped_before_completion());
    let abort_err = abort_completion
        .outcome
        .expect_err("SettledPostEffectFailure aborts stage");
    assert_eq!(
        abort_err,
        build_discovery_error(DiscoveryErrorOverrides {
            disposition: Some(DiscoveryDisposition::SettledPostEffectFailure),
            member: Some(DiscoveryIdentifier::Dht),
            source: None,
        })
    );
    assert_eq!(
        abort_err.downcast_member_source::<SampleOpaqueDiscoveryMemberError>(),
        Some(&SampleOpaqueDiscoveryMemberError {
            member: DiscoveryIdentifier::Dht,
            sequence: 61,
        })
    );

    let exhausted_err = exhausted_completion
        .outcome
        .expect_err("all failing sources return ExhaustedNonAuthoritativeSources");
    assert_eq!(
        exhausted_err,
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
        exhausted_err.downcast_source_member_error::<SampleOpaqueDiscoveryMemberError>(
            DiscoveryIdentifier::Dht
        ),
        Some(&SampleOpaqueDiscoveryMemberError {
            member: DiscoveryIdentifier::Dht,
            sequence: 11,
        })
    );
    assert_eq!(
        exhausted_err.downcast_source_member_error::<SampleOpaqueDiscoveryMemberError>(
            DiscoveryIdentifier::Tracker
        ),
        Some(&SampleOpaqueDiscoveryMemberError {
            member: DiscoveryIdentifier::Tracker,
            sequence: 22,
        })
    );
    let call_spans: Vec<_> = snapshot
        .spans
        .iter()
        .filter(|s| s.name == "discovery_port.call")
        .collect();
    assert_eq!(call_spans.len(), 2);
    for span in call_spans {
        assert!(span.enter_count >= 1);
        assert_eq!(span.enter_count, span.exit_count);
        let err_event = snapshot
            .events
            .iter()
            .find(|ev| {
                ev.active_span_id == Some(span.id)
                    && ev.fields.get("outcome").map(String::as_str) == Some("err")
            })
            .expect("error event recorded inside discovery_port.call span");
        assert_eq!(
            err_event.fields.get("branch").map(String::as_str),
            Some("configured_stage_propagate_error")
        );
    }
} // call_discovery_configured_stage_propagates_abort_and_exhausted_errors_with_opaque_sources

/// Covers: SW-02, BRANCH-CALL-CONFIGURED-STAGE-SUCCESS
/// Contract: when params.selection is ConfiguredStageSources and at least one configured source succeeds, call_discovery delivers DiscoveryOutput with the deduplicated stage-admitted DiscoveryCandidatePeerSet, preserves isolated non-authoritative opaque errors via downcast_isolated_member_source, and records "max_aggregated_candidates" in completion telemetry when capacity_dropped_count > 0 or ceiling is reached.
/// Arrange: a ThreadRoutedTelemetryGuard and a {Dht, Tracker, SeederMap} DeploymentCiphertext stage plan with max_aggregated_candidates = 1 where Dht (ObservedUnfiltered) emits 2 valid public peers, SeederMap emits 1 duplicate peer after 1 pending poll, and Tracker fails with PreEffectFailure (sequence 93).
/// Act: invoke call_discovery and poll its future to completion.
/// Assert: resolves Ok(output) matching expected_object_root, GlobalUnicast candidate_peer_set of length 1, succeeded_sources == {Dht, SeederMap}, newly_admitted_count == 1, duplicate_count == 1, capacity_dropped_count == 1, and downcast_isolated_member_source recovering Tracker sequence 93, plus a balanced discovery_port.call span with an in-span completion event naming "max_aggregated_candidates".
#[test]
fn call_discovery_configured_stage_delivers_admitted_union_isolates_failures_and_logs_ceiling() {
    // Arrange
    let telemetry = ThreadRoutedTelemetryGuard::install();
    let query_form = DiscoveryLocatorQueryForm::DeploymentCiphertext {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let query = build_discovery_locator_query(DiscoveryLocatorQueryOverrides {
        query_form: Some(query_form),
        locators: None,
    });
    let expected_root = *query.locators()[0]
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: query_form.swarm_locator_form(),
        })
        .expect("primary locator decodes")
        .view
        .target
        .object_root();

    let configured = BTreeSet::from([
        DiscoveryIdentifier::Dht,
        DiscoveryIdentifier::Tracker,
        DiscoveryIdentifier::SeederMap,
    ]);
    let stage_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(configured),
        admitted_peer_policy: Some(DiscoveryAdmittedPeerPolicy::GlobalUnicast),
        output_codec_kind: Some(SwarmCodecKind::FieldFrame),
        max_candidates_per_source: Some(4),
        max_aggregated_candidates: Some(1),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let dht_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Dht),
        accepted_query_forms: Some(BTreeSet::from([query_form])),
        emission_policy: Some(CandidatePeerPolicy::ObservedUnfiltered),
        ..DiscoveryDeclarationOverrides::default()
    });
    let tracker_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Tracker),
        accepted_query_forms: Some(BTreeSet::from([query_form])),
        ..DiscoveryDeclarationOverrides::default()
    });
    let seeder_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::SeederMap),
        accepted_query_forms: Some(BTreeSet::from([query_form])),
        inner_service_expectation: Some(DiscoveryInnerServiceExpectation::SeederMapChainLocators(
            build_seeder_map_inner_chain_read_expectation(
                SeederMapInnerChainReadExpectationOverrides::default(),
            ),
        )),
        ..DiscoveryDeclarationOverrides::default()
    });

    let shared_overlay = CandidatePeerEndpoint::OverlayRelay(build_overlay_relay_peer_endpoint(
        OverlayRelayPeerEndpointOverrides::default(),
    ));
    let second_ipv4 =
        CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
            octets: Some([8, 8, 8, 8]),
            port: Some(6_882),
        }));
    let dht_out_form = DiscoveryMemberOutputForm::ObservedUnfiltered {
        source: DiscoveryIdentifier::Dht,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let dht_batch =
        build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
            output_form: Some(dht_out_form),
            candidates: Some(vec![
                build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
                    form: Some(dht_out_form.candidate_peer_form()),
                    view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                        source_id: Some(DiscoverySourceId::Dht),
                        object_root: Some(expected_root),
                        endpoint: Some(shared_overlay.clone()),
                    })),
                }),
                build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
                    form: Some(dht_out_form.candidate_peer_form()),
                    view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                        source_id: Some(DiscoverySourceId::Dht),
                        object_root: Some(expected_root),
                        endpoint: Some(second_ipv4),
                    })),
                }),
            ]),
        });
    let seeder_out_form = DiscoveryMemberOutputForm::GlobalUnicast {
        source: DiscoveryIdentifier::SeederMap,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let seeder_batch =
        build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
            output_form: Some(seeder_out_form),
            candidates: Some(vec![build_candidate_peer_product(
                CandidatePeerProductConstructorParamsOverrides {
                    form: Some(seeder_out_form.candidate_peer_form()),
                    view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                        source_id: Some(DiscoverySourceId::SeederMap),
                        object_root: Some(expected_root),
                        endpoint: Some(shared_overlay),
                    })),
                },
            )]),
        });

    let dht_port = Arc::new(ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
        pending_polls: 0,
        outcome_factory: Box::new(move || Ok(dht_batch.clone())),
    }));
    let tracker_port = Arc::new(ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
        pending_polls: 0,
        outcome_factory: Box::new(|| {
            Err(build_discovery_error(DiscoveryErrorOverrides {
                disposition: Some(DiscoveryDisposition::PreEffectFailure),
                member: Some(DiscoveryIdentifier::Tracker),
                source: Some(Box::new(build_sample_opaque_discovery_member_error(
                    SampleOpaqueDiscoveryMemberErrorOverrides {
                        member: Some(DiscoveryIdentifier::Tracker),
                        sequence: Some(93),
                    },
                ))),
            }))
        }),
    }));
    let seeder_port = Arc::new(ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
        pending_polls: 1,
        outcome_factory: Box::new(move || Ok(seeder_batch.clone())),
    }));

    let deps = build_discovery_call_deps(
        DiscoveryMemberPortMap::from([
            (DiscoveryIdentifier::Dht, dht_port.as_dyn_port()),
            (DiscoveryIdentifier::Tracker, tracker_port.as_dyn_port()),
            (DiscoveryIdentifier::SeederMap, seeder_port.as_dyn_port()),
        ]),
        DiscoveryCallDepsOverrides,
    );
    let params = build_discovery_call_params(DiscoveryCallParamsOverrides {
        selection: Some(DiscoveryCallSelection::ConfiguredStageSources),
        declarations: Some(BTreeMap::from([
            (DiscoveryIdentifier::Dht, dht_decl),
            (DiscoveryIdentifier::Tracker, tracker_decl),
            (DiscoveryIdentifier::SeederMap, seeder_decl),
        ])),
        stage_plan: Some(stage_plan),
        seeder_map_chain_service: Some(Some(build_seeder_map_chain_service_forms(
            SeederMapChainServiceFormsOverrides::default(),
        ))),
    });
    let payload = build_discovery_call_payload(DiscoveryCallPayloadOverrides {
        invocation: Some(build_discovery_invocation_payload(
            DiscoveryInvocationPayloadOverrides {
                envelope: Some(DiscoveryInvocationEnvelope::Fresh(query)),
                ..DiscoveryInvocationPayloadOverrides::default()
            },
        )),
        existing_peer_set: Some(None),
    });

    // Act
    let completion = poll_call_future(call_discovery(&deps, params, payload));
    let snapshot = telemetry.snapshot();

    // Assert
    let output = completion.outcome.expect("partial union succeeds");
    assert_eq!(output.expected_object_root, expected_root);
    assert_eq!(
        output.candidate_peer_set.output_form(),
        DiscoveryCandidatePeerSetForm::GlobalUnicast {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        }
    );
    assert_eq!(output.candidate_peer_set.candidates().len(), 1);
    assert_eq!(
        output.succeeded_sources,
        BTreeSet::from([DiscoveryIdentifier::Dht, DiscoveryIdentifier::SeederMap])
    );
    assert_eq!(output.newly_admitted_count, 1);
    assert_eq!(output.duplicate_count, 1);
    assert_eq!(output.capacity_dropped_count, 1);
    assert_eq!(
        output.downcast_isolated_member_source::<SampleOpaqueDiscoveryMemberError>(
            DiscoveryIdentifier::Tracker
        ),
        Some(&SampleOpaqueDiscoveryMemberError {
            member: DiscoveryIdentifier::Tracker,
            sequence: 93,
        })
    );
    let call_span = snapshot
        .spans
        .iter()
        .find(|s| s.name == "discovery_port.call")
        .expect("discovery_port.call span recorded");
    assert_eq!(call_span.enter_count, call_span.exit_count);
    let ok_event = snapshot
        .events
        .iter()
        .find(|ev| {
            ev.active_span_id == Some(call_span.id)
                && ev.fields.get("outcome").map(String::as_str) == Some("ok")
        })
        .expect("completion event recorded inside discovery_port.call span");
    assert_eq!(
        ok_event
            .fields
            .get("reached_bound_setting")
            .map(String::as_str),
        Some("max_aggregated_candidates")
    );
} // call_discovery_configured_stage_delivers_admitted_union_isolates_failures_and_logs_ceiling
