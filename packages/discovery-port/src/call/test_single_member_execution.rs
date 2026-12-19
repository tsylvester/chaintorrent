//! Unit tests for [`super::call_discovery`] `SingleMember` execution, narrowed `SeederMap` chain-service filtering, error propagation, opaque member-source downcasting, and thread-routed `tracing` telemetry (`SW-02`).

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, CandidatePeerPolicy, CandidatePeerProductConstructorParamsOverrides,
    CandidatePeerViewOverrides, DecodeSwarmLocatorParams, DiscoverySourceId,
    Ipv4PeerEndpointOverrides, SwarmCodecKind, SwarmLocatorKind, build_candidate_peer_product,
    build_candidate_peer_view, build_ipv4_peer_endpoint,
};

use crate::acceptance::{
    SeederMapChainServiceFormsOverrides, build_seeder_map_chain_service_forms,
};
use crate::aggregate::DiscoveryMemberPortMap;
use crate::declaration::{
    DiscoveryCandidatePeerSetForm, DiscoveryDeclarationOverrides, DiscoveryIdentifier,
    DiscoveryInvocationEnvelope, DiscoveryInvocationPayloadOverrides, DiscoveryLocatorQueryForm,
    DiscoveryLocatorQueryOverrides, DiscoveryMemberCandidateBatchOverrides,
    DiscoveryMemberOutputForm, build_discovery_declaration, build_discovery_invocation_payload,
    build_discovery_locator_query, build_discovery_member_candidate_batch,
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

/// Covers: SW-02, BRANCH-CALL-SINGLE-MEMBER-PROPAGATE-ERROR
/// Contract: when params.selection is SingleMember(selected_member) inside configured_sources, ConfiguredStage acceptance succeeds, and narrowed single-member execution fails, call_discovery drops non-SeederMap chain-service forms on narrowing, invokes only selected_member, emits an in-span error event, and preserves opaque member-source downcasting via downcast_source_member_error and downcast_member_source.
/// Arrange: a {Dht, SeederMap} stage plan with SeederMapChainServiceForms and SingleMember(Dht) selection across two runs: one where Dht fails with PreEffectFailure (sequence 37) and one where Dht fails with AmbiguousInFlightFailure (sequence 48), while SeederMap holds a scripted port.
/// Act: invoke call_discovery on both SingleMember(Dht) failure runs and poll each future to completion.
/// Assert: SeederMap records 0 invocations while each selected Dht port records 1 invocation, the PreEffectFailure run equals the whole expected ExhaustedNonAuthoritativeSources DiscoveryError and recovers SampleOpaqueDiscoveryMemberError (37) via downcast_source_member_error(Dht), the AmbiguousInFlightFailure run equals the whole expected AmbiguousInFlightFailure DiscoveryError and recovers SampleOpaqueDiscoveryMemberError (48) via downcast_member_source(), and both discovery_port.call spans balance enter and exit counts and record in-span "single_member_propagate_error" error events.
#[test]
fn call_discovery_single_member_propagates_isolated_and_abort_errors_without_invoking_siblings() {
    // Arrange
    let telemetry = ThreadRoutedTelemetryGuard::install();
    let default_params = build_discovery_call_params(DiscoveryCallParamsOverrides {
        selection: Some(DiscoveryCallSelection::SingleMember(
            DiscoveryIdentifier::Dht,
        )),
        seeder_map_chain_service: Some(Some(build_seeder_map_chain_service_forms(
            SeederMapChainServiceFormsOverrides::default(),
        ))),
        ..DiscoveryCallParamsOverrides::default()
    });
    let payload = build_discovery_call_payload(DiscoveryCallPayloadOverrides {
        invocation: Some(build_discovery_invocation_payload(
            DiscoveryInvocationPayloadOverrides {
                envelope: Some(DiscoveryInvocationEnvelope::Fresh(
                    build_discovery_locator_query(DiscoveryLocatorQueryOverrides {
                        query_form: Some(DiscoveryLocatorQueryForm::DeploymentCiphertext {
                            locator_kind: SwarmLocatorKind::BitTorrentV1,
                            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                            codec_kind: SwarmCodecKind::FieldFrame,
                            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                        }),
                        locators: None,
                    }),
                )),
                ..DiscoveryInvocationPayloadOverrides::default()
            },
        )),
        existing_peer_set: Some(None),
    });

    let seeder_port = Arc::new(ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
        pending_polls: 0,
        outcome_factory: Box::new(|| {
            Ok(build_discovery_member_candidate_batch(
                DiscoveryMemberCandidateBatchOverrides::default(),
            ))
        }),
    }));
    let pre_effect_dht = Arc::new(ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
        pending_polls: 0,
        outcome_factory: Box::new(|| {
            Err(build_discovery_error(DiscoveryErrorOverrides {
                disposition: Some(DiscoveryDisposition::PreEffectFailure),
                member: Some(DiscoveryIdentifier::Dht),
                source: Some(Box::new(build_sample_opaque_discovery_member_error(
                    SampleOpaqueDiscoveryMemberErrorOverrides {
                        member: Some(DiscoveryIdentifier::Dht),
                        sequence: Some(37),
                    },
                ))),
            }))
        }),
    }));
    let abort_dht = Arc::new(ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
        pending_polls: 0,
        outcome_factory: Box::new(|| {
            Err(build_discovery_error(DiscoveryErrorOverrides {
                disposition: Some(DiscoveryDisposition::AmbiguousInFlightFailure),
                member: Some(DiscoveryIdentifier::Dht),
                source: Some(Box::new(build_sample_opaque_discovery_member_error(
                    SampleOpaqueDiscoveryMemberErrorOverrides {
                        member: Some(DiscoveryIdentifier::Dht),
                        sequence: Some(48),
                    },
                ))),
            }))
        }),
    }));

    let pre_effect_deps = build_discovery_call_deps(
        DiscoveryMemberPortMap::from([
            (DiscoveryIdentifier::Dht, pre_effect_dht.as_dyn_port()),
            (DiscoveryIdentifier::SeederMap, seeder_port.as_dyn_port()),
        ]),
        DiscoveryCallDepsOverrides,
    );
    let abort_deps = build_discovery_call_deps(
        DiscoveryMemberPortMap::from([
            (DiscoveryIdentifier::Dht, abort_dht.as_dyn_port()),
            (DiscoveryIdentifier::SeederMap, seeder_port.as_dyn_port()),
        ]),
        DiscoveryCallDepsOverrides,
    );

    // Act
    let pre_effect_out = poll_call_future(call_discovery(
        &pre_effect_deps,
        default_params.clone(),
        payload.clone(),
    ));
    let abort_out = poll_call_future(call_discovery(&abort_deps, default_params, payload));
    let snapshot = telemetry.snapshot();

    // Assert
    assert_eq!(seeder_port.invocation_count(), 0);
    assert_eq!(pre_effect_dht.invocation_count(), 1);
    assert_eq!(abort_dht.invocation_count(), 1);
    let pre_err = pre_effect_out
        .outcome
        .expect_err("single member PreEffectFailure fails");
    assert_eq!(
        pre_err,
        build_exhausted_discovery_error(NonEmptyDiscoverySourceFailuresOverrides {
            failures: Some(BTreeMap::from([(
                DiscoveryIdentifier::Dht,
                build_discovery_error(DiscoveryErrorOverrides {
                    disposition: Some(DiscoveryDisposition::PreEffectFailure),
                    member: Some(DiscoveryIdentifier::Dht),
                    source: None,
                }),
            )])),
        })
    );
    assert_eq!(
        pre_err.downcast_source_member_error::<SampleOpaqueDiscoveryMemberError>(
            DiscoveryIdentifier::Dht
        ),
        Some(&SampleOpaqueDiscoveryMemberError {
            member: DiscoveryIdentifier::Dht,
            sequence: 37,
        })
    );
    let amb_err = abort_out
        .outcome
        .expect_err("single member AmbiguousInFlightFailure fails");
    assert_eq!(
        amb_err,
        build_discovery_error(DiscoveryErrorOverrides {
            disposition: Some(DiscoveryDisposition::AmbiguousInFlightFailure),
            member: Some(DiscoveryIdentifier::Dht),
            source: None,
        })
    );
    assert_eq!(
        amb_err.downcast_member_source::<SampleOpaqueDiscoveryMemberError>(),
        Some(&SampleOpaqueDiscoveryMemberError {
            member: DiscoveryIdentifier::Dht,
            sequence: 48,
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
            Some("single_member_propagate_error")
        );
    }
} // call_discovery_single_member_propagates_isolated_and_abort_errors_without_invoking_siblings

/// Covers: SW-02, BRANCH-CALL-SINGLE-MEMBER-SUCCESS
/// Contract: when params.selection is SingleMember(selected_member) inside configured_sources and narrowed single-member execution succeeds, call_discovery invokes only selected_member, filters ObservedUnfiltered observations into the stage DiscoveryCandidatePeerSetForm, and returns Ok(DiscoveryOutput) with succeeded_sources == {selected_member} and isolated_source_failures: None.
/// Arrange: a {Dht, Tracker, SeederMap} stage plan with SeederMapChainServiceForms, Dht configured as ObservedUnfiltered emitting 1 public unicast peer, and SingleMember(Dht) selection.
/// Act: invoke call_discovery and poll its future to completion.
/// Assert: resolves Ok(output) with 1 invocation on Dht, 0 invocations on Tracker and SeederMap, succeeded_sources == {Dht}, isolated_source_failures == None, GlobalUnicast stage candidate_peer_set of length 1, and newly_admitted_count == 1, plus a balanced discovery_port.call span carrying selection_mode "single_member" and selected_member "dht" with an in-span completion event.
#[test]
fn call_discovery_single_member_succeeds_and_promotes_observed_unfiltered_into_stage_output_form() {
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

    let mut base_params = build_discovery_call_params(DiscoveryCallParamsOverrides {
        selection: Some(DiscoveryCallSelection::SingleMember(
            DiscoveryIdentifier::Dht,
        )),
        seeder_map_chain_service: Some(Some(build_seeder_map_chain_service_forms(
            SeederMapChainServiceFormsOverrides::default(),
        ))),
        ..DiscoveryCallParamsOverrides::default()
    });
    base_params.declarations.insert(
        DiscoveryIdentifier::Dht,
        build_discovery_declaration(DiscoveryDeclarationOverrides {
            identifier: Some(DiscoveryIdentifier::Dht),
            accepted_query_forms: Some(BTreeSet::from([query_form])),
            emission_policy: Some(CandidatePeerPolicy::ObservedUnfiltered),
            ..DiscoveryDeclarationOverrides::default()
        }),
    );

    let dht_out_form = DiscoveryMemberOutputForm::ObservedUnfiltered {
        source: DiscoveryIdentifier::Dht,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let dht_batch =
        build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
            output_form: Some(dht_out_form),
            candidates: Some(vec![build_candidate_peer_product(
                CandidatePeerProductConstructorParamsOverrides {
                    form: Some(dht_out_form.candidate_peer_form()),
                    view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                        source_id: Some(DiscoverySourceId::Dht),
                        object_root: Some(expected_root),
                        endpoint: Some(CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
                            Ipv4PeerEndpointOverrides {
                                octets: Some([1, 1, 1, 1]),
                                port: Some(6_881),
                            },
                        ))),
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
            Ok(build_discovery_member_candidate_batch(
                DiscoveryMemberCandidateBatchOverrides::default(),
            ))
        }),
    }));
    let seeder_port = Arc::new(ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
        pending_polls: 0,
        outcome_factory: Box::new(|| {
            Ok(build_discovery_member_candidate_batch(
                DiscoveryMemberCandidateBatchOverrides::default(),
            ))
        }),
    }));
    let deps = build_discovery_call_deps(
        DiscoveryMemberPortMap::from([
            (DiscoveryIdentifier::Dht, dht_port.as_dyn_port()),
            (DiscoveryIdentifier::Tracker, tracker_port.as_dyn_port()),
            (DiscoveryIdentifier::SeederMap, seeder_port.as_dyn_port()),
        ]),
        DiscoveryCallDepsOverrides,
    );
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
    let completion = poll_call_future(call_discovery(&deps, base_params, payload));
    let snapshot = telemetry.snapshot();

    // Assert
    let output = completion.outcome.expect("SingleMember(Dht) succeeds");
    assert_eq!(dht_port.invocation_count(), 1);
    assert_eq!(tracker_port.invocation_count(), 0);
    assert_eq!(seeder_port.invocation_count(), 0);
    assert_eq!(
        output.succeeded_sources,
        BTreeSet::from([DiscoveryIdentifier::Dht])
    );
    assert_eq!(output.isolated_source_failures, None);
    assert_eq!(
        output.candidate_peer_set.output_form(),
        DiscoveryCandidatePeerSetForm::GlobalUnicast {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        }
    );
    assert_eq!(output.candidate_peer_set.candidates().len(), 1);
    assert_eq!(output.newly_admitted_count, 1);
    let call_span = snapshot
        .spans
        .iter()
        .find(|s| s.name == "discovery_port.call")
        .expect("discovery_port.call span recorded");
    assert_eq!(call_span.enter_count, call_span.exit_count);
    assert_eq!(
        call_span.fields.get("selection_mode").map(String::as_str),
        Some("single_member")
    );
    assert_eq!(
        call_span.fields.get("selected_member").map(String::as_str),
        Some("dht")
    );
    let ok_event = snapshot
        .events
        .iter()
        .find(|ev| {
            ev.active_span_id == Some(call_span.id)
                && ev.fields.get("outcome").map(String::as_str) == Some("ok")
        })
        .expect("completion event recorded inside discovery_port.call span");
    assert_eq!(
        ok_event.fields.get("scheme_id").map(String::as_str),
        Some("ct_merkle_512_4k_v1")
    );
} // call_discovery_single_member_succeeds_and_promotes_observed_unfiltered_into_stage_output_form
