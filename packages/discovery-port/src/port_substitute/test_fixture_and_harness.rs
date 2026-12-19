//! Unit tests for `Available` bounded batch truncation, `IDiscoveryContractFixture::seed_query`, and `IDiscoveryPortContractHarness::apply_scenario` in [`super`] (`SW-02`).

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, CandidatePeerEndpointKind, CandidatePeerPolicy,
    DecodeCandidatePeerParams, DecodeSwarmLocatorParams, DiscoverySourceId,
    Ipv4PeerEndpointOverrides, SwarmCodecKind, SwarmLocatorKind,
    SwarmLocatorProductConstructorParamsOverrides, SwarmLocatorTargetView,
    SwarmLocatorViewOverrides, build_ipv4_peer_endpoint, build_swarm_locator_product,
    build_swarm_locator_view,
};

use crate::call::{
    DiscoveryContractSeedQueryOverrides, IDiscoveryContractFixture,
    SeedDiscoveryContractQueryParamsOverrides, SeedDiscoveryContractQueryPayloadOverrides,
    SeedDiscoveryContractQuerySuccessReturn, build_discovery_contract_seed_query,
    build_seed_discovery_contract_query_params, build_seed_discovery_contract_query_payload,
};
use crate::declaration::{
    ComputeMemberOutputFormParams, DiscoveryDeclarationOverrides, DiscoveryIdentifier,
    DiscoveryInnerServiceExpectation, DiscoveryInvocationEnvelope,
    DiscoveryInvocationPayloadOverrides, DiscoveryLocatorQueryForm, DiscoveryLocatorQueryOverrides,
    DiscoveryStagePlanParamsOverrides, SeederMapInnerChainReadExpectationOverrides,
    build_discovery_declaration, build_discovery_invocation_payload, build_discovery_locator_query,
    build_discovery_stage_plan_params, build_seeder_map_inner_chain_read_expectation,
};
use crate::error::{
    DiscoveryDisposition, DiscoveryError, DiscoveryErrorCauseKind, DiscoveryMemberSourceErrorParams,
};
use crate::port::{DiscoveryPortParamsOverrides, IDiscoveryPort, build_discovery_port_params};

use super::test_helpers::{TelemetryCaptureGuard, poison_substitute_lock, poll_port_future};
use super::{
    ApplyDiscoveryPortContractScenarioParamsOverrides,
    ApplyDiscoveryPortContractScenarioPayloadOverrides,
    ApplyDiscoveryPortContractScenarioSuccessReturn, DiscoveryBoundedEndpointBatch,
    DiscoveryOuterEdgeFault, DiscoveryPortContractScenario, DiscoveryPortSubstituteOverrides,
    DiscoverySubstituteMemberError, DiscoverySubstituteObjectEntryOverrides,
    DiscoverySubstituteServiceState, IDiscoveryPortContractHarness,
    SingleEndpointBatchParamsOverrides, build_apply_discovery_port_contract_scenario_params,
    build_apply_discovery_port_contract_scenario_payload, build_discovery_port_substitute,
    build_discovery_substitute_object_entry, build_single_endpoint_batch_params,
};

/// Covers: SW-02, BRANCH-INVOKE-AVAILABLE-BOUNDED-BATCH-SUCCESS
/// Contract: Available invocations return an empty batch for unannounced roots, truncate seeded observations to effective_limit while emitting a tracing bound-reached event naming max_candidates_per_query or max_candidates_per_source, and tag every CandidatePeerProduct with (self.identifier().source_id(), expected_object_root).
/// Arrange: a Dht substitute with max_candidates_per_query: 2, seeded with 3 valid global unicast IPv4 endpoints for root_a, under a TelemetryCaptureGuard.
/// Act: invoke once on unannounced root_b, once on root_a with stage limit 4 (hitting max_candidates_per_query), and once on root_a with stage limit 1 (hitting max_candidates_per_source).
/// Assert: unannounced returns 0 candidates, limit 4 truncates to 2 with max_candidates_per_query telemetry, limit 1 truncates to 1 with max_candidates_per_source telemetry, and all decoded candidates match (Dht, root_a).
#[test]
fn invoke_available_truncates_at_effective_limit_and_emits_bound_telemetry() {
    // Arrange
    let decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Dht),
        max_candidates_per_query: Some(2),
        ..DiscoveryDeclarationOverrides::default()
    });
    let query = build_discovery_locator_query(DiscoveryLocatorQueryOverrides::default());
    let primary_decoded = query.locators()[0]
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: query.query_form().swarm_locator_form(),
        })
        .expect("default query decodes");
    let root_a = *primary_decoded.view.target.object_root();
    let root_b = build_merkle_root(MerkleRootConstructorParamsOverrides {
        bytes: Some([0x77_u8; 64]),
        ..MerkleRootConstructorParamsOverrides::default()
    });
    let query_b = build_discovery_locator_query(DiscoveryLocatorQueryOverrides {
        query_form: Some(query.query_form()),
        locators: Some(vec![build_swarm_locator_product(
            SwarmLocatorProductConstructorParamsOverrides {
                form: Some(query.query_form().swarm_locator_form()),
                view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                    target: Some(SwarmLocatorTargetView::RootOnly {
                        object_root: root_b,
                    }),
                    ..SwarmLocatorViewOverrides::default()
                })),
            },
        )]),
    });
    let eps = vec![
        CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
            octets: Some([1, 1, 1, 1]),
            port: Some(6_881),
        })),
        CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
            octets: Some([8, 8, 8, 8]),
            port: Some(6_882),
        })),
        CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
            octets: Some([9, 9, 9, 9]),
            port: Some(6_883),
        })),
    ];
    let sub = build_discovery_port_substitute(DiscoveryPortSubstituteOverrides {
        declaration: Some(decl),
        initial_objects: Some(BTreeMap::from([(
            root_a,
            build_discovery_substitute_object_entry(DiscoverySubstituteObjectEntryOverrides {
                endpoints: Some(eps),
                chain_deployment_locators: Some(Vec::new()),
            }),
        )])),
        ..DiscoveryPortSubstituteOverrides::default()
    });
    let plan_q_bound = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        max_candidates_per_source: Some(4),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let plan_s_bound = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        max_candidates_per_source: Some(1),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let telemetry = TelemetryCaptureGuard::install();

    // Act
    let empty_batch = poll_port_future(sub.invoke(
        build_discovery_port_params(DiscoveryPortParamsOverrides {
            plan_params: Some(plan_q_bound.clone()),
        }),
        build_discovery_invocation_payload(DiscoveryInvocationPayloadOverrides {
            envelope: Some(DiscoveryInvocationEnvelope::Fresh(query_b)),
            ..DiscoveryInvocationPayloadOverrides::default()
        }),
    ))
    .expect("unannounced root succeeds with empty batch");
    let batch_q = poll_port_future(sub.invoke(
        build_discovery_port_params(DiscoveryPortParamsOverrides {
            plan_params: Some(plan_q_bound),
        }),
        build_discovery_invocation_payload(DiscoveryInvocationPayloadOverrides {
            envelope: Some(DiscoveryInvocationEnvelope::Fresh(query.clone())),
            ..DiscoveryInvocationPayloadOverrides::default()
        }),
    ))
    .expect("root_a truncated by member ceiling");
    let batch_s = poll_port_future(sub.invoke(
        build_discovery_port_params(DiscoveryPortParamsOverrides {
            plan_params: Some(plan_s_bound),
        }),
        build_discovery_invocation_payload(DiscoveryInvocationPayloadOverrides {
            envelope: Some(DiscoveryInvocationEnvelope::Fresh(query)),
            ..DiscoveryInvocationPayloadOverrides::default()
        }),
    ))
    .expect("root_a truncated by stage ceiling");
    let captured = telemetry.snapshot();

    // Assert
    assert!(empty_batch.candidates().is_empty());
    assert_eq!(batch_q.candidates().len(), 2);
    assert_eq!(batch_s.candidates().len(), 1);
    for cand in batch_q.candidates() {
        let decoded = cand
            .decode_receipt(DecodeCandidatePeerParams {
                accepted_form: batch_q.output_form().candidate_peer_form(),
            })
            .expect("candidate decodes");
        assert_eq!(decoded.view.source_id, DiscoverySourceId::Dht);
        assert_eq!(decoded.view.object_root, root_a);
    }
    assert!(captured.events.iter().any(|ev| {
        ev.fields
            .values()
            .any(|v| v.contains("max_candidates_per_query"))
    }));
    assert!(captured.events.iter().any(|ev| {
        ev.fields
            .values()
            .any(|v| v.contains("max_candidates_per_source"))
    }));
} // invoke_available_truncates_at_effective_limit_and_emits_bound_telemetry

/// Covers: SW-02, BRANCH-FIXTURE-SEED-QUERY-NONE, BRANCH-FIXTURE-SEED-QUERY-POPULATED, BRANCH-HARNESS-APPLY-SCENARIO
/// Contract: IDiscoveryContractFixture::seed_query resets Available with seeded: false on None and seeds policy-valid endpoints (OverlayRelay + chain locators on SeederMap, global IPv4/IPv6 otherwise) with seeded: true on Some; IDiscoveryPortContractHarness::apply_scenario transitions ResetAvailable, EmptySwarm, AnnouncedSwarm, and OuterEdgeFault; and both surface PreEffectFailure StateLockPoisoned when poisoned.
/// Arrange: Dht and SeederMap substitutes plus a poisoned Dht substitute, valid queries, and scenario payloads.
/// Act: invoke seed_query(None), seed_query(Some) on Dht and SeederMap, apply_scenario across all four DiscoveryPortContractScenario variants, and both traits on the poisoned substitute.
/// Assert: every call returns the exact expected outcome, updates tracked/active state, produces decodable OverlayRelay or IPv4/IPv6 batches on invoke, and maps lock poisoning to PreEffectFailure OpaqueMemberSource.
#[test]
fn fixture_seed_query_and_harness_apply_scenario_control_substitute_state() {
    // Arrange
    let dht_decl = build_discovery_declaration(DiscoveryDeclarationOverrides::default());
    let dht_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides::default());
    let dht_query = build_discovery_locator_query(DiscoveryLocatorQueryOverrides::default());
    let dht_decoded = dht_query.locators()[0]
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: dht_query.query_form().swarm_locator_form(),
        })
        .expect("dht query decodes");
    let dht_root = *dht_decoded.view.target.object_root();
    let dht_out_form = dht_decl
        .compute_member_output_form(ComputeMemberOutputFormParams {
            query_form: dht_query.query_form(),
            output_codec_kind: dht_plan.output_codec_kind(),
        })
        .expect("dht declaration accepts default query form");
    let dht_seed = build_discovery_contract_seed_query(DiscoveryContractSeedQueryOverrides {
        query: Some(dht_query.clone()),
        primary_locator_view: Some(dht_decoded.view),
        expected_object_root: Some(dht_root),
        expected_member_output_form: Some(dht_out_form),
    });
    let dht_sub = build_discovery_port_substitute(DiscoveryPortSubstituteOverrides {
        declaration: Some(dht_decl.clone()),
        initial_state: Some(DiscoverySubstituteServiceState::OuterEdgeFault(
            DiscoveryOuterEdgeFault::TransportUnavailable,
        )),
        ..DiscoveryPortSubstituteOverrides::default()
    });

    let deploy_form = DiscoveryLocatorQueryForm::DeploymentCiphertext {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let seeder_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::SeederMap),
        accepted_query_forms: Some(BTreeSet::from([deploy_form])),
        emission_policy: Some(CandidatePeerPolicy::GlobalUnicastAdmitted),
        inner_service_expectation: Some(DiscoveryInnerServiceExpectation::SeederMapChainLocators(
            build_seeder_map_inner_chain_read_expectation(
                SeederMapInnerChainReadExpectationOverrides::default(),
            ),
        )),
        ..DiscoveryDeclarationOverrides::default()
    });
    let seeder_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([DiscoveryIdentifier::SeederMap])),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let seeder_query = build_discovery_locator_query(DiscoveryLocatorQueryOverrides {
        query_form: Some(deploy_form),
        locators: None,
    });
    let seeder_decoded = seeder_query.locators()[0]
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: deploy_form.swarm_locator_form(),
        })
        .expect("seeder query decodes");
    let seeder_sub = build_discovery_port_substitute(DiscoveryPortSubstituteOverrides {
        declaration: Some(seeder_decl.clone()),
        ..DiscoveryPortSubstituteOverrides::default()
    });
    let seeder_seed = build_discovery_contract_seed_query(DiscoveryContractSeedQueryOverrides {
        query: Some(seeder_query.clone()),
        expected_object_root: Some(*seeder_decoded.view.target.object_root()),
        primary_locator_view: Some(seeder_decoded.view),
        expected_member_output_form: Some(
            seeder_decl
                .compute_member_output_form(ComputeMemberOutputFormParams {
                    query_form: deploy_form,
                    output_codec_kind: seeder_plan.output_codec_kind(),
                })
                .expect("seeder declaration accepts deploy_form"),
        ),
    });
    let harness_params = build_apply_discovery_port_contract_scenario_params(
        ApplyDiscoveryPortContractScenarioParamsOverrides {
            declaration: Some(dht_decl.clone()),
            stage_plan: Some(dht_plan.clone()),
        },
    );
    let ep = CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
        Ipv4PeerEndpointOverrides::default(),
    ));
    let poisoned = Arc::new(build_discovery_port_substitute(
        DiscoveryPortSubstituteOverrides {
            declaration: Some(dht_decl.clone()),
            ..DiscoveryPortSubstituteOverrides::default()
        },
    ));
    poison_substitute_lock(&poisoned);

    // Act
    let none_res = dht_sub
        .seed_query(
            build_seed_discovery_contract_query_params(SeedDiscoveryContractQueryParamsOverrides {
                declaration: Some(dht_decl.clone()),
                stage_plan: Some(dht_plan.clone()),
            }),
            build_seed_discovery_contract_query_payload(
                SeedDiscoveryContractQueryPayloadOverrides {
                    seed_query: Some(None),
                },
            ),
        )
        .expect("seed_query(None) succeeds");
    let some_res = dht_sub
        .seed_query(
            build_seed_discovery_contract_query_params(SeedDiscoveryContractQueryParamsOverrides {
                declaration: Some(dht_decl.clone()),
                stage_plan: Some(dht_plan.clone()),
            }),
            build_seed_discovery_contract_query_payload(
                SeedDiscoveryContractQueryPayloadOverrides {
                    seed_query: Some(Some(dht_seed.clone())),
                },
            ),
        )
        .expect("seed_query(Some) succeeds");
    let seeded_batch = poll_port_future(dht_sub.invoke(
        build_discovery_port_params(DiscoveryPortParamsOverrides {
            plan_params: Some(dht_plan.clone()),
        }),
        build_discovery_invocation_payload(DiscoveryInvocationPayloadOverrides {
            envelope: Some(DiscoveryInvocationEnvelope::Fresh(dht_query)),
            ..DiscoveryInvocationPayloadOverrides::default()
        }),
    ))
    .expect("seeded dht query succeeds");
    let seeder_seed_res = seeder_sub
        .seed_query(
            build_seed_discovery_contract_query_params(SeedDiscoveryContractQueryParamsOverrides {
                declaration: Some(seeder_decl),
                stage_plan: Some(seeder_plan.clone()),
            }),
            build_seed_discovery_contract_query_payload(
                SeedDiscoveryContractQueryPayloadOverrides {
                    seed_query: Some(Some(seeder_seed)),
                },
            ),
        )
        .expect("seeder seed_query succeeds");
    let seeder_batch = poll_port_future(seeder_sub.invoke(
        build_discovery_port_params(DiscoveryPortParamsOverrides {
            plan_params: Some(seeder_plan),
        }),
        build_discovery_invocation_payload(DiscoveryInvocationPayloadOverrides {
            envelope: Some(DiscoveryInvocationEnvelope::Fresh(seeder_query)),
            ..DiscoveryInvocationPayloadOverrides::default()
        }),
    ))
    .expect("seeded seeder_map query succeeds");
    let applied_empty = dht_sub
        .apply_scenario(
            harness_params.clone(),
            build_apply_discovery_port_contract_scenario_payload(
                ApplyDiscoveryPortContractScenarioPayloadOverrides {
                    scenario: Some(DiscoveryPortContractScenario::EmptySwarm {
                        object_root: dht_root,
                    }),
                    ..ApplyDiscoveryPortContractScenarioPayloadOverrides::default()
                },
            ),
        )
        .expect("EmptySwarm applied");
    let applied_announced = dht_sub
        .apply_scenario(
            harness_params.clone(),
            build_apply_discovery_port_contract_scenario_payload(
                ApplyDiscoveryPortContractScenarioPayloadOverrides {
                    scenario: Some(DiscoveryPortContractScenario::AnnouncedSwarm {
                        object_root: dht_root,
                        endpoints: DiscoveryBoundedEndpointBatch::from_single(
                            build_single_endpoint_batch_params(
                                SingleEndpointBatchParamsOverrides { endpoint: Some(ep) },
                            ),
                        ),
                    }),
                    seed_query: Some(Some(dht_seed)),
                },
            ),
        )
        .expect("AnnouncedSwarm applied");
    let tracked_after_announced = dht_sub.snapshot().expect("snap").tracked_object_count;
    let applied_fault = dht_sub
        .apply_scenario(
            harness_params.clone(),
            build_apply_discovery_port_contract_scenario_payload(
                ApplyDiscoveryPortContractScenarioPayloadOverrides {
                    scenario: Some(DiscoveryPortContractScenario::OuterEdgeFault(
                        DiscoveryOuterEdgeFault::RemoteProtocolCorruption,
                    )),
                    ..ApplyDiscoveryPortContractScenarioPayloadOverrides::default()
                },
            ),
        )
        .expect("OuterEdgeFault applied");
    let state_after_fault = dht_sub.snapshot().expect("snap").active_state;
    let applied_reset = dht_sub
        .apply_scenario(
            harness_params.clone(),
            build_apply_discovery_port_contract_scenario_payload(
                ApplyDiscoveryPortContractScenarioPayloadOverrides::default(),
            ),
        )
        .expect("ResetAvailable applied");
    let snap_after_reset = dht_sub.snapshot().expect("snap");
    let seed_poison_err = poisoned
        .seed_query(
            build_seed_discovery_contract_query_params(SeedDiscoveryContractQueryParamsOverrides {
                declaration: Some(dht_decl),
                stage_plan: Some(dht_plan),
            }),
            build_seed_discovery_contract_query_payload(
                SeedDiscoveryContractQueryPayloadOverrides {
                    seed_query: Some(None),
                },
            ),
        )
        .expect_err("poisoned seed_query fails");
    let harness_poison_err = poisoned
        .apply_scenario(
            harness_params,
            build_apply_discovery_port_contract_scenario_payload(
                ApplyDiscoveryPortContractScenarioPayloadOverrides::default(),
            ),
        )
        .expect_err("poisoned apply_scenario fails");

    // Assert
    assert_eq!(
        none_res,
        SeedDiscoveryContractQuerySuccessReturn { seeded: false }
    );
    assert_eq!(
        some_res,
        SeedDiscoveryContractQuerySuccessReturn { seeded: true }
    );
    assert_eq!(
        seeder_seed_res,
        SeedDiscoveryContractQuerySuccessReturn { seeded: true }
    );
    assert_eq!(seeded_batch.candidates().len(), 2);
    let seeded_v4 = seeded_batch.candidates()[0]
        .decode_receipt(DecodeCandidatePeerParams {
            accepted_form: seeded_batch.output_form().candidate_peer_form(),
        })
        .expect("seeded IPv4 candidate decodes");
    let seeded_v6 = seeded_batch.candidates()[1]
        .decode_receipt(DecodeCandidatePeerParams {
            accepted_form: seeded_batch.output_form().candidate_peer_form(),
        })
        .expect("seeded IPv6 candidate decodes");
    assert_eq!(
        seeded_v4.view.endpoint.kind(),
        CandidatePeerEndpointKind::Ipv4
    );
    assert_eq!(
        seeded_v6.view.endpoint.kind(),
        CandidatePeerEndpointKind::Ipv6
    );
    assert_eq!(seeder_batch.candidates().len(), 2);
    let seeder_cand = seeder_batch.candidates()[0]
        .decode_receipt(DecodeCandidatePeerParams {
            accepted_form: seeder_batch.output_form().candidate_peer_form(),
        })
        .expect("seeder candidate decodes");
    assert_eq!(
        seeder_cand.view.endpoint.kind(),
        CandidatePeerEndpointKind::OverlayRelay
    );
    let expected_applied = ApplyDiscoveryPortContractScenarioSuccessReturn { applied: true };
    assert_eq!(applied_empty, expected_applied);
    assert_eq!(applied_announced, expected_applied);
    assert_eq!(tracked_after_announced, 1);
    assert_eq!(applied_fault, expected_applied);
    assert_eq!(
        state_after_fault,
        DiscoverySubstituteServiceState::OuterEdgeFault(
            DiscoveryOuterEdgeFault::RemoteProtocolCorruption
        )
    );
    assert_eq!(applied_reset, expected_applied);
    assert_eq!(
        snap_after_reset.active_state,
        DiscoverySubstituteServiceState::Available
    );
    assert_eq!(snap_after_reset.tracked_object_count, 0);
    let expected_poison_err =
        DiscoveryError::from_member_source(DiscoveryMemberSourceErrorParams {
            disposition: DiscoveryDisposition::PreEffectFailure,
            member: DiscoveryIdentifier::Dht,
            source: Box::new(DiscoverySubstituteMemberError::StateLockPoisoned {
                member: DiscoveryIdentifier::Dht,
            }),
        });
    assert_eq!(seed_poison_err, expected_poison_err);
    assert_eq!(
        seed_poison_err.downcast_member_source::<DiscoverySubstituteMemberError>(),
        Some(&DiscoverySubstituteMemberError::StateLockPoisoned {
            member: DiscoveryIdentifier::Dht,
        })
    );
    assert_eq!(harness_poison_err, expected_poison_err);
    assert_eq!(
        harness_poison_err.downcast_member_source::<DiscoverySubstituteMemberError>(),
        Some(&DiscoverySubstituteMemberError::StateLockPoisoned {
            member: DiscoveryIdentifier::Dht,
        })
    );
    assert_eq!(
        seed_poison_err.disposition(),
        DiscoveryDisposition::PreEffectFailure
    );
    assert_eq!(
        seed_poison_err.cause_kind(),
        DiscoveryErrorCauseKind::OpaqueMemberSource
    );
} // fixture_seed_query_and_harness_apply_scenario_control_substitute_state
