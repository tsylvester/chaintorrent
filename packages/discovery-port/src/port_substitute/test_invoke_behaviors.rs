//! Unit tests for `IDiscoveryPort::invoke` malicious injections and `SeederMap` chain-locator and endpoint-policy refusals in [`super`] (`SW-02`).

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::error::Error;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, DeploymentIdFormDescriptor, DeploymentIdViewOverrides,
    build_deployment_id, build_deployment_id_view,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, CandidatePeerEndpointKind, CandidatePeerPolicy,
    DecodeCandidatePeerParams, DecodeSwarmLocatorParams, DiscoverySourceId,
    Ipv4PeerEndpointOverrides, OverlayRelayPeerEndpointOverrides, PeerIpReachability,
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParamsOverrides, SwarmLocatorTargetView,
    SwarmLocatorViewOverrides, SwarmLocatorsError, arb_malformed_swarm_locator_product_for_form,
    build_ipv4_peer_endpoint, build_overlay_relay_peer_endpoint, build_swarm_locator_product,
    build_swarm_locator_view,
};

use crate::declaration::{
    DiscoveryDeclarationOverrides, DiscoveryIdentifier, DiscoveryInnerServiceExpectation,
    DiscoveryInvocationEnvelope, DiscoveryInvocationPayload, DiscoveryInvocationPayloadOverrides,
    DiscoveryLocatorQueryForm, DiscoveryLocatorQueryOverrides, DiscoveryMemberCandidateBatch,
    DiscoveryMemberOutputForm, DiscoveryStagePlanParams, DiscoveryStagePlanParamsOverrides,
    MAX_CANDIDATES_PER_SOURCE_LIMIT, SeederMapInnerChainReadExpectationOverrides,
    build_discovery_declaration, build_discovery_invocation_payload, build_discovery_locator_query,
    build_discovery_stage_plan_params, build_seeder_map_inner_chain_read_expectation,
};
use crate::error::{
    DiscoveryDisposition, DiscoveryError, DiscoveryMemberSourceErrorParams, DiscoveryRefusalDetail,
    DiscoveryRefusalDetailErrorParams,
};
use crate::port::{DiscoveryPortParamsOverrides, IDiscoveryPort, build_discovery_port_params};

use super::test_helpers::poll_port_future;
use super::{
    DiscoveryBoundedEndpointBatch, DiscoveryMaliciousBehavior, DiscoveryPortSubstitute,
    DiscoveryPortSubstituteOverrides, DiscoverySubstituteMemberError,
    DiscoverySubstituteObjectEntry, DiscoverySubstituteObjectEntryConstructorParamsOverrides,
    DiscoverySubstituteServiceState, SetDiscoverySubstituteStateParamsOverrides,
    SingleEndpointBatchParamsOverrides, UpsertDiscoverySubstituteObjectParamsOverrides,
    build_discovery_port_substitute, build_discovery_substitute_object_entry_constructor_params,
    build_set_discovery_substitute_state_params, build_single_endpoint_batch_params,
    build_upsert_discovery_substitute_object_params,
};

fn upsert_test_entry(
    sub: &DiscoveryPortSubstitute,
    object_root: MerkleRoot,
    endpoints: Vec<CandidatePeerEndpoint>,
    chain_deployment_locators: Vec<SwarmLocatorProduct>,
) {
    let entry = DiscoverySubstituteObjectEntry::try_new(
        build_discovery_substitute_object_entry_constructor_params(
            DiscoverySubstituteObjectEntryConstructorParamsOverrides {
                endpoints: Some(endpoints),
                chain_deployment_locators: Some(chain_deployment_locators),
            },
        ),
    )
    .expect("entry builds");
    let _ = sub
        .upsert_object_entry(build_upsert_discovery_substitute_object_params(
            UpsertDiscoverySubstituteObjectParamsOverrides {
                object_root: Some(object_root),
                entry: Some(entry),
            },
        ))
        .expect("upsert");
}

fn assert_value_refusal_member_source(
    err: DiscoveryError,
    expected_member: DiscoveryIdentifier,
    expected_source: DiscoverySubstituteMemberError,
    expect_inner_source: bool,
) {
    assert_eq!(
        err,
        DiscoveryError::from_member_source(DiscoveryMemberSourceErrorParams {
            disposition: DiscoveryDisposition::ValueRefusal,
            member: expected_member,
            source: Box::new(expected_source.clone()),
        })
    );
    assert!(err.source().is_some());
    let recovered = err
        .downcast_member_source::<DiscoverySubstituteMemberError>()
        .expect("downcasts to DiscoverySubstituteMemberError");
    assert_eq!(recovered, &expected_source);
    assert_eq!(recovered.source().is_some(), expect_inner_source);
}

fn invoke_with_malicious_behavior(
    sub: &DiscoveryPortSubstitute,
    plan: &DiscoveryStagePlanParams,
    payload: &DiscoveryInvocationPayload,
    behavior: DiscoveryMaliciousBehavior,
) -> DiscoveryMemberCandidateBatch {
    let _ = sub
        .set_service_state(build_set_discovery_substitute_state_params(
            SetDiscoverySubstituteStateParamsOverrides {
                state: Some(DiscoverySubstituteServiceState::Malicious(behavior)),
            },
        ))
        .expect("set malicious service state");
    poll_port_future(sub.invoke(
        build_discovery_port_params(DiscoveryPortParamsOverrides {
            plan_params: Some(plan.clone()),
        }),
        payload.clone(),
    ))
    .expect("malicious behavior emits candidate batch")
}

/// Covers: SW-02@v2, BRANCH-INVOKE-MALICIOUS-BATCH-INJECTION
/// Contract: every DiscoveryMaliciousBehavior variant injects its exact adversarial candidate batch (MaliciousWireEndpoints, ConflictingObjectRoot, SpoofedSourceAttribution, MismatchedBatchOutputForm, OversizedCandidateBatch, MalformedCandidateEncoding), while OversizedCandidateBatch at MAX_CANDIDATES_PER_SOURCE_LIMIT surfaces OversizedInjectionAtHardCeiling and stricter emission_policy refuses bogons via ValueRefusal.
/// Arrange: an ObservedUnfiltered Dht substitute (plus a GlobalUnicastAdmitted Dht substitute for strict policy refusal) and valid Fresh invocation queries.
/// Act: invoke across all six malicious behaviors, at hard ceiling 256 for OversizedCandidateBatch, and with MaliciousWireEndpoints under GlobalUnicastAdmitted.
/// Assert: each of the six behaviors emits the exact adversarial batch signature, hard ceiling 256 equals whole ValueRefusal DiscoveryError and downcasts to OversizedInjectionAtHardCeiling, and GlobalUnicastAdmitted refuses bogons with SwarmLocators ValueRefusal.
#[test]
fn invoke_malicious_behaviors_emit_adversarial_batches_and_enforce_hard_ceiling() {
    // Arrange
    let obs_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Dht),
        emission_policy: Some(CandidatePeerPolicy::ObservedUnfiltered),
        max_candidates_per_query: Some(MAX_CANDIDATES_PER_SOURCE_LIMIT),
        ..DiscoveryDeclarationOverrides::default()
    });
    let sub = build_discovery_port_substitute(DiscoveryPortSubstituteOverrides {
        declaration: Some(obs_decl),
        ..DiscoveryPortSubstituteOverrides::default()
    });
    let plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        max_candidates_per_source: Some(4),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let payload =
        build_discovery_invocation_payload(DiscoveryInvocationPayloadOverrides::default());
    let bogon_ep =
        CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
            octets: Some([0, 0, 0, 0]),
            port: Some(0),
        }));
    let valid_ep = CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
        Ipv4PeerEndpointOverrides::default(),
    ));
    let poisoned_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        bytes: Some([0x99_u8; 64]),
        ..MerkleRootConstructorParamsOverrides::default()
    });
    let override_form = DiscoveryMemberOutputForm::GlobalUnicast {
        source: DiscoveryIdentifier::Dht,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };

    let max_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        max_candidates_per_source: Some(MAX_CANDIDATES_PER_SOURCE_LIMIT),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let strict_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Dht),
        emission_policy: Some(CandidatePeerPolicy::GlobalUnicastAdmitted),
        ..DiscoveryDeclarationOverrides::default()
    });
    let strict_sub = build_discovery_port_substitute(DiscoveryPortSubstituteOverrides {
        declaration: Some(strict_decl),
        initial_state: Some(DiscoverySubstituteServiceState::Malicious(
            DiscoveryMaliciousBehavior::MaliciousWireEndpoints {
                endpoints: DiscoveryBoundedEndpointBatch::from_single(
                    build_single_endpoint_batch_params(SingleEndpointBatchParamsOverrides {
                        endpoint: Some(bogon_ep.clone()),
                    }),
                ),
            },
        )),
        ..DiscoveryPortSubstituteOverrides::default()
    });

    // Act
    let wire_batch = invoke_with_malicious_behavior(
        &sub,
        &plan,
        &payload,
        DiscoveryMaliciousBehavior::MaliciousWireEndpoints {
            endpoints: DiscoveryBoundedEndpointBatch::from_single(
                build_single_endpoint_batch_params(SingleEndpointBatchParamsOverrides {
                    endpoint: Some(bogon_ep.clone()),
                }),
            ),
        },
    );
    let root_batch = invoke_with_malicious_behavior(
        &sub,
        &plan,
        &payload,
        DiscoveryMaliciousBehavior::ConflictingObjectRoot {
            poisoned_root,
            endpoints: DiscoveryBoundedEndpointBatch::from_single(
                build_single_endpoint_batch_params(SingleEndpointBatchParamsOverrides {
                    endpoint: Some(valid_ep.clone()),
                }),
            ),
        },
    );
    let spoof_batch = invoke_with_malicious_behavior(
        &sub,
        &plan,
        &payload,
        DiscoveryMaliciousBehavior::SpoofedSourceAttribution {
            spoofed_source_id: DiscoverySourceId::Tracker,
            endpoints: DiscoveryBoundedEndpointBatch::from_single(
                build_single_endpoint_batch_params(SingleEndpointBatchParamsOverrides {
                    endpoint: Some(valid_ep.clone()),
                }),
            ),
        },
    );
    let form_batch = invoke_with_malicious_behavior(
        &sub,
        &plan,
        &payload,
        DiscoveryMaliciousBehavior::MismatchedBatchOutputForm {
            override_output_form: override_form,
            endpoints: DiscoveryBoundedEndpointBatch::from_single(
                build_single_endpoint_batch_params(SingleEndpointBatchParamsOverrides {
                    endpoint: Some(valid_ep.clone()),
                }),
            ),
        },
    );
    let oversized_batch = invoke_with_malicious_behavior(
        &sub,
        &plan,
        &payload,
        DiscoveryMaliciousBehavior::OversizedCandidateBatch {
            template_endpoint: valid_ep,
        },
    );
    let hard_ceiling_err = poll_port_future(sub.invoke(
        build_discovery_port_params(DiscoveryPortParamsOverrides {
            plan_params: Some(max_plan),
        }),
        payload.clone(),
    ))
    .expect_err("oversized at hard ceiling fails closed");
    let malformed_batch = invoke_with_malicious_behavior(
        &sub,
        &plan,
        &payload,
        DiscoveryMaliciousBehavior::MalformedCandidateEncoding {
            deterministic_seed: 13_u32,
        },
    );
    let strict_err = poll_port_future(strict_sub.invoke(
        build_discovery_port_params(DiscoveryPortParamsOverrides {
            plan_params: Some(plan),
        }),
        payload,
    ))
    .expect_err("strict emission policy rejects bogon");

    // Assert
    let decoded_wire = wire_batch.candidates()[0]
        .decode_receipt(DecodeCandidatePeerParams {
            accepted_form: wire_batch.output_form().candidate_peer_form(),
        })
        .expect("bogon decodes under ObservedUnfiltered");
    assert_eq!(decoded_wire.view.endpoint, bogon_ep);
    let decoded_root = root_batch.candidates()[0]
        .decode_receipt(DecodeCandidatePeerParams {
            accepted_form: root_batch.output_form().candidate_peer_form(),
        })
        .expect("conflicting root decodes");
    assert_eq!(decoded_root.view.object_root, poisoned_root);
    let decoded_spoof = spoof_batch.candidates()[0]
        .decode_receipt(DecodeCandidatePeerParams {
            accepted_form: spoof_batch.output_form().candidate_peer_form(),
        })
        .expect("spoofed source decodes");
    assert_eq!(decoded_spoof.view.source_id, DiscoverySourceId::Tracker);
    assert_eq!(form_batch.output_form(), override_form);
    assert_eq!(oversized_batch.candidates().len(), 5);
    assert_value_refusal_member_source(
        hard_ceiling_err,
        DiscoveryIdentifier::Dht,
        DiscoverySubstituteMemberError::OversizedInjectionAtHardCeiling {
            member: DiscoveryIdentifier::Dht,
            invocation_sequence: 6_u64,
            effective_limit: MAX_CANDIDATES_PER_SOURCE_LIMIT,
        },
        false,
    );
    assert_eq!(malformed_batch.candidates().len(), 1);
    assert!(
        malformed_batch.candidates()[0]
            .decode_receipt(DecodeCandidatePeerParams {
                accepted_form: malformed_batch.output_form().candidate_peer_form(),
            })
            .is_err()
    );
    assert_eq!(
        strict_err,
        DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
            disposition: DiscoveryDisposition::ValueRefusal,
            member: Some(DiscoveryIdentifier::Dht),
            detail: DiscoveryRefusalDetail::SwarmLocators(SwarmLocatorsError::ZeroPeerPort),
        })
    );
} // invoke_malicious_behaviors_emit_adversarial_batches_and_enforce_hard_ceiling

/// Covers: SW-02@v2, BRANCH-INVOKE-SEEDER-MAP-CHAIN-LOCATOR-FAILURE@v2, BRANCH-INVOKE-AVAILABLE-SEEDED-ENDPOINT-POLICY-REFUSAL@v2
/// Contract: on SeederMap Available queries, invalid/malformed/target-mismatched seeded chain_deployment_locators fail with ValueRefusal OpaqueMemberSource carrying InvalidSeededChainLocator, MalformedSeededChainLocator (with Error::source), or SeededChainLocatorTargetMismatch (for root or DeploymentId mismatch), and unsupported endpoint kinds or disallowed endpoints fail with DisallowedCandidatePeerEndpoint or SwarmLocators ValueRefusal.
/// Arrange: a SeederMap substitute expecting BitTorrentV1DeploymentCiphertext and OverlayRelay endpoints, plus a deployment-scoped query and six seeded failure entries.
/// Act: invoke IDiscoveryPort::invoke against each of the six misconfigured seeded entries.
/// Assert: each error equals its whole expected outer DiscoveryError (matching disposition, cause_kind, member, and refusal detail), downcasts to the exact DiscoverySubstituteMemberError where opaque, and preserves Error::source presence.
#[test]
fn invoke_seeder_map_chain_locator_and_endpoint_policy_failures_fail_closed() {
    // Arrange
    let query_form = DiscoveryLocatorQueryForm::DeploymentCiphertext {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let expected_chain_form = SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let unexpected_chain_form = SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let seeder_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::SeederMap),
        accepted_query_forms: Some(BTreeSet::from([query_form])),
        emission_policy: Some(CandidatePeerPolicy::GlobalUnicastAdmitted),
        inner_service_expectation: Some(DiscoveryInnerServiceExpectation::SeederMapChainLocators(
            build_seeder_map_inner_chain_read_expectation(
                SeederMapInnerChainReadExpectationOverrides {
                    expected_chain_locator_forms: Some(BTreeSet::from([expected_chain_form])),
                    supported_endpoint_kinds: Some(BTreeSet::from([
                        CandidatePeerEndpointKind::OverlayRelay,
                    ])),
                    ..SeederMapInnerChainReadExpectationOverrides::default()
                },
            ),
        )),
        ..DiscoveryDeclarationOverrides::default()
    });
    let root_a = build_merkle_root(MerkleRootConstructorParamsOverrides {
        bytes: Some([0x31_u8; 64]),
        ..MerkleRootConstructorParamsOverrides::default()
    });
    let root_b = build_merkle_root(MerkleRootConstructorParamsOverrides {
        bytes: Some([0x32_u8; 64]),
        ..MerkleRootConstructorParamsOverrides::default()
    });
    let dep_a = build_deployment_id(DeploymentIdConstructorParamsOverrides {
        view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
            bytes: Some([0x41_u8; 64]),
        })),
        ..DeploymentIdConstructorParamsOverrides::default()
    });
    let dep_b = build_deployment_id(DeploymentIdConstructorParamsOverrides {
        view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
            bytes: Some([0x42_u8; 64]),
        })),
        ..DeploymentIdConstructorParamsOverrides::default()
    });
    let query_locator =
        build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
            form: Some(expected_chain_form),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                target: Some(SwarmLocatorTargetView::DeploymentCiphertext {
                    deployment_id: dep_a.clone(),
                    object_root: root_a,
                }),
                ..SwarmLocatorViewOverrides::default()
            })),
        });
    let query = build_discovery_locator_query(DiscoveryLocatorQueryOverrides {
        query_form: Some(query_form),
        locators: Some(vec![query_locator]),
    });
    let plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([DiscoveryIdentifier::SeederMap])),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let payload = build_discovery_invocation_payload(DiscoveryInvocationPayloadOverrides {
        envelope: Some(DiscoveryInvocationEnvelope::Fresh(query)),
        ..DiscoveryInvocationPayloadOverrides::default()
    });
    let overlay_ep = CandidatePeerEndpoint::OverlayRelay(build_overlay_relay_peer_endpoint(
        OverlayRelayPeerEndpointOverrides::default(),
    ));
    let sub = build_discovery_port_substitute(DiscoveryPortSubstituteOverrides {
        declaration: Some(seeder_decl),
        ..DiscoveryPortSubstituteOverrides::default()
    });

    let bad_form_loc = build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(unexpected_chain_form),
        view: None,
    });
    let mut runner = TestRunner::deterministic();
    let malformed_loc = arb_malformed_swarm_locator_product_for_form(expected_chain_form)
        .new_tree(&mut runner)
        .expect("malformed chain locator")
        .current();
    let expected_locator_err = malformed_loc
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: expected_chain_form,
        })
        .expect_err("malformed chain locator fails decode_receipt");
    let mismatch_root_loc =
        build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
            form: Some(expected_chain_form),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                target: Some(SwarmLocatorTargetView::DeploymentCiphertext {
                    deployment_id: dep_a,
                    object_root: root_b,
                }),
                ..SwarmLocatorViewOverrides::default()
            })),
        });
    let mismatch_dep_loc =
        build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
            form: Some(expected_chain_form),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                target: Some(SwarmLocatorTargetView::DeploymentCiphertext {
                    deployment_id: dep_b,
                    object_root: root_a,
                }),
                ..SwarmLocatorViewOverrides::default()
            })),
        });
    let ipv4_ep = CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
        Ipv4PeerEndpointOverrides::default(),
    ));
    let zero_overlay = CandidatePeerEndpoint::OverlayRelay(build_overlay_relay_peer_endpoint(
        OverlayRelayPeerEndpointOverrides {
            endpoint_id: Some([0_u8; 64]),
            ..OverlayRelayPeerEndpointOverrides::default()
        },
    ));

    // Act
    upsert_test_entry(&sub, root_a, vec![overlay_ep.clone()], vec![bad_form_loc]);
    let err_invalid_form = poll_port_future(sub.invoke(
        build_discovery_port_params(DiscoveryPortParamsOverrides {
            plan_params: Some(plan.clone()),
        }),
        payload.clone(),
    ))
    .expect_err("unexpected chain locator form fails");
    upsert_test_entry(&sub, root_a, vec![overlay_ep.clone()], vec![malformed_loc]);
    let err_malformed = poll_port_future(sub.invoke(
        build_discovery_port_params(DiscoveryPortParamsOverrides {
            plan_params: Some(plan.clone()),
        }),
        payload.clone(),
    ))
    .expect_err("malformed chain locator fails");
    upsert_test_entry(
        &sub,
        root_a,
        vec![overlay_ep.clone()],
        vec![mismatch_root_loc],
    );
    let err_root_mismatch = poll_port_future(sub.invoke(
        build_discovery_port_params(DiscoveryPortParamsOverrides {
            plan_params: Some(plan.clone()),
        }),
        payload.clone(),
    ))
    .expect_err("mismatched root chain locator fails");
    upsert_test_entry(&sub, root_a, vec![overlay_ep], vec![mismatch_dep_loc]);
    let err_dep_mismatch = poll_port_future(sub.invoke(
        build_discovery_port_params(DiscoveryPortParamsOverrides {
            plan_params: Some(plan.clone()),
        }),
        payload.clone(),
    ))
    .expect_err("mismatched deployment_id chain locator fails");
    upsert_test_entry(&sub, root_a, vec![ipv4_ep], Vec::new());
    let err_disallowed_kind = poll_port_future(sub.invoke(
        build_discovery_port_params(DiscoveryPortParamsOverrides {
            plan_params: Some(plan.clone()),
        }),
        payload.clone(),
    ))
    .expect_err("Ipv4 rejected on OverlayRelay-only SeederMap");
    upsert_test_entry(&sub, root_a, vec![zero_overlay], Vec::new());
    let err_swarm_policy = poll_port_future(sub.invoke(
        build_discovery_port_params(DiscoveryPortParamsOverrides {
            plan_params: Some(plan),
        }),
        payload,
    ))
    .expect_err("all-zero overlay endpoint_id fails CandidatePeerProduct::try_new");

    // Assert
    assert_value_refusal_member_source(
        err_invalid_form,
        DiscoveryIdentifier::SeederMap,
        DiscoverySubstituteMemberError::InvalidSeededChainLocator {
            member: DiscoveryIdentifier::SeederMap,
            invocation_sequence: 1_u64,
            offending_form: unexpected_chain_form,
        },
        false,
    );
    assert_value_refusal_member_source(
        err_malformed,
        DiscoveryIdentifier::SeederMap,
        DiscoverySubstituteMemberError::MalformedSeededChainLocator {
            member: DiscoveryIdentifier::SeederMap,
            invocation_sequence: 2_u64,
            locator_error: expected_locator_err,
        },
        true,
    );
    assert_value_refusal_member_source(
        err_root_mismatch,
        DiscoveryIdentifier::SeederMap,
        DiscoverySubstituteMemberError::SeededChainLocatorTargetMismatch {
            member: DiscoveryIdentifier::SeederMap,
            invocation_sequence: 3_u64,
            expected_root: root_a,
            actual_root: root_b,
        },
        false,
    );
    assert_value_refusal_member_source(
        err_dep_mismatch,
        DiscoveryIdentifier::SeederMap,
        DiscoverySubstituteMemberError::SeededChainLocatorTargetMismatch {
            member: DiscoveryIdentifier::SeederMap,
            invocation_sequence: 4_u64,
            expected_root: root_a,
            actual_root: root_a,
        },
        false,
    );
    assert_eq!(
        err_disallowed_kind,
        DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
            disposition: DiscoveryDisposition::ValueRefusal,
            member: Some(DiscoveryIdentifier::SeederMap),
            detail: DiscoveryRefusalDetail::DisallowedCandidatePeerEndpoint {
                source: DiscoveryIdentifier::SeederMap,
                required_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
                endpoint_kind: CandidatePeerEndpointKind::Ipv4,
                ip_reachability: Some(PeerIpReachability::GlobalUnicast),
            },
        })
    );
    assert_eq!(
        err_swarm_policy,
        DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
            disposition: DiscoveryDisposition::ValueRefusal,
            member: Some(DiscoveryIdentifier::SeederMap),
            detail: DiscoveryRefusalDetail::SwarmLocators(
                SwarmLocatorsError::AllZeroOverlayEndpointId
            ),
        })
    );
} // invoke_seeder_map_chain_locator_and_endpoint_policy_failures_fail_closed
