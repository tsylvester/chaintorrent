//! Unit tests proving source-tagged [`crate::declaration::DiscoveryMemberCandidateBatch`] delivery, pre-decode and multi-homed root refusals, `UnsupportedResumeEnvelope` refusal, and opaque member-source downcasting across [`IDiscoveryPort`] (`SW-02`).

use std::collections::BTreeSet;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRootConstructorParamsOverrides,
    build_merkle_root,
};
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, CandidatePeerForm, CandidatePeerPolicy,
    CandidatePeerProductConstructorParamsOverrides, CandidatePeerViewOverrides,
    DecodeCandidatePeerParams, DiscoverySourceId, Ipv4PeerEndpoint, Ipv4PeerEndpointOverrides,
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind, SwarmLocatorPayloadView,
    SwarmLocatorProductConstructorParamsOverrides, SwarmLocatorTargetView,
    SwarmLocatorViewOverrides, build_bit_torrent_v1_locator_view, build_candidate_peer_product,
    build_candidate_peer_view, build_ipv4_peer_endpoint, build_merkle_stream_locator_view,
    build_swarm_locator_product, build_swarm_locator_view,
};

use crate::declaration::{
    DiscoveryDeclarationOverrides, DiscoveryEffectPosture, DiscoveryIdentifier, DiscoveryInputSlot,
    DiscoveryInvocationEnvelope, DiscoveryInvocationPayloadOverrides, DiscoveryLocatorQueryForm,
    DiscoveryLocatorQueryOverrides, DiscoveryMemberCandidateBatchOverrides,
    DiscoveryMemberOutputForm, DiscoveryStagePlanParamsOverrides, build_discovery_declaration,
    build_discovery_invocation_payload, build_discovery_locator_query,
    build_discovery_member_candidate_batch, build_discovery_stage_plan_params,
};
use crate::error::{
    DiscoveryDisposition, DiscoveryError, DiscoveryMemberSourceErrorParams,
    DiscoveryReceiptSlotFormMismatch, DiscoveryRefusalDetail, DiscoveryRefusalDetailErrorParams,
    SampleOpaqueDiscoveryMemberError,
};

use super::test::{
    ConfiguredPortBehavior, RecordedMemberPort, RecordedMemberPortConstructorParams,
    poll_discovery_future_to_ready,
};
use super::{DiscoveryPortParamsOverrides, IDiscoveryPort, build_discovery_port_params};

/// Covers: SW-02
/// Contract: IDiscoveryPort::invoke decodes multi-homed SwarmLocatorProduct receipts sharing a target MerkleRoot into source-tagged DiscoveryMemberCandidateBatch outputs and fails closed on unselected sources, unaccepted input query forms, or divergent multi-homed MerkleRoot commitments.
/// Arrange: a Tracker Box<dyn IDiscoveryPort> emitting raw wire endpoint 198.51.100.7:51413 under ObservedUnfiltered for BitTorrentV1 RootOnly CtMerkle512_4kV1 FieldFrame queries, paired with a consistent two-locator [0x6C; 64] query, a Dht-only stage plan, an unaccepted Blake3Bao1k query, and a two-locator query diverging to [0x7D; 64].
/// Act: invoke the Tracker port across all four Fresh payloads and decode the delivered CandidatePeerProduct receipt from the returned batch.
/// Assert: consistent multi-homed query returns Tracker-attributed batch whose decoded candidate carries DiscoverySourceId::Tracker, [0x6C; 64], and 198.51.100.7:51413, while the three counter-cases return exact UnselectedIdentifier, ReceiptFormRefusal, and QueryObjectRootMismatch DiscoveryError values.
#[test]
fn discovery_port_delivers_source_tagged_candidate_batches_and_refuses_pre_decode_or_root_divergent_queries()
 {
    // Arrange
    let shared_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: None,
        bytes: Some([0x6C_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let divergent_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: None,
        bytes: Some([0x7D_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let accepted_query_form = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let unaccepted_query_form = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::MerkleStreamNative,
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let primary_locator =
        build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
            form: None,
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                target: Some(SwarmLocatorTargetView::RootOnly {
                    object_root: shared_root,
                }),
                addressing: Some(SwarmLocatorPayloadView::BitTorrentV1(
                    build_bit_torrent_v1_locator_view(Default::default()),
                )),
            })),
        });
    let matching_secondary_locator =
        build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
            form: Some(SwarmLocatorForm::MerkleStreamRootOnly {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::EvmAbi,
            }),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                target: Some(SwarmLocatorTargetView::RootOnly {
                    object_root: shared_root,
                }),
                addressing: Some(SwarmLocatorPayloadView::MerkleStreamNative(
                    build_merkle_stream_locator_view(Default::default()),
                )),
            })),
        });
    let divergent_secondary_locator =
        build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
            form: Some(SwarmLocatorForm::MerkleStreamRootOnly {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::EvmAbi,
            }),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                target: Some(SwarmLocatorTargetView::RootOnly {
                    object_root: divergent_root,
                }),
                addressing: Some(SwarmLocatorPayloadView::MerkleStreamNative(
                    build_merkle_stream_locator_view(Default::default()),
                )),
            })),
        });
    let tracker_port: Box<dyn IDiscoveryPort> = Box::new(RecordedMemberPort::new(
        RecordedMemberPortConstructorParams {
            declaration: build_discovery_declaration(DiscoveryDeclarationOverrides {
                identifier: Some(DiscoveryIdentifier::Tracker),
                emission_policy: Some(CandidatePeerPolicy::ObservedUnfiltered),
                supported_output_codecs: Some(BTreeSet::from([SwarmCodecKind::FieldFrame])),
                ..DiscoveryDeclarationOverrides::default()
            }),
            behavior: ConfiguredPortBehavior::DeliverEndpoints(vec![CandidatePeerEndpoint::Ipv4(
                build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                    octets: Some([198, 51, 100, 7]),
                    port: Some(51_413),
                }),
            )]),
        },
    ));
    let selected_params = build_discovery_port_params(DiscoveryPortParamsOverrides::default());
    let unselected_params = build_discovery_port_params(DiscoveryPortParamsOverrides {
        plan_params: Some(build_discovery_stage_plan_params(
            DiscoveryStagePlanParamsOverrides {
                configured_sources: Some(BTreeSet::from([DiscoveryIdentifier::Dht])),
                ..DiscoveryStagePlanParamsOverrides::default()
            },
        )),
    });
    let valid_multihomed_payload =
        build_discovery_invocation_payload(DiscoveryInvocationPayloadOverrides {
            envelope: Some(DiscoveryInvocationEnvelope::Fresh(
                build_discovery_locator_query(DiscoveryLocatorQueryOverrides {
                    query_form: None,
                    locators: Some(vec![primary_locator.clone(), matching_secondary_locator]),
                }),
            )),
            ..DiscoveryInvocationPayloadOverrides::default()
        });
    let unaccepted_form_payload =
        build_discovery_invocation_payload(DiscoveryInvocationPayloadOverrides {
            envelope: Some(DiscoveryInvocationEnvelope::Fresh(
                build_discovery_locator_query(DiscoveryLocatorQueryOverrides {
                    query_form: Some(unaccepted_query_form),
                    locators: None,
                }),
            )),
            ..DiscoveryInvocationPayloadOverrides::default()
        });
    let divergent_root_payload =
        build_discovery_invocation_payload(DiscoveryInvocationPayloadOverrides {
            envelope: Some(DiscoveryInvocationEnvelope::Fresh(
                build_discovery_locator_query(DiscoveryLocatorQueryOverrides {
                    query_form: Some(accepted_query_form),
                    locators: Some(vec![primary_locator, divergent_secondary_locator]),
                }),
            )),
            ..DiscoveryInvocationPayloadOverrides::default()
        });

    // Act
    let valid_outcome = poll_discovery_future_to_ready(
        tracker_port.invoke(selected_params.clone(), valid_multihomed_payload.clone()),
    );
    let unselected_outcome = poll_discovery_future_to_ready(
        tracker_port.invoke(unselected_params, valid_multihomed_payload),
    );
    let unaccepted_form_outcome = poll_discovery_future_to_ready(
        tracker_port.invoke(selected_params.clone(), unaccepted_form_payload),
    );
    let divergent_root_outcome = poll_discovery_future_to_ready(
        tracker_port.invoke(selected_params, divergent_root_payload),
    );

    // Assert
    let expected_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: None,
        bytes: Some([0x6C_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let expected_divergent_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: None,
        bytes: Some([0x7D_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let tracker_candidate_form = CandidatePeerForm::ObservedUnfiltered {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let expected_tracker_batch =
        build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
            output_form: Some(DiscoveryMemberOutputForm::ObservedUnfiltered {
                source: DiscoveryIdentifier::Tracker,
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            }),
            candidates: Some(vec![build_candidate_peer_product(
                CandidatePeerProductConstructorParamsOverrides {
                    form: Some(tracker_candidate_form),
                    view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                        source_id: Some(DiscoverySourceId::Tracker),
                        object_root: Some(expected_root),
                        endpoint: Some(CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
                            Ipv4PeerEndpointOverrides {
                                octets: Some([198, 51, 100, 7]),
                                port: Some(51_413),
                            },
                        ))),
                    })),
                },
            )]),
        });
    assert_eq!(valid_outcome, Some(Ok(expected_tracker_batch)));
    if let Some(Ok(delivered_batch)) = &valid_outcome {
        assert_eq!(delivered_batch.source(), DiscoveryIdentifier::Tracker);
        assert_eq!(delivered_batch.candidates().len(), 1);
        let decoded_candidate =
            delivered_batch.candidates()[0].decode_receipt(DecodeCandidatePeerParams {
                accepted_form: tracker_candidate_form,
            });
        assert!(decoded_candidate.is_ok());
        if let Ok(decoded) = decoded_candidate {
            assert_eq!(decoded.view.source_id, DiscoverySourceId::Tracker);
            assert_eq!(decoded.view.object_root, expected_root);
            assert_eq!(
                decoded.view.endpoint,
                CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
                    octets: [198, 51, 100, 7],
                    port: 51_413,
                })
            );
        }
    }
    assert_eq!(
        unselected_outcome,
        Some(Err(DiscoveryError::from_refusal_detail(
            DiscoveryRefusalDetailErrorParams {
                disposition: DiscoveryDisposition::ValueRefusal,
                member: Some(DiscoveryIdentifier::Tracker),
                detail: DiscoveryRefusalDetail::UnselectedIdentifier {
                    identifier: DiscoveryIdentifier::Tracker,
                },
            },
        )))
    );
    assert_eq!(
        unaccepted_form_outcome,
        Some(Err(DiscoveryError::from_refusal_detail(
            DiscoveryRefusalDetailErrorParams {
                disposition: DiscoveryDisposition::ValueRefusal,
                member: Some(DiscoveryIdentifier::Tracker),
                detail: DiscoveryRefusalDetail::ReceiptFormRefusal {
                    mismatch: DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
                        slot: DiscoveryInputSlot::LocatorQuery,
                        received_form: unaccepted_query_form,
                    },
                },
            },
        )))
    );
    assert_eq!(
        divergent_root_outcome,
        Some(Err(DiscoveryError::from_refusal_detail(
            DiscoveryRefusalDetailErrorParams {
                disposition: DiscoveryDisposition::ValueRefusal,
                member: Some(DiscoveryIdentifier::Tracker),
                detail: DiscoveryRefusalDetail::QueryObjectRootMismatch {
                    expected_root,
                    actual_root: expected_divergent_root,
                },
            },
        )))
    );
} // discovery_port_delivers_source_tagged_candidate_batches_and_refuses_pre_decode_or_root_divergent_queries

/// Covers: SW-02
/// Contract: IDiscoveryPort::invoke refuses DiscoveryInvocationEnvelope::ResumeByKey with ValueRefusal and UnsupportedResumeEnvelope preserving StageIdempotencyKey, and surfaces OpaqueDiscoveryMemberSource failures across PreEffectFailure and ValueRefusal intact for whole outer equality and typed reference downcasting.
/// Arrange: a ResumeByKey payload with correlation_id [0x91; 32] and digest [0xA2; 64], plus Dht (PreEffectFailure, sequence 42) and SeederMap (ValueRefusal, sequence 99) failing IDiscoveryPort instances.
/// Act: invoke &dyn IDiscoveryPort with ResumeByKey, invoke both Arc<dyn IDiscoveryPort> instances with Fresh payloads, and downcast each returned DiscoveryError.
/// Assert: ResumeByKey matches the whole expected UnsupportedResumeEnvelope DiscoveryError with None member downcast; Dht and SeederMap outcomes match whole expected outer DiscoveryError values and downcast by reference to SampleOpaqueDiscoveryMemberError (Dht, 42) and (SeederMap, 99) while returning None for DiscoveryIdentifier::Local.
#[test]
fn discovery_port_propagates_unsupported_resume_envelope_and_opaque_member_sources_intact() {
    // Arrange
    let resume_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x91_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0xA2_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let resume_payload = build_discovery_invocation_payload(DiscoveryInvocationPayloadOverrides {
        idempotency_key: Some(resume_key),
        envelope: Some(DiscoveryInvocationEnvelope::ResumeByKey),
    });
    let fresh_payload =
        build_discovery_invocation_payload(DiscoveryInvocationPayloadOverrides::default());
    let params = build_discovery_port_params(DiscoveryPortParamsOverrides::default());

    let dht_owner = RecordedMemberPort::new(RecordedMemberPortConstructorParams {
        declaration: build_discovery_declaration(DiscoveryDeclarationOverrides::default()),
        behavior: ConfiguredPortBehavior::FailWithMemberError {
            disposition: DiscoveryDisposition::PreEffectFailure,
            sequence: 42,
        },
    });
    let borrowed_dht_port: &dyn IDiscoveryPort = &dht_owner;
    let shared_dht_port: Arc<dyn IDiscoveryPort> = Arc::new(RecordedMemberPort::new(
        RecordedMemberPortConstructorParams {
            declaration: build_discovery_declaration(DiscoveryDeclarationOverrides::default()),
            behavior: ConfiguredPortBehavior::FailWithMemberError {
                disposition: DiscoveryDisposition::PreEffectFailure,
                sequence: 42,
            },
        },
    ));
    let shared_seeder_port: Arc<dyn IDiscoveryPort> = Arc::new(RecordedMemberPort::new(
        RecordedMemberPortConstructorParams {
            declaration: build_discovery_declaration(DiscoveryDeclarationOverrides {
                identifier: Some(DiscoveryIdentifier::SeederMap),
                ..DiscoveryDeclarationOverrides::default()
            }),
            behavior: ConfiguredPortBehavior::FailWithMemberError {
                disposition: DiscoveryDisposition::ValueRefusal,
                sequence: 99,
            },
        },
    ));

    // Act
    let resume_outcome =
        poll_discovery_future_to_ready(borrowed_dht_port.invoke(params.clone(), resume_payload));
    let dht_failure_outcome = poll_discovery_future_to_ready(
        shared_dht_port.invoke(params.clone(), fresh_payload.clone()),
    );
    let seeder_failure_outcome =
        poll_discovery_future_to_ready(shared_seeder_port.invoke(params, fresh_payload));

    // Assert
    let expected_resume_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            correlation_id: Some([0x91_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0xA2_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            ..StageIdempotencyKeyConstructorParamsOverrides::default()
        });
    let expected_resume_err =
        DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
            disposition: DiscoveryDisposition::ValueRefusal,
            member: Some(DiscoveryIdentifier::Dht),
            detail: DiscoveryRefusalDetail::UnsupportedResumeEnvelope {
                idempotency_key: expected_resume_key,
                effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
            },
        });
    assert_eq!(resume_outcome, Some(Err(expected_resume_err)));
    if let Some(Err(actual_resume_err)) = &resume_outcome {
        assert_eq!(
            actual_resume_err.downcast_member_source::<SampleOpaqueDiscoveryMemberError>(),
            None
        );
    }

    let expected_dht_member_err = SampleOpaqueDiscoveryMemberError {
        member: DiscoveryIdentifier::Dht,
        sequence: 42,
    };
    let expected_dht_outer_err =
        DiscoveryError::from_member_source(DiscoveryMemberSourceErrorParams {
            disposition: DiscoveryDisposition::PreEffectFailure,
            member: DiscoveryIdentifier::Dht,
            source: Box::new(expected_dht_member_err),
        });
    assert_eq!(dht_failure_outcome, Some(Err(expected_dht_outer_err)));
    if let Some(Err(actual_dht_err)) = &dht_failure_outcome {
        assert_eq!(
            actual_dht_err.downcast_member_source::<SampleOpaqueDiscoveryMemberError>(),
            Some(&expected_dht_member_err)
        );
        assert_eq!(
            actual_dht_err.downcast_source_member_error::<SampleOpaqueDiscoveryMemberError>(
                DiscoveryIdentifier::Dht
            ),
            Some(&expected_dht_member_err)
        );
        assert_eq!(
            actual_dht_err.downcast_source_member_error::<SampleOpaqueDiscoveryMemberError>(
                DiscoveryIdentifier::Local
            ),
            None
        );
    }

    let expected_seeder_member_err = SampleOpaqueDiscoveryMemberError {
        member: DiscoveryIdentifier::SeederMap,
        sequence: 99,
    };
    let expected_seeder_outer_err =
        DiscoveryError::from_member_source(DiscoveryMemberSourceErrorParams {
            disposition: DiscoveryDisposition::ValueRefusal,
            member: DiscoveryIdentifier::SeederMap,
            source: Box::new(expected_seeder_member_err),
        });
    assert_eq!(seeder_failure_outcome, Some(Err(expected_seeder_outer_err)));
    if let Some(Err(actual_seeder_err)) = &seeder_failure_outcome {
        assert_eq!(
            actual_seeder_err.downcast_member_source::<SampleOpaqueDiscoveryMemberError>(),
            Some(&expected_seeder_member_err)
        );
        assert_eq!(
            actual_seeder_err.downcast_source_member_error::<SampleOpaqueDiscoveryMemberError>(
                DiscoveryIdentifier::SeederMap
            ),
            Some(&expected_seeder_member_err)
        );
        assert_eq!(
            actual_seeder_err.downcast_source_member_error::<SampleOpaqueDiscoveryMemberError>(
                DiscoveryIdentifier::Local
            ),
            None
        );
    }
} // discovery_port_propagates_unsupported_resume_envelope_and_opaque_member_sources_intact
