//! Unit tests for closed `port_substitute` identifiers, boundary text and wire-code admissions, and canonical `Ord` ordering (`SW-01`, `EC-02`).

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, InputFingerprintConstructorParamsOverrides,
    build_fencing_token, build_input_fingerprint,
};
use boundary_wrappers::secret_wrapper::{KeyedDigestOverrides, build_keyed_digest};
use protocol_products::piece_geometry::{PieceIndexConstructorParamsOverrides, build_piece_index};

use crate::declaration::{TransportFormSampleParamsOverrides, build_transport_form_sample_params};
use crate::error::{
    CompareInputFingerprintsParamsOverrides, TransportAlreadyClaimedDisposition,
    TransportInterruptionReason, TransportLiveLeaseDisposition,
    TransportPieceVerificationFailureReason, build_distinct_input_fingerprints,
};

use super::{
    InspectSimulatedSwarmParamsOverrides, InspectSimulatedSwarmPayloadOverrides,
    InspectSubstituteTargetParamsOverrides, RunTransportPortContractParamsOverrides,
    RunTransportPortContractSuccessReturnOverrides, SetSubstituteServiceStateParamsOverrides,
    SimulatedSwarmCatalogSnapshotOverrides, SimulatedSwarmObjectKeyOverrides,
    TransportAlreadyClaimedFaultConfigOverrides, TransportDisconnectRuleOverrides,
    TransportKeyPayloadMismatchFaultConfigOverrides, TransportLiveLeaseFaultConfigOverrides,
    TransportPieceCorruptionRuleOverrides, TransportPortContractPhase,
    TransportPortContractViolation, TransportSimulatedSwarmConstructorParamsOverrides,
    TransportSimulatedWireFraming, TransportSubstituteDomain, TransportSubstituteFaultPersistence,
    build_inspect_simulated_swarm_params, build_inspect_simulated_swarm_payload,
    build_inspect_substitute_target_params, build_run_transport_port_contract_params,
    build_run_transport_port_contract_success_return, build_set_substitute_service_state_params,
    build_simulated_swarm_catalog_snapshot, build_simulated_swarm_object_key,
    build_transport_already_claimed_fault_config, build_transport_disconnect_rule,
    build_transport_key_payload_mismatch_fault_config, build_transport_live_lease_fault_config,
    build_transport_piece_corruption_rule, build_transport_simulated_swarm_constructor_params,
};

/// Covers: SW-01@v2, EC-02@v2, BRANCH-SUBSTITUTE-IDENTIFIER-METADATA-AND-ORDER
/// Contract: all four closed substitute identifiers expose strictly ascending ALL arrays, distinct lowercase snake-case spellings, and distinct nonzero wire codes (reserving 0_u8), and derived Ord orders closed identifiers and all parameter/rule/key/snapshot structs deterministically.
/// Arrange: ALL arrays for TransportSubstituteDomain, TransportSimulatedWireFraming, TransportSubstituteFaultPersistence, and TransportPortContractPhase, plus distinct pairs of all fourteen Ord-bearing rule, key, parameter, snapshot, and summary structs.
/// Act: inspect spellings and wire codes, collect reversed ALL slices into BTreeSet, and compare all fourteen Ord-bearing record types.
/// Assert: every ALL slice is strictly ascending in Ord and wire_code with zero 0_u8 aliases, reversed BTreeSet insertion reproduces ALL, and every Ord-bearing record orders deterministically by declared field order.
#[test]
fn closed_identifiers_and_ord_records_project_canonical_metadata_and_strict_ordering() {
    // Arrange
    let corr_low = build_transport_piece_corruption_rule(TransportPieceCorruptionRuleOverrides {
        wire_framing: Some(TransportSimulatedWireFraming::LegacySha1PieceHashPassed),
        failure_reason: Some(TransportPieceVerificationFailureReason::StreamingMerklePathMismatch),
        target_piece_index: Some(None),
        persistence: Some(TransportSubstituteFaultPersistence::OneShot),
    });
    let corr_high = build_transport_piece_corruption_rule(TransportPieceCorruptionRuleOverrides {
        wire_framing: Some(TransportSimulatedWireFraming::NativeStreamingFrameReceived),
        failure_reason: Some(TransportPieceVerificationFailureReason::PieceSpanCoverageMismatch),
        target_piece_index: Some(Some(build_piece_index(
            PieceIndexConstructorParamsOverrides { index: Some(2) },
        ))),
        persistence: Some(TransportSubstituteFaultPersistence::Permanent),
    });
    let disc_low = build_transport_disconnect_rule(TransportDisconnectRuleOverrides {
        reason: Some(TransportInterruptionReason::PeerDisconnected),
        verified_pieces_before_interruption: Some(0),
        persistence: Some(TransportSubstituteFaultPersistence::OneShot),
    });
    let disc_high = build_transport_disconnect_rule(TransportDisconnectRuleOverrides {
        reason: Some(TransportInterruptionReason::NoReachableCandidatePeers),
        verified_pieces_before_interruption: Some(3),
        persistence: Some(TransportSubstituteFaultPersistence::Permanent),
    });
    let lease_low =
        build_transport_live_lease_fault_config(TransportLiveLeaseFaultConfigOverrides::default());
    let lease_high =
        build_transport_live_lease_fault_config(TransportLiveLeaseFaultConfigOverrides {
            disposition: Some(TransportLiveLeaseDisposition::AmbiguousInFlightFailure),
            active_fencing_token: Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides { sequence: Some(9) },
            )),
            persistence: Some(TransportSubstituteFaultPersistence::Permanent),
        });
    let fp_low = build_transport_key_payload_mismatch_fault_config(
        TransportKeyPayloadMismatchFaultConfigOverrides::default(),
    );
    let fp_high = build_transport_key_payload_mismatch_fault_config(
        TransportKeyPayloadMismatchFaultConfigOverrides {
            fingerprints: Some(build_distinct_input_fingerprints(
                CompareInputFingerprintsParamsOverrides {
                    expected_fingerprint: Some(build_input_fingerprint(
                        InputFingerprintConstructorParamsOverrides {
                            digest: Some(build_keyed_digest(KeyedDigestOverrides {
                                bytes: Some([0xFE_u8; 64]),
                            })),
                        },
                    )),
                    ..Default::default()
                },
            )),
            persistence: Some(TransportSubstituteFaultPersistence::Permanent),
        },
    );
    let claimed_low = build_transport_already_claimed_fault_config(
        TransportAlreadyClaimedFaultConfigOverrides::default(),
    );
    let claimed_high =
        build_transport_already_claimed_fault_config(TransportAlreadyClaimedFaultConfigOverrides {
            disposition: Some(TransportAlreadyClaimedDisposition::SettledPostEffectFailure),
            persistence: Some(TransportSubstituteFaultPersistence::Permanent),
        });
    let key_low = build_simulated_swarm_object_key(SimulatedSwarmObjectKeyOverrides {
        total_byte_length: Some(0),
        piece_count: Some(0),
        ..Default::default()
    });
    let key_high = build_simulated_swarm_object_key(SimulatedSwarmObjectKeyOverrides {
        total_byte_length: Some(32_768),
        piece_count: Some(2),
        ..Default::default()
    });
    let snap_low =
        build_simulated_swarm_catalog_snapshot(SimulatedSwarmCatalogSnapshotOverrides::default());
    let snap_high =
        build_simulated_swarm_catalog_snapshot(SimulatedSwarmCatalogSnapshotOverrides {
            staged_object_keys: Some(BTreeSet::from([key_high])),
            total_registered_locator_count: Some(2),
        });
    let params_low =
        build_run_transport_port_contract_params(RunTransportPortContractParamsOverrides {
            sample_params: Some(build_transport_form_sample_params(
                TransportFormSampleParamsOverrides {
                    samples_per_form: Some(1),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let params_high =
        build_run_transport_port_contract_params(RunTransportPortContractParamsOverrides {
            sample_params: Some(build_transport_form_sample_params(
                TransportFormSampleParamsOverrides {
                    samples_per_form: Some(4),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let summary_low = build_run_transport_port_contract_success_return(
        RunTransportPortContractSuccessReturnOverrides {
            verified_translation_determinism_count: Some(1),
            ..Default::default()
        },
    );
    let summary_high = build_run_transport_port_contract_success_return(
        RunTransportPortContractSuccessReturnOverrides {
            verified_translation_determinism_count: Some(5),
            ..Default::default()
        },
    );

    // Act
    let ordered_domains: Vec<TransportSubstituteDomain> = TransportSubstituteDomain::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_framings: Vec<TransportSimulatedWireFraming> = TransportSimulatedWireFraming::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_persistences: Vec<TransportSubstituteFaultPersistence> =
        TransportSubstituteFaultPersistence::ALL
            .into_iter()
            .rev()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
    let ordered_phases: Vec<TransportPortContractPhase> = TransportPortContractPhase::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(ordered_domains, TransportSubstituteDomain::ALL);
    assert_eq!(ordered_framings, TransportSimulatedWireFraming::ALL);
    assert_eq!(
        ordered_persistences,
        TransportSubstituteFaultPersistence::ALL
    );
    assert_eq!(ordered_phases, TransportPortContractPhase::ALL);
    assert_eq!(
        TransportSubstituteDomain::ALL.map(TransportSubstituteDomain::name),
        [
            "domain",
            "wire_framing",
            "fault_persistence",
            "port_contract_phase",
        ]
    );
    assert_eq!(
        TransportSubstituteDomain::ALL.map(TransportSubstituteDomain::wire_code),
        [1_u8, 2_u8, 3_u8, 4_u8]
    );
    assert_eq!(
        TransportSimulatedWireFraming::ALL.map(TransportSimulatedWireFraming::name),
        [
            "legacy_sha1_piece_hash_passed",
            "native_streaming_frame_received",
        ]
    );
    assert_eq!(
        TransportSimulatedWireFraming::ALL.map(TransportSimulatedWireFraming::wire_code),
        [1_u8, 2_u8]
    );
    assert_eq!(
        TransportSubstituteFaultPersistence::ALL.map(TransportSubstituteFaultPersistence::name),
        ["one_shot", "permanent"]
    );
    assert_eq!(
        TransportSubstituteFaultPersistence::ALL
            .map(TransportSubstituteFaultPersistence::wire_code),
        [1_u8, 2_u8]
    );
    assert_eq!(
        TransportPortContractPhase::ALL.map(TransportPortContractPhase::name),
        [
            "precondition_and_scope_check",
            "producer_and_consumer_contracts",
            "root_translation_and_object_isolation",
            "multi_homed_shared_object_transfer",
            "incremental_staging_and_window_acquisition",
            "holder_scope_and_direct_port_gate",
            "corrupted_piece_merkle_refusal",
            "interruption_and_missing_window_resume",
        ]
    );
    assert_eq!(
        TransportPortContractPhase::ALL.map(TransportPortContractPhase::wire_code),
        [1_u8, 2_u8, 3_u8, 4_u8, 5_u8, 6_u8, 7_u8, 8_u8]
    );
    assert!(corr_low < corr_high);
    assert!(disc_low < disc_high);
    assert!(lease_low < lease_high);
    assert!(fp_low < fp_high);
    assert!(claimed_low < claimed_high);
    assert!(key_low < key_high);
    assert!(snap_low < snap_high);
    assert!(params_low < params_high);
    assert!(summary_low < summary_high);
    assert_eq!(
        build_transport_simulated_swarm_constructor_params(
            TransportSimulatedSwarmConstructorParamsOverrides,
        )
        .cmp(&build_transport_simulated_swarm_constructor_params(
            TransportSimulatedSwarmConstructorParamsOverrides,
        )),
        std::cmp::Ordering::Equal
    );
    assert_eq!(
        build_inspect_simulated_swarm_params(InspectSimulatedSwarmParamsOverrides).cmp(
            &build_inspect_simulated_swarm_params(InspectSimulatedSwarmParamsOverrides)
        ),
        std::cmp::Ordering::Equal
    );
    assert_eq!(
        build_inspect_simulated_swarm_payload(InspectSimulatedSwarmPayloadOverrides).cmp(
            &build_inspect_simulated_swarm_payload(InspectSimulatedSwarmPayloadOverrides)
        ),
        std::cmp::Ordering::Equal
    );
    assert_eq!(
        build_set_substitute_service_state_params(SetSubstituteServiceStateParamsOverrides).cmp(
            &build_set_substitute_service_state_params(SetSubstituteServiceStateParamsOverrides),
        ),
        std::cmp::Ordering::Equal
    );
    assert_eq!(
        build_inspect_substitute_target_params(InspectSubstituteTargetParamsOverrides).cmp(
            &build_inspect_substitute_target_params(InspectSubstituteTargetParamsOverrides),
        ),
        std::cmp::Ordering::Equal
    );
} // closed_identifiers_and_ord_records_project_canonical_metadata_and_strict_ordering

/// Covers: SW-01@v2, BRANCH-SUBSTITUTE-IDENTIFIER-ADMIT-KNOWN, BRANCH-SUBSTITUTE-IDENTIFIER-REFUSE-UNKNOWN
/// Contract: try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> admit every variant in ALL across all four closed substitute identifiers and fail closed with UnknownIdentifierName or UnknownWireCode on unrecognized spellings, 0_u8, and out-of-range wire codes.
/// Arrange: every variant in TransportSubstituteDomain::ALL, TransportSimulatedWireFraming::ALL, TransportSubstituteFaultPersistence::ALL, and TransportPortContractPhase::ALL, plus invalid names and wire codes (0_u8 and 99_u8).
/// Act: admit every known variant by spelling and wire code via both inherent methods and TryFrom, and attempt boundary admission on unknown names and wire codes.
/// Assert: every known variant round-trips to itself, and every unknown name or wire code returns whole-equal Err(TransportPortContractViolation).
#[test]
fn closed_identifier_boundary_admissions_accept_known_and_refuse_unknown_inputs() {
    // Arrange
    let bad_name = "Uppercase_Or_Unknown";

    // Act
    let domain_round_trips: Vec<_> = TransportSubstituteDomain::ALL
        .into_iter()
        .map(|variant| {
            (
                variant,
                TransportSubstituteDomain::try_from_name(variant.name()),
                TransportSubstituteDomain::try_from(variant.name()),
                TransportSubstituteDomain::try_from_wire_code(variant.wire_code()),
                TransportSubstituteDomain::try_from(variant.wire_code()),
            )
        })
        .collect();
    let framing_round_trips: Vec<_> = TransportSimulatedWireFraming::ALL
        .into_iter()
        .map(|variant| {
            (
                variant,
                TransportSimulatedWireFraming::try_from_name(variant.name()),
                TransportSimulatedWireFraming::try_from(variant.name()),
                TransportSimulatedWireFraming::try_from_wire_code(variant.wire_code()),
                TransportSimulatedWireFraming::try_from(variant.wire_code()),
            )
        })
        .collect();
    let persistence_round_trips: Vec<_> = TransportSubstituteFaultPersistence::ALL
        .into_iter()
        .map(|variant| {
            (
                variant,
                TransportSubstituteFaultPersistence::try_from_name(variant.name()),
                TransportSubstituteFaultPersistence::try_from(variant.name()),
                TransportSubstituteFaultPersistence::try_from_wire_code(variant.wire_code()),
                TransportSubstituteFaultPersistence::try_from(variant.wire_code()),
            )
        })
        .collect();
    let phase_round_trips: Vec<_> = TransportPortContractPhase::ALL
        .into_iter()
        .map(|variant| {
            (
                variant,
                TransportPortContractPhase::try_from_name(variant.name()),
                TransportPortContractPhase::try_from(variant.name()),
                TransportPortContractPhase::try_from_wire_code(variant.wire_code()),
                TransportPortContractPhase::try_from(variant.wire_code()),
            )
        })
        .collect();
    let bad_domain_name = TransportSubstituteDomain::try_from_name(bad_name);
    let zero_domain_code = TransportSubstituteDomain::try_from_wire_code(0_u8);
    let bad_framing_name = TransportSimulatedWireFraming::try_from_name(bad_name);
    let oob_framing_code = TransportSimulatedWireFraming::try_from_wire_code(99_u8);
    let bad_persistence_name = TransportSubstituteFaultPersistence::try_from_name(bad_name);
    let zero_persistence_code = TransportSubstituteFaultPersistence::try_from_wire_code(0_u8);
    let bad_phase_name = TransportPortContractPhase::try_from_name(bad_name);
    let oob_phase_code = TransportPortContractPhase::try_from_wire_code(9_u8);

    // Assert
    for (variant, by_name, try_name, by_code, try_code) in domain_round_trips {
        assert_eq!(by_name, Ok(variant));
        assert_eq!(try_name, Ok(variant));
        assert_eq!(by_code, Ok(variant));
        assert_eq!(try_code, Ok(variant));
    }
    for (variant, by_name, try_name, by_code, try_code) in framing_round_trips {
        assert_eq!(by_name, Ok(variant));
        assert_eq!(try_name, Ok(variant));
        assert_eq!(by_code, Ok(variant));
        assert_eq!(try_code, Ok(variant));
    }
    for (variant, by_name, try_name, by_code, try_code) in persistence_round_trips {
        assert_eq!(by_name, Ok(variant));
        assert_eq!(try_name, Ok(variant));
        assert_eq!(by_code, Ok(variant));
        assert_eq!(try_code, Ok(variant));
    }
    for (variant, by_name, try_name, by_code, try_code) in phase_round_trips {
        assert_eq!(by_name, Ok(variant));
        assert_eq!(try_name, Ok(variant));
        assert_eq!(by_code, Ok(variant));
        assert_eq!(try_code, Ok(variant));
    }

    assert_eq!(
        bad_domain_name,
        Err(TransportPortContractViolation::UnknownIdentifierName {
            domain: TransportSubstituteDomain::Domain,
            unrecognized_name: String::from(bad_name),
        })
    );
    assert_eq!(
        zero_domain_code,
        Err(TransportPortContractViolation::UnknownWireCode {
            domain: TransportSubstituteDomain::Domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        bad_framing_name,
        Err(TransportPortContractViolation::UnknownIdentifierName {
            domain: TransportSubstituteDomain::WireFraming,
            unrecognized_name: String::from(bad_name),
        })
    );
    assert_eq!(
        oob_framing_code,
        Err(TransportPortContractViolation::UnknownWireCode {
            domain: TransportSubstituteDomain::WireFraming,
            wire_code: 99_u8,
        })
    );
    assert_eq!(
        bad_persistence_name,
        Err(TransportPortContractViolation::UnknownIdentifierName {
            domain: TransportSubstituteDomain::FaultPersistence,
            unrecognized_name: String::from(bad_name),
        })
    );
    assert_eq!(
        zero_persistence_code,
        Err(TransportPortContractViolation::UnknownWireCode {
            domain: TransportSubstituteDomain::FaultPersistence,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        bad_phase_name,
        Err(TransportPortContractViolation::UnknownIdentifierName {
            domain: TransportSubstituteDomain::PortContractPhase,
            unrecognized_name: String::from(bad_name),
        })
    );
    assert_eq!(
        oob_phase_code,
        Err(TransportPortContractViolation::UnknownWireCode {
            domain: TransportSubstituteDomain::PortContractPhase,
            wire_code: 9_u8,
        })
    );
} // closed_identifier_boundary_admissions_accept_known_and_refuse_unknown_inputs
