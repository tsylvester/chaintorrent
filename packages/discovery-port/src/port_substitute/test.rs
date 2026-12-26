//! Unit tests for closed identifier ordering, spellings, `Display`, wire codes, outer-edge fault dispositions, and state/malicious projections in [`super`] (`SW-02`).

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, DiscoverySourceId, Ipv4PeerEndpointOverrides, SwarmCodecKind,
    build_ipv4_peer_endpoint,
};

use crate::declaration::{DiscoveryIdentifier, DiscoveryMemberOutputForm};
use crate::error::DiscoveryDisposition;

use super::{
    DiscoveryBoundedEndpointBatchOverrides, DiscoveryMaliciousBehavior,
    DiscoveryMaliciousBehaviorKind, DiscoveryOuterEdgeFault, DiscoveryPortContractCheck,
    DiscoveryPortContractScenario, DiscoveryPortSubstituteDomain, DiscoveryPortSubstituteError,
    DiscoverySubstituteScriptedStep, DiscoverySubstituteServiceMode,
    DiscoverySubstituteServiceState, build_discovery_bounded_endpoint_batch,
};

struct ClosedIdentifierRow<T> {
    variant: T,
    expected_name: &'static str,
    expected_wire: u8,
    actual_name: &'static str,
    actual_display: String,
    actual_wire: u8,
    from_name: Result<T, DiscoveryPortSubstituteError>,
    try_from_name: Result<T, DiscoveryPortSubstituteError>,
    from_wire: Result<T, DiscoveryPortSubstituteError>,
    try_from_wire: Result<T, DiscoveryPortSubstituteError>,
}

struct ClosedIdentifierAudit<T> {
    all: Vec<T>,
    expected_len: usize,
    domain: DiscoveryPortSubstituteDomain,
    btreeset_order: Vec<T>,
    rows: Vec<ClosedIdentifierRow<T>>,
    bad_name: Result<T, DiscoveryPortSubstituteError>,
    bad_name_try: Result<T, DiscoveryPortSubstituteError>,
    zero_wire: Result<T, DiscoveryPortSubstituteError>,
    out_of_range: u8,
    high_wire: Result<T, DiscoveryPortSubstituteError>,
    high_wire_try: Result<T, DiscoveryPortSubstituteError>,
}

fn collect_closed_identifier_audit<T>(
    all: &[T],
    domain: DiscoveryPortSubstituteDomain,
    expected_names: &[&'static str],
    name_fn: fn(T) -> &'static str,
    wire_fn: fn(T) -> u8,
    from_name: fn(&str) -> Result<T, DiscoveryPortSubstituteError>,
    from_wire: fn(u8) -> Result<T, DiscoveryPortSubstituteError>,
) -> ClosedIdentifierAudit<T>
where
    T: Copy
        + Ord
        + std::fmt::Display
        + TryFrom<&'static str, Error = DiscoveryPortSubstituteError>
        + TryFrom<u8, Error = DiscoveryPortSubstituteError>,
{
    let btreeset_order = all
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    let rows = all
        .iter()
        .zip(expected_names.iter())
        .enumerate()
        .map(|(idx, (&variant, &expected_name))| {
            let expected_wire =
                u8::try_from(idx.saturating_add(1)).expect("variant count fits in u8");
            ClosedIdentifierRow {
                variant,
                expected_name,
                expected_wire,
                actual_name: name_fn(variant),
                actual_display: variant.to_string(),
                actual_wire: wire_fn(variant),
                from_name: from_name(expected_name),
                try_from_name: T::try_from(expected_name),
                from_wire: from_wire(expected_wire),
                try_from_wire: T::try_from(expected_wire),
            }
        })
        .collect();
    let bad_spelling = "unrecognized_boundary_spelling";
    let out_of_range =
        u8::try_from(all.len().saturating_add(1)).expect("out-of-range wire fits in u8");
    ClosedIdentifierAudit {
        all: all.to_vec(),
        expected_len: expected_names.len(),
        domain,
        btreeset_order,
        rows,
        bad_name: from_name(bad_spelling),
        bad_name_try: T::try_from(bad_spelling),
        zero_wire: from_wire(0_u8),
        out_of_range,
        high_wire: from_wire(out_of_range),
        high_wire_try: T::try_from(out_of_range),
    }
}

fn assert_closed_identifier_audit<T: Copy + Ord + std::fmt::Debug>(
    audit: &ClosedIdentifierAudit<T>,
) {
    assert_eq!(audit.all.len(), audit.expected_len);
    assert_eq!(audit.btreeset_order, audit.all);
    for (idx, row) in audit.rows.iter().enumerate() {
        assert_eq!(row.actual_name, row.expected_name);
        assert_eq!(row.actual_display, row.expected_name);
        assert_eq!(row.actual_wire, row.expected_wire);
        assert_eq!(row.from_name, Ok(row.variant));
        assert_eq!(row.try_from_name, Ok(row.variant));
        assert_eq!(row.from_wire, Ok(row.variant));
        assert_eq!(row.try_from_wire, Ok(row.variant));
        if let Some(prev) = idx.checked_sub(1).and_then(|i| audit.rows.get(i)) {
            assert!(prev.variant < row.variant);
            assert!(prev.actual_wire < row.actual_wire);
        }
    }
    let bad_err = Err(DiscoveryPortSubstituteError::UnknownIdentifierName {
        domain: audit.domain,
        unrecognized_name: String::from("unrecognized_boundary_spelling"),
    });
    assert_eq!(audit.bad_name, bad_err);
    assert_eq!(audit.bad_name_try, bad_err);
    assert_eq!(
        audit.zero_wire,
        Err(DiscoveryPortSubstituteError::UnknownWireCode {
            domain: audit.domain,
            wire_code: 0_u8,
        })
    );
    let high_err = Err(DiscoveryPortSubstituteError::UnknownWireCode {
        domain: audit.domain,
        wire_code: audit.out_of_range,
    });
    assert_eq!(audit.high_wire, high_err);
    assert_eq!(audit.high_wire_try, high_err);
}

/// Covers: SW-02@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-DISPLAY, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: all five closed unit-variant identifier enums order strictly ascending in ALL and BTreeSet, emit canonical lowercase snake-case spellings in name() and Display, admit known names and 1..=N wire codes via try_from_name/TryFrom<&str> and try_from_wire_code/TryFrom<u8>, and refuse unknown names, 0_u8, and >N_u8 with typed DiscoveryPortSubstituteDomain errors.
/// Arrange: the five identifier ALL slices and canonical expected spelling tables.
/// Act: exercise ordering, BTreeSet reconstruction, name(), Display, wire_code(), try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> across valid and invalid inputs for all five domains.
/// Assert: every variant round-trips cleanly in strict ascending Ord and wire_code order, and unrecognized spellings, 0_u8, and N+1_u8 fail closed with exact DiscoveryPortSubstituteError variants.
#[test]
fn closed_identifier_enums_round_trip_order_spellings_and_wire_codes() {
    // Arrange
    let domain_names = [
        "domain",
        "outer_edge_fault",
        "service_mode",
        "malicious_kind",
        "port_contract_check",
    ];
    let fault_names = [
        "transport_unavailable",
        "request_deadline_elapsed",
        "remote_target_refusal",
        "remote_protocol_corruption",
    ];
    let mode_names = ["available", "outer_edge_fault", "malicious_behavior"];
    let malicious_names = [
        "malicious_wire_endpoints",
        "conflicting_object_root",
        "spoofed_source_attribution",
        "mismatched_batch_output_form",
        "oversized_candidate_batch",
        "malformed_candidate_encoding",
    ];
    let check_names = [
        "producer_conformance",
        "consumer_and_boundary_refusals",
        "empty_swarm_and_stateful_announcement",
        "outer_edge_fault_attribution",
        "non_authoritative_sibling_resilience",
    ];

    // Act
    let domain_audit = collect_closed_identifier_audit(
        &DiscoveryPortSubstituteDomain::ALL,
        DiscoveryPortSubstituteDomain::Domain,
        &domain_names,
        DiscoveryPortSubstituteDomain::name,
        DiscoveryPortSubstituteDomain::wire_code,
        DiscoveryPortSubstituteDomain::try_from_name,
        DiscoveryPortSubstituteDomain::try_from_wire_code,
    );
    let fault_audit = collect_closed_identifier_audit(
        &DiscoveryOuterEdgeFault::ALL,
        DiscoveryPortSubstituteDomain::OuterEdgeFault,
        &fault_names,
        DiscoveryOuterEdgeFault::name,
        DiscoveryOuterEdgeFault::wire_code,
        DiscoveryOuterEdgeFault::try_from_name,
        DiscoveryOuterEdgeFault::try_from_wire_code,
    );
    let mode_audit = collect_closed_identifier_audit(
        &DiscoverySubstituteServiceMode::ALL,
        DiscoveryPortSubstituteDomain::ServiceMode,
        &mode_names,
        DiscoverySubstituteServiceMode::name,
        DiscoverySubstituteServiceMode::wire_code,
        DiscoverySubstituteServiceMode::try_from_name,
        DiscoverySubstituteServiceMode::try_from_wire_code,
    );
    let malicious_audit = collect_closed_identifier_audit(
        &DiscoveryMaliciousBehaviorKind::ALL,
        DiscoveryPortSubstituteDomain::MaliciousKind,
        &malicious_names,
        DiscoveryMaliciousBehaviorKind::name,
        DiscoveryMaliciousBehaviorKind::wire_code,
        DiscoveryMaliciousBehaviorKind::try_from_name,
        DiscoveryMaliciousBehaviorKind::try_from_wire_code,
    );
    let check_audit = collect_closed_identifier_audit(
        &DiscoveryPortContractCheck::ALL,
        DiscoveryPortSubstituteDomain::PortContractCheck,
        &check_names,
        DiscoveryPortContractCheck::name,
        DiscoveryPortContractCheck::wire_code,
        DiscoveryPortContractCheck::try_from_name,
        DiscoveryPortContractCheck::try_from_wire_code,
    );

    // Assert
    assert_closed_identifier_audit(&domain_audit);
    assert_closed_identifier_audit(&fault_audit);
    assert_closed_identifier_audit(&mode_audit);
    assert_closed_identifier_audit(&malicious_audit);
    assert_closed_identifier_audit(&check_audit);
} // closed_identifier_enums_round_trip_order_spellings_and_wire_codes

/// Covers: SW-02@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: parameterized closed enums DiscoveryMaliciousBehavior, DiscoverySubstituteServiceState, DiscoverySubstituteScriptedStep, and DiscoveryPortContractScenario order strictly by declared variant order and then lexicographically by declared fields.
/// Arrange: ordered sequences covering every variant of each parameterized enum built from standard builders.
/// Act: insert each reversed sequence into a BTreeSet and collect back into a Vec.
/// Assert: each collected Vec reproduces the exact declared variant order and field lexicographical order.
#[test]
fn parameterized_closed_enums_order_by_variant_then_fields() {
    // Arrange
    let batch =
        build_discovery_bounded_endpoint_batch(DiscoveryBoundedEndpointBatchOverrides::default());
    let root = build_merkle_root(MerkleRootConstructorParamsOverrides::default());
    let ep = CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
        Ipv4PeerEndpointOverrides::default(),
    ));
    let behaviors = vec![
        DiscoveryMaliciousBehavior::MaliciousWireEndpoints {
            endpoints: batch.clone(),
        },
        DiscoveryMaliciousBehavior::ConflictingObjectRoot {
            poisoned_root: root,
            endpoints: batch.clone(),
        },
        DiscoveryMaliciousBehavior::SpoofedSourceAttribution {
            spoofed_source_id: DiscoverySourceId::Local,
            endpoints: batch.clone(),
        },
        DiscoveryMaliciousBehavior::MismatchedBatchOutputForm {
            override_output_form: DiscoveryMemberOutputForm::GlobalUnicast {
                source: DiscoveryIdentifier::Dht,
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            },
            endpoints: batch.clone(),
        },
        DiscoveryMaliciousBehavior::OversizedCandidateBatch {
            template_endpoint: ep,
        },
        DiscoveryMaliciousBehavior::MalformedCandidateEncoding {
            deterministic_seed: 1,
        },
        DiscoveryMaliciousBehavior::MalformedCandidateEncoding {
            deterministic_seed: 2,
        },
    ];
    let states = vec![
        DiscoverySubstituteServiceState::Available,
        DiscoverySubstituteServiceState::OuterEdgeFault(
            DiscoveryOuterEdgeFault::TransportUnavailable,
        ),
        DiscoverySubstituteServiceState::OuterEdgeFault(
            DiscoveryOuterEdgeFault::RemoteProtocolCorruption,
        ),
        DiscoverySubstituteServiceState::Malicious(behaviors[0].clone()),
    ];
    let steps = vec![
        DiscoverySubstituteScriptedStep::OneShot {
            state: states[0].clone(),
        },
        DiscoverySubstituteScriptedStep::PersistTransition {
            next_state: states[0].clone(),
        },
    ];
    let scenarios = vec![
        DiscoveryPortContractScenario::ResetAvailable,
        DiscoveryPortContractScenario::EmptySwarm { object_root: root },
        DiscoveryPortContractScenario::AnnouncedSwarm {
            object_root: root,
            endpoints: batch,
        },
        DiscoveryPortContractScenario::OuterEdgeFault(
            DiscoveryOuterEdgeFault::TransportUnavailable,
        ),
    ];

    // Act
    let sorted_behaviors: Vec<_> = behaviors
        .iter()
        .rev()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let sorted_states: Vec<_> = states
        .iter()
        .rev()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let sorted_steps: Vec<_> = steps
        .iter()
        .rev()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let sorted_scenarios: Vec<_> = scenarios
        .iter()
        .rev()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(sorted_behaviors, behaviors);
    assert_eq!(sorted_states, states);
    assert_eq!(sorted_steps, steps);
    assert_eq!(sorted_scenarios, scenarios);
} // parameterized_closed_enums_order_by_variant_then_fields

/// Covers: SW-02@v2, BRANCH-OUTER-EDGE-FAULT-DISPOSITION-PRE-EFFECT, BRANCH-OUTER-EDGE-FAULT-DISPOSITION-VALUE-REFUSAL
/// Contract: DiscoveryOuterEdgeFault::disposition maps TransportUnavailable and RequestDeadlineElapsed to DiscoveryDisposition::PreEffectFailure and maps RemoteTargetRefusal and RemoteProtocolCorruption to DiscoveryDisposition::ValueRefusal.
/// Arrange: all four variants of DiscoveryOuterEdgeFault::ALL paired with their expected DiscoveryDisposition.
/// Act: invoke disposition() on each variant.
/// Assert: each variant yields its exact expected DiscoveryDisposition.
#[test]
fn outer_edge_fault_disposition_classifies_pre_effect_and_value_refusal() {
    // Arrange
    let cases = [
        (
            DiscoveryOuterEdgeFault::TransportUnavailable,
            DiscoveryDisposition::PreEffectFailure,
        ),
        (
            DiscoveryOuterEdgeFault::RequestDeadlineElapsed,
            DiscoveryDisposition::PreEffectFailure,
        ),
        (
            DiscoveryOuterEdgeFault::RemoteTargetRefusal,
            DiscoveryDisposition::ValueRefusal,
        ),
        (
            DiscoveryOuterEdgeFault::RemoteProtocolCorruption,
            DiscoveryDisposition::ValueRefusal,
        ),
    ];

    // Act
    let observed: Vec<_> = cases.iter().map(|(fault, _)| fault.disposition()).collect();

    // Assert
    for ((_, expected), actual) in cases.iter().zip(observed) {
        assert_eq!(actual, *expected);
    }
} // outer_edge_fault_disposition_classifies_pre_effect_and_value_refusal

/// Covers: SW-02@v2, BRANCH-STATE-AND-MALICIOUS-KIND-PROJECTION
/// Contract: DiscoveryMaliciousBehavior::kind projects every variant to its paired DiscoveryMaliciousBehaviorKind, and DiscoverySubstituteServiceState::mode projects Available, OuterEdgeFault, and Malicious to DiscoverySubstituteServiceMode.
/// Arrange: all six DiscoveryMaliciousBehavior variants and all three DiscoverySubstituteServiceState variants.
/// Act: invoke kind() on every DiscoveryMaliciousBehavior and mode() on every DiscoverySubstituteServiceState.
/// Assert: every projection matches its exact paired closed discriminant variant.
#[test]
fn malicious_behavior_kind_and_service_state_mode_projections_match_variants() {
    // Arrange
    let batch =
        build_discovery_bounded_endpoint_batch(DiscoveryBoundedEndpointBatchOverrides::default());
    let root = build_merkle_root(MerkleRootConstructorParamsOverrides::default());
    let ep = CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
        Ipv4PeerEndpointOverrides::default(),
    ));
    let behavior_cases = [
        (
            DiscoveryMaliciousBehavior::MaliciousWireEndpoints {
                endpoints: batch.clone(),
            },
            DiscoveryMaliciousBehaviorKind::MaliciousWireEndpoints,
        ),
        (
            DiscoveryMaliciousBehavior::ConflictingObjectRoot {
                poisoned_root: root,
                endpoints: batch.clone(),
            },
            DiscoveryMaliciousBehaviorKind::ConflictingObjectRoot,
        ),
        (
            DiscoveryMaliciousBehavior::SpoofedSourceAttribution {
                spoofed_source_id: DiscoverySourceId::Tracker,
                endpoints: batch.clone(),
            },
            DiscoveryMaliciousBehaviorKind::SpoofedSourceAttribution,
        ),
        (
            DiscoveryMaliciousBehavior::MismatchedBatchOutputForm {
                override_output_form: DiscoveryMemberOutputForm::GlobalUnicast {
                    source: DiscoveryIdentifier::Dht,
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
                endpoints: batch,
            },
            DiscoveryMaliciousBehaviorKind::MismatchedBatchOutputForm,
        ),
        (
            DiscoveryMaliciousBehavior::OversizedCandidateBatch {
                template_endpoint: ep,
            },
            DiscoveryMaliciousBehaviorKind::OversizedCandidateBatch,
        ),
        (
            DiscoveryMaliciousBehavior::MalformedCandidateEncoding {
                deterministic_seed: 42,
            },
            DiscoveryMaliciousBehaviorKind::MalformedCandidateEncoding,
        ),
    ];
    let state_cases = [
        (
            DiscoverySubstituteServiceState::Available,
            DiscoverySubstituteServiceMode::Available,
        ),
        (
            DiscoverySubstituteServiceState::OuterEdgeFault(
                DiscoveryOuterEdgeFault::RequestDeadlineElapsed,
            ),
            DiscoverySubstituteServiceMode::OuterEdgeFault,
        ),
        (
            DiscoverySubstituteServiceState::Malicious(
                DiscoveryMaliciousBehavior::MalformedCandidateEncoding {
                    deterministic_seed: 9,
                },
            ),
            DiscoverySubstituteServiceMode::MaliciousBehavior,
        ),
    ];

    // Act
    let actual_kinds: Vec<_> = behavior_cases.iter().map(|(b, _)| b.kind()).collect();
    let actual_modes: Vec<_> = state_cases.iter().map(|(s, _)| s.mode()).collect();

    // Assert
    for ((_, expected_kind), actual_kind) in behavior_cases.iter().zip(actual_kinds) {
        assert_eq!(actual_kind, *expected_kind);
    }
    for ((_, expected_mode), actual_mode) in state_cases.iter().zip(actual_modes) {
        assert_eq!(actual_mode, *expected_mode);
    }
} // malicious_behavior_kind_and_service_state_mode_projections_match_variants
