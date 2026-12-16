//! Unit tests proving closed-identifier spellings, wire codes, boundary admissions, source/policy projections, and canonical closed-set ordering for [`super`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    CandidatePeerPolicy, DiscoverySourceId, SwarmCodecKind, SwarmLocatorKind,
};

use super::{
    DiscoveryAdmittedPeerPolicy, DiscoveryCandidatePeerSetForm, DiscoveryCrashRepetition,
    DiscoveryDeclarationDomain, DiscoveryDeclarationError, DiscoveryEffectPosture,
    DiscoveryIdentifier, DiscoveryInputSlot, DiscoveryLocatorQueryForm, DiscoveryMemberOutputForm,
    DiscoveryOutputSlot, MAX_ACCEPTED_LOCATOR_FORMS_PER_MEMBER, MAX_AGGREGATED_CANDIDATE_PEERS,
    MAX_CANDIDATES_PER_SOURCE_LIMIT, MAX_CONFIGURED_DISCOVERY_SOURCES,
    MAX_DISCOVERY_LOCATORS_PER_QUERY, MIN_CANDIDATES_PER_SOURCE_LIMIT,
    MIN_CONFIGURED_DISCOVERY_SOURCES, MIN_DISCOVERY_LOCATORS_PER_QUERY,
};

/// Covers: SW-02, BS16, BRANCH-IDENTIFIER-SPELLING
/// Contract: every closed identifier variant in declaration maps via name() to its exact distinct lowercase snake-case spelling, and collection bound constants hold their declared values.
/// Arrange: ALL slices of DiscoveryDeclarationDomain, DiscoveryIdentifier, DiscoveryAdmittedPeerPolicy, DiscoveryInputSlot, DiscoveryOutputSlot, DiscoveryEffectPosture, and DiscoveryCrashRepetition.
/// Act: project name() across each ALL slice and inspect the intake-bound constants.
/// Assert: every projected spelling array equals its exact canonical static sequence with zero duplicates and zero "mock" variant, and constants match 1..=16, 24, 1..=5, 1..=256, and 1280.
#[test]
fn closed_identifiers_map_every_variant_to_distinct_canonical_snake_case_spellings() {
    // Arrange
    let domain_all = DiscoveryDeclarationDomain::ALL;
    let member_all = DiscoveryIdentifier::ALL;
    let policy_all = DiscoveryAdmittedPeerPolicy::ALL;

    // Act
    let domain_names = domain_all.map(DiscoveryDeclarationDomain::name);
    let member_names = member_all.map(DiscoveryIdentifier::name);
    let policy_names = policy_all.map(DiscoveryAdmittedPeerPolicy::name);
    let input_names = DiscoveryInputSlot::ALL.map(DiscoveryInputSlot::name);
    let output_names = DiscoveryOutputSlot::ALL.map(DiscoveryOutputSlot::name);
    let posture_names = DiscoveryEffectPosture::ALL.map(DiscoveryEffectPosture::name);
    let crash_names = DiscoveryCrashRepetition::ALL.map(DiscoveryCrashRepetition::name);

    // Assert
    assert_eq!(MIN_DISCOVERY_LOCATORS_PER_QUERY, 1);
    assert_eq!(MAX_DISCOVERY_LOCATORS_PER_QUERY, 16);
    assert_eq!(MAX_ACCEPTED_LOCATOR_FORMS_PER_MEMBER, 24);
    assert_eq!(MIN_CONFIGURED_DISCOVERY_SOURCES, 1);
    assert_eq!(MAX_CONFIGURED_DISCOVERY_SOURCES, 5);
    assert_eq!(MIN_CANDIDATES_PER_SOURCE_LIMIT, 1);
    assert_eq!(MAX_CANDIDATES_PER_SOURCE_LIMIT, 256);
    assert_eq!(MAX_AGGREGATED_CANDIDATE_PEERS, 1_280);
    assert_eq!(
        domain_names,
        [
            "domain",
            "member_identifier",
            "admitted_peer_policy",
            "input_slot",
            "output_slot",
            "effect_posture",
            "crash_repetition",
        ]
    );
    assert_eq!(
        member_names,
        ["local", "dht", "pex", "tracker", "seeder_map"]
    );
    assert_eq!(
        policy_names,
        ["local_network_admitted", "global_unicast_admitted"]
    );
    assert_eq!(input_names, ["locator_query"]);
    assert_eq!(output_names, ["candidate_peer_set"]);
    assert_eq!(posture_names, ["read_only_non_irreversible"]);
    assert_eq!(crash_names, ["safe_idempotent_retry"]);
} // closed_identifiers_map_every_variant_to_distinct_canonical_snake_case_spellings

/// Covers: SW-02, BS16, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME
/// Contract: try_from_name and TryFrom<&str> admit the canonical spelling of every variant across all seven closed identifier enums.
/// Arrange: every variant across the seven closed identifier ALL slices paired with its declared spelling literal.
/// Act: admit each spelling through both try_from_name and TryFrom<&str>.
/// Assert: every call returns Ok(expected_variant).
#[test]
fn closed_identifiers_admit_every_known_canonical_spelling_via_try_from_name_and_try_from() {
    // Arrange
    let member_cases = [
        ("local", DiscoveryIdentifier::Local),
        ("dht", DiscoveryIdentifier::Dht),
        ("pex", DiscoveryIdentifier::Pex),
        ("tracker", DiscoveryIdentifier::Tracker),
        ("seeder_map", DiscoveryIdentifier::SeederMap),
    ];

    // Act
    let seeder_by_name = DiscoveryIdentifier::try_from_name("seeder_map");
    let seeder_by_try = DiscoveryIdentifier::try_from("seeder_map");

    // Assert
    assert_eq!(seeder_by_name, Ok(DiscoveryIdentifier::SeederMap));
    assert_eq!(seeder_by_try, Ok(DiscoveryIdentifier::SeederMap));
    for (spelling, expected) in member_cases {
        assert_eq!(DiscoveryIdentifier::try_from_name(spelling), Ok(expected));
        assert_eq!(DiscoveryIdentifier::try_from(spelling), Ok(expected));
    }
    for variant in DiscoveryDeclarationDomain::ALL {
        assert_eq!(
            DiscoveryDeclarationDomain::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            DiscoveryDeclarationDomain::try_from(variant.name()),
            Ok(variant)
        );
    }
    for variant in DiscoveryAdmittedPeerPolicy::ALL {
        assert_eq!(
            DiscoveryAdmittedPeerPolicy::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            DiscoveryAdmittedPeerPolicy::try_from(variant.name()),
            Ok(variant)
        );
    }
    assert_eq!(
        DiscoveryInputSlot::try_from_name("locator_query"),
        Ok(DiscoveryInputSlot::LocatorQuery)
    );
    assert_eq!(
        DiscoveryInputSlot::try_from("locator_query"),
        Ok(DiscoveryInputSlot::LocatorQuery)
    );
    assert_eq!(
        DiscoveryOutputSlot::try_from_name("candidate_peer_set"),
        Ok(DiscoveryOutputSlot::CandidatePeerSet)
    );
    assert_eq!(
        DiscoveryOutputSlot::try_from("candidate_peer_set"),
        Ok(DiscoveryOutputSlot::CandidatePeerSet)
    );
    assert_eq!(
        DiscoveryEffectPosture::try_from_name("read_only_non_irreversible"),
        Ok(DiscoveryEffectPosture::ReadOnlyNonIrreversible)
    );
    assert_eq!(
        DiscoveryEffectPosture::try_from("read_only_non_irreversible"),
        Ok(DiscoveryEffectPosture::ReadOnlyNonIrreversible)
    );
    assert_eq!(
        DiscoveryCrashRepetition::try_from_name("safe_idempotent_retry"),
        Ok(DiscoveryCrashRepetition::SafeIdempotentRetry)
    );
    assert_eq!(
        DiscoveryCrashRepetition::try_from("safe_idempotent_retry"),
        Ok(DiscoveryCrashRepetition::SafeIdempotentRetry)
    );
} // closed_identifiers_admit_every_known_canonical_spelling_via_try_from_name_and_try_from

/// Covers: SW-02, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: try_from_name and TryFrom<&str> fail closed with UnknownIdentifierName tagged with the target DiscoveryDeclarationDomain for unrecognized spellings.
/// Arrange: unrecognized boundary strings including empty, uppercase, mock, and observed_unfiltered spellings across all seven identifier domains.
/// Act: attempt try_from_name and TryFrom<&str> on each unrecognized spelling.
/// Assert: every call returns Err(DiscoveryDeclarationError::UnknownIdentifierName { domain, unrecognized_name }) carrying the exact domain and verbatim string.
#[test]
fn closed_identifiers_refuse_unknown_spellings_with_domain_tagged_error() {
    // Arrange
    let bad_d = "unknown_domain";
    let bad_m = "mock";
    let bad_p = "observed_unfiltered";
    let bad_in = "LOCAL";
    let bad_out = "";
    let bad_ef = "irreversible";
    let bad_cr = "unsafe_retry";
    let d_err = Err(DiscoveryDeclarationError::UnknownIdentifierName {
        domain: DiscoveryDeclarationDomain::Domain,
        unrecognized_name: String::from(bad_d),
    });
    let m_err = Err(DiscoveryDeclarationError::UnknownIdentifierName {
        domain: DiscoveryDeclarationDomain::MemberIdentifier,
        unrecognized_name: String::from(bad_m),
    });
    let p_err = Err(DiscoveryDeclarationError::UnknownIdentifierName {
        domain: DiscoveryDeclarationDomain::AdmittedPeerPolicy,
        unrecognized_name: String::from(bad_p),
    });
    let in_err = Err(DiscoveryDeclarationError::UnknownIdentifierName {
        domain: DiscoveryDeclarationDomain::InputSlot,
        unrecognized_name: String::from(bad_in),
    });
    let out_err = Err(DiscoveryDeclarationError::UnknownIdentifierName {
        domain: DiscoveryDeclarationDomain::OutputSlot,
        unrecognized_name: String::from(bad_out),
    });
    let ef_err = Err(DiscoveryDeclarationError::UnknownIdentifierName {
        domain: DiscoveryDeclarationDomain::EffectPosture,
        unrecognized_name: String::from(bad_ef),
    });
    let cr_err = Err(DiscoveryDeclarationError::UnknownIdentifierName {
        domain: DiscoveryDeclarationDomain::CrashRepetition,
        unrecognized_name: String::from(bad_cr),
    });

    // Act
    let domain_by_name = DiscoveryDeclarationDomain::try_from_name(bad_d);

    // Assert
    assert_eq!(domain_by_name, d_err);
    assert_eq!(DiscoveryDeclarationDomain::try_from(bad_d), d_err);
    assert_eq!(DiscoveryIdentifier::try_from_name(bad_m), m_err);
    assert_eq!(DiscoveryIdentifier::try_from(bad_m), m_err);
    assert_eq!(DiscoveryAdmittedPeerPolicy::try_from_name(bad_p), p_err);
    assert_eq!(DiscoveryAdmittedPeerPolicy::try_from(bad_p), p_err);
    assert_eq!(DiscoveryInputSlot::try_from_name(bad_in), in_err);
    assert_eq!(DiscoveryInputSlot::try_from(bad_in), in_err);
    assert_eq!(DiscoveryOutputSlot::try_from_name(bad_out), out_err);
    assert_eq!(DiscoveryOutputSlot::try_from(bad_out), out_err);
    assert_eq!(DiscoveryEffectPosture::try_from_name(bad_ef), ef_err);
    assert_eq!(DiscoveryEffectPosture::try_from(bad_ef), ef_err);
    assert_eq!(DiscoveryCrashRepetition::try_from_name(bad_cr), cr_err);
    assert_eq!(DiscoveryCrashRepetition::try_from(bad_cr), cr_err);
} // closed_identifiers_refuse_unknown_spellings_with_domain_tagged_error

/// Covers: SW-02, BS16, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// Contract: every closed identifier variant maps via wire_code() to its distinct nonzero u8 wire code starting at 1_u8 and round-trips try_from_wire_code and TryFrom<u8>.
/// Arrange: ALL slices of all seven closed identifier enums.
/// Act: inspect wire_code() arrays and decode each wire code back via try_from_wire_code and TryFrom<u8>.
/// Assert: wire codes equal 1..=7, 1..=5, 1..=2, and [1] respectively, and every admission returns Ok(expected_variant).
#[test]
fn closed_identifiers_assign_nonzero_wire_codes_and_admit_every_known_code() {
    // Arrange
    let domain_all = DiscoveryDeclarationDomain::ALL;
    let member_all = DiscoveryIdentifier::ALL;
    let policy_all = DiscoveryAdmittedPeerPolicy::ALL;

    // Act
    let domain_codes = domain_all.map(DiscoveryDeclarationDomain::wire_code);
    let member_codes = member_all.map(DiscoveryIdentifier::wire_code);
    let policy_codes = policy_all.map(DiscoveryAdmittedPeerPolicy::wire_code);
    let input_codes = DiscoveryInputSlot::ALL.map(DiscoveryInputSlot::wire_code);
    let output_codes = DiscoveryOutputSlot::ALL.map(DiscoveryOutputSlot::wire_code);
    let posture_codes = DiscoveryEffectPosture::ALL.map(DiscoveryEffectPosture::wire_code);
    let crash_codes = DiscoveryCrashRepetition::ALL.map(DiscoveryCrashRepetition::wire_code);

    // Assert
    assert_eq!(domain_codes, [1_u8, 2_u8, 3_u8, 4_u8, 5_u8, 6_u8, 7_u8]);
    assert_eq!(member_codes, [1_u8, 2_u8, 3_u8, 4_u8, 5_u8]);
    assert_eq!(policy_codes, [1_u8, 2_u8]);
    assert_eq!(input_codes, [1_u8]);
    assert_eq!(output_codes, [1_u8]);
    assert_eq!(posture_codes, [1_u8]);
    assert_eq!(crash_codes, [1_u8]);

    for variant in DiscoveryDeclarationDomain::ALL {
        let code = variant.wire_code();
        assert_eq!(
            DiscoveryDeclarationDomain::try_from_wire_code(code),
            Ok(variant)
        );
        assert_eq!(DiscoveryDeclarationDomain::try_from(code), Ok(variant));
    }
    for variant in DiscoveryIdentifier::ALL {
        let code = variant.wire_code();
        assert_eq!(DiscoveryIdentifier::try_from_wire_code(code), Ok(variant));
        assert_eq!(DiscoveryIdentifier::try_from(code), Ok(variant));
    }
    for variant in DiscoveryAdmittedPeerPolicy::ALL {
        let code = variant.wire_code();
        assert_eq!(
            DiscoveryAdmittedPeerPolicy::try_from_wire_code(code),
            Ok(variant)
        );
        assert_eq!(DiscoveryAdmittedPeerPolicy::try_from(code), Ok(variant));
    }
    assert_eq!(
        DiscoveryInputSlot::try_from_wire_code(1_u8),
        Ok(DiscoveryInputSlot::LocatorQuery)
    );
    assert_eq!(
        DiscoveryInputSlot::try_from(1_u8),
        Ok(DiscoveryInputSlot::LocatorQuery)
    );
    assert_eq!(
        DiscoveryOutputSlot::try_from_wire_code(1_u8),
        Ok(DiscoveryOutputSlot::CandidatePeerSet)
    );
    assert_eq!(
        DiscoveryOutputSlot::try_from(1_u8),
        Ok(DiscoveryOutputSlot::CandidatePeerSet)
    );
    assert_eq!(
        DiscoveryEffectPosture::try_from_wire_code(1_u8),
        Ok(DiscoveryEffectPosture::ReadOnlyNonIrreversible)
    );
    assert_eq!(
        DiscoveryEffectPosture::try_from(1_u8),
        Ok(DiscoveryEffectPosture::ReadOnlyNonIrreversible)
    );
    assert_eq!(
        DiscoveryCrashRepetition::try_from_wire_code(1_u8),
        Ok(DiscoveryCrashRepetition::SafeIdempotentRetry)
    );
    assert_eq!(
        DiscoveryCrashRepetition::try_from(1_u8),
        Ok(DiscoveryCrashRepetition::SafeIdempotentRetry)
    );
} // closed_identifiers_assign_nonzero_wire_codes_and_admit_every_known_code

/// Covers: SW-02, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: try_from_wire_code and TryFrom<u8> refuse reserved 0_u8 and out-of-range wire codes across every closed identifier domain.
/// Arrange: 0_u8 and out-of-range wire codes (8_u8, 6_u8, 3_u8, 2_u8, u8::MAX) across all seven identifier enums.
/// Act: invoke try_from_wire_code and TryFrom<u8> on each unmapped wire code.
/// Assert: every call returns Err(DiscoveryDeclarationError::UnknownWireCode { domain, wire_code }).
#[test]
fn closed_identifiers_refuse_zero_and_out_of_range_wire_codes() {
    // Arrange
    let cases = [
        (DiscoveryDeclarationDomain::Domain, 8_u8),
        (DiscoveryDeclarationDomain::MemberIdentifier, 6_u8),
        (DiscoveryDeclarationDomain::AdmittedPeerPolicy, 3_u8),
        (DiscoveryDeclarationDomain::InputSlot, 2_u8),
        (DiscoveryDeclarationDomain::OutputSlot, 2_u8),
        (DiscoveryDeclarationDomain::EffectPosture, 2_u8),
        (DiscoveryDeclarationDomain::CrashRepetition, u8::MAX),
    ];

    // Act
    let domain_zero = DiscoveryDeclarationDomain::try_from_wire_code(0_u8);

    // Assert
    assert_eq!(
        domain_zero,
        Err(DiscoveryDeclarationError::UnknownWireCode {
            domain: DiscoveryDeclarationDomain::Domain,
            wire_code: 0_u8,
        })
    );
    for (domain, out_of_range) in cases {
        for code in [0_u8, out_of_range] {
            let err = DiscoveryDeclarationError::UnknownWireCode {
                domain,
                wire_code: code,
            };
            match domain {
                DiscoveryDeclarationDomain::Domain => {
                    assert_eq!(
                        DiscoveryDeclarationDomain::try_from_wire_code(code),
                        Err(err.clone())
                    );
                    assert_eq!(DiscoveryDeclarationDomain::try_from(code), Err(err));
                }
                DiscoveryDeclarationDomain::MemberIdentifier => {
                    assert_eq!(
                        DiscoveryIdentifier::try_from_wire_code(code),
                        Err(err.clone())
                    );
                    assert_eq!(DiscoveryIdentifier::try_from(code), Err(err));
                }
                DiscoveryDeclarationDomain::AdmittedPeerPolicy => {
                    assert_eq!(
                        DiscoveryAdmittedPeerPolicy::try_from_wire_code(code),
                        Err(err.clone())
                    );
                    assert_eq!(DiscoveryAdmittedPeerPolicy::try_from(code), Err(err));
                }
                DiscoveryDeclarationDomain::InputSlot => {
                    assert_eq!(
                        DiscoveryInputSlot::try_from_wire_code(code),
                        Err(err.clone())
                    );
                    assert_eq!(DiscoveryInputSlot::try_from(code), Err(err));
                }
                DiscoveryDeclarationDomain::OutputSlot => {
                    assert_eq!(
                        DiscoveryOutputSlot::try_from_wire_code(code),
                        Err(err.clone())
                    );
                    assert_eq!(DiscoveryOutputSlot::try_from(code), Err(err));
                }
                DiscoveryDeclarationDomain::EffectPosture => {
                    assert_eq!(
                        DiscoveryEffectPosture::try_from_wire_code(code),
                        Err(err.clone())
                    );
                    assert_eq!(DiscoveryEffectPosture::try_from(code), Err(err));
                }
                DiscoveryDeclarationDomain::CrashRepetition => {
                    assert_eq!(
                        DiscoveryCrashRepetition::try_from_wire_code(code),
                        Err(err.clone())
                    );
                    assert_eq!(DiscoveryCrashRepetition::try_from(code), Err(err));
                }
            }
        }
    }
} // closed_identifiers_refuse_zero_and_out_of_range_wire_codes

/// Covers: SW-02, BS16, BRANCH-DISCOVERY-SOURCE-ID-BIJECTION, BRANCH-ADMITTED-POLICY-PROJECTION
/// Contract: DiscoveryIdentifier bijects totally onto DiscoverySourceId and DiscoveryAdmittedPeerPolicy projects onto admitted CandidatePeerPolicy variants excluding ObservedUnfiltered.
/// Arrange: all five (DiscoveryIdentifier, DiscoverySourceId) pairs and both DiscoveryAdmittedPeerPolicy variants.
/// Act: evaluate source_id(), from_source_id(), and to_candidate_peer_policy().
/// Assert: every source pair converts identically in both directions and admitted policies project strictly to LocalNetworkAdmitted and GlobalUnicastAdmitted.
#[test]
fn discovery_identifier_bijects_source_id_and_admitted_policy_excludes_observed_unfiltered() {
    // Arrange
    let expected_bijection = [
        (DiscoveryIdentifier::Local, DiscoverySourceId::Local),
        (DiscoveryIdentifier::Dht, DiscoverySourceId::Dht),
        (DiscoveryIdentifier::Pex, DiscoverySourceId::Pex),
        (DiscoveryIdentifier::Tracker, DiscoverySourceId::Tracker),
        (DiscoveryIdentifier::SeederMap, DiscoverySourceId::SeederMap),
    ];

    // Act
    let local_policy = DiscoveryAdmittedPeerPolicy::LocalNetwork.to_candidate_peer_policy();
    let global_policy = DiscoveryAdmittedPeerPolicy::GlobalUnicast.to_candidate_peer_policy();

    // Assert
    for (member, shared_source) in expected_bijection {
        assert_eq!(member.source_id(), shared_source);
        assert_eq!(DiscoveryIdentifier::from_source_id(shared_source), member);
    }
    assert_eq!(local_policy, CandidatePeerPolicy::LocalNetworkAdmitted);
    assert_eq!(global_policy, CandidatePeerPolicy::GlobalUnicastAdmitted);
    assert_ne!(local_policy, CandidatePeerPolicy::ObservedUnfiltered);
    assert_ne!(global_policy, CandidatePeerPolicy::ObservedUnfiltered);
} // discovery_identifier_bijects_source_id_and_admitted_policy_excludes_observed_unfiltered

fn assert_strictly_ascending_and_btreeset_roundtrip<T: Copy + Ord + std::fmt::Debug>(all: &[T]) {
    for pair in all.windows(2) {
        if let [left, right] = pair {
            assert!(left < right, "{left:?} must precede {right:?}");
        }
    }
    let collected: Vec<T> = all
        .iter()
        .copied()
        .rev()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(collected.as_slice(), all);
}

/// Covers: SW-02, BS16, BS20, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed-set ALL slice in declaration is strictly ascending under derived Ord and wire_code, reproduces ALL when reversed into BTreeSet, and orders parameterized variants by variant then declared fields.
/// Arrange: ALL slices of all seven closed identifier enums and all three closed bounded form-descriptor enums, plus single-field variations on parameterized form variants.
/// Act: check adjacent Ord/wire_code monotonicity, reverse-insert into BTreeSet, and compare parameterized variants differing by discriminant or single field.
/// Assert: all ten ALL slices have exact expected lengths (7, 5, 2, 1, 1, 1, 1, 24, 60, 8), strictly ascend under Ord, reproduce ALL from BTreeSet, and order parameterized variants by discriminant then fields.
#[test]
fn all_closed_sets_strictly_ascend_under_derived_ord_and_reproduce_all_in_btreeset() {
    // Arrange
    let root_bt_ct_ff = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let root_merkle_ct_ff = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::MerkleStreamNative,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let root_bt_bao_ff = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let root_bt_ct_evm = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let cipher_bt_ct_ff = DiscoveryLocatorQueryForm::DeploymentCiphertext {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let sidecar_bt_ct_ff = DiscoveryLocatorQueryForm::DeploymentSidecar {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
    };
    let member_obs_local_ct_ff = DiscoveryMemberOutputForm::ObservedUnfiltered {
        source: DiscoveryIdentifier::Local,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let member_lan_local_ct_ff = DiscoveryMemberOutputForm::LocalNetwork {
        source: DiscoveryIdentifier::Local,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let member_wan_local_ct_ff = DiscoveryMemberOutputForm::GlobalUnicast {
        source: DiscoveryIdentifier::Local,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let member_obs_dht_ct_ff = DiscoveryMemberOutputForm::ObservedUnfiltered {
        source: DiscoveryIdentifier::Dht,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let member_obs_local_bao_ff = DiscoveryMemberOutputForm::ObservedUnfiltered {
        source: DiscoveryIdentifier::Local,
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let member_obs_local_ct_evm = DiscoveryMemberOutputForm::ObservedUnfiltered {
        source: DiscoveryIdentifier::Local,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let set_lan_ct_ff = DiscoveryCandidatePeerSetForm::LocalNetwork {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let set_wan_ct_ff = DiscoveryCandidatePeerSetForm::GlobalUnicast {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let set_lan_bao_ff = DiscoveryCandidatePeerSetForm::LocalNetwork {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let set_lan_ct_evm = DiscoveryCandidatePeerSetForm::LocalNetwork {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };

    // Act
    let locator_form_count = DiscoveryLocatorQueryForm::ALL.len();
    let member_form_count = DiscoveryMemberOutputForm::ALL.len();
    let stage_form_count = DiscoveryCandidatePeerSetForm::ALL.len();

    // Assert
    assert_eq!(DiscoveryDeclarationDomain::ALL.len(), 7);
    assert_eq!(DiscoveryIdentifier::ALL.len(), 5);
    assert_eq!(DiscoveryAdmittedPeerPolicy::ALL.len(), 2);
    assert_eq!(DiscoveryInputSlot::ALL.len(), 1);
    assert_eq!(DiscoveryOutputSlot::ALL.len(), 1);
    assert_eq!(DiscoveryEffectPosture::ALL.len(), 1);
    assert_eq!(DiscoveryCrashRepetition::ALL.len(), 1);
    assert_eq!(locator_form_count, 24);
    assert_eq!(member_form_count, 60);
    assert_eq!(stage_form_count, 8);

    assert_strictly_ascending_and_btreeset_roundtrip(&DiscoveryDeclarationDomain::ALL);
    assert_strictly_ascending_and_btreeset_roundtrip(&DiscoveryIdentifier::ALL);
    assert_strictly_ascending_and_btreeset_roundtrip(&DiscoveryAdmittedPeerPolicy::ALL);
    assert_strictly_ascending_and_btreeset_roundtrip(&DiscoveryInputSlot::ALL);
    assert_strictly_ascending_and_btreeset_roundtrip(&DiscoveryOutputSlot::ALL);
    assert_strictly_ascending_and_btreeset_roundtrip(&DiscoveryEffectPosture::ALL);
    assert_strictly_ascending_and_btreeset_roundtrip(&DiscoveryCrashRepetition::ALL);
    assert_strictly_ascending_and_btreeset_roundtrip(&DiscoveryLocatorQueryForm::ALL);
    assert_strictly_ascending_and_btreeset_roundtrip(&DiscoveryMemberOutputForm::ALL);
    assert_strictly_ascending_and_btreeset_roundtrip(&DiscoveryCandidatePeerSetForm::ALL);

    for pair in DiscoveryDeclarationDomain::ALL.windows(2) {
        if let [a, b] = pair {
            assert!(a.wire_code() < b.wire_code());
        }
    }
    for pair in DiscoveryIdentifier::ALL.windows(2) {
        if let [a, b] = pair {
            assert!(a.wire_code() < b.wire_code());
        }
    }
    for pair in DiscoveryAdmittedPeerPolicy::ALL.windows(2) {
        if let [a, b] = pair {
            assert!(a.wire_code() < b.wire_code());
        }
    }
    assert!(root_bt_ct_ff < cipher_bt_ct_ff);
    assert!(cipher_bt_ct_ff < sidecar_bt_ct_ff);
    assert!(root_bt_ct_ff < root_merkle_ct_ff);
    assert!(root_bt_ct_ff < root_bt_bao_ff);
    assert!(root_bt_ct_ff < root_bt_ct_evm);
    assert!(member_obs_local_ct_ff < member_lan_local_ct_ff);
    assert!(member_lan_local_ct_ff < member_wan_local_ct_ff);
    assert!(member_obs_local_ct_ff < member_obs_dht_ct_ff);
    assert!(member_obs_local_ct_ff < member_obs_local_bao_ff);
    assert!(member_obs_local_ct_ff < member_obs_local_ct_evm);
    assert!(set_lan_ct_ff < set_wan_ct_ff);
    assert!(set_lan_ct_ff < set_lan_bao_ff);
    assert!(set_lan_ct_ff < set_lan_ct_evm);
} // all_closed_sets_strictly_ascend_under_derived_ord_and_reproduce_all_in_btreeset
