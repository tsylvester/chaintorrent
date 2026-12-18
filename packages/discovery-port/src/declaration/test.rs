//! Unit tests proving closed-identifier spellings, wire codes, boundary admissions, and source/policy projections for [`super`].

use protocol_products::swarm_locators::{CandidatePeerPolicy, DiscoverySourceId};

use super::{
    DiscoveryAdmittedPeerPolicy, DiscoveryCrashRepetition, DiscoveryDeclarationDomain,
    DiscoveryDeclarationError, DiscoveryEffectPosture, DiscoveryIdentifier, DiscoveryInputSlot,
    DiscoveryOutputSlot, MAX_ACCEPTED_LOCATOR_FORMS_PER_MEMBER, MAX_AGGREGATED_CANDIDATE_PEERS,
    MAX_CANDIDATES_PER_SOURCE_LIMIT, MAX_CONFIGURED_DISCOVERY_SOURCES,
    MAX_DISCOVERY_LOCATORS_PER_QUERY, MIN_CANDIDATES_PER_SOURCE_LIMIT,
    MIN_CONFIGURED_DISCOVERY_SOURCES, MIN_DISCOVERY_LOCATORS_PER_QUERY,
};

/// Covers: SW-02@v2, BS16@v2, BRANCH-IDENTIFIER-SPELLING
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

fn assert_name_admitted<T>(
    admit_by_name: fn(&str) -> Result<T, DiscoveryDeclarationError>,
    spelling: &str,
    expected: T,
) where
    T: Copy + Eq + std::fmt::Debug + for<'a> TryFrom<&'a str, Error = DiscoveryDeclarationError>,
{
    assert_eq!(admit_by_name(spelling), Ok(expected));
    assert_eq!(T::try_from(spelling), Ok(expected));
}

/// Covers: SW-02@v2, BS16@v2, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME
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
        assert_name_admitted(DiscoveryIdentifier::try_from_name, spelling, expected);
    }
    for variant in DiscoveryDeclarationDomain::ALL {
        assert_name_admitted(
            DiscoveryDeclarationDomain::try_from_name,
            variant.name(),
            variant,
        );
    }
    for variant in DiscoveryAdmittedPeerPolicy::ALL {
        assert_name_admitted(
            DiscoveryAdmittedPeerPolicy::try_from_name,
            variant.name(),
            variant,
        );
    }
    assert_name_admitted(
        DiscoveryInputSlot::try_from_name,
        "locator_query",
        DiscoveryInputSlot::LocatorQuery,
    );
    assert_name_admitted(
        DiscoveryOutputSlot::try_from_name,
        "candidate_peer_set",
        DiscoveryOutputSlot::CandidatePeerSet,
    );
    assert_name_admitted(
        DiscoveryEffectPosture::try_from_name,
        "read_only_non_irreversible",
        DiscoveryEffectPosture::ReadOnlyNonIrreversible,
    );
    assert_name_admitted(
        DiscoveryCrashRepetition::try_from_name,
        "safe_idempotent_retry",
        DiscoveryCrashRepetition::SafeIdempotentRetry,
    );
} // closed_identifiers_admit_every_known_canonical_spelling_via_try_from_name_and_try_from

fn assert_unknown_name_refused<T>(
    admit_by_name: fn(&str) -> Result<T, DiscoveryDeclarationError>,
    domain: DiscoveryDeclarationDomain,
    unrecognized: &str,
) where
    T: Eq + std::fmt::Debug + for<'a> TryFrom<&'a str, Error = DiscoveryDeclarationError>,
{
    let expected = Err(DiscoveryDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: String::from(unrecognized),
    });
    assert_eq!(admit_by_name(unrecognized), expected);
    assert_eq!(T::try_from(unrecognized), expected);
}

/// Covers: SW-02@v2, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: try_from_name and TryFrom<&str> fail closed with UnknownIdentifierName tagged with the target DiscoveryDeclarationDomain for unrecognized spellings.
/// Arrange: unrecognized boundary strings including empty, uppercase, mock, and observed_unfiltered spellings across all seven identifier domains.
/// Act: attempt try_from_name and TryFrom<&str> on each unrecognized spelling.
/// Assert: every call returns Err(DiscoveryDeclarationError::UnknownIdentifierName { domain, unrecognized_name }) carrying the exact domain and verbatim string.
#[test]
fn closed_identifiers_refuse_unknown_spellings_with_domain_tagged_error() {
    // Arrange
    let bad_d = "unknown_domain";

    // Act
    let domain_by_name = DiscoveryDeclarationDomain::try_from_name(bad_d);

    // Assert
    assert_eq!(
        domain_by_name,
        Err(DiscoveryDeclarationError::UnknownIdentifierName {
            domain: DiscoveryDeclarationDomain::Domain,
            unrecognized_name: String::from(bad_d),
        })
    );
    assert_unknown_name_refused(
        DiscoveryDeclarationDomain::try_from_name,
        DiscoveryDeclarationDomain::Domain,
        bad_d,
    );
    assert_unknown_name_refused(
        DiscoveryIdentifier::try_from_name,
        DiscoveryDeclarationDomain::MemberIdentifier,
        "mock",
    );
    assert_unknown_name_refused(
        DiscoveryAdmittedPeerPolicy::try_from_name,
        DiscoveryDeclarationDomain::AdmittedPeerPolicy,
        "observed_unfiltered",
    );
    assert_unknown_name_refused(
        DiscoveryInputSlot::try_from_name,
        DiscoveryDeclarationDomain::InputSlot,
        "LOCAL",
    );
    assert_unknown_name_refused(
        DiscoveryOutputSlot::try_from_name,
        DiscoveryDeclarationDomain::OutputSlot,
        "",
    );
    assert_unknown_name_refused(
        DiscoveryEffectPosture::try_from_name,
        DiscoveryDeclarationDomain::EffectPosture,
        "irreversible",
    );
    assert_unknown_name_refused(
        DiscoveryCrashRepetition::try_from_name,
        DiscoveryDeclarationDomain::CrashRepetition,
        "unsafe_retry",
    );
} // closed_identifiers_refuse_unknown_spellings_with_domain_tagged_error

fn assert_wire_code_admitted<T>(
    admit_by_code: fn(u8) -> Result<T, DiscoveryDeclarationError>,
    code: u8,
    expected: T,
) where
    T: Copy + Eq + std::fmt::Debug + TryFrom<u8, Error = DiscoveryDeclarationError>,
{
    assert_eq!(admit_by_code(code), Ok(expected));
    assert_eq!(T::try_from(code), Ok(expected));
}

fn assert_wire_codes_refused<T>(
    admit_by_code: fn(u8) -> Result<T, DiscoveryDeclarationError>,
    domain: DiscoveryDeclarationDomain,
    codes: &[u8],
) where
    T: Eq + std::fmt::Debug + TryFrom<u8, Error = DiscoveryDeclarationError>,
{
    for &code in codes {
        let expected = Err(DiscoveryDeclarationError::UnknownWireCode {
            domain,
            wire_code: code,
        });
        assert_eq!(admit_by_code(code), expected);
        assert_eq!(T::try_from(code), expected);
    }
}

/// Covers: SW-02@v2, BS16@v2, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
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
        assert_wire_code_admitted(
            DiscoveryDeclarationDomain::try_from_wire_code,
            variant.wire_code(),
            variant,
        );
    }
    for variant in DiscoveryIdentifier::ALL {
        assert_wire_code_admitted(
            DiscoveryIdentifier::try_from_wire_code,
            variant.wire_code(),
            variant,
        );
    }
    for variant in DiscoveryAdmittedPeerPolicy::ALL {
        assert_wire_code_admitted(
            DiscoveryAdmittedPeerPolicy::try_from_wire_code,
            variant.wire_code(),
            variant,
        );
    }
    assert_wire_code_admitted(
        DiscoveryInputSlot::try_from_wire_code,
        1_u8,
        DiscoveryInputSlot::LocatorQuery,
    );
    assert_wire_code_admitted(
        DiscoveryOutputSlot::try_from_wire_code,
        1_u8,
        DiscoveryOutputSlot::CandidatePeerSet,
    );
    assert_wire_code_admitted(
        DiscoveryEffectPosture::try_from_wire_code,
        1_u8,
        DiscoveryEffectPosture::ReadOnlyNonIrreversible,
    );
    assert_wire_code_admitted(
        DiscoveryCrashRepetition::try_from_wire_code,
        1_u8,
        DiscoveryCrashRepetition::SafeIdempotentRetry,
    );
} // closed_identifiers_assign_nonzero_wire_codes_and_admit_every_known_code

/// Covers: SW-02@v2, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: try_from_wire_code and TryFrom<u8> refuse reserved 0_u8 and out-of-range wire codes across every closed identifier domain.
/// Arrange: 0_u8 and out-of-range wire codes (8_u8, 6_u8, 3_u8, 2_u8, u8::MAX) across all seven identifier enums.
/// Act: invoke try_from_wire_code and TryFrom<u8> on each unmapped wire code.
/// Assert: every call returns Err(DiscoveryDeclarationError::UnknownWireCode { domain, wire_code }).
#[test]
fn closed_identifiers_refuse_zero_and_out_of_range_wire_codes() {
    // Arrange
    let domain_unmapped = [0_u8, 8_u8];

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
    assert_wire_codes_refused(
        DiscoveryDeclarationDomain::try_from_wire_code,
        DiscoveryDeclarationDomain::Domain,
        &domain_unmapped,
    );
    assert_wire_codes_refused(
        DiscoveryIdentifier::try_from_wire_code,
        DiscoveryDeclarationDomain::MemberIdentifier,
        &[0_u8, 6_u8],
    );
    assert_wire_codes_refused(
        DiscoveryAdmittedPeerPolicy::try_from_wire_code,
        DiscoveryDeclarationDomain::AdmittedPeerPolicy,
        &[0_u8, 3_u8],
    );
    assert_wire_codes_refused(
        DiscoveryInputSlot::try_from_wire_code,
        DiscoveryDeclarationDomain::InputSlot,
        &[0_u8, 2_u8],
    );
    assert_wire_codes_refused(
        DiscoveryOutputSlot::try_from_wire_code,
        DiscoveryDeclarationDomain::OutputSlot,
        &[0_u8, 2_u8],
    );
    assert_wire_codes_refused(
        DiscoveryEffectPosture::try_from_wire_code,
        DiscoveryDeclarationDomain::EffectPosture,
        &[0_u8, 2_u8],
    );
    assert_wire_codes_refused(
        DiscoveryCrashRepetition::try_from_wire_code,
        DiscoveryDeclarationDomain::CrashRepetition,
        &[0_u8, u8::MAX],
    );
} // closed_identifiers_refuse_zero_and_out_of_range_wire_codes

/// Covers: SW-02@v2, BS16@v2, BRANCH-DISCOVERY-SOURCE-ID-BIJECTION, BRANCH-ADMITTED-POLICY-PROJECTION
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
