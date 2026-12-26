//! Unit tests for error projections, `std::error::Error::source` chains, and secret-free `Display` diagnostics in [`super`] (`SW-02`).

#![allow(clippy::expect_used)]

use std::error::Error;

use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm, SwarmLocatorsError};

use crate::declaration::DiscoveryIdentifier;

use super::{
    DiscoveryOuterEdgeFault, DiscoveryPortContractCheck, DiscoveryPortContractErrorOverrides,
    DiscoveryPortSubstituteDomain, DiscoveryPortSubstituteError, DiscoverySubstituteMemberError,
    MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT, build_discovery_port_contract_error,
};

/// Covers: SW-02@v2, BRANCH-MEMBER-ERROR-PROJECTIONS-AND-SOURCE, BRANCH-ERROR-DISPLAY-DIAGNOSTICS
/// Contract: DiscoverySubstituteMemberError projects member(), outer_edge_fault(), and Error::source() accurately across all seven variants; Display on DiscoveryPortSubstituteError, DiscoverySubstituteMemberError, and DiscoveryPortContractError writes canonical secret-free diagnostics; and Error::source returns None on DiscoveryPortSubstituteError and DiscoveryPortContractError.
/// Arrange: all nine DiscoveryPortSubstituteError variants, all seven DiscoverySubstituteMemberError variants, and a DiscoveryPortContractError.
/// Act: query member(), outer_edge_fault(), Error::source(), and to_string() across every variant.
/// Assert: every projection, Error::source() presence/absence, and canonical Display spelling substring matches the contract with zero empty strings.
#[test]
fn error_projections_source_chains_and_display_diagnostics_follow_contract() {
    // Arrange
    let root_a = build_merkle_root(MerkleRootConstructorParamsOverrides::default());
    let root_b = build_merkle_root(MerkleRootConstructorParamsOverrides {
        bytes: Some([0xBB_u8; 64]),
        ..MerkleRootConstructorParamsOverrides::default()
    });
    let root_form = SwarmLocatorForm::BitTorrentV1RootOnly {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let sub_errors = [
        DiscoveryPortSubstituteError::UnknownIdentifierName {
            domain: DiscoveryPortSubstituteDomain::OuterEdgeFault,
            unrecognized_name: String::from("bogus"),
        },
        DiscoveryPortSubstituteError::UnknownWireCode {
            domain: DiscoveryPortSubstituteDomain::ServiceMode,
            wire_code: 99,
        },
        DiscoveryPortSubstituteError::EmptyEndpointBatch,
        DiscoveryPortSubstituteError::TooManyEndpointsInBatch {
            actual_count: 257,
            max_count: MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT,
        },
        DiscoveryPortSubstituteError::TooManyChainDeploymentLocators {
            actual_count: 17,
            max_count: 16,
        },
        DiscoveryPortSubstituteError::RootOnlyChainDeploymentLocator {
            offending_form: root_form,
        },
        DiscoveryPortSubstituteError::TooManyTrackedObjects {
            actual_count: 65,
            max_count: 64,
        },
        DiscoveryPortSubstituteError::TooManyScriptedSteps {
            requested_total: 65,
            max_count: 64,
        },
        DiscoveryPortSubstituteError::StateLockPoisoned {
            member: DiscoveryIdentifier::Pex,
        },
    ];
    let member_errors = [
        (
            DiscoverySubstituteMemberError::OuterEdgeFault {
                member: DiscoveryIdentifier::Dht,
                fault: DiscoveryOuterEdgeFault::RemoteTargetRefusal,
                invocation_sequence: 3,
            },
            DiscoveryIdentifier::Dht,
            Some(DiscoveryOuterEdgeFault::RemoteTargetRefusal),
            false,
            "remote_target_refusal",
        ),
        (
            DiscoverySubstituteMemberError::InvalidSeededChainLocator {
                member: DiscoveryIdentifier::SeederMap,
                invocation_sequence: 4,
                offending_form: root_form,
            },
            DiscoveryIdentifier::SeederMap,
            None,
            false,
            "seeder_map",
        ),
        (
            DiscoverySubstituteMemberError::MalformedSeededChainLocator {
                member: DiscoveryIdentifier::SeederMap,
                invocation_sequence: 5,
                locator_error: SwarmLocatorsError::AllZeroBtih,
            },
            DiscoveryIdentifier::SeederMap,
            None,
            true,
            "seeder_map",
        ),
        (
            DiscoverySubstituteMemberError::SeededChainLocatorTargetMismatch {
                member: DiscoveryIdentifier::SeederMap,
                invocation_sequence: 6,
                expected_root: root_a,
                actual_root: root_b,
            },
            DiscoveryIdentifier::SeederMap,
            None,
            false,
            "ct_merkle_512_4k_v1",
        ),
        (
            DiscoverySubstituteMemberError::OversizedInjectionAtHardCeiling {
                member: DiscoveryIdentifier::Tracker,
                invocation_sequence: 7,
                effective_limit: 256,
            },
            DiscoveryIdentifier::Tracker,
            None,
            false,
            "256",
        ),
        (
            DiscoverySubstituteMemberError::MalformedCandidateGenerationFailed {
                member: DiscoveryIdentifier::Local,
                invocation_sequence: 8,
                deterministic_seed: 77,
            },
            DiscoveryIdentifier::Local,
            None,
            false,
            "77",
        ),
        (
            DiscoverySubstituteMemberError::StateLockPoisoned {
                member: DiscoveryIdentifier::Pex,
            },
            DiscoveryIdentifier::Pex,
            None,
            false,
            "pex",
        ),
    ];
    let contract_err = build_discovery_port_contract_error(DiscoveryPortContractErrorOverrides {
        failed_check: Some(DiscoveryPortContractCheck::OuterEdgeFaultAttribution),
        member: Some(DiscoveryIdentifier::SeederMap),
        diagnostic: Some(String::from("missing opaque source")),
    });

    // Act
    let sub_results: Vec<_> = sub_errors
        .iter()
        .map(|err| (err.source().is_some(), err.to_string()))
        .collect();
    let member_results: Vec<_> = member_errors
        .iter()
        .map(|(err, ..)| {
            (
                err.member(),
                err.outer_edge_fault(),
                err.source().is_some(),
                err.to_string(),
            )
        })
        .collect();
    let contract_has_source = contract_err.source().is_some();
    let contract_rendered = contract_err.to_string();

    // Assert
    for (has_source, rendered) in &sub_results {
        assert!(!has_source);
        assert!(!rendered.is_empty());
    }
    assert!(sub_results[0].1.contains("outer_edge_fault"));
    assert!(sub_results[1].1.contains("service_mode"));
    assert!(sub_results[8].1.contains("pex"));

    for ((_, expected_member, expected_fault, has_source, expected_substr), (m, f, s, rendered)) in
        member_errors.iter().zip(member_results)
    {
        assert_eq!(m, *expected_member);
        assert_eq!(f, *expected_fault);
        assert_eq!(s, *has_source);
        assert!(rendered.contains(expected_substr));
    }
    assert!(!contract_has_source);
    assert!(contract_rendered.contains("outer_edge_fault_attribution"));
    assert!(contract_rendered.contains("seeder_map"));
    assert!(contract_rendered.contains("missing opaque source"));
} // error_projections_source_chains_and_display_diagnostics_follow_contract
