//! Unit tests for [`super::run_discovery_port_contract`] covering full `Dht` and `SeederMap` success and all five [`super::DiscoveryPortContractCheck`] failure stages plus `mock_run_discovery_port_contract` (`SW-02`).

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind};

use crate::acceptance::{
    SeederMapChainServiceFormsOverrides, build_seeder_map_chain_service_forms,
};
use crate::call::IDiscoveryContractFixture;
use crate::declaration::{
    DiscoveryDeclarationOverrides, DiscoveryIdentifier, DiscoveryInnerServiceExpectation,
    DiscoveryLocatorQueryForm, SeederMapInnerChainReadExpectationOverrides,
    build_discovery_declaration, build_seeder_map_inner_chain_read_expectation,
};
use crate::port::IDiscoveryPort;

use super::test_helpers::{
    AlwaysAcceptingConsumerBrokenPort, FaultyContractHarness, FaultyHarnessMode,
    poll_port_contract_future,
};
use super::{
    DiscoveryPortContractCheck, DiscoveryPortContractDepsOverrides, DiscoveryPortContractFn,
    DiscoveryPortContractParamsOverrides, DiscoveryPortContractPayloadOverrides,
    DiscoveryPortSubstitute, DiscoveryPortSubstituteOverrides,
    DiscoveryPortSubstituteStateParamsOverrides, DiscoverySubstituteServiceState,
    IDiscoveryPortContractHarness, build_discovery_port_contract_deps,
    build_discovery_port_contract_params, build_discovery_port_contract_payload,
    build_discovery_port_substitute, build_discovery_port_substitute_state_params,
    mock_run_discovery_port_contract, run_discovery_port_contract,
};

fn deps_from_substitute(sub: Arc<DiscoveryPortSubstitute>) -> super::DiscoveryPortContractDeps {
    let port_arc = Arc::clone(&sub);
    let fixture_arc = Arc::clone(&sub);
    let port: Arc<dyn IDiscoveryPort> = port_arc;
    let fixture: Arc<dyn IDiscoveryContractFixture> = fixture_arc;
    let harness: Arc<dyn IDiscoveryPortContractHarness> = sub;
    build_discovery_port_contract_deps(port, fixture, harness, DiscoveryPortContractDepsOverrides)
}

/// Covers: SW-02@v2, BRANCH-PORT-CONTRACT-SUCCESS
/// Contract: run_discovery_port_contract executes all five DiscoveryPortContractCheck stages against compliant Dht and SeederMap DiscoveryPortSubstitute instances, restores ResetAvailable, conserves total_cases_verified via checked addition, and matches DiscoveryPortContractFn alongside mock_run_discovery_port_contract.
/// Arrange: a compliant Dht DiscoveryPortSubstitute (RootOnly BitTorrentV1, FieldFrame) and a compliant SeederMap DiscoveryPortSubstitute (DeploymentCiphertext BitTorrentV1, FieldFrame, SeederMapChainServiceForms), plus function-pointer assignments to DiscoveryPortContractFn.
/// Act: invoke run_discovery_port_contract on both substitutes and invoke mock_run_discovery_port_contract.
/// Assert: both substitutes resolve Ok with positive producer, consumer, and stateful/resilience counts summing to total_cases_verified, final active_state is Available, and mock_run_discovery_port_contract resolves Ok.
#[test]
fn run_discovery_port_contract_succeeds_for_dht_and_seeder_map_substitutes() {
    // Arrange
    let prod_fn: DiscoveryPortContractFn = run_discovery_port_contract;
    let mock_fn: DiscoveryPortContractFn = mock_run_discovery_port_contract;

    let dht_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Dht),
        ..DiscoveryDeclarationOverrides::default()
    });
    let dht_sub = Arc::new(DiscoveryPortSubstitute::new_in_state(
        build_discovery_port_substitute_state_params(DiscoveryPortSubstituteStateParamsOverrides {
            declaration: Some(dht_decl.clone()),
            ..DiscoveryPortSubstituteStateParamsOverrides::default()
        }),
    ));
    let dht_deps = deps_from_substitute(Arc::clone(&dht_sub));
    let dht_params = build_discovery_port_contract_params(DiscoveryPortContractParamsOverrides {
        declaration: Some(dht_decl),
        seeder_map_chain_service: Some(None),
        cases_per_accepted_form: Some(1),
    });
    let dht_payload =
        build_discovery_port_contract_payload(DiscoveryPortContractPayloadOverrides::default());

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
        supported_output_codecs: Some(BTreeSet::from([SwarmCodecKind::FieldFrame])),
        inner_service_expectation: Some(DiscoveryInnerServiceExpectation::SeederMapChainLocators(
            build_seeder_map_inner_chain_read_expectation(
                SeederMapInnerChainReadExpectationOverrides::default(),
            ),
        )),
        ..DiscoveryDeclarationOverrides::default()
    });
    let seeder_sub = Arc::new(DiscoveryPortSubstitute::new_in_state(
        build_discovery_port_substitute_state_params(DiscoveryPortSubstituteStateParamsOverrides {
            declaration: Some(seeder_decl.clone()),
            ..DiscoveryPortSubstituteStateParamsOverrides::default()
        }),
    ));
    let seeder_deps = deps_from_substitute(Arc::clone(&seeder_sub));
    let seeder_params =
        build_discovery_port_contract_params(DiscoveryPortContractParamsOverrides {
            declaration: Some(seeder_decl),
            seeder_map_chain_service: Some(Some(build_seeder_map_chain_service_forms(
                SeederMapChainServiceFormsOverrides::default(),
            ))),
            cases_per_accepted_form: Some(1),
        });
    let seeder_payload =
        build_discovery_port_contract_payload(DiscoveryPortContractPayloadOverrides::default());

    // Act
    let dht_ok =
        poll_port_contract_future(prod_fn(&dht_deps, dht_params.clone(), dht_payload.clone()))
            .expect("Dht substitute passes full port contract");
    let seeder_ok = poll_port_contract_future(prod_fn(&seeder_deps, seeder_params, seeder_payload))
        .expect("SeederMap substitute passes full port contract");
    let mock_ok = poll_port_contract_future(mock_fn(&dht_deps, dht_params, dht_payload))
        .expect("mock_run_discovery_port_contract resolves Ok");

    // Assert
    assert!(dht_ok.producer_cases_verified > 0);
    assert!(dht_ok.consumer_cases_verified > 0);
    assert!(dht_ok.stateful_and_resilience_cases_verified >= 15);
    assert_eq!(
        dht_ok.total_cases_verified,
        dht_ok
            .producer_cases_verified
            .saturating_add(dht_ok.consumer_cases_verified)
            .saturating_add(dht_ok.stateful_and_resilience_cases_verified)
    );
    assert_eq!(
        dht_sub.snapshot().expect("dht snap").active_state,
        DiscoverySubstituteServiceState::Available
    );
    assert!(seeder_ok.producer_cases_verified > 0);
    assert!(seeder_ok.consumer_cases_verified > 0);
    assert!(seeder_ok.stateful_and_resilience_cases_verified >= 15);
    assert_eq!(
        seeder_ok.total_cases_verified,
        seeder_ok
            .producer_cases_verified
            .saturating_add(seeder_ok.consumer_cases_verified)
            .saturating_add(seeder_ok.stateful_and_resilience_cases_verified)
    );
    assert_eq!(
        seeder_sub.snapshot().expect("seeder snap").active_state,
        DiscoverySubstituteServiceState::Available
    );
    assert_eq!(mock_ok.total_cases_verified, 3);
} // run_discovery_port_contract_succeeds_for_dht_and_seeder_map_substitutes

/// Covers: SW-02@v2, BRANCH-PORT-CONTRACT-PRODUCER-FAILURE
/// Contract: when run_discovery_producer_contract fails, run_discovery_port_contract maps the violation to DiscoveryPortContractError under DiscoveryPortContractCheck::ProducerConformance carrying params.declaration.identifier().
/// Arrange: a SeederMap substitute invoked with seeder_map_chain_service: None so producer PreRunAcceptance fails.
/// Act: invoke run_discovery_port_contract and poll to completion.
/// Assert: outcome is Err(DiscoveryPortContractError) with failed_check == ProducerConformance, member == SeederMap, and non-empty secret-free diagnostic.
#[test]
fn run_discovery_port_contract_reports_producer_conformance_failure() {
    // Arrange
    let deploy_form = DiscoveryLocatorQueryForm::DeploymentCiphertext {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let seeder_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::SeederMap),
        accepted_query_forms: Some(BTreeSet::from([deploy_form])),
        inner_service_expectation: Some(DiscoveryInnerServiceExpectation::SeederMapChainLocators(
            build_seeder_map_inner_chain_read_expectation(
                SeederMapInnerChainReadExpectationOverrides::default(),
            ),
        )),
        ..DiscoveryDeclarationOverrides::default()
    });
    let sub = Arc::new(build_discovery_port_substitute(
        DiscoveryPortSubstituteOverrides {
            declaration: Some(seeder_decl.clone()),
            ..DiscoveryPortSubstituteOverrides::default()
        },
    ));
    let deps = deps_from_substitute(sub);
    let params = build_discovery_port_contract_params(DiscoveryPortContractParamsOverrides {
        declaration: Some(seeder_decl),
        seeder_map_chain_service: Some(None),
        cases_per_accepted_form: Some(1),
    });
    let payload =
        build_discovery_port_contract_payload(DiscoveryPortContractPayloadOverrides::default());

    // Act
    let err = poll_port_contract_future(run_discovery_port_contract(&deps, params, payload))
        .expect_err("missing SeederMap chain service fails producer stage");

    // Assert
    assert_eq!(
        err.failed_check,
        DiscoveryPortContractCheck::ProducerConformance
    );
    assert_eq!(err.member, DiscoveryIdentifier::SeederMap);
    assert!(!err.diagnostic.is_empty());
} // run_discovery_port_contract_reports_producer_conformance_failure

/// Covers: SW-02@v2, BRANCH-PORT-CONTRACT-CONSUMER-FAILURE
/// Contract: when producer conformance succeeds and run_discovery_consumer_contract fails, run_discovery_port_contract maps the violation to DiscoveryPortContractError under DiscoveryPortContractCheck::ConsumerAndBoundaryRefusals.
/// Arrange: an AlwaysAcceptingConsumerBrokenPort wrapping a compliant Dht DiscoveryPortSubstitute so producer checks pass while consumer UnselectedMemberAndResumeGuard fails.
/// Act: invoke run_discovery_port_contract and poll to completion.
/// Assert: outcome is Err(DiscoveryPortContractError) with failed_check == ConsumerAndBoundaryRefusals, member == Dht, and non-empty diagnostic.
#[test]
fn run_discovery_port_contract_reports_consumer_refusal_failure() {
    // Arrange
    let dht_decl = build_discovery_declaration(DiscoveryDeclarationOverrides::default());
    let sub = Arc::new(build_discovery_port_substitute(
        DiscoveryPortSubstituteOverrides {
            declaration: Some(dht_decl.clone()),
            ..DiscoveryPortSubstituteOverrides::default()
        },
    ));
    let broken_port: Arc<dyn IDiscoveryPort> = Arc::new(AlwaysAcceptingConsumerBrokenPort {
        inner: Arc::clone(&sub),
        declaration: dht_decl.clone(),
    });
    let fixture_arc = Arc::clone(&sub);
    let fixture: Arc<dyn IDiscoveryContractFixture> = fixture_arc;
    let harness: Arc<dyn IDiscoveryPortContractHarness> = sub;
    let deps = build_discovery_port_contract_deps(
        broken_port,
        fixture,
        harness,
        DiscoveryPortContractDepsOverrides,
    );
    let params = build_discovery_port_contract_params(DiscoveryPortContractParamsOverrides {
        declaration: Some(dht_decl),
        seeder_map_chain_service: Some(None),
        cases_per_accepted_form: Some(1),
    });
    let payload =
        build_discovery_port_contract_payload(DiscoveryPortContractPayloadOverrides::default());

    // Act
    let err = poll_port_contract_future(run_discovery_port_contract(&deps, params, payload))
        .expect_err("broken unselected-member guard fails consumer stage");

    // Assert
    assert_eq!(
        err.failed_check,
        DiscoveryPortContractCheck::ConsumerAndBoundaryRefusals
    );
    assert_eq!(err.member, DiscoveryIdentifier::Dht);
    assert!(!err.diagnostic.is_empty());
} // run_discovery_port_contract_reports_consumer_refusal_failure

/// Covers: SW-02@v2, BRANCH-PORT-CONTRACT-STATEFUL-SWARM-FAILURE, BRANCH-PORT-CONTRACT-OUTER-EDGE-FAULT-FAILURE, BRANCH-PORT-CONTRACT-SIBLING-RESILIENCE-FAILURE
/// Contract: failures in stateful swarm announcement, outer-edge fault attribution, or non-authoritative sibling resilience (including final ResetAvailable failure) halt at the exact corresponding DiscoveryPortContractCheck variant with canonical secret-free diagnostics.
/// Arrange: three FaultyContractHarness wrappers around compliant Dht substitutes using RefuseAnnouncedSwarm, IgnoreOuterEdgeFault, and FailFinalResetAfterAllFaults.
/// Act: invoke run_discovery_port_contract on all three faulty harnesses and poll each to completion.
/// Assert: RefuseAnnouncedSwarm fails EmptySwarmAndStatefulAnnouncement, IgnoreOuterEdgeFault fails OuterEdgeFaultAttribution naming transport_unavailable, and FailFinalResetAfterAllFaults fails NonAuthoritativeSiblingResilience.
#[test]
fn run_discovery_port_contract_reports_stateful_fault_and_resilience_stage_failures() {
    // Arrange
    let dht_decl = build_discovery_declaration(DiscoveryDeclarationOverrides::default());
    let cases = [
        (
            FaultyHarnessMode::RefuseAnnouncedSwarm,
            DiscoveryPortContractCheck::EmptySwarmAndStatefulAnnouncement,
            "applied",
        ),
        (
            FaultyHarnessMode::IgnoreOuterEdgeFault,
            DiscoveryPortContractCheck::OuterEdgeFaultAttribution,
            "transport_unavailable",
        ),
        (
            FaultyHarnessMode::FailFinalResetAfterAllFaults,
            DiscoveryPortContractCheck::NonAuthoritativeSiblingResilience,
            "reset",
        ),
    ];

    // Act
    let mut outcomes = Vec::with_capacity(cases.len());
    for (mode, expected_check, expected_substr) in cases {
        let sub = Arc::new(build_discovery_port_substitute(
            DiscoveryPortSubstituteOverrides {
                declaration: Some(dht_decl.clone()),
                ..DiscoveryPortSubstituteOverrides::default()
            },
        ));
        let port_arc = Arc::clone(&sub);
        let fixture_arc = Arc::clone(&sub);
        let port: Arc<dyn IDiscoveryPort> = port_arc;
        let fixture: Arc<dyn IDiscoveryContractFixture> = fixture_arc;
        let harness: Arc<dyn IDiscoveryPortContractHarness> = Arc::new(FaultyContractHarness {
            inner: sub,
            mode,
            reset_calls: AtomicUsize::new(0),
        });
        let deps = build_discovery_port_contract_deps(
            port,
            fixture,
            harness,
            DiscoveryPortContractDepsOverrides,
        );
        let params = build_discovery_port_contract_params(DiscoveryPortContractParamsOverrides {
            declaration: Some(dht_decl.clone()),
            seeder_map_chain_service: Some(None),
            cases_per_accepted_form: Some(1),
        });
        let payload =
            build_discovery_port_contract_payload(DiscoveryPortContractPayloadOverrides::default());

        let err = poll_port_contract_future(run_discovery_port_contract(&deps, params, payload))
            .expect_err("faulty harness fails target check");
        outcomes.push((err, expected_check, expected_substr));
    }

    // Assert
    for (err, expected_check, expected_substr) in outcomes {
        assert_eq!(err.failed_check, expected_check);
        assert_eq!(err.member, DiscoveryIdentifier::Dht);
        assert!(
            err.diagnostic
                .to_ascii_lowercase()
                .contains(expected_substr),
            "expected '{}' in diagnostic '{}'",
            expected_substr,
            err.diagnostic
        );
    }
} // run_discovery_port_contract_reports_stateful_fault_and_resilience_stage_failures
