//! Unit tests for [`super::run_discovery_producer_contract`] and [`super::run_discovery_consumer_contract`] across compliant adapters, `SeederMap` chain-service fixtures, persisted regression replay, and shrinking violation detection (`SW-02`).

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::sync::Arc;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::swarm_locators::{
    CandidatePeerPolicy, DecodeSwarmLocatorParams, MerkleStreamLocatorViewOverrides,
    SwarmCodecKind, SwarmLocatorKind, SwarmLocatorPayloadView,
    SwarmLocatorProductConstructorParamsOverrides, SwarmLocatorTargetView,
    SwarmLocatorViewOverrides, arb_malformed_swarm_locator_product_for_form,
    build_merkle_stream_locator_view, build_swarm_locator_product, build_swarm_locator_view,
};

use crate::acceptance::{
    SeederMapChainServiceFormsOverrides, build_seeder_map_chain_service_forms,
};
use crate::declaration::{
    DiscoveryDeclarationOverrides, DiscoveryIdentifier, DiscoveryInnerServiceExpectation,
    DiscoveryLocatorQueryForm, SeederMapInnerChainReadExpectationOverrides,
    build_discovery_declaration, build_seeder_map_inner_chain_read_expectation,
};
use crate::port::IDiscoveryPort;

use super::test_reference_port::{
    RecordingContractFixture, ReferenceCompliantDiscoveryPort, ReferenceContractFault,
};
use super::test_telemetry_harness::{poll_consumer_contract_future, poll_producer_contract_future};
use super::{
    DiscoveryConsumerContractCheck, DiscoveryConsumerContractDepsOverrides,
    DiscoveryConsumerContractParamsOverrides, DiscoveryConsumerContractPayloadOverrides,
    DiscoveryConsumerRegressionCaseOverrides, DiscoveryConsumerRegressionSubject,
    DiscoveryProducerContractCheck, DiscoveryProducerContractDepsOverrides,
    DiscoveryProducerContractParamsOverrides, DiscoveryProducerContractPayloadOverrides,
    DiscoveryProducerRegressionCaseOverrides, IDiscoveryContractFixture,
    build_discovery_consumer_contract_deps, build_discovery_consumer_contract_params,
    build_discovery_consumer_contract_payload, build_discovery_consumer_regression_case,
    build_discovery_producer_contract_deps, build_discovery_producer_contract_params,
    build_discovery_producer_contract_payload, build_discovery_producer_regression_case,
    run_discovery_consumer_contract, run_discovery_producer_contract,
};

/// Covers: SW-02, BRANCH-PRODUCER-CONTRACT-SUCCESS
/// Contract: when every replayed DiscoveryProducerRegressionCase, boundary sample, multi-homed locator tuple, and seeded proptest sample passes accept_discovery, fixture seeding, IDiscoveryPort::invoke, MemberBatchReceipt, CandidatePeerProduct::decode_receipt, attribution, and call_discovery conformance, run_discovery_producer_contract returns Ok(DiscoveryProducerContractSuccessReturn) with checked case counts.
/// Arrange: a compliant Dht ReferenceCompliantDiscoveryPort accepting RootOnly BitTorrentV1 and MerkleStreamNative forms across FieldFrame and EvmAbi with a persisted regression case, plus a compliant SeederMap port with SeederMapChainServiceForms and RecordingContractFixture.
/// Act: invoke run_discovery_producer_contract on both Dht and SeederMap configurations and poll both sendable futures to completion.
/// Assert: Dht resolves Ok(cases_verified >= 8), SeederMap resolves Ok(cases_verified >= 4), and both RecordingContractFixture instances record seeded query invocations.
#[test]
fn run_discovery_producer_contract_succeeds_for_compliant_dht_and_seeder_map_ports() {
    // Arrange
    let root_bt_form = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let root_ms_form = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::MerkleStreamNative,
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let dht_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Dht),
        accepted_query_forms: Some(BTreeSet::from([root_bt_form, root_ms_form])),
        supported_output_codecs: Some(BTreeSet::from([
            SwarmCodecKind::FieldFrame,
            SwarmCodecKind::EvmAbi,
        ])),
        ..DiscoveryDeclarationOverrides::default()
    });
    let dht_port: Arc<dyn IDiscoveryPort> = Arc::new(ReferenceCompliantDiscoveryPort::new(
        dht_decl.clone(),
        ReferenceContractFault::None,
    ));
    let dht_fixture = Arc::new(RecordingContractFixture::new(false));
    let dht_fixture_dyn: Arc<dyn IDiscoveryContractFixture> = dht_fixture.clone();
    let dht_deps = build_discovery_producer_contract_deps(
        dht_port,
        dht_fixture_dyn,
        DiscoveryProducerContractDepsOverrides,
    );
    let dht_params =
        build_discovery_producer_contract_params(DiscoveryProducerContractParamsOverrides {
            declaration: Some(dht_decl),
            seeder_map_chain_service: Some(None),
            cases_per_accepted_form: Some(1),
        });
    let dht_payload =
        build_discovery_producer_contract_payload(DiscoveryProducerContractPayloadOverrides {
            regression_cases: Some(vec![build_discovery_producer_regression_case(
                DiscoveryProducerRegressionCaseOverrides {
                    query_form: Some(root_bt_form),
                    ..DiscoveryProducerRegressionCaseOverrides::default()
                },
            )]),
            ..DiscoveryProducerContractPayloadOverrides::default()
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
        supported_output_codecs: Some(BTreeSet::from([SwarmCodecKind::FieldFrame])),
        inner_service_expectation: Some(DiscoveryInnerServiceExpectation::SeederMapChainLocators(
            build_seeder_map_inner_chain_read_expectation(
                SeederMapInnerChainReadExpectationOverrides::default(),
            ),
        )),
        ..DiscoveryDeclarationOverrides::default()
    });
    let seeder_port: Arc<dyn IDiscoveryPort> = Arc::new(ReferenceCompliantDiscoveryPort::new(
        seeder_decl.clone(),
        ReferenceContractFault::None,
    ));
    let seeder_fixture = Arc::new(RecordingContractFixture::new(false));
    let seeder_fixture_dyn: Arc<dyn IDiscoveryContractFixture> = seeder_fixture.clone();
    let seeder_deps = build_discovery_producer_contract_deps(
        seeder_port,
        seeder_fixture_dyn,
        DiscoveryProducerContractDepsOverrides,
    );
    let seeder_params =
        build_discovery_producer_contract_params(DiscoveryProducerContractParamsOverrides {
            declaration: Some(seeder_decl),
            seeder_map_chain_service: Some(Some(build_seeder_map_chain_service_forms(
                SeederMapChainServiceFormsOverrides::default(),
            ))),
            cases_per_accepted_form: Some(1),
        });
    let seeder_payload = build_discovery_producer_contract_payload(
        DiscoveryProducerContractPayloadOverrides::default(),
    );

    // Act
    let dht_outcome = poll_producer_contract_future(run_discovery_producer_contract(
        &dht_deps,
        dht_params,
        dht_payload,
    ));
    let seeder_outcome = poll_producer_contract_future(run_discovery_producer_contract(
        &seeder_deps,
        seeder_params,
        seeder_payload,
    ));

    // Assert
    let dht_success = dht_outcome.expect("compliant Dht passes producer contract");
    let seeder_success = seeder_outcome.expect("compliant SeederMap passes producer contract");
    assert!(dht_success.cases_verified >= 8);
    assert!(seeder_success.cases_verified >= 4);
    assert!(dht_fixture.recorded_count() > 0);
    assert!(seeder_fixture.recorded_count() > 0);
} // run_discovery_producer_contract_succeeds_for_compliant_dht_and_seeder_map_ports

/// Covers: SW-02, BRANCH-PRODUCER-CONTRACT-VIOLATION
/// Contract: when a producer-contract evaluation fails PreRunAcceptance, PortInvokeSucceeded, BatchReceiptAccepted, CandidateReceiptDecoded, SourceAndRootAttribution, or FamilyCallOutputConformance, run_discovery_producer_contract halts at the violated DiscoveryProducerContractCheck and returns DiscoveryProducerContractError naming params.declaration.identifier() and minimal regression_case.
/// Arrange: six faulty producer setups covering all six DiscoveryProducerContractCheck variants: SeederMap missing chain-service forms, AlwaysPortFailure, SpoofedBatchOutputSource, MalformedCandidateEncoding, WrongCandidateObjectRoot, and ObservedUnfiltered emitting bogon 0.0.0.1:6881.
/// Act: invoke run_discovery_producer_contract on all six faulty setups and poll each future to completion.
/// Assert: each run records Some(regression_case) matching its accepted query_form, FieldFrame output codec, LocalNetwork policy, and valid single-locator query, and fails with the whole expected DiscoveryProducerContractError.
#[test]
fn run_discovery_producer_contract_reports_exact_violated_check_and_regression_case() {
    // Arrange
    let root_form = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let deploy_form = DiscoveryLocatorQueryForm::DeploymentCiphertext {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let seeder_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::SeederMap),
        accepted_query_forms: Some(BTreeSet::from([deploy_form])),
        supported_output_codecs: Some(BTreeSet::from([SwarmCodecKind::FieldFrame])),
        inner_service_expectation: Some(DiscoveryInnerServiceExpectation::SeederMapChainLocators(
            build_seeder_map_inner_chain_read_expectation(
                SeederMapInnerChainReadExpectationOverrides::default(),
            ),
        )),
        ..DiscoveryDeclarationOverrides::default()
    });
    let observed_dht_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Dht),
        accepted_query_forms: Some(BTreeSet::from([root_form])),
        emission_policy: Some(CandidatePeerPolicy::ObservedUnfiltered),
        supported_output_codecs: Some(BTreeSet::from([SwarmCodecKind::FieldFrame])),
        ..DiscoveryDeclarationOverrides::default()
    });
    let fixture: Arc<dyn IDiscoveryContractFixture> =
        Arc::new(RecordingContractFixture::new(false));
    let payload = build_discovery_producer_contract_payload(
        DiscoveryProducerContractPayloadOverrides::default(),
    );

    let cases = vec![
        (
            "pre_run_acceptance_missing_chain_service",
            seeder_decl,
            None,
            ReferenceContractFault::None,
            DiscoveryProducerContractCheck::PreRunAcceptance,
            DiscoveryIdentifier::SeederMap,
        ),
        (
            "port_invoke_succeeded_port_failure",
            observed_dht_decl.clone(),
            None,
            ReferenceContractFault::AlwaysPortFailure,
            DiscoveryProducerContractCheck::PortInvokeSucceeded,
            DiscoveryIdentifier::Dht,
        ),
        (
            "batch_receipt_accepted_spoofed_source",
            observed_dht_decl.clone(),
            None,
            ReferenceContractFault::SpoofedBatchOutputSource,
            DiscoveryProducerContractCheck::BatchReceiptAccepted,
            DiscoveryIdentifier::Dht,
        ),
        (
            "candidate_receipt_decoded_malformed_candidate",
            observed_dht_decl.clone(),
            None,
            ReferenceContractFault::MalformedCandidateEncoding,
            DiscoveryProducerContractCheck::CandidateReceiptDecoded,
            DiscoveryIdentifier::Dht,
        ),
        (
            "source_and_root_attribution_wrong_root",
            observed_dht_decl.clone(),
            None,
            ReferenceContractFault::WrongCandidateObjectRoot,
            DiscoveryProducerContractCheck::SourceAndRootAttribution,
            DiscoveryIdentifier::Dht,
        ),
        (
            "family_call_output_conformance_bogon_under_observed_unfiltered",
            observed_dht_decl,
            None,
            ReferenceContractFault::BogonCandidateUnderObservedUnfiltered,
            DiscoveryProducerContractCheck::FamilyCallOutputConformance,
            DiscoveryIdentifier::Dht,
        ),
    ];

    // Act
    let outcomes: Vec<(
        &str,
        super::DiscoveryProducerContractReturn,
        ReferenceContractFault,
        DiscoveryProducerContractCheck,
        DiscoveryIdentifier,
    )> = cases
        .into_iter()
        .map(
            |(label, decl, chain_service, fault, expected_check, expected_member)| {
                let port: Arc<dyn IDiscoveryPort> =
                    Arc::new(ReferenceCompliantDiscoveryPort::new(decl.clone(), fault));
                let deps = build_discovery_producer_contract_deps(
                    port,
                    Arc::clone(&fixture),
                    DiscoveryProducerContractDepsOverrides,
                );
                let params = build_discovery_producer_contract_params(
                    DiscoveryProducerContractParamsOverrides {
                        declaration: Some(decl),
                        seeder_map_chain_service: Some(chain_service),
                        cases_per_accepted_form: Some(1),
                    },
                );
                let outcome = poll_producer_contract_future(run_discovery_producer_contract(
                    &deps,
                    params,
                    payload.clone(),
                ));
                (label, outcome, fault, expected_check, expected_member)
            },
        )
        .collect();

    // Assert
    for (label, outcome, fault, expected_check, expected_member) in outcomes {
        let err = outcome.expect_err(label);
        let expected_form = if expected_member == DiscoveryIdentifier::SeederMap {
            deploy_form
        } else {
            root_form
        };
        let actual_reg = err.regression_case.as_ref();
        let expected = fault.expected_producer_error(
            expected_check,
            expected_member,
            expected_form,
            actual_reg,
        );
        assert_eq!(err, expected, "case failed: {label}");
    }
} // run_discovery_producer_contract_reports_exact_violated_check_and_regression_case

/// Covers: SW-02, BRANCH-CONSUMER-CONTRACT-SUCCESS
/// Contract: when every replayed DiscoveryConsumerRegressionCase, accepted single- and multi-homed query, unaccepted DiscoveryLocatorQueryForm and SwarmCodecKind refusal, unselected member / ResumeByKey / disallowed IdempotencyScopeKind refusal, declared boundary extreme, shrinking malformed SwarmLocatorProduct refusal, and divergent multi-homed MerkleRoot refusal passes, run_discovery_consumer_contract returns Ok(DiscoveryConsumerContractSuccessReturn).
/// Arrange: a compliant Dht port (BitTorrentV1 + MerkleStreamNative RootOnly forms, FieldFrame output codec only) with 3 persisted regression cases (AcceptedQuery, MalformedLocator, DivergentRootTuple), plus a compliant SeederMap port requiring Hard minimum settlement tier.
/// Act: invoke run_discovery_consumer_contract on both Dht and SeederMap setups and poll both sendable futures to completion.
/// Assert: both runs resolve Ok(cases_verified >= 30) and both RecordingContractFixture instances record Some(_) accepted seeds and None refusal-probe seeds.
#[test]
fn run_discovery_consumer_contract_succeeds_for_compliant_dht_and_seeder_map_ports() {
    // Arrange
    let bt_root_form = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let ms_root_form = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::MerkleStreamNative,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let dht_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Dht),
        accepted_query_forms: Some(BTreeSet::from([bt_root_form, ms_root_form])),
        supported_output_codecs: Some(BTreeSet::from([SwarmCodecKind::FieldFrame])),
        ..DiscoveryDeclarationOverrides::default()
    });
    let dht_port: Arc<dyn IDiscoveryPort> = Arc::new(ReferenceCompliantDiscoveryPort::new(
        dht_decl.clone(),
        ReferenceContractFault::None,
    ));
    let dht_fixture = Arc::new(RecordingContractFixture::new(false));
    let dht_fixture_dyn: Arc<dyn IDiscoveryContractFixture> = dht_fixture.clone();
    let dht_deps = build_discovery_consumer_contract_deps(
        dht_port,
        dht_fixture_dyn,
        DiscoveryConsumerContractDepsOverrides,
    );
    let dht_params =
        build_discovery_consumer_contract_params(DiscoveryConsumerContractParamsOverrides {
            declaration: Some(dht_decl),
            seeder_map_chain_service: Some(None),
            cases_per_accepted_form: Some(1),
        });

    let mut det_runner = TestRunner::deterministic();
    let malformed_sample =
        arb_malformed_swarm_locator_product_for_form(bt_root_form.swarm_locator_form())
            .new_tree(&mut det_runner)
            .expect("malformed sample generated")
            .current();
    let primary_locator =
        build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
            form: Some(ms_root_form.swarm_locator_form()),
            view: None,
        });
    let primary_root = *primary_locator
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: ms_root_form.swarm_locator_form(),
        })
        .expect("primary locator decodes")
        .view
        .target
        .object_root();
    let mut alt_bytes = *primary_root.as_bytes();
    alt_bytes[0] ^= 0x01_u8;
    let conflicting_locator =
        build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
            form: Some(ms_root_form.swarm_locator_form()),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                target: Some(SwarmLocatorTargetView::RootOnly {
                    object_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                        bytes: Some(alt_bytes),
                    }),
                }),
                addressing: Some(SwarmLocatorPayloadView::MerkleStreamNative(
                    build_merkle_stream_locator_view(MerkleStreamLocatorViewOverrides::default()),
                )),
            })),
        });

    let dht_payload =
        build_discovery_consumer_contract_payload(DiscoveryConsumerContractPayloadOverrides {
            regression_cases: Some(vec![
                build_discovery_consumer_regression_case(
                    DiscoveryConsumerRegressionCaseOverrides::default(),
                ),
                build_discovery_consumer_regression_case(
                    DiscoveryConsumerRegressionCaseOverrides {
                        subject: Some(DiscoveryConsumerRegressionSubject::MalformedLocator {
                            query_form: bt_root_form,
                            output_codec_kind: SwarmCodecKind::FieldFrame,
                            malformed_locator: malformed_sample,
                        }),
                    },
                ),
                build_discovery_consumer_regression_case(
                    DiscoveryConsumerRegressionCaseOverrides {
                        subject: Some(DiscoveryConsumerRegressionSubject::DivergentRootTuple {
                            query_form: ms_root_form,
                            output_codec_kind: SwarmCodecKind::FieldFrame,
                            primary_locator,
                            conflicting_locator,
                        }),
                    },
                ),
            ]),
            ..DiscoveryConsumerContractPayloadOverrides::default()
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
        supported_output_codecs: Some(BTreeSet::from([SwarmCodecKind::FieldFrame])),
        inner_service_expectation: Some(DiscoveryInnerServiceExpectation::SeederMapChainLocators(
            build_seeder_map_inner_chain_read_expectation(
                SeederMapInnerChainReadExpectationOverrides {
                    minimum_settlement_tier: Some(SettlementTierIdentifier::Hard),
                    ..SeederMapInnerChainReadExpectationOverrides::default()
                },
            ),
        )),
        ..DiscoveryDeclarationOverrides::default()
    });
    let seeder_port: Arc<dyn IDiscoveryPort> = Arc::new(ReferenceCompliantDiscoveryPort::new(
        seeder_decl.clone(),
        ReferenceContractFault::None,
    ));
    let seeder_fixture = Arc::new(RecordingContractFixture::new(false));
    let seeder_fixture_dyn: Arc<dyn IDiscoveryContractFixture> = seeder_fixture.clone();
    let seeder_deps = build_discovery_consumer_contract_deps(
        seeder_port,
        seeder_fixture_dyn,
        DiscoveryConsumerContractDepsOverrides,
    );
    let seeder_params =
        build_discovery_consumer_contract_params(DiscoveryConsumerContractParamsOverrides {
            declaration: Some(seeder_decl),
            seeder_map_chain_service: Some(Some(build_seeder_map_chain_service_forms(
                SeederMapChainServiceFormsOverrides::default(),
            ))),
            cases_per_accepted_form: Some(1),
        });
    let seeder_payload = build_discovery_consumer_contract_payload(
        DiscoveryConsumerContractPayloadOverrides::default(),
    );

    // Act
    let dht_outcome = poll_consumer_contract_future(run_discovery_consumer_contract(
        &dht_deps,
        dht_params,
        dht_payload,
    ));
    let seeder_outcome = poll_consumer_contract_future(run_discovery_consumer_contract(
        &seeder_deps,
        seeder_params,
        seeder_payload,
    ));

    // Assert
    let dht_success = dht_outcome.expect("compliant Dht passes consumer contract");
    let seeder_success = seeder_outcome.expect("compliant SeederMap passes consumer contract");
    assert!(dht_success.cases_verified >= 30);
    assert!(seeder_success.cases_verified >= 30);
    assert!(dht_fixture.saw_some_and_none());
    assert!(seeder_fixture.saw_some_and_none());
} // run_discovery_consumer_contract_succeeds_for_compliant_dht_and_seeder_map_ports

/// Covers: SW-02, BRANCH-CONSUMER-CONTRACT-VIOLATION
/// Contract: when a consumer-contract evaluation encounters a failure in AcceptedFormsSucceed, UnacceptedDescriptorRefusal, UnselectedMemberAndResumeGuard, DeclaredBoundaryExtremes, MalformedLocatorValueRefusal, or DivergentMultiHomedRootRejected, run_discovery_consumer_contract shrinks generated samples and halts with DiscoveryConsumerContractError naming the violated check and minimal regression_case.
/// Arrange: six faulty Dht consumer setups covering all six DiscoveryConsumerContractCheck variants: AlwaysPortFailure, AcceptUnacceptedDescriptors, AcceptUnselectedAndResumeAndScope, RejectAtMaxMultiHomedLocators, AcceptMalformedLocators, and AcceptDivergentMultiHomedRoots.
/// Act: invoke run_discovery_consumer_contract on all six faulty setups and poll each future to completion.
/// Assert: each run verifies its shrunk regression_case variant and locator invariants (AcceptedQuery, MalformedLocator, DivergentRootTuple, or None) and equals the whole expected DiscoveryConsumerContractError.
#[test]
fn run_discovery_consumer_contract_reports_exact_violated_check_and_shrunk_regression_case() {
    // Arrange
    let root_form = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let dht_decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Dht),
        accepted_query_forms: Some(BTreeSet::from([root_form])),
        supported_output_codecs: Some(BTreeSet::from([SwarmCodecKind::FieldFrame])),
        ..DiscoveryDeclarationOverrides::default()
    });
    let fixture: Arc<dyn IDiscoveryContractFixture> =
        Arc::new(RecordingContractFixture::new(false));
    let payload = build_discovery_consumer_contract_payload(
        DiscoveryConsumerContractPayloadOverrides::default(),
    );
    let cases = vec![
        (
            "accepted_forms_succeed_failure",
            ReferenceContractFault::AlwaysPortFailure,
            DiscoveryConsumerContractCheck::AcceptedFormsSucceed,
            true,
        ),
        (
            "unaccepted_descriptor_not_refused",
            ReferenceContractFault::AcceptUnacceptedDescriptors,
            DiscoveryConsumerContractCheck::UnacceptedDescriptorRefusal,
            false,
        ),
        (
            "unselected_or_resume_not_refused",
            ReferenceContractFault::AcceptUnselectedAndResumeAndScope,
            DiscoveryConsumerContractCheck::UnselectedMemberAndResumeGuard,
            false,
        ),
        (
            "declared_boundary_extremes_rejected_at_max_locators",
            ReferenceContractFault::RejectAtMaxMultiHomedLocators,
            DiscoveryConsumerContractCheck::DeclaredBoundaryExtremes,
            false,
        ),
        (
            "malformed_locator_not_refused",
            ReferenceContractFault::AcceptMalformedLocators,
            DiscoveryConsumerContractCheck::MalformedLocatorValueRefusal,
            true,
        ),
        (
            "divergent_multi_homed_root_not_refused",
            ReferenceContractFault::AcceptDivergentMultiHomedRoots,
            DiscoveryConsumerContractCheck::DivergentMultiHomedRootRejected,
            true,
        ),
    ];

    // Act
    let outcomes: Vec<(
        &str,
        super::DiscoveryConsumerContractReturn,
        ReferenceContractFault,
        DiscoveryConsumerContractCheck,
        bool,
    )> = cases
        .into_iter()
        .map(|(label, fault, expected_check, expects_regression)| {
            let port: Arc<dyn IDiscoveryPort> = Arc::new(ReferenceCompliantDiscoveryPort::new(
                dht_decl.clone(),
                fault,
            ));
            let deps = build_discovery_consumer_contract_deps(
                port,
                Arc::clone(&fixture),
                DiscoveryConsumerContractDepsOverrides,
            );
            let params = build_discovery_consumer_contract_params(
                DiscoveryConsumerContractParamsOverrides {
                    declaration: Some(dht_decl.clone()),
                    seeder_map_chain_service: Some(None),
                    cases_per_accepted_form: Some(1),
                },
            );
            let outcome = poll_consumer_contract_future(run_discovery_consumer_contract(
                &deps,
                params,
                payload.clone(),
            ));
            (label, outcome, fault, expected_check, expects_regression)
        })
        .collect();

    // Assert
    for (label, outcome, fault, expected_check, expects_regression) in outcomes {
        let err = outcome.expect_err(label);
        assert_eq!(
            err.regression_case.is_some(),
            expects_regression,
            "case failed: {label}"
        );
        let actual_reg = err.regression_case.as_ref();
        let expected = fault.expected_consumer_error(expected_check, root_form, actual_reg);
        assert_eq!(err, expected, "case failed: {label}");
    }
} // run_discovery_consumer_contract_reports_exact_violated_check_and_shrunk_regression_case
