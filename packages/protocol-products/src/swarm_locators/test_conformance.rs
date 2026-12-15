//! Product-form conformance tests over `proptest` valid form builders, shrinking malformed-encoding generators, and
//! [`run_swarm_locators_form_conformance`].

#![allow(clippy::expect_used, clippy::panic)]

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use super::{
    CandidatePeerForm, DecodeCandidatePeerParamsOverrides,
    DecodeCandidatePeerSuccessReturnOverrides, DecodeSwarmLocatorParamsOverrides,
    DecodeSwarmLocatorSuccessReturnOverrides, DiscoverySourceId, SwarmFormSampleParamsOverrides,
    SwarmLocatorForm, SwarmLocatorProductConstructorParamsOverrides, SwarmLocatorScope,
    SwarmLocatorsConformanceCaseSubject, SwarmLocatorsConformanceCheck,
    SwarmLocatorsConformanceDepsOverrides, SwarmLocatorsConformanceErrorOverrides,
    SwarmLocatorsConformanceFn, SwarmLocatorsConformanceParamsOverrides,
    SwarmLocatorsConformancePayloadOverrides, SwarmLocatorsConformanceSuccessReturnOverrides,
    SwarmLocatorsError, SwarmLocatorsRegressionCaseOverrides, arb_candidate_peer_product,
    arb_malformed_candidate_peer_product, arb_malformed_swarm_locator_product,
    arb_swarm_locator_product, build_candidate_peer_form_samples,
    build_decode_candidate_peer_params, build_decode_candidate_peer_success_return,
    build_decode_swarm_locator_params, build_decode_swarm_locator_success_return,
    build_swarm_form_sample_params, build_swarm_locator_form_samples, build_swarm_locator_product,
    build_swarm_locators_conformance_deps, build_swarm_locators_conformance_error,
    build_swarm_locators_conformance_params, build_swarm_locators_conformance_payload,
    build_swarm_locators_conformance_success_return, build_swarm_locators_regression_case,
    mock_run_swarm_locators_form_conformance, run_swarm_locators_form_conformance,
};

/// Covers: SW-01@v2, SW-02@v2, XA-01@v2, BS20, BRANCH-PROPTEST-VALID-FORM-BUILDERS@v2, BRANCH-PROPTEST-MALFORMED-ENCODING-GENERATORS@v2, BRANCH-FORM-CONFORMANCE-RUNNER-SUCCESS@v2, BRANCH-FORM-CONFORMANCE-RUNNER-VIOLATION@v2
/// Contract: valid proptest strategies and sample batches pass V1-prefixed decode_receipt across all 24 locator forms and 12 peer forms, shrinking malformed generators (empty, unsupported version, wire, and domain mutations) fail decode_receipt, and run_swarm_locators_form_conformance succeeds on compliant fixtures and halts at the violated SwarmLocatorsConformanceCheck.
/// Arrange: seeded proptest runner, sample-batch parameters, default conformance deps/params/payload, violated regression payloads triggering ValidRoundTrip and MalformedRejected, and function mock/builder fixtures.
/// Act: draw valid and malformed samples from arb_*, build sample batches, run run_swarm_locators_form_conformance on valid and violated payloads, and invoke mock_run_swarm_locators_form_conformance.
/// Assert: every drawn valid sample passes decode_receipt, every drawn malformed sample fails decode_receipt, SwarmLocatorsConformanceCheck::ALL exposes all 5 canonical check names, valid conformance run verifies > 300 cases, violated regression payloads return exact SwarmLocatorsConformanceError values, and conformance builders/mock behave consistently.
#[test]
fn proptest_form_builders_malformed_generators_and_conformance_runner_verify_all_forms_and_detect_violations()
 {
    // Arrange
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x73_u8; 32]),
    );
    let valid_locator_strat = arb_swarm_locator_product();
    let malformed_locator_strat = arb_malformed_swarm_locator_product();
    let valid_peer_strat = arb_candidate_peer_product();
    let malformed_peer_strat = arb_malformed_candidate_peer_product();
    let sample_params = build_swarm_form_sample_params(SwarmFormSampleParamsOverrides {
        seeded_cases: Some(2),
        ..Default::default()
    });

    let deps = build_swarm_locators_conformance_deps(SwarmLocatorsConformanceDepsOverrides);
    let params = build_swarm_locators_conformance_params(SwarmLocatorsConformanceParamsOverrides {
        proptest_cases: Some(2),
        ..Default::default()
    });
    let valid_payload = build_swarm_locators_conformance_payload(
        SwarmLocatorsConformancePayloadOverrides::default(),
    );

    let form_a = SwarmLocatorForm::ALL[0];
    let form_b = SwarmLocatorForm::ALL[1];
    let bad_roundtrip_regression =
        build_swarm_locators_regression_case(SwarmLocatorsRegressionCaseOverrides {
            case_label: Some(String::from("violated_locator_regression")),
            expect_valid: Some(true),
            subject: Some(SwarmLocatorsConformanceCaseSubject::SwarmLocator {
                accepted_form: form_b,
                product: build_swarm_locator_product(
                    SwarmLocatorProductConstructorParamsOverrides {
                        form: Some(form_a),
                        view: None,
                    },
                ),
            }),
        });
    let violated_roundtrip_payload =
        build_swarm_locators_conformance_payload(SwarmLocatorsConformancePayloadOverrides {
            regression_cases: Some(vec![bad_roundtrip_regression]),
        });
    let bad_malformed_regression =
        build_swarm_locators_regression_case(SwarmLocatorsRegressionCaseOverrides {
            case_label: Some(String::from("unexpectedly_accepted_malformed_regression")),
            expect_valid: Some(false),
            subject: Some(SwarmLocatorsConformanceCaseSubject::SwarmLocator {
                accepted_form: form_a,
                product: build_swarm_locator_product(
                    SwarmLocatorProductConstructorParamsOverrides {
                        form: Some(form_a),
                        view: None,
                    },
                ),
            }),
        });
    let violated_malformed_payload =
        build_swarm_locators_conformance_payload(SwarmLocatorsConformancePayloadOverrides {
            regression_cases: Some(vec![bad_malformed_regression]),
        });
    let mock_fn: SwarmLocatorsConformanceFn = mock_run_swarm_locators_form_conformance;
    let built_err =
        build_swarm_locators_conformance_error(SwarmLocatorsConformanceErrorOverrides::default());
    let built_loc_ok = build_decode_swarm_locator_success_return(
        DecodeSwarmLocatorSuccessReturnOverrides::default(),
    );
    let built_peer_ok = build_decode_candidate_peer_success_return(
        DecodeCandidatePeerSuccessReturnOverrides::default(),
    );

    // Act
    let check_names: Vec<&'static str> = SwarmLocatorsConformanceCheck::ALL
        .into_iter()
        .map(SwarmLocatorsConformanceCheck::name)
        .collect();
    let locator_samples = build_swarm_locator_form_samples(form_a, sample_params);
    let peer_samples = build_candidate_peer_form_samples(CandidatePeerForm::ALL[0], sample_params);
    let ok_outcome = run_swarm_locators_form_conformance(&deps, params, valid_payload.clone());
    let err_roundtrip_outcome =
        run_swarm_locators_form_conformance(&deps, params, violated_roundtrip_payload);
    let err_malformed_outcome =
        run_swarm_locators_form_conformance(&deps, params, violated_malformed_payload);
    let mock_outcome = mock_fn(&deps, params, valid_payload);

    // Assert
    assert!(locator_samples.len() >= 4);
    assert!(peer_samples.len() >= 7);
    assert_eq!(
        check_names,
        vec![
            "valid_round_trip",
            "deterministic_reencode",
            "empty_encoding_refused",
            "unsupported_version_refused",
            "malformed_rejected",
        ]
    );
    assert!(!built_err.to_string().is_empty());
    assert_eq!(
        built_loc_ok.view.target.scope(),
        SwarmLocatorScope::RootOnly
    );
    assert_eq!(built_peer_ok.view.source_id, DiscoverySourceId::Dht);

    for _ in 0..8 {
        let valid_loc = valid_locator_strat
            .new_tree(&mut runner)
            .expect("valid locator tree")
            .current();
        let loc_form = valid_loc.form();
        assert!(
            valid_loc
                .decode_receipt(build_decode_swarm_locator_params(
                    DecodeSwarmLocatorParamsOverrides {
                        accepted_form: Some(loc_form),
                    }
                ))
                .is_ok()
        );

        let mal_loc = malformed_locator_strat
            .new_tree(&mut runner)
            .expect("malformed locator tree")
            .current();
        let mal_loc_form = mal_loc.form();
        assert!(
            mal_loc
                .decode_receipt(build_decode_swarm_locator_params(
                    DecodeSwarmLocatorParamsOverrides {
                        accepted_form: Some(mal_loc_form),
                    }
                ))
                .is_err()
        );

        let valid_peer = valid_peer_strat
            .new_tree(&mut runner)
            .expect("valid peer tree")
            .current();
        let peer_form = valid_peer.form();
        assert!(
            valid_peer
                .decode_receipt(build_decode_candidate_peer_params(
                    DecodeCandidatePeerParamsOverrides {
                        accepted_form: Some(peer_form),
                    }
                ))
                .is_ok()
        );

        let mal_peer = malformed_peer_strat
            .new_tree(&mut runner)
            .expect("malformed peer tree")
            .current();
        let mal_peer_form = mal_peer.form();
        assert!(
            mal_peer
                .decode_receipt(build_decode_candidate_peer_params(
                    DecodeCandidatePeerParamsOverrides {
                        accepted_form: Some(mal_peer_form),
                    }
                ))
                .is_err()
        );
    }

    let verified = ok_outcome.expect("conformance runner succeeds on valid forms");
    assert!(verified.cases_verified > 300);
    assert_eq!(
        err_roundtrip_outcome,
        Err(build_swarm_locators_conformance_error(
            SwarmLocatorsConformanceErrorOverrides {
                check: Some(SwarmLocatorsConformanceCheck::ValidRoundTrip),
                detail: Some(String::from("violated_locator_regression")),
                decode_error: Some(Some(SwarmLocatorsError::LocatorFormMismatch {
                    expected_form: form_b,
                    actual_form: form_a,
                })),
            }
        ))
    );
    assert_eq!(
        err_malformed_outcome,
        Err(build_swarm_locators_conformance_error(
            SwarmLocatorsConformanceErrorOverrides {
                check: Some(SwarmLocatorsConformanceCheck::MalformedRejected),
                detail: Some(String::from("unexpectedly_accepted_malformed_regression")),
                decode_error: Some(None),
            }
        ))
    );
    assert_eq!(
        mock_outcome,
        Ok(build_swarm_locators_conformance_success_return(
            SwarmLocatorsConformanceSuccessReturnOverrides::default()
        ))
    );
} // proptest_form_builders_malformed_generators_and_conformance_runner_verify_all_forms_and_detect_violations
