//! Unit and form-conformance tests for [`CompatibilitySuiteError`] `Display`/`Error::source` diagnostics, `arb_*` / `arb_malformed_*` / `arb_admitted_*` / `arb_unadmitted_*` `proptest` generators, and [`run_compatibility_suite_conformance`].

#![allow(clippy::expect_used)]

use std::collections::HashSet;
use std::error::Error;

use canonical_codec::field_frame::CanonicalCodecError;
use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestRng, TestRunner};

use crate::credential_forms::{CredentialFormsDomain, CredentialFormsError};
use crate::delivery_statements::{DeliveryStatementsDomain, DeliveryStatementsError};
use crate::deployment_identity::DeploymentIdentityError;
use crate::envelope_and_pop_forms::{EnvelopeFormsDomain, EnvelopeFormsError};
use crate::key_commitment::KeyCommitmentError;
use crate::merkle_commitment::{CommitmentSchemeId, MerkleCommitmentError};
use crate::piece_geometry::PieceGeometryError;
use crate::swarm_locators::SwarmLocatorsError;

use super::mock::make_suite_id_with_fill;
use super::{
    AdmitDeploymentHashCardParamsOverrides, CompatibilityStatementConstructorParamsOverrides,
    CompatibilityStatementFormDescriptor, CompatibilityStatementProduct,
    CompatibilityStatementReceiptParamsOverrides, CompatibilitySuiteConformanceCheck,
    CompatibilitySuiteConformanceDepsOverrides, CompatibilitySuiteConformanceError,
    CompatibilitySuiteConformanceFn, CompatibilitySuiteConformanceParamsOverrides,
    CompatibilitySuiteConformancePayloadOverrides,
    CompatibilitySuiteConformanceSuccessReturnOverrides, CompatibilitySuiteDomain,
    CompatibilitySuiteError, CompatibilitySuiteProductSample,
    CompatibilitySuiteRegressionCaseOverrides, DeploymentHashCardConstructorParamsOverrides,
    DeploymentHashCardFormDescriptor, DeploymentHashCardReceiptParamsOverrides,
    RelatedReleaseAndHashCardPairOverrides, ReleaseCompatibilitySetConstructorParamsOverrides,
    ReleaseCompatibilitySetFormDescriptor, ReleaseCompatibilitySetReceiptParamsOverrides,
    arb_admitted_release_and_hash_card_pair, arb_compatibility_statement_product,
    arb_deployment_hash_card_product, arb_malformed_compatibility_statement_product,
    arb_malformed_deployment_hash_card_product, arb_malformed_release_compatibility_set_product,
    arb_release_compatibility_set_product, arb_unadmitted_release_and_hash_card_pair,
    build_admit_deployment_hash_card_params, build_compatibility_statement_product,
    build_compatibility_statement_receipt_params, build_compatibility_suite_conformance_deps,
    build_compatibility_suite_conformance_params, build_compatibility_suite_conformance_payload,
    build_compatibility_suite_conformance_success_return,
    build_compatibility_suite_regression_case, build_deployment_hash_card_product,
    build_deployment_hash_card_receipt_params, build_related_release_and_hash_card_pair,
    build_release_compatibility_set_product, build_release_compatibility_set_receipt_params,
    mock_run_compatibility_suite_conformance, run_compatibility_suite_conformance,
};

const CONFORMANCE_SEED: [u8; 32] = [0x6C_u8; 32];

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IC-05, IC-09, XA-01, BRANCH-ERROR-DISPLAY-AND-SOURCE-DIAGNOSTIC
/// Contract: CompatibilitySuiteError satisfies Send + Sync + 'static, formats canonical identifier spellings and suite_id summaries with zero raw untrusted payload bytes via Display, and returns Some(inner) from std::error::Error::source for all nine callee-error variants and None for direct variants.
/// Arrange: all nine callee-error variants (CanonicalCodec, DeploymentIdentity, PieceGeometry, MerkleCommitment, KeyCommitment, SwarmLocators, CredentialForms, EnvelopeForms, DeliveryStatements) plus direct variants including UnknownIdentifierName carrying untrusted marker text and StatementNotAdmittedByRelease.
/// Act: check Send + Sync + 'static, format each error via Display, and query Error::source() with downcast_ref recovery on each callee error.
/// Assert: every callee variant downcasts back to its exact inner error, every direct variant returns None from source(), UnknownIdentifierName omits raw untrusted text, and StatementNotAdmittedByRelease renders the rejected suite_id hex summary and canonical statement form name.
#[test]
fn compatibility_suite_error_display_and_error_source_preserve_callee_causes_and_omit_raw_payloads()
{
    // Arrange
    assert_send_sync_static::<CompatibilitySuiteError>();
    let inner_codec = CanonicalCodecError::TruncatedHeader {
        needed_bytes: 32,
        actual_bytes: 0,
    };
    let inner_dep = DeploymentIdentityError::ZeroDeploymentId;
    let inner_geom = PieceGeometryError::UnknownCounterLayoutWireCode { wire_code: 9 };
    let inner_merkle = MerkleCommitmentError::AllZeroMerkleRoot {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
    };
    let inner_key = KeyCommitmentError::ZeroPqKeyCommitment;
    let inner_swarm = SwarmLocatorsError::AllZeroBtih;
    let inner_cred = CredentialFormsError::UnknownWireCode {
        domain: CredentialFormsDomain::CredentialForm,
        wire_code: 77,
    };
    let inner_env = EnvelopeFormsError::UnknownWireCode {
        domain: EnvelopeFormsDomain::EnvelopeAlgebra,
        wire_code: 88,
    };
    let inner_deliv = DeliveryStatementsError::UnknownU8WireCode {
        domain: DeliveryStatementsDomain::VerifierForm,
        wire_code: 99,
    };

    let e_codec = CompatibilitySuiteError::CanonicalCodec(inner_codec.clone());
    let e_dep = CompatibilitySuiteError::DeploymentIdentity(inner_dep.clone());
    let e_geom = CompatibilitySuiteError::PieceGeometry(inner_geom.clone());
    let e_merkle = CompatibilitySuiteError::MerkleCommitment(inner_merkle.clone());
    let e_key = CompatibilitySuiteError::KeyCommitment(inner_key.clone());
    let e_swarm = CompatibilitySuiteError::SwarmLocators(inner_swarm.clone());
    let e_cred = CompatibilitySuiteError::CredentialForms(inner_cred.clone());
    let e_env = CompatibilitySuiteError::EnvelopeForms(inner_env.clone());
    let e_deliv = CompatibilitySuiteError::DeliveryStatements(inner_deliv.clone());

    let untrusted_marker = "RAW_UNTRUSTED_PAYLOAD_MARKER";
    let e_unknown_name = CompatibilitySuiteError::UnknownIdentifierName {
        domain: CompatibilitySuiteDomain::KemConstruction,
        unrecognized_name: untrusted_marker.to_owned(),
    };
    let e_unadmitted = CompatibilitySuiteError::StatementNotAdmittedByRelease {
        rejected_suite_id: make_suite_id_with_fill(0xAB),
        statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
    };

    // Act
    let unknown_text = e_unknown_name.to_string();
    let unadmitted_text = e_unadmitted.to_string();

    // Assert
    assert_eq!(
        e_codec
            .source()
            .and_then(|s| s.downcast_ref::<CanonicalCodecError>()),
        Some(&inner_codec)
    );
    assert_eq!(
        e_dep
            .source()
            .and_then(|s| s.downcast_ref::<DeploymentIdentityError>()),
        Some(&inner_dep)
    );
    assert_eq!(
        e_geom
            .source()
            .and_then(|s| s.downcast_ref::<PieceGeometryError>()),
        Some(&inner_geom)
    );
    assert_eq!(
        e_merkle
            .source()
            .and_then(|s| s.downcast_ref::<MerkleCommitmentError>()),
        Some(&inner_merkle)
    );
    assert_eq!(
        e_key
            .source()
            .and_then(|s| s.downcast_ref::<KeyCommitmentError>()),
        Some(&inner_key)
    );
    assert_eq!(
        e_swarm
            .source()
            .and_then(|s| s.downcast_ref::<SwarmLocatorsError>()),
        Some(&inner_swarm)
    );
    assert_eq!(
        e_cred
            .source()
            .and_then(|s| s.downcast_ref::<CredentialFormsError>()),
        Some(&inner_cred)
    );
    assert_eq!(
        e_env
            .source()
            .and_then(|s| s.downcast_ref::<EnvelopeFormsError>()),
        Some(&inner_env)
    );
    assert_eq!(
        e_deliv
            .source()
            .and_then(|s| s.downcast_ref::<DeliveryStatementsError>()),
        Some(&inner_deliv)
    );
    assert!(e_unknown_name.source().is_none());
    assert!(e_unadmitted.source().is_none());

    assert!(!e_codec.to_string().is_empty());
    assert!(!e_dep.to_string().is_empty());
    assert!(!e_geom.to_string().is_empty());
    assert!(!e_merkle.to_string().is_empty());
    assert!(!e_key.to_string().is_empty());
    assert!(!e_swarm.to_string().is_empty());
    assert!(!e_cred.to_string().is_empty());
    assert!(!e_env.to_string().is_empty());
    assert!(!e_deliv.to_string().is_empty());
    assert!(unknown_text.contains("kem_construction"));
    assert!(!unknown_text.contains(untrusted_marker));
    assert!(unadmitted_text.contains("abababab"));
    assert!(unadmitted_text.contains("compatibility_statement_pure_pq_lattice"));
} // compatibility_suite_error_display_and_error_source_preserve_callee_causes_and_omit_raw_payloads

/// Covers: CR-06, IC-05, IC-09, LI-01, XA-01, BRANCH-PROPTEST-VALID-FORM-AND-RELEASE-ADMISSION-BUILDERS, BRANCH-PROPTEST-MALFORMED-AND-UNADMITTED-GENERATORS
/// Contract: arb_compatibility_statement_product, arb_release_compatibility_set_product, arb_deployment_hash_card_product, and arb_admitted_release_and_hash_card_pair emit samples that always pass decode_receipt and admit_hash_card, while arb_malformed_* and arb_unadmitted_release_and_hash_card_pair emit samples that always fail decode_receipt and admit_hash_card.
/// Arrange: seeded proptest Config (8 cases for aggregate valid strategies; 3 cases per form across all 3 statement forms, 2 release-set forms, and 4 hash-card forms for malformed and unadmitted strategies).
/// Act: execute TestRunner::run over all valid form/pair builders and all malformed/unadmitted generators.
/// Assert: every valid strategy run completes Ok(()) and every malformed and unadmitted strategy run across all closed forms completes Ok(()).
#[test]
fn arb_valid_and_malformed_compatibility_suite_strategies_satisfy_decode_receipt_and_ic09_contracts()
 {
    // Arrange
    let valid_config = Config {
        cases: 8,
        failure_persistence: None,
        ..Config::default()
    };
    let per_form_config = Config {
        cases: 3,
        failure_persistence: None,
        ..Config::default()
    };

    // Act
    let r_valid_stmt = TestRunner::new_with_rng(
        valid_config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(&arb_compatibility_statement_product(), |stmt| {
        stmt.decode_receipt(build_compatibility_statement_receipt_params(
            CompatibilityStatementReceiptParamsOverrides {
                accepted_form: Some(stmt.form_descriptor()),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });

    let r_valid_rel = TestRunner::new_with_rng(
        valid_config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(&arb_release_compatibility_set_product(), |rel| {
        rel.decode_receipt(build_release_compatibility_set_receipt_params(
            ReleaseCompatibilitySetReceiptParamsOverrides {
                accepted_form: Some(rel.form_descriptor()),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });

    let r_valid_hc = TestRunner::new_with_rng(
        valid_config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(&arb_deployment_hash_card_product(), |hc| {
        hc.decode_receipt(build_deployment_hash_card_receipt_params(
            None,
            DeploymentHashCardReceiptParamsOverrides {
                accepted_form: Some(hc.form_descriptor()),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });

    let r_valid_pair = TestRunner::new_with_rng(
        valid_config,
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(&arb_admitted_release_and_hash_card_pair(), |pair| {
        pair.release_set
            .admit_hash_card(build_admit_deployment_hash_card_params(
                &pair.hash_card,
                AdmitDeploymentHashCardParamsOverrides::default(),
            ))
            .map(|_| ())
            .map_err(|e| TestCaseError::fail(e.to_string()))
    });

    let bad_stmt_runs = CompatibilityStatementFormDescriptor::ALL.map(|form| {
        TestRunner::new_with_rng(
            per_form_config.clone(),
            TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
        )
        .run(
            &arb_malformed_compatibility_statement_product(form),
            |stmt| {
                if stmt.form_descriptor() != form
                    || stmt
                        .decode_receipt(build_compatibility_statement_receipt_params(
                            CompatibilityStatementReceiptParamsOverrides {
                                accepted_form: Some(form),
                            },
                        ))
                        .is_ok()
                {
                    return Err(TestCaseError::fail("accepted malformed statement"));
                }
                Ok(())
            },
        )
    });

    let bad_rel_runs = ReleaseCompatibilitySetFormDescriptor::ALL.map(|form| {
        TestRunner::new_with_rng(
            per_form_config.clone(),
            TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
        )
        .run(
            &arb_malformed_release_compatibility_set_product(form),
            |rel| {
                if rel.form_descriptor() != form
                    || rel
                        .decode_receipt(build_release_compatibility_set_receipt_params(
                            ReleaseCompatibilitySetReceiptParamsOverrides {
                                accepted_form: Some(form),
                            },
                        ))
                        .is_ok()
                {
                    return Err(TestCaseError::fail("accepted malformed release set"));
                }
                Ok(())
            },
        )
    });

    let bad_hc_runs = DeploymentHashCardFormDescriptor::ALL.map(|form| {
        TestRunner::new_with_rng(
            per_form_config.clone(),
            TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
        )
        .run(&arb_malformed_deployment_hash_card_product(form), |hc| {
            if hc.form_descriptor() != form
                || hc
                    .decode_receipt(build_deployment_hash_card_receipt_params(
                        None,
                        DeploymentHashCardReceiptParamsOverrides {
                            accepted_form: Some(form),
                        },
                    ))
                    .is_ok()
            {
                return Err(TestCaseError::fail("accepted malformed hash card"));
            }
            Ok(())
        })
    });

    let bad_pair_runs = DeploymentHashCardFormDescriptor::ALL.map(|form| {
        TestRunner::new_with_rng(
            per_form_config.clone(),
            TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
        )
        .run(&arb_unadmitted_release_and_hash_card_pair(form), |pair| {
            if pair
                .release_set
                .admit_hash_card(build_admit_deployment_hash_card_params(
                    &pair.hash_card,
                    AdmitDeploymentHashCardParamsOverrides::default(),
                ))
                .is_ok()
            {
                return Err(TestCaseError::fail(
                    "accepted unadmitted release/hash-card pair",
                ));
            }
            Ok(())
        })
    });

    // Assert
    assert_eq!(r_valid_stmt, Ok(()));
    assert_eq!(r_valid_rel, Ok(()));
    assert_eq!(r_valid_hc, Ok(()));
    assert_eq!(r_valid_pair, Ok(()));
    for run in bad_stmt_runs {
        assert_eq!(run, Ok(()));
    }
    for run in bad_rel_runs {
        assert_eq!(run, Ok(()));
    }
    for run in bad_hc_runs {
        assert_eq!(run, Ok(()));
    }
    for run in bad_pair_runs {
        assert_eq!(run, Ok(()));
    }
} // arb_valid_and_malformed_compatibility_suite_strategies_satisfy_decode_receipt_and_ic09_contracts

/// Covers: CR-06, IC-05, IC-09, LI-01, XA-01, BRANCH-FORM-CONFORMANCE-SUCCESS, BRANCH-FORM-CONFORMANCE-VIOLATION
/// Contract: run_compatibility_suite_conformance satisfies CompatibilitySuiteConformanceFn, replays persisted regressions and boundary fixtures ahead of seeded proptest cases across all 3 statement forms, 2 release-set forms, and 4 hash-card forms, and returns exact CompatibilitySuiteConformanceError variants on decode failure or malformed/unadmitted acceptance.
/// Arrange: conformance deps/params (proptest_cases: 2), valid 4-case regression payload, two violating regression payloads (empty statement under CompatibilityStatementValidRoundTrip and valid statement under CompatibilityStatementMalformedRefusal), synthetic NonDeterministicReencode error value, and mock_run_compatibility_suite_conformance.
/// Act: execute run_compatibility_suite_conformance over valid and violating payloads, invoke mock_run_compatibility_suite_conformance, and inspect CompatibilitySuiteConformanceCheck::ALL and all conformance error variants.
/// Assert: CompatibilitySuiteConformanceCheck::ALL exposes 8 distinct spellings, valid run returns exact cases_verified (4 + 13 + (3*2 + 2*2 + 4*4) * 2 = 69), mock function returns built default success, and violating runs return exact whole ValidSampleDecodeFailed and MalformedOrUnadmittedSampleAccepted errors with non-empty Display text.
#[test]
fn run_compatibility_suite_conformance_verifies_all_forms_and_detects_contract_violations() {
    // Arrange
    let runner_fn: CompatibilitySuiteConformanceFn = run_compatibility_suite_conformance;
    let mock_fn: CompatibilitySuiteConformanceFn = mock_run_compatibility_suite_conformance;
    let deps =
        build_compatibility_suite_conformance_deps(CompatibilitySuiteConformanceDepsOverrides);
    let params = build_compatibility_suite_conformance_params(
        CompatibilitySuiteConformanceParamsOverrides {
            proptest_cases: Some(2),
            seed: Some(CONFORMANCE_SEED),
        },
    );

    let valid_payload = build_compatibility_suite_conformance_payload(
        CompatibilitySuiteConformancePayloadOverrides {
            regression_cases: Some(vec![
                build_compatibility_suite_regression_case(
                    CompatibilitySuiteRegressionCaseOverrides::default(),
                ),
                build_compatibility_suite_regression_case(
                    CompatibilitySuiteRegressionCaseOverrides {
                        check: Some(
                            CompatibilitySuiteConformanceCheck::ReleaseCompatibilitySetValidRoundTrip,
                        ),
                        sample: Some(CompatibilitySuiteProductSample::ReleaseCompatibilitySet(
                            build_release_compatibility_set_product(
                                ReleaseCompatibilitySetConstructorParamsOverrides::default(),
                            ),
                        )),
                    },
                ),
                build_compatibility_suite_regression_case(
                    CompatibilitySuiteRegressionCaseOverrides {
                        check: Some(
                            CompatibilitySuiteConformanceCheck::DeploymentHashCardValidRoundTrip,
                        ),
                        sample: Some(CompatibilitySuiteProductSample::DeploymentHashCard(
                            build_deployment_hash_card_product(
                                DeploymentHashCardConstructorParamsOverrides::default(),
                            ),
                        )),
                    },
                ),
                build_compatibility_suite_regression_case(
                    CompatibilitySuiteRegressionCaseOverrides {
                        check: Some(
                            CompatibilitySuiteConformanceCheck::AdmittedReleaseAndHashCardPairValid,
                        ),
                        sample: Some(CompatibilitySuiteProductSample::ReleaseAndHashCardPair(
                            build_related_release_and_hash_card_pair(
                                RelatedReleaseAndHashCardPairOverrides::default(),
                            ),
                        )),
                    },
                ),
            ]),
        },
    );

    let bad_valid_case =
        build_compatibility_suite_regression_case(CompatibilitySuiteRegressionCaseOverrides {
            check: Some(CompatibilitySuiteConformanceCheck::CompatibilityStatementValidRoundTrip),
            sample: Some(CompatibilitySuiteProductSample::CompatibilityStatement(
                CompatibilityStatementProduct {
                    form_descriptor: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                    encoding: Vec::new(),
                },
            )),
        });

    let bad_malformed_case =
        build_compatibility_suite_regression_case(CompatibilitySuiteRegressionCaseOverrides {
            check: Some(CompatibilitySuiteConformanceCheck::CompatibilityStatementMalformedRefusal),
            sample: Some(CompatibilitySuiteProductSample::CompatibilityStatement(
                build_compatibility_statement_product(
                    CompatibilityStatementConstructorParamsOverrides::default(),
                ),
            )),
        });

    let non_det_err = CompatibilitySuiteConformanceError::NonDeterministicReencode {
        check: CompatibilitySuiteConformanceCheck::CompatibilityStatementValidRoundTrip,
        minimized_regression: Box::new(bad_malformed_case.clone()),
        first_byte_length: 544,
        second_byte_length: 608,
    };

    // Act
    let check_names: HashSet<&'static str> = CompatibilitySuiteConformanceCheck::ALL
        .into_iter()
        .map(CompatibilitySuiteConformanceCheck::name)
        .collect();
    let success_outcome = runner_fn(&deps, params, valid_payload.clone());
    let mock_outcome = mock_fn(&deps, params, valid_payload);
    let decode_fail_outcome = runner_fn(
        &deps,
        params,
        build_compatibility_suite_conformance_payload(
            CompatibilitySuiteConformancePayloadOverrides {
                regression_cases: Some(vec![bad_valid_case.clone()]),
            },
        ),
    );
    let malformed_accept_outcome = runner_fn(
        &deps,
        params,
        build_compatibility_suite_conformance_payload(
            CompatibilitySuiteConformancePayloadOverrides {
                regression_cases: Some(vec![bad_malformed_case.clone()]),
            },
        ),
    );

    // Assert
    assert_eq!(check_names.len(), 8);
    assert_eq!(
        success_outcome,
        Ok(build_compatibility_suite_conformance_success_return(
            CompatibilitySuiteConformanceSuccessReturnOverrides {
                cases_verified: Some(69),
            }
        ))
    );
    assert_eq!(
        mock_outcome,
        Ok(build_compatibility_suite_conformance_success_return(
            CompatibilitySuiteConformanceSuccessReturnOverrides::default(),
        ))
    );

    let expected_decode_err = CompatibilitySuiteConformanceError::ValidSampleDecodeFailed {
        check: CompatibilitySuiteConformanceCheck::CompatibilityStatementValidRoundTrip,
        minimized_regression: Box::new(bad_valid_case),
        error: CompatibilitySuiteError::CanonicalCodec(CanonicalCodecError::TruncatedHeader {
            needed_bytes: 544,
            actual_bytes: 0,
        }),
    };
    let expected_malformed_err =
        CompatibilitySuiteConformanceError::MalformedOrUnadmittedSampleAccepted {
            check: CompatibilitySuiteConformanceCheck::CompatibilityStatementMalformedRefusal,
            minimized_regression: Box::new(bad_malformed_case),
        };

    assert_eq!(decode_fail_outcome, Err(expected_decode_err.clone()));
    assert_eq!(
        malformed_accept_outcome,
        Err(expected_malformed_err.clone())
    );
    assert_eq!(non_det_err, non_det_err.clone());
    assert!(!expected_decode_err.to_string().is_empty());
    assert!(!expected_malformed_err.to_string().is_empty());
    assert!(!non_det_err.to_string().is_empty());
} // run_compatibility_suite_conformance_verifies_all_forms_and_detects_contract_violations
