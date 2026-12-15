//! Execution engine for [`run_swarm_locators_form_conformance`] replaying persisted regression fixtures and
//! `FileFailurePersistence::SourceParallel("proptest-regressions")` ahead of empty-encoding, unsupported-version,
//! boundary, and seeded `proptest` checks.

#![allow(clippy::expect_used)]

use proptest::prelude::BoxedStrategy;
use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};

use crate::merkle_commitment::CommitmentSchemeId;

use super::interface::{SwarmCodecKind, SwarmLocatorEncodingVersion, SwarmLocatorsError};
use super::interface_products::{
    CandidatePeerForm, CandidatePeerProduct, CandidatePeerProductConstructorParams,
    DecodeCandidatePeerParams, DecodeSwarmLocatorParams, SwarmLocatorForm, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParams,
};
use super::mock::{
    CandidatePeerProductConstructorParamsOverrides, DEFAULT_CANDIDATE_PEER_FORM,
    DEFAULT_SWARM_LOCATOR_FORM, SwarmFormSampleParams,
    SwarmLocatorProductConstructorParamsOverrides, build_candidate_peer_product,
    build_swarm_locator_product,
};
use super::mock_conformance::{
    InternalConformanceCountReturn, InternalConformanceStepReturn,
    SwarmLocatorsConformanceCaseSubject, SwarmLocatorsConformanceCheck,
    SwarmLocatorsConformanceDeps, SwarmLocatorsConformanceError, SwarmLocatorsConformanceParams,
    SwarmLocatorsConformancePayload, SwarmLocatorsConformanceReturn,
    SwarmLocatorsConformanceSuccessReturn, SwarmLocatorsRegressionCase,
};
use super::mock_malformed::arb_malformed_swarm_locator_product_for_form;
use super::mock_malformed_peers::arb_malformed_candidate_peer_product_for_form;
use super::mock_proptest::{arb_swarm_locator_product_for_form, build_swarm_locator_form_samples};
use super::mock_proptest_peers::{
    arb_candidate_peer_product_for_form, build_candidate_peer_form_samples,
};

pub(super) fn default_persisted_regression_cases() -> Vec<SwarmLocatorsRegressionCase> {
    let other_locator_form = SwarmLocatorForm::MerkleStreamDeploymentSidecar {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let other_peer_form = CandidatePeerForm::ObservedUnfiltered {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    vec![
        SwarmLocatorsRegressionCase {
            case_label: String::from("persisted_swarm_locator_valid"),
            expect_valid: true,
            subject: SwarmLocatorsConformanceCaseSubject::SwarmLocator {
                accepted_form: DEFAULT_SWARM_LOCATOR_FORM,
                product: build_swarm_locator_product(
                    SwarmLocatorProductConstructorParamsOverrides {
                        form: Some(DEFAULT_SWARM_LOCATOR_FORM),
                        view: None,
                    },
                ),
            },
        },
        SwarmLocatorsRegressionCase {
            case_label: String::from("persisted_swarm_locator_empty_encoding_refusal"),
            expect_valid: false,
            subject: SwarmLocatorsConformanceCaseSubject::SwarmLocator {
                accepted_form: DEFAULT_SWARM_LOCATOR_FORM,
                product: SwarmLocatorProduct {
                    form: DEFAULT_SWARM_LOCATOR_FORM,
                    canonical_bytes: Vec::new(),
                },
            },
        },
        SwarmLocatorsRegressionCase {
            case_label: String::from("persisted_swarm_locator_unsupported_version_refusal"),
            expect_valid: false,
            subject: SwarmLocatorsConformanceCaseSubject::SwarmLocator {
                accepted_form: DEFAULT_SWARM_LOCATOR_FORM,
                product: SwarmLocatorProduct {
                    form: DEFAULT_SWARM_LOCATOR_FORM,
                    canonical_bytes: vec![2_u8, 0xAA_u8],
                },
            },
        },
        SwarmLocatorsRegressionCase {
            case_label: String::from("persisted_swarm_locator_form_mismatch_refusal"),
            expect_valid: false,
            subject: SwarmLocatorsConformanceCaseSubject::SwarmLocator {
                accepted_form: other_locator_form,
                product: build_swarm_locator_product(
                    SwarmLocatorProductConstructorParamsOverrides {
                        form: Some(DEFAULT_SWARM_LOCATOR_FORM),
                        view: None,
                    },
                ),
            },
        },
        SwarmLocatorsRegressionCase {
            case_label: String::from("persisted_candidate_peer_valid"),
            expect_valid: true,
            subject: SwarmLocatorsConformanceCaseSubject::CandidatePeer {
                accepted_form: DEFAULT_CANDIDATE_PEER_FORM,
                product: build_candidate_peer_product(
                    CandidatePeerProductConstructorParamsOverrides {
                        form: Some(DEFAULT_CANDIDATE_PEER_FORM),
                        view: None,
                    },
                ),
            },
        },
        SwarmLocatorsRegressionCase {
            case_label: String::from("persisted_candidate_peer_empty_encoding_refusal"),
            expect_valid: false,
            subject: SwarmLocatorsConformanceCaseSubject::CandidatePeer {
                accepted_form: DEFAULT_CANDIDATE_PEER_FORM,
                product: CandidatePeerProduct {
                    form: DEFAULT_CANDIDATE_PEER_FORM,
                    canonical_bytes: Vec::new(),
                },
            },
        },
        SwarmLocatorsRegressionCase {
            case_label: String::from("persisted_candidate_peer_unsupported_version_refusal"),
            expect_valid: false,
            subject: SwarmLocatorsConformanceCaseSubject::CandidatePeer {
                accepted_form: DEFAULT_CANDIDATE_PEER_FORM,
                product: CandidatePeerProduct {
                    form: DEFAULT_CANDIDATE_PEER_FORM,
                    canonical_bytes: vec![0_u8],
                },
            },
        },
        SwarmLocatorsRegressionCase {
            case_label: String::from("persisted_candidate_peer_form_mismatch_refusal"),
            expect_valid: false,
            subject: SwarmLocatorsConformanceCaseSubject::CandidatePeer {
                accepted_form: other_peer_form,
                product: build_candidate_peer_product(
                    CandidatePeerProductConstructorParamsOverrides {
                        form: Some(DEFAULT_CANDIDATE_PEER_FORM),
                        view: None,
                    },
                ),
            },
        },
    ]
}

fn verify_expected_refusal_bytes<T>(
    same_form: bool,
    raw_bytes: &[u8],
    decoded: Result<T, SwarmLocatorsError>,
    label: &str,
) -> InternalConformanceStepReturn {
    if same_form {
        match raw_bytes.first().copied() {
            None => {
                return match decoded {
                    Err(SwarmLocatorsError::EmptyCanonicalEncoding) => Ok(()),
                    Err(other) => Err(SwarmLocatorsConformanceError {
                        check: SwarmLocatorsConformanceCheck::EmptyEncodingRefused,
                        detail: label.to_owned(),
                        decode_error: Some(other),
                    }),
                    Ok(_) => Err(SwarmLocatorsConformanceError {
                        check: SwarmLocatorsConformanceCheck::EmptyEncodingRefused,
                        detail: label.to_owned(),
                        decode_error: None,
                    }),
                };
            }
            Some(wire_code)
                if SwarmLocatorEncodingVersion::try_from_wire_code(wire_code).is_err() =>
            {
                return match decoded {
                    Err(SwarmLocatorsError::UnsupportedEncodingVersion {
                        wire_code: actual_code,
                    }) if actual_code == wire_code => Ok(()),
                    Err(other) => Err(SwarmLocatorsConformanceError {
                        check: SwarmLocatorsConformanceCheck::UnsupportedVersionRefused,
                        detail: label.to_owned(),
                        decode_error: Some(other),
                    }),
                    Ok(_) => Err(SwarmLocatorsConformanceError {
                        check: SwarmLocatorsConformanceCheck::UnsupportedVersionRefused,
                        detail: label.to_owned(),
                        decode_error: None,
                    }),
                };
            }
            Some(_) => {}
        }
    }
    match decoded {
        Err(_) => Ok(()),
        Ok(_) => Err(SwarmLocatorsConformanceError {
            check: SwarmLocatorsConformanceCheck::MalformedRejected,
            detail: label.to_owned(),
            decode_error: None,
        }),
    }
}

fn verify_locator_case(
    accepted_form: SwarmLocatorForm,
    product: &SwarmLocatorProduct,
    expect_valid: bool,
    label: &str,
) -> InternalConformanceStepReturn {
    let decoded = product.decode_receipt(DecodeSwarmLocatorParams { accepted_form });
    if !expect_valid {
        return verify_expected_refusal_bytes(
            product.form == accepted_form,
            &product.canonical_bytes,
            decoded,
            label,
        );
    }
    match decoded {
        Ok(success) => {
            let reencoded = SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
                form: accepted_form,
                view: success.view,
            })
            .map_err(|err| SwarmLocatorsConformanceError {
                check: SwarmLocatorsConformanceCheck::DeterministicReencode,
                detail: label.to_owned(),
                decode_error: Some(err),
            })?;
            if &reencoded == product {
                Ok(())
            } else {
                Err(SwarmLocatorsConformanceError {
                    check: SwarmLocatorsConformanceCheck::DeterministicReencode,
                    detail: format!("{label}: re-encoded SwarmLocatorProduct mismatch"),
                    decode_error: None,
                })
            }
        }
        Err(err) => Err(SwarmLocatorsConformanceError {
            check: SwarmLocatorsConformanceCheck::ValidRoundTrip,
            detail: label.to_owned(),
            decode_error: Some(err),
        }),
    }
}

fn verify_candidate_peer_case(
    accepted_form: CandidatePeerForm,
    product: &CandidatePeerProduct,
    expect_valid: bool,
    label: &str,
) -> InternalConformanceStepReturn {
    let decoded = product.decode_receipt(DecodeCandidatePeerParams { accepted_form });
    if !expect_valid {
        return verify_expected_refusal_bytes(
            product.form == accepted_form,
            &product.canonical_bytes,
            decoded,
            label,
        );
    }
    match decoded {
        Ok(success) => {
            let reencoded = CandidatePeerProduct::try_new(CandidatePeerProductConstructorParams {
                form: accepted_form,
                view: success.view,
            })
            .map_err(|err| SwarmLocatorsConformanceError {
                check: SwarmLocatorsConformanceCheck::DeterministicReencode,
                detail: label.to_owned(),
                decode_error: Some(err),
            })?;
            if &reencoded == product {
                Ok(())
            } else {
                Err(SwarmLocatorsConformanceError {
                    check: SwarmLocatorsConformanceCheck::DeterministicReencode,
                    detail: format!("{label}: re-encoded CandidatePeerProduct mismatch"),
                    decode_error: None,
                })
            }
        }
        Err(err) => Err(SwarmLocatorsConformanceError {
            check: SwarmLocatorsConformanceCheck::ValidRoundTrip,
            detail: label.to_owned(),
            decode_error: Some(err),
        }),
    }
}

fn verify_subject(
    subject: &SwarmLocatorsConformanceCaseSubject,
    expect_valid: bool,
    label: &str,
) -> InternalConformanceStepReturn {
    match subject {
        SwarmLocatorsConformanceCaseSubject::SwarmLocator {
            accepted_form,
            product,
        } => verify_locator_case(*accepted_form, product, expect_valid, label),
        SwarmLocatorsConformanceCaseSubject::CandidatePeer {
            accepted_form,
            product,
        } => verify_candidate_peer_case(*accepted_form, product, expect_valid, label),
    }
}

fn run_seeded_strategy<T, F>(
    check: SwarmLocatorsConformanceCheck,
    params: SwarmLocatorsConformanceParams,
    strategy: BoxedStrategy<T>,
    check_fn: F,
) -> InternalConformanceCountReturn
where
    T: Clone + std::fmt::Debug + 'static,
    F: Fn(&T) -> InternalConformanceStepReturn,
{
    let cases = usize::try_from(params.proptest_cases).expect("u32 proptest_cases fits in usize");
    let config = Config {
        cases: params.proptest_cases,
        failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
            "proptest-regressions",
        ))),
        source_file: Some(file!()),
        ..Config::default()
    };
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed);
    let mut runner = TestRunner::new_with_rng(config, rng);
    match runner.run(&strategy, |sample| {
        check_fn(&sample).map_err(|err| TestCaseError::fail(err.to_string()))
    }) {
        Ok(()) => Ok(cases),
        Err(TestError::Fail(reason, shrunk)) => {
            check_fn(&shrunk)?;
            Err(SwarmLocatorsConformanceError {
                check,
                detail: reason.to_string(),
                decode_error: None,
            })
        }
        Err(TestError::Abort(reason)) => Err(SwarmLocatorsConformanceError {
            check,
            detail: reason.to_string(),
            decode_error: None,
        }),
    }
}

fn verify_locator_version_bounds(form: SwarmLocatorForm) -> InternalConformanceCountReturn {
    let empty_product = SwarmLocatorProduct {
        form,
        canonical_bytes: Vec::new(),
    };
    verify_locator_case(form, &empty_product, false, "swarm_locator_empty_encoding")?;
    for bad_code in [0_u8, 2_u8, u8::MAX] {
        let bad_version = SwarmLocatorProduct {
            form,
            canonical_bytes: vec![bad_code, 0xAA_u8],
        };
        verify_locator_case(
            form,
            &bad_version,
            false,
            "swarm_locator_unsupported_version",
        )?;
    }
    Ok(4)
}

fn verify_candidate_peer_version_bounds(form: CandidatePeerForm) -> InternalConformanceCountReturn {
    let empty_product = CandidatePeerProduct {
        form,
        canonical_bytes: Vec::new(),
    };
    verify_candidate_peer_case(form, &empty_product, false, "candidate_peer_empty_encoding")?;
    for bad_code in [0_u8, 2_u8, u8::MAX] {
        let bad_version = CandidatePeerProduct {
            form,
            canonical_bytes: vec![bad_code, 0xBB_u8],
        };
        verify_candidate_peer_case(
            form,
            &bad_version,
            false,
            "candidate_peer_unsupported_version",
        )?;
    }
    Ok(4)
}

/// Replays persisted regression fixtures and executes valid round-trip, deterministic re-encoding, empty-encoding,
/// unsupported-version, and shrinking malformed-encoding refusal checks across all `24` [`SwarmLocatorForm::ALL`]
/// variants and all `12` [`CandidatePeerForm::ALL`] variants.
pub fn run_swarm_locators_form_conformance(
    _deps: &SwarmLocatorsConformanceDeps,
    params: SwarmLocatorsConformanceParams,
    payload: SwarmLocatorsConformancePayload,
) -> SwarmLocatorsConformanceReturn {
    let mut cases_verified: usize = 0;

    for regression in &payload.regression_cases {
        verify_subject(
            &regression.subject,
            regression.expect_valid,
            &regression.case_label,
        )?;
        cases_verified = cases_verified.saturating_add(1);
    }

    let sample_params = SwarmFormSampleParams {
        seeded_cases: 1,
        seed: params.seed,
    };

    for form in SwarmLocatorForm::ALL {
        let version_checked = verify_locator_version_bounds(form)?;
        cases_verified = cases_verified.saturating_add(version_checked);
        for sample in build_swarm_locator_form_samples(form, sample_params) {
            verify_locator_case(form, &sample, true, "swarm_locator_boundary_sample")?;
            cases_verified = cases_verified.saturating_add(1);
        }
        let valid_checked = run_seeded_strategy(
            SwarmLocatorsConformanceCheck::ValidRoundTrip,
            params,
            arb_swarm_locator_product_for_form(form),
            |sample| verify_locator_case(form, sample, true, "swarm_locator_valid_proptest"),
        )?;
        cases_verified = cases_verified.saturating_add(valid_checked);
        let malformed_checked = run_seeded_strategy(
            SwarmLocatorsConformanceCheck::MalformedRejected,
            params,
            arb_malformed_swarm_locator_product_for_form(form),
            |sample| verify_locator_case(form, sample, false, "swarm_locator_malformed_proptest"),
        )?;
        cases_verified = cases_verified.saturating_add(malformed_checked);
    }

    for form in CandidatePeerForm::ALL {
        let version_checked = verify_candidate_peer_version_bounds(form)?;
        cases_verified = cases_verified.saturating_add(version_checked);
        for sample in build_candidate_peer_form_samples(form, sample_params) {
            verify_candidate_peer_case(form, &sample, true, "candidate_peer_boundary_sample")?;
            cases_verified = cases_verified.saturating_add(1);
        }
        let valid_checked = run_seeded_strategy(
            SwarmLocatorsConformanceCheck::ValidRoundTrip,
            params,
            arb_candidate_peer_product_for_form(form),
            |sample| {
                verify_candidate_peer_case(form, sample, true, "candidate_peer_valid_proptest")
            },
        )?;
        cases_verified = cases_verified.saturating_add(valid_checked);
        let malformed_checked = run_seeded_strategy(
            SwarmLocatorsConformanceCheck::MalformedRejected,
            params,
            arb_malformed_candidate_peer_product_for_form(form),
            |sample| {
                verify_candidate_peer_case(form, sample, false, "candidate_peer_malformed_proptest")
            },
        )?;
        cases_verified = cases_verified.saturating_add(malformed_checked);
    }

    Ok(SwarmLocatorsConformanceSuccessReturn { cases_verified })
}
