//! Execution engine for [`run_merkle_commitment_form_conformance`] replaying persisted regression cases and
//! `FileFailurePersistence::SourceParallel("proptest-regressions")` fixtures ahead of seeded `proptest` samples.

#![allow(clippy::expect_used)]

use proptest::prelude::BoxedStrategy;
use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};

use super::interface::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleCommitmentError,
};
use super::interface_products::{
    DecodeMerkleCustodyChallengeParams, DecodeMerkleOutboardParams, DecodeMerkleRootParams,
    DecodeMerkleVerificationSecretParams, DecodeMerkleVerifiedSliceParams,
    MerkleCustodyChallengeForm, MerkleCustodyChallengeProduct,
    MerkleCustodyChallengeProductConstructorParams, MerkleOutboardForm, MerkleOutboardProduct,
    MerkleOutboardProductConstructorParams, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParams, MerkleVerificationSecretForm,
    MerkleVerificationSecretProduct, MerkleVerificationSecretProductConstructorParams,
    MerkleVerifiedSliceForm, MerkleVerifiedSliceProduct,
    MerkleVerifiedSliceProductConstructorParams,
};
use super::mock_conformance::{
    MerkleFormConformanceCaseSubject, MerkleFormConformanceCheck, MerkleFormConformanceDeps,
    MerkleFormConformanceError, MerkleFormConformanceParams, MerkleFormConformancePayload,
    MerkleFormConformanceReturn, MerkleFormConformanceSuccessReturn,
};
use super::mock_malformed::{
    arb_malformed_merkle_outboard_product, arb_malformed_merkle_root_product,
    arb_malformed_merkle_verification_secret_product,
};
use super::mock_malformed_streaming::{
    arb_malformed_merkle_custody_challenge_product, arb_malformed_merkle_verified_slice_product,
    arb_mismatched_merkle_custody_challenge_pair,
};
use super::mock_proptest::{
    MerkleFormSampleParams, RelatedCustodyChallengeStrategyParams, arb_merkle_outboard_product,
    arb_merkle_root_product, arb_merkle_verification_secret_product,
    build_merkle_outboard_form_samples, build_merkle_root_form_samples,
    build_merkle_verification_secret_form_samples,
};
use super::mock_proptest_streaming::{
    arb_merkle_custody_challenge_product, arb_merkle_verified_slice_product,
    arb_related_merkle_custody_challenge_pair, build_merkle_custody_challenge_form_samples,
    build_merkle_verified_slice_form_samples, build_related_merkle_custody_challenge_samples,
};

fn verify_product_round_trip<P, V>(
    product: &P,
    expect_valid: bool,
    valid_check: MerkleFormConformanceCheck,
    malformed_check: MerkleFormConformanceCheck,
    label: &str,
    decode: impl FnOnce() -> Result<V, MerkleCommitmentError>,
    reencode: impl FnOnce(V) -> Result<P, MerkleCommitmentError>,
) -> Result<(), MerkleFormConformanceError>
where
    P: PartialEq,
{
    match (expect_valid, decode()) {
        (true, Ok(view)) => {
            let reencoded = reencode(view).map_err(|err| MerkleFormConformanceError {
                check: valid_check,
                detail: label.to_owned(),
                decode_error: Some(err),
            })?;
            if &reencoded == product {
                Ok(())
            } else {
                Err(MerkleFormConformanceError {
                    check: valid_check,
                    detail: format!("{label}: re-encoded product mismatch"),
                    decode_error: None,
                })
            }
        }
        (true, Err(err)) => Err(MerkleFormConformanceError {
            check: valid_check,
            detail: label.to_owned(),
            decode_error: Some(err),
        }),
        (false, Err(_)) => Ok(()),
        (false, Ok(_)) => Err(MerkleFormConformanceError {
            check: malformed_check,
            detail: label.to_owned(),
            decode_error: None,
        }),
    }
}

fn verify_subject(
    subject: &MerkleFormConformanceCaseSubject,
    expect_valid: bool,
    label: &str,
) -> Result<(), MerkleFormConformanceError> {
    match subject {
        MerkleFormConformanceCaseSubject::Root {
            accepted_form,
            product,
        } => verify_product_round_trip(
            product,
            expect_valid,
            MerkleFormConformanceCheck::RootValidRoundTrip,
            MerkleFormConformanceCheck::RootMalformedRefusal,
            label,
            || {
                product
                    .decode_receipt(DecodeMerkleRootParams {
                        accepted_form: *accepted_form,
                    })
                    .map(|ok| ok.view)
            },
            |view| {
                MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
                    form: *accepted_form,
                    view,
                })
            },
        ),
        MerkleFormConformanceCaseSubject::VerificationSecret {
            accepted_form,
            product,
        } => verify_product_round_trip(
            product,
            expect_valid,
            MerkleFormConformanceCheck::VerificationSecretValidRoundTrip,
            MerkleFormConformanceCheck::VerificationSecretMalformedRefusal,
            label,
            || {
                product
                    .decode_receipt(DecodeMerkleVerificationSecretParams {
                        accepted_form: *accepted_form,
                    })
                    .map(|ok| ok.view)
            },
            |view| {
                MerkleVerificationSecretProduct::try_new(
                    MerkleVerificationSecretProductConstructorParams {
                        form: *accepted_form,
                        view,
                    },
                )
            },
        ),
        MerkleFormConformanceCaseSubject::Outboard {
            accepted_form,
            product,
        } => verify_product_round_trip(
            product,
            expect_valid,
            MerkleFormConformanceCheck::OutboardValidRoundTrip,
            MerkleFormConformanceCheck::OutboardMalformedRefusal,
            label,
            || {
                product
                    .decode_receipt(DecodeMerkleOutboardParams {
                        accepted_form: *accepted_form,
                    })
                    .map(|ok| ok.view)
            },
            |view| {
                MerkleOutboardProduct::try_new(MerkleOutboardProductConstructorParams {
                    form: *accepted_form,
                    view,
                })
            },
        ),
        MerkleFormConformanceCaseSubject::VerifiedSlice {
            accepted_form,
            product,
        } => verify_product_round_trip(
            product,
            expect_valid,
            MerkleFormConformanceCheck::VerifiedSliceValidRoundTrip,
            MerkleFormConformanceCheck::VerifiedSliceMalformedRefusal,
            label,
            || {
                product
                    .decode_receipt(DecodeMerkleVerifiedSliceParams {
                        accepted_form: *accepted_form,
                    })
                    .map(|ok| ok.view)
            },
            |view| {
                MerkleVerifiedSliceProduct::try_new(MerkleVerifiedSliceProductConstructorParams {
                    form: *accepted_form,
                    view,
                })
            },
        ),
        MerkleFormConformanceCaseSubject::CustodyChallenge {
            accepted_form,
            product,
        } => verify_product_round_trip(
            product,
            expect_valid,
            MerkleFormConformanceCheck::CustodyChallengeValidRoundTrip,
            MerkleFormConformanceCheck::CustodyChallengeMalformedRefusal,
            label,
            || {
                product
                    .decode_receipt(DecodeMerkleCustodyChallengeParams {
                        accepted_form: *accepted_form,
                        expected_request: None,
                    })
                    .map(|ok| ok.view)
            },
            |view| {
                MerkleCustodyChallengeProduct::try_new(
                    MerkleCustodyChallengeProductConstructorParams {
                        form: *accepted_form,
                        view,
                    },
                )
            },
        ),
        MerkleFormConformanceCaseSubject::CustodyChallengePair {
            accepted_audit_form,
            pair,
        } => match (
            expect_valid,
            pair.audit_packet
                .decode_receipt(DecodeMerkleCustodyChallengeParams {
                    accepted_form: *accepted_audit_form,
                    expected_request: Some(&pair.request),
                }),
        ) {
            (true, Ok(_)) => Ok(()),
            (true, Err(err)) => Err(MerkleFormConformanceError {
                check: MerkleFormConformanceCheck::CustodyChallengeRelatedPairValid,
                detail: label.to_owned(),
                decode_error: Some(err),
            }),
            (false, Err(_)) => Ok(()),
            (false, Ok(_)) => Err(MerkleFormConformanceError {
                check: MerkleFormConformanceCheck::CustodyChallengeMismatchedPairRefusal,
                detail: label.to_owned(),
                decode_error: None,
            }),
        },
    }
}

fn run_seeded_strategy<T, F>(
    check: MerkleFormConformanceCheck,
    params: MerkleFormConformanceParams,
    strategy: BoxedStrategy<T>,
    check_fn: F,
) -> Result<usize, MerkleFormConformanceError>
where
    T: Clone + std::fmt::Debug + 'static,
    F: Fn(&T) -> Result<(), MerkleFormConformanceError>,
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
            Err(MerkleFormConformanceError {
                check,
                detail: reason.to_string(),
                decode_error: None,
            })
        }
        Err(TestError::Abort(reason)) => Err(MerkleFormConformanceError {
            check,
            detail: reason.to_string(),
            decode_error: None,
        }),
    }
}

struct FormFamilyRunnerSpec<'a, Form, P> {
    forms: &'a [Form],
    valid_check: MerkleFormConformanceCheck,
    malformed_check: MerkleFormConformanceCheck,
    build_samples: fn(Form, MerkleFormSampleParams) -> Vec<P>,
    arb_valid: fn(Form) -> BoxedStrategy<P>,
    arb_malformed: fn(Form) -> BoxedStrategy<P>,
    to_subject: fn(Form, P) -> MerkleFormConformanceCaseSubject,
}

fn verify_form_family<Form, P>(
    spec: FormFamilyRunnerSpec<'_, Form, P>,
    params: MerkleFormConformanceParams,
    sample_params: MerkleFormSampleParams,
) -> Result<usize, MerkleFormConformanceError>
where
    Form: Copy,
    P: Clone + std::fmt::Debug + 'static,
{
    let mut count = 0_usize;
    let to_subject = spec.to_subject;
    for &form in spec.forms {
        for sample in (spec.build_samples)(form, sample_params) {
            verify_subject(&to_subject(form, sample), true, "boundary_sample")?;
            count += 1;
        }
        count += run_seeded_strategy(spec.valid_check, params, (spec.arb_valid)(form), |p| {
            verify_subject(&to_subject(form, p.clone()), true, "valid_proptest")
        })?;
        count += run_seeded_strategy(
            spec.malformed_check,
            params,
            (spec.arb_malformed)(form),
            |p| verify_subject(&to_subject(form, p.clone()), false, "malformed_proptest"),
        )?;
    }
    Ok(count)
}

/// Replays persisted regression fixtures and executes valid round-trip and malformed-encoding refusal conformance
/// checks across every closed form variant of all five Merkle commitment product wrappers.
pub fn run_merkle_commitment_form_conformance(
    _deps: &MerkleFormConformanceDeps,
    params: MerkleFormConformanceParams,
    payload: MerkleFormConformancePayload,
) -> MerkleFormConformanceReturn {
    let _ = MERKLE_ROOT_BYTE_LENGTH;
    let mut cases_verified: usize = 0;

    for regression in &payload.regression_cases {
        verify_subject(
            &regression.subject,
            regression.expect_valid,
            &regression.case_label,
        )?;
        cases_verified += 1;
    }

    let sample_params = MerkleFormSampleParams {
        seeded_cases: 1,
        seed: params.seed,
    };

    cases_verified += verify_form_family(
        FormFamilyRunnerSpec {
            forms: &MerkleRootForm::ALL,
            valid_check: MerkleFormConformanceCheck::RootValidRoundTrip,
            malformed_check: MerkleFormConformanceCheck::RootMalformedRefusal,
            build_samples: build_merkle_root_form_samples,
            arb_valid: arb_merkle_root_product,
            arb_malformed: arb_malformed_merkle_root_product,
            to_subject: |accepted_form, product| MerkleFormConformanceCaseSubject::Root {
                accepted_form,
                product,
            },
        },
        params,
        sample_params,
    )?;
    cases_verified += verify_form_family(
        FormFamilyRunnerSpec {
            forms: &MerkleVerificationSecretForm::ALL,
            valid_check: MerkleFormConformanceCheck::VerificationSecretValidRoundTrip,
            malformed_check: MerkleFormConformanceCheck::VerificationSecretMalformedRefusal,
            build_samples: build_merkle_verification_secret_form_samples,
            arb_valid: arb_merkle_verification_secret_product,
            arb_malformed: arb_malformed_merkle_verification_secret_product,
            to_subject: |accepted_form, product| {
                MerkleFormConformanceCaseSubject::VerificationSecret {
                    accepted_form,
                    product,
                }
            },
        },
        params,
        sample_params,
    )?;
    cases_verified += verify_form_family(
        FormFamilyRunnerSpec {
            forms: &MerkleOutboardForm::ALL,
            valid_check: MerkleFormConformanceCheck::OutboardValidRoundTrip,
            malformed_check: MerkleFormConformanceCheck::OutboardMalformedRefusal,
            build_samples: build_merkle_outboard_form_samples,
            arb_valid: arb_merkle_outboard_product,
            arb_malformed: arb_malformed_merkle_outboard_product,
            to_subject: |accepted_form, product| MerkleFormConformanceCaseSubject::Outboard {
                accepted_form,
                product,
            },
        },
        params,
        sample_params,
    )?;
    cases_verified += verify_form_family(
        FormFamilyRunnerSpec {
            forms: &MerkleVerifiedSliceForm::ALL,
            valid_check: MerkleFormConformanceCheck::VerifiedSliceValidRoundTrip,
            malformed_check: MerkleFormConformanceCheck::VerifiedSliceMalformedRefusal,
            build_samples: build_merkle_verified_slice_form_samples,
            arb_valid: arb_merkle_verified_slice_product,
            arb_malformed: arb_malformed_merkle_verified_slice_product,
            to_subject: |accepted_form, product| MerkleFormConformanceCaseSubject::VerifiedSlice {
                accepted_form,
                product,
            },
        },
        params,
        sample_params,
    )?;
    cases_verified += verify_form_family(
        FormFamilyRunnerSpec {
            forms: &MerkleCustodyChallengeForm::ALL,
            valid_check: MerkleFormConformanceCheck::CustodyChallengeValidRoundTrip,
            malformed_check: MerkleFormConformanceCheck::CustodyChallengeMalformedRefusal,
            build_samples: build_merkle_custody_challenge_form_samples,
            arb_valid: arb_merkle_custody_challenge_product,
            arb_malformed: arb_malformed_merkle_custody_challenge_product,
            to_subject: |accepted_form, product| {
                MerkleFormConformanceCaseSubject::CustodyChallenge {
                    accepted_form,
                    product,
                }
            },
        },
        params,
        sample_params,
    )?;

    for scheme_id in CommitmentSchemeId::ALL {
        for req_codec in MerkleCodecKind::ALL {
            for audit_codec in MerkleCodecKind::ALL {
                let strat_params = RelatedCustodyChallengeStrategyParams {
                    scheme_id,
                    request_codec_kind: req_codec,
                    audit_packet_codec_kind: audit_codec,
                };
                let audit_form = MerkleCustodyChallengeForm::AuditPacket {
                    scheme_id,
                    codec_kind: audit_codec,
                };
                for pair in
                    build_related_merkle_custody_challenge_samples(strat_params, sample_params)
                {
                    verify_subject(
                        &MerkleFormConformanceCaseSubject::CustodyChallengePair {
                            accepted_audit_form: audit_form,
                            pair,
                        },
                        true,
                        "related_pair_boundary_sample",
                    )?;
                    cases_verified += 1;
                }
                cases_verified += run_seeded_strategy(
                    MerkleFormConformanceCheck::CustodyChallengeRelatedPairValid,
                    params,
                    arb_related_merkle_custody_challenge_pair(strat_params),
                    |pair| {
                        verify_subject(
                            &MerkleFormConformanceCaseSubject::CustodyChallengePair {
                                accepted_audit_form: audit_form,
                                pair: pair.clone(),
                            },
                            true,
                            "related_pair_proptest",
                        )
                    },
                )?;
                cases_verified += run_seeded_strategy(
                    MerkleFormConformanceCheck::CustodyChallengeMismatchedPairRefusal,
                    params,
                    arb_mismatched_merkle_custody_challenge_pair(strat_params),
                    |pair| {
                        verify_subject(
                            &MerkleFormConformanceCaseSubject::CustodyChallengePair {
                                accepted_audit_form: audit_form,
                                pair: pair.clone(),
                            },
                            false,
                            "mismatched_pair_proptest",
                        )
                    },
                )?;
            }
        }
    }

    Ok(MerkleFormConformanceSuccessReturn { cases_verified })
}
