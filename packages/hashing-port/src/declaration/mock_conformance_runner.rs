//! Execution engine for [`run_hashing_declaration_form_conformance`] replaying persisted regression cases and
//! `FileFailurePersistence::SourceParallel("proptest-regressions")` fixtures ahead of empty-encoding checks,
//! unsupported-version checks, boundary samples, seeded `proptest` samples, and single-use recovery checks.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use proptest::prelude::BoxedStrategy;
use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};

use super::interface::{
    DecodeHashingByteInputParams, DecodeHashingBytes64DigestParams,
    DecodeHashingCustodyAuditOutcomeParams, DecodeHashingSecretInputParams,
    DecodeHashingSecretXofOutputParams, DecodeHashingSingleUseInputParams,
    DecodeHashingSliceRangeParams, DecodeHashingVerifiedBytesParams, DecodeHashingXofOutputParams,
    HashingByteInputForm, HashingByteInputProduct, HashingByteInputProductConstructorParams,
    HashingByteInputRole, HashingBytes64DigestProduct,
    HashingBytes64DigestProductConstructorParams, HashingCustodyAuditOutcomeProduct,
    HashingCustodyAuditOutcomeProductConstructorParams, HashingDeclarationError,
    HashingSecretInputForm, HashingSecretInputProduct, HashingSecretInputProductConstructorParams,
    HashingSecretXofOutputProduct, HashingSecretXofOutputProductConstructorParams,
    HashingSingleUseInputForm, HashingSingleUseInputProduct, HashingSliceRangeProduct,
    HashingSliceRangeProductConstructorParams, HashingVerifiedBytesProduct,
    HashingVerifiedBytesProductConstructorParams, HashingXofOutputProduct,
    HashingXofOutputProductConstructorParams, MAX_HASHING_SECRET_INPUT_BYTES,
};
use super::mock_conformance::{
    HashingFormConformanceCaseSubject, HashingFormConformanceCheck, HashingFormConformanceDeps,
    HashingFormConformanceError, HashingFormConformanceParams, HashingFormConformancePayload,
    HashingFormConformanceReturn, HashingFormConformanceSuccessReturn, classify_refusal_check,
    verify_expected_refusal, verify_product_round_trip,
};
use super::mock_conformance_runner_outputs::verify_output_product_families;
use super::mock_malformed::{
    arb_malformed_hashing_byte_input_product, arb_malformed_hashing_secret_input_product,
    secret_form_with_declared_len,
};
use super::mock_proptest::{
    HashingFormSampleParams, arb_hashing_byte_input_product, arb_hashing_secret_input_product,
    build_hashing_byte_input_form_samples, build_hashing_form_sample_params,
    build_hashing_secret_input_form_samples,
};

pub(super) fn checked_tally(
    total: &mut usize,
    addend: usize,
) -> Result<(), HashingFormConformanceError> {
    *total = total
        .checked_add(addend)
        .ok_or_else(|| HashingFormConformanceError {
            failed_check: HashingFormConformanceCheck::ValidFormRoundTrip,
            detail: String::from("cases_verified overflowed usize"),
        })?;
    Ok(())
}

pub(super) fn verify_vec_empty_and_versions<V>(
    label: &str,
    mut decode_for_bytes: impl FnMut(Vec<u8>) -> Result<V, HashingDeclarationError>,
) -> Result<usize, HashingFormConformanceError> {
    verify_expected_refusal(
        HashingFormConformanceCheck::EmptyEncodingRefused,
        HashingDeclarationError::EmptyCanonicalEncoding,
        label,
        decode_for_bytes(Vec::new()),
    )?;
    for bad_tag in [0_u8, 2_u8] {
        verify_expected_refusal(
            HashingFormConformanceCheck::UnsupportedVersionRejected,
            HashingDeclarationError::UnsupportedEncodingVersion {
                unsupported_wire_tag: bad_tag,
            },
            label,
            decode_for_bytes(vec![bad_tag, 0xAA_u8]),
        )?;
    }
    Ok(3)
}

fn verify_single_use_subject(
    accepted_form: HashingSingleUseInputForm,
    product: HashingSingleUseInputProduct,
    expect_valid: bool,
    label: &str,
) -> Result<(), HashingFormConformanceError> {
    let refusal_check = classify_refusal_check(&product.header_bytes);
    match (
        expect_valid,
        product.decode_receipt(DecodeHashingSingleUseInputParams { accepted_form }),
    ) {
        (true, Ok(decoded)) => {
            if decoded.view.single_use_form != accepted_form.single_use_form {
                return Err(HashingFormConformanceError {
                    failed_check: HashingFormConformanceCheck::ValidFormRoundTrip,
                    detail: format!("{label}: decoded single_use_form mismatch"),
                });
            }
            product
                .commit_for_output_emission()
                .map(|_| ())
                .map_err(|err| HashingFormConformanceError {
                    failed_check: HashingFormConformanceCheck::ValidFormRoundTrip,
                    detail: format!("{label}: commit_for_output_emission failed: {}", err.reason),
                })
        }
        (true, Err(err)) => Err(HashingFormConformanceError {
            failed_check: HashingFormConformanceCheck::ValidFormRoundTrip,
            detail: format!("{label}: expected valid decode_receipt, got {err}"),
        }),
        (false, Err(_)) => {
            let expected_wrapper_form = product.custodied_wrapper.form_descriptor();
            let recovered = product.into_unconsumed_single_use_wrapper();
            if recovered.form_descriptor() != expected_wrapper_form {
                return Err(HashingFormConformanceError {
                    failed_check: HashingFormConformanceCheck::SingleUseRecoveryPreserved,
                    detail: format!("{label}: recovered SingleUseWrapper form changed"),
                });
            }
            recovered
                .commit(SingleUseCommitParams {
                    mode: SingleUseCommitMode::OutputEmission,
                })
                .map(|_| ())
                .map_err(|err| HashingFormConformanceError {
                    failed_check: HashingFormConformanceCheck::SingleUseRecoveryPreserved,
                    detail: format!(
                        "{label}: recovered SingleUseWrapper failed OutputEmission commit: {}",
                        err.reason
                    ),
                })
        }
        (false, Ok(_)) => Err(HashingFormConformanceError {
            failed_check: refusal_check,
            detail: format!("{label}: malformed single-use product unexpectedly decoded"),
        }),
    }
}

fn verify_subject(
    subject: HashingFormConformanceCaseSubject,
    expect_valid: bool,
    label: &str,
) -> Result<(), HashingFormConformanceError> {
    match subject {
        HashingFormConformanceCaseSubject::ByteInput {
            accepted_form,
            product,
        } => verify_product_round_trip(
            &product,
            expect_valid,
            classify_refusal_check(&product.canonical_bytes),
            label,
            || {
                product
                    .decode_receipt(DecodeHashingByteInputParams { accepted_form })
                    .map(|ok| ok.view)
            },
            |view| {
                HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
                    form: accepted_form,
                    view,
                })
            },
        ),
        HashingFormConformanceCaseSubject::SecretInput {
            accepted_form,
            product,
        } => verify_product_round_trip(
            &product,
            expect_valid,
            classify_refusal_check(product.encoded_secret.expose_secret_bytes()),
            label,
            || {
                product
                    .decode_receipt(DecodeHashingSecretInputParams { accepted_form })
                    .map(|ok| ok.view)
            },
            |view| {
                HashingSecretInputProduct::try_new(HashingSecretInputProductConstructorParams {
                    form: accepted_form,
                    view,
                })
            },
        ),
        HashingFormConformanceCaseSubject::SingleUseInput {
            accepted_form,
            product,
        } => verify_single_use_subject(accepted_form, product, expect_valid, label),
        HashingFormConformanceCaseSubject::SliceRange {
            accepted_form,
            product,
        } => verify_product_round_trip(
            &product,
            expect_valid,
            classify_refusal_check(&product.canonical_bytes),
            label,
            || {
                product
                    .decode_receipt(DecodeHashingSliceRangeParams { accepted_form })
                    .map(|ok| ok.view)
            },
            |view| {
                HashingSliceRangeProduct::try_new(HashingSliceRangeProductConstructorParams {
                    form: accepted_form,
                    view,
                })
            },
        ),
        HashingFormConformanceCaseSubject::VerifiedBytes {
            accepted_form,
            product,
        } => verify_product_round_trip(
            &product,
            expect_valid,
            classify_refusal_check(&product.canonical_bytes),
            label,
            || {
                product
                    .decode_receipt(DecodeHashingVerifiedBytesParams { accepted_form })
                    .map(|ok| ok.view)
            },
            |view| {
                HashingVerifiedBytesProduct::try_new(HashingVerifiedBytesProductConstructorParams {
                    form: accepted_form,
                    view,
                })
            },
        ),
        HashingFormConformanceCaseSubject::CustodyAuditOutcome {
            accepted_form,
            product,
        } => verify_product_round_trip(
            &product,
            expect_valid,
            classify_refusal_check(&product.canonical_bytes),
            label,
            || {
                product
                    .decode_receipt(DecodeHashingCustodyAuditOutcomeParams { accepted_form })
                    .map(|ok| ok.view)
            },
            |view| {
                HashingCustodyAuditOutcomeProduct::try_new(
                    HashingCustodyAuditOutcomeProductConstructorParams {
                        form: accepted_form,
                        view,
                    },
                )
            },
        ),
        HashingFormConformanceCaseSubject::Bytes64Digest {
            accepted_form,
            product,
        } => verify_product_round_trip(
            &product,
            expect_valid,
            classify_refusal_check(&product.canonical_bytes),
            label,
            || {
                product
                    .decode_receipt(DecodeHashingBytes64DigestParams { accepted_form })
                    .map(|ok| ok.view)
            },
            |view| {
                HashingBytes64DigestProduct::try_new(HashingBytes64DigestProductConstructorParams {
                    form: accepted_form,
                    view,
                })
            },
        ),
        HashingFormConformanceCaseSubject::XofOutput {
            accepted_form,
            product,
        } => verify_product_round_trip(
            &product,
            expect_valid,
            classify_refusal_check(&product.canonical_bytes),
            label,
            || {
                product
                    .decode_receipt(DecodeHashingXofOutputParams { accepted_form })
                    .map(|ok| ok.view)
            },
            |view| {
                HashingXofOutputProduct::try_new(HashingXofOutputProductConstructorParams {
                    form: accepted_form,
                    view,
                })
            },
        ),
        HashingFormConformanceCaseSubject::SecretXofOutput {
            accepted_form,
            product,
        } => verify_product_round_trip(
            &product,
            expect_valid,
            classify_refusal_check(product.encoded_secret.expose_secret_bytes()),
            label,
            || {
                product
                    .decode_receipt(DecodeHashingSecretXofOutputParams { accepted_form })
                    .map(|ok| ok.view)
            },
            |view| {
                HashingSecretXofOutputProduct::try_new(
                    HashingSecretXofOutputProductConstructorParams {
                        form: accepted_form,
                        view,
                    },
                )
            },
        ),
    }
}

fn run_seeded_strategy<T, F>(
    failed_check: HashingFormConformanceCheck,
    params: HashingFormConformanceParams,
    strategy: BoxedStrategy<T>,
    check_fn: F,
) -> Result<usize, HashingFormConformanceError>
where
    T: std::fmt::Debug + 'static,
    F: Fn(T) -> Result<(), HashingFormConformanceError>,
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
        check_fn(sample).map_err(|err| TestCaseError::fail(err.to_string()))
    }) {
        Ok(()) => Ok(cases),
        Err(TestError::Fail(reason, shrunk)) => {
            check_fn(shrunk)?;
            Err(HashingFormConformanceError {
                failed_check,
                detail: reason.to_string(),
            })
        }
        Err(TestError::Abort(reason)) => Err(HashingFormConformanceError {
            failed_check,
            detail: reason.to_string(),
        }),
    }
}

pub(super) struct FormFamilyRunnerSpec<'a, Form, P> {
    pub(super) forms: &'a [Form],
    pub(super) build_samples: fn(Form, HashingFormSampleParams) -> Vec<P>,
    pub(super) arb_valid: fn(Form) -> BoxedStrategy<P>,
    pub(super) arb_malformed: fn(Form) -> BoxedStrategy<P>,
    pub(super) to_subject: fn(Form, P) -> HashingFormConformanceCaseSubject,
    pub(super) verify_empty_and_version_bounds:
        fn(Form) -> Result<usize, HashingFormConformanceError>,
}

pub(super) fn verify_form_family<Form, P>(
    spec: FormFamilyRunnerSpec<'_, Form, P>,
    params: HashingFormConformanceParams,
    sample_params: HashingFormSampleParams,
) -> Result<usize, HashingFormConformanceError>
where
    Form: Copy,
    P: std::fmt::Debug + 'static,
{
    let mut count = 0_usize;
    for &form in spec.forms {
        let bounds_verified = (spec.verify_empty_and_version_bounds)(form)?;
        checked_tally(&mut count, bounds_verified)?;

        let samples = (spec.build_samples)(form, sample_params);
        for sample in samples {
            verify_subject(
                (spec.to_subject)(form, sample),
                true,
                "boundary_form_sample",
            )?;
            checked_tally(&mut count, 1)?;
        }

        let to_subj = spec.to_subject;
        let valid_count = run_seeded_strategy(
            HashingFormConformanceCheck::ValidFormRoundTrip,
            params,
            (spec.arb_valid)(form),
            move |sample| verify_subject(to_subj(form, sample), true, "proptest_valid_sample"),
        )?;
        checked_tally(&mut count, valid_count)?;

        let malformed_count = run_seeded_strategy(
            HashingFormConformanceCheck::MalformedPayloadDenied,
            params,
            (spec.arb_malformed)(form),
            move |sample| verify_subject(to_subj(form, sample), false, "proptest_malformed_sample"),
        )?;
        checked_tally(&mut count, malformed_count)?;
    }
    Ok(count)
}

/// Replays persisted [`super::HashingFormConformanceRegressionCase`] fixtures ahead of empty-encoding,
/// unsupported-version, boundary, seeded `proptest`, and single-use recovery checks across all nine single-family
/// boundary product wrappers.
pub fn run_hashing_declaration_form_conformance(
    _deps: &HashingFormConformanceDeps,
    params: HashingFormConformanceParams,
    payload: HashingFormConformancePayload,
) -> HashingFormConformanceReturn {
    let mut cases_verified = 0_usize;

    for case in payload.regression_cases {
        verify_subject(case.subject, case.expect_valid, &case.case_label)?;
        checked_tally(&mut cases_verified, 1)?;
    }

    let sample_params =
        build_hashing_form_sample_params(super::mock_proptest::HashingFormSampleParamsOverrides {
            seeded_cases: Some(params.proptest_cases),
            seed: Some(params.seed),
        });

    let byte_forms: Vec<HashingByteInputForm> = HashingByteInputRole::ALL
        .into_iter()
        .flat_map(|input_role| {
            [
                HashingByteInputForm {
                    input_role,
                    max_payload_bytes: 0,
                },
                HashingByteInputForm {
                    input_role,
                    max_payload_bytes: 4_096,
                },
            ]
        })
        .collect();
    let c1 = verify_form_family(
        FormFamilyRunnerSpec {
            forms: &byte_forms,
            build_samples: build_hashing_byte_input_form_samples,
            arb_valid: arb_hashing_byte_input_product,
            arb_malformed: arb_malformed_hashing_byte_input_product,
            to_subject: |accepted_form, product| HashingFormConformanceCaseSubject::ByteInput {
                accepted_form,
                product,
            },
            verify_empty_and_version_bounds: |form| {
                verify_vec_empty_and_versions("byte_input", |canonical_bytes| {
                    (HashingByteInputProduct {
                        form,
                        canonical_bytes,
                    })
                    .decode_receipt(DecodeHashingByteInputParams {
                        accepted_form: form,
                    })
                })
            },
        },
        params,
        sample_params,
    )?;
    checked_tally(&mut cases_verified, c1)?;

    let secret_forms = [
        HashingSecretInputForm {
            secret_form: SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length: 1,
            },
        },
        HashingSecretInputForm {
            secret_form: SecretFormDescriptor::PieceGroupKey {
                declared_byte_length: 32,
            },
        },
        HashingSecretInputForm {
            secret_form: SecretFormDescriptor::VerificationSecret {
                declared_byte_length: MAX_HASHING_SECRET_INPUT_BYTES,
            },
        },
    ];
    let c2 = verify_form_family(
        FormFamilyRunnerSpec {
            forms: &secret_forms,
            build_samples: build_hashing_secret_input_form_samples,
            arb_valid: arb_hashing_secret_input_product,
            arb_malformed: arb_malformed_hashing_secret_input_product,
            to_subject: |accepted_form, product| HashingFormConformanceCaseSubject::SecretInput {
                accepted_form,
                product,
            },
            verify_empty_and_version_bounds: |form| {
                for bad_tag in [0_u8, 2_u8] {
                    let raw_form = secret_form_with_declared_len(form.secret_form, 2);
                    let encoded_secret =
                        build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(raw_form),
                            secret_bytes: Some(vec![bad_tag, 0xBB_u8]),
                        });
                    verify_expected_refusal(
                        HashingFormConformanceCheck::UnsupportedVersionRejected,
                        HashingDeclarationError::UnsupportedEncodingVersion {
                            unsupported_wire_tag: bad_tag,
                        },
                        "secret_input_version",
                        (HashingSecretInputProduct {
                            form,
                            encoded_secret,
                        })
                        .decode_receipt(DecodeHashingSecretInputParams {
                            accepted_form: form,
                        }),
                    )?;
                }
                Ok(2)
            },
        },
        params,
        sample_params,
    )?;
    checked_tally(&mut cases_verified, c2)?;

    let outputs_verified = verify_output_product_families(params, sample_params)?;
    checked_tally(&mut cases_verified, outputs_verified)?;

    Ok(HashingFormConformanceSuccessReturn { cases_verified })
}
