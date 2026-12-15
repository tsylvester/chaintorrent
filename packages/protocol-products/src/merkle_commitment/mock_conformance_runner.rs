//! Execution engine for [`run_merkle_commitment_form_conformance`] replaying persisted regression cases and
//! `FileFailurePersistence::SourceParallel("proptest-regressions")` fixtures ahead of empty-encoding checks,
//! unsupported-version checks, boundary samples, and seeded `proptest` samples.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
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
    MerkleFormConformanceReturn, MerkleFormConformanceSuccessReturn, classify_refusal_check,
    verify_expected_refusal, verify_product_round_trip,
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
            classify_refusal_check(&product.canonical_bytes),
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
            classify_refusal_check(product.encoded_secret.expose_secret_bytes()),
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
            classify_refusal_check(&product.canonical_bytes),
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
            classify_refusal_check(&product.canonical_bytes),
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
            classify_refusal_check(&product.canonical_bytes),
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
                check: MerkleFormConformanceCheck::ValidFormRoundTrip,
                detail: label.to_owned(),
                decode_error: Some(err),
            }),
            (false, Err(_)) => Ok(()),
            (false, Ok(_)) => Err(MerkleFormConformanceError {
                check: MerkleFormConformanceCheck::ChallengeRelationMismatch,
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
    build_samples: fn(Form, MerkleFormSampleParams) -> Vec<P>,
    arb_valid: fn(Form) -> BoxedStrategy<P>,
    arb_malformed: fn(Form) -> BoxedStrategy<P>,
    to_subject: fn(Form, P) -> MerkleFormConformanceCaseSubject,
    verify_version_bounds: fn(Form) -> Result<usize, MerkleFormConformanceError>,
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
        count += (spec.verify_version_bounds)(form)?;
        for sample in (spec.build_samples)(form, sample_params) {
            verify_subject(&to_subject(form, sample), true, "boundary_sample")?;
            count += 1;
        }
        count += run_seeded_strategy(
            MerkleFormConformanceCheck::ValidFormRoundTrip,
            params,
            (spec.arb_valid)(form),
            |p| verify_subject(&to_subject(form, p.clone()), true, "valid_proptest"),
        )?;
        count += run_seeded_strategy(
            MerkleFormConformanceCheck::MalformedPayloadDenied,
            params,
            (spec.arb_malformed)(form),
            |p| verify_subject(&to_subject(form, p.clone()), false, "malformed_proptest"),
        )?;
    }
    Ok(count)
}

fn verify_vec_version_bounds<P, V>(
    build_with_bytes: impl Fn(Vec<u8>) -> P,
    decode: impl Fn(&P) -> Result<V, MerkleCommitmentError>,
    label: &str,
) -> Result<usize, MerkleFormConformanceError> {
    let empty_product = build_with_bytes(Vec::new());
    verify_expected_refusal(
        MerkleFormConformanceCheck::EmptyEncodingRefused,
        MerkleCommitmentError::EmptyCanonicalEncoding,
        label,
        decode(&empty_product),
    )?;
    for bad_tag in [0_u8, 2_u8] {
        let bad_ver = build_with_bytes(vec![bad_tag, 0xAA_u8]);
        verify_expected_refusal(
            MerkleFormConformanceCheck::UnsupportedVersionRejected,
            MerkleCommitmentError::UnsupportedEncodingVersion {
                unsupported_wire_tag: bad_tag,
            },
            label,
            decode(&bad_ver),
        )?;
    }
    Ok(3)
}

/// Replays persisted regression fixtures and executes valid round-trip, empty-encoding, unsupported-version,
/// and malformed-encoding refusal conformance checks across every closed form variant of all five Merkle
/// commitment product wrappers.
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
            build_samples: build_merkle_root_form_samples,
            arb_valid: arb_merkle_root_product,
            arb_malformed: arb_malformed_merkle_root_product,
            to_subject: |accepted_form, product| MerkleFormConformanceCaseSubject::Root {
                accepted_form,
                product,
            },
            verify_version_bounds: |form| {
                verify_vec_version_bounds(
                    |canonical_bytes| MerkleRootProduct {
                        form,
                        canonical_bytes,
                    },
                    |p| {
                        p.decode_receipt(DecodeMerkleRootParams {
                            accepted_form: form,
                        })
                    },
                    "merkle_root_version_bounds",
                )
            },
        },
        params,
        sample_params,
    )?;
    cases_verified += verify_form_family(
        FormFamilyRunnerSpec {
            forms: &MerkleVerificationSecretForm::ALL,
            build_samples: build_merkle_verification_secret_form_samples,
            arb_valid: arb_merkle_verification_secret_product,
            arb_malformed: arb_malformed_merkle_verification_secret_product,
            to_subject: |accepted_form, product| {
                MerkleFormConformanceCaseSubject::VerificationSecret {
                    accepted_form,
                    product,
                }
            },
            verify_version_bounds: |form| {
                for bad_tag in [0_u8, 2_u8] {
                    let encoded_secret =
                        build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                                declared_byte_length: 2,
                            }),
                            secret_bytes: Some(vec![bad_tag, 0xAA_u8]),
                        });
                    let bad = MerkleVerificationSecretProduct {
                        form,
                        encoded_secret,
                    };
                    verify_expected_refusal(
                        MerkleFormConformanceCheck::UnsupportedVersionRejected,
                        MerkleCommitmentError::UnsupportedEncodingVersion {
                            unsupported_wire_tag: bad_tag,
                        },
                        "merkle_secret_version_bounds",
                        bad.decode_receipt(DecodeMerkleVerificationSecretParams {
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
    cases_verified += verify_form_family(
        FormFamilyRunnerSpec {
            forms: &MerkleOutboardForm::ALL,
            build_samples: build_merkle_outboard_form_samples,
            arb_valid: arb_merkle_outboard_product,
            arb_malformed: arb_malformed_merkle_outboard_product,
            to_subject: |accepted_form, product| MerkleFormConformanceCaseSubject::Outboard {
                accepted_form,
                product,
            },
            verify_version_bounds: |form| {
                verify_vec_version_bounds(
                    |canonical_bytes| MerkleOutboardProduct {
                        form,
                        canonical_bytes,
                    },
                    |p| {
                        p.decode_receipt(DecodeMerkleOutboardParams {
                            accepted_form: form,
                        })
                    },
                    "merkle_outboard_version_bounds",
                )
            },
        },
        params,
        sample_params,
    )?;
    cases_verified += verify_form_family(
        FormFamilyRunnerSpec {
            forms: &MerkleVerifiedSliceForm::ALL,
            build_samples: build_merkle_verified_slice_form_samples,
            arb_valid: arb_merkle_verified_slice_product,
            arb_malformed: arb_malformed_merkle_verified_slice_product,
            to_subject: |accepted_form, product| MerkleFormConformanceCaseSubject::VerifiedSlice {
                accepted_form,
                product,
            },
            verify_version_bounds: |form| {
                verify_vec_version_bounds(
                    |canonical_bytes| MerkleVerifiedSliceProduct {
                        form,
                        canonical_bytes,
                    },
                    |p| {
                        p.decode_receipt(DecodeMerkleVerifiedSliceParams {
                            accepted_form: form,
                        })
                    },
                    "merkle_slice_version_bounds",
                )
            },
        },
        params,
        sample_params,
    )?;
    cases_verified += verify_form_family(
        FormFamilyRunnerSpec {
            forms: &MerkleCustodyChallengeForm::ALL,
            build_samples: build_merkle_custody_challenge_form_samples,
            arb_valid: arb_merkle_custody_challenge_product,
            arb_malformed: arb_malformed_merkle_custody_challenge_product,
            to_subject: |accepted_form, product| {
                MerkleFormConformanceCaseSubject::CustodyChallenge {
                    accepted_form,
                    product,
                }
            },
            verify_version_bounds: |form| {
                verify_vec_version_bounds(
                    |canonical_bytes| MerkleCustodyChallengeProduct {
                        form,
                        canonical_bytes,
                    },
                    |p| {
                        p.decode_receipt(DecodeMerkleCustodyChallengeParams {
                            accepted_form: form,
                            expected_request: None,
                        })
                    },
                    "merkle_challenge_version_bounds",
                )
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
                    MerkleFormConformanceCheck::ValidFormRoundTrip,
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
                    MerkleFormConformanceCheck::ChallengeRelationMismatch,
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
