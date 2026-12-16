//! Execution engine for [`run_signature_declaration_form_conformance`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParamsOverrides, SingleUseFormDescriptor,
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
    build_single_use_commit_params,
};
use proptest::prelude::BoxedStrategy;
use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};

use super::interface::{InternalAdmissionReturn, InternalBytesReturn};
use super::interface_descriptors::{
    DigitalSignatureFormDescriptor, SignatureMessageFormDescriptor,
    SignatureVerificationFormDescriptor, SigningKeyFormDescriptor, VerifyingKeyFormDescriptor,
};
use super::interface_error::{
    SignatureDeclarationConformanceCheck, SignatureDeclarationConformanceDeps,
    SignatureDeclarationConformanceError, SignatureDeclarationConformanceParams,
    SignatureDeclarationConformancePayload, SignatureDeclarationConformanceReturn,
    SignatureDeclarationConformanceSuccessReturn, SignatureDeclarationError,
    SignatureDeclarationProductSample, SignatureDeclarationRegressionCase,
};
use super::interface_products::{
    DigitalSignatureConstructorParams, DigitalSignatureProduct, DigitalSignatureReceiptParams,
    SignatureMessageConstructorParams, SignatureMessageProduct, SignatureMessageReceiptParams,
    SignatureVerificationConstructorParams, SignatureVerificationProduct,
    SignatureVerificationReceiptParams, SigningKeyConstructorParams, SigningKeyProduct,
    SigningKeyReceiptParams, SingleUseSigningMaterial, SingleUseSigningMaterialTryNewReturn,
    VerifyingKeyConstructorParams, VerifyingKeyProduct, VerifyingKeyReceiptParams,
};
use super::mock::{SigningKeyConstructorParamsOverrides, build_signing_key_product};
use super::mock_malformed::{
    arb_malformed_signing_key_product, arb_malformed_single_use_signing_material,
    arb_malformed_verifying_key_product,
};
use super::mock_malformed_transcript_and_outputs::{
    arb_malformed_digital_signature_product, arb_malformed_signature_message_product,
    arb_malformed_signature_verification_product,
};
use super::mock_proptest::{
    arb_digital_signature_product_for_form, arb_signature_message_product_for_form,
    arb_signature_verification_product_for_form, arb_signing_key_product_for_form,
    arb_single_use_signing_material_for_form, arb_verifying_key_product_for_form,
};

fn sample_from_single_use_signing_material(
    material: SingleUseSigningMaterial,
) -> SignatureDeclarationProductSample {
    SignatureDeclarationProductSample::SingleUseSigningMaterial {
        form_descriptor: material.form_descriptor,
        single_use_form_descriptor: material.custody.form_descriptor(),
        encoding: material.custody.expose_secret_bytes().to_vec(),
    }
}

fn reconstruct_single_use_signing_material(
    form_descriptor: SigningKeyFormDescriptor,
    single_use_form_descriptor: SingleUseFormDescriptor,
    encoding: &[u8],
) -> SingleUseSigningMaterialTryNewReturn {
    let material = match single_use_form_descriptor {
        SingleUseFormDescriptor::PublicUnscoped { .. } => {
            SingleUseMaterial::Public(encoding.to_vec())
        }
        SingleUseFormDescriptor::Unscoped { secret_form }
        | SingleUseFormDescriptor::AssetScoped { secret_form }
        | SingleUseFormDescriptor::EntitlementScoped { secret_form } => {
            let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: secret_form,
                secret_bytes: encoding.to_vec(),
            })
            .map_err(SignatureDeclarationError::SecretWrapper)?;
            SingleUseMaterial::Secret(secret)
        }
    };
    let custody = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: single_use_form_descriptor,
        material,
    })
    .map_err(SignatureDeclarationError::SingleUseWrapper)?;
    Ok(SingleUseSigningMaterial {
        form_descriptor,
        custody,
    })
}

fn verify_round_trip_bytes(
    regression: &SignatureDeclarationRegressionCase,
    first_bytes: &[u8],
    reencoded: InternalBytesReturn,
) -> SignatureDeclarationConformanceReturn {
    let check = regression.check;
    let second_bytes = reencoded.map_err(|error| {
        SignatureDeclarationConformanceError::ValidSampleDecodeFailed {
            check,
            minimized_regression: regression.clone(),
            error,
        }
    })?;
    if first_bytes != second_bytes.as_slice() {
        return Err(
            SignatureDeclarationConformanceError::NonDeterministicReencode {
                check: SignatureDeclarationConformanceCheck::DeterministicReencode,
                minimized_regression: regression.clone(),
                first_byte_length: first_bytes.len(),
                second_byte_length: second_bytes.len(),
            },
        );
    }
    Ok(SignatureDeclarationConformanceSuccessReturn { cases_verified: 1 })
}

fn verify_refusal_outcome<V>(
    regression: &SignatureDeclarationRegressionCase,
    decoded: InternalAdmissionReturn<V>,
) -> SignatureDeclarationConformanceReturn {
    match decoded {
        Err(_) => Ok(SignatureDeclarationConformanceSuccessReturn { cases_verified: 1 }),
        Ok(_) => Err(
            SignatureDeclarationConformanceError::MalformedSampleAccepted {
                check: regression.check,
                minimized_regression: regression.clone(),
            },
        ),
    }
}

fn round_trip_signing_key(product: &SigningKeyProduct) -> InternalBytesReturn {
    let view = product.decode_receipt(SigningKeyReceiptParams {
        accepted_form: product.form_descriptor,
    })?;
    let reencoded = SigningKeyProduct::try_new(SigningKeyConstructorParams {
        form_descriptor: product.form_descriptor,
        view,
    })?;
    Ok(reencoded.custody.expose_secret_bytes().to_vec())
}

fn round_trip_verifying_key(product: &VerifyingKeyProduct) -> InternalBytesReturn {
    let view = product.decode_receipt(VerifyingKeyReceiptParams {
        accepted_form: product.form_descriptor,
    })?;
    let reencoded = VerifyingKeyProduct::try_new(VerifyingKeyConstructorParams {
        form_descriptor: product.form_descriptor,
        view,
    })?;
    Ok(reencoded.encoding)
}

fn round_trip_signature_message(product: &SignatureMessageProduct) -> InternalBytesReturn {
    let view = product.decode_receipt(SignatureMessageReceiptParams {
        accepted_form: product.form_descriptor,
    })?;
    let reencoded = SignatureMessageProduct::try_new(SignatureMessageConstructorParams {
        form_descriptor: product.form_descriptor,
        view,
    })?;
    Ok(reencoded.encoding)
}

fn round_trip_digital_signature(product: &DigitalSignatureProduct) -> InternalBytesReturn {
    let view = product.decode_receipt(DigitalSignatureReceiptParams {
        accepted_form: product.form_descriptor,
    })?;
    let reencoded = DigitalSignatureProduct::try_new(DigitalSignatureConstructorParams {
        form_descriptor: product.form_descriptor,
        view,
    })?;
    Ok(reencoded.encoding)
}

fn round_trip_signature_verification(
    product: &SignatureVerificationProduct,
) -> InternalBytesReturn {
    let view = product.decode_receipt(SignatureVerificationReceiptParams {
        accepted_form: product.form_descriptor,
    })?;
    let reencoded =
        SignatureVerificationProduct::try_new(SignatureVerificationConstructorParams {
            form_descriptor: product.form_descriptor,
            view,
        })?;
    Ok(reencoded.encoding)
}

fn verify_valid_single_use_sample(
    regression: &SignatureDeclarationRegressionCase,
    form_descriptor: SigningKeyFormDescriptor,
    single_use_form_descriptor: SingleUseFormDescriptor,
    encoding: &[u8],
) -> SignatureDeclarationConformanceReturn {
    let check = regression.check;
    let first_su = reconstruct_single_use_signing_material(
        form_descriptor,
        single_use_form_descriptor,
        encoding,
    )
    .map_err(
        |error| SignatureDeclarationConformanceError::ValidSampleDecodeFailed {
            check,
            minimized_regression: regression.clone(),
            error,
        },
    )?;
    let view = first_su
        .decode_receipt(SigningKeyReceiptParams {
            accepted_form: form_descriptor,
        })
        .map_err(
            |error| SignatureDeclarationConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: regression.clone(),
                error,
            },
        )?;
    let second_su = SingleUseSigningMaterial::try_new(SigningKeyConstructorParams {
        form_descriptor,
        view,
    })
    .map_err(
        |error| SignatureDeclarationConformanceError::ValidSampleDecodeFailed {
            check,
            minimized_regression: regression.clone(),
            error,
        },
    )?;
    let second_bytes = second_su.custody.expose_secret_bytes();
    if encoding != second_bytes {
        return Err(
            SignatureDeclarationConformanceError::NonDeterministicReencode {
                check: SignatureDeclarationConformanceCheck::DeterministicReencode,
                minimized_regression: regression.clone(),
                first_byte_length: encoding.len(),
                second_byte_length: second_bytes.len(),
            },
        );
    }
    first_su
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides::default(),
        ))
        .map_err(
            |commit_err| SignatureDeclarationConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: regression.clone(),
                error: commit_err.reason().clone(),
            },
        )?;
    second_su
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::OutputEmission),
            },
        ))
        .map_err(
            |commit_err| SignatureDeclarationConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: regression.clone(),
                error: commit_err.reason().clone(),
            },
        )?;
    Ok(SignatureDeclarationConformanceSuccessReturn { cases_verified: 1 })
}

fn verify_malformed_single_use_sample(
    regression: &SignatureDeclarationRegressionCase,
    form_descriptor: SigningKeyFormDescriptor,
    single_use_form_descriptor: SingleUseFormDescriptor,
    encoding: &[u8],
) -> SignatureDeclarationConformanceReturn {
    let Ok(su_product) = reconstruct_single_use_signing_material(
        form_descriptor,
        single_use_form_descriptor,
        encoding,
    ) else {
        return Ok(SignatureDeclarationConformanceSuccessReturn { cases_verified: 1 });
    };
    verify_refusal_outcome(
        regression,
        su_product.decode_receipt(SigningKeyReceiptParams {
            accepted_form: form_descriptor,
        }),
    )
}

fn verify_regression_case(
    regression: &SignatureDeclarationRegressionCase,
) -> SignatureDeclarationConformanceReturn {
    match regression.check {
        SignatureDeclarationConformanceCheck::ValidRoundTrip
        | SignatureDeclarationConformanceCheck::DeterministicReencode => match &regression.sample {
            SignatureDeclarationProductSample::SigningKey(p) => verify_round_trip_bytes(
                regression,
                p.custody.expose_secret_bytes(),
                round_trip_signing_key(p),
            ),
            SignatureDeclarationProductSample::SingleUseSigningMaterial {
                form_descriptor,
                single_use_form_descriptor,
                encoding,
            } => verify_valid_single_use_sample(
                regression,
                *form_descriptor,
                *single_use_form_descriptor,
                encoding,
            ),
            SignatureDeclarationProductSample::VerifyingKey(p) => {
                verify_round_trip_bytes(regression, &p.encoding, round_trip_verifying_key(p))
            }
            SignatureDeclarationProductSample::SignatureMessage(p) => {
                verify_round_trip_bytes(regression, &p.encoding, round_trip_signature_message(p))
            }
            SignatureDeclarationProductSample::DigitalSignature(p) => {
                verify_round_trip_bytes(regression, &p.encoding, round_trip_digital_signature(p))
            }
            SignatureDeclarationProductSample::SignatureVerification(p) => verify_round_trip_bytes(
                regression,
                &p.encoding,
                round_trip_signature_verification(p),
            ),
        },
        SignatureDeclarationConformanceCheck::MalformedRejected => match &regression.sample {
            SignatureDeclarationProductSample::SigningKey(p) => {
                verify_refusal_outcome(regression, round_trip_signing_key(p))
            }
            SignatureDeclarationProductSample::SingleUseSigningMaterial {
                form_descriptor,
                single_use_form_descriptor,
                encoding,
            } => verify_malformed_single_use_sample(
                regression,
                *form_descriptor,
                *single_use_form_descriptor,
                encoding,
            ),
            SignatureDeclarationProductSample::VerifyingKey(p) => {
                verify_refusal_outcome(regression, round_trip_verifying_key(p))
            }
            SignatureDeclarationProductSample::SignatureMessage(p) => {
                verify_refusal_outcome(regression, round_trip_signature_message(p))
            }
            SignatureDeclarationProductSample::DigitalSignature(p) => {
                verify_refusal_outcome(regression, round_trip_digital_signature(p))
            }
            SignatureDeclarationProductSample::SignatureVerification(p) => {
                verify_refusal_outcome(regression, round_trip_signature_verification(p))
            }
        },
    }
}

fn checked_accumulate(total: usize, increment: usize) -> usize {
    total
        .checked_add(increment)
        .expect("verified conformance sample count fits in usize")
}

fn run_seeded_strategy<T: std::fmt::Debug + 'static>(
    params: SignatureDeclarationConformanceParams,
    check: SignatureDeclarationConformanceCheck,
    strategy: BoxedStrategy<T>,
    wrap_sample: fn(T) -> SignatureDeclarationProductSample,
) -> SignatureDeclarationConformanceReturn {
    let cases_count =
        usize::try_from(params.proptest_cases).expect("u32 proptest_cases fits in usize");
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
    let run_result = runner.run(&strategy, |item| {
        let candidate = SignatureDeclarationRegressionCase {
            check,
            sample: wrap_sample(item),
        };
        verify_regression_case(&candidate).map_err(|err| TestCaseError::fail(err.to_string()))?;
        Ok(())
    });
    match run_result {
        Ok(()) => Ok(SignatureDeclarationConformanceSuccessReturn {
            cases_verified: cases_count,
        }),
        Err(TestError::Fail(_reason, shrunk_item)) => {
            let shrunk_regression = SignatureDeclarationRegressionCase {
                check,
                sample: wrap_sample(shrunk_item),
            };
            verify_regression_case(&shrunk_regression)
        }
        Err(TestError::Abort(_reason)) => {
            let fallback = SignatureDeclarationRegressionCase {
                check,
                sample: SignatureDeclarationProductSample::SigningKey(build_signing_key_product(
                    SigningKeyConstructorParamsOverrides::default(),
                )),
            };
            Err(
                SignatureDeclarationConformanceError::MalformedSampleAccepted {
                    check,
                    minimized_regression: fallback,
                },
            )
        }
    }
}

struct FormStrategyPair<T> {
    valid_strategy: BoxedStrategy<T>,
    malformed_strategy: BoxedStrategy<T>,
    wrap_sample: fn(T) -> SignatureDeclarationProductSample,
}

fn run_form_pair<T: std::fmt::Debug + 'static>(
    params: SignatureDeclarationConformanceParams,
    pair: FormStrategyPair<T>,
) -> SignatureDeclarationConformanceReturn {
    let valid_count = run_seeded_strategy(
        params,
        SignatureDeclarationConformanceCheck::ValidRoundTrip,
        pair.valid_strategy,
        pair.wrap_sample,
    )?
    .cases_verified;
    let malformed_count = run_seeded_strategy(
        params,
        SignatureDeclarationConformanceCheck::MalformedRejected,
        pair.malformed_strategy,
        pair.wrap_sample,
    )?
    .cases_verified;
    Ok(SignatureDeclarationConformanceSuccessReturn {
        cases_verified: checked_accumulate(valid_count, malformed_count),
    })
}

/// Reusable four-slot product-form conformance runner replaying persisted regression cases ahead of seeded `proptest` valid-form round-trip determinism and shrinking malformed-encoding refusal checks across all six single-family boundary products.
pub fn run_signature_declaration_form_conformance(
    _deps: &SignatureDeclarationConformanceDeps,
    params: SignatureDeclarationConformanceParams,
    payload: SignatureDeclarationConformancePayload,
) -> SignatureDeclarationConformanceReturn {
    let mut cases_verified: usize = 0;
    for regression in &payload.regression_cases {
        let verified = verify_regression_case(regression)?.cases_verified;
        cases_verified = checked_accumulate(cases_verified, verified);
    }
    if params.proptest_cases == 0 {
        return Ok(SignatureDeclarationConformanceSuccessReturn { cases_verified });
    }
    for form in SigningKeyFormDescriptor::ALL {
        let sk_count = run_form_pair(
            params,
            FormStrategyPair {
                valid_strategy: arb_signing_key_product_for_form(form),
                malformed_strategy: arb_malformed_signing_key_product(form),
                wrap_sample: SignatureDeclarationProductSample::SigningKey,
            },
        )?
        .cases_verified;
        cases_verified = checked_accumulate(cases_verified, sk_count);

        let su_count = run_form_pair(
            params,
            FormStrategyPair {
                valid_strategy: arb_single_use_signing_material_for_form(form),
                malformed_strategy: arb_malformed_single_use_signing_material(form),
                wrap_sample: sample_from_single_use_signing_material,
            },
        )?
        .cases_verified;
        cases_verified = checked_accumulate(cases_verified, su_count);
    }
    for form in VerifyingKeyFormDescriptor::ALL {
        let vk_count = run_form_pair(
            params,
            FormStrategyPair {
                valid_strategy: arb_verifying_key_product_for_form(form),
                malformed_strategy: arb_malformed_verifying_key_product(form),
                wrap_sample: SignatureDeclarationProductSample::VerifyingKey,
            },
        )?
        .cases_verified;
        cases_verified = checked_accumulate(cases_verified, vk_count);
    }
    for form in SignatureMessageFormDescriptor::ALL {
        let msg_count = run_form_pair(
            params,
            FormStrategyPair {
                valid_strategy: arb_signature_message_product_for_form(form),
                malformed_strategy: arb_malformed_signature_message_product(form),
                wrap_sample: SignatureDeclarationProductSample::SignatureMessage,
            },
        )?
        .cases_verified;
        cases_verified = checked_accumulate(cases_verified, msg_count);
    }
    for form in DigitalSignatureFormDescriptor::ALL {
        let sig_count = run_form_pair(
            params,
            FormStrategyPair {
                valid_strategy: arb_digital_signature_product_for_form(form),
                malformed_strategy: arb_malformed_digital_signature_product(form),
                wrap_sample: SignatureDeclarationProductSample::DigitalSignature,
            },
        )?
        .cases_verified;
        cases_verified = checked_accumulate(cases_verified, sig_count);
    }
    for form in SignatureVerificationFormDescriptor::ALL {
        let ver_count = run_form_pair(
            params,
            FormStrategyPair {
                valid_strategy: arb_signature_verification_product_for_form(form),
                malformed_strategy: arb_malformed_signature_verification_product(form),
                wrap_sample: SignatureDeclarationProductSample::SignatureVerification,
            },
        )?
        .cases_verified;
        cases_verified = checked_accumulate(cases_verified, ver_count);
    }
    Ok(SignatureDeclarationConformanceSuccessReturn { cases_verified })
}
