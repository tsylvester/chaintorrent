//! Unit tests for [`super::SignatureContractCheckKind`], regression `check_kind` projections, secret-free keypair-fixture and [`super::SignatureContractViolation`] diagnostics, `Error::source` chaining, builders, and standalone function mocks (`CR-03`).

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::acceptance::{
    SignatureAcceptedFormsOverrides, SignatureCompositionRefusal, SignatureEmittedOutputForm,
    build_signature_accepted_forms,
};
use crate::declaration::{
    DigitalSignatureConstructorParamsOverrides, DigitalSignatureFormDescriptor,
    ML_DSA_SEED_SIGNING_KEY_BYTES, SignatureDeclarationError, SignatureIdentifier,
    SignatureInputSlot, SignatureMessageConstructorParamsOverrides, SignatureOperationKind,
    SignatureSignInputSlot, SignatureVerificationFormDescriptor,
    SigningKeyConstructorParamsOverrides, SigningKeyFormDescriptor, SigningKeyViewOverrides,
    VerifyingKeyConstructorParamsOverrides, build_digital_signature_product,
    build_signature_message_product, build_signing_key_constructor_params,
    build_signing_key_product, build_signing_key_view, build_single_use_signing_material,
    build_verifying_key_product,
};
use crate::error::{
    SignatureDisposition, SignatureError, SignatureErrorClassification,
    SignatureErrorParamsOverrides, SignaturePreEffectDisposition, SignatureRecoverableSignCause,
    SignatureRefusalDetail, build_signature_error_params,
};
use crate::port::{
    SignatureSignInputOverrides, SignatureVerifyInputOverrides, build_signature_sign_input,
    build_signature_verify_input,
};

use super::interface_contract::TestUnitReturn;
use super::test::poll_ready;
use super::{
    CallSignatureFn, DEFAULT_SIGNATURE_CONTRACT_PROPTEST_CASES,
    MAX_SIGNATURE_CONTRACT_PROPTEST_CASES, RunSignatureConsumerContractFn,
    RunSignatureProducerContractFn, SignatureCallDepsOverrides, SignatureCallInput,
    SignatureCallParamsOverrides, SignatureCallPayloadOverrides,
    SignatureConsumerContractPayloadOverrides, SignatureConsumerRegressionCaseOverrides,
    SignatureConsumerRegressionSample, SignatureContractCheckKind,
    SignatureContractKeypairFixtureOverrides, SignatureContractRegressionCase,
    SignatureContractRunnerParamsOverrides, SignatureContractViolation,
    SignatureProducerContractPayloadOverrides, SignatureProducerRegressionCaseOverrides,
    SignatureProducerRegressionSample, build_signature_call_deps, build_signature_call_params,
    build_signature_call_payload, build_signature_consumer_contract_payload,
    build_signature_consumer_regression_case, build_signature_contract_keypair_fixture,
    build_signature_contract_runner_params, build_signature_producer_contract_payload,
    build_signature_producer_regression_case, mock_call_signature,
    mock_run_signature_consumer_contract, mock_run_signature_producer_contract,
};

/// Covers: CR-03@v3, BRANCH-CONTRACT-IDENTIFIER-AND-VIOLATION-DIAGNOSTICS
/// Contract: SignatureContractCheckKind::name maps all six variants to distinct lowercase snake-case spellings, check_kind() maps every producer, consumer, and sum regression variant to its owning phase, SignatureContractKeypairFixture Debug omits secret bytes, and SignatureContractViolation Debug/Display/Error::source obey secret-free formatting and exact 5-arm source delegation.
/// Arrange: all six SignatureContractCheckKind variants, all two producer and nine consumer regression sample variants, a keypair fixture with ASCII secret marker bytes, and all ten SignatureContractViolation variants (including Some/None reason variants).
/// Act: evaluate name(), check_kind(), Debug, Display, and std::error::Error::source() across every variant.
/// Assert: all six spellings are distinct and exact, every check_kind() matches its owning phase, zero raw secret marker bytes appear in any Debug or Display output, and Error::source() returns Some exclusively on the five declared arms.
#[test]
fn contract_identifiers_fixture_debug_and_violation_diagnostics_are_exact_and_secret_free()
-> TestUnitReturn {
    // Arrange
    let expected_names = [
        (
            SignatureContractCheckKind::ProducerSignOutputConformance,
            "producer_sign_output_conformance",
        ),
        (
            SignatureContractCheckKind::ProducerVerifyReceiptConformance,
            "producer_verify_receipt_conformance",
        ),
        (
            SignatureContractCheckKind::ConsumerAcceptedFormsAndBounds,
            "consumer_accepted_forms_and_bounds",
        ),
        (
            SignatureContractCheckKind::ConsumerUnacceptedFormDescriptors,
            "consumer_unaccepted_form_descriptors",
        ),
        (
            SignatureContractCheckKind::ConsumerOutsideDeclaredBounds,
            "consumer_outside_declared_bounds",
        ),
        (
            SignatureContractCheckKind::ConsumerMalformedEncodingsAndInvalidValues,
            "consumer_malformed_encodings_and_invalid_values",
        ),
    ];

    let msg =
        build_signature_message_product(SignatureMessageConstructorParamsOverrides::default());
    let sig =
        build_digital_signature_product(DigitalSignatureConstructorParamsOverrides::default());
    let vk = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides::default());
    let secret_marker = b"FIXTURE-VIOLATION-SECRET-MARK-77";
    let marked_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: ML_DSA_SEED_SIGNING_KEY_BYTES,
        }),
        secret_bytes: Some(secret_marker.to_vec()),
    });
    let marked_sk_params =
        build_signing_key_constructor_params(SigningKeyConstructorParamsOverrides {
            form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87IdentitySeed),
            view: Some(build_signing_key_view(SigningKeyViewOverrides {
                signing_key_material: Some(marked_secret.clone()),
                ..SigningKeyViewOverrides::default()
            })),
        });
    let marked_fixture =
        build_signature_contract_keypair_fixture(SignatureContractKeypairFixtureOverrides {
            signing_key_params: Some(marked_sk_params.clone()),
            verifying_key: None,
        });
    let marked_sk_product = build_signing_key_product(SigningKeyConstructorParamsOverrides {
        form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87IdentitySeed),
        view: Some(marked_sk_params.view),
    });
    let marked_su = build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
        form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87IdentitySeed),
        view: Some(build_signing_key_view(SigningKeyViewOverrides {
            signing_key_material: Some(marked_secret),
            ..SigningKeyViewOverrides::default()
        })),
    });

    let prod_sign_reg =
        build_signature_producer_regression_case(SignatureProducerRegressionCaseOverrides {
            plan_params: None,
            sample: Some(SignatureProducerRegressionSample::Sign {
                signing_key_form: SigningKeyFormDescriptor::MlDsa87IdentitySeed,
                use_single_use_custody: true,
                message: msg.clone(),
            }),
        });
    let prod_ver_reg =
        build_signature_producer_regression_case(SignatureProducerRegressionCaseOverrides {
            plan_params: None,
            sample: Some(SignatureProducerRegressionSample::Verify {
                signing_key_form: SigningKeyFormDescriptor::MlDsa87IdentitySeed,
                message: msg.clone(),
            }),
        });

    let consumer_samples = [
        (
            SignatureConsumerRegressionSample::AcceptedSign {
                signing_key_form: SigningKeyFormDescriptor::MlDsa87IdentitySeed,
                use_single_use_custody: false,
                message: msg.clone(),
            },
            SignatureContractCheckKind::ConsumerAcceptedFormsAndBounds,
        ),
        (
            SignatureConsumerRegressionSample::AcceptedVerify {
                signing_key_form: SigningKeyFormDescriptor::MlDsa87IdentitySeed,
                message: msg.clone(),
            },
            SignatureContractCheckKind::ConsumerAcceptedFormsAndBounds,
        ),
        (
            SignatureConsumerRegressionSample::OutsideBoundsSign {
                signing_key_form: SigningKeyFormDescriptor::MlDsa87IdentitySeed,
                use_single_use_custody: true,
                message: msg.clone(),
            },
            SignatureContractCheckKind::ConsumerOutsideDeclaredBounds,
        ),
        (
            SignatureConsumerRegressionSample::OutsideBoundsVerify {
                signing_key_form: SigningKeyFormDescriptor::MlDsa87IdentitySeed,
                message: msg.clone(),
            },
            SignatureContractCheckKind::ConsumerOutsideDeclaredBounds,
        ),
        (
            SignatureConsumerRegressionSample::MalformedSigningKey {
                product: marked_sk_product.clone(),
                message: msg.clone(),
            },
            SignatureContractCheckKind::ConsumerMalformedEncodingsAndInvalidValues,
        ),
        (
            SignatureConsumerRegressionSample::MalformedVerifyingKey {
                product: vk,
                message: msg.clone(),
                signature: sig.clone(),
            },
            SignatureContractCheckKind::ConsumerMalformedEncodingsAndInvalidValues,
        ),
        (
            SignatureConsumerRegressionSample::MalformedMessageOnSign {
                signing_key_form: SigningKeyFormDescriptor::MlDsa87IdentitySeed,
                use_single_use_custody: true,
                message: msg.clone(),
            },
            SignatureContractCheckKind::ConsumerMalformedEncodingsAndInvalidValues,
        ),
        (
            SignatureConsumerRegressionSample::MalformedMessageOnVerify {
                signing_key_form: SigningKeyFormDescriptor::MlDsa87IdentitySeed,
                message: msg.clone(),
                signature: sig.clone(),
            },
            SignatureContractCheckKind::ConsumerMalformedEncodingsAndInvalidValues,
        ),
        (
            SignatureConsumerRegressionSample::MalformedOrInvalidSignature {
                signing_key_form: SigningKeyFormDescriptor::MlDsa87IdentitySeed,
                message: msg.clone(),
                signature: sig,
            },
            SignatureContractCheckKind::ConsumerMalformedEncodingsAndInvalidValues,
        ),
    ];

    let cons_malformed_reg =
        build_signature_consumer_regression_case(SignatureConsumerRegressionCaseOverrides {
            plan_params: None,
            sample: Some(SignatureConsumerRegressionSample::MalformedSigningKey {
                product: marked_sk_product,
                message: msg,
            }),
        });

    let marked_err_params = build_signature_error_params(SignatureErrorParamsOverrides {
        classification: Some(SignatureErrorClassification::SignPreEffect {
            disposition: SignaturePreEffectDisposition::ValueRefusal,
            cause: SignatureRecoverableSignCause::ReceiptFormRefusal {
                expected_slot: SignatureSignInputSlot::SigningKey,
            },
            unconsumed_signing_material: Some(marked_su),
        }),
        ..SignatureErrorParamsOverrides::default()
    });
    let marked_call_err = Box::new(SignatureError::new(marked_err_params));
    let base_err_params = build_signature_error_params(SignatureErrorParamsOverrides::default());
    let unrecovered_call_err = Box::new(SignatureError::new(base_err_params));

    let violations_expecting_no_source = [
        SignatureContractViolation::InvalidProptestCasesPerForm {
            requested_cases: 0,
            max_cases: MAX_SIGNATURE_CONTRACT_PROPTEST_CASES,
        },
        SignatureContractViolation::UnregisteredTargetMember {
            identifier: SignatureIdentifier::Secp256k1,
        },
        SignatureContractViolation::KeypairFixtureSetMismatch {
            expected_forms: BTreeSet::from([SigningKeyFormDescriptor::MlDsa87IdentitySeed]),
            supplied_forms: BTreeSet::from([SigningKeyFormDescriptor::Ed25519IdentitySeed]),
        },
        SignatureContractViolation::InvalidKeypairFixture {
            signing_key_form: SigningKeyFormDescriptor::MlDsa87IdentitySeed,
            reason: None,
        },
        SignatureContractViolation::ExpectedAcceptanceRefusalSucceeded {
            check_kind: SignatureContractCheckKind::ConsumerUnacceptedFormDescriptors,
            accepted: build_signature_accepted_forms(SignatureAcceptedFormsOverrides::default()),
        },
        SignatureContractViolation::EmittedOutputConformanceFailed {
            check_kind: SignatureContractCheckKind::ProducerSignOutputConformance,
            expected_form: SignatureEmittedOutputForm::DigitalSignature(
                DigitalSignatureFormDescriptor::MlDsa87,
            ),
            actual_form: SignatureEmittedOutputForm::VerificationReceipt(
                SignatureVerificationFormDescriptor::MlDsa87,
            ),
            reason: None,
            shrunk_regression: Some(SignatureContractRegressionCase::Producer(
                prod_sign_reg.clone(),
            )),
        },
        SignatureContractViolation::ExpectedRefusalSucceeded {
            check_kind: SignatureContractCheckKind::ConsumerMalformedEncodingsAndInvalidValues,
            operation: SignatureOperationKind::Sign,
            emitted_form: SignatureEmittedOutputForm::DigitalSignature(
                DigitalSignatureFormDescriptor::MlDsa87,
            ),
            shrunk_regression: Some(SignatureContractRegressionCase::Consumer(
                cons_malformed_reg.clone(),
            )),
        },
    ];

    let violations_expecting_some_source = [
        SignatureContractViolation::InvalidKeypairFixture {
            signing_key_form: SigningKeyFormDescriptor::MlDsa87IdentitySeed,
            reason: Some(SignatureDeclarationError::NonCanonicalProductEncoding),
        },
        SignatureContractViolation::UnexpectedAcceptanceRefusal {
            check_kind: SignatureContractCheckKind::ProducerSignOutputConformance,
            refusal: SignatureCompositionRefusal::OperationMismatch {
                planned_operation: SignatureOperationKind::Sign,
                actual_operation: SignatureOperationKind::Verify,
            },
        },
        SignatureContractViolation::UnexpectedCallFailure {
            check_kind: SignatureContractCheckKind::ProducerSignOutputConformance,
            error: marked_call_err,
            shrunk_regression: Some(SignatureContractRegressionCase::Producer(
                prod_sign_reg.clone(),
            )),
        },
        SignatureContractViolation::EmittedOutputConformanceFailed {
            check_kind: SignatureContractCheckKind::ProducerVerifyReceiptConformance,
            expected_form: SignatureEmittedOutputForm::VerificationReceipt(
                SignatureVerificationFormDescriptor::MlDsa87,
            ),
            actual_form: SignatureEmittedOutputForm::VerificationReceipt(
                SignatureVerificationFormDescriptor::MlDsa87,
            ),
            reason: Some(SignatureDeclarationError::NonCanonicalProductEncoding),
            shrunk_regression: Some(SignatureContractRegressionCase::Producer(
                prod_ver_reg.clone(),
            )),
        },
        SignatureContractViolation::RefusalContractMismatch {
            check_kind: SignatureContractCheckKind::ConsumerMalformedEncodingsAndInvalidValues,
            expected_disposition: SignatureDisposition::ValueRefusal,
            expected_refusal_detail: Some(SignatureRefusalDetail::ReceiptFormRefusal {
                expected_slot: SignatureInputSlot::SigningKey,
            }),
            expected_single_use_recovery: true,
            single_use_recovered: false,
            actual_error: unrecovered_call_err,
            shrunk_regression: Some(SignatureContractRegressionCase::Consumer(
                cons_malformed_reg.clone(),
            )),
        },
    ];

    // Act
    let fixture_debug = format!("{marked_fixture:?}");
    let sum_prod_kind = SignatureContractRegressionCase::Producer(prod_sign_reg).check_kind();
    let sum_ver_kind = SignatureContractRegressionCase::Producer(prod_ver_reg).check_kind();
    let sum_cons_kind = SignatureContractRegressionCase::Consumer(cons_malformed_reg).check_kind();

    // Assert
    assert_eq!(expected_names.len(), SignatureContractCheckKind::ALL.len());
    let mut distinct_names = BTreeSet::new();
    for (variant, expected_name) in expected_names {
        assert_eq!(variant.name(), expected_name);
        assert!(distinct_names.insert(variant.name()));
    }
    assert_eq!(
        sum_prod_kind,
        SignatureContractCheckKind::ProducerSignOutputConformance
    );
    assert_eq!(
        sum_ver_kind,
        SignatureContractCheckKind::ProducerVerifyReceiptConformance
    );
    assert_eq!(
        sum_cons_kind,
        SignatureContractCheckKind::ConsumerMalformedEncodingsAndInvalidValues
    );
    for (sample, expected_kind) in consumer_samples {
        assert_eq!(sample.check_kind(), expected_kind);
    }
    assert!(fixture_debug.contains("MlDsa87IdentitySeed"));
    assert!(!fixture_debug.contains("FIXTURE-VIOLATION-SECRET-MARK-77"));

    for v in &violations_expecting_no_source {
        assert!(v.source().is_none());
        let dbg = format!("{v:?}");
        let disp = v.to_string();
        assert!(!disp.is_empty());
        assert!(!dbg.contains("FIXTURE-VIOLATION-SECRET-MARK-77"));
        assert!(!disp.contains("FIXTURE-VIOLATION-SECRET-MARK-77"));
    }
    for v in &violations_expecting_some_source {
        assert!(v.source().is_some());
        let dbg = format!("{v:?}");
        let disp = v.to_string();
        assert!(!disp.is_empty());
        assert!(!dbg.contains("FIXTURE-VIOLATION-SECRET-MARK-77"));
        assert!(!disp.contains("FIXTURE-VIOLATION-SECRET-MARK-77"));
    }
    Ok(())
} // contract_identifiers_fixture_debug_and_violation_diagnostics_are_exact_and_secret_free

/// Covers: CR-03@v3
/// Contract: test-support builders and standalone function mocks (mock_call_signature, mock_run_signature_producer_contract, mock_run_signature_consumer_contract) satisfy CallSignatureFn, RunSignatureProducerContractFn, and RunSignatureConsumerContractFn and return valid built defaults.
/// Arrange: default built deps, Sign and Verify call params/payloads, and producer and consumer contract runner params and payloads.
/// Act: invoke mock_call_signature for Sign and Verify, mock_run_signature_producer_contract, and mock_run_signature_consumer_contract through their typed function-pointer aliases.
/// Assert: DEFAULT_SIGNATURE_CONTRACT_PROPTEST_CASES == 16, MAX_SIGNATURE_CONTRACT_PROPTEST_CASES == 1_024, mock_call_signature resolves to Sign and Verify operations, and both contract-runner mocks resolve to Ok defaults for MlDsa87.
#[test]
fn standalone_function_mocks_and_builders_return_valid_defaults() -> TestUnitReturn {
    // Arrange
    let call_fn: CallSignatureFn = mock_call_signature;
    let prod_fn: RunSignatureProducerContractFn = mock_run_signature_producer_contract;
    let cons_fn: RunSignatureConsumerContractFn = mock_run_signature_consumer_contract;

    let deps = build_signature_call_deps(SignatureCallDepsOverrides::default());
    let sign_params = build_signature_call_params(SignatureCallParamsOverrides::default());
    let sign_payload = build_signature_call_payload(SignatureCallPayloadOverrides {
        idempotency_key: None,
        input: Some(SignatureCallInput::Sign(build_signature_sign_input(
            SignatureSignInputOverrides::default(),
        ))),
    });
    let verify_params = build_signature_call_params(SignatureCallParamsOverrides {
        identifier: None,
        plan_params: Some(crate::declaration::build_signature_stage_plan_params(
            crate::declaration::SignatureStagePlanParamsInputOverrides {
                operation: Some(SignatureOperationKind::Verify),
                ..crate::declaration::SignatureStagePlanParamsInputOverrides::default()
            },
        )),
    });
    let verify_payload = build_signature_call_payload(SignatureCallPayloadOverrides {
        idempotency_key: None,
        input: Some(SignatureCallInput::Verify(build_signature_verify_input(
            SignatureVerifyInputOverrides::default(),
        ))),
    });
    let runner_params =
        build_signature_contract_runner_params(SignatureContractRunnerParamsOverrides::default());
    let prod_payload = build_signature_producer_contract_payload(
        SignatureProducerContractPayloadOverrides::default(),
    );
    let cons_payload = build_signature_consumer_contract_payload(
        SignatureConsumerContractPayloadOverrides::default(),
    );

    // Act
    let sign_out = poll_ready(call_fn(&deps, sign_params, sign_payload))??;
    let verify_out = poll_ready(call_fn(&deps, verify_params, verify_payload))??;
    let prod_out = poll_ready(prod_fn(&deps, runner_params.clone(), prod_payload))??;
    let cons_out = poll_ready(cons_fn(&deps, runner_params, cons_payload))??;

    // Assert
    assert_eq!(DEFAULT_SIGNATURE_CONTRACT_PROPTEST_CASES, 16);
    assert_eq!(MAX_SIGNATURE_CONTRACT_PROPTEST_CASES, 1_024);
    assert_eq!(sign_out.operation(), SignatureOperationKind::Sign);
    assert_eq!(verify_out.operation(), SignatureOperationKind::Verify);
    assert_eq!(prod_out.member_identifier, SignatureIdentifier::MlDsa87);
    assert_eq!(cons_out.member_identifier, SignatureIdentifier::MlDsa87);
    Ok(())
} // standalone_function_mocks_and_builders_return_valid_defaults
