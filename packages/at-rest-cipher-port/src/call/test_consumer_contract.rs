//! Unit tests for `run_at_rest_cipher_consumer_contract` and contract-error `Display` / `std::error::Error::source`.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseFormDescriptor};

use crate::acceptance::AtRestCipherCompositionRefusal;
use crate::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherDeclaration,
    AtRestCipherDeclarationConstructorParamsOverrides, AtRestCipherDeclarationError,
    AtRestCipherIdentifier, AtRestCipherOperation, AtRestContextFormDescriptor,
    AtRestPlaintextFormDescriptor, build_at_rest_cipher_declaration_constructor_params,
};
use crate::error::{
    AtRestCipherDisposition, AtRestCipherError, AtRestCipherErrorNewParams,
    AtRestCipherTypedFailure, AtRestLiveRefusalDetail, AtRestPreEffectDisposition,
    AtRestReceiptSlot,
};

use super::interface::{
    AtRestConsumerContractCheck, AtRestConsumerContractError, AtRestProducerContractCheck,
    AtRestProducerContractError,
};
use super::mock::{
    AtRestConsumerContractParamsOverrides, AtRestConsumerContractPayloadOverrides,
    AtRestConsumerRegressionCaseOverrides, build_at_rest_cipher_call_deps,
    build_at_rest_consumer_contract_deps, build_at_rest_consumer_contract_params,
    build_at_rest_consumer_contract_payload, build_at_rest_consumer_regression_case,
};
use super::run_at_rest_cipher_consumer_contract;
use super::test_support_port::{RoundTripTestPort, deps_for_port, poll_ready};

/// Covers: CR-07@v3, BRANCH-CONSUMER-CONTRACT-INVALID-PARAMS
/// Contract: run_at_rest_cipher_consumer_contract refuses cases_per_form == 0 with ZeroCasesPerForm.
/// Arrange: empty call_deps and AtRestConsumerContractParams with cases_per_form == 0.
/// Act: invoke run_at_rest_cipher_consumer_contract and poll the future.
/// Assert: returns Err(AtRestConsumerContractError::ZeroCasesPerForm).
#[test]
fn consumer_contract_refuses_zero_cases_per_form() {
    // Arrange
    let deps = build_at_rest_consumer_contract_deps(
        build_at_rest_cipher_call_deps(BTreeMap::new(), Default::default()),
        Default::default(),
    );
    let params = build_at_rest_consumer_contract_params(AtRestConsumerContractParamsOverrides {
        cases_per_form: Some(0),
        ..Default::default()
    });
    let payload = build_at_rest_consumer_contract_payload(Default::default());

    // Act
    let err = poll_ready(run_at_rest_cipher_consumer_contract(&deps, params, payload))
        .expect_err("zero cases_per_form must fail closed");

    // Assert
    assert_eq!(err, AtRestConsumerContractError::ZeroCasesPerForm);
} // consumer_contract_refuses_zero_cases_per_form

/// Covers: CR-07@v3, IW-05@v3, BRANCH-CONSUMER-CONTRACT-VIOLATION
/// Contract: run_at_rest_cipher_consumer_contract halts with typed AtRestConsumerContractError when a port admits corrupted regression context, returns wrong refusal disposition, drops single-use recovery, or admits tampered ciphertext.
/// Arrange: four faulty RoundTripTestPort configurations (admit_corrupted_context, wrong_disposition_on_malformed, drop_recovery_on_refusal, admit_tampered_ciphertext) with a persisted regression fixture.
/// Act: invoke run_at_rest_cipher_consumer_contract against each faulty port.
/// Assert: each returns the exact expected AtRestConsumerContractError variant naming MalformedInputValueRefusalRecovery.
#[test]
fn consumer_contract_detects_corrupted_admission_wrong_disposition_missing_recovery_and_tamper() {
    // Arrange
    let single_ctx_decl =
        AtRestCipherDeclaration::try_new(build_at_rest_cipher_declaration_constructor_params(
            AtRestCipherDeclarationConstructorParamsOverrides {
                accepted_context_forms: Some(BTreeSet::from([
                    AtRestContextFormDescriptor::InFlightLeaseEvm,
                ])),
                ..Default::default()
            },
        ))
        .expect("valid single-context declaration");
    let regression =
        build_at_rest_consumer_regression_case(AtRestConsumerRegressionCaseOverrides {
            context_form: Some(AtRestContextFormDescriptor::InFlightLeaseEvm),
            corrupted_context_bytes: Some(vec![0xFF, 0x00]),
        });
    let params = build_at_rest_consumer_contract_params(AtRestConsumerContractParamsOverrides {
        declaration: Some(single_ctx_decl.clone()),
        cases_per_form: Some(1),
        ..Default::default()
    });
    let payload_with_reg =
        build_at_rest_consumer_contract_payload(AtRestConsumerContractPayloadOverrides {
            regressions: Some(vec![regression]),
            ..Default::default()
        });
    let payload_no_reg = build_at_rest_consumer_contract_payload(Default::default());

    let admit_corrupt_deps = build_at_rest_consumer_contract_deps(
        deps_for_port(
            AtRestCipherIdentifier::Aes256Gcm,
            RoundTripTestPort::with_admit_corrupted_context(),
        ),
        Default::default(),
    );
    let wrong_disp_deps = build_at_rest_consumer_contract_deps(
        deps_for_port(
            AtRestCipherIdentifier::Aes256Gcm,
            RoundTripTestPort::with_wrong_disposition_on_malformed(),
        ),
        Default::default(),
    );
    let drop_rec_deps = build_at_rest_consumer_contract_deps(
        deps_for_port(
            AtRestCipherIdentifier::Aes256Gcm,
            RoundTripTestPort::with_drop_recovery_on_refusal(),
        ),
        Default::default(),
    );
    let admit_tamper_deps = build_at_rest_consumer_contract_deps(
        deps_for_port(
            AtRestCipherIdentifier::Aes256Gcm,
            RoundTripTestPort::with_admit_tampered_ciphertext(single_ctx_decl),
        ),
        Default::default(),
    );

    // Act
    let err_admit = poll_ready(run_at_rest_cipher_consumer_contract(
        &admit_corrupt_deps,
        params.clone(),
        payload_with_reg.clone(),
    ))
    .expect_err("admitting corrupted regression context must fail");
    let err_disp = poll_ready(run_at_rest_cipher_consumer_contract(
        &wrong_disp_deps,
        params.clone(),
        payload_with_reg.clone(),
    ))
    .expect_err("wrong refusal disposition on regression must fail");
    let err_rec = poll_ready(run_at_rest_cipher_consumer_contract(
        &drop_rec_deps,
        params.clone(),
        payload_with_reg,
    ))
    .expect_err("dropped single-use recovery on regression must fail");
    let err_tamper = poll_ready(run_at_rest_cipher_consumer_contract(
        &admit_tamper_deps,
        params,
        payload_no_reg,
    ))
    .expect_err("admitting tampered ciphertext on Open must fail");

    // Assert
    assert_eq!(
        err_admit,
        AtRestConsumerContractError::UnacceptedVariantAdmitted {
            check: AtRestConsumerContractCheck::MalformedInputValueRefusalRecovery,
            operation: AtRestCipherOperation::Seal,
        }
    );
    assert_eq!(
        err_disp,
        AtRestConsumerContractError::WrongRefusalDisposition {
            check: AtRestConsumerContractCheck::MalformedInputValueRefusalRecovery,
            actual_disposition: AtRestCipherDisposition::PreEffectFailure,
        }
    );
    assert_eq!(
        err_rec,
        AtRestConsumerContractError::MissingSingleUseRecovery {
            check: AtRestConsumerContractCheck::MalformedInputValueRefusalRecovery,
            plaintext_form: AtRestPlaintextFormDescriptor::SingleUseBuffer {
                single_use_form: SingleUseFormDescriptor::AssetScoped {
                    secret_form: SecretFormDescriptor::IssuanceSecret {
                        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
                    },
                },
            },
        }
    );
    assert_eq!(
        err_tamper,
        AtRestConsumerContractError::UnacceptedVariantAdmitted {
            check: AtRestConsumerContractCheck::MalformedInputValueRefusalRecovery,
            operation: AtRestCipherOperation::Open,
        }
    );
} // consumer_contract_detects_corrupted_admission_wrong_disposition_missing_recovery_and_tamper

/// Covers: CR-07@v3, IW-05@v3, BRANCH-CONSUMER-CONTRACT-SUCCESS
/// Contract: run_at_rest_cipher_consumer_contract replays persisted regressions in list order and passes all four AtRestConsumerContractCheck suites against a conforming port.
/// Arrange: canonical RoundTripTestPort bound under Aes256Gcm, canonical params with cases_per_form == 1, and two persisted regressions.
/// Act: invoke run_at_rest_cipher_consumer_contract and poll the future.
/// Assert: returns Ok with exact cases_verified == 54 covering regressions plus all four suites.
#[test]
fn consumer_contract_succeeds_with_regressions_and_all_four_suites() {
    // Arrange
    let deps = build_at_rest_consumer_contract_deps(
        deps_for_port(
            AtRestCipherIdentifier::Aes256Gcm,
            RoundTripTestPort::canonical(),
        ),
        Default::default(),
    );
    let params = build_at_rest_consumer_contract_params(AtRestConsumerContractParamsOverrides {
        cases_per_form: Some(1),
        ..Default::default()
    });
    let payload = build_at_rest_consumer_contract_payload(AtRestConsumerContractPayloadOverrides {
        regressions: Some(vec![
            build_at_rest_consumer_regression_case(AtRestConsumerRegressionCaseOverrides {
                context_form: Some(AtRestContextFormDescriptor::HolderKeyringRootEvm),
                corrupted_context_bytes: Some(vec![0_u8]),
            }),
            build_at_rest_consumer_regression_case(AtRestConsumerRegressionCaseOverrides {
                context_form: Some(AtRestContextFormDescriptor::InFlightLeaseEvm),
                corrupted_context_bytes: Some(vec![99_u8, 1_u8]),
            }),
        ]),
        ..Default::default()
    });

    // Act
    let outcome = poll_ready(run_at_rest_cipher_consumer_contract(&deps, params, payload))
        .expect("canonical round-trip port must satisfy consumer contract");

    // Assert
    assert_eq!(outcome.cases_verified, 54);
} // consumer_contract_succeeds_with_regressions_and_all_four_suites

/// Covers: CR-07@v3, BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE
/// Contract: AtRestProducerContractError and AtRestConsumerContractError format canonical check/identifier spellings with zero raw secret bytes and delegate Error::source solely on Declaration, Composition, FamilyCall, and AcceptedCaseFailed.
/// Arrange: every delegating and leaf variant across AtRestProducerContractError and AtRestConsumerContractError.
/// Act: format each variant via Display and query std::error::Error::source.
/// Assert: Display strings contain canonical check/identifier names; Error::source returns Some(inner) on delegating variants and None on leaf variants.
#[test]
fn contract_errors_format_secret_free_display_and_delegate_error_source() {
    // Arrange
    let family_err = AtRestCipherError::new(AtRestCipherErrorNewParams {
        operation: AtRestCipherOperation::Seal,
        failure: AtRestCipherTypedFailure::PreEffectRefusal {
            disposition: AtRestPreEffectDisposition::ValueRefusal,
            detail: AtRestLiveRefusalDetail::ReceiptFormRefusal {
                expected_slot: AtRestReceiptSlot::ClockTimestamp,
            },
            recoverable_input: None,
        },
    });
    let plaintext_form = AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: SecretFormDescriptor::WrappingKey {
            declared_byte_length: AT_REST_AES_256_KEY_BYTES,
        },
    };
    let prod_zero = AtRestProducerContractError::ZeroCasesPerForm;
    let prod_id = AtRestProducerContractError::IdentifierDisagreement {
        runner_identifier: AtRestCipherIdentifier::Aes256Gcm,
        declaration_identifier: AtRestCipherIdentifier::Aes256Gcm,
    };
    let prod_decl = AtRestProducerContractError::Declaration(
        AtRestCipherDeclarationError::EmptyProductEncoding,
    );
    let prod_comp = AtRestProducerContractError::Composition(
        AtRestCipherCompositionRefusal::UnacceptedContextForm {
            member: AtRestCipherIdentifier::Aes256Gcm,
            context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
        },
    );
    let prod_call = AtRestProducerContractError::FamilyCall {
        check: AtRestProducerContractCheck::SealedCiphertextConformance,
        source: Box::new(family_err),
    };
    let prod_variant = AtRestProducerContractError::UnexpectedOutputVariant {
        check: AtRestProducerContractCheck::ErasureReceiptZeroization,
        expected_operation: AtRestCipherOperation::Erase,
    };
    let prod_leaf = AtRestProducerContractError::SingleUseCommitReceiptMismatch {
        expected_single_use: true,
        actual_commit_mode: Some(SingleUseCommitMode::OutputEmission),
    };
    let prod_rt = AtRestProducerContractError::RoundTripSubjectMismatch {
        context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
        plaintext_form,
    };
    let prod_overflow = AtRestProducerContractError::CaseCounterOverflow;

    let family_err_c = AtRestCipherError::new(AtRestCipherErrorNewParams {
        operation: AtRestCipherOperation::Open,
        failure: AtRestCipherTypedFailure::PreEffectRefusal {
            disposition: AtRestPreEffectDisposition::ValueRefusal,
            detail: AtRestLiveRefusalDetail::ReceiptFormRefusal {
                expected_slot: AtRestReceiptSlot::Ciphertext,
            },
            recoverable_input: None,
        },
    });
    let cons_zero = AtRestConsumerContractError::ZeroCasesPerForm;
    let cons_id = AtRestConsumerContractError::IdentifierDisagreement {
        runner_identifier: AtRestCipherIdentifier::Aes256Gcm,
        declaration_identifier: AtRestCipherIdentifier::Aes256Gcm,
    };
    let cons_decl = AtRestConsumerContractError::Declaration(
        AtRestCipherDeclarationError::ZeroPairwiseSessionKeyBytes,
    );
    let cons_comp = AtRestConsumerContractError::Composition(
        AtRestCipherCompositionRefusal::OperationSlotMismatch {
            plan_operation: AtRestCipherOperation::Seal,
            slot_operation: AtRestCipherOperation::Open,
        },
    );
    let cons_call = AtRestConsumerContractError::AcceptedCaseFailed {
        check: AtRestConsumerContractCheck::AcceptedFormsAndRelations,
        source: Box::new(family_err_c),
    };
    let cons_unaccepted = AtRestConsumerContractError::UnacceptedVariantAdmitted {
        check: AtRestConsumerContractCheck::UnacceptedVariantRejection,
        operation: AtRestCipherOperation::Seal,
    };
    let cons_bound = AtRestConsumerContractError::BoundaryViolationAdmitted {
        context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
        attempted_bytes: 0,
    };
    let cons_disp = AtRestConsumerContractError::WrongRefusalDisposition {
        check: AtRestConsumerContractCheck::DeclaredBoundaryEnforcement,
        actual_disposition: AtRestCipherDisposition::PreEffectFailure,
    };
    let cons_leaf = AtRestConsumerContractError::MissingSingleUseRecovery {
        check: AtRestConsumerContractCheck::MalformedInputValueRefusalRecovery,
        plaintext_form,
    };
    let cons_overflow = AtRestConsumerContractError::CaseCounterOverflow;

    // Act
    let prod_call_msg = prod_call.to_string();
    let prod_leaf_msg = prod_leaf.to_string();
    let prod_id_msg = prod_id.to_string();
    let prod_variant_msg = prod_variant.to_string();
    let prod_rt_msg = prod_rt.to_string();
    let cons_call_msg = cons_call.to_string();
    let cons_leaf_msg = cons_leaf.to_string();
    let cons_id_msg = cons_id.to_string();
    let cons_unaccepted_msg = cons_unaccepted.to_string();
    let cons_bound_msg = cons_bound.to_string();
    let cons_disp_msg = cons_disp.to_string();

    // Assert
    assert!(prod_call_msg.contains("sealed_ciphertext_conformance"));
    assert!(prod_leaf_msg.contains("output_emission"));
    assert!(prod_id_msg.contains("aes_256_gcm"));
    assert!(prod_variant_msg.contains("erasure_receipt_zeroization"));
    assert!(prod_rt_msg.contains("holder_keyring_root_evm"));
    assert!(cons_call_msg.contains("accepted_forms_and_relations"));
    assert!(cons_leaf_msg.contains("malformed_input_value_refusal_recovery"));
    assert!(cons_id_msg.contains("aes_256_gcm"));
    assert!(cons_unaccepted_msg.contains("unaccepted_variant_rejection"));
    assert!(cons_bound_msg.contains("0B"));
    assert!(cons_disp_msg.contains("pre_effect_failure"));
    assert!(
        prod_decl
            .source()
            .and_then(|s| s.downcast_ref::<AtRestCipherDeclarationError>())
            .is_some()
    );
    assert!(
        prod_comp
            .source()
            .and_then(|s| s.downcast_ref::<AtRestCipherCompositionRefusal>())
            .is_some()
    );
    assert!(
        prod_call
            .source()
            .and_then(|s| s.downcast_ref::<AtRestCipherError>())
            .is_some()
    );
    for leaf in [
        &prod_zero,
        &prod_id,
        &prod_variant,
        &prod_leaf,
        &prod_rt,
        &prod_overflow,
    ] {
        assert!(!leaf.to_string().is_empty());
        assert!(leaf.source().is_none());
    }
    assert!(
        cons_decl
            .source()
            .and_then(|s| s.downcast_ref::<AtRestCipherDeclarationError>())
            .is_some()
    );
    assert!(
        cons_comp
            .source()
            .and_then(|s| s.downcast_ref::<AtRestCipherCompositionRefusal>())
            .is_some()
    );
    assert!(
        cons_call
            .source()
            .and_then(|s| s.downcast_ref::<AtRestCipherError>())
            .is_some()
    );
    for leaf in [
        &cons_zero,
        &cons_id,
        &cons_unaccepted,
        &cons_bound,
        &cons_disp,
        &cons_leaf,
        &cons_overflow,
    ] {
        assert!(!leaf.to_string().is_empty());
        assert!(leaf.source().is_none());
    }
} // contract_errors_format_secret_free_display_and_delegate_error_source
