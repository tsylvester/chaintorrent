//! Unit tests for `run_at_rest_cipher_producer_contract` invalid-parameter refusal, conformance failure surfacing, and passing round-trip verification.

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;

use crate::declaration::{
    AtRestCipherDeclaration, AtRestCipherDeclarationConstructorParamsOverrides,
    AtRestCipherIdentifier, AtRestCipherOperation, AtRestContextFormDescriptor,
    build_at_rest_cipher_declaration_constructor_params,
};
use crate::error::{
    AtRestCipherError, AtRestCipherErrorNewParams, AtRestCipherTypedFailure,
    AtRestLiveRefusalDetail, AtRestPreEffectDisposition,
};

use super::interface::{AtRestProducerContractCheck, AtRestProducerContractError};
use super::mock::{
    AtRestProducerContractParamsOverrides, build_at_rest_cipher_call_deps,
    build_at_rest_producer_contract_deps, build_at_rest_producer_contract_params,
    build_at_rest_producer_contract_payload,
};
use super::run_at_rest_cipher_producer_contract;
use super::test_support_port::{RoundTripTestPort, deps_for_port, poll_ready};

/// Covers: CR-07@v3, BRANCH-PRODUCER-CONTRACT-INVALID-PARAMS
/// Contract: run_at_rest_cipher_producer_contract refuses cases_per_form == 0 with ZeroCasesPerForm without invoking the port.
/// Arrange: empty call_deps and AtRestProducerContractParams with cases_per_form == 0.
/// Act: invoke run_at_rest_cipher_producer_contract and poll the future.
/// Assert: returns Err(AtRestProducerContractError::ZeroCasesPerForm).
#[test]
fn producer_contract_refuses_zero_cases_per_form() {
    // Arrange
    let deps = build_at_rest_producer_contract_deps(
        build_at_rest_cipher_call_deps(BTreeMap::new(), Default::default()),
        Default::default(),
    );
    let params = build_at_rest_producer_contract_params(AtRestProducerContractParamsOverrides {
        cases_per_form: Some(0),
        ..Default::default()
    });
    let payload = build_at_rest_producer_contract_payload(Default::default());

    // Act
    let err = poll_ready(run_at_rest_cipher_producer_contract(&deps, params, payload))
        .expect_err("zero cases_per_form must fail closed");

    // Assert
    assert_eq!(err, AtRestProducerContractError::ZeroCasesPerForm);
} // producer_contract_refuses_zero_cases_per_form

/// Covers: CR-07@v3, IW-05@v3, BRANCH-PRODUCER-CONTRACT-OUTPUT-CONFORMANCE-FAILURE
/// Contract: run_at_rest_cipher_producer_contract halts with typed AtRestProducerContractError on unbound FamilyCall failure, wrong SingleUseCommitReceipt mode, or corrupted Open round-trip bytes.
/// Arrange: an unbound call_deps, a RoundTripTestPort emitting OutputEmission commit mode on single-use InFlightLease, and a RoundTripTestPort flipping one decrypted byte on Open.
/// Act: invoke run_at_rest_cipher_producer_contract against each faulty port.
/// Assert: unbound fails with FamilyCall(SealedCiphertextConformance) carrying whole expected PreEffectFailure(UnselectedIdentifier) and recoverable HolderKeyringRootEvm subject, wrong commit mode fails with SingleUseCommitReceiptMismatch, and flipped byte fails with RoundTripSubjectMismatch.
#[test]
fn producer_contract_surfaces_family_call_commit_mode_and_round_trip_failures() {
    // Arrange
    let payload = build_at_rest_producer_contract_payload(Default::default());
    let single_use_decl =
        AtRestCipherDeclaration::try_new(build_at_rest_cipher_declaration_constructor_params(
            AtRestCipherDeclarationConstructorParamsOverrides {
                accepted_context_forms: Some(BTreeSet::from([
                    AtRestContextFormDescriptor::InFlightLeaseEvm,
                ])),
                ..Default::default()
            },
        ))
        .expect("valid single-use declaration");
    let keyring_decl =
        AtRestCipherDeclaration::try_new(build_at_rest_cipher_declaration_constructor_params(
            AtRestCipherDeclarationConstructorParamsOverrides {
                accepted_context_forms: Some(BTreeSet::from([
                    AtRestContextFormDescriptor::HolderKeyringRootEvm,
                ])),
                ..Default::default()
            },
        ))
        .expect("valid keyring declaration");

    let empty_deps = build_at_rest_producer_contract_deps(
        build_at_rest_cipher_call_deps(BTreeMap::new(), Default::default()),
        Default::default(),
    );
    let wrong_mode_deps = build_at_rest_producer_contract_deps(
        deps_for_port(
            AtRestCipherIdentifier::Aes256Gcm,
            RoundTripTestPort::with_wrong_commit_mode(),
        ),
        Default::default(),
    );
    let corrupt_open_deps = build_at_rest_producer_contract_deps(
        deps_for_port(
            AtRestCipherIdentifier::Aes256Gcm,
            RoundTripTestPort::with_corrupt_opened_byte(),
        ),
        Default::default(),
    );

    // Act
    let unbound_err = poll_ready(run_at_rest_cipher_producer_contract(
        &empty_deps,
        build_at_rest_producer_contract_params(AtRestProducerContractParamsOverrides {
            declaration: Some(keyring_decl.clone()),
            cases_per_form: Some(1),
            ..Default::default()
        }),
        payload,
    ))
    .expect_err("unbound port must fail SealedCiphertextConformance");
    let mode_err = poll_ready(run_at_rest_cipher_producer_contract(
        &wrong_mode_deps,
        build_at_rest_producer_contract_params(AtRestProducerContractParamsOverrides {
            declaration: Some(single_use_decl),
            cases_per_form: Some(1),
            ..Default::default()
        }),
        payload,
    ))
    .expect_err("OutputEmission commit receipt must fail SingleUseCommitReceiptMismatch");
    let open_err = poll_ready(run_at_rest_cipher_producer_contract(
        &corrupt_open_deps,
        build_at_rest_producer_contract_params(AtRestProducerContractParamsOverrides {
            declaration: Some(keyring_decl),
            cases_per_form: Some(1),
            ..Default::default()
        }),
        payload,
    ))
    .expect_err("corrupted opened plaintext must fail RoundTripSubjectMismatch");

    // Assert
    let AtRestProducerContractError::FamilyCall { check, source } = unbound_err else {
        panic!("expected FamilyCall error on unbound member");
    };
    assert_eq!(
        check,
        AtRestProducerContractCheck::SealedCiphertextConformance
    );
    let split = source.split_unconsumed_input();
    assert_eq!(
        split.error,
        AtRestCipherError::new(AtRestCipherErrorNewParams {
            operation: AtRestCipherOperation::Seal,
            failure: AtRestCipherTypedFailure::PreEffectRefusal {
                disposition: AtRestPreEffectDisposition::PreEffectFailure,
                detail: AtRestLiveRefusalDetail::UnselectedIdentifier {
                    identifier: AtRestCipherIdentifier::Aes256Gcm,
                },
                recoverable_input: None,
            },
        })
    );
    let recovered_subject = split
        .unconsumed_input
        .and_then(|rec| rec.into_parts().subject)
        .expect("unbound member refusal must preserve unconsumed subject");
    assert!(
        recovered_subject
            .form_descriptor()
            .validate_for_context_form(AtRestContextFormDescriptor::HolderKeyringRootEvm)
            .is_ok()
    );
    assert_eq!(
        mode_err,
        AtRestProducerContractError::SingleUseCommitReceiptMismatch {
            expected_single_use: true,
            actual_commit_mode: Some(SingleUseCommitMode::OutputEmission),
        }
    );
    let AtRestProducerContractError::RoundTripSubjectMismatch {
        context_form,
        plaintext_form,
    } = open_err
    else {
        panic!("expected RoundTripSubjectMismatch on corrupted Open");
    };
    assert_eq!(
        context_form,
        AtRestContextFormDescriptor::HolderKeyringRootEvm
    );
    assert!(
        plaintext_form
            .validate_for_context_form(AtRestContextFormDescriptor::HolderKeyringRootEvm)
            .is_ok()
    );
} // producer_contract_surfaces_family_call_commit_mode_and_round_trip_failures

/// Covers: CR-07@v3, IW-05@v3, BRANCH-PRODUCER-CONTRACT-SUCCESS
/// Contract: run_at_rest_cipher_producer_contract succeeds across all fourteen canonical context forms, verifying Seal decode_receipt, single-use DurableStoreCustody commit receipts, Open round-trip equality, and Erase zeroization receipts.
/// Arrange: a canonical RoundTripTestPort bound under Aes256Gcm and canonical AtRestProducerContractParams with cases_per_form == 1.
/// Act: invoke run_at_rest_cipher_producer_contract and poll the future.
/// Assert: returns Ok with cases_verified == 42 (3 operations across all 14 canonical context forms).
#[test]
fn producer_contract_succeeds_across_all_canonical_context_forms() {
    // Arrange
    let deps = build_at_rest_producer_contract_deps(
        deps_for_port(
            AtRestCipherIdentifier::Aes256Gcm,
            RoundTripTestPort::canonical(),
        ),
        Default::default(),
    );
    let params = build_at_rest_producer_contract_params(AtRestProducerContractParamsOverrides {
        cases_per_form: Some(1),
        ..Default::default()
    });
    let payload = build_at_rest_producer_contract_payload(Default::default());

    // Act
    let outcome = poll_ready(run_at_rest_cipher_producer_contract(&deps, params, payload))
        .expect("canonical round-trip port must satisfy producer contract");

    // Assert
    assert_eq!(outcome.cases_verified, 42);
} // producer_contract_succeeds_across_all_canonical_context_forms
