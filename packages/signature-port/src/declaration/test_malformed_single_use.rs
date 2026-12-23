//! Unit tests proving `arb_malformed_single_use_signing_material` preserves `SecretFormDescriptor` mismatches over canonical signing-key frames and fails `SingleUseSigningMaterial::decode_receipt` closed across all fourteen `SigningKeyFormDescriptor` variants (`CR-03@v4`, `S40`).

#![allow(clippy::expect_used)]

use std::cell::Cell;
use std::error::Error;

use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestRng, TestRunner};

use super::{
    SigningKeyFormDescriptor, SigningKeyReceiptParamsOverrides,
    arb_malformed_single_use_signing_material, build_signing_key_receipt_params,
};

/// Covers: CR-03@v4, S40, BRANCH-MALFORMED-SINGLE-USE-SIGNING-MATERIAL-REFUSED
/// Contract: arb_malformed_single_use_signing_material wraps malformed SigningKeyProduct custody under SingleUseFormDescriptor::Unscoped without stripping SecretFormDescriptor mismatches off canonical signing-key frames, so every generated sample across all 14 SigningKeyFormDescriptor variants fails SingleUseSigningMaterial::decode_receipt.
/// Arrange: all 14 SigningKeyFormDescriptor::ALL variants and a deterministic ChaCha-seeded proptest TestRunner.
/// Act: run arb_malformed_single_use_signing_material(form) across all 14 forms and decode each sample via SingleUseSigningMaterial::decode_receipt.
/// Assert: SigningKeyFormDescriptor::ALL has 14 variants, every generated sample reports form_descriptor() == form and fails decode_receipt with Err, and observed refusals include both canonical-length SingleUseWrapperError::ReceiptFormMismatch and non-wrapper SignatureDeclarationError frame refusals.
#[test]
fn malformed_single_use_signing_material_generator_refuses_all_fourteen_forms() {
    // Arrange
    let saw_canonical_len_form_mismatch = Cell::new(false);
    let saw_corrupt_frame_refusal = Cell::new(false);
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 48,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x3D_u8; 32]),
    );

    // Act
    let all_runs_rejected = SigningKeyFormDescriptor::ALL.iter().all(|&form| {
        let receipt_params = build_signing_key_receipt_params(SigningKeyReceiptParamsOverrides {
            accepted_form: Some(form),
        });
        runner
            .run(&arb_malformed_single_use_signing_material(form), |sample| {
                if sample.form_descriptor() != form {
                    return Err(TestCaseError::fail(
                        "form_descriptor disagreed with requested form",
                    ));
                }
                let Err(err) = sample.decode_receipt(receipt_params) else {
                    return Err(TestCaseError::fail(
                        "malformed SingleUseSigningMaterial unexpectedly decoded",
                    ));
                };
                if let Some(su_err) = err
                    .source()
                    .and_then(|src| src.downcast_ref::<SingleUseWrapperError>())
                {
                    if let SingleUseWrapperError::ReceiptFormMismatch {
                        expected_form,
                        actual_form,
                    } = su_err
                        && actual_form.declared_byte_length()
                            == expected_form.declared_byte_length()
                    {
                        saw_canonical_len_form_mismatch.set(true);
                    }
                } else {
                    saw_corrupt_frame_refusal.set(true);
                }
                Ok(())
            })
            .is_ok()
    });

    // Assert
    assert_eq!(SigningKeyFormDescriptor::ALL.len(), 14);
    assert!(all_runs_rejected);
    assert!(saw_canonical_len_form_mismatch.get());
    assert!(saw_corrupt_frame_refusal.get());
} // malformed_single_use_signing_material_generator_refuses_all_fourteen_forms
