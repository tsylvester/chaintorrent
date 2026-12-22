//! Unit tests for [`ClaimVoucherVerificationInput`] validation and pre-effect single-use move recovery.

use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherConstructorParamsOverrides, ClaimVoucherFormDescriptor,
    build_claim_voucher_product,
};
use protocol_products::key_commitment::{ED25519_PUBLIC_KEY_BYTES, SignatureSchemeId};

use super::interface::VerifierKeyFormDescriptor;
use super::interface_envelopes::ClaimVoucherVerificationInput;
use super::interface_error::ClaimVerifierDeclarationError;
use super::mock::{
    CalldataVerifierPublicKeyConstructorParamsOverrides, DEFAULT_CLASSICAL_KEY_ID_BYTE,
    DEFAULT_PQ_KEY_ID_BYTE, build_calldata_verifier_public_key,
};
use super::mock_envelopes::{
    ClaimVoucherVerificationInputConstructorParamsOverrides,
    ClaimVoucherVerificationInputErrorOverrides,
    build_claim_voucher_verification_input_constructor_params,
    build_claim_voucher_verification_input_error,
};
use super::mock_forms::{
    VoucherVerificationInputFormOverrides, build_voucher_verification_input_form,
};

/// Covers: PC-03, PC-07, BRANCH-VERIFY-INPUT-REFUSAL, BRANCH-VERIFY-INPUT-VALID
/// Contract: ClaimVoucherVerificationInput refuses mismatched forms, wrong schemes, missing/unexpected classical keys, and duplicate key IDs with ClaimVoucherProduct move recovery, and admits valid inputs.
/// Arrange: table of verification-input refusals plus valid BaseDualSigned and PqPureMlDsa87 inputs.
/// Act: invoke ClaimVoucherVerificationInput::try_new, recover unconsumed vouchers on refusals, and inspect valid inputs.
/// Assert: every refusal matches whole-error equality and recovers the exact intact ClaimVoucherProduct by constant-time equality; valid PqPureMlDsa87 input succeeds.
#[test]
fn voucher_verification_input_enforces_dual_and_pq_keys_with_move_recovery() {
    // Arrange
    let pq_form = build_voucher_verification_input_form(VoucherVerificationInputFormOverrides {
        voucher_form: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
        caip2_namespace: Some(Caip2ChainNamespace::ChainPq),
        principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        classical_verifier_key_form: Some(None),
        ..Default::default()
    });
    let dup_classical =
        build_calldata_verifier_public_key(CalldataVerifierPublicKeyConstructorParamsOverrides {
            verifier_key_id: Some([DEFAULT_PQ_KEY_ID_BYTE; BYTES64_IDENTIFIER_BYTES]),
            scheme_id: Some(SignatureSchemeId::Ed25519),
            public_key_bytes: Some(vec![0x33_u8; ED25519_PUBLIC_KEY_BYTES]),
        });
    let refusal_cases = [
        (
            "voucher_form_mismatch",
            build_claim_voucher_verification_input_constructor_params(
                ClaimVoucherVerificationInputConstructorParamsOverrides {
                    voucher: Some(build_claim_voucher_product(
                        ClaimVoucherConstructorParamsOverrides {
                            form_descriptor: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                            view: None,
                        },
                    )),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::VoucherFormMismatch {
                expected_form: ClaimVoucherFormDescriptor::BaseDualSigned,
                actual_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
            },
        ),
        (
            "missing_classical_key_form",
            build_claim_voucher_verification_input_constructor_params(
                ClaimVoucherVerificationInputConstructorParamsOverrides {
                    input_form: Some(build_voucher_verification_input_form(
                        VoucherVerificationInputFormOverrides {
                            classical_verifier_key_form: Some(None),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::MissingClassicalDualKeyForm,
        ),
        (
            "unexpected_classical_key_form_on_pq",
            build_claim_voucher_verification_input_constructor_params(
                ClaimVoucherVerificationInputConstructorParamsOverrides {
                    input_form: Some(build_voucher_verification_input_form(
                        VoucherVerificationInputFormOverrides {
                            voucher_form: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                            caip2_namespace: Some(Caip2ChainNamespace::ChainPq),
                            principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                            classical_verifier_key_form: Some(Some(
                                VerifierKeyFormDescriptor::BaseDualClassical,
                            )),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::UnexpectedClassicalDualKeyForm {
                actual_form: VerifierKeyFormDescriptor::BaseDualClassical,
            },
        ),
        (
            "missing_classical_calldata_key",
            build_claim_voucher_verification_input_constructor_params(
                ClaimVoucherVerificationInputConstructorParamsOverrides {
                    classical_calldata_public_key: Some(None),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::MissingClassicalCalldataPublicKey,
        ),
        (
            "non_mldsa87_pq_key",
            build_claim_voucher_verification_input_constructor_params(
                ClaimVoucherVerificationInputConstructorParamsOverrides {
                    pq_calldata_public_key: Some(build_calldata_verifier_public_key(
                        CalldataVerifierPublicKeyConstructorParamsOverrides {
                            scheme_id: Some(SignatureSchemeId::Ed25519),
                            public_key_bytes: Some(vec![0x44_u8; ED25519_PUBLIC_KEY_BYTES]),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::NonMlDsa87PqCalldataKey {
                actual_scheme: SignatureSchemeId::Ed25519,
            },
        ),
        (
            "duplicate_dual_key_id",
            build_claim_voucher_verification_input_constructor_params(
                ClaimVoucherVerificationInputConstructorParamsOverrides {
                    classical_calldata_public_key: Some(Some(dup_classical)),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::DuplicateDualCalldataKeyId,
        ),
        (
            "wrong_pq_key_form",
            build_claim_voucher_verification_input_constructor_params(
                ClaimVoucherVerificationInputConstructorParamsOverrides {
                    input_form: Some(build_voucher_verification_input_form(
                        VoucherVerificationInputFormOverrides {
                            pq_verifier_key_form: Some(
                                VerifierKeyFormDescriptor::BaseDualClassical,
                            ),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::VerifierKeyFormMismatch {
                expected_form: VerifierKeyFormDescriptor::MlDsa87Primary,
                actual_form: VerifierKeyFormDescriptor::BaseDualClassical,
            },
        ),
        (
            "non_classical_dual_calldata_key",
            build_claim_voucher_verification_input_constructor_params(
                ClaimVoucherVerificationInputConstructorParamsOverrides {
                    classical_calldata_public_key: Some(Some(build_calldata_verifier_public_key(
                        CalldataVerifierPublicKeyConstructorParamsOverrides {
                            verifier_key_id: Some(
                                [DEFAULT_CLASSICAL_KEY_ID_BYTE; BYTES64_IDENTIFIER_BYTES],
                            ),
                            scheme_id: Some(SignatureSchemeId::MlDsa87),
                            public_key_bytes: None,
                        },
                    ))),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::NonClassicalDualCalldataKey {
                actual_scheme: SignatureSchemeId::MlDsa87,
            },
        ),
        (
            "unexpected_classical_on_pq",
            build_claim_voucher_verification_input_constructor_params(
                ClaimVoucherVerificationInputConstructorParamsOverrides {
                    input_form: Some(pq_form),
                    voucher: Some(build_claim_voucher_product(
                        ClaimVoucherConstructorParamsOverrides {
                            form_descriptor: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                            view: None,
                        },
                    )),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::UnexpectedClassicalCalldataPublicKey,
        ),
    ];

    // Act
    let refusal_outcomes: Vec<_> = refusal_cases
        .into_iter()
        .map(|(case_name, params, expected)| {
            let voucher_form = params.voucher.form_descriptor();
            (
                case_name,
                voucher_form,
                ClaimVoucherVerificationInput::try_new(params),
                expected,
            )
        })
        .collect();
    let valid_pq = ClaimVoucherVerificationInput::try_new(
        build_claim_voucher_verification_input_constructor_params(
            ClaimVoucherVerificationInputConstructorParamsOverrides {
                input_form: Some(pq_form),
                voucher: Some(build_claim_voucher_product(
                    ClaimVoucherConstructorParamsOverrides {
                        form_descriptor: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                        view: None,
                    },
                )),
                classical_calldata_public_key: Some(None),
                ..Default::default()
            },
        ),
    )
    .expect("valid PqPureMlDsa87 verification input");

    // Assert
    for (case_name, voucher_form, actual, expected) in refusal_outcomes {
        let err = actual.expect_err("verify refusal must fail");
        let expected_err = build_claim_voucher_verification_input_error(
            ClaimVoucherVerificationInputErrorOverrides {
                reason: Some(expected),
                unconsumed: Some(build_claim_voucher_product(
                    ClaimVoucherConstructorParamsOverrides {
                        form_descriptor: Some(voucher_form),
                        view: None,
                    },
                )),
            },
        );
        assert_eq!(err, expected_err, "whole error mismatch {case_name}");
        let recovered = err.into_unconsumed();
        let expected_voucher =
            build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides {
                form_descriptor: Some(voucher_form),
                view: None,
            });
        assert_eq!(
            recovered, expected_voucher,
            "recovered voucher mismatch {case_name}"
        );
    }
    assert!(valid_pq.classical_calldata_public_key().is_none());
    let parts = valid_pq.into_parts();
    assert_eq!(
        parts.voucher.form_descriptor(),
        ClaimVoucherFormDescriptor::PqPureMlDsa87
    );
} // voucher_verification_input_enforces_dual_and_pq_keys_with_move_recovery
