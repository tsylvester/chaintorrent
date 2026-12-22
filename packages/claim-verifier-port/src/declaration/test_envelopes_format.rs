//! Unit tests for payload/output form projections, secret-free `Debug`/`Display`/`Error::source`, and `test-support` structural equality.

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};

use super::interface::{
    ClaimVerifierInputFormDescriptor, ClaimVerifierOperationKind, ClaimVerifierOutputFormDescriptor,
};
use super::interface_envelopes::{
    ClaimVerifierOutput, ClaimVerifierOutputBody, ClaimVerifierPayload, ClaimVerifierPayloadBody,
    ClaimVoucherRequestInput, ClaimVoucherRequestInputError, ClaimVoucherVerificationInput,
    ClaimVoucherVerificationInputError, IssuedClaimVoucherOutput, IssuedClaimVoucherOutputError,
    VerifiedClaimVoucherOutput, VerifiedClaimVoucherOutputError,
};
use super::interface_error::ClaimVerifierDeclarationError;
use super::mock_envelopes::{
    ClaimVerifierPayloadOverrides, ClaimVoucherRequestInputConstructorParamsOverrides,
    ClaimVoucherRequestInputErrorOverrides,
    ClaimVoucherVerificationInputConstructorParamsOverrides,
    ClaimVoucherVerificationInputErrorOverrides, VerifierKeyQueryInputConstructorParamsOverrides,
    build_claim_verifier_payload, build_claim_voucher_request_input,
    build_claim_voucher_request_input_error, build_claim_voucher_verification_input,
    build_claim_voucher_verification_input_error, build_verifier_key_query_input,
};
use super::mock_envelopes_output::{
    ClaimVerifierOutputOverrides, IssuedClaimVoucherOutputConstructorParamsOverrides,
    IssuedClaimVoucherOutputErrorOverrides, VerifiedClaimVoucherOutputConstructorParamsOverrides,
    VerifiedClaimVoucherOutputErrorOverrides, VerifierKeyQueryOutputConstructorParamsOverrides,
    build_claim_verifier_output, build_issued_claim_voucher_output,
    build_issued_claim_voucher_output_error, build_verified_claim_voucher_output,
    build_verified_claim_voucher_output_error, build_verifier_key_query_output,
};
use super::mock_forms::{VoucherRequestInputFormOverrides, build_voucher_request_input_form};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: PC-03, PC-06, PC-07, BRANCH-PAYLOAD-AND-OUTPUT-FORM-PROJECTION, BRANCH-MOVE-ONLY-DEBUG-AND-DISPLAY-FORM-ONLY
/// Contract: ClaimVerifierPayload and ClaimVerifierOutput project closed forms and operations, all move-only envelopes and recovery errors are Send + Sync + 'static, render form-descriptor-only Debug/Display omitting raw secrets, delegate Error::source to their reason, and support test-support structural equality.
/// Arrange: all three payload bodies, all three output bodies, all four recovery errors, and a request input carrying secret marker "RAW_PROOF_SECRET" via owning builders.
/// Act: project form descriptors and operations, format Debug and Display across all ten move-only types and body variants, downcast Error::source on all four recovery errors, and compare structural equality and cross-arm inequality.
/// Assert: projections match exact operation/form, formatted output omits "RAW_PROOF_SECRET" and is non-empty across every type, all four recovery errors downcast Error::source to their exact reason, and equality holds on identical values while differing across variants.
#[test]
fn payload_and_output_projections_secret_free_formatting_and_equality() {
    // Arrange
    assert_send_sync_static::<ClaimVoucherRequestInput>();
    assert_send_sync_static::<ClaimVoucherRequestInputError>();
    assert_send_sync_static::<ClaimVoucherVerificationInput>();
    assert_send_sync_static::<ClaimVoucherVerificationInputError>();
    assert_send_sync_static::<ClaimVerifierPayloadBody>();
    assert_send_sync_static::<ClaimVerifierPayload>();
    assert_send_sync_static::<IssuedClaimVoucherOutput>();
    assert_send_sync_static::<IssuedClaimVoucherOutputError>();
    assert_send_sync_static::<VerifiedClaimVoucherOutput>();
    assert_send_sync_static::<VerifiedClaimVoucherOutputError>();
    assert_send_sync_static::<ClaimVerifierOutputBody>();
    assert_send_sync_static::<ClaimVerifierOutput>();

    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 16,
    };
    let proof_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let secret_proof = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(proof_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(b"RAW_PROOF_SECRET".to_vec()),
            },
        ))),
    });
    let req_input =
        build_claim_voucher_request_input(ClaimVoucherRequestInputConstructorParamsOverrides {
            input_form: Some(build_voucher_request_input_form(
                VoucherRequestInputFormOverrides {
                    proof_material_form: Some(proof_form),
                    ..Default::default()
                },
            )),
            raw_proof_material: Some(secret_proof),
            ..Default::default()
        });
    let verify_input = build_claim_voucher_verification_input(
        ClaimVoucherVerificationInputConstructorParamsOverrides::default(),
    );
    let issued_inner = build_issued_claim_voucher_output(
        IssuedClaimVoucherOutputConstructorParamsOverrides::default(),
    );
    let verified_inner = build_verified_claim_voucher_output(
        VerifiedClaimVoucherOutputConstructorParamsOverrides::default(),
    );
    let req_err =
        build_claim_voucher_request_input_error(ClaimVoucherRequestInputErrorOverrides::default());
    let ver_err = build_claim_voucher_verification_input_error(
        ClaimVoucherVerificationInputErrorOverrides::default(),
    );
    let iss_err =
        build_issued_claim_voucher_output_error(IssuedClaimVoucherOutputErrorOverrides::default());
    let vout_err = build_verified_claim_voucher_output_error(
        VerifiedClaimVoucherOutputErrorOverrides::default(),
    );

    // Act
    let req_in_fmt = (format!("{req_input:?}"), format!("{req_input}"));
    let ver_in_fmt = (format!("{verify_input:?}"), format!("{verify_input}"));
    let iss_in_fmt = (format!("{issued_inner:?}"), format!("{issued_inner}"));
    let vout_in_fmt = (format!("{verified_inner:?}"), format!("{verified_inner}"));
    let req_payload = build_claim_verifier_payload(ClaimVerifierPayloadOverrides {
        body: Some(ClaimVerifierPayloadBody::VoucherRequest(req_input)),
        ..Default::default()
    });
    let query_payload = build_claim_verifier_payload(ClaimVerifierPayloadOverrides {
        body: Some(ClaimVerifierPayloadBody::KeyQuery(
            build_verifier_key_query_input(
                VerifierKeyQueryInputConstructorParamsOverrides::default(),
            ),
        )),
        ..Default::default()
    });
    let verify_payload = build_claim_verifier_payload(ClaimVerifierPayloadOverrides {
        body: Some(ClaimVerifierPayloadBody::VoucherVerification(verify_input)),
        ..Default::default()
    });
    let issued_out = build_claim_verifier_output(ClaimVerifierOutputOverrides {
        body: Some(ClaimVerifierOutputBody::IssuedVoucher(issued_inner)),
    });
    let queried_out = build_claim_verifier_output(ClaimVerifierOutputOverrides {
        body: Some(ClaimVerifierOutputBody::QueriedKeys(
            build_verifier_key_query_output(
                VerifierKeyQueryOutputConstructorParamsOverrides::default(),
            ),
        )),
    });
    let verified_out = build_claim_verifier_output(ClaimVerifierOutputOverrides {
        body: Some(ClaimVerifierOutputBody::VerifiedVoucher(verified_inner)),
    });
    let all_formatted = [
        req_in_fmt.0,
        req_in_fmt.1,
        ver_in_fmt.0,
        ver_in_fmt.1,
        iss_in_fmt.0,
        iss_in_fmt.1,
        vout_in_fmt.0,
        vout_in_fmt.1,
        format!("{req_payload:?}"),
        format!("{req_payload}"),
        format!("{query_payload:?}"),
        format!("{verify_payload:?}"),
        format!("{issued_out:?}"),
        format!("{issued_out}"),
        format!("{queried_out:?}"),
        format!("{verified_out:?}"),
        format!("{req_err:?}"),
        format!("{req_err}"),
        format!("{ver_err:?}"),
        format!("{ver_err}"),
        format!("{iss_err:?}"),
        format!("{iss_err}"),
        format!("{vout_err:?}"),
        format!("{vout_err}"),
    ];
    let req_src = req_err
        .source()
        .and_then(|s| s.downcast_ref::<ClaimVerifierDeclarationError>());
    let ver_src = ver_err
        .source()
        .and_then(|s| s.downcast_ref::<ClaimVerifierDeclarationError>());
    let iss_src = iss_err
        .source()
        .and_then(|s| s.downcast_ref::<ClaimVerifierDeclarationError>());
    let vout_src = vout_err
        .source()
        .and_then(|s| s.downcast_ref::<ClaimVerifierDeclarationError>());
    let eq_payload_a = build_claim_verifier_payload(ClaimVerifierPayloadOverrides::default());
    let eq_payload_b = build_claim_verifier_payload(ClaimVerifierPayloadOverrides::default());
    let eq_out_a = build_claim_verifier_output(ClaimVerifierOutputOverrides::default());
    let eq_out_b = build_claim_verifier_output(ClaimVerifierOutputOverrides::default());

    // Assert
    assert_eq!(
        req_payload.operation_kind(),
        ClaimVerifierOperationKind::RequestVoucher
    );
    assert!(matches!(
        req_payload.input_form_descriptor(),
        ClaimVerifierInputFormDescriptor::VoucherRequest(_)
    ));
    assert_eq!(
        query_payload.operation_kind(),
        ClaimVerifierOperationKind::QueryKeys
    );
    assert_eq!(
        verify_payload.operation_kind(),
        ClaimVerifierOperationKind::VerifyVoucher
    );
    assert_eq!(
        issued_out.operation_kind(),
        ClaimVerifierOperationKind::RequestVoucher
    );
    assert!(matches!(
        issued_out.output_form_descriptor(),
        ClaimVerifierOutputFormDescriptor::IssuedVoucher(_)
    ));
    assert_eq!(
        queried_out.operation_kind(),
        ClaimVerifierOperationKind::QueryKeys
    );
    assert_eq!(
        verified_out.operation_kind(),
        ClaimVerifierOperationKind::VerifyVoucher
    );
    for text in &all_formatted {
        assert!(!text.is_empty());
        assert!(!text.contains("RAW_PROOF_SECRET"));
    }
    assert_eq!(req_src, Some(req_err.reason()));
    assert_eq!(ver_src, Some(ver_err.reason()));
    assert_eq!(iss_src, Some(iss_err.reason()));
    assert_eq!(vout_src, Some(vout_err.reason()));
    assert_eq!(eq_payload_a, eq_payload_b);
    assert_ne!(eq_payload_a, query_payload);
    assert_eq!(eq_out_a, eq_out_b);
    assert_ne!(eq_out_a, queried_out);
} // payload_and_output_projections_secret_free_formatting_and_equality
