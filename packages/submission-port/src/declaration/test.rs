//! Unit tests replaying persisted fuzz regression fixtures and verifying standalone function mocks for [`super`].

use protocol_products::intent_and_voucher_forms::{IntentActionKind, SignedIntentFormDescriptor};

use super::interface::{
    IsActionSponsorableOnFreePathFn, QuotaAllowance, QuotaAllowanceFormDescriptor,
    SignedIntentSingleUseFormDescriptorFn, SponsorshipEnvelope, SponsorshipEnvelopeFormDescriptor,
    SubmissionDeclarationConformanceDeps, SubmissionDeclarationConformanceFn,
    SubmissionDeduplicationKey, SubmissionOutcomeRecord, SubmissionReceipt,
    SubmissionReceiptFormDescriptor,
};
use super::mock::{
    QuotaAllowanceReceiptParamsOverrides, SponsorshipEnvelopeReceiptParamsOverrides,
    SubmissionDeclarationConformanceDepsOverrides, SubmissionDeclarationConformanceParamsOverrides,
    SubmissionDeclarationConformancePayloadOverrides,
    SubmissionDeclarationConformanceSuccessReturnOverrides,
    SubmissionReceiptReceiptParamsOverrides, build_quota_allowance_receipt_params,
    build_sponsorship_envelope_receipt_params, build_submission_declaration_conformance_deps,
    build_submission_declaration_conformance_params,
    build_submission_declaration_conformance_payload,
    build_submission_declaration_conformance_success_return,
    build_submission_receipt_receipt_params, mock_is_action_sponsorable_on_free_path,
    mock_run_submission_declaration_form_conformance,
    mock_signed_intent_single_use_form_descriptor,
    persisted_submission_declaration_fuzz_regressions,
};
use super::{is_action_sponsorable_on_free_path, signed_intent_single_use_form_descriptor};

/// Covers: LC-13, LC07, RO-01, RO-02, X33, BRANCH-DEDUP-KEY-DECODE-MALFORMED, BRANCH-SPONSORSHIP-DECODE-FORM-OR-WIRE-REFUSED, BRANCH-QUOTA-DECODE-REFUSED-OR-VALID, BRANCH-RECEIPT-ENCODE-AND-DECODE, BRANCH-OUTCOME-ENCODE-DECODE-AND-FINGERPRINT
/// Contract: every persisted fuzz regression fixture is refused fail-closed across all five boundary decoders without panicking.
/// Arrange: persisted_submission_declaration_fuzz_regressions().
/// Act: replay each fixture's raw_input across SubmissionDeduplicationKey::decode_canonical, SubmissionOutcomeRecord::decode_canonical, and SponsorshipEnvelope/QuotaAllowance/SubmissionReceipt decode_receipt.
/// Assert: every fixture has a non-empty label and every decoder returns Err on every persisted malformed fuzz fixture.
#[test]
fn persisted_fuzz_regression_cases_fail_closed_across_all_decoders() {
    // Arrange
    let cases = persisted_submission_declaration_fuzz_regressions();

    // Act
    let mut results = Vec::new();
    for case in &cases {
        let dedup_err = SubmissionDeduplicationKey::decode_canonical(&case.raw_input).is_err();
        let outcome_err = SubmissionOutcomeRecord::decode_canonical(&case.raw_input).is_err();
        let sponsorship_all_err = SponsorshipEnvelopeFormDescriptor::ALL.iter().all(|&form| {
            SponsorshipEnvelope {
                form_descriptor: form,
                encoding: case.raw_input.clone(),
            }
            .decode_receipt(build_sponsorship_envelope_receipt_params(
                SponsorshipEnvelopeReceiptParamsOverrides {
                    accepted_form: Some(form),
                },
            ))
            .is_err()
        });
        let quota_all_err = QuotaAllowanceFormDescriptor::ALL.iter().all(|&form| {
            QuotaAllowance {
                form_descriptor: form,
                encoding: case.raw_input.clone(),
            }
            .decode_receipt(build_quota_allowance_receipt_params(
                QuotaAllowanceReceiptParamsOverrides {
                    accepted_form: Some(form),
                },
            ))
            .is_err()
        });
        let receipt_all_err = SubmissionReceiptFormDescriptor::ALL.iter().all(|&form| {
            SubmissionReceipt {
                form_descriptor: form,
                encoding: case.raw_input.clone(),
            }
            .decode_receipt(build_submission_receipt_receipt_params(
                SubmissionReceiptReceiptParamsOverrides {
                    accepted_form: Some(form),
                },
            ))
            .is_err()
        });
        results.push((
            case.label,
            dedup_err,
            outcome_err,
            sponsorship_all_err,
            quota_all_err,
            receipt_all_err,
        ));
    }

    // Assert
    assert!(!cases.is_empty());
    for (label, dedup_err, outcome_err, sponsorship_err, quota_err, receipt_err) in results {
        assert!(!label.is_empty());
        assert!(dedup_err);
        assert!(outcome_err);
        assert!(sponsorship_err);
        assert!(quota_err);
        assert!(receipt_err);
    }
} // persisted_fuzz_regression_cases_fail_closed_across_all_decoders

/// Covers: LC07, RO-02, X33, BRANCH-STANDALONE-SLOT-AND-FREE-ACTION-HELPERS, BRANCH-CONFORMANCE-REGRESSION-AND-VALID-ROUNDTRIP
/// Contract: standalone function mocks satisfy their exact production function types and return valid built defaults.
/// Arrange: SignedIntentFormDescriptor::ALL, IntentActionKind::ALL, and conformance deps/params/payload.
/// Act: invoke mock_signed_intent_single_use_form_descriptor, mock_is_action_sponsorable_on_free_path, and mock_run_submission_declaration_form_conformance through their production function-type bindings.
/// Assert: pure helper mocks match production outputs identically and the conformance mock returns its built default success return.
#[test]
fn standalone_function_mocks_match_production_functions() {
    // Arrange
    let slot_fn: SignedIntentSingleUseFormDescriptorFn =
        mock_signed_intent_single_use_form_descriptor;
    let action_fn: IsActionSponsorableOnFreePathFn = mock_is_action_sponsorable_on_free_path;
    let conformance_fn: SubmissionDeclarationConformanceFn =
        mock_run_submission_declaration_form_conformance;
    let deps: SubmissionDeclarationConformanceDeps = build_submission_declaration_conformance_deps(
        SubmissionDeclarationConformanceDepsOverrides,
    );
    let params = build_submission_declaration_conformance_params(
        SubmissionDeclarationConformanceParamsOverrides {
            proptest_cases: Some(2),
            seed: Some([0x19_u8; 32]),
        },
    );
    let payload = build_submission_declaration_conformance_payload(
        SubmissionDeclarationConformancePayloadOverrides::default(),
    );

    // Act
    let slot_pairs: Vec<_> = SignedIntentFormDescriptor::ALL
        .into_iter()
        .map(|form| {
            (
                slot_fn(form),
                signed_intent_single_use_form_descriptor(form),
            )
        })
        .collect();
    let action_pairs: Vec<_> = IntentActionKind::ALL
        .into_iter()
        .map(|action| {
            (
                action_fn(action),
                is_action_sponsorable_on_free_path(action),
            )
        })
        .collect();
    let conf = conformance_fn(&deps, params, payload);

    // Assert
    for (mocked, prod) in slot_pairs {
        assert_eq!(mocked, prod);
    }
    for (mocked, prod) in action_pairs {
        assert_eq!(mocked, prod);
    }
    assert_eq!(
        conf,
        Ok(build_submission_declaration_conformance_success_return(
            SubmissionDeclarationConformanceSuccessReturnOverrides::default(),
        ))
    );
} // standalone_function_mocks_match_production_functions
