//! Unit tests covering `QuotaAllowance` receipt-decoding refusals (`LC07`, `RO-02`).

use std::collections::BTreeSet;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, FileFailurePersistence, RngAlgorithm, TestRng, TestRunner};

use super::interface::{QuotaAllowance, QuotaAllowanceFormDescriptor, SubmissionDeclarationError};
use super::mock::{
    QuotaAllowanceConstructorParamsOverrides, QuotaAllowanceReceiptParamsOverrides,
    arb_malformed_quota_allowance, build_quota_allowance, build_quota_allowance_receipt_params,
};

/// Covers: LC07, RO-02, BRANCH-QUOTA-DECODE-REFUSED-OR-VALID, BRANCH-QUOTA-WINDOW-OR-ACTIONS-INVALID
/// Contract: QuotaAllowance::decode_receipt refuses a mismatched accepted or wire form, trailing bytes, an absent or unexpected periodic window, and an empty or unexpected action list.
/// Arrange: valid PeriodicWindow, AllowedActions, and PeriodicAllowedActions allowances with one form or wire-frame fault per case.
/// Act: invoke QuotaAllowance::decode_receipt on each case.
/// Assert: every case returns its exact typed SubmissionDeclarationError variant.
#[test]
fn quota_allowance_decode_receipt_refuses_mismatched_and_corrupt_frames() {
    // Arrange
    let periodic_only = build_quota_allowance(QuotaAllowanceConstructorParamsOverrides {
        form_descriptor: Some(QuotaAllowanceFormDescriptor::PeriodicWindow),
        view: None,
    });
    let allowed_only = build_quota_allowance(QuotaAllowanceConstructorParamsOverrides {
        form_descriptor: Some(QuotaAllowanceFormDescriptor::AllowedActions),
        view: None,
    });
    let combined = build_quota_allowance(QuotaAllowanceConstructorParamsOverrides {
        form_descriptor: Some(QuotaAllowanceFormDescriptor::PeriodicAllowedActions),
        view: None,
    });
    let allowed_len = allowed_only.encoding.len();
    let mut trailing = allowed_only.encoding.clone();
    trailing.push(0xEE);
    let mut missing_window = periodic_only.encoding.clone();
    missing_window[165] = 0_u8;
    let mut unexpected_window = allowed_only.encoding.clone();
    unexpected_window[165] = 1_u8;
    let mut empty_actions = allowed_only.encoding.clone();
    empty_actions[166] = 0_u8;
    let mut unexpected_actions = periodic_only.encoding.clone();
    let count_index = unexpected_actions.len() - 1;
    unexpected_actions[count_index] = 1_u8;
    let cases = [
        (
            "accepted_form_mismatch",
            combined,
            QuotaAllowanceFormDescriptor::PeriodicWindow,
            SubmissionDeclarationError::QuotaFormMismatch {
                expected_form: QuotaAllowanceFormDescriptor::PeriodicWindow,
                actual_form: QuotaAllowanceFormDescriptor::PeriodicAllowedActions,
            },
        ),
        (
            "wire_form_mismatch",
            QuotaAllowance {
                form_descriptor: QuotaAllowanceFormDescriptor::AllowedActions,
                encoding: periodic_only.encoding.clone(),
            },
            QuotaAllowanceFormDescriptor::AllowedActions,
            SubmissionDeclarationError::QuotaFormMismatch {
                expected_form: QuotaAllowanceFormDescriptor::AllowedActions,
                actual_form: QuotaAllowanceFormDescriptor::PeriodicWindow,
            },
        ),
        (
            "trailing_byte",
            QuotaAllowance {
                form_descriptor: QuotaAllowanceFormDescriptor::AllowedActions,
                encoding: trailing,
            },
            QuotaAllowanceFormDescriptor::AllowedActions,
            SubmissionDeclarationError::TrailingCanonicalBytes {
                consumed_bytes: allowed_len,
                actual_bytes: allowed_len + 1,
            },
        ),
        (
            "missing_periodic_window",
            QuotaAllowance {
                form_descriptor: QuotaAllowanceFormDescriptor::PeriodicWindow,
                encoding: missing_window,
            },
            QuotaAllowanceFormDescriptor::PeriodicWindow,
            SubmissionDeclarationError::MissingQuotaPeriodicWindow,
        ),
        (
            "unexpected_periodic_window",
            QuotaAllowance {
                form_descriptor: QuotaAllowanceFormDescriptor::AllowedActions,
                encoding: unexpected_window,
            },
            QuotaAllowanceFormDescriptor::AllowedActions,
            SubmissionDeclarationError::UnexpectedQuotaPeriodicWindow,
        ),
        (
            "empty_allowed_actions",
            QuotaAllowance {
                form_descriptor: QuotaAllowanceFormDescriptor::AllowedActions,
                encoding: empty_actions,
            },
            QuotaAllowanceFormDescriptor::AllowedActions,
            SubmissionDeclarationError::EmptyQuotaAllowedActions,
        ),
        (
            "unexpected_allowed_actions",
            QuotaAllowance {
                form_descriptor: QuotaAllowanceFormDescriptor::PeriodicWindow,
                encoding: unexpected_actions,
            },
            QuotaAllowanceFormDescriptor::PeriodicWindow,
            SubmissionDeclarationError::UnexpectedQuotaAllowedActions,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(name, allowance, accepted_form, expected)| {
            let actual = allowance.decode_receipt(build_quota_allowance_receipt_params(
                QuotaAllowanceReceiptParamsOverrides {
                    accepted_form: Some(accepted_form),
                },
            ));
            (name, actual, expected)
        })
        .collect();

    // Assert
    for (name, actual, expected) in results {
        assert_eq!(actual, Err(expected), "case {name}");
    }
} // quota_allowance_decode_receipt_refuses_mismatched_and_corrupt_frames

/// Covers: LC07, RO-02, BRANCH-QUOTA-DECODE-REFUSED-OR-VALID, BRANCH-CONFORMANCE-REGRESSION-AND-VALID-ROUNDTRIP
/// Contract: arb_malformed_quota_allowance emits malformed QuotaAllowance instances across every QuotaAllowanceFormDescriptor variant (PeriodicWindow, AllowedActions, PeriodicAllowedActions), and every emitted instance fails QuotaAllowance::decode_receipt.
/// Arrange: deterministic ChaCha TestRunner seeded with [0x4B_u8; 32] drawing 64 samples from arb_malformed_quota_allowance.
/// Act: record each sample's form_descriptor and invoke QuotaAllowance::decode_receipt with accepted_form equal to that form_descriptor.
/// Assert: observed form descriptors equal QuotaAllowanceFormDescriptor::ALL, all 64 samples are evaluated, and every sampled instance returns Err from decode_receipt.
#[test]
fn arb_malformed_quota_allowance_covers_all_form_descriptors_and_fails_decode() {
    // Arrange
    let config = Config {
        failure_persistence: Some(Box::new(FileFailurePersistence::Off)),
        ..Config::default()
    };
    let mut runner = TestRunner::new_with_rng(
        config,
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x4B_u8; 32]),
    );
    let strategy = arb_malformed_quota_allowance();
    let expected_forms: BTreeSet<QuotaAllowanceFormDescriptor> =
        QuotaAllowanceFormDescriptor::ALL.into_iter().collect();

    // Act
    let mut seen_forms = BTreeSet::new();
    let mut decoded_results = Vec::with_capacity(64);
    for _ in 0..64 {
        let sample = strategy
            .new_tree(&mut runner)
            .expect("malformed quota allowance strategy generates value")
            .current();
        let form = sample.form_descriptor();
        seen_forms.insert(form);
        let decoded = sample.decode_receipt(build_quota_allowance_receipt_params(
            QuotaAllowanceReceiptParamsOverrides {
                accepted_form: Some(form),
            },
        ));
        decoded_results.push(decoded);
    }

    // Assert
    assert_eq!(seen_forms, expected_forms);
    assert_eq!(decoded_results.len(), 64);
    for (idx, decoded) in decoded_results.into_iter().enumerate() {
        assert!(decoded.is_err(), "sample {idx} must fail decode_receipt");
    }
} // arb_malformed_quota_allowance_covers_all_form_descriptors_and_fails_decode
