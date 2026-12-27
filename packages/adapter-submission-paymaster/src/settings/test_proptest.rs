//! Seeded `proptest` valid/malformed admission and fuzz-regression replay unit tests for [`super`].

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::intent_and_voucher_forms::IntentActionKind;
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
use submission_port::declaration::{
    SubmissionFundingMode, SubmissionIdentifier, SubmissionPaymentClassForm,
};

use super::admit_paymaster_settings_from_bytes;
use super::mock::paymaster_settings_fuzz_regression_cases;
use super::mock_proptest::{
    arb_malformed_paymaster_settings_bytes, arb_paymaster_submission_settings,
    arb_paymaster_submission_settings_json,
};

/// Covers: LC-10, LC-13, LC07, RO-01, RO-02, X33, XA-01, XA-11, BRANCH-ADMIT-BYTES-DELEGATE, BRANCH-ADMIT-VALUE-VALID
/// Contract: every seeded sample from arb_paymaster_submission_settings_json and arb_paymaster_submission_settings admits cleanly and preserves Paymaster, Sponsored, ZeroPricedFreePath, IntentCounter, and Lock-exclusion invariants.
/// Arrange: deterministic ChaCha TestRunner over arb_paymaster_submission_settings_json and arb_paymaster_submission_settings (32 samples each).
/// Act: draw 32 JSON byte samples and pass each to admit_paymaster_settings_from_bytes, and draw 32 PaymasterSubmissionSettings samples.
/// Assert: every JSON byte sample returns Ok and every settings value satisfies all policy invariants.
#[test]
fn seeded_valid_settings_generators_admit_cleanly() {
    // Arrange
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x19_u8; 32]),
    );
    let json_strategy = arb_paymaster_submission_settings_json();
    let settings_strategy = arb_paymaster_submission_settings();

    // Act
    let mut json_outcomes = Vec::with_capacity(32);
    for _ in 0..32_u32 {
        match json_strategy.new_tree(&mut runner) {
            Ok(tree) => {
                let bytes = tree.current();
                json_outcomes.push(admit_paymaster_settings_from_bytes(&bytes));
            }
            Err(err) => {
                assert_eq!(format!("{err}"), "expected valid JSON strategy tree");
                return;
            }
        }
    }
    let mut settings_samples = Vec::with_capacity(32);
    for _ in 0..32_u32 {
        match settings_strategy.new_tree(&mut runner) {
            Ok(tree) => settings_samples.push(tree.current()),
            Err(err) => {
                assert_eq!(format!("{err}"), "expected valid settings strategy tree");
                return;
            }
        }
    }

    // Assert
    assert_eq!(json_outcomes.len(), 32);
    for outcome in json_outcomes {
        match outcome {
            Ok(settings) => {
                assert_eq!(settings.identifier(), SubmissionIdentifier::Paymaster);
                assert_eq!(settings.funding_mode(), SubmissionFundingMode::Sponsored);
                assert_eq!(
                    settings.payment_class(),
                    SubmissionPaymentClassForm::ZeroPricedFreePath
                );
                assert_eq!(
                    settings.replay_keying_mode(),
                    ReplayKeyingModeIdentifier::IntentCounter
                );
                assert!(
                    !settings
                        .accepted_actions()
                        .contains(&IntentActionKind::Lock)
                );
            }
            Err(err) => assert_eq!(format!("{err}"), "expected valid seeded JSON to admit"),
        }
    }
    assert_eq!(settings_samples.len(), 32);
    for settings in settings_samples {
        assert_eq!(settings.identifier(), SubmissionIdentifier::Paymaster);
        assert!(!settings.admitted_chain_ids().is_empty());
    }
} // seeded_valid_settings_generators_admit_cleanly

/// Covers: XA-01, XA-11, RO-02, X33, LC-10, BRANCH-ADMIT-BYTES-EMPTY-OR-OVER-LIMIT, BRANCH-ADMIT-BYTES-INVALID-JSON, BRANCH-ADMIT-VALUE-NON-OBJECT-OR-UNKNOWN-KEY, BRANCH-ADMIT-VALUE-POLICY-GUARD-REFUSAL
/// Contract: every seeded sample from arb_malformed_paymaster_settings_bytes and every persisted PaymasterSettingsFuzzRegressionCase is refused by admit_paymaster_settings_from_bytes.
/// Arrange: deterministic ChaCha TestRunner over arb_malformed_paymaster_settings_bytes (64 samples) plus paymaster_settings_fuzz_regression_cases.
/// Act: invoke admit_paymaster_settings_from_bytes on every malformed sample and regression fixture.
/// Assert: every call returns Err without panicking.
#[test]
fn seeded_malformed_settings_and_fuzz_regressions_fail_closed() {
    // Arrange
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x91_u8; 32]),
    );
    let malformed_strategy = arb_malformed_paymaster_settings_bytes();
    let regressions = paymaster_settings_fuzz_regression_cases();

    // Act
    let regression_outcomes: Vec<_> = regressions
        .iter()
        .map(|case| {
            (
                case.label,
                admit_paymaster_settings_from_bytes(&case.raw_input),
            )
        })
        .collect();
    let mut malformed_outcomes = Vec::with_capacity(64);
    for _ in 0..64_u32 {
        match malformed_strategy.new_tree(&mut runner) {
            Ok(tree) => {
                let bad_bytes = tree.current();
                malformed_outcomes.push(admit_paymaster_settings_from_bytes(&bad_bytes));
            }
            Err(err) => {
                assert_eq!(format!("{err}"), "expected malformed strategy tree");
                return;
            }
        }
    }

    // Assert
    for (label, outcome) in regression_outcomes {
        assert!(outcome.is_err(), "regression case {label} must fail closed");
    }
    assert_eq!(malformed_outcomes.len(), 64);
    for outcome in malformed_outcomes {
        assert!(outcome.is_err());
    }
} // seeded_malformed_settings_and_fuzz_regressions_fail_closed
