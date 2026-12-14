//! Unit tests proving multi-sample product form generators, malformed-encoding generators, and [`ClockDeclarationError`] formatting/error traits of [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::error::Error;

use proptest::test_runner::{Config, TestRunner};

use super::interface::{
    ClockAuthorityScope, ClockFreshnessVerdict, ClockOperationKind, ClockRequestForm,
    ClockTimestampForm,
};
use super::interface_error::{
    ClockDeclarationError, ClockRequestViewReturn, ClockTimestampViewReturn,
};
use super::mock::{FreshnessEvaluationOverrides, build_freshness_evaluation};
use super::mock_generators::{
    generate_valid_clock_request_products, generate_valid_clock_timestamp_products,
    valid_clock_request_product_strategy, valid_clock_timestamp_product_strategy,
};
use super::mock_malformed_generators::{
    generate_malformed_clock_request_products, generate_malformed_clock_timestamp_products,
    malformed_clock_request_product_strategy, malformed_clock_timestamp_product_strategy,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-06, XA-10, BRANCH-REQUEST-DECODE-VALID, BRANCH-TIMESTAMP-DECODE-VALID
/// Contract: generate_valid_clock_request_products and generate_valid_clock_timestamp_products cover all four closed variants and every emitted product passes decode_receipt.
/// Arrange: deterministic seeded batches from generate_valid_clock_request_products and generate_valid_clock_timestamp_products plus proptest TestRunner runs.
/// Act: decode every generated product under its own form descriptor and run proptest conformance checks over both strategies.
/// Assert: all four request operation kinds and all four timestamp operation kinds appear, and every valid generated product decodes cleanly with Ok(_).
#[test]
fn valid_clock_product_generators_cover_all_forms_and_pass_receipt_decoders() {
    // Arrange
    let valid_requests = generate_valid_clock_request_products(0x5EED_C10C_0001);
    let valid_timestamps = generate_valid_clock_timestamp_products(0x5EED_C10C_0002);
    let mut runner = TestRunner::new(Config::with_cases(32));

    // Act
    let mut request_ops = BTreeSet::new();
    let mut decoded_requests: Vec<ClockRequestViewReturn> =
        Vec::with_capacity(valid_requests.len());
    for product in &valid_requests {
        request_ops.insert(product.form().operation_kind());
        decoded_requests.push(product.decode_receipt(product.form()));
    }

    let mut timestamp_ops = BTreeSet::new();
    let mut decoded_timestamps: Vec<ClockTimestampViewReturn> =
        Vec::with_capacity(valid_timestamps.len());
    for product in &valid_timestamps {
        timestamp_ops.insert(product.form().operation_kind());
        decoded_timestamps.push(product.decode_receipt(product.form()));
    }

    let req_prop = runner.run(&valid_clock_request_product_strategy(), |product| {
        proptest::prop_assert!(product.decode_receipt(product.form()).is_ok());
        Ok(())
    });
    let ts_prop = runner.run(&valid_clock_timestamp_product_strategy(), |product| {
        proptest::prop_assert!(product.decode_receipt(product.form()).is_ok());
        Ok(())
    });

    // Assert
    assert_eq!(request_ops.len(), 4);
    for (index, decoded) in decoded_requests.iter().enumerate() {
        assert!(
            decoded.is_ok(),
            "valid request product index {index} failed decode: {decoded:?}"
        );
    }
    assert_eq!(timestamp_ops.len(), 4);
    for (index, decoded) in decoded_timestamps.iter().enumerate() {
        assert!(
            decoded.is_ok(),
            "valid timestamp product index {index} failed decode: {decoded:?}"
        );
    }
    assert!(req_prop.is_ok());
    assert!(ts_prop.is_ok());
} // valid_clock_product_generators_cover_all_forms_and_pass_receipt_decoders

/// Covers: XA-06, XA-10, BRANCH-REQUEST-DECODE-CANONICAL-BOUNDS-INVALID, BRANCH-REQUEST-DECODE-SEMANTIC-PAYLOAD-INVALID, BRANCH-TIMESTAMP-DECODE-CANONICAL-BOUNDS-INVALID, BRANCH-TIMESTAMP-DECODE-SEMANTIC-PAYLOAD-INVALID
/// Contract: generate_malformed_clock_request_products and generate_malformed_clock_timestamp_products emit corrupt frames that fail decode_receipt under valid form descriptors.
/// Arrange: deterministic seeded batches from generate_malformed_clock_request_products and generate_malformed_clock_timestamp_products plus proptest malformed strategies.
/// Act: invoke decode_receipt(product.form()) on every generated malformed product and run proptest checks over both malformed strategies.
/// Assert: every malformed request product and every malformed timestamp product fails decode_receipt with Err(_).
#[test]
fn malformed_clock_product_generators_fail_receipt_decoders() {
    // Arrange
    let malformed_requests = generate_malformed_clock_request_products(0x5EED_BAD0_0001);
    let malformed_timestamps = generate_malformed_clock_timestamp_products(0x5EED_BAD0_0002);
    let mut runner = TestRunner::new(Config::with_cases(32));

    // Act
    let request_outcomes: Vec<ClockRequestViewReturn> = malformed_requests
        .iter()
        .map(|product| product.decode_receipt(product.form()))
        .collect();
    let timestamp_outcomes: Vec<ClockTimestampViewReturn> = malformed_timestamps
        .iter()
        .map(|product| product.decode_receipt(product.form()))
        .collect();
    let req_prop = runner.run(&malformed_clock_request_product_strategy(), |product| {
        proptest::prop_assert!(product.decode_receipt(product.form()).is_err());
        Ok(())
    });
    let ts_prop = runner.run(&malformed_clock_timestamp_product_strategy(), |product| {
        proptest::prop_assert!(product.decode_receipt(product.form()).is_err());
        Ok(())
    });

    // Assert
    assert!(!request_outcomes.is_empty());
    for (index, outcome) in request_outcomes.iter().enumerate() {
        assert!(
            outcome.is_err(),
            "malformed request index {index} unexpectedly decoded: {outcome:?}"
        );
    }
    assert!(!timestamp_outcomes.is_empty());
    for (index, outcome) in timestamp_outcomes.iter().enumerate() {
        assert!(
            outcome.is_err(),
            "malformed timestamp index {index} unexpectedly decoded: {outcome:?}"
        );
    }
    assert!(req_prop.is_ok());
    assert!(ts_prop.is_ok());
} // malformed_clock_product_generators_fail_receipt_decoders

/// Covers: XA-06, XA-10, BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE
/// Contract: ClockDeclarationError formats all 37 variants with secret-free Display text using canonical .name() spellings and reports None from Error::source.
/// Arrange: all 37 closed ClockDeclarationError variants paired with branch-tagged case names and expected substring tokens proving canonical identifier rendering.
/// Act: format each variant via Display (to_string()) and inspect Error::source(&error).
/// Assert: ClockDeclarationError satisfies Send + Sync + 'static, every formatted string is non-empty and contains its expected token (including canonical .name() spellings), and every variant's source() is None.
#[test]
fn clock_declaration_error_display_and_source_cover_all_variants_with_canonical_names() {
    // Arrange
    let all_variants: [(&str, ClockDeclarationError, &str); 37] = [
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: UnknownClockIdentifierName",
            ClockDeclarationError::UnknownClockIdentifierName,
            "clock identifier",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: UnknownClockAuthorityScopeName",
            ClockDeclarationError::UnknownClockAuthorityScopeName,
            "authority scope",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: UnknownClockOperationKindTag",
            ClockDeclarationError::UnknownClockOperationKindTag { tag: 7 },
            "7",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: UnsupportedEncodingVersion",
            ClockDeclarationError::UnsupportedEncodingVersion { version_tag: 9 },
            "9",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: UnknownClockFreshnessVerdictTag",
            ClockDeclarationError::UnknownClockFreshnessVerdictTag { tag: 6 },
            "6",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: ZeroFreshnessWindow",
            ClockDeclarationError::ZeroFreshnessWindow,
            "freshness window",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: FreshnessWindowExceedsMaximum",
            ClockDeclarationError::FreshnessWindowExceedsMaximum {
                actual_millis: 100,
                max_millis: 99,
            },
            "100",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: ZeroLocalPolicyCap",
            ClockDeclarationError::ZeroLocalPolicyCap,
            "local",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: LocalPolicyCapExceedsDeclaredWindow",
            ClockDeclarationError::LocalPolicyCapExceedsDeclaredWindow {
                local_cap_millis: 50,
                declared_window_millis: 40,
            },
            "50",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: ZeroWallClockTimestamp",
            ClockDeclarationError::ZeroWallClockTimestamp,
            "wall-clock",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: TimestampExceedsMaximum",
            ClockDeclarationError::TimestampExceedsMaximum {
                actual_millis: 200,
                max_millis: 199,
            },
            "200",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: TimestampArithmeticOverflow",
            ClockDeclarationError::TimestampArithmeticOverflow,
            "overflow",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: ZeroRetryDelay",
            ClockDeclarationError::ZeroRetryDelay,
            "retry",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: RetryCeilingExceedsMaximum",
            ClockDeclarationError::RetryCeilingExceedsMaximum {
                actual_millis: 4_000_000,
                max_millis: 3_600_000,
            },
            "4000000",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: RetryBaseDelayExceedsCeiling",
            ClockDeclarationError::RetryBaseDelayExceedsCeiling {
                base_delay_millis: 500,
                max_ceiling_millis: 400,
            },
            "500",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: InvalidRetryMaxAttempts",
            ClockDeclarationError::InvalidRetryMaxAttempts {
                actual_attempts: 64,
                max_attempts: 63,
            },
            "64",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: RetryAttemptExceedsMaxAttempts",
            ClockDeclarationError::RetryAttemptExceedsMaxAttempts {
                attempt_index: 8,
                max_attempts: 8,
            },
            "8",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: RetryJitterExceedsCeiling",
            ClockDeclarationError::RetryJitterExceedsCeiling {
                jitter_millis: 900,
                max_ceiling_millis: 800,
            },
            "900",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: EmptyAcceptedRequestForms",
            ClockDeclarationError::EmptyAcceptedRequestForms,
            "empty",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: AcceptedRequestFormsExceedMaximum",
            ClockDeclarationError::AcceptedRequestFormsExceedMaximum {
                actual_count: 17,
                max_count: 16,
            },
            "17",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: NonAscendingOrDuplicateAcceptedForms",
            ClockDeclarationError::NonAscendingOrDuplicateAcceptedForms,
            "ascending",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: AcceptedFormExceedsAuthorityScope",
            ClockDeclarationError::AcceptedFormExceedsAuthorityScope {
                granted_scope: ClockAuthorityScope::WallClockReadOnly,
                offending_operation: ClockOperationKind::RetryBackoffWait,
            },
            "wall_clock_read_only",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: PostAdmissionFailureFlagRequired",
            ClockDeclarationError::PostAdmissionFailureFlagRequired,
            "post-admission",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: FormViewOperationMismatch",
            ClockDeclarationError::FormViewOperationMismatch {
                form_operation: ClockOperationKind::WallClockSample,
                view_operation: ClockOperationKind::MonotonicSample,
            },
            "wall_clock_sample",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: ComputedBackoffMismatch",
            ClockDeclarationError::ComputedBackoffMismatch {
                expected_wait_millis: 250,
                actual_wait_millis: 300,
            },
            "250",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: RetryWaitOutOfBounds",
            ClockDeclarationError::RetryWaitOutOfBounds {
                actual_wait_millis: 5_000,
                max_ceiling_millis: 1_000,
            },
            "5000",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: MonotonicCompletionRegression",
            ClockDeclarationError::MonotonicCompletionRegression {
                min_expected_millis: 1_100,
                actual_completed_millis: 1_050,
            },
            "1100",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: FreshnessEvaluationMismatch",
            ClockDeclarationError::FreshnessEvaluationMismatch {
                expected: build_freshness_evaluation(FreshnessEvaluationOverrides {
                    verdict: Some(ClockFreshnessVerdict::FreshWithinWindow),
                    delta_millis: Some(100),
                }),
                actual: build_freshness_evaluation(FreshnessEvaluationOverrides {
                    verdict: Some(ClockFreshnessVerdict::StalePastWindow),
                    delta_millis: Some(200),
                }),
            },
            "fresh_within_window",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: EncodingExceedsMaxByteLength",
            ClockDeclarationError::EncodingExceedsMaxByteLength {
                actual_byte_length: 300,
                max_byte_length: 256,
            },
            "300",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: TruncatedProductHeader",
            ClockDeclarationError::TruncatedProductHeader {
                actual_byte_length: 2,
            },
            "2",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: RequestFormDescriptorMismatch",
            ClockDeclarationError::RequestFormDescriptorMismatch {
                expected: ClockRequestForm::WallClockSample,
                actual: ClockRequestForm::MonotonicSample,
            },
            "wall_clock_sample",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: TimestampFormDescriptorMismatch",
            ClockDeclarationError::TimestampFormDescriptorMismatch {
                expected: ClockTimestampForm::WallClock,
                actual: ClockTimestampForm::Monotonic,
            },
            "wall_clock_sample",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: InvalidDomainMagic",
            ClockDeclarationError::InvalidDomainMagic {
                actual_magic: *b"XY",
            },
            "88",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: InvalidFrameByteLength",
            ClockDeclarationError::InvalidFrameByteLength {
                expected_byte_length: 30,
                actual_byte_length: 29,
            },
            "30",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: InvalidBooleanFlagByte",
            ClockDeclarationError::InvalidBooleanFlagByte { byte: 5 },
            "5",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: NonCanonicalDisabledCapField",
            ClockDeclarationError::NonCanonicalDisabledCapField { non_zero_value: 77 },
            "77",
        ),
        (
            "BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY, BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE: EncodedFormBoundsMismatch",
            ClockDeclarationError::EncodedFormBoundsMismatch,
            "bounds",
        ),
    ];

    // Act
    let outcomes: Vec<(&str, &str, String, Option<&(dyn Error + 'static)>)> = all_variants
        .iter()
        .map(|(case_name, error, expected_substring)| {
            (
                *case_name,
                *expected_substring,
                error.to_string(),
                Error::source(error),
            )
        })
        .collect();

    // Assert
    assert_send_sync_static::<ClockDeclarationError>();
    for (case_name, expected_substring, rendered, nested_source) in outcomes {
        assert!(!rendered.is_empty(), "{case_name}");
        assert!(
            rendered.contains(expected_substring),
            "{case_name}: rendered '{rendered}' missing '{expected_substring}'"
        );
        assert!(nested_source.is_none(), "{case_name}");
    }
} // clock_declaration_error_display_and_source_cover_all_variants_with_canonical_names
