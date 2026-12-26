//! Unit tests proving [`ClockTimestampProduct`] encoding and inspection branches of [`super`].

#![allow(clippy::expect_used)]

use super::interface::{
    ClockFreshnessVerdict, ClockOperationKind, ClockTimestampForm, ClockTimestampProduct,
    ClockTimestampView, FreshnessEvaluation, MAX_REPRESENTABLE_CLOCK_MILLIS,
};
use super::interface_error::ClockDeclarationError;
use super::mock::{
    EncodeClockTimestampParamsOverrides, FreshnessEvaluationOverrides,
    FreshnessWindowBoundsOverrides, RetryBackoffBoundsOverrides,
    build_encode_clock_timestamp_params, build_freshness_evaluation, build_freshness_window_bounds,
    build_retry_backoff_bounds,
};

/// Covers: XA-06@v3, XA-10@v3, BRANCH-TIMESTAMP-ENCODE-VALID, BRANCH-TIMESTAMP-PRODUCT-INSPECT-FORM, BRANCH-TIMESTAMP-PRODUCT-ENCODED-LENGTH, BRANCH-TIMESTAMP-DECODE-VALID
/// Contract: ClockTimestampProduct encodes all four timestamp variants into exact V1 frame byte lengths (12, 12, 55, 48) and round-trips through decode_receipt.
/// Arrange: table of valid WallClock, Monotonic, FreshnessEvaluated (Unix and monotonic anchors), and RetryWindowCompleted EncodeClockTimestampParams rows built via build_encode_clock_timestamp_params paired with expected forms, views, and frame lengths.
/// Act: encode each row via ClockTimestampProduct::encode, inspect form() and encoded_byte_length(), and decode under expected_form via decode_receipt.
/// Assert: forms match, byte lengths equal 12, 12, 55, 55, and 48 respectively, and decode_receipt returns each exact ClockTimestampView.
#[test]
fn clock_timestamp_product_encodes_exact_v1_frames_and_decodes_all_variants() {
    // Arrange
    let fresh_bounds = build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
        declared_window_millis: Some(60_000),
        stricter_local_cap_millis: Some(Some(10_000)),
    });
    let retry_bounds = build_retry_backoff_bounds(RetryBackoffBoundsOverrides {
        base_delay_millis: Some(250),
        max_ceiling_millis: Some(5_000),
        max_attempts: Some(6),
    });
    let unix_fresh_view = ClockTimestampView::FreshnessEvaluated {
        anchor_millis: 1_700_000_000_000,
        evaluated_unix_millis: 1_700_000_008_500,
        evaluated_monotonic_millis: 25_000,
        require_nonzero_unix_anchor: true,
        evaluation: build_freshness_evaluation(FreshnessEvaluationOverrides {
            verdict: Some(ClockFreshnessVerdict::FreshWithinWindow),
            delta_millis: Some(8_500),
        }),
    };
    let mono_fresh_view = ClockTimestampView::FreshnessEvaluated {
        anchor_millis: 0,
        evaluated_unix_millis: 1_700_000_000_001,
        evaluated_monotonic_millis: 12_000,
        require_nonzero_unix_anchor: false,
        evaluation: build_freshness_evaluation(FreshnessEvaluationOverrides {
            verdict: Some(ClockFreshnessVerdict::StalePastWindow),
            delta_millis: Some(12_000),
        }),
    };
    let retry_view = ClockTimestampView::RetryWindowCompleted {
        started_monotonic_millis: 50_000,
        completed_monotonic_millis: 50_810,
        waited_millis: 800,
    };
    let cases = [
        (
            "BRANCH-TIMESTAMP-ENCODE-VALID, BRANCH-TIMESTAMP-PRODUCT-INSPECT-FORM, BRANCH-TIMESTAMP-PRODUCT-ENCODED-LENGTH, BRANCH-TIMESTAMP-DECODE-VALID: WallClock 12B",
            build_encode_clock_timestamp_params(EncodeClockTimestampParamsOverrides {
                form: Some(ClockTimestampForm::WallClock),
                view: Some(ClockTimestampView::WallClock {
                    unix_millis: 1_700_000_999_000,
                }),
            }),
            ClockTimestampForm::WallClock,
            ClockTimestampView::WallClock {
                unix_millis: 1_700_000_999_000,
            },
            12_usize,
        ),
        (
            "BRANCH-TIMESTAMP-ENCODE-VALID, BRANCH-TIMESTAMP-PRODUCT-INSPECT-FORM, BRANCH-TIMESTAMP-PRODUCT-ENCODED-LENGTH, BRANCH-TIMESTAMP-DECODE-VALID: Monotonic 12B",
            build_encode_clock_timestamp_params(EncodeClockTimestampParamsOverrides {
                form: Some(ClockTimestampForm::Monotonic),
                view: Some(ClockTimestampView::Monotonic {
                    monotonic_millis: 0,
                }),
            }),
            ClockTimestampForm::Monotonic,
            ClockTimestampView::Monotonic {
                monotonic_millis: 0,
            },
            12_usize,
        ),
        (
            "BRANCH-TIMESTAMP-ENCODE-VALID, BRANCH-TIMESTAMP-PRODUCT-INSPECT-FORM, BRANCH-TIMESTAMP-PRODUCT-ENCODED-LENGTH, BRANCH-TIMESTAMP-DECODE-VALID: FreshnessEvaluated Unix anchor 55B",
            build_encode_clock_timestamp_params(EncodeClockTimestampParamsOverrides {
                form: Some(ClockTimestampForm::FreshnessEvaluated(fresh_bounds)),
                view: Some(unix_fresh_view),
            }),
            ClockTimestampForm::FreshnessEvaluated(fresh_bounds),
            unix_fresh_view,
            55_usize,
        ),
        (
            "BRANCH-TIMESTAMP-ENCODE-VALID, BRANCH-TIMESTAMP-PRODUCT-INSPECT-FORM, BRANCH-TIMESTAMP-PRODUCT-ENCODED-LENGTH, BRANCH-TIMESTAMP-DECODE-VALID: FreshnessEvaluated monotonic anchor 55B",
            build_encode_clock_timestamp_params(EncodeClockTimestampParamsOverrides {
                form: Some(ClockTimestampForm::FreshnessEvaluated(fresh_bounds)),
                view: Some(mono_fresh_view),
            }),
            ClockTimestampForm::FreshnessEvaluated(fresh_bounds),
            mono_fresh_view,
            55_usize,
        ),
        (
            "BRANCH-TIMESTAMP-ENCODE-VALID, BRANCH-TIMESTAMP-PRODUCT-INSPECT-FORM, BRANCH-TIMESTAMP-PRODUCT-ENCODED-LENGTH, BRANCH-TIMESTAMP-DECODE-VALID: RetryWindowCompleted 48B",
            build_encode_clock_timestamp_params(EncodeClockTimestampParamsOverrides {
                form: Some(ClockTimestampForm::RetryWindowCompleted(retry_bounds)),
                view: Some(retry_view),
            }),
            ClockTimestampForm::RetryWindowCompleted(retry_bounds),
            retry_view,
            48_usize,
        ),
    ];

    for (case_name, params, expected_form, expected_view, expected_len) in cases {
        // Act
        let product = ClockTimestampProduct::encode(params)
            .expect("valid EncodeClockTimestampParams encodes");
        let actual_form = product.form();
        let actual_len = product.encoded_byte_length();
        let decoded = product.decode_receipt(expected_form);

        // Assert
        assert_eq!(actual_form, expected_form, "{case_name}");
        assert_eq!(actual_len, expected_len, "{case_name}");
        assert_eq!(decoded, Ok(expected_view), "{case_name}");
    }
} // clock_timestamp_product_encodes_exact_v1_frames_and_decodes_all_variants

/// Covers: XA-06@v3, XA-10@v3, BRANCH-TIMESTAMP-ENCODE-OPERATION-MISMATCH, BRANCH-TIMESTAMP-ENCODE-WALL-OR-MONOTONIC-OUT-OF-BOUNDS, BRANCH-TIMESTAMP-ENCODE-FRESHNESS-INVALID, BRANCH-TIMESTAMP-ENCODE-RETRY-OUT-OF-BOUNDS-OR-OVERFLOW, BRANCH-TIMESTAMP-ENCODE-COMPLETION-REGRESSION
/// Contract: ClockTimestampProduct::encode refuses mismatched form/view operations, out-of-bounds readings, inconsistent freshness verdicts, retry overflows, and completion regressions.
/// Arrange: table of invalid EncodeClockTimestampParams rows built via build_encode_clock_timestamp_params paired with expected errors.
/// Act: invoke ClockTimestampProduct::encode on each invalid parameter row.
/// Assert: every row fails closed with its exact expected ClockDeclarationError variant.
#[test]
fn clock_timestamp_product_encode_refuses_invalid_timestamps_freshness_and_retry_completions() {
    // Arrange
    let fresh_bounds = build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
        declared_window_millis: Some(10_000),
        stricter_local_cap_millis: Some(None),
    });
    let fresh_form = ClockTimestampForm::FreshnessEvaluated(fresh_bounds);
    let retry_bounds = build_retry_backoff_bounds(RetryBackoffBoundsOverrides {
        base_delay_millis: Some(100),
        max_ceiling_millis: Some(1_000),
        max_attempts: Some(4),
    });
    let retry_form = ClockTimestampForm::RetryWindowCompleted(retry_bounds);
    let over_max = MAX_REPRESENTABLE_CLOCK_MILLIS + 1;
    let forged_eval = build_freshness_evaluation(FreshnessEvaluationOverrides {
        verdict: Some(ClockFreshnessVerdict::FreshWithinWindow),
        delta_millis: Some(999),
    });

    let cases = [
        (
            "BRANCH-TIMESTAMP-ENCODE-OPERATION-MISMATCH: WallClock form with Monotonic view",
            build_encode_clock_timestamp_params(EncodeClockTimestampParamsOverrides {
                form: Some(ClockTimestampForm::WallClock),
                view: Some(ClockTimestampView::Monotonic {
                    monotonic_millis: 100,
                }),
            }),
            ClockDeclarationError::FormViewOperationMismatch {
                form_operation: ClockOperationKind::WallClockSample,
                view_operation: ClockOperationKind::MonotonicSample,
            },
        ),
        (
            "BRANCH-TIMESTAMP-ENCODE-WALL-OR-MONOTONIC-OUT-OF-BOUNDS: WallClock 0",
            build_encode_clock_timestamp_params(EncodeClockTimestampParamsOverrides {
                form: Some(ClockTimestampForm::WallClock),
                view: Some(ClockTimestampView::WallClock { unix_millis: 0 }),
            }),
            ClockDeclarationError::ZeroWallClockTimestamp,
        ),
        (
            "BRANCH-TIMESTAMP-ENCODE-WALL-OR-MONOTONIC-OUT-OF-BOUNDS: WallClock MAX + 1",
            build_encode_clock_timestamp_params(EncodeClockTimestampParamsOverrides {
                form: Some(ClockTimestampForm::WallClock),
                view: Some(ClockTimestampView::WallClock {
                    unix_millis: over_max,
                }),
            }),
            ClockDeclarationError::TimestampExceedsMaximum {
                actual_millis: over_max,
                max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
            },
        ),
        (
            "BRANCH-TIMESTAMP-ENCODE-WALL-OR-MONOTONIC-OUT-OF-BOUNDS: Monotonic MAX + 1",
            build_encode_clock_timestamp_params(EncodeClockTimestampParamsOverrides {
                form: Some(ClockTimestampForm::Monotonic),
                view: Some(ClockTimestampView::Monotonic {
                    monotonic_millis: over_max,
                }),
            }),
            ClockDeclarationError::TimestampExceedsMaximum {
                actual_millis: over_max,
                max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
            },
        ),
        (
            "BRANCH-TIMESTAMP-ENCODE-FRESHNESS-INVALID: zero evaluated_unix_millis",
            build_encode_clock_timestamp_params(EncodeClockTimestampParamsOverrides {
                form: Some(fresh_form),
                view: Some(ClockTimestampView::FreshnessEvaluated {
                    anchor_millis: 0,
                    evaluated_unix_millis: 0,
                    evaluated_monotonic_millis: 100,
                    require_nonzero_unix_anchor: false,
                    evaluation: forged_eval,
                }),
            }),
            ClockDeclarationError::ZeroWallClockTimestamp,
        ),
        (
            "BRANCH-TIMESTAMP-ENCODE-FRESHNESS-INVALID: evaluated_monotonic_millis MAX + 1",
            build_encode_clock_timestamp_params(EncodeClockTimestampParamsOverrides {
                form: Some(fresh_form),
                view: Some(ClockTimestampView::FreshnessEvaluated {
                    anchor_millis: 1_000,
                    evaluated_unix_millis: 1_500,
                    evaluated_monotonic_millis: over_max,
                    require_nonzero_unix_anchor: true,
                    evaluation: forged_eval,
                }),
            }),
            ClockDeclarationError::TimestampExceedsMaximum {
                actual_millis: over_max,
                max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
            },
        ),
        (
            "BRANCH-TIMESTAMP-ENCODE-FRESHNESS-INVALID: zero anchor when require_nonzero_unix_anchor true",
            build_encode_clock_timestamp_params(EncodeClockTimestampParamsOverrides {
                form: Some(fresh_form),
                view: Some(ClockTimestampView::FreshnessEvaluated {
                    anchor_millis: 0,
                    evaluated_unix_millis: 1_500,
                    evaluated_monotonic_millis: 500,
                    require_nonzero_unix_anchor: true,
                    evaluation: forged_eval,
                }),
            }),
            ClockDeclarationError::ZeroWallClockTimestamp,
        ),
        (
            "BRANCH-TIMESTAMP-ENCODE-FRESHNESS-INVALID: mismatched evaluation delta/verdict",
            build_encode_clock_timestamp_params(EncodeClockTimestampParamsOverrides {
                form: Some(fresh_form),
                view: Some(ClockTimestampView::FreshnessEvaluated {
                    anchor_millis: 1_000,
                    evaluated_unix_millis: 1_500,
                    evaluated_monotonic_millis: 500,
                    require_nonzero_unix_anchor: true,
                    evaluation: forged_eval,
                }),
            }),
            ClockDeclarationError::FreshnessEvaluationMismatch {
                expected: FreshnessEvaluation {
                    verdict: ClockFreshnessVerdict::FreshWithinWindow,
                    delta_millis: 500,
                },
                actual: forged_eval,
            },
        ),
        (
            "BRANCH-TIMESTAMP-ENCODE-RETRY-OUT-OF-BOUNDS-OR-OVERFLOW: started MAX + 1",
            build_encode_clock_timestamp_params(EncodeClockTimestampParamsOverrides {
                form: Some(retry_form),
                view: Some(ClockTimestampView::RetryWindowCompleted {
                    started_monotonic_millis: over_max,
                    completed_monotonic_millis: over_max,
                    waited_millis: 100,
                }),
            }),
            ClockDeclarationError::TimestampExceedsMaximum {
                actual_millis: over_max,
                max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
            },
        ),
        (
            "BRANCH-TIMESTAMP-ENCODE-RETRY-OUT-OF-BOUNDS-OR-OVERFLOW: waited 0",
            build_encode_clock_timestamp_params(EncodeClockTimestampParamsOverrides {
                form: Some(retry_form),
                view: Some(ClockTimestampView::RetryWindowCompleted {
                    started_monotonic_millis: 1_000,
                    completed_monotonic_millis: 1_000,
                    waited_millis: 0,
                }),
            }),
            ClockDeclarationError::RetryWaitOutOfBounds {
                actual_wait_millis: 0,
                max_ceiling_millis: 1_000,
            },
        ),
        (
            "BRANCH-TIMESTAMP-ENCODE-RETRY-OUT-OF-BOUNDS-OR-OVERFLOW: waited 1_001 > ceiling 1_000",
            build_encode_clock_timestamp_params(EncodeClockTimestampParamsOverrides {
                form: Some(retry_form),
                view: Some(ClockTimestampView::RetryWindowCompleted {
                    started_monotonic_millis: 1_000,
                    completed_monotonic_millis: 2_001,
                    waited_millis: 1_001,
                }),
            }),
            ClockDeclarationError::RetryWaitOutOfBounds {
                actual_wait_millis: 1_001,
                max_ceiling_millis: 1_000,
            },
        ),
        (
            "BRANCH-TIMESTAMP-ENCODE-RETRY-OUT-OF-BOUNDS-OR-OVERFLOW: started + waited > MAX_REPRESENTABLE_CLOCK_MILLIS",
            build_encode_clock_timestamp_params(EncodeClockTimestampParamsOverrides {
                form: Some(retry_form),
                view: Some(ClockTimestampView::RetryWindowCompleted {
                    started_monotonic_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
                    completed_monotonic_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
                    waited_millis: 1,
                }),
            }),
            ClockDeclarationError::TimestampArithmeticOverflow,
        ),
        (
            "BRANCH-TIMESTAMP-ENCODE-COMPLETION-REGRESSION: completed 1_099 < started 1_000 + waited 100",
            build_encode_clock_timestamp_params(EncodeClockTimestampParamsOverrides {
                form: Some(retry_form),
                view: Some(ClockTimestampView::RetryWindowCompleted {
                    started_monotonic_millis: 1_000,
                    completed_monotonic_millis: 1_099,
                    waited_millis: 100,
                }),
            }),
            ClockDeclarationError::MonotonicCompletionRegression {
                min_expected_millis: 1_100,
                actual_completed_millis: 1_099,
            },
        ),
    ];

    for (case_name, params, expected_error) in cases {
        // Act
        let outcome = ClockTimestampProduct::encode(params);

        // Assert
        assert_eq!(outcome, Err(expected_error), "{case_name}");
    }
} // clock_timestamp_product_encode_refuses_invalid_timestamps_freshness_and_retry_completions
