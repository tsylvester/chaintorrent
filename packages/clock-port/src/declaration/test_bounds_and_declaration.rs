//! Unit tests proving [`FreshnessWindowBounds`] and [`RetryBackoffBounds`] branches of [`super`].

#![allow(clippy::expect_used)]

use super::interface::{
    ClockFreshnessVerdict, FreshnessEvaluation, FreshnessWindowBounds,
    MAX_REPRESENTABLE_CLOCK_MILLIS, MAX_RETRY_ATTEMPT_INDEX, MAX_RETRY_ATTEMPTS,
    MAX_RETRY_CEILING_MILLIS, MIN_FRESHNESS_WINDOW_MILLIS, MIN_RETRY_DELAY_MILLIS,
    RetryBackoffBounds,
};
use super::interface_error::ClockDeclarationError;
use super::mock::{
    EvaluateFreshnessParamsOverrides, FreshnessWindowBoundsOverrides,
    FreshnessWindowBoundsParamsOverrides, RetryBackoffBoundsOverrides,
    RetryBackoffBoundsParamsOverrides, RetryBackoffDelayParamsOverrides,
    build_evaluate_freshness_params, build_freshness_window_bounds,
    build_freshness_window_bounds_params, build_retry_backoff_bounds,
    build_retry_backoff_bounds_params, build_retry_backoff_delay_params,
};

/// Covers: XA-06@v3, BRANCH-FRESHNESS-BOUNDS-VALID, BRANCH-FRESHNESS-INSPECT-DECLARED, BRANCH-FRESHNESS-INSPECT-LOCAL-CAP, BRANCH-FRESHNESS-EFFECTIVE-DECLARED, BRANCH-FRESHNESS-EFFECTIVE-CAPPED
/// Contract: FreshnessWindowBounds::try_new admits valid windows with or without a stricter local cap and exposes declared, cap, and effective windows.
/// Arrange: uncapped 120_000 ms bounds and capped 120_000 ms bounds with Some(30_000) local cap at boundary extremes (1 ms and MAX_REPRESENTABLE_CLOCK_MILLIS).
/// Act: construct FreshnessWindowBounds instances via try_new and read declared_window_millis, stricter_local_cap_millis, and effective_window_millis.
/// Assert: uncapped effective window equals declared 120_000 ms, capped effective window equals 30_000 ms, and 1..=MAX boundary windows succeed.
#[test]
fn freshness_window_bounds_admits_valid_windows_and_selects_effective_cap() {
    // Arrange
    let uncapped_params =
        build_freshness_window_bounds_params(FreshnessWindowBoundsParamsOverrides {
            declared_window_millis: Some(120_000),
            stricter_local_cap_millis: Some(None),
        });
    let capped_params =
        build_freshness_window_bounds_params(FreshnessWindowBoundsParamsOverrides {
            declared_window_millis: Some(120_000),
            stricter_local_cap_millis: Some(Some(30_000)),
        });
    let max_params = build_freshness_window_bounds_params(FreshnessWindowBoundsParamsOverrides {
        declared_window_millis: Some(MAX_REPRESENTABLE_CLOCK_MILLIS),
        stricter_local_cap_millis: Some(Some(MIN_FRESHNESS_WINDOW_MILLIS)),
    });

    // Act
    let uncapped = FreshnessWindowBounds::try_new(uncapped_params).expect("uncapped bounds valid");
    let capped = FreshnessWindowBounds::try_new(capped_params).expect("capped bounds valid");
    let extreme = FreshnessWindowBounds::try_new(max_params).expect("extreme bounds valid");

    // Assert
    assert_eq!(uncapped.declared_window_millis(), 120_000);
    assert_eq!(uncapped.stricter_local_cap_millis(), None);
    assert_eq!(uncapped.effective_window_millis(), 120_000);
    assert_eq!(capped.declared_window_millis(), 120_000);
    assert_eq!(capped.stricter_local_cap_millis(), Some(30_000));
    assert_eq!(capped.effective_window_millis(), 30_000);
    assert_eq!(
        extreme.declared_window_millis(),
        MAX_REPRESENTABLE_CLOCK_MILLIS
    );
    assert_eq!(extreme.effective_window_millis(), 1);
} // freshness_window_bounds_admits_valid_windows_and_selects_effective_cap

/// Covers: XA-06@v3, BRANCH-FRESHNESS-BOUNDS-ZERO-WINDOW, BRANCH-FRESHNESS-BOUNDS-EXCEEDS-MAXIMUM, BRANCH-FRESHNESS-BOUNDS-ZERO-LOCAL-CAP, BRANCH-FRESHNESS-BOUNDS-LOOSER-LOCAL-CAP
/// Contract: FreshnessWindowBounds::try_new refuses zero windows, windows above MAX_REPRESENTABLE_CLOCK_MILLIS, zero local caps, and looser local caps.
/// Arrange: table of out-of-bounds FreshnessWindowBoundsParams built via build_freshness_window_bounds_params paired with expected errors.
/// Act: invoke FreshnessWindowBounds::try_new on each invalid parameter row.
/// Assert: each row returns its exact expected ClockDeclarationError variant.
#[test]
fn freshness_window_bounds_try_new_refuses_invalid_windows_and_caps() {
    // Arrange
    let over_max = MAX_REPRESENTABLE_CLOCK_MILLIS + 1;
    let cases = [
        (
            "BRANCH-FRESHNESS-BOUNDS-ZERO-WINDOW: declared 0",
            build_freshness_window_bounds_params(FreshnessWindowBoundsParamsOverrides {
                declared_window_millis: Some(0),
                ..Default::default()
            }),
            ClockDeclarationError::ZeroFreshnessWindow,
        ),
        (
            "BRANCH-FRESHNESS-BOUNDS-EXCEEDS-MAXIMUM: declared MAX + 1",
            build_freshness_window_bounds_params(FreshnessWindowBoundsParamsOverrides {
                declared_window_millis: Some(over_max),
                ..Default::default()
            }),
            ClockDeclarationError::FreshnessWindowExceedsMaximum {
                actual_millis: over_max,
                max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
            },
        ),
        (
            "BRANCH-FRESHNESS-BOUNDS-ZERO-LOCAL-CAP: Some(0)",
            build_freshness_window_bounds_params(FreshnessWindowBoundsParamsOverrides {
                declared_window_millis: Some(60_000),
                stricter_local_cap_millis: Some(Some(0)),
            }),
            ClockDeclarationError::ZeroLocalPolicyCap,
        ),
        (
            "BRANCH-FRESHNESS-BOUNDS-LOOSER-LOCAL-CAP: cap 60_001 > declared 60_000",
            build_freshness_window_bounds_params(FreshnessWindowBoundsParamsOverrides {
                declared_window_millis: Some(60_000),
                stricter_local_cap_millis: Some(Some(60_001)),
            }),
            ClockDeclarationError::LocalPolicyCapExceedsDeclaredWindow {
                local_cap_millis: 60_001,
                declared_window_millis: 60_000,
            },
        ),
    ];

    for (case_name, params, expected_error) in cases {
        // Act
        let outcome = FreshnessWindowBounds::try_new(params);

        // Assert
        assert_eq!(outcome, Err(expected_error), "{case_name}");
    }
} // freshness_window_bounds_try_new_refuses_invalid_windows_and_caps

/// Covers: XA-06@v3, BRANCH-EVALUATE-FRESHNESS-WITHIN-WINDOW, BRANCH-EVALUATE-FRESHNESS-STALE, BRANCH-EVALUATE-FRESHNESS-REGRESSION
/// Contract: FreshnessWindowBounds::evaluate_freshness classifies readings within effective window, stale past effective window, and regressed below anchor.
/// Arrange: capped FreshnessWindowBounds (declared 50_000 ms, local cap 10_000 ms) and table of in-window, stale, regressed, and zero-monotonic evaluations.
/// Act: evaluate freshness across each valid EvaluateFreshnessParams case.
/// Assert: each call returns the exact expected FreshnessEvaluation verdict and unsigned delta_millis.
#[test]
fn freshness_window_bounds_evaluate_freshness_classifies_fresh_stale_and_regressed_readings() {
    // Arrange
    let bounds = build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
        declared_window_millis: Some(50_000),
        stricter_local_cap_millis: Some(Some(10_000)),
    });
    let cases = [
        (
            "BRANCH-EVALUATE-FRESHNESS-WITHIN-WINDOW: zero age monotonic at 0",
            build_evaluate_freshness_params(EvaluateFreshnessParamsOverrides {
                anchor_millis: Some(0),
                evaluated_millis: Some(0),
                require_nonzero_unix_anchor: Some(false),
            }),
            FreshnessEvaluation {
                verdict: ClockFreshnessVerdict::FreshWithinWindow,
                delta_millis: 0,
            },
        ),
        (
            "BRANCH-EVALUATE-FRESHNESS-WITHIN-WINDOW: exact effective cap 10_000",
            build_evaluate_freshness_params(EvaluateFreshnessParamsOverrides {
                anchor_millis: Some(100_000),
                evaluated_millis: Some(110_000),
                require_nonzero_unix_anchor: Some(true),
            }),
            FreshnessEvaluation {
                verdict: ClockFreshnessVerdict::FreshWithinWindow,
                delta_millis: 10_000,
            },
        ),
        (
            "BRANCH-EVALUATE-FRESHNESS-STALE: 1 ms past effective cap (still below declared)",
            build_evaluate_freshness_params(EvaluateFreshnessParamsOverrides {
                anchor_millis: Some(100_000),
                evaluated_millis: Some(110_001),
                require_nonzero_unix_anchor: Some(true),
            }),
            FreshnessEvaluation {
                verdict: ClockFreshnessVerdict::StalePastWindow,
                delta_millis: 10_001,
            },
        ),
        (
            "BRANCH-EVALUATE-FRESHNESS-REGRESSION: evaluated 99_750 < anchor 100_000",
            build_evaluate_freshness_params(EvaluateFreshnessParamsOverrides {
                anchor_millis: Some(100_000),
                evaluated_millis: Some(99_750),
                require_nonzero_unix_anchor: Some(true),
            }),
            FreshnessEvaluation {
                verdict: ClockFreshnessVerdict::ClockRegressionDetected,
                delta_millis: 250,
            },
        ),
    ];

    for (case_name, params, expected_evaluation) in cases {
        // Act
        let outcome = bounds.evaluate_freshness(params);

        // Assert
        assert_eq!(outcome, Ok(expected_evaluation), "{case_name}");
    }
} // freshness_window_bounds_evaluate_freshness_classifies_fresh_stale_and_regressed_readings

/// Covers: XA-06@v3, BRANCH-EVALUATE-FRESHNESS-ZERO-UNIX-TIMESTAMP, BRANCH-EVALUATE-FRESHNESS-TIMESTAMP-EXCEEDS-MAX
/// Contract: FreshnessWindowBounds::evaluate_freshness refuses zero Unix timestamps when required and timestamps exceeding MAX_REPRESENTABLE_CLOCK_MILLIS.
/// Arrange: default FreshnessWindowBounds and table of zero-Unix and over-maximum anchor/evaluated timestamp cases.
/// Act: invoke evaluate_freshness on each invalid EvaluateFreshnessParams row.
/// Assert: each row returns ZeroWallClockTimestamp or TimestampExceedsMaximum reporting anchor_millis first when out of range.
#[test]
fn freshness_window_bounds_evaluate_freshness_refuses_zero_unix_and_oversized_timestamps() {
    // Arrange
    let bounds = build_freshness_window_bounds(Default::default());
    let over_anchor = MAX_REPRESENTABLE_CLOCK_MILLIS + 1;
    let over_evaluated = MAX_REPRESENTABLE_CLOCK_MILLIS + 2;
    let cases = [
        (
            "BRANCH-EVALUATE-FRESHNESS-ZERO-UNIX-TIMESTAMP: zero anchor",
            build_evaluate_freshness_params(EvaluateFreshnessParamsOverrides {
                anchor_millis: Some(0),
                evaluated_millis: Some(1_000),
                require_nonzero_unix_anchor: Some(true),
            }),
            ClockDeclarationError::ZeroWallClockTimestamp,
        ),
        (
            "BRANCH-EVALUATE-FRESHNESS-ZERO-UNIX-TIMESTAMP: zero evaluated",
            build_evaluate_freshness_params(EvaluateFreshnessParamsOverrides {
                anchor_millis: Some(1_000),
                evaluated_millis: Some(0),
                require_nonzero_unix_anchor: Some(true),
            }),
            ClockDeclarationError::ZeroWallClockTimestamp,
        ),
        (
            "BRANCH-EVALUATE-FRESHNESS-TIMESTAMP-EXCEEDS-MAX: anchor prioritized over evaluated",
            build_evaluate_freshness_params(EvaluateFreshnessParamsOverrides {
                anchor_millis: Some(over_anchor),
                evaluated_millis: Some(over_evaluated),
                require_nonzero_unix_anchor: Some(false),
            }),
            ClockDeclarationError::TimestampExceedsMaximum {
                actual_millis: over_anchor,
                max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
            },
        ),
        (
            "BRANCH-EVALUATE-FRESHNESS-TIMESTAMP-EXCEEDS-MAX: evaluated exceeds max",
            build_evaluate_freshness_params(EvaluateFreshnessParamsOverrides {
                anchor_millis: Some(1_000),
                evaluated_millis: Some(over_evaluated),
                require_nonzero_unix_anchor: Some(true),
            }),
            ClockDeclarationError::TimestampExceedsMaximum {
                actual_millis: over_evaluated,
                max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
            },
        ),
    ];

    for (case_name, params, expected_error) in cases {
        // Act
        let outcome = bounds.evaluate_freshness(params);

        // Assert
        assert_eq!(outcome, Err(expected_error), "{case_name}");
    }
} // freshness_window_bounds_evaluate_freshness_refuses_zero_unix_and_oversized_timestamps

/// Covers: XA-06@v3, BRANCH-EXPIRY-DEADLINE-VALID, BRANCH-EXPIRY-DEADLINE-ANCHOR-EXCEEDS-MAX, BRANCH-EXPIRY-DEADLINE-OVERFLOW
/// Contract: FreshnessWindowBounds::compute_expiry_deadline returns anchor + effective_window within bounds and refuses oversized anchors or overflow.
/// Arrange: capped FreshnessWindowBounds (declared 20_000 ms, local cap 5_000 ms), valid anchors, oversized anchor, and overflow-boundary anchor.
/// Act: call compute_expiry_deadline across valid and out-of-range anchors.
/// Assert: in-range anchors return exact checked deadlines while MAX + 1 returns TimestampExceedsMaximum and MAX - 4_999 returns TimestampArithmeticOverflow.
#[test]
fn freshness_window_bounds_compute_expiry_deadline_checks_bounds_and_overflow() {
    // Arrange
    let bounds = build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
        declared_window_millis: Some(20_000),
        stricter_local_cap_millis: Some(Some(5_000)),
    });
    let over_max = MAX_REPRESENTABLE_CLOCK_MILLIS + 1;

    // Act
    let exact_max = bounds.compute_expiry_deadline(MAX_REPRESENTABLE_CLOCK_MILLIS - 5_000);
    let anchor_too_high = bounds.compute_expiry_deadline(over_max);
    let sum_overflows_max = bounds.compute_expiry_deadline(MAX_REPRESENTABLE_CLOCK_MILLIS - 4_999);

    // Assert
    assert_eq!(exact_max, Ok(MAX_REPRESENTABLE_CLOCK_MILLIS));
    assert_eq!(
        anchor_too_high,
        Err(ClockDeclarationError::TimestampExceedsMaximum {
            actual_millis: over_max,
            max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
        })
    );
    assert_eq!(
        sum_overflows_max,
        Err(ClockDeclarationError::TimestampArithmeticOverflow)
    );
} // freshness_window_bounds_compute_expiry_deadline_checks_bounds_and_overflow

/// Covers: XA-10@v3, BRANCH-RETRY-BOUNDS-VALID, BRANCH-RETRY-INSPECT-BASE-DELAY, BRANCH-RETRY-INSPECT-MAX-CEILING, BRANCH-RETRY-INSPECT-MAX-ATTEMPTS
/// Contract: RetryBackoffBounds::try_new admits valid XA-10 delays and attempt budgets and exposes base_delay_millis, max_ceiling_millis, and max_attempts.
/// Arrange: minimum bounds (1 ms, 1 ms, 1 attempt) and maximum ceiling/attempts bounds (500 ms, 3_600_000 ms, 63 attempts).
/// Act: construct RetryBackoffBounds instances via try_new and inspect all three accessors.
/// Assert: both boundary instances succeed and return their exact configured delays and attempt counts.
#[test]
fn retry_backoff_bounds_admits_valid_delays_and_exposes_accessors() {
    // Arrange
    let min_params = build_retry_backoff_bounds_params(RetryBackoffBoundsParamsOverrides {
        base_delay_millis: Some(MIN_RETRY_DELAY_MILLIS),
        max_ceiling_millis: Some(MIN_RETRY_DELAY_MILLIS),
        max_attempts: Some(1),
    });
    let max_params = build_retry_backoff_bounds_params(RetryBackoffBoundsParamsOverrides {
        base_delay_millis: Some(500),
        max_ceiling_millis: Some(MAX_RETRY_CEILING_MILLIS),
        max_attempts: Some(MAX_RETRY_ATTEMPTS),
    });

    // Act
    let min_bounds = RetryBackoffBounds::try_new(min_params).expect("min retry bounds valid");
    let max_bounds = RetryBackoffBounds::try_new(max_params).expect("max retry bounds valid");

    // Assert
    assert_eq!(min_bounds.base_delay_millis(), 1);
    assert_eq!(min_bounds.max_ceiling_millis(), 1);
    assert_eq!(min_bounds.max_attempts(), 1);
    assert_eq!(max_bounds.base_delay_millis(), 500);
    assert_eq!(max_bounds.max_ceiling_millis(), 3_600_000);
    assert_eq!(max_bounds.max_attempts(), 63);
} // retry_backoff_bounds_admits_valid_delays_and_exposes_accessors

/// Covers: XA-10@v3, BRANCH-RETRY-BOUNDS-ZERO-DELAY, BRANCH-RETRY-BOUNDS-CEILING-EXCEEDS-MAX, BRANCH-RETRY-BOUNDS-BASE-EXCEEDS-CEILING, BRANCH-RETRY-BOUNDS-INVALID-ATTEMPTS
/// Contract: RetryBackoffBounds::try_new refuses zero delays, ceilings above 3_600_000 ms, base delays above ceiling, and attempt counts outside 1..=63.
/// Arrange: table of invalid RetryBackoffBoundsParams rows built via build_retry_backoff_bounds_params paired with expected errors.
/// Act: invoke RetryBackoffBounds::try_new on each invalid row.
/// Assert: each row returns its exact expected ClockDeclarationError variant.
#[test]
fn retry_backoff_bounds_try_new_refuses_invalid_delays_and_attempts() {
    // Arrange
    let cases = [
        (
            "BRANCH-RETRY-BOUNDS-ZERO-DELAY: zero base delay",
            build_retry_backoff_bounds_params(RetryBackoffBoundsParamsOverrides {
                base_delay_millis: Some(0),
                ..Default::default()
            }),
            ClockDeclarationError::ZeroRetryDelay,
        ),
        (
            "BRANCH-RETRY-BOUNDS-ZERO-DELAY: zero ceiling",
            build_retry_backoff_bounds_params(RetryBackoffBoundsParamsOverrides {
                base_delay_millis: Some(100),
                max_ceiling_millis: Some(0),
                ..Default::default()
            }),
            ClockDeclarationError::ZeroRetryDelay,
        ),
        (
            "BRANCH-RETRY-BOUNDS-CEILING-EXCEEDS-MAX: 3_600_001 ms",
            build_retry_backoff_bounds_params(RetryBackoffBoundsParamsOverrides {
                max_ceiling_millis: Some(MAX_RETRY_CEILING_MILLIS + 1),
                ..Default::default()
            }),
            ClockDeclarationError::RetryCeilingExceedsMaximum {
                actual_millis: MAX_RETRY_CEILING_MILLIS + 1,
                max_millis: MAX_RETRY_CEILING_MILLIS,
            },
        ),
        (
            "BRANCH-RETRY-BOUNDS-BASE-EXCEEDS-CEILING: 2_001 > 2_000",
            build_retry_backoff_bounds_params(RetryBackoffBoundsParamsOverrides {
                base_delay_millis: Some(2_001),
                max_ceiling_millis: Some(2_000),
                ..Default::default()
            }),
            ClockDeclarationError::RetryBaseDelayExceedsCeiling {
                base_delay_millis: 2_001,
                max_ceiling_millis: 2_000,
            },
        ),
        (
            "BRANCH-RETRY-BOUNDS-INVALID-ATTEMPTS: 0 attempts",
            build_retry_backoff_bounds_params(RetryBackoffBoundsParamsOverrides {
                max_attempts: Some(0),
                ..Default::default()
            }),
            ClockDeclarationError::InvalidRetryMaxAttempts {
                actual_attempts: 0,
                max_attempts: MAX_RETRY_ATTEMPTS,
            },
        ),
        (
            "BRANCH-RETRY-BOUNDS-INVALID-ATTEMPTS: 64 attempts",
            build_retry_backoff_bounds_params(RetryBackoffBoundsParamsOverrides {
                max_attempts: Some(MAX_RETRY_ATTEMPTS + 1),
                ..Default::default()
            }),
            ClockDeclarationError::InvalidRetryMaxAttempts {
                actual_attempts: MAX_RETRY_ATTEMPTS + 1,
                max_attempts: MAX_RETRY_ATTEMPTS,
            },
        ),
    ];

    for (case_name, params, expected_error) in cases {
        // Act
        let outcome = RetryBackoffBounds::try_new(params);

        // Assert
        assert_eq!(outcome, Err(expected_error), "{case_name}");
    }
} // retry_backoff_bounds_try_new_refuses_invalid_delays_and_attempts

/// Covers: XA-10@v3, BRANCH-COMPUTE-BACKOFF-UNCAPPED, BRANCH-COMPUTE-BACKOFF-CLAMPED-TO-CEILING, BRANCH-COMPUTE-BACKOFF-ATTEMPT-EXCEEDED, BRANCH-COMPUTE-BACKOFF-JITTER-EXCEEDS-CEILING
/// Contract: RetryBackoffBounds::compute_backoff_delay computes exact uncapped backoff, clamps oversized scaling or jitter sums, and refuses invalid attempts or jitter.
/// Arrange: RetryBackoffBounds (base 300 ms, ceiling 2_000 ms, max_attempts 63) and table of uncapped, scaled-clamped, jitter-clamped, attempt-62, and out-of-range cases.
/// Act: evaluate compute_backoff_delay across every RetryBackoffDelayParams row.
/// Assert: each row matches its exact expected Ok(millis) or Err(ClockDeclarationError).
#[test]
fn retry_backoff_bounds_compute_backoff_delay_handles_uncapped_clamped_and_refused_cases() {
    // Arrange
    let bounds = build_retry_backoff_bounds(RetryBackoffBoundsOverrides {
        base_delay_millis: Some(300),
        max_ceiling_millis: Some(2_000),
        max_attempts: Some(MAX_RETRY_ATTEMPTS),
    });
    let cases = [
        (
            "BRANCH-COMPUTE-BACKOFF-UNCAPPED: 300 * 2^2 + 125 = 1_325",
            build_retry_backoff_delay_params(RetryBackoffDelayParamsOverrides {
                attempt_index: Some(2),
                jitter_millis: Some(125),
            }),
            Ok(1_325),
        ),
        (
            "BRANCH-COMPUTE-BACKOFF-CLAMPED-TO-CEILING: uncapped scale 1_200 + jitter 950 clamps to 2_000",
            build_retry_backoff_delay_params(RetryBackoffDelayParamsOverrides {
                attempt_index: Some(2),
                jitter_millis: Some(950),
            }),
            Ok(2_000),
        ),
        (
            "BRANCH-COMPUTE-BACKOFF-CLAMPED-TO-CEILING: attempt 62 shift mul overflow clamps to 2_000",
            build_retry_backoff_delay_params(RetryBackoffDelayParamsOverrides {
                attempt_index: Some(MAX_RETRY_ATTEMPT_INDEX),
                jitter_millis: Some(2_000),
            }),
            Ok(2_000),
        ),
        (
            "BRANCH-COMPUTE-BACKOFF-ATTEMPT-EXCEEDED: attempt_index 63 >= max_attempts 63",
            build_retry_backoff_delay_params(RetryBackoffDelayParamsOverrides {
                attempt_index: Some(MAX_RETRY_ATTEMPTS),
                jitter_millis: Some(0),
            }),
            Err(ClockDeclarationError::RetryAttemptExceedsMaxAttempts {
                attempt_index: MAX_RETRY_ATTEMPTS,
                max_attempts: MAX_RETRY_ATTEMPTS,
            }),
        ),
        (
            "BRANCH-COMPUTE-BACKOFF-JITTER-EXCEEDS-CEILING: jitter 2_001 > ceiling 2_000",
            build_retry_backoff_delay_params(RetryBackoffDelayParamsOverrides {
                attempt_index: Some(0),
                jitter_millis: Some(2_001),
            }),
            Err(ClockDeclarationError::RetryJitterExceedsCeiling {
                jitter_millis: 2_001,
                max_ceiling_millis: 2_000,
            }),
        ),
    ];

    for (case_name, params, expected) in cases {
        // Act
        let outcome = bounds.compute_backoff_delay(params);

        // Assert
        assert_eq!(outcome, expected, "{case_name}");
    }
} // retry_backoff_bounds_compute_backoff_delay_handles_uncapped_clamped_and_refused_cases
