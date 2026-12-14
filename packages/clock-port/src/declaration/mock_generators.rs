//! Deterministic `proptest`-seeded multi-sample form builders and malformed-encoding generators for [`super`].

#![allow(clippy::expect_used)]

use proptest::arbitrary::any;
use proptest::prop_oneof;
use proptest::strategy::{BoxedStrategy, Just, Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use super::interface::{
    ClockFreshnessVerdict, ClockRequestForm, ClockRequestProduct, ClockRequestView,
    ClockTimestampForm, ClockTimestampProduct, ClockTimestampView, EncodeClockRequestParams,
    EncodeClockTimestampParams, EvaluateFreshnessParams, FreshnessEvaluation,
    MAX_REPRESENTABLE_CLOCK_MILLIS, MAX_RETRY_ATTEMPT_INDEX, MAX_RETRY_ATTEMPTS,
    MAX_RETRY_CEILING_MILLIS, MIN_FRESHNESS_WINDOW_MILLIS, MIN_RETRY_DELAY_MILLIS,
    MIN_WALL_CLOCK_UNIX_MILLIS, RetryBackoffDelayParams,
};
use super::mock::{
    FreshnessWindowBoundsOverrides, RetryBackoffBoundsOverrides, build_freshness_window_bounds,
    build_retry_backoff_bounds,
};

const SAMPLES_PER_SEEDED_BATCH: usize = 24;

pub(super) fn derive_chacha_seed(seed: u64, domain_byte: u8) -> [u8; 32] {
    let le = seed.to_le_bytes();
    let mut out = [0_u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let lane = le[idx % 8];
        let offset = u8::try_from(idx).expect("32-byte seed index fits in u8");
        *slot = lane ^ domain_byte.wrapping_add(offset.wrapping_mul(0x9E));
    }
    if out == [0_u8; 32] {
        out[0] = 0xA5;
    }
    out
}

pub(super) fn valid_clock_request_product_strategy() -> BoxedStrategy<ClockRequestProduct> {
    let wall = Just(
        ClockRequestProduct::encode(EncodeClockRequestParams {
            form: ClockRequestForm::WallClockSample,
            view: ClockRequestView::WallClockSample,
        })
        .expect("WallClockSample encodes"),
    );
    let mono = Just(
        ClockRequestProduct::encode(EncodeClockRequestParams {
            form: ClockRequestForm::MonotonicSample,
            view: ClockRequestView::MonotonicSample,
        })
        .expect("MonotonicSample encodes"),
    );
    let freshness = (
        MIN_FRESHNESS_WINDOW_MILLIS..=MAX_REPRESENTABLE_CLOCK_MILLIS,
        any::<bool>(),
        0_u64..=1_000_000_u64,
        any::<bool>(),
        MIN_WALL_CLOCK_UNIX_MILLIS..=MAX_REPRESENTABLE_CLOCK_MILLIS,
    )
        .prop_map(
            |(
                declared_window_millis,
                use_cap,
                cap_delta,
                require_nonzero_unix_anchor,
                raw_anchor,
            )| {
                let stricter_local_cap_millis = if use_cap {
                    let span = declared_window_millis.saturating_sub(MIN_FRESHNESS_WINDOW_MILLIS);
                    let divisor = span.saturating_add(1);
                    let offset = cap_delta.checked_rem(divisor).unwrap_or(0);
                    let cap = MIN_FRESHNESS_WINDOW_MILLIS.saturating_add(offset);
                    Some(Ord::min(cap, declared_window_millis))
                } else {
                    None
                };
                let bounds = build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
                    declared_window_millis: Some(declared_window_millis),
                    stricter_local_cap_millis: Some(stricter_local_cap_millis),
                });
                let anchor_millis = if require_nonzero_unix_anchor {
                    raw_anchor
                } else {
                    raw_anchor.saturating_sub(MIN_WALL_CLOCK_UNIX_MILLIS)
                };
                ClockRequestProduct::encode(EncodeClockRequestParams {
                    form: ClockRequestForm::FreshnessWindowCheck(bounds),
                    view: ClockRequestView::FreshnessWindowCheck {
                        anchor_millis,
                        require_nonzero_unix_anchor,
                    },
                })
                .expect("generated FreshnessWindowCheck request satisfies bounds")
            },
        );
    let retry = (
        MIN_RETRY_DELAY_MILLIS..=MAX_RETRY_CEILING_MILLIS,
        0_u64..=MAX_RETRY_CEILING_MILLIS,
        1_u32..=MAX_RETRY_ATTEMPTS,
        0_u32..MAX_RETRY_ATTEMPTS,
        0_u64..=MAX_RETRY_CEILING_MILLIS,
    )
        .prop_map(
            |(max_ceiling_millis, raw_base, max_attempts, raw_attempt, raw_jitter)| {
                let base_offset = raw_base.checked_rem(max_ceiling_millis).unwrap_or(0);
                let base_delay_millis = MIN_RETRY_DELAY_MILLIS.saturating_add(base_offset);
                let bounds = build_retry_backoff_bounds(RetryBackoffBoundsOverrides {
                    base_delay_millis: Some(Ord::min(base_delay_millis, max_ceiling_millis)),
                    max_ceiling_millis: Some(max_ceiling_millis),
                    max_attempts: Some(max_attempts),
                });
                let attempt_index = raw_attempt.checked_rem(max_attempts).unwrap_or(0);
                let jitter_divisor = max_ceiling_millis.saturating_add(1);
                let jitter_millis = raw_jitter.checked_rem(jitter_divisor).unwrap_or(0);
                let computed_wait_millis = bounds
                    .compute_backoff_delay(RetryBackoffDelayParams {
                        attempt_index,
                        jitter_millis,
                    })
                    .expect("bounded attempt_index and jitter_millis compute valid backoff");
                ClockRequestProduct::encode(EncodeClockRequestParams {
                    form: ClockRequestForm::RetryBackoffWait(bounds),
                    view: ClockRequestView::RetryBackoffWait {
                        attempt_index,
                        jitter_millis,
                        computed_wait_millis,
                    },
                })
                .expect("generated RetryBackoffWait request satisfies XA-10 bounds")
            },
        );
    prop_oneof![wall, mono, freshness, retry].boxed()
}

/// Generates valid [`ClockRequestProduct`] samples replaying persisted regressions first, then boundary extremes and `proptest`-seeded interior cases.
#[must_use]
pub fn generate_valid_clock_request_products(seed: u64) -> Vec<ClockRequestProduct> {
    let min_fresh = build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
        declared_window_millis: Some(MIN_FRESHNESS_WINDOW_MILLIS),
        stricter_local_cap_millis: Some(None),
    });
    let max_capped_fresh = build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
        declared_window_millis: Some(MAX_REPRESENTABLE_CLOCK_MILLIS),
        stricter_local_cap_millis: Some(Some(MIN_FRESHNESS_WINDOW_MILLIS)),
    });
    let equal_capped_fresh = build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
        declared_window_millis: Some(30_000),
        stricter_local_cap_millis: Some(Some(30_000)),
    });
    let min_retry = build_retry_backoff_bounds(RetryBackoffBoundsOverrides {
        base_delay_millis: Some(MIN_RETRY_DELAY_MILLIS),
        max_ceiling_millis: Some(MIN_RETRY_DELAY_MILLIS),
        max_attempts: Some(1),
    });
    let max_retry = build_retry_backoff_bounds(RetryBackoffBoundsOverrides {
        base_delay_millis: Some(1_000),
        max_ceiling_millis: Some(MAX_RETRY_CEILING_MILLIS),
        max_attempts: Some(MAX_RETRY_ATTEMPTS),
    });

    // Persisted minimal-failing-case regression fixtures replayed before boundary and seeded samples.
    let mut products = vec![
        ClockRequestProduct::encode(EncodeClockRequestParams {
            form: ClockRequestForm::FreshnessWindowCheck(min_fresh),
            view: ClockRequestView::FreshnessWindowCheck {
                anchor_millis: 0,
                require_nonzero_unix_anchor: false,
            },
        })
        .expect("persisted zero monotonic anchor regression encodes"),
        ClockRequestProduct::encode(EncodeClockRequestParams {
            form: ClockRequestForm::RetryBackoffWait(max_retry),
            view: ClockRequestView::RetryBackoffWait {
                attempt_index: MAX_RETRY_ATTEMPT_INDEX,
                jitter_millis: MAX_RETRY_CEILING_MILLIS,
                computed_wait_millis: MAX_RETRY_CEILING_MILLIS,
            },
        })
        .expect("persisted attempt 62 clamped backoff regression encodes"),
        // Declared form and boundary extremes across all closed variants.
        ClockRequestProduct::encode(EncodeClockRequestParams {
            form: ClockRequestForm::WallClockSample,
            view: ClockRequestView::WallClockSample,
        })
        .expect("WallClockSample boundary encodes"),
        ClockRequestProduct::encode(EncodeClockRequestParams {
            form: ClockRequestForm::MonotonicSample,
            view: ClockRequestView::MonotonicSample,
        })
        .expect("MonotonicSample boundary encodes"),
        ClockRequestProduct::encode(EncodeClockRequestParams {
            form: ClockRequestForm::FreshnessWindowCheck(min_fresh),
            view: ClockRequestView::FreshnessWindowCheck {
                anchor_millis: MIN_WALL_CLOCK_UNIX_MILLIS,
                require_nonzero_unix_anchor: true,
            },
        })
        .expect("minimum Unix anchor boundary encodes"),
        ClockRequestProduct::encode(EncodeClockRequestParams {
            form: ClockRequestForm::FreshnessWindowCheck(max_capped_fresh),
            view: ClockRequestView::FreshnessWindowCheck {
                anchor_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
                require_nonzero_unix_anchor: true,
            },
        })
        .expect("maximum Unix anchor boundary encodes"),
        ClockRequestProduct::encode(EncodeClockRequestParams {
            form: ClockRequestForm::FreshnessWindowCheck(equal_capped_fresh),
            view: ClockRequestView::FreshnessWindowCheck {
                anchor_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
                require_nonzero_unix_anchor: false,
            },
        })
        .expect("equal local cap boundary encodes"),
        ClockRequestProduct::encode(EncodeClockRequestParams {
            form: ClockRequestForm::RetryBackoffWait(min_retry),
            view: ClockRequestView::RetryBackoffWait {
                attempt_index: 0,
                jitter_millis: 0,
                computed_wait_millis: MIN_RETRY_DELAY_MILLIS,
            },
        })
        .expect("minimum retry wait boundary encodes"),
    ];

    let strategy = valid_clock_request_product_strategy();
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &derive_chacha_seed(seed, 0x11));
    let mut runner = TestRunner::new_with_rng(Config::default(), rng);
    for _ in 0..SAMPLES_PER_SEEDED_BATCH {
        let tree = strategy
            .new_tree(&mut runner)
            .expect("valid_clock_request_product_strategy produces deterministic value tree");
        products.push(tree.current());
    }
    products
}

pub(super) fn valid_clock_timestamp_product_strategy() -> BoxedStrategy<ClockTimestampProduct> {
    let wall =
        (MIN_WALL_CLOCK_UNIX_MILLIS..=MAX_REPRESENTABLE_CLOCK_MILLIS).prop_map(|unix_millis| {
            ClockTimestampProduct::encode(EncodeClockTimestampParams {
                form: ClockTimestampForm::WallClock,
                view: ClockTimestampView::WallClock { unix_millis },
            })
            .expect("generated WallClock timestamp encodes")
        });
    let mono = (0_u64..=MAX_REPRESENTABLE_CLOCK_MILLIS).prop_map(|monotonic_millis| {
        ClockTimestampProduct::encode(EncodeClockTimestampParams {
            form: ClockTimestampForm::Monotonic,
            view: ClockTimestampView::Monotonic { monotonic_millis },
        })
        .expect("generated Monotonic timestamp encodes")
    });
    let freshness = (
        MIN_FRESHNESS_WINDOW_MILLIS..=MAX_REPRESENTABLE_CLOCK_MILLIS,
        any::<bool>(),
        0_u64..=500_000_u64,
        any::<bool>(),
        MIN_WALL_CLOCK_UNIX_MILLIS..=MAX_REPRESENTABLE_CLOCK_MILLIS,
        MIN_WALL_CLOCK_UNIX_MILLIS..=MAX_REPRESENTABLE_CLOCK_MILLIS,
        0_u64..=MAX_REPRESENTABLE_CLOCK_MILLIS,
    )
        .prop_map(
            |(
                declared_window_millis,
                use_cap,
                cap_offset,
                require_nonzero_unix_anchor,
                raw_anchor,
                evaluated_unix_millis,
                evaluated_monotonic_millis,
            )| {
                let stricter_local_cap_millis = if use_cap {
                    let span = declared_window_millis.saturating_sub(MIN_FRESHNESS_WINDOW_MILLIS);
                    let divisor = span.saturating_add(1);
                    let offset = cap_offset.checked_rem(divisor).unwrap_or(0);
                    let cap = MIN_FRESHNESS_WINDOW_MILLIS.saturating_add(offset);
                    Some(Ord::min(cap, declared_window_millis))
                } else {
                    None
                };
                let bounds = build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
                    declared_window_millis: Some(declared_window_millis),
                    stricter_local_cap_millis: Some(stricter_local_cap_millis),
                });
                let anchor_millis = if require_nonzero_unix_anchor {
                    raw_anchor
                } else {
                    raw_anchor.saturating_sub(MIN_WALL_CLOCK_UNIX_MILLIS)
                };
                let evaluated_millis = if require_nonzero_unix_anchor {
                    evaluated_unix_millis
                } else {
                    evaluated_monotonic_millis
                };
                let evaluation = bounds
                    .evaluate_freshness(EvaluateFreshnessParams {
                        anchor_millis,
                        evaluated_millis,
                        require_nonzero_unix_anchor,
                    })
                    .expect("bounded timestamps evaluate freshness cleanly");
                ClockTimestampProduct::encode(EncodeClockTimestampParams {
                    form: ClockTimestampForm::FreshnessEvaluated(bounds),
                    view: ClockTimestampView::FreshnessEvaluated {
                        anchor_millis,
                        evaluated_unix_millis,
                        evaluated_monotonic_millis,
                        require_nonzero_unix_anchor,
                        evaluation,
                    },
                })
                .expect("generated FreshnessEvaluated timestamp encodes")
            },
        );
    let retry = (
        MIN_RETRY_DELAY_MILLIS..=MAX_RETRY_CEILING_MILLIS,
        1_u32..=MAX_RETRY_ATTEMPTS,
        0_u64..=(MAX_REPRESENTABLE_CLOCK_MILLIS - MAX_RETRY_CEILING_MILLIS),
        0_u64..=10_000_u64,
    )
        .prop_map(
            |(max_ceiling_millis, max_attempts, started_monotonic_millis, slack)| {
                let half_ceiling = max_ceiling_millis.checked_div(2).unwrap_or(1);
                let base_delay_millis = Ord::max(half_ceiling, MIN_RETRY_DELAY_MILLIS);
                let bounds = build_retry_backoff_bounds(RetryBackoffBoundsOverrides {
                    base_delay_millis: Some(base_delay_millis),
                    max_ceiling_millis: Some(max_ceiling_millis),
                    max_attempts: Some(max_attempts),
                });
                let waited_millis = base_delay_millis;
                let min_completed = started_monotonic_millis.saturating_add(waited_millis);
                let remaining = MAX_REPRESENTABLE_CLOCK_MILLIS.saturating_sub(min_completed);
                let completed_monotonic_millis =
                    min_completed.saturating_add(Ord::min(slack, remaining));
                ClockTimestampProduct::encode(EncodeClockTimestampParams {
                    form: ClockTimestampForm::RetryWindowCompleted(bounds),
                    view: ClockTimestampView::RetryWindowCompleted {
                        started_monotonic_millis,
                        completed_monotonic_millis,
                        waited_millis,
                    },
                })
                .expect("generated RetryWindowCompleted timestamp encodes")
            },
        );
    prop_oneof![wall, mono, freshness, retry].boxed()
}

/// Generates valid [`ClockTimestampProduct`] samples replaying persisted regressions first, then boundary extremes and `proptest`-seeded interior cases.
#[must_use]
pub fn generate_valid_clock_timestamp_products(seed: u64) -> Vec<ClockTimestampProduct> {
    let capped_fresh = build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
        declared_window_millis: Some(60_000),
        stricter_local_cap_millis: Some(Some(10_000)),
    });
    let max_retry = build_retry_backoff_bounds(RetryBackoffBoundsOverrides {
        base_delay_millis: Some(MIN_RETRY_DELAY_MILLIS),
        max_ceiling_millis: Some(MAX_RETRY_CEILING_MILLIS),
        max_attempts: Some(MAX_RETRY_ATTEMPTS),
    });

    // Persisted minimal-failing-case regression fixtures replayed before boundary and seeded samples.
    let mut products = vec![
        ClockTimestampProduct::encode(EncodeClockTimestampParams {
            form: ClockTimestampForm::FreshnessEvaluated(capped_fresh),
            view: ClockTimestampView::FreshnessEvaluated {
                anchor_millis: 0,
                evaluated_unix_millis: MIN_WALL_CLOCK_UNIX_MILLIS,
                evaluated_monotonic_millis: 10_000,
                require_nonzero_unix_anchor: false,
                evaluation: FreshnessEvaluation {
                    verdict: ClockFreshnessVerdict::FreshWithinWindow,
                    delta_millis: 10_000,
                },
            },
        })
        .expect("persisted zero monotonic anchor timestamp regression encodes"),
        ClockTimestampProduct::encode(EncodeClockTimestampParams {
            form: ClockTimestampForm::RetryWindowCompleted(max_retry),
            view: ClockTimestampView::RetryWindowCompleted {
                started_monotonic_millis: MAX_REPRESENTABLE_CLOCK_MILLIS - MAX_RETRY_CEILING_MILLIS,
                completed_monotonic_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
                waited_millis: MAX_RETRY_CEILING_MILLIS,
            },
        })
        .expect("persisted max ceiling completion boundary regression encodes"),
        // Declared form and boundary extremes across all closed variants and verdicts.
        ClockTimestampProduct::encode(EncodeClockTimestampParams {
            form: ClockTimestampForm::WallClock,
            view: ClockTimestampView::WallClock {
                unix_millis: MIN_WALL_CLOCK_UNIX_MILLIS,
            },
        })
        .expect("minimum WallClock timestamp encodes"),
        ClockTimestampProduct::encode(EncodeClockTimestampParams {
            form: ClockTimestampForm::WallClock,
            view: ClockTimestampView::WallClock {
                unix_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
            },
        })
        .expect("maximum WallClock timestamp encodes"),
        ClockTimestampProduct::encode(EncodeClockTimestampParams {
            form: ClockTimestampForm::Monotonic,
            view: ClockTimestampView::Monotonic {
                monotonic_millis: 0,
            },
        })
        .expect("zero Monotonic timestamp encodes"),
        ClockTimestampProduct::encode(EncodeClockTimestampParams {
            form: ClockTimestampForm::Monotonic,
            view: ClockTimestampView::Monotonic {
                monotonic_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
            },
        })
        .expect("maximum Monotonic timestamp encodes"),
        ClockTimestampProduct::encode(EncodeClockTimestampParams {
            form: ClockTimestampForm::FreshnessEvaluated(capped_fresh),
            view: ClockTimestampView::FreshnessEvaluated {
                anchor_millis: 50_000,
                evaluated_unix_millis: 60_001,
                evaluated_monotonic_millis: 0,
                require_nonzero_unix_anchor: true,
                evaluation: FreshnessEvaluation {
                    verdict: ClockFreshnessVerdict::StalePastWindow,
                    delta_millis: 10_001,
                },
            },
        })
        .expect("stale FreshnessEvaluated timestamp encodes"),
        ClockTimestampProduct::encode(EncodeClockTimestampParams {
            form: ClockTimestampForm::FreshnessEvaluated(capped_fresh),
            view: ClockTimestampView::FreshnessEvaluated {
                anchor_millis: 50_000,
                evaluated_unix_millis: 49_999,
                evaluated_monotonic_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
                require_nonzero_unix_anchor: true,
                evaluation: FreshnessEvaluation {
                    verdict: ClockFreshnessVerdict::ClockRegressionDetected,
                    delta_millis: 1,
                },
            },
        })
        .expect("regressed FreshnessEvaluated timestamp encodes"),
    ];

    let strategy = valid_clock_timestamp_product_strategy();
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &derive_chacha_seed(seed, 0x22));
    let mut runner = TestRunner::new_with_rng(Config::default(), rng);
    for _ in 0..SAMPLES_PER_SEEDED_BATCH {
        let tree = strategy
            .new_tree(&mut runner)
            .expect("valid_clock_timestamp_product_strategy produces deterministic value tree");
        products.push(tree.current());
    }
    products
}
