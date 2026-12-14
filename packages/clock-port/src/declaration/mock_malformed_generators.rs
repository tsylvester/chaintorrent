//! Deterministic `proptest`-seeded malformed-encoding generators for [`ClockRequestProduct`] and [`ClockTimestampProduct`].

#![allow(clippy::expect_used)]

use proptest::prop_oneof;
use proptest::strategy::{BoxedStrategy, Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use super::interface::{
    CLOCK_REQUEST_DOMAIN_MAGIC, CLOCK_TIMESTAMP_DOMAIN_MAGIC, ClockEncodingVersion,
    ClockFreshnessVerdict, ClockOperationKind, ClockRequestForm, ClockRequestProduct,
    ClockTimestampForm, ClockTimestampProduct, FreshnessWindowBounds,
    MAX_CLOCK_PRODUCT_ENCODING_BYTE_LENGTH, MAX_REPRESENTABLE_CLOCK_MILLIS, RetryBackoffBounds,
};
use super::mock::{
    build_freshness_window_bounds, build_retry_backoff_bounds,
    wrap_raw_clock_request_encoding_for_test, wrap_raw_clock_timestamp_encoding_for_test,
};
use super::mock_generators::derive_chacha_seed;

const MALFORMED_SEEDED_SAMPLES: usize = 16;

fn push_freshness_bounds(buf: &mut Vec<u8>, bounds: FreshnessWindowBounds) {
    buf.extend_from_slice(&bounds.declared_window_millis().to_le_bytes());
    match bounds.stricter_local_cap_millis() {
        Some(cap) => {
            buf.push(1_u8);
            buf.extend_from_slice(&cap.to_le_bytes());
        }
        None => {
            buf.push(0_u8);
            buf.extend_from_slice(&0_u64.to_le_bytes());
        }
    }
}

fn push_retry_bounds(buf: &mut Vec<u8>, bounds: RetryBackoffBounds) {
    buf.extend_from_slice(&bounds.base_delay_millis().to_le_bytes());
    buf.extend_from_slice(&bounds.max_ceiling_millis().to_le_bytes());
    buf.extend_from_slice(&bounds.max_attempts().to_le_bytes());
}

fn build_raw_freshness_request_frame(
    bounds: FreshnessWindowBounds,
    has_cap_flag: u8,
    raw_cap_value: u64,
    anchor_millis: u64,
    nonzero_flag: u8,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(30);
    buf.extend_from_slice(&CLOCK_REQUEST_DOMAIN_MAGIC);
    buf.push(ClockEncodingVersion::V1.tag());
    buf.push(ClockOperationKind::FreshnessWindowCheck.tag());
    buf.extend_from_slice(&bounds.declared_window_millis().to_le_bytes());
    buf.push(has_cap_flag);
    buf.extend_from_slice(&raw_cap_value.to_le_bytes());
    buf.extend_from_slice(&anchor_millis.to_le_bytes());
    buf.push(nonzero_flag);
    buf
}

fn build_raw_retry_request_frame(
    bounds: RetryBackoffBounds,
    attempt_index: u32,
    jitter_millis: u64,
    computed_wait_millis: u64,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(44);
    buf.extend_from_slice(&CLOCK_REQUEST_DOMAIN_MAGIC);
    buf.push(ClockEncodingVersion::V1.tag());
    buf.push(ClockOperationKind::RetryBackoffWait.tag());
    push_retry_bounds(&mut buf, bounds);
    buf.extend_from_slice(&attempt_index.to_le_bytes());
    buf.extend_from_slice(&jitter_millis.to_le_bytes());
    buf.extend_from_slice(&computed_wait_millis.to_le_bytes());
    buf
}

pub(super) fn malformed_clock_request_product_strategy() -> BoxedStrategy<ClockRequestProduct> {
    let bad_version = (2_u8..=u8::MAX).prop_map(|version_tag| {
        wrap_raw_clock_request_encoding_for_test(
            ClockRequestForm::WallClockSample,
            vec![
                CLOCK_REQUEST_DOMAIN_MAGIC[0],
                CLOCK_REQUEST_DOMAIN_MAGIC[1],
                version_tag,
                ClockOperationKind::WallClockSample.tag(),
            ],
        )
    });
    let bad_op_tag = (5_u8..=u8::MAX).prop_map(|op_tag| {
        wrap_raw_clock_request_encoding_for_test(
            ClockRequestForm::MonotonicSample,
            vec![
                CLOCK_REQUEST_DOMAIN_MAGIC[0],
                CLOCK_REQUEST_DOMAIN_MAGIC[1],
                ClockEncodingVersion::V1.tag(),
                op_tag,
            ],
        )
    });
    let bad_bool = (2_u8..=u8::MAX).prop_map(|flag_byte| {
        let bounds = build_freshness_window_bounds(Default::default());
        wrap_raw_clock_request_encoding_for_test(
            ClockRequestForm::FreshnessWindowCheck(bounds),
            build_raw_freshness_request_frame(bounds, 0_u8, 0_u64, 1_000_u64, flag_byte),
        )
    });
    let bad_backoff = (1_u64..=10_000_u64).prop_map(|delta| {
        let bounds = build_retry_backoff_bounds(Default::default());
        wrap_raw_clock_request_encoding_for_test(
            ClockRequestForm::RetryBackoffWait(bounds),
            build_raw_retry_request_frame(
                bounds,
                0_u32,
                0_u64,
                bounds.base_delay_millis().saturating_add(delta),
            ),
        )
    });
    prop_oneof![bad_version, bad_op_tag, bad_bool, bad_backoff].boxed()
}

/// Generates malformed [`ClockRequestProduct`] frames under valid [`ClockRequestForm`] descriptors for value-refusal testing and fuzz seeding.
#[must_use]
pub fn generate_malformed_clock_request_products(seed: u64) -> Vec<ClockRequestProduct> {
    let fresh_bounds = build_freshness_window_bounds(Default::default());
    let fresh_form = ClockRequestForm::FreshnessWindowCheck(fresh_bounds);
    let retry_bounds = build_retry_backoff_bounds(Default::default());
    let retry_form = ClockRequestForm::RetryBackoffWait(retry_bounds);

    let mut mismatched_bounds_frame = Vec::with_capacity(30);
    mismatched_bounds_frame.extend_from_slice(&CLOCK_REQUEST_DOMAIN_MAGIC);
    mismatched_bounds_frame.push(ClockEncodingVersion::V1.tag());
    mismatched_bounds_frame.push(ClockOperationKind::FreshnessWindowCheck.tag());
    mismatched_bounds_frame.extend_from_slice(
        &fresh_bounds
            .declared_window_millis()
            .saturating_add(1)
            .to_le_bytes(),
    );
    mismatched_bounds_frame.push(0_u8);
    mismatched_bounds_frame.extend_from_slice(&0_u64.to_le_bytes());
    mismatched_bounds_frame.extend_from_slice(&1_000_u64.to_le_bytes());
    mismatched_bounds_frame.push(1_u8);

    // Persisted reduced malformed regression fixtures replayed first, followed by deterministic corruption classes.
    let mut malformed = vec![
        wrap_raw_clock_request_encoding_for_test(
            fresh_form,
            build_raw_freshness_request_frame(fresh_bounds, 0_u8, 1_u64, 1_000_u64, 1_u8),
        ),
        wrap_raw_clock_request_encoding_for_test(
            retry_form,
            build_raw_retry_request_frame(
                retry_bounds,
                0_u32,
                0_u64,
                retry_bounds.base_delay_millis().saturating_add(1),
            ),
        ),
        wrap_raw_clock_request_encoding_for_test(
            ClockRequestForm::WallClockSample,
            vec![0_u8; MAX_CLOCK_PRODUCT_ENCODING_BYTE_LENGTH + 1],
        ),
        wrap_raw_clock_request_encoding_for_test(ClockRequestForm::WallClockSample, vec![]),
        wrap_raw_clock_request_encoding_for_test(
            ClockRequestForm::WallClockSample,
            vec![
                CLOCK_REQUEST_DOMAIN_MAGIC[0],
                CLOCK_REQUEST_DOMAIN_MAGIC[1],
                1_u8,
            ],
        ),
        wrap_raw_clock_request_encoding_for_test(
            ClockRequestForm::WallClockSample,
            vec![
                CLOCK_TIMESTAMP_DOMAIN_MAGIC[0],
                CLOCK_TIMESTAMP_DOMAIN_MAGIC[1],
                ClockEncodingVersion::V1.tag(),
                ClockOperationKind::WallClockSample.tag(),
            ],
        ),
        wrap_raw_clock_request_encoding_for_test(
            ClockRequestForm::WallClockSample,
            vec![
                CLOCK_REQUEST_DOMAIN_MAGIC[0],
                CLOCK_REQUEST_DOMAIN_MAGIC[1],
                0_u8,
                ClockOperationKind::WallClockSample.tag(),
            ],
        ),
        wrap_raw_clock_request_encoding_for_test(
            ClockRequestForm::WallClockSample,
            vec![
                CLOCK_REQUEST_DOMAIN_MAGIC[0],
                CLOCK_REQUEST_DOMAIN_MAGIC[1],
                2_u8,
                ClockOperationKind::WallClockSample.tag(),
            ],
        ),
        wrap_raw_clock_request_encoding_for_test(
            ClockRequestForm::WallClockSample,
            vec![
                CLOCK_REQUEST_DOMAIN_MAGIC[0],
                CLOCK_REQUEST_DOMAIN_MAGIC[1],
                ClockEncodingVersion::V1.tag(),
                0_u8,
            ],
        ),
        wrap_raw_clock_request_encoding_for_test(
            ClockRequestForm::WallClockSample,
            vec![
                CLOCK_REQUEST_DOMAIN_MAGIC[0],
                CLOCK_REQUEST_DOMAIN_MAGIC[1],
                ClockEncodingVersion::V1.tag(),
                ClockOperationKind::MonotonicSample.tag(),
            ],
        ),
        wrap_raw_clock_request_encoding_for_test(
            ClockRequestForm::WallClockSample,
            vec![
                CLOCK_REQUEST_DOMAIN_MAGIC[0],
                CLOCK_REQUEST_DOMAIN_MAGIC[1],
                ClockEncodingVersion::V1.tag(),
                ClockOperationKind::WallClockSample.tag(),
                0_u8,
            ],
        ),
        wrap_raw_clock_request_encoding_for_test(fresh_form, mismatched_bounds_frame),
        wrap_raw_clock_request_encoding_for_test(
            fresh_form,
            build_raw_freshness_request_frame(fresh_bounds, 2_u8, 0_u64, 1_000_u64, 1_u8),
        ),
        wrap_raw_clock_request_encoding_for_test(
            fresh_form,
            build_raw_freshness_request_frame(fresh_bounds, 0_u8, 0_u64, 0_u64, 1_u8),
        ),
        wrap_raw_clock_request_encoding_for_test(
            fresh_form,
            build_raw_freshness_request_frame(
                fresh_bounds,
                0_u8,
                0_u64,
                MAX_REPRESENTABLE_CLOCK_MILLIS + 1,
                0_u8,
            ),
        ),
        wrap_raw_clock_request_encoding_for_test(
            retry_form,
            build_raw_retry_request_frame(
                retry_bounds,
                retry_bounds.max_attempts(),
                0_u64,
                retry_bounds.base_delay_millis(),
            ),
        ),
        wrap_raw_clock_request_encoding_for_test(
            retry_form,
            build_raw_retry_request_frame(
                retry_bounds,
                0_u32,
                retry_bounds.max_ceiling_millis().saturating_add(1),
                retry_bounds.max_ceiling_millis(),
            ),
        ),
    ];

    let strategy = malformed_clock_request_product_strategy();
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &derive_chacha_seed(seed, 0x33));
    let mut runner = TestRunner::new_with_rng(Config::default(), rng);
    for _ in 0..MALFORMED_SEEDED_SAMPLES {
        let tree = strategy
            .new_tree(&mut runner)
            .expect("malformed_clock_request_product_strategy produces deterministic value tree");
        malformed.push(tree.current());
    }
    malformed
}

struct RawFreshnessTimestampFrameSpec {
    bounds: FreshnessWindowBounds,
    has_cap_flag: u8,
    raw_cap_value: u64,
    anchor_millis: u64,
    evaluated_unix_millis: u64,
    evaluated_monotonic_millis: u64,
    nonzero_flag: u8,
    verdict_tag: u8,
    delta_millis: u64,
}

fn build_raw_freshness_timestamp_frame(spec: RawFreshnessTimestampFrameSpec) -> Vec<u8> {
    let mut buf = Vec::with_capacity(55);
    buf.extend_from_slice(&CLOCK_TIMESTAMP_DOMAIN_MAGIC);
    buf.push(ClockEncodingVersion::V1.tag());
    buf.push(ClockOperationKind::FreshnessWindowCheck.tag());
    buf.extend_from_slice(&spec.bounds.declared_window_millis().to_le_bytes());
    buf.push(spec.has_cap_flag);
    buf.extend_from_slice(&spec.raw_cap_value.to_le_bytes());
    buf.extend_from_slice(&spec.anchor_millis.to_le_bytes());
    buf.extend_from_slice(&spec.evaluated_unix_millis.to_le_bytes());
    buf.extend_from_slice(&spec.evaluated_monotonic_millis.to_le_bytes());
    buf.push(spec.nonzero_flag);
    buf.push(spec.verdict_tag);
    buf.extend_from_slice(&spec.delta_millis.to_le_bytes());
    buf
}

fn build_raw_retry_timestamp_frame(
    bounds: RetryBackoffBounds,
    started_monotonic_millis: u64,
    completed_monotonic_millis: u64,
    waited_millis: u64,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(48);
    buf.extend_from_slice(&CLOCK_TIMESTAMP_DOMAIN_MAGIC);
    buf.push(ClockEncodingVersion::V1.tag());
    buf.push(ClockOperationKind::RetryBackoffWait.tag());
    push_retry_bounds(&mut buf, bounds);
    buf.extend_from_slice(&started_monotonic_millis.to_le_bytes());
    buf.extend_from_slice(&completed_monotonic_millis.to_le_bytes());
    buf.extend_from_slice(&waited_millis.to_le_bytes());
    buf
}

pub(super) fn malformed_clock_timestamp_product_strategy() -> BoxedStrategy<ClockTimestampProduct> {
    let bad_version = (2_u8..=u8::MAX).prop_map(|version_tag| {
        let mut frame = Vec::with_capacity(12);
        frame.extend_from_slice(&CLOCK_TIMESTAMP_DOMAIN_MAGIC);
        frame.push(version_tag);
        frame.push(ClockOperationKind::WallClockSample.tag());
        frame.extend_from_slice(&1_000_u64.to_le_bytes());
        wrap_raw_clock_timestamp_encoding_for_test(ClockTimestampForm::WallClock, frame)
    });
    let bad_verdict = (4_u8..=u8::MAX).prop_map(|verdict_tag| {
        let bounds = build_freshness_window_bounds(Default::default());
        wrap_raw_clock_timestamp_encoding_for_test(
            ClockTimestampForm::FreshnessEvaluated(bounds),
            build_raw_freshness_timestamp_frame(RawFreshnessTimestampFrameSpec {
                bounds,
                has_cap_flag: 0_u8,
                raw_cap_value: 0_u64,
                anchor_millis: 1_000_u64,
                evaluated_unix_millis: 1_500_u64,
                evaluated_monotonic_millis: 500_u64,
                nonzero_flag: 1_u8,
                verdict_tag,
                delta_millis: 500_u64,
            }),
        )
    });
    let forged_delta = (1_u64..=5_000_u64).prop_map(|offset| {
        let bounds = build_freshness_window_bounds(Default::default());
        wrap_raw_clock_timestamp_encoding_for_test(
            ClockTimestampForm::FreshnessEvaluated(bounds),
            build_raw_freshness_timestamp_frame(RawFreshnessTimestampFrameSpec {
                bounds,
                has_cap_flag: 0_u8,
                raw_cap_value: 0_u64,
                anchor_millis: 1_000_u64,
                evaluated_unix_millis: 1_500_u64,
                evaluated_monotonic_millis: 500_u64,
                nonzero_flag: 1_u8,
                verdict_tag: ClockFreshnessVerdict::FreshWithinWindow.tag(),
                delta_millis: 500_u64.saturating_add(offset),
            }),
        )
    });
    let regressed_completion = (1_u64..=250_u64).prop_map(|deficit| {
        let bounds = build_retry_backoff_bounds(Default::default());
        let waited = bounds.base_delay_millis();
        let completed = 5_000_u64.saturating_add(waited).saturating_sub(deficit);
        wrap_raw_clock_timestamp_encoding_for_test(
            ClockTimestampForm::RetryWindowCompleted(bounds),
            build_raw_retry_timestamp_frame(bounds, 5_000_u64, completed, waited),
        )
    });
    prop_oneof![bad_version, bad_verdict, forged_delta, regressed_completion].boxed()
}

/// Generates malformed [`ClockTimestampProduct`] frames under valid [`ClockTimestampForm`] descriptors for value-refusal testing and fuzz seeding.
#[must_use]
pub fn generate_malformed_clock_timestamp_products(seed: u64) -> Vec<ClockTimestampProduct> {
    let fresh_bounds = build_freshness_window_bounds(Default::default());
    let fresh_form = ClockTimestampForm::FreshnessEvaluated(fresh_bounds);
    let retry_bounds = build_retry_backoff_bounds(Default::default());
    let retry_form = ClockTimestampForm::RetryWindowCompleted(retry_bounds);

    let mut zero_wall_frame = Vec::with_capacity(12);
    zero_wall_frame.extend_from_slice(&CLOCK_TIMESTAMP_DOMAIN_MAGIC);
    zero_wall_frame.push(ClockEncodingVersion::V1.tag());
    zero_wall_frame.push(ClockOperationKind::WallClockSample.tag());
    zero_wall_frame.extend_from_slice(&0_u64.to_le_bytes());

    let mut over_max_mono_frame = Vec::with_capacity(12);
    over_max_mono_frame.extend_from_slice(&CLOCK_TIMESTAMP_DOMAIN_MAGIC);
    over_max_mono_frame.push(ClockEncodingVersion::V1.tag());
    over_max_mono_frame.push(ClockOperationKind::MonotonicSample.tag());
    over_max_mono_frame.extend_from_slice(&(MAX_REPRESENTABLE_CLOCK_MILLIS + 1).to_le_bytes());

    let mut mismatched_fresh_bounds = Vec::with_capacity(55);
    mismatched_fresh_bounds.extend_from_slice(&CLOCK_TIMESTAMP_DOMAIN_MAGIC);
    mismatched_fresh_bounds.push(ClockEncodingVersion::V1.tag());
    mismatched_fresh_bounds.push(ClockOperationKind::FreshnessWindowCheck.tag());
    push_freshness_bounds(
        &mut mismatched_fresh_bounds,
        build_freshness_window_bounds(super::mock::FreshnessWindowBoundsOverrides {
            declared_window_millis: Some(fresh_bounds.declared_window_millis().saturating_add(1)),
            stricter_local_cap_millis: Some(None),
        }),
    );
    mismatched_fresh_bounds.extend_from_slice(&1_000_u64.to_le_bytes());
    mismatched_fresh_bounds.extend_from_slice(&1_500_u64.to_le_bytes());
    mismatched_fresh_bounds.extend_from_slice(&500_u64.to_le_bytes());
    mismatched_fresh_bounds.push(1_u8);
    mismatched_fresh_bounds.push(ClockFreshnessVerdict::FreshWithinWindow.tag());
    mismatched_fresh_bounds.extend_from_slice(&500_u64.to_le_bytes());

    // Persisted reduced malformed regression fixtures replayed first, followed by deterministic corruption classes.
    let mut malformed = vec![
        wrap_raw_clock_timestamp_encoding_for_test(
            retry_form,
            build_raw_retry_timestamp_frame(
                retry_bounds,
                MAX_REPRESENTABLE_CLOCK_MILLIS,
                MAX_REPRESENTABLE_CLOCK_MILLIS,
                1_u64,
            ),
        ),
        wrap_raw_clock_timestamp_encoding_for_test(
            fresh_form,
            build_raw_freshness_timestamp_frame(RawFreshnessTimestampFrameSpec {
                bounds: fresh_bounds,
                has_cap_flag: 0_u8,
                raw_cap_value: 0_u64,
                anchor_millis: 1_000_u64,
                evaluated_unix_millis: 1_500_u64,
                evaluated_monotonic_millis: 500_u64,
                nonzero_flag: 1_u8,
                verdict_tag: ClockFreshnessVerdict::StalePastWindow.tag(),
                delta_millis: 500_u64,
            }),
        ),
        wrap_raw_clock_timestamp_encoding_for_test(
            ClockTimestampForm::WallClock,
            vec![0_u8; MAX_CLOCK_PRODUCT_ENCODING_BYTE_LENGTH + 1],
        ),
        wrap_raw_clock_timestamp_encoding_for_test(ClockTimestampForm::WallClock, vec![0x43, 0x54]),
        wrap_raw_clock_timestamp_encoding_for_test(
            ClockTimestampForm::WallClock,
            vec![
                CLOCK_REQUEST_DOMAIN_MAGIC[0],
                CLOCK_REQUEST_DOMAIN_MAGIC[1],
                ClockEncodingVersion::V1.tag(),
                ClockOperationKind::WallClockSample.tag(),
                1,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            ],
        ),
        wrap_raw_clock_timestamp_encoding_for_test(
            ClockTimestampForm::WallClock,
            vec![
                CLOCK_TIMESTAMP_DOMAIN_MAGIC[0],
                CLOCK_TIMESTAMP_DOMAIN_MAGIC[1],
                0_u8,
                ClockOperationKind::WallClockSample.tag(),
                1,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            ],
        ),
        wrap_raw_clock_timestamp_encoding_for_test(
            ClockTimestampForm::WallClock,
            vec![
                CLOCK_TIMESTAMP_DOMAIN_MAGIC[0],
                CLOCK_TIMESTAMP_DOMAIN_MAGIC[1],
                ClockEncodingVersion::V1.tag(),
                0_u8,
                1,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            ],
        ),
        wrap_raw_clock_timestamp_encoding_for_test(
            ClockTimestampForm::WallClock,
            vec![
                CLOCK_TIMESTAMP_DOMAIN_MAGIC[0],
                CLOCK_TIMESTAMP_DOMAIN_MAGIC[1],
                ClockEncodingVersion::V1.tag(),
                ClockOperationKind::WallClockSample.tag(),
                1,
                0,
                0,
                0,
            ],
        ),
        wrap_raw_clock_timestamp_encoding_for_test(ClockTimestampForm::WallClock, zero_wall_frame),
        wrap_raw_clock_timestamp_encoding_for_test(
            ClockTimestampForm::Monotonic,
            over_max_mono_frame,
        ),
        wrap_raw_clock_timestamp_encoding_for_test(fresh_form, mismatched_fresh_bounds),
        wrap_raw_clock_timestamp_encoding_for_test(
            fresh_form,
            build_raw_freshness_timestamp_frame(RawFreshnessTimestampFrameSpec {
                bounds: fresh_bounds,
                has_cap_flag: 0_u8,
                raw_cap_value: 9_u64,
                anchor_millis: 1_000_u64,
                evaluated_unix_millis: 1_500_u64,
                evaluated_monotonic_millis: 500_u64,
                nonzero_flag: 1_u8,
                verdict_tag: ClockFreshnessVerdict::FreshWithinWindow.tag(),
                delta_millis: 500_u64,
            }),
        ),
        wrap_raw_clock_timestamp_encoding_for_test(
            fresh_form,
            build_raw_freshness_timestamp_frame(RawFreshnessTimestampFrameSpec {
                bounds: fresh_bounds,
                has_cap_flag: 2_u8,
                raw_cap_value: 0_u64,
                anchor_millis: 1_000_u64,
                evaluated_unix_millis: 1_500_u64,
                evaluated_monotonic_millis: 500_u64,
                nonzero_flag: 1_u8,
                verdict_tag: ClockFreshnessVerdict::FreshWithinWindow.tag(),
                delta_millis: 500_u64,
            }),
        ),
        wrap_raw_clock_timestamp_encoding_for_test(
            fresh_form,
            build_raw_freshness_timestamp_frame(RawFreshnessTimestampFrameSpec {
                bounds: fresh_bounds,
                has_cap_flag: 0_u8,
                raw_cap_value: 0_u64,
                anchor_millis: 1_000_u64,
                evaluated_unix_millis: 1_500_u64,
                evaluated_monotonic_millis: 500_u64,
                nonzero_flag: 1_u8,
                verdict_tag: 0_u8,
                delta_millis: 500_u64,
            }),
        ),
        wrap_raw_clock_timestamp_encoding_for_test(
            retry_form,
            build_raw_retry_timestamp_frame(retry_bounds, 1_000_u64, 1_000_u64, 0_u64),
        ),
        wrap_raw_clock_timestamp_encoding_for_test(
            retry_form,
            build_raw_retry_timestamp_frame(retry_bounds, 1_000_u64, 1_099_u64, 100_u64),
        ),
    ];

    let strategy = malformed_clock_timestamp_product_strategy();
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &derive_chacha_seed(seed, 0x44));
    let mut runner = TestRunner::new_with_rng(Config::default(), rng);
    for _ in 0..MALFORMED_SEEDED_SAMPLES {
        let tree = strategy
            .new_tree(&mut runner)
            .expect("malformed_clock_timestamp_product_strategy produces deterministic value tree");
        malformed.push(tree.current());
    }
    malformed
}
