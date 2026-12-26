//! Unit tests proving [`super::ClockTimestampProduct::decode_receipt`] value-refusal branches of [`super`].

#![allow(clippy::expect_used)]

use super::interface::{
    CLOCK_REQUEST_DOMAIN_MAGIC, CLOCK_TIMESTAMP_DOMAIN_MAGIC, ClockEncodingVersion,
    ClockFreshnessVerdict, ClockOperationKind, ClockTimestampForm, FreshnessEvaluation,
    MAX_CLOCK_PRODUCT_ENCODING_BYTE_LENGTH, MAX_REPRESENTABLE_CLOCK_MILLIS,
};
use super::interface_error::ClockDeclarationError;
use super::mock::{
    ClockTimestampProductOverrides, FreshnessWindowBoundsOverrides, RetryBackoffBoundsOverrides,
    build_clock_timestamp_product, build_freshness_window_bounds, build_retry_backoff_bounds,
    wrap_raw_clock_timestamp_encoding_for_test,
};

struct RawFreshnessTimestampSpec {
    declared_window_millis: u64,
    has_cap_byte: u8,
    local_cap_raw: u64,
    anchor_millis: u64,
    evaluated_unix_millis: u64,
    evaluated_monotonic_millis: u64,
    require_nonzero_byte: u8,
    verdict_tag: u8,
    delta_millis: u64,
}

fn raw_freshness_timestamp_bytes(spec: RawFreshnessTimestampSpec) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(55);
    bytes.extend_from_slice(&CLOCK_TIMESTAMP_DOMAIN_MAGIC);
    bytes.push(ClockEncodingVersion::V1.tag());
    bytes.push(ClockOperationKind::FreshnessWindowCheck.tag());
    bytes.extend_from_slice(&spec.declared_window_millis.to_le_bytes());
    bytes.push(spec.has_cap_byte);
    bytes.extend_from_slice(&spec.local_cap_raw.to_le_bytes());
    bytes.extend_from_slice(&spec.anchor_millis.to_le_bytes());
    bytes.extend_from_slice(&spec.evaluated_unix_millis.to_le_bytes());
    bytes.extend_from_slice(&spec.evaluated_monotonic_millis.to_le_bytes());
    bytes.push(spec.require_nonzero_byte);
    bytes.push(spec.verdict_tag);
    bytes.extend_from_slice(&spec.delta_millis.to_le_bytes());
    bytes
}

fn raw_retry_timestamp_bytes(
    base_delay_millis: u64,
    max_ceiling_millis: u64,
    max_attempts: u32,
    started_monotonic_millis: u64,
    completed_monotonic_millis: u64,
    waited_millis: u64,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(48);
    bytes.extend_from_slice(&CLOCK_TIMESTAMP_DOMAIN_MAGIC);
    bytes.push(ClockEncodingVersion::V1.tag());
    bytes.push(ClockOperationKind::RetryBackoffWait.tag());
    bytes.extend_from_slice(&base_delay_millis.to_le_bytes());
    bytes.extend_from_slice(&max_ceiling_millis.to_le_bytes());
    bytes.extend_from_slice(&max_attempts.to_le_bytes());
    bytes.extend_from_slice(&started_monotonic_millis.to_le_bytes());
    bytes.extend_from_slice(&completed_monotonic_millis.to_le_bytes());
    bytes.extend_from_slice(&waited_millis.to_le_bytes());
    bytes
}

fn raw_scalar_timestamp_bytes(op_tag: u8, millis: u64) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(12);
    bytes.extend_from_slice(&CLOCK_TIMESTAMP_DOMAIN_MAGIC);
    bytes.push(ClockEncodingVersion::V1.tag());
    bytes.push(op_tag);
    bytes.extend_from_slice(&millis.to_le_bytes());
    bytes
}

/// Covers: XA-06@v3, XA-10@v3, BRANCH-TIMESTAMP-DECODE-FORM-MISMATCH, BRANCH-TIMESTAMP-DECODE-EXCEEDS-MAX-LENGTH, BRANCH-TIMESTAMP-DECODE-TRUNCATED-HEADER, BRANCH-TIMESTAMP-DECODE-INVALID-MAGIC, BRANCH-TIMESTAMP-DECODE-UNSUPPORTED-VERSION, BRANCH-TIMESTAMP-DECODE-OPERATION-TAG-OR-LENGTH-INVALID, BRANCH-TIMESTAMP-DECODE-CANONICAL-BOUNDS-INVALID, BRANCH-TIMESTAMP-DECODE-SEMANTIC-PAYLOAD-INVALID
/// Contract: ClockTimestampProduct::decode_receipt refuses mismatched descriptors, oversized/truncated frames, bad magic/version/op/length, non-canonical bounds/verdicts, and invalid semantic payloads.
/// Arrange: table of corrupted ClockTimestampProduct instances wrapped via wrap_raw_clock_timestamp_encoding_for_test paired with accepted forms and expected errors.
/// Act: invoke decode_receipt(accepted_form) on each corrupted product row.
/// Assert: every row fails closed with its exact expected ClockDeclarationError value.
#[test]
fn clock_timestamp_product_decode_receipt_refuses_all_malformed_and_mismatched_frames() {
    // Arrange
    let fresh_bounds = build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
        declared_window_millis: Some(60_000),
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

    let cases = [
        (
            "BRANCH-TIMESTAMP-DECODE-FORM-MISMATCH: wrapper WallClock vs accepted Monotonic",
            build_clock_timestamp_product(ClockTimestampProductOverrides {
                form: Some(ClockTimestampForm::WallClock),
                ..Default::default()
            }),
            ClockTimestampForm::Monotonic,
            ClockDeclarationError::TimestampFormDescriptorMismatch {
                expected: ClockTimestampForm::Monotonic,
                actual: ClockTimestampForm::WallClock,
            },
        ),
        (
            "BRANCH-TIMESTAMP-DECODE-EXCEEDS-MAX-LENGTH: 257 bytes > 256",
            wrap_raw_clock_timestamp_encoding_for_test(
                ClockTimestampForm::WallClock,
                vec![0_u8; MAX_CLOCK_PRODUCT_ENCODING_BYTE_LENGTH + 1],
            ),
            ClockTimestampForm::WallClock,
            ClockDeclarationError::EncodingExceedsMaxByteLength {
                actual_byte_length: 257,
                max_byte_length: MAX_CLOCK_PRODUCT_ENCODING_BYTE_LENGTH,
            },
        ),
        (
            "BRANCH-TIMESTAMP-DECODE-TRUNCATED-HEADER: 2 bytes < 4",
            wrap_raw_clock_timestamp_encoding_for_test(
                ClockTimestampForm::WallClock,
                vec![b'C', b'T'],
            ),
            ClockTimestampForm::WallClock,
            ClockDeclarationError::TruncatedProductHeader {
                actual_byte_length: 2,
            },
        ),
        (
            "BRANCH-TIMESTAMP-DECODE-INVALID-MAGIC: request magic CR on timestamp slot",
            wrap_raw_clock_timestamp_encoding_for_test(
                ClockTimestampForm::WallClock,
                vec![
                    CLOCK_REQUEST_DOMAIN_MAGIC[0],
                    CLOCK_REQUEST_DOMAIN_MAGIC[1],
                    1_u8,
                    1_u8,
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
            ClockTimestampForm::WallClock,
            ClockDeclarationError::InvalidDomainMagic {
                actual_magic: CLOCK_REQUEST_DOMAIN_MAGIC,
            },
        ),
        (
            "BRANCH-TIMESTAMP-DECODE-UNSUPPORTED-VERSION: version tag 0",
            wrap_raw_clock_timestamp_encoding_for_test(
                ClockTimestampForm::WallClock,
                vec![b'C', b'T', 0_u8, 1_u8, 1, 0, 0, 0, 0, 0, 0, 0],
            ),
            ClockTimestampForm::WallClock,
            ClockDeclarationError::UnsupportedEncodingVersion { version_tag: 0_u8 },
        ),
        (
            "BRANCH-TIMESTAMP-DECODE-OPERATION-TAG-OR-LENGTH-INVALID: unknown op tag 0",
            wrap_raw_clock_timestamp_encoding_for_test(
                ClockTimestampForm::WallClock,
                raw_scalar_timestamp_bytes(0_u8, 1_000),
            ),
            ClockTimestampForm::WallClock,
            ClockDeclarationError::UnknownClockOperationKindTag { tag: 0_u8 },
        ),
        (
            "BRANCH-TIMESTAMP-DECODE-OPERATION-TAG-OR-LENGTH-INVALID: mismatched op tag 2 under WallClock",
            wrap_raw_clock_timestamp_encoding_for_test(
                ClockTimestampForm::WallClock,
                raw_scalar_timestamp_bytes(2_u8, 1_000),
            ),
            ClockTimestampForm::WallClock,
            ClockDeclarationError::EncodedFormBoundsMismatch,
        ),
        (
            "BRANCH-TIMESTAMP-DECODE-OPERATION-TAG-OR-LENGTH-INVALID: truncated 11B WallClock frame",
            wrap_raw_clock_timestamp_encoding_for_test(
                ClockTimestampForm::WallClock,
                vec![b'C', b'T', 1_u8, 1_u8, 1, 0, 0, 0, 0, 0, 0],
            ),
            ClockTimestampForm::WallClock,
            ClockDeclarationError::InvalidFrameByteLength {
                expected_byte_length: 12,
                actual_byte_length: 11,
            },
        ),
        (
            "BRANCH-TIMESTAMP-DECODE-CANONICAL-BOUNDS-INVALID: invalid boolean flag byte 3",
            wrap_raw_clock_timestamp_encoding_for_test(
                fresh_form,
                raw_freshness_timestamp_bytes(RawFreshnessTimestampSpec {
                    declared_window_millis: 60_000,
                    has_cap_byte: 3_u8,
                    local_cap_raw: 0,
                    anchor_millis: 1_000,
                    evaluated_unix_millis: 1_500,
                    evaluated_monotonic_millis: 500,
                    require_nonzero_byte: 1_u8,
                    verdict_tag: 1_u8,
                    delta_millis: 500,
                }),
            ),
            fresh_form,
            ClockDeclarationError::InvalidBooleanFlagByte { byte: 3_u8 },
        ),
        (
            "BRANCH-TIMESTAMP-DECODE-CANONICAL-BOUNDS-INVALID: non-zero disabled cap field 42",
            wrap_raw_clock_timestamp_encoding_for_test(
                fresh_form,
                raw_freshness_timestamp_bytes(RawFreshnessTimestampSpec {
                    declared_window_millis: 60_000,
                    has_cap_byte: 0_u8,
                    local_cap_raw: 42,
                    anchor_millis: 1_000,
                    evaluated_unix_millis: 1_500,
                    evaluated_monotonic_millis: 500,
                    require_nonzero_byte: 1_u8,
                    verdict_tag: 1_u8,
                    delta_millis: 500,
                }),
            ),
            fresh_form,
            ClockDeclarationError::NonCanonicalDisabledCapField { non_zero_value: 42 },
        ),
        (
            "BRANCH-TIMESTAMP-DECODE-CANONICAL-BOUNDS-INVALID: mismatched embedded retry ceiling",
            wrap_raw_clock_timestamp_encoding_for_test(
                retry_form,
                raw_retry_timestamp_bytes(100, 999, 4, 1_000, 1_100, 100),
            ),
            retry_form,
            ClockDeclarationError::EncodedFormBoundsMismatch,
        ),
        (
            "BRANCH-TIMESTAMP-DECODE-CANONICAL-BOUNDS-INVALID: unknown verdict tag 9",
            wrap_raw_clock_timestamp_encoding_for_test(
                fresh_form,
                raw_freshness_timestamp_bytes(RawFreshnessTimestampSpec {
                    declared_window_millis: 60_000,
                    has_cap_byte: 0_u8,
                    local_cap_raw: 0,
                    anchor_millis: 1_000,
                    evaluated_unix_millis: 1_500,
                    evaluated_monotonic_millis: 500,
                    require_nonzero_byte: 1_u8,
                    verdict_tag: 9_u8,
                    delta_millis: 500,
                }),
            ),
            fresh_form,
            ClockDeclarationError::UnknownClockFreshnessVerdictTag { tag: 9_u8 },
        ),
        (
            "BRANCH-TIMESTAMP-DECODE-SEMANTIC-PAYLOAD-INVALID: WallClock zero Unix timestamp",
            wrap_raw_clock_timestamp_encoding_for_test(
                ClockTimestampForm::WallClock,
                raw_scalar_timestamp_bytes(1_u8, 0),
            ),
            ClockTimestampForm::WallClock,
            ClockDeclarationError::ZeroWallClockTimestamp,
        ),
        (
            "BRANCH-TIMESTAMP-DECODE-SEMANTIC-PAYLOAD-INVALID: Monotonic exceeds MAX_REPRESENTABLE_CLOCK_MILLIS",
            wrap_raw_clock_timestamp_encoding_for_test(
                ClockTimestampForm::Monotonic,
                raw_scalar_timestamp_bytes(2_u8, over_max),
            ),
            ClockTimestampForm::Monotonic,
            ClockDeclarationError::TimestampExceedsMaximum {
                actual_millis: over_max,
                max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
            },
        ),
        (
            "BRANCH-TIMESTAMP-DECODE-SEMANTIC-PAYLOAD-INVALID: forged freshness delta",
            wrap_raw_clock_timestamp_encoding_for_test(
                fresh_form,
                raw_freshness_timestamp_bytes(RawFreshnessTimestampSpec {
                    declared_window_millis: 60_000,
                    has_cap_byte: 0_u8,
                    local_cap_raw: 0,
                    anchor_millis: 1_000,
                    evaluated_unix_millis: 1_500,
                    evaluated_monotonic_millis: 500,
                    require_nonzero_byte: 1_u8,
                    verdict_tag: 1_u8,
                    delta_millis: 501,
                }),
            ),
            fresh_form,
            ClockDeclarationError::FreshnessEvaluationMismatch {
                expected: FreshnessEvaluation {
                    verdict: ClockFreshnessVerdict::FreshWithinWindow,
                    delta_millis: 500,
                },
                actual: FreshnessEvaluation {
                    verdict: ClockFreshnessVerdict::FreshWithinWindow,
                    delta_millis: 501,
                },
            },
        ),
        (
            "BRANCH-TIMESTAMP-DECODE-SEMANTIC-PAYLOAD-INVALID: retry wait 0 out of bounds",
            wrap_raw_clock_timestamp_encoding_for_test(
                retry_form,
                raw_retry_timestamp_bytes(100, 1_000, 4, 1_000, 1_000, 0),
            ),
            retry_form,
            ClockDeclarationError::RetryWaitOutOfBounds {
                actual_wait_millis: 0,
                max_ceiling_millis: 1_000,
            },
        ),
        (
            "BRANCH-TIMESTAMP-DECODE-SEMANTIC-PAYLOAD-INVALID: retry started + waited arithmetic overflow",
            wrap_raw_clock_timestamp_encoding_for_test(
                retry_form,
                raw_retry_timestamp_bytes(
                    100,
                    1_000,
                    4,
                    MAX_REPRESENTABLE_CLOCK_MILLIS,
                    MAX_REPRESENTABLE_CLOCK_MILLIS,
                    1,
                ),
            ),
            retry_form,
            ClockDeclarationError::TimestampArithmeticOverflow,
        ),
        (
            "BRANCH-TIMESTAMP-DECODE-SEMANTIC-PAYLOAD-INVALID: retry completion regression",
            wrap_raw_clock_timestamp_encoding_for_test(
                retry_form,
                raw_retry_timestamp_bytes(100, 1_000, 4, 1_000, 1_099, 100),
            ),
            retry_form,
            ClockDeclarationError::MonotonicCompletionRegression {
                min_expected_millis: 1_100,
                actual_completed_millis: 1_099,
            },
        ),
    ];

    for (case_name, product, accepted_form, expected_error) in cases {
        // Act
        let outcome = product.decode_receipt(accepted_form);

        // Assert
        assert_eq!(outcome, Err(expected_error), "{case_name}");
    }
} // clock_timestamp_product_decode_receipt_refuses_all_malformed_and_mismatched_frames
