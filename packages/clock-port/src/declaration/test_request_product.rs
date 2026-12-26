//! Unit tests proving [`ClockRequestProduct`] encoding, inspection, and receipt-decoder conformance branches of [`super`].

#![allow(clippy::expect_used)]

use super::interface::{
    CLOCK_REQUEST_DOMAIN_MAGIC, CLOCK_TIMESTAMP_DOMAIN_MAGIC, ClockEncodingVersion,
    ClockOperationKind, ClockRequestForm, ClockRequestProduct, ClockRequestView,
    MAX_CLOCK_PRODUCT_ENCODING_BYTE_LENGTH, MAX_REPRESENTABLE_CLOCK_MILLIS,
};
use super::interface_error::ClockDeclarationError;
use super::mock::{
    ClockRequestProductOverrides, EncodeClockRequestParamsOverrides,
    FreshnessWindowBoundsOverrides, RetryBackoffBoundsOverrides, build_clock_request_product,
    build_encode_clock_request_params, build_freshness_window_bounds, build_retry_backoff_bounds,
    wrap_raw_clock_request_encoding_for_test,
};

/// Covers: XA-06@v3, XA-10@v3, BRANCH-REQUEST-ENCODE-VALID, BRANCH-REQUEST-PRODUCT-INSPECT-FORM, BRANCH-REQUEST-PRODUCT-ENCODED-LENGTH, BRANCH-REQUEST-DECODE-VALID
/// Contract: ClockRequestProduct encodes all four request variants into exact V1 frame byte lengths (4, 4, 30, 44) and round-trips through decode_receipt.
/// Arrange: table of valid WallClockSample, MonotonicSample, FreshnessWindowCheck (capped and uncapped), and RetryBackoffWait EncodeClockRequestParams rows built via build_encode_clock_request_params paired with expected forms, views, and frame lengths.
/// Act: encode each row via ClockRequestProduct::encode, inspect form() and encoded_byte_length(), and decode under expected_form via decode_receipt.
/// Assert: forms match, byte lengths equal 4, 4, 30, 30, and 44 respectively, and decode_receipt returns each exact ClockRequestView.
#[test]
fn clock_request_product_encodes_exact_v1_frames_and_decodes_all_variants() {
    // Arrange
    let capped_bounds = build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
        declared_window_millis: Some(90_000),
        stricter_local_cap_millis: Some(Some(15_000)),
    });
    let uncapped_bounds = build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
        declared_window_millis: Some(45_000),
        stricter_local_cap_millis: Some(None),
    });
    let retry_bounds = build_retry_backoff_bounds(RetryBackoffBoundsOverrides {
        base_delay_millis: Some(200),
        max_ceiling_millis: Some(4_000),
        max_attempts: Some(6),
    });
    let cases = [
        (
            "BRANCH-REQUEST-ENCODE-VALID, BRANCH-REQUEST-PRODUCT-INSPECT-FORM, BRANCH-REQUEST-PRODUCT-ENCODED-LENGTH, BRANCH-REQUEST-DECODE-VALID: WallClockSample 4B",
            build_encode_clock_request_params(EncodeClockRequestParamsOverrides {
                form: Some(ClockRequestForm::WallClockSample),
                view: Some(ClockRequestView::WallClockSample),
            }),
            ClockRequestForm::WallClockSample,
            ClockRequestView::WallClockSample,
            4_usize,
        ),
        (
            "BRANCH-REQUEST-ENCODE-VALID, BRANCH-REQUEST-PRODUCT-INSPECT-FORM, BRANCH-REQUEST-PRODUCT-ENCODED-LENGTH, BRANCH-REQUEST-DECODE-VALID: MonotonicSample 4B",
            build_encode_clock_request_params(EncodeClockRequestParamsOverrides {
                form: Some(ClockRequestForm::MonotonicSample),
                view: Some(ClockRequestView::MonotonicSample),
            }),
            ClockRequestForm::MonotonicSample,
            ClockRequestView::MonotonicSample,
            4_usize,
        ),
        (
            "BRANCH-REQUEST-ENCODE-VALID, BRANCH-REQUEST-PRODUCT-INSPECT-FORM, BRANCH-REQUEST-PRODUCT-ENCODED-LENGTH, BRANCH-REQUEST-DECODE-VALID: FreshnessWindowCheck capped Unix anchor 30B",
            build_encode_clock_request_params(EncodeClockRequestParamsOverrides {
                form: Some(ClockRequestForm::FreshnessWindowCheck(capped_bounds)),
                view: Some(ClockRequestView::FreshnessWindowCheck {
                    anchor_millis: 1_700_123_456_789,
                    require_nonzero_unix_anchor: true,
                }),
            }),
            ClockRequestForm::FreshnessWindowCheck(capped_bounds),
            ClockRequestView::FreshnessWindowCheck {
                anchor_millis: 1_700_123_456_789,
                require_nonzero_unix_anchor: true,
            },
            30_usize,
        ),
        (
            "BRANCH-REQUEST-ENCODE-VALID, BRANCH-REQUEST-PRODUCT-INSPECT-FORM, BRANCH-REQUEST-PRODUCT-ENCODED-LENGTH, BRANCH-REQUEST-DECODE-VALID: FreshnessWindowCheck uncapped zero monotonic anchor 30B",
            build_encode_clock_request_params(EncodeClockRequestParamsOverrides {
                form: Some(ClockRequestForm::FreshnessWindowCheck(uncapped_bounds)),
                view: Some(ClockRequestView::FreshnessWindowCheck {
                    anchor_millis: 0,
                    require_nonzero_unix_anchor: false,
                }),
            }),
            ClockRequestForm::FreshnessWindowCheck(uncapped_bounds),
            ClockRequestView::FreshnessWindowCheck {
                anchor_millis: 0,
                require_nonzero_unix_anchor: false,
            },
            30_usize,
        ),
        (
            "BRANCH-REQUEST-ENCODE-VALID, BRANCH-REQUEST-PRODUCT-INSPECT-FORM, BRANCH-REQUEST-PRODUCT-ENCODED-LENGTH, BRANCH-REQUEST-DECODE-VALID: RetryBackoffWait 44B",
            build_encode_clock_request_params(EncodeClockRequestParamsOverrides {
                form: Some(ClockRequestForm::RetryBackoffWait(retry_bounds)),
                view: Some(ClockRequestView::RetryBackoffWait {
                    attempt_index: 3,
                    jitter_millis: 150,
                    computed_wait_millis: 1_750,
                }),
            }),
            ClockRequestForm::RetryBackoffWait(retry_bounds),
            ClockRequestView::RetryBackoffWait {
                attempt_index: 3,
                jitter_millis: 150,
                computed_wait_millis: 1_750,
            },
            44_usize,
        ),
    ];

    for (case_name, params, expected_form, expected_view, expected_len) in cases {
        // Act
        let product =
            ClockRequestProduct::encode(params).expect("valid EncodeClockRequestParams encodes");
        let actual_form = product.form();
        let actual_len = product.encoded_byte_length();
        let decoded = product.decode_receipt(expected_form);

        // Assert
        assert_eq!(actual_form, expected_form, "{case_name}");
        assert_eq!(actual_len, expected_len, "{case_name}");
        assert_eq!(decoded, Ok(expected_view), "{case_name}");
    }
} // clock_request_product_encodes_exact_v1_frames_and_decodes_all_variants

/// Covers: XA-06@v3, XA-10@v3, BRANCH-REQUEST-ENCODE-OPERATION-MISMATCH, BRANCH-REQUEST-ENCODE-ZERO-UNIX-ANCHOR, BRANCH-REQUEST-ENCODE-ANCHOR-EXCEEDS-MAX, BRANCH-REQUEST-ENCODE-INVALID-BACKOFF-PARAMS, BRANCH-REQUEST-ENCODE-BACKOFF-MISMATCH
/// Contract: ClockRequestProduct::encode refuses mismatched form/view operations, zero Unix anchors, oversized anchors, invalid retry params, and mismatched backoff waits.
/// Arrange: table of invalid EncodeClockRequestParams rows built via build_encode_clock_request_params paired with expected errors.
/// Act: call ClockRequestProduct::encode on each invalid parameter row.
/// Assert: each row fails closed with its exact expected ClockDeclarationError variant.
#[test]
fn clock_request_product_encode_refuses_mismatched_operations_and_invalid_payloads() {
    // Arrange
    let fresh_form =
        ClockRequestForm::FreshnessWindowCheck(build_freshness_window_bounds(Default::default()));
    let retry_bounds = build_retry_backoff_bounds(RetryBackoffBoundsOverrides {
        base_delay_millis: Some(250),
        max_ceiling_millis: Some(2_000),
        max_attempts: Some(4),
    });
    let retry_form = ClockRequestForm::RetryBackoffWait(retry_bounds);
    let over_max = MAX_REPRESENTABLE_CLOCK_MILLIS + 1;
    let cases = [
        (
            "BRANCH-REQUEST-ENCODE-OPERATION-MISMATCH: WallClockSample form with MonotonicSample view",
            build_encode_clock_request_params(EncodeClockRequestParamsOverrides {
                form: Some(ClockRequestForm::WallClockSample),
                view: Some(ClockRequestView::MonotonicSample),
            }),
            ClockDeclarationError::FormViewOperationMismatch {
                form_operation: ClockOperationKind::WallClockSample,
                view_operation: ClockOperationKind::MonotonicSample,
            },
        ),
        (
            "BRANCH-REQUEST-ENCODE-ZERO-UNIX-ANCHOR: anchor 0 with require_nonzero_unix_anchor true",
            build_encode_clock_request_params(EncodeClockRequestParamsOverrides {
                form: Some(fresh_form),
                view: Some(ClockRequestView::FreshnessWindowCheck {
                    anchor_millis: 0,
                    require_nonzero_unix_anchor: true,
                }),
            }),
            ClockDeclarationError::ZeroWallClockTimestamp,
        ),
        (
            "BRANCH-REQUEST-ENCODE-ANCHOR-EXCEEDS-MAX: anchor MAX + 1",
            build_encode_clock_request_params(EncodeClockRequestParamsOverrides {
                form: Some(fresh_form),
                view: Some(ClockRequestView::FreshnessWindowCheck {
                    anchor_millis: over_max,
                    require_nonzero_unix_anchor: false,
                }),
            }),
            ClockDeclarationError::TimestampExceedsMaximum {
                actual_millis: over_max,
                max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
            },
        ),
        (
            "BRANCH-REQUEST-ENCODE-INVALID-BACKOFF-PARAMS: attempt_index 4 >= max_attempts 4",
            build_encode_clock_request_params(EncodeClockRequestParamsOverrides {
                form: Some(retry_form),
                view: Some(ClockRequestView::RetryBackoffWait {
                    attempt_index: 4,
                    jitter_millis: 0,
                    computed_wait_millis: 2_000,
                }),
            }),
            ClockDeclarationError::RetryAttemptExceedsMaxAttempts {
                attempt_index: 4,
                max_attempts: 4,
            },
        ),
        (
            "BRANCH-REQUEST-ENCODE-INVALID-BACKOFF-PARAMS: jitter 2_001 > ceiling 2_000",
            build_encode_clock_request_params(EncodeClockRequestParamsOverrides {
                form: Some(retry_form),
                view: Some(ClockRequestView::RetryBackoffWait {
                    attempt_index: 0,
                    jitter_millis: 2_001,
                    computed_wait_millis: 2_000,
                }),
            }),
            ClockDeclarationError::RetryJitterExceedsCeiling {
                jitter_millis: 2_001,
                max_ceiling_millis: 2_000,
            },
        ),
        (
            "BRANCH-REQUEST-ENCODE-BACKOFF-MISMATCH: expected 550 vs actual 551",
            build_encode_clock_request_params(EncodeClockRequestParamsOverrides {
                form: Some(retry_form),
                view: Some(ClockRequestView::RetryBackoffWait {
                    attempt_index: 1,
                    jitter_millis: 50,
                    computed_wait_millis: 551,
                }),
            }),
            ClockDeclarationError::ComputedBackoffMismatch {
                expected_wait_millis: 550,
                actual_wait_millis: 551,
            },
        ),
    ];

    for (case_name, params, expected_error) in cases {
        // Act
        let outcome = ClockRequestProduct::encode(params);

        // Assert
        assert_eq!(outcome, Err(expected_error), "{case_name}");
    }
} // clock_request_product_encode_refuses_mismatched_operations_and_invalid_payloads

fn raw_freshness_request_bytes(
    declared_window_millis: u64,
    has_cap_byte: u8,
    local_cap_raw: u64,
    anchor_millis: u64,
    require_nonzero_byte: u8,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(30);
    bytes.extend_from_slice(&CLOCK_REQUEST_DOMAIN_MAGIC);
    bytes.push(ClockEncodingVersion::V1.tag());
    bytes.push(ClockOperationKind::FreshnessWindowCheck.tag());
    bytes.extend_from_slice(&declared_window_millis.to_le_bytes());
    bytes.push(has_cap_byte);
    bytes.extend_from_slice(&local_cap_raw.to_le_bytes());
    bytes.extend_from_slice(&anchor_millis.to_le_bytes());
    bytes.push(require_nonzero_byte);
    bytes
}

fn raw_retry_request_bytes(
    base_delay_millis: u64,
    max_ceiling_millis: u64,
    max_attempts: u32,
    attempt_index: u32,
    jitter_millis: u64,
    computed_wait_millis: u64,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(44);
    bytes.extend_from_slice(&CLOCK_REQUEST_DOMAIN_MAGIC);
    bytes.push(ClockEncodingVersion::V1.tag());
    bytes.push(ClockOperationKind::RetryBackoffWait.tag());
    bytes.extend_from_slice(&base_delay_millis.to_le_bytes());
    bytes.extend_from_slice(&max_ceiling_millis.to_le_bytes());
    bytes.extend_from_slice(&max_attempts.to_le_bytes());
    bytes.extend_from_slice(&attempt_index.to_le_bytes());
    bytes.extend_from_slice(&jitter_millis.to_le_bytes());
    bytes.extend_from_slice(&computed_wait_millis.to_le_bytes());
    bytes
}

/// Covers: XA-06@v3, XA-10@v3, BRANCH-REQUEST-DECODE-FORM-MISMATCH, BRANCH-REQUEST-DECODE-EXCEEDS-MAX-LENGTH, BRANCH-REQUEST-DECODE-TRUNCATED-HEADER, BRANCH-REQUEST-DECODE-INVALID-MAGIC, BRANCH-REQUEST-DECODE-UNSUPPORTED-VERSION, BRANCH-REQUEST-DECODE-OPERATION-TAG-OR-LENGTH-INVALID, BRANCH-REQUEST-DECODE-CANONICAL-BOUNDS-INVALID, BRANCH-REQUEST-DECODE-SEMANTIC-PAYLOAD-INVALID
/// Contract: ClockRequestProduct::decode_receipt refuses mismatched descriptors, oversized/truncated buffers, bad magic/version/op/length, non-canonical bounds, and invalid semantic payloads.
/// Arrange: table of corrupted ClockRequestProduct instances wrapped via wrap_raw_clock_request_encoding_for_test paired with accepted forms and expected errors.
/// Act: invoke decode_receipt(accepted_form) on each corrupted product row.
/// Assert: every row fails closed with its exact expected ClockDeclarationError value.
#[test]
fn clock_request_product_decode_receipt_refuses_all_malformed_and_mismatched_frames() {
    // Arrange
    let fresh_bounds = build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
        declared_window_millis: Some(60_000),
        stricter_local_cap_millis: Some(None),
    });
    let fresh_form = ClockRequestForm::FreshnessWindowCheck(fresh_bounds);
    let retry_bounds = build_retry_backoff_bounds(RetryBackoffBoundsOverrides {
        base_delay_millis: Some(250),
        max_ceiling_millis: Some(2_000),
        max_attempts: Some(4),
    });
    let retry_form = ClockRequestForm::RetryBackoffWait(retry_bounds);
    let over_max = MAX_REPRESENTABLE_CLOCK_MILLIS + 1;

    let cases = [
        (
            "BRANCH-REQUEST-DECODE-FORM-MISMATCH: wrapper WallClockSample vs accepted MonotonicSample",
            build_clock_request_product(ClockRequestProductOverrides {
                form: Some(ClockRequestForm::WallClockSample),
                view: Some(ClockRequestView::WallClockSample),
            }),
            ClockRequestForm::MonotonicSample,
            ClockDeclarationError::RequestFormDescriptorMismatch {
                expected: ClockRequestForm::MonotonicSample,
                actual: ClockRequestForm::WallClockSample,
            },
        ),
        (
            "BRANCH-REQUEST-DECODE-EXCEEDS-MAX-LENGTH: 257 bytes > 256",
            wrap_raw_clock_request_encoding_for_test(
                ClockRequestForm::WallClockSample,
                vec![0_u8; MAX_CLOCK_PRODUCT_ENCODING_BYTE_LENGTH + 1],
            ),
            ClockRequestForm::WallClockSample,
            ClockDeclarationError::EncodingExceedsMaxByteLength {
                actual_byte_length: 257,
                max_byte_length: MAX_CLOCK_PRODUCT_ENCODING_BYTE_LENGTH,
            },
        ),
        (
            "BRANCH-REQUEST-DECODE-TRUNCATED-HEADER: 3 bytes < 4",
            wrap_raw_clock_request_encoding_for_test(
                ClockRequestForm::WallClockSample,
                vec![b'C', b'R', 1_u8],
            ),
            ClockRequestForm::WallClockSample,
            ClockDeclarationError::TruncatedProductHeader {
                actual_byte_length: 3,
            },
        ),
        (
            "BRANCH-REQUEST-DECODE-INVALID-MAGIC: timestamp magic CT on request slot",
            wrap_raw_clock_request_encoding_for_test(
                ClockRequestForm::WallClockSample,
                vec![
                    CLOCK_TIMESTAMP_DOMAIN_MAGIC[0],
                    CLOCK_TIMESTAMP_DOMAIN_MAGIC[1],
                    1_u8,
                    1_u8,
                ],
            ),
            ClockRequestForm::WallClockSample,
            ClockDeclarationError::InvalidDomainMagic {
                actual_magic: CLOCK_TIMESTAMP_DOMAIN_MAGIC,
            },
        ),
        (
            "BRANCH-REQUEST-DECODE-UNSUPPORTED-VERSION: version tag 0",
            wrap_raw_clock_request_encoding_for_test(
                ClockRequestForm::WallClockSample,
                vec![b'C', b'R', 0_u8, 1_u8],
            ),
            ClockRequestForm::WallClockSample,
            ClockDeclarationError::UnsupportedEncodingVersion { version_tag: 0_u8 },
        ),
        (
            "BRANCH-REQUEST-DECODE-UNSUPPORTED-VERSION: version tag 2",
            wrap_raw_clock_request_encoding_for_test(
                ClockRequestForm::WallClockSample,
                vec![b'C', b'R', 2_u8, 1_u8],
            ),
            ClockRequestForm::WallClockSample,
            ClockDeclarationError::UnsupportedEncodingVersion { version_tag: 2_u8 },
        ),
        (
            "BRANCH-REQUEST-DECODE-OPERATION-TAG-OR-LENGTH-INVALID: unknown op tag 9",
            wrap_raw_clock_request_encoding_for_test(
                ClockRequestForm::WallClockSample,
                vec![b'C', b'R', 1_u8, 9_u8],
            ),
            ClockRequestForm::WallClockSample,
            ClockDeclarationError::UnknownClockOperationKindTag { tag: 9_u8 },
        ),
        (
            "BRANCH-REQUEST-DECODE-OPERATION-TAG-OR-LENGTH-INVALID: mismatched op tag 2 under WallClockSample",
            wrap_raw_clock_request_encoding_for_test(
                ClockRequestForm::WallClockSample,
                vec![b'C', b'R', 1_u8, 2_u8],
            ),
            ClockRequestForm::WallClockSample,
            ClockDeclarationError::EncodedFormBoundsMismatch,
        ),
        (
            "BRANCH-REQUEST-DECODE-OPERATION-TAG-OR-LENGTH-INVALID: trailing 5th byte on 4B WallClockSample",
            wrap_raw_clock_request_encoding_for_test(
                ClockRequestForm::WallClockSample,
                vec![b'C', b'R', 1_u8, 1_u8, 0_u8],
            ),
            ClockRequestForm::WallClockSample,
            ClockDeclarationError::InvalidFrameByteLength {
                expected_byte_length: 4,
                actual_byte_length: 5,
            },
        ),
        (
            "BRANCH-REQUEST-DECODE-CANONICAL-BOUNDS-INVALID: invalid has_local_cap boolean byte 2",
            wrap_raw_clock_request_encoding_for_test(
                fresh_form,
                raw_freshness_request_bytes(60_000, 2_u8, 0, 1_000, 1_u8),
            ),
            fresh_form,
            ClockDeclarationError::InvalidBooleanFlagByte { byte: 2_u8 },
        ),
        (
            "BRANCH-REQUEST-DECODE-CANONICAL-BOUNDS-INVALID: invalid require_nonzero boolean byte 7",
            wrap_raw_clock_request_encoding_for_test(
                fresh_form,
                raw_freshness_request_bytes(60_000, 0_u8, 0, 1_000, 7_u8),
            ),
            fresh_form,
            ClockDeclarationError::InvalidBooleanFlagByte { byte: 7_u8 },
        ),
        (
            "BRANCH-REQUEST-DECODE-CANONICAL-BOUNDS-INVALID: non-zero disabled local cap field 99",
            wrap_raw_clock_request_encoding_for_test(
                fresh_form,
                raw_freshness_request_bytes(60_000, 0_u8, 99, 1_000, 1_u8),
            ),
            fresh_form,
            ClockDeclarationError::NonCanonicalDisabledCapField { non_zero_value: 99 },
        ),
        (
            "BRANCH-REQUEST-DECODE-CANONICAL-BOUNDS-INVALID: mismatched embedded freshness window",
            wrap_raw_clock_request_encoding_for_test(
                fresh_form,
                raw_freshness_request_bytes(60_001, 0_u8, 0, 1_000, 1_u8),
            ),
            fresh_form,
            ClockDeclarationError::EncodedFormBoundsMismatch,
        ),
        (
            "BRANCH-REQUEST-DECODE-CANONICAL-BOUNDS-INVALID: mismatched embedded retry bounds",
            wrap_raw_clock_request_encoding_for_test(
                retry_form,
                raw_retry_request_bytes(250, 2_500, 4, 0, 0, 250),
            ),
            retry_form,
            ClockDeclarationError::EncodedFormBoundsMismatch,
        ),
        (
            "BRANCH-REQUEST-DECODE-SEMANTIC-PAYLOAD-INVALID: zero Unix anchor with require_nonzero true",
            wrap_raw_clock_request_encoding_for_test(
                fresh_form,
                raw_freshness_request_bytes(60_000, 0_u8, 0, 0, 1_u8),
            ),
            fresh_form,
            ClockDeclarationError::ZeroWallClockTimestamp,
        ),
        (
            "BRANCH-REQUEST-DECODE-SEMANTIC-PAYLOAD-INVALID: anchor exceeds MAX_REPRESENTABLE_CLOCK_MILLIS",
            wrap_raw_clock_request_encoding_for_test(
                fresh_form,
                raw_freshness_request_bytes(60_000, 0_u8, 0, over_max, 0_u8),
            ),
            fresh_form,
            ClockDeclarationError::TimestampExceedsMaximum {
                actual_millis: over_max,
                max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
            },
        ),
        (
            "BRANCH-REQUEST-DECODE-SEMANTIC-PAYLOAD-INVALID: retry attempt_index 4 >= max_attempts 4",
            wrap_raw_clock_request_encoding_for_test(
                retry_form,
                raw_retry_request_bytes(250, 2_000, 4, 4, 0, 250),
            ),
            retry_form,
            ClockDeclarationError::RetryAttemptExceedsMaxAttempts {
                attempt_index: 4,
                max_attempts: 4,
            },
        ),
        (
            "BRANCH-REQUEST-DECODE-SEMANTIC-PAYLOAD-INVALID: retry jitter 2_001 > ceiling 2_000",
            wrap_raw_clock_request_encoding_for_test(
                retry_form,
                raw_retry_request_bytes(250, 2_000, 4, 0, 2_001, 2_000),
            ),
            retry_form,
            ClockDeclarationError::RetryJitterExceedsCeiling {
                jitter_millis: 2_001,
                max_ceiling_millis: 2_000,
            },
        ),
        (
            "BRANCH-REQUEST-DECODE-SEMANTIC-PAYLOAD-INVALID: computed_wait_millis 300 != expected 250",
            wrap_raw_clock_request_encoding_for_test(
                retry_form,
                raw_retry_request_bytes(250, 2_000, 4, 0, 0, 300),
            ),
            retry_form,
            ClockDeclarationError::ComputedBackoffMismatch {
                expected_wait_millis: 250,
                actual_wait_millis: 300,
            },
        ),
    ];

    for (case_name, product, accepted_form, expected_error) in cases {
        // Act
        let outcome = product.decode_receipt(accepted_form);

        // Assert
        assert_eq!(outcome, Err(expected_error), "{case_name}");
    }
} // clock_request_product_decode_receipt_refuses_all_malformed_and_mismatched_frames
