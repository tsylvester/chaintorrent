//! Coverage-guided fuzz target exercising untrusted boundary intake and receipt decoders of `clock_port::declaration`.

#![no_main]

use std::sync::Once;

use clock_port::declaration::{
    ClockAuthorityScope, ClockEncodingVersion, ClockFreshnessVerdict, ClockIdentifier,
    ClockOperationKind, ClockRequestForm, ClockRequestProduct, ClockTimestampForm,
    ClockTimestampProduct, EncodeClockRequestParams, EncodeClockTimestampParams,
    FreshnessWindowBounds, FreshnessWindowBoundsParams, RetryBackoffBounds,
    RetryBackoffBoundsParams, build_freshness_window_bounds, build_retry_backoff_bounds,
    generate_malformed_clock_request_products, generate_malformed_clock_timestamp_products,
    wrap_raw_clock_request_encoding_for_test, wrap_raw_clock_timestamp_encoding_for_test,
};
use libfuzzer_sys::fuzz_target;

static SEED_CORPUS_CHECK: Once = Once::new();

fn verify_seeded_malformed_generators() {
    SEED_CORPUS_CHECK.call_once(|| {
        for malformed_req in generate_malformed_clock_request_products(0x5EED_BAD0_0001) {
            let result = malformed_req.decode_receipt(malformed_req.form());
            assert!(result.is_err());
        }
        for malformed_ts in generate_malformed_clock_timestamp_products(0x5EED_BAD0_0002) {
            let result = malformed_ts.decode_receipt(malformed_ts.form());
            assert!(result.is_err());
        }
    });
}

fn read_u64_prefix(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let slice = bytes.get(offset..end)?;
    let array = <[u8; 8]>::try_from(slice).ok()?;
    Some(u64::from_le_bytes(array))
}

fn read_u32_prefix(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    let array = <[u8; 4]>::try_from(slice).ok()?;
    Some(u32::from_le_bytes(array))
}

fn candidate_freshness_bounds(data: &[u8]) -> FreshnessWindowBounds {
    if let (Some(declared_window_millis), Some(flag), Some(cap_raw)) = (
        read_u64_prefix(data, 4),
        data.get(12).copied(),
        read_u64_prefix(data, 13),
    ) {
        let stricter_local_cap_millis = if flag == 1_u8 { Some(cap_raw) } else { None };
        if let Ok(bounds) = FreshnessWindowBounds::try_new(FreshnessWindowBoundsParams {
            declared_window_millis,
            stricter_local_cap_millis,
        }) {
            return bounds;
        }
    }
    build_freshness_window_bounds(Default::default())
}

fn candidate_retry_bounds(data: &[u8]) -> RetryBackoffBounds {
    if let (Some(base_delay_millis), Some(max_ceiling_millis), Some(max_attempts)) = (
        read_u64_prefix(data, 4),
        read_u64_prefix(data, 12),
        read_u32_prefix(data, 20),
    ) && let Ok(bounds) = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
        base_delay_millis,
        max_ceiling_millis,
        max_attempts,
    }) {
        return bounds;
    }
    build_retry_backoff_bounds(Default::default())
}

fuzz_target!(|data: &[u8]| {
    verify_seeded_malformed_generators();

    for &byte in data.iter().take(16) {
        if let Ok(kind) = ClockOperationKind::from_tag(byte) {
            assert_eq!(ClockOperationKind::from_tag(kind.tag()), Ok(kind));
        }
        if let Ok(version) = ClockEncodingVersion::from_tag(byte) {
            assert_eq!(ClockEncodingVersion::from_tag(version.tag()), Ok(version));
        }
        if let Ok(verdict) = ClockFreshnessVerdict::from_tag(byte) {
            assert_eq!(ClockFreshnessVerdict::from_tag(verdict.tag()), Ok(verdict));
        }
    }

    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(identifier) = ClockIdentifier::from_name(text) {
            assert_eq!(identifier.name(), text);
        }
        if let Ok(scope) = ClockAuthorityScope::from_name(text) {
            assert_eq!(scope.name(), text);
        }
    }

    let fresh_bounds = candidate_freshness_bounds(data);
    let retry_bounds = candidate_retry_bounds(data);

    let request_forms = [
        ClockRequestForm::WallClockSample,
        ClockRequestForm::MonotonicSample,
        ClockRequestForm::FreshnessWindowCheck(fresh_bounds),
        ClockRequestForm::RetryBackoffWait(retry_bounds),
    ];
    for form in request_forms {
        let wrapped = wrap_raw_clock_request_encoding_for_test(form, data.to_vec());
        if let Ok(view) = wrapped.decode_receipt(form) {
            let reencoded = ClockRequestProduct::encode(EncodeClockRequestParams { form, view });
            assert_eq!(reencoded, Ok(wrapped));
        }
    }

    let timestamp_forms = [
        ClockTimestampForm::WallClock,
        ClockTimestampForm::Monotonic,
        ClockTimestampForm::FreshnessEvaluated(fresh_bounds),
        ClockTimestampForm::RetryWindowCompleted(retry_bounds),
    ];
    for form in timestamp_forms {
        let wrapped = wrap_raw_clock_timestamp_encoding_for_test(form, data.to_vec());
        if let Ok(view) = wrapped.decode_receipt(form) {
            let reencoded =
                ClockTimestampProduct::encode(EncodeClockTimestampParams { form, view });
            assert_eq!(reencoded, Ok(wrapped));
        }
    }
});
