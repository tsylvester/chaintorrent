//! Deterministic valid, undeclared, and malformed request synthesis helpers for [`super::run_clock_port_contract`].

use std::num::NonZeroUsize;

use crate::declaration::{
    CLOCK_REQUEST_DOMAIN_MAGIC, CLOCK_TIMESTAMP_DOMAIN_MAGIC, ClockAuthorityScope,
    ClockDeclaration, ClockEncodingVersion, ClockOperationKind, ClockRequestForm,
    ClockRequestProduct, ClockRequestView, EncodeClockRequestParams, FreshnessWindowBounds,
    FreshnessWindowBoundsParams, MAX_CLOCK_PRODUCT_ENCODING_BYTE_LENGTH,
    MAX_REPRESENTABLE_CLOCK_MILLIS, MIN_RETRY_DELAY_MILLIS, MIN_WALL_CLOCK_UNIX_MILLIS,
    RetryBackoffBounds, RetryBackoffBoundsParams, RetryBackoffDelayParams,
    wrap_raw_clock_request_encoding_for_test,
};

use super::interface::{ClockPortContractViolation, ContractRequestReturn, ContractRequestsReturn};

pub(super) const ALL_AUTHORITY_SCOPES: [ClockAuthorityScope; 5] = [
    ClockAuthorityScope::WallClockReadOnly,
    ClockAuthorityScope::MonotonicReadOnly,
    ClockAuthorityScope::WallAndMonotonicReadOnly,
    ClockAuthorityScope::MonotonicReadAndWait,
    ClockAuthorityScope::WallAndMonotonicReadAndWait,
];

pub(super) const fn narrowest_scope_for_form(form: ClockRequestForm) -> ClockAuthorityScope {
    match form {
        ClockRequestForm::WallClockSample => ClockAuthorityScope::WallClockReadOnly,
        ClockRequestForm::MonotonicSample => ClockAuthorityScope::MonotonicReadOnly,
        ClockRequestForm::FreshnessWindowCheck(_) => ClockAuthorityScope::WallAndMonotonicReadOnly,
        ClockRequestForm::RetryBackoffWait(_) => ClockAuthorityScope::MonotonicReadAndWait,
    }
}

pub(super) const fn denying_scope_for_operation(
    operation: ClockOperationKind,
) -> ClockAuthorityScope {
    match operation {
        ClockOperationKind::WallClockSample => ClockAuthorityScope::MonotonicReadOnly,
        ClockOperationKind::MonotonicSample
        | ClockOperationKind::FreshnessWindowCheck
        | ClockOperationKind::RetryBackoffWait => ClockAuthorityScope::WallClockReadOnly,
    }
}

const fn mix_seed(seed: u64, form_idx: u64, sample_idx: u64) -> u64 {
    let mut z = seed
        .wrapping_add(form_idx.wrapping_mul(0x9E37_79B9_7F4A_7C15_u64))
        .wrapping_add(sample_idx.wrapping_mul(0xBF58_476D_1CE4_E5B9_u64));
    z = (z ^ (z >> 30_u32)).wrapping_mul(0xBF58_476D_1CE4_E5B9_u64);
    z = (z ^ (z >> 27_u32)).wrapping_mul(0x94D0_49BB_1331_11EB_u64);
    z ^ (z >> 31_u32)
}

pub(super) fn encode_probe_request(
    form: ClockRequestForm,
    view: ClockRequestView,
) -> ContractRequestReturn {
    ClockRequestProduct::encode(EncodeClockRequestParams { form, view })
        .map_err(|source| ClockPortContractViolation::ClockDeclaration { source })
}

pub(super) fn default_valid_request(form: ClockRequestForm) -> ContractRequestReturn {
    let view = match form {
        ClockRequestForm::WallClockSample => ClockRequestView::WallClockSample,
        ClockRequestForm::MonotonicSample => ClockRequestView::MonotonicSample,
        ClockRequestForm::FreshnessWindowCheck(_) => ClockRequestView::FreshnessWindowCheck {
            anchor_millis: MIN_WALL_CLOCK_UNIX_MILLIS,
            require_nonzero_unix_anchor: true,
        },
        ClockRequestForm::RetryBackoffWait(bounds) => {
            let computed_wait_millis = bounds
                .compute_backoff_delay(RetryBackoffDelayParams {
                    attempt_index: 0_u32,
                    jitter_millis: 0_u64,
                })
                .map_err(|source| ClockPortContractViolation::ClockDeclaration { source })?;
            ClockRequestView::RetryBackoffWait {
                attempt_index: 0_u32,
                jitter_millis: 0_u64,
                computed_wait_millis,
            }
        }
    };
    encode_probe_request(form, view)
}

pub(super) fn synthesize_valid_requests(
    accepted_form: ClockRequestForm,
    sample_count: NonZeroUsize,
    seed: u64,
    form_index: usize,
    base_valid: &[ClockRequestProduct],
) -> ContractRequestsReturn {
    let mut samples = Vec::new();
    for candidate in base_valid {
        if candidate.form() == accepted_form {
            samples.push(candidate.clone());
        } else {
            match accepted_form {
                ClockRequestForm::WallClockSample | ClockRequestForm::MonotonicSample => {}
                ClockRequestForm::FreshnessWindowCheck(_) => {
                    if let Ok(ClockRequestView::FreshnessWindowCheck {
                        anchor_millis,
                        require_nonzero_unix_anchor,
                    }) = candidate.decode_receipt(candidate.form())
                    {
                        samples.push(encode_probe_request(
                            accepted_form,
                            ClockRequestView::FreshnessWindowCheck {
                                anchor_millis,
                                require_nonzero_unix_anchor,
                            },
                        )?);
                    }
                }
                ClockRequestForm::RetryBackoffWait(bounds) => {
                    if let Ok(ClockRequestView::RetryBackoffWait {
                        attempt_index,
                        jitter_millis,
                        ..
                    }) = candidate.decode_receipt(candidate.form())
                    {
                        let projected_attempt = attempt_index
                            .checked_rem(bounds.max_attempts())
                            .unwrap_or(0_u32);
                        let jitter_span = bounds.max_ceiling_millis().saturating_add(1_u64);
                        let projected_jitter =
                            jitter_millis.checked_rem(jitter_span).unwrap_or(0_u64);
                        let computed_wait_millis = bounds
                            .compute_backoff_delay(RetryBackoffDelayParams {
                                attempt_index: projected_attempt,
                                jitter_millis: projected_jitter,
                            })
                            .map_err(|source| ClockPortContractViolation::ClockDeclaration {
                                source,
                            })?;
                        samples.push(encode_probe_request(
                            accepted_form,
                            ClockRequestView::RetryBackoffWait {
                                attempt_index: projected_attempt,
                                jitter_millis: projected_jitter,
                                computed_wait_millis,
                            },
                        )?);
                    }
                }
            }
        }
    }

    let form_idx_u64 = u64::try_from(form_index).unwrap_or(u64::MAX);
    for sample_idx in 0_usize..sample_count.get() {
        let sample_idx_u64 = u64::try_from(sample_idx).unwrap_or(u64::MAX);
        let mixed = mix_seed(seed, form_idx_u64, sample_idx_u64);
        let view = match accepted_form {
            ClockRequestForm::WallClockSample => ClockRequestView::WallClockSample,
            ClockRequestForm::MonotonicSample => ClockRequestView::MonotonicSample,
            ClockRequestForm::FreshnessWindowCheck(_) => {
                let require_nonzero_unix_anchor = (mixed & 1_u64) == 0_u64;
                let bounded = mixed
                    .checked_rem(MAX_REPRESENTABLE_CLOCK_MILLIS)
                    .unwrap_or(MIN_WALL_CLOCK_UNIX_MILLIS);
                let anchor_millis = if require_nonzero_unix_anchor {
                    Ord::max(bounded, MIN_WALL_CLOCK_UNIX_MILLIS)
                } else {
                    bounded
                };
                ClockRequestView::FreshnessWindowCheck {
                    anchor_millis,
                    require_nonzero_unix_anchor,
                }
            }
            ClockRequestForm::RetryBackoffWait(bounds) => {
                let max_attempts_u64 = u64::from(bounds.max_attempts());
                let raw_attempt = mixed.checked_rem(max_attempts_u64).unwrap_or(0_u64);
                let attempt_index = u32::try_from(raw_attempt).unwrap_or(0_u32);
                let jitter_divisor = bounds.max_ceiling_millis().saturating_add(1_u64);
                let jitter_millis = (mixed >> 8_u32)
                    .checked_rem(jitter_divisor)
                    .unwrap_or(0_u64);
                let computed_wait_millis = bounds
                    .compute_backoff_delay(RetryBackoffDelayParams {
                        attempt_index,
                        jitter_millis,
                    })
                    .map_err(|source| ClockPortContractViolation::ClockDeclaration { source })?;
                ClockRequestView::RetryBackoffWait {
                    attempt_index,
                    jitter_millis,
                    computed_wait_millis,
                }
            }
        };
        samples.push(encode_probe_request(accepted_form, view)?);
    }
    Ok(samples)
}

pub(super) fn collect_undeclared_forms(declaration: &ClockDeclaration) -> Vec<ClockRequestForm> {
    let mut out = Vec::new();
    for basic in [
        ClockRequestForm::WallClockSample,
        ClockRequestForm::MonotonicSample,
    ] {
        if !declaration.accepts_request_form(basic) {
            out.push(basic);
        }
    }
    for window_millis in 1_u64..=20_u64 {
        if let Ok(bounds) = FreshnessWindowBounds::try_new(FreshnessWindowBoundsParams {
            declared_window_millis: window_millis,
            stricter_local_cap_millis: None,
        }) {
            let candidate = ClockRequestForm::FreshnessWindowCheck(bounds);
            if !declaration.accepts_request_form(candidate) {
                out.push(candidate);
                break;
            }
        }
    }
    for ceiling_millis in 1_u64..=20_u64 {
        if let Ok(bounds) = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
            base_delay_millis: MIN_RETRY_DELAY_MILLIS,
            max_ceiling_millis: ceiling_millis,
            max_attempts: 1_u32,
        }) {
            let candidate = ClockRequestForm::RetryBackoffWait(bounds);
            if !declaration.accepts_request_form(candidate) {
                out.push(candidate);
                break;
            }
        }
    }
    out
}

pub(super) fn synthesize_malformed_requests(
    accepted_form: ClockRequestForm,
    base_malformed: &[ClockRequestProduct],
) -> Vec<ClockRequestProduct> {
    let op_tag = accepted_form.operation_kind().tag();
    let mismatched_op_tag = match accepted_form.operation_kind() {
        ClockOperationKind::WallClockSample => ClockOperationKind::MonotonicSample.tag(),
        ClockOperationKind::MonotonicSample
        | ClockOperationKind::FreshnessWindowCheck
        | ClockOperationKind::RetryBackoffWait => ClockOperationKind::WallClockSample.tag(),
    };
    let v1 = ClockEncodingVersion::V1.tag();
    let cr0 = CLOCK_REQUEST_DOMAIN_MAGIC[0];
    let cr1 = CLOCK_REQUEST_DOMAIN_MAGIC[1];
    let ct0 = CLOCK_TIMESTAMP_DOMAIN_MAGIC[0];
    let ct1 = CLOCK_TIMESTAMP_DOMAIN_MAGIC[1];
    let mut out = Vec::new();
    for frame in [
        Vec::new(),
        vec![cr0, cr1, v1],
        vec![0_u8; MAX_CLOCK_PRODUCT_ENCODING_BYTE_LENGTH.saturating_add(1_usize)],
        vec![ct0, ct1, v1, op_tag],
        vec![cr0, cr1, 0_u8, op_tag],
        vec![cr0, cr1, 2_u8, op_tag],
        vec![cr0, cr1, v1, 0_u8],
        vec![cr0, cr1, v1, mismatched_op_tag],
    ] {
        out.push(wrap_raw_clock_request_encoding_for_test(
            accepted_form,
            frame,
        ));
    }
    for candidate in base_malformed {
        if candidate.form() == accepted_form {
            out.push(candidate.clone());
        }
    }
    out
}
