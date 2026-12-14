//! Additive-versioned [`ClockRequestProduct`] encoder, accessors, and receipt-decoder conformance check for [`super`].

use super::interface::{
    CLOCK_PRODUCT_HEADER_BYTE_LENGTH, CLOCK_REQUEST_DOMAIN_MAGIC, ClockEncodingVersion,
    ClockOperationKind, ClockRequestForm, ClockRequestProduct, ClockRequestView,
    EncodeClockRequestParams, FreshnessWindowBounds, FreshnessWindowBoundsParams,
    MAX_CLOCK_PRODUCT_ENCODING_BYTE_LENGTH, MAX_REPRESENTABLE_CLOCK_MILLIS,
    MIN_WALL_CLOCK_UNIX_MILLIS, RetryBackoffBounds, RetryBackoffBoundsParams,
    RetryBackoffDelayParams,
};
use super::interface_error::{
    ClockDeclarationError, ClockRequestProductReturn, ClockRequestViewReturn,
};

const REQUEST_SAMPLE_V1_FRAME_LENGTH: usize = 4;
const REQUEST_FRESHNESS_V1_FRAME_LENGTH: usize = 30;
const REQUEST_RETRY_V1_FRAME_LENGTH: usize = 44;

const fn request_view_operation_kind(view: ClockRequestView) -> ClockOperationKind {
    match view {
        ClockRequestView::WallClockSample => ClockOperationKind::WallClockSample,
        ClockRequestView::MonotonicSample => ClockOperationKind::MonotonicSample,
        ClockRequestView::FreshnessWindowCheck { .. } => ClockOperationKind::FreshnessWindowCheck,
        ClockRequestView::RetryBackoffWait { .. } => ClockOperationKind::RetryBackoffWait,
    }
}

const fn expected_request_v1_byte_length(form: ClockRequestForm) -> usize {
    match form {
        ClockRequestForm::WallClockSample | ClockRequestForm::MonotonicSample => {
            REQUEST_SAMPLE_V1_FRAME_LENGTH
        }
        ClockRequestForm::FreshnessWindowCheck(_) => REQUEST_FRESHNESS_V1_FRAME_LENGTH,
        ClockRequestForm::RetryBackoffWait(_) => REQUEST_RETRY_V1_FRAME_LENGTH,
    }
}

pub(super) fn read_le_u64(
    payload: &[u8],
    start: usize,
    end: usize,
) -> Result<u64, ClockDeclarationError> {
    let subslice = payload
        .get(start..end)
        .ok_or(ClockDeclarationError::EncodedFormBoundsMismatch)?;
    let bytes = <[u8; 8]>::try_from(subslice)
        .map_err(|_| ClockDeclarationError::EncodedFormBoundsMismatch)?;
    Ok(u64::from_le_bytes(bytes))
}

pub(super) fn read_le_u32(
    payload: &[u8],
    start: usize,
    end: usize,
) -> Result<u32, ClockDeclarationError> {
    let subslice = payload
        .get(start..end)
        .ok_or(ClockDeclarationError::EncodedFormBoundsMismatch)?;
    let bytes = <[u8; 4]>::try_from(subslice)
        .map_err(|_| ClockDeclarationError::EncodedFormBoundsMismatch)?;
    Ok(u32::from_le_bytes(bytes))
}

pub(super) fn read_bool_flag(payload: &[u8], index: usize) -> Result<bool, ClockDeclarationError> {
    let byte = payload
        .get(index)
        .copied()
        .ok_or(ClockDeclarationError::EncodedFormBoundsMismatch)?;
    match byte {
        0_u8 => Ok(false),
        1_u8 => Ok(true),
        2_u8..=u8::MAX => Err(ClockDeclarationError::InvalidBooleanFlagByte { byte }),
    }
}

pub(super) fn write_freshness_bounds_v1(encoding: &mut Vec<u8>, bounds: FreshnessWindowBounds) {
    encoding.extend_from_slice(&bounds.declared_window_millis().to_le_bytes());
    match bounds.stricter_local_cap_millis() {
        Some(cap) => {
            encoding.push(1_u8);
            encoding.extend_from_slice(&cap.to_le_bytes());
        }
        None => {
            encoding.push(0_u8);
            encoding.extend_from_slice(&0_u64.to_le_bytes());
        }
    }
}

pub(super) fn decode_and_verify_freshness_bounds_v1(
    payload: &[u8],
    expected_bounds: FreshnessWindowBounds,
) -> Result<(), ClockDeclarationError> {
    let declared_window_millis = read_le_u64(payload, 0, 8)?;
    let has_local_cap = read_bool_flag(payload, 8)?;
    let local_cap_raw = read_le_u64(payload, 9, 17)?;
    if !has_local_cap && local_cap_raw != 0_u64 {
        return Err(ClockDeclarationError::NonCanonicalDisabledCapField {
            non_zero_value: local_cap_raw,
        });
    }
    let stricter_local_cap_millis = if has_local_cap {
        Some(local_cap_raw)
    } else {
        None
    };
    let decoded_bounds = FreshnessWindowBounds::try_new(FreshnessWindowBoundsParams {
        declared_window_millis,
        stricter_local_cap_millis,
    })
    .map_err(|_| ClockDeclarationError::EncodedFormBoundsMismatch)?;
    if decoded_bounds != expected_bounds {
        return Err(ClockDeclarationError::EncodedFormBoundsMismatch);
    }
    Ok(())
}

pub(super) fn write_retry_bounds_v1(encoding: &mut Vec<u8>, bounds: RetryBackoffBounds) {
    encoding.extend_from_slice(&bounds.base_delay_millis().to_le_bytes());
    encoding.extend_from_slice(&bounds.max_ceiling_millis().to_le_bytes());
    encoding.extend_from_slice(&bounds.max_attempts().to_le_bytes());
}

pub(super) fn decode_and_verify_retry_bounds_v1(
    payload: &[u8],
    expected_bounds: RetryBackoffBounds,
) -> Result<(), ClockDeclarationError> {
    let base_delay_millis = read_le_u64(payload, 0, 8)?;
    let max_ceiling_millis = read_le_u64(payload, 8, 16)?;
    let max_attempts = read_le_u32(payload, 16, 20)?;
    let decoded_bounds = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
        base_delay_millis,
        max_ceiling_millis,
        max_attempts,
    })
    .map_err(|_| ClockDeclarationError::EncodedFormBoundsMismatch)?;
    if decoded_bounds != expected_bounds {
        return Err(ClockDeclarationError::EncodedFormBoundsMismatch);
    }
    Ok(())
}

impl ClockRequestProduct {
    /// Validates `params.view` against `params.form` and serializes a canonical `ClockEncodingVersion::V1` request product.
    pub fn encode(params: EncodeClockRequestParams) -> ClockRequestProductReturn {
        let form_operation = params.form.operation_kind();
        let view_operation = request_view_operation_kind(params.view);
        match (params.form, params.view) {
            (ClockRequestForm::WallClockSample, ClockRequestView::WallClockSample) => {
                let mut encoding = Vec::with_capacity(REQUEST_SAMPLE_V1_FRAME_LENGTH);
                encoding.extend_from_slice(&CLOCK_REQUEST_DOMAIN_MAGIC);
                encoding.push(ClockEncodingVersion::V1.tag());
                encoding.push(ClockOperationKind::WallClockSample.tag());
                Ok(Self {
                    form: params.form,
                    encoding,
                })
            }
            (ClockRequestForm::MonotonicSample, ClockRequestView::MonotonicSample) => {
                let mut encoding = Vec::with_capacity(REQUEST_SAMPLE_V1_FRAME_LENGTH);
                encoding.extend_from_slice(&CLOCK_REQUEST_DOMAIN_MAGIC);
                encoding.push(ClockEncodingVersion::V1.tag());
                encoding.push(ClockOperationKind::MonotonicSample.tag());
                Ok(Self {
                    form: params.form,
                    encoding,
                })
            }
            (
                ClockRequestForm::FreshnessWindowCheck(bounds),
                ClockRequestView::FreshnessWindowCheck {
                    anchor_millis,
                    require_nonzero_unix_anchor,
                },
            ) => {
                if require_nonzero_unix_anchor && anchor_millis < MIN_WALL_CLOCK_UNIX_MILLIS {
                    return Err(ClockDeclarationError::ZeroWallClockTimestamp);
                }
                if anchor_millis > MAX_REPRESENTABLE_CLOCK_MILLIS {
                    return Err(ClockDeclarationError::TimestampExceedsMaximum {
                        actual_millis: anchor_millis,
                        max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
                    });
                }
                let mut encoding = Vec::with_capacity(REQUEST_FRESHNESS_V1_FRAME_LENGTH);
                encoding.extend_from_slice(&CLOCK_REQUEST_DOMAIN_MAGIC);
                encoding.push(ClockEncodingVersion::V1.tag());
                encoding.push(ClockOperationKind::FreshnessWindowCheck.tag());
                write_freshness_bounds_v1(&mut encoding, bounds);
                encoding.extend_from_slice(&anchor_millis.to_le_bytes());
                encoding.push(u8::from(require_nonzero_unix_anchor));
                Ok(Self {
                    form: params.form,
                    encoding,
                })
            }
            (
                ClockRequestForm::RetryBackoffWait(bounds),
                ClockRequestView::RetryBackoffWait {
                    attempt_index,
                    jitter_millis,
                    computed_wait_millis,
                },
            ) => {
                let expected_wait_millis =
                    bounds.compute_backoff_delay(RetryBackoffDelayParams {
                        attempt_index,
                        jitter_millis,
                    })?;
                if computed_wait_millis != expected_wait_millis {
                    return Err(ClockDeclarationError::ComputedBackoffMismatch {
                        expected_wait_millis,
                        actual_wait_millis: computed_wait_millis,
                    });
                }
                let mut encoding = Vec::with_capacity(REQUEST_RETRY_V1_FRAME_LENGTH);
                encoding.extend_from_slice(&CLOCK_REQUEST_DOMAIN_MAGIC);
                encoding.push(ClockEncodingVersion::V1.tag());
                encoding.push(ClockOperationKind::RetryBackoffWait.tag());
                write_retry_bounds_v1(&mut encoding, bounds);
                encoding.extend_from_slice(&attempt_index.to_le_bytes());
                encoding.extend_from_slice(&jitter_millis.to_le_bytes());
                encoding.extend_from_slice(&computed_wait_millis.to_le_bytes());
                Ok(Self {
                    form: params.form,
                    encoding,
                })
            }
            (
                ClockRequestForm::WallClockSample,
                ClockRequestView::MonotonicSample
                | ClockRequestView::FreshnessWindowCheck { .. }
                | ClockRequestView::RetryBackoffWait { .. },
            )
            | (
                ClockRequestForm::MonotonicSample,
                ClockRequestView::WallClockSample
                | ClockRequestView::FreshnessWindowCheck { .. }
                | ClockRequestView::RetryBackoffWait { .. },
            )
            | (
                ClockRequestForm::FreshnessWindowCheck(_),
                ClockRequestView::WallClockSample
                | ClockRequestView::MonotonicSample
                | ClockRequestView::RetryBackoffWait { .. },
            )
            | (
                ClockRequestForm::RetryBackoffWait(_),
                ClockRequestView::WallClockSample
                | ClockRequestView::MonotonicSample
                | ClockRequestView::FreshnessWindowCheck { .. },
            ) => Err(ClockDeclarationError::FormViewOperationMismatch {
                form_operation,
                view_operation,
            }),
        }
    }

    /// Returns the private [`ClockRequestForm`] descriptor of this product wrapper.
    #[must_use]
    pub const fn form(&self) -> ClockRequestForm {
        self.form
    }

    /// Returns the byte length of the private canonical encoding without exposing mutable byte access.
    #[must_use]
    pub fn encoded_byte_length(&self) -> usize {
        self.encoding.len()
    }

    /// Decodes and validates this request product against `accepted_form` as the `clock_request` conformance check.
    pub fn decode_receipt(&self, accepted_form: ClockRequestForm) -> ClockRequestViewReturn {
        if self.form != accepted_form {
            return Err(ClockDeclarationError::RequestFormDescriptorMismatch {
                expected: accepted_form,
                actual: self.form,
            });
        }
        if self.encoding.len() > MAX_CLOCK_PRODUCT_ENCODING_BYTE_LENGTH {
            return Err(ClockDeclarationError::EncodingExceedsMaxByteLength {
                actual_byte_length: self.encoding.len(),
                max_byte_length: MAX_CLOCK_PRODUCT_ENCODING_BYTE_LENGTH,
            });
        }
        if self.encoding.len() < CLOCK_PRODUCT_HEADER_BYTE_LENGTH {
            return Err(ClockDeclarationError::TruncatedProductHeader {
                actual_byte_length: self.encoding.len(),
            });
        }
        let [m0, m1, version_byte, op_byte, payload @ ..] = self.encoding.as_slice() else {
            return Err(ClockDeclarationError::TruncatedProductHeader {
                actual_byte_length: self.encoding.len(),
            });
        };
        let actual_magic = [*m0, *m1];
        if actual_magic != CLOCK_REQUEST_DOMAIN_MAGIC {
            return Err(ClockDeclarationError::InvalidDomainMagic { actual_magic });
        }
        let version = ClockEncodingVersion::from_tag(*version_byte)?;
        match version {
            ClockEncodingVersion::V1 => {
                let decoded_op = ClockOperationKind::from_tag(*op_byte)?;
                if decoded_op != accepted_form.operation_kind() {
                    return Err(ClockDeclarationError::EncodedFormBoundsMismatch);
                }
                let expected_byte_length = expected_request_v1_byte_length(accepted_form);
                if self.encoding.len() != expected_byte_length {
                    return Err(ClockDeclarationError::InvalidFrameByteLength {
                        expected_byte_length,
                        actual_byte_length: self.encoding.len(),
                    });
                }
                match accepted_form {
                    ClockRequestForm::WallClockSample => Ok(ClockRequestView::WallClockSample),
                    ClockRequestForm::MonotonicSample => Ok(ClockRequestView::MonotonicSample),
                    ClockRequestForm::FreshnessWindowCheck(expected_bounds) => {
                        decode_and_verify_freshness_bounds_v1(payload, expected_bounds)?;
                        let require_nonzero_unix_anchor = read_bool_flag(payload, 25)?;
                        let anchor_millis = read_le_u64(payload, 17, 25)?;
                        if require_nonzero_unix_anchor && anchor_millis < MIN_WALL_CLOCK_UNIX_MILLIS
                        {
                            return Err(ClockDeclarationError::ZeroWallClockTimestamp);
                        }
                        if anchor_millis > MAX_REPRESENTABLE_CLOCK_MILLIS {
                            return Err(ClockDeclarationError::TimestampExceedsMaximum {
                                actual_millis: anchor_millis,
                                max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
                            });
                        }
                        Ok(ClockRequestView::FreshnessWindowCheck {
                            anchor_millis,
                            require_nonzero_unix_anchor,
                        })
                    }
                    ClockRequestForm::RetryBackoffWait(expected_bounds) => {
                        decode_and_verify_retry_bounds_v1(payload, expected_bounds)?;
                        let attempt_index = read_le_u32(payload, 20, 24)?;
                        let jitter_millis = read_le_u64(payload, 24, 32)?;
                        let computed_wait_millis = read_le_u64(payload, 32, 40)?;
                        let expected_wait_millis =
                            expected_bounds.compute_backoff_delay(RetryBackoffDelayParams {
                                attempt_index,
                                jitter_millis,
                            })?;
                        if computed_wait_millis != expected_wait_millis {
                            return Err(ClockDeclarationError::ComputedBackoffMismatch {
                                expected_wait_millis,
                                actual_wait_millis: computed_wait_millis,
                            });
                        }
                        Ok(ClockRequestView::RetryBackoffWait {
                            attempt_index,
                            jitter_millis,
                            computed_wait_millis,
                        })
                    }
                }
            }
        }
    }
}
