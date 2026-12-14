//! Additive-versioned [`ClockTimestampProduct`] encoder, accessors, and receipt-decoder conformance check for [`super`].

use super::interface::{
    CLOCK_PRODUCT_HEADER_BYTE_LENGTH, CLOCK_TIMESTAMP_DOMAIN_MAGIC, ClockEncodingVersion,
    ClockFreshnessVerdict, ClockOperationKind, ClockTimestampForm, ClockTimestampProduct,
    ClockTimestampView, EncodeClockTimestampParams, EvaluateFreshnessParams, FreshnessEvaluation,
    MAX_CLOCK_PRODUCT_ENCODING_BYTE_LENGTH, MAX_REPRESENTABLE_CLOCK_MILLIS, MIN_RETRY_DELAY_MILLIS,
    MIN_WALL_CLOCK_UNIX_MILLIS,
};
use super::interface_error::{
    ClockDeclarationError, ClockTimestampProductReturn, ClockTimestampViewReturn,
};
use super::request_product::{
    decode_and_verify_freshness_bounds_v1, decode_and_verify_retry_bounds_v1, read_bool_flag,
    read_le_u64, write_freshness_bounds_v1, write_retry_bounds_v1,
};

const TIMESTAMP_SAMPLE_V1_FRAME_LENGTH: usize = 12;
const TIMESTAMP_FRESHNESS_V1_FRAME_LENGTH: usize = 55;
const TIMESTAMP_RETRY_V1_FRAME_LENGTH: usize = 48;

const fn timestamp_view_operation_kind(view: ClockTimestampView) -> ClockOperationKind {
    match view {
        ClockTimestampView::WallClock { .. } => ClockOperationKind::WallClockSample,
        ClockTimestampView::Monotonic { .. } => ClockOperationKind::MonotonicSample,
        ClockTimestampView::FreshnessEvaluated { .. } => ClockOperationKind::FreshnessWindowCheck,
        ClockTimestampView::RetryWindowCompleted { .. } => ClockOperationKind::RetryBackoffWait,
    }
}

const fn expected_timestamp_v1_byte_length(form: ClockTimestampForm) -> usize {
    match form {
        ClockTimestampForm::WallClock | ClockTimestampForm::Monotonic => {
            TIMESTAMP_SAMPLE_V1_FRAME_LENGTH
        }
        ClockTimestampForm::FreshnessEvaluated(_) => TIMESTAMP_FRESHNESS_V1_FRAME_LENGTH,
        ClockTimestampForm::RetryWindowCompleted(_) => TIMESTAMP_RETRY_V1_FRAME_LENGTH,
    }
}

fn validate_retry_window_completion(
    max_ceiling_millis: u64,
    started_monotonic_millis: u64,
    completed_monotonic_millis: u64,
    waited_millis: u64,
) -> Result<(), ClockDeclarationError> {
    if started_monotonic_millis > MAX_REPRESENTABLE_CLOCK_MILLIS {
        return Err(ClockDeclarationError::TimestampExceedsMaximum {
            actual_millis: started_monotonic_millis,
            max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
        });
    }
    if completed_monotonic_millis > MAX_REPRESENTABLE_CLOCK_MILLIS {
        return Err(ClockDeclarationError::TimestampExceedsMaximum {
            actual_millis: completed_monotonic_millis,
            max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
        });
    }
    if waited_millis < MIN_RETRY_DELAY_MILLIS || waited_millis > max_ceiling_millis {
        return Err(ClockDeclarationError::RetryWaitOutOfBounds {
            actual_wait_millis: waited_millis,
            max_ceiling_millis,
        });
    }
    let Some(min_expected_millis) = started_monotonic_millis.checked_add(waited_millis) else {
        return Err(ClockDeclarationError::TimestampArithmeticOverflow);
    };
    if min_expected_millis > MAX_REPRESENTABLE_CLOCK_MILLIS {
        return Err(ClockDeclarationError::TimestampArithmeticOverflow);
    }
    if completed_monotonic_millis < min_expected_millis {
        return Err(ClockDeclarationError::MonotonicCompletionRegression {
            min_expected_millis,
            actual_completed_millis: completed_monotonic_millis,
        });
    }
    Ok(())
}

impl ClockTimestampProduct {
    /// Validates `params.view` against `params.form` and serializes a canonical `ClockEncodingVersion::V1` timestamp product.
    pub fn encode(params: EncodeClockTimestampParams) -> ClockTimestampProductReturn {
        let form_operation = params.form.operation_kind();
        let view_operation = timestamp_view_operation_kind(params.view);
        match (params.form, params.view) {
            (ClockTimestampForm::WallClock, ClockTimestampView::WallClock { unix_millis }) => {
                if unix_millis < MIN_WALL_CLOCK_UNIX_MILLIS {
                    return Err(ClockDeclarationError::ZeroWallClockTimestamp);
                }
                if unix_millis > MAX_REPRESENTABLE_CLOCK_MILLIS {
                    return Err(ClockDeclarationError::TimestampExceedsMaximum {
                        actual_millis: unix_millis,
                        max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
                    });
                }
                let mut encoding = Vec::with_capacity(TIMESTAMP_SAMPLE_V1_FRAME_LENGTH);
                encoding.extend_from_slice(&CLOCK_TIMESTAMP_DOMAIN_MAGIC);
                encoding.push(ClockEncodingVersion::V1.tag());
                encoding.push(ClockOperationKind::WallClockSample.tag());
                encoding.extend_from_slice(&unix_millis.to_le_bytes());
                Ok(Self {
                    form: params.form,
                    encoding,
                })
            }
            (ClockTimestampForm::Monotonic, ClockTimestampView::Monotonic { monotonic_millis }) => {
                if monotonic_millis > MAX_REPRESENTABLE_CLOCK_MILLIS {
                    return Err(ClockDeclarationError::TimestampExceedsMaximum {
                        actual_millis: monotonic_millis,
                        max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
                    });
                }
                let mut encoding = Vec::with_capacity(TIMESTAMP_SAMPLE_V1_FRAME_LENGTH);
                encoding.extend_from_slice(&CLOCK_TIMESTAMP_DOMAIN_MAGIC);
                encoding.push(ClockEncodingVersion::V1.tag());
                encoding.push(ClockOperationKind::MonotonicSample.tag());
                encoding.extend_from_slice(&monotonic_millis.to_le_bytes());
                Ok(Self {
                    form: params.form,
                    encoding,
                })
            }
            (
                ClockTimestampForm::FreshnessEvaluated(bounds),
                ClockTimestampView::FreshnessEvaluated {
                    anchor_millis,
                    evaluated_unix_millis,
                    evaluated_monotonic_millis,
                    require_nonzero_unix_anchor,
                    evaluation,
                },
            ) => {
                if evaluated_unix_millis < MIN_WALL_CLOCK_UNIX_MILLIS {
                    return Err(ClockDeclarationError::ZeroWallClockTimestamp);
                }
                if evaluated_unix_millis > MAX_REPRESENTABLE_CLOCK_MILLIS {
                    return Err(ClockDeclarationError::TimestampExceedsMaximum {
                        actual_millis: evaluated_unix_millis,
                        max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
                    });
                }
                if evaluated_monotonic_millis > MAX_REPRESENTABLE_CLOCK_MILLIS {
                    return Err(ClockDeclarationError::TimestampExceedsMaximum {
                        actual_millis: evaluated_monotonic_millis,
                        max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
                    });
                }
                let evaluated_millis = if require_nonzero_unix_anchor {
                    evaluated_unix_millis
                } else {
                    evaluated_monotonic_millis
                };
                let expected_evaluation = bounds.evaluate_freshness(EvaluateFreshnessParams {
                    anchor_millis,
                    evaluated_millis,
                    require_nonzero_unix_anchor,
                })?;
                if evaluation != expected_evaluation {
                    return Err(ClockDeclarationError::FreshnessEvaluationMismatch {
                        expected: expected_evaluation,
                        actual: evaluation,
                    });
                }
                let mut encoding = Vec::with_capacity(TIMESTAMP_FRESHNESS_V1_FRAME_LENGTH);
                encoding.extend_from_slice(&CLOCK_TIMESTAMP_DOMAIN_MAGIC);
                encoding.push(ClockEncodingVersion::V1.tag());
                encoding.push(ClockOperationKind::FreshnessWindowCheck.tag());
                write_freshness_bounds_v1(&mut encoding, bounds);
                encoding.extend_from_slice(&anchor_millis.to_le_bytes());
                encoding.extend_from_slice(&evaluated_unix_millis.to_le_bytes());
                encoding.extend_from_slice(&evaluated_monotonic_millis.to_le_bytes());
                encoding.push(u8::from(require_nonzero_unix_anchor));
                encoding.push(evaluation.verdict.tag());
                encoding.extend_from_slice(&evaluation.delta_millis.to_le_bytes());
                Ok(Self {
                    form: params.form,
                    encoding,
                })
            }
            (
                ClockTimestampForm::RetryWindowCompleted(bounds),
                ClockTimestampView::RetryWindowCompleted {
                    started_monotonic_millis,
                    completed_monotonic_millis,
                    waited_millis,
                },
            ) => {
                validate_retry_window_completion(
                    bounds.max_ceiling_millis(),
                    started_monotonic_millis,
                    completed_monotonic_millis,
                    waited_millis,
                )?;
                let mut encoding = Vec::with_capacity(TIMESTAMP_RETRY_V1_FRAME_LENGTH);
                encoding.extend_from_slice(&CLOCK_TIMESTAMP_DOMAIN_MAGIC);
                encoding.push(ClockEncodingVersion::V1.tag());
                encoding.push(ClockOperationKind::RetryBackoffWait.tag());
                write_retry_bounds_v1(&mut encoding, bounds);
                encoding.extend_from_slice(&started_monotonic_millis.to_le_bytes());
                encoding.extend_from_slice(&completed_monotonic_millis.to_le_bytes());
                encoding.extend_from_slice(&waited_millis.to_le_bytes());
                Ok(Self {
                    form: params.form,
                    encoding,
                })
            }
            (
                ClockTimestampForm::WallClock,
                ClockTimestampView::Monotonic { .. }
                | ClockTimestampView::FreshnessEvaluated { .. }
                | ClockTimestampView::RetryWindowCompleted { .. },
            )
            | (
                ClockTimestampForm::Monotonic,
                ClockTimestampView::WallClock { .. }
                | ClockTimestampView::FreshnessEvaluated { .. }
                | ClockTimestampView::RetryWindowCompleted { .. },
            )
            | (
                ClockTimestampForm::FreshnessEvaluated(_),
                ClockTimestampView::WallClock { .. }
                | ClockTimestampView::Monotonic { .. }
                | ClockTimestampView::RetryWindowCompleted { .. },
            )
            | (
                ClockTimestampForm::RetryWindowCompleted(_),
                ClockTimestampView::WallClock { .. }
                | ClockTimestampView::Monotonic { .. }
                | ClockTimestampView::FreshnessEvaluated { .. },
            ) => Err(ClockDeclarationError::FormViewOperationMismatch {
                form_operation,
                view_operation,
            }),
        }
    }

    /// Returns the private [`ClockTimestampForm`] descriptor of this product wrapper.
    #[must_use]
    pub const fn form(&self) -> ClockTimestampForm {
        self.form
    }

    /// Returns the byte length of the private canonical encoding without exposing mutable byte access.
    #[must_use]
    pub fn encoded_byte_length(&self) -> usize {
        self.encoding.len()
    }

    /// Decodes and validates this timestamp product against `accepted_form` as the `clock_timestamp` conformance check.
    pub fn decode_receipt(&self, accepted_form: ClockTimestampForm) -> ClockTimestampViewReturn {
        if self.form != accepted_form {
            return Err(ClockDeclarationError::TimestampFormDescriptorMismatch {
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
        if actual_magic != CLOCK_TIMESTAMP_DOMAIN_MAGIC {
            return Err(ClockDeclarationError::InvalidDomainMagic { actual_magic });
        }
        let version = ClockEncodingVersion::from_tag(*version_byte)?;
        match version {
            ClockEncodingVersion::V1 => {
                let decoded_op = ClockOperationKind::from_tag(*op_byte)?;
                if decoded_op != accepted_form.operation_kind() {
                    return Err(ClockDeclarationError::EncodedFormBoundsMismatch);
                }
                let expected_byte_length = expected_timestamp_v1_byte_length(accepted_form);
                if self.encoding.len() != expected_byte_length {
                    return Err(ClockDeclarationError::InvalidFrameByteLength {
                        expected_byte_length,
                        actual_byte_length: self.encoding.len(),
                    });
                }
                match accepted_form {
                    ClockTimestampForm::WallClock => {
                        let unix_millis = read_le_u64(payload, 0, 8)?;
                        if unix_millis < MIN_WALL_CLOCK_UNIX_MILLIS {
                            return Err(ClockDeclarationError::ZeroWallClockTimestamp);
                        }
                        if unix_millis > MAX_REPRESENTABLE_CLOCK_MILLIS {
                            return Err(ClockDeclarationError::TimestampExceedsMaximum {
                                actual_millis: unix_millis,
                                max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
                            });
                        }
                        Ok(ClockTimestampView::WallClock { unix_millis })
                    }
                    ClockTimestampForm::Monotonic => {
                        let monotonic_millis = read_le_u64(payload, 0, 8)?;
                        if monotonic_millis > MAX_REPRESENTABLE_CLOCK_MILLIS {
                            return Err(ClockDeclarationError::TimestampExceedsMaximum {
                                actual_millis: monotonic_millis,
                                max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
                            });
                        }
                        Ok(ClockTimestampView::Monotonic { monotonic_millis })
                    }
                    ClockTimestampForm::FreshnessEvaluated(expected_bounds) => {
                        decode_and_verify_freshness_bounds_v1(payload, expected_bounds)?;
                        let require_nonzero_unix_anchor = read_bool_flag(payload, 41)?;
                        let verdict_tag = payload
                            .get(42)
                            .copied()
                            .ok_or(ClockDeclarationError::EncodedFormBoundsMismatch)?;
                        let verdict = ClockFreshnessVerdict::from_tag(verdict_tag)?;
                        let anchor_millis = read_le_u64(payload, 17, 25)?;
                        let evaluated_unix_millis = read_le_u64(payload, 25, 33)?;
                        let evaluated_monotonic_millis = read_le_u64(payload, 33, 41)?;
                        let delta_millis = read_le_u64(payload, 43, 51)?;

                        if evaluated_unix_millis < MIN_WALL_CLOCK_UNIX_MILLIS {
                            return Err(ClockDeclarationError::ZeroWallClockTimestamp);
                        }
                        if evaluated_unix_millis > MAX_REPRESENTABLE_CLOCK_MILLIS {
                            return Err(ClockDeclarationError::TimestampExceedsMaximum {
                                actual_millis: evaluated_unix_millis,
                                max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
                            });
                        }
                        if evaluated_monotonic_millis > MAX_REPRESENTABLE_CLOCK_MILLIS {
                            return Err(ClockDeclarationError::TimestampExceedsMaximum {
                                actual_millis: evaluated_monotonic_millis,
                                max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
                            });
                        }
                        let evaluated_millis = if require_nonzero_unix_anchor {
                            evaluated_unix_millis
                        } else {
                            evaluated_monotonic_millis
                        };
                        let expected_evaluation =
                            expected_bounds.evaluate_freshness(EvaluateFreshnessParams {
                                anchor_millis,
                                evaluated_millis,
                                require_nonzero_unix_anchor,
                            })?;
                        let actual_evaluation = FreshnessEvaluation {
                            verdict,
                            delta_millis,
                        };
                        if actual_evaluation != expected_evaluation {
                            return Err(ClockDeclarationError::FreshnessEvaluationMismatch {
                                expected: expected_evaluation,
                                actual: actual_evaluation,
                            });
                        }
                        Ok(ClockTimestampView::FreshnessEvaluated {
                            anchor_millis,
                            evaluated_unix_millis,
                            evaluated_monotonic_millis,
                            require_nonzero_unix_anchor,
                            evaluation: actual_evaluation,
                        })
                    }
                    ClockTimestampForm::RetryWindowCompleted(expected_bounds) => {
                        decode_and_verify_retry_bounds_v1(payload, expected_bounds)?;
                        let started_monotonic_millis = read_le_u64(payload, 20, 28)?;
                        let completed_monotonic_millis = read_le_u64(payload, 28, 36)?;
                        let waited_millis = read_le_u64(payload, 36, 44)?;
                        validate_retry_window_completion(
                            expected_bounds.max_ceiling_millis(),
                            started_monotonic_millis,
                            completed_monotonic_millis,
                            waited_millis,
                        )?;
                        Ok(ClockTimestampView::RetryWindowCompleted {
                            started_monotonic_millis,
                            completed_monotonic_millis,
                            waited_millis,
                        })
                    }
                }
            }
        }
    }
}
