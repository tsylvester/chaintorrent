//! Candidate refusal synthesis, raw boundary frame construction, and dual `read_clock`/`wait_clock_retry` and `IClockPort::read`/`IClockPort::wait_retry` verification helpers for [`super::consumer_contract`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;

use crate::declaration::{
    CLOCK_REQUEST_DOMAIN_MAGIC, ClockEncodingVersion, ClockIdentifier, ClockOperationKind,
    ClockRequestForm, ClockRequestProduct, ClockRequestView, ClockStagePlanParams,
    ClockTimestampForm, EncodeClockRequestParams, FreshnessWindowBounds,
    FreshnessWindowBoundsParams, MAX_REPRESENTABLE_CLOCK_MILLIS, MAX_RETRY_ATTEMPTS,
    MAX_RETRY_CEILING_MILLIS, MIN_FRESHNESS_WINDOW_MILLIS, MIN_RETRY_DELAY_MILLIS,
    MIN_WALL_CLOCK_UNIX_MILLIS, RetryBackoffBounds, RetryBackoffBoundsParams,
    RetryBackoffDelayParams, wrap_raw_clock_request_encoding_for_test,
};
use crate::error::{ClockDisposition, ClockError, ClockProductSlot, ClockRefusalDetail};
use crate::port::{ClockInvocationEnvelope, ClockPortParams, ClockPortPayload};

use super::interface::{
    CallClockDeps, CallClockParams, CallClockPayload, ClockContractViolation, WiredClockMember,
};
use super::producer_contract::{derive_contract_sample_key, narrowest_authority_scope_for_form};
use super::{read_clock, wait_clock_retry};

pub(super) fn is_request_input_receipt_refusal(error: &ClockError) -> bool {
    error.disposition() == ClockDisposition::ValueRefusal
        && error.refusal_detail()
            == Some(&ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot: ClockProductSlot::RequestInput,
            })
        && error.member_source().is_none()
}

pub(super) fn increment_counter(counter: &mut usize) -> Result<(), ClockContractViolation> {
    *counter = counter
        .checked_add(1_usize)
        .ok_or(ClockContractViolation::SampleCounterOverflow)?;
    Ok(())
}

pub(super) fn build_raw_freshness_request(
    bounds: FreshnessWindowBounds,
    has_cap_flag: u8,
    raw_cap_millis: u64,
    anchor_millis: u64,
    nonzero_flag: u8,
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(30_usize);
    frame.extend_from_slice(&CLOCK_REQUEST_DOMAIN_MAGIC);
    frame.push(ClockEncodingVersion::V1.tag());
    frame.push(ClockOperationKind::FreshnessWindowCheck.tag());
    frame.extend_from_slice(&bounds.declared_window_millis().to_le_bytes());
    frame.push(has_cap_flag);
    frame.extend_from_slice(&raw_cap_millis.to_le_bytes());
    frame.extend_from_slice(&anchor_millis.to_le_bytes());
    frame.push(nonzero_flag);
    frame
}

pub(super) fn build_raw_retry_request(
    bounds: RetryBackoffBounds,
    attempt_index: u32,
    jitter_millis: u64,
    computed_wait_millis: u64,
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(44_usize);
    frame.extend_from_slice(&CLOCK_REQUEST_DOMAIN_MAGIC);
    frame.push(ClockEncodingVersion::V1.tag());
    frame.push(ClockOperationKind::RetryBackoffWait.tag());
    frame.extend_from_slice(&bounds.base_delay_millis().to_le_bytes());
    frame.extend_from_slice(&bounds.max_ceiling_millis().to_le_bytes());
    frame.extend_from_slice(&bounds.max_attempts().to_le_bytes());
    frame.extend_from_slice(&attempt_index.to_le_bytes());
    frame.extend_from_slice(&jitter_millis.to_le_bytes());
    frame.extend_from_slice(&computed_wait_millis.to_le_bytes());
    frame
}

pub(super) struct ConsumerVerificationContext<'a> {
    pub(super) call_deps: &'a CallClockDeps,
    pub(super) wired_member: &'a WiredClockMember,
    pub(super) identifier: ClockIdentifier,
    pub(super) base_key: StageIdempotencyKey,
    pub(super) key_step: usize,
    pub(super) accepted_sample_count: usize,
    pub(super) refused_descriptor_count: usize,
    pub(super) boundary_case_count: usize,
    pub(super) malformed_refusal_count: usize,
}

impl ConsumerVerificationContext<'_> {
    pub(super) fn next_key(&mut self) -> Result<StageIdempotencyKey, ClockContractViolation> {
        derive_contract_sample_key(&self.base_key, "clock-consumer", &mut self.key_step)
    }

    pub(super) async fn verify_receipt_refusal_on_both(
        &mut self,
        plan_params: ClockStagePlanParams,
        envelope: ClockInvocationEnvelope,
    ) -> Result<bool, ClockContractViolation> {
        let call_key = self.next_key()?;
        let call_params = CallClockParams {
            identifier: self.identifier,
            plan_params,
        };
        let call_payload = CallClockPayload {
            idempotency_key: call_key,
            envelope: envelope.clone(),
        };
        let direct_key = self.next_key()?;
        let port_params = ClockPortParams { plan_params };
        let port_payload = ClockPortPayload {
            idempotency_key: direct_key,
            envelope,
        };
        let (call_res, direct_res) = if plan_params.requested_form.is_read() {
            (
                read_clock(self.call_deps, call_params, call_payload),
                self.wired_member.port.read(port_params, port_payload),
            )
        } else {
            (
                wait_clock_retry(self.call_deps, call_params, call_payload).await,
                self.wired_member
                    .port
                    .wait_retry(port_params, port_payload)
                    .await,
            )
        };
        Ok(
            matches!(call_res, Err(ref err) if is_request_input_receipt_refusal(err))
                && matches!(direct_res, Err(ref err) if is_request_input_receipt_refusal(err)),
        )
    }

    pub(super) async fn verify_cross_method_refusal_on_both(
        &mut self,
        plan_params: ClockStagePlanParams,
        envelope: ClockInvocationEnvelope,
    ) -> Result<bool, ClockContractViolation> {
        let call_key = self.next_key()?;
        let call_params = CallClockParams {
            identifier: self.identifier,
            plan_params,
        };
        let call_payload = CallClockPayload {
            idempotency_key: call_key,
            envelope: envelope.clone(),
        };
        let direct_key = self.next_key()?;
        let port_params = ClockPortParams { plan_params };
        let port_payload = ClockPortPayload {
            idempotency_key: direct_key,
            envelope,
        };
        let (call_res, direct_res) = if plan_params.requested_form.is_read() {
            (
                wait_clock_retry(self.call_deps, call_params, call_payload).await,
                self.wired_member
                    .port
                    .wait_retry(port_params, port_payload)
                    .await,
            )
        } else {
            (
                read_clock(self.call_deps, call_params, call_payload),
                self.wired_member.port.read(port_params, port_payload),
            )
        };
        Ok(
            matches!(call_res, Err(ref err) if is_request_input_receipt_refusal(err))
                && matches!(direct_res, Err(ref err) if is_request_input_receipt_refusal(err)),
        )
    }

    pub(super) async fn verify_malformed_refusal_on_both(
        &mut self,
        accepted_form: ClockRequestForm,
        plan_params: ClockStagePlanParams,
        corrupt_product: ClockRequestProduct,
    ) -> Result<(), ClockContractViolation> {
        let call_key = self.next_key()?;
        let call_params = CallClockParams {
            identifier: self.identifier,
            plan_params,
        };
        let call_payload = CallClockPayload {
            idempotency_key: call_key,
            envelope: ClockInvocationEnvelope::Fresh(corrupt_product.clone()),
        };
        let direct_key = self.next_key()?;
        let port_params = ClockPortParams { plan_params };
        let port_payload = ClockPortPayload {
            idempotency_key: direct_key,
            envelope: ClockInvocationEnvelope::Fresh(corrupt_product),
        };
        let (call_outcome, direct_outcome) = if plan_params.requested_form.is_read() {
            (
                read_clock(self.call_deps, call_params, call_payload),
                self.wired_member.port.read(port_params, port_payload),
            )
        } else {
            (
                wait_clock_retry(self.call_deps, call_params, call_payload).await,
                self.wired_member
                    .port
                    .wait_retry(port_params, port_payload)
                    .await,
            )
        };
        for outcome in [call_outcome, direct_outcome] {
            match outcome {
                Ok(_) => {
                    return Err(ClockContractViolation::MalformedPayloadMisclassified {
                        accepted_form,
                        actual_outcome_disposition: None,
                    });
                }
                Err(err)
                    if err.disposition() != ClockDisposition::ValueRefusal
                        || err.member_source().is_none() =>
                {
                    return Err(ClockContractViolation::MalformedPayloadMisclassified {
                        accepted_form,
                        actual_outcome_disposition: Some(err.disposition()),
                    });
                }
                Err(_) => {}
            }
        }
        increment_counter(&mut self.malformed_refusal_count)
    }

    pub(super) async fn verify_valid_invocation(
        &mut self,
        plan_params: ClockStagePlanParams,
        expected_output_form: ClockTimestampForm,
        request_product: ClockRequestProduct,
    ) -> Result<(), ClockContractViolation> {
        let call_key = self.next_key()?;
        let call_params = CallClockParams {
            identifier: self.identifier,
            plan_params,
        };
        let call_payload = CallClockPayload {
            idempotency_key: call_key,
            envelope: ClockInvocationEnvelope::Fresh(request_product.clone()),
        };
        let direct_key = self.next_key()?;
        let port_params = ClockPortParams { plan_params };
        let port_payload = ClockPortPayload {
            idempotency_key: direct_key,
            envelope: ClockInvocationEnvelope::Fresh(request_product),
        };
        let (call_res, direct_res) = if plan_params.requested_form.is_read() {
            (
                read_clock(self.call_deps, call_params, call_payload),
                self.wired_member.port.read(port_params, port_payload),
            )
        } else {
            (
                wait_clock_retry(self.call_deps, call_params, call_payload).await,
                self.wired_member
                    .port
                    .wait_retry(port_params, port_payload)
                    .await,
            )
        };
        let call_output =
            call_res.map_err(|error| ClockContractViolation::ProducerInvocationErrored {
                form: plan_params.requested_form,
                error,
            })?;
        let direct_output =
            direct_res.map_err(|error| ClockContractViolation::ProducerInvocationErrored {
                form: plan_params.requested_form,
                error,
            })?;
        for output in [call_output, direct_output] {
            output
                .decode_receipt(expected_output_form)
                .map_err(
                    |decode_error| ClockContractViolation::EmittedReceiptDecodeFailed {
                        expected_form: expected_output_form,
                        decode_error,
                    },
                )?;
        }
        Ok(())
    }

    async fn verify_boundary_accepted(
        &mut self,
        accepted_form: ClockRequestForm,
        expected_byte_length: usize,
        view: ClockRequestView,
    ) -> Result<(), ClockContractViolation> {
        let product = ClockRequestProduct::encode(EncodeClockRequestParams {
            form: accepted_form,
            view,
        })
        .map_err(|_| ClockContractViolation::BoundaryExtremeViolated {
            checked_form: accepted_form,
        })?;
        if product.encoded_byte_length() != expected_byte_length {
            return Err(ClockContractViolation::BoundaryExtremeViolated {
                checked_form: accepted_form,
            });
        }
        let plan_params = ClockStagePlanParams {
            required_authority_scope: narrowest_authority_scope_for_form(accepted_form),
            requested_form: accepted_form,
        };
        self.verify_valid_invocation(plan_params, accepted_form.expected_output_form(), product)
            .await
            .map_err(|violation| match violation {
                ClockContractViolation::ProducerInvocationErrored { .. } => {
                    ClockContractViolation::BoundaryExtremeViolated {
                        checked_form: accepted_form,
                    }
                }
                ClockContractViolation::UnwiredTargetIdentifier { .. }
                | ClockContractViolation::AcceptanceRejectedDeclaredForm { .. }
                | ClockContractViolation::EmittedReceiptDecodeFailed { .. }
                | ClockContractViolation::UnacceptedDescriptorPermitted { .. }
                | ClockContractViolation::AuthorityWideningAllowed { .. }
                | ClockContractViolation::ResumeEnvelopeNotRejected
                | ClockContractViolation::BoundaryExtremeViolated { .. }
                | ClockContractViolation::MalformedPayloadMisclassified { .. }
                | ClockContractViolation::IdempotencyPrimitives { .. }
                | ClockContractViolation::SampleCounterOverflow => violation,
            })?;
        increment_counter(&mut self.boundary_case_count)
    }

    async fn verify_boundary_raw_refused(
        &mut self,
        accepted_form: ClockRequestForm,
        raw_bytes: Vec<u8>,
    ) -> Result<(), ClockContractViolation> {
        let plan_params = ClockStagePlanParams {
            required_authority_scope: narrowest_authority_scope_for_form(accepted_form),
            requested_form: accepted_form,
        };
        let wrapped = wrap_raw_clock_request_encoding_for_test(accepted_form, raw_bytes);
        self.verify_malformed_refusal_on_both(accepted_form, plan_params, wrapped)
            .await
            .map_err(|violation| match violation {
                ClockContractViolation::MalformedPayloadMisclassified { .. } => {
                    ClockContractViolation::BoundaryExtremeViolated {
                        checked_form: accepted_form,
                    }
                }
                ClockContractViolation::UnwiredTargetIdentifier { .. }
                | ClockContractViolation::AcceptanceRejectedDeclaredForm { .. }
                | ClockContractViolation::ProducerInvocationErrored { .. }
                | ClockContractViolation::EmittedReceiptDecodeFailed { .. }
                | ClockContractViolation::UnacceptedDescriptorPermitted { .. }
                | ClockContractViolation::AuthorityWideningAllowed { .. }
                | ClockContractViolation::ResumeEnvelopeNotRejected
                | ClockContractViolation::BoundaryExtremeViolated { .. }
                | ClockContractViolation::IdempotencyPrimitives { .. }
                | ClockContractViolation::SampleCounterOverflow => violation,
            })?;
        self.malformed_refusal_count = self.malformed_refusal_count.saturating_sub(1_usize);
        increment_counter(&mut self.boundary_case_count)
    }

    pub(super) async fn verify_bounds_for_accepted_form(
        &mut self,
        accepted_form: ClockRequestForm,
    ) -> Result<(), ClockContractViolation> {
        match accepted_form {
            ClockRequestForm::WallClockSample | ClockRequestForm::MonotonicSample => {
                let view = match accepted_form {
                    ClockRequestForm::WallClockSample => ClockRequestView::WallClockSample,
                    ClockRequestForm::MonotonicSample => ClockRequestView::MonotonicSample,
                    ClockRequestForm::FreshnessWindowCheck(_)
                    | ClockRequestForm::RetryBackoffWait(_) => ClockRequestView::WallClockSample,
                };
                self.verify_boundary_accepted(accepted_form, 4_usize, view)
                    .await?;
                self.verify_boundary_raw_refused(
                    accepted_form,
                    vec![
                        CLOCK_REQUEST_DOMAIN_MAGIC[0],
                        CLOCK_REQUEST_DOMAIN_MAGIC[1],
                        ClockEncodingVersion::V1.tag(),
                    ],
                )
                .await?;
                self.verify_boundary_raw_refused(
                    accepted_form,
                    vec![
                        CLOCK_REQUEST_DOMAIN_MAGIC[0],
                        CLOCK_REQUEST_DOMAIN_MAGIC[1],
                        ClockEncodingVersion::V1.tag(),
                        accepted_form.operation_kind().tag(),
                        0_u8,
                    ],
                )
                .await?;
            }
            ClockRequestForm::FreshnessWindowCheck(bounds) => {
                let over_max = MAX_REPRESENTABLE_CLOCK_MILLIS.saturating_add(1_u64);
                let freshness_descriptor_cases = [
                    (
                        MIN_FRESHNESS_WINDOW_MILLIS,
                        Some(MIN_FRESHNESS_WINDOW_MILLIS),
                        true,
                    ),
                    (
                        MAX_REPRESENTABLE_CLOCK_MILLIS,
                        Some(MAX_REPRESENTABLE_CLOCK_MILLIS),
                        true,
                    ),
                    (0_u64, None, false),
                    (over_max, None, false),
                    (bounds.declared_window_millis(), Some(0_u64), false),
                ];
                for (declared_window_millis, stricter_local_cap_millis, expected_ok) in
                    freshness_descriptor_cases
                {
                    if FreshnessWindowBounds::try_new(FreshnessWindowBoundsParams {
                        declared_window_millis,
                        stricter_local_cap_millis,
                    })
                    .is_ok()
                        != expected_ok
                    {
                        return Err(ClockContractViolation::BoundaryExtremeViolated {
                            checked_form: accepted_form,
                        });
                    }
                }
                if bounds.declared_window_millis() < u64::MAX
                    && FreshnessWindowBounds::try_new(FreshnessWindowBoundsParams {
                        declared_window_millis: bounds.declared_window_millis(),
                        stricter_local_cap_millis: Some(
                            bounds.declared_window_millis().saturating_add(1_u64),
                        ),
                    })
                    .is_ok()
                {
                    return Err(ClockContractViolation::BoundaryExtremeViolated {
                        checked_form: accepted_form,
                    });
                }
                increment_counter(&mut self.boundary_case_count)?;
                for (anchor_millis, require_nonzero_unix_anchor) in [
                    (MIN_WALL_CLOCK_UNIX_MILLIS, true),
                    (0_u64, false),
                    (MAX_REPRESENTABLE_CLOCK_MILLIS, true),
                ] {
                    self.verify_boundary_accepted(
                        accepted_form,
                        30_usize,
                        ClockRequestView::FreshnessWindowCheck {
                            anchor_millis,
                            require_nonzero_unix_anchor,
                        },
                    )
                    .await?;
                }
                if ClockRequestProduct::encode(EncodeClockRequestParams {
                    form: accepted_form,
                    view: ClockRequestView::FreshnessWindowCheck {
                        anchor_millis: 0_u64,
                        require_nonzero_unix_anchor: true,
                    },
                })
                .is_ok()
                    || ClockRequestProduct::encode(EncodeClockRequestParams {
                        form: accepted_form,
                        view: ClockRequestView::FreshnessWindowCheck {
                            anchor_millis: over_max,
                            require_nonzero_unix_anchor: false,
                        },
                    })
                    .is_ok()
                {
                    return Err(ClockContractViolation::BoundaryExtremeViolated {
                        checked_form: accepted_form,
                    });
                }
                let cap_flag = u8::from(bounds.stricter_local_cap_millis().is_some());
                let cap_val = bounds.stricter_local_cap_millis().unwrap_or(0_u64);
                let mut truncated =
                    build_raw_freshness_request(bounds, cap_flag, cap_val, 1_u64, 1_u8);
                truncated.pop();
                let mut oversized =
                    build_raw_freshness_request(bounds, cap_flag, cap_val, 1_u64, 1_u8);
                oversized.push(0_u8);
                for raw in [
                    build_raw_freshness_request(bounds, cap_flag, cap_val, 0_u64, 1_u8),
                    build_raw_freshness_request(bounds, cap_flag, cap_val, over_max, 0_u8),
                    truncated,
                    oversized,
                ] {
                    self.verify_boundary_raw_refused(accepted_form, raw).await?;
                }
            }
            ClockRequestForm::RetryBackoffWait(bounds) => {
                let retry_descriptor_cases = [
                    (MIN_RETRY_DELAY_MILLIS, MIN_RETRY_DELAY_MILLIS, 1_u32, true),
                    (
                        MAX_RETRY_CEILING_MILLIS,
                        MAX_RETRY_CEILING_MILLIS,
                        MAX_RETRY_ATTEMPTS,
                        true,
                    ),
                    (0_u64, MIN_RETRY_DELAY_MILLIS, 1_u32, false),
                    (
                        MIN_RETRY_DELAY_MILLIS,
                        MAX_RETRY_CEILING_MILLIS.saturating_add(1_u64),
                        1_u32,
                        false,
                    ),
                    (2_u64, 1_u64, 1_u32, false),
                    (MIN_RETRY_DELAY_MILLIS, MIN_RETRY_DELAY_MILLIS, 0_u32, false),
                    (
                        MIN_RETRY_DELAY_MILLIS,
                        MIN_RETRY_DELAY_MILLIS,
                        MAX_RETRY_ATTEMPTS.saturating_add(1_u32),
                        false,
                    ),
                ];
                for (base_delay_millis, max_ceiling_millis, max_attempts, expected_ok) in
                    retry_descriptor_cases
                {
                    if RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
                        base_delay_millis,
                        max_ceiling_millis,
                        max_attempts,
                    })
                    .is_ok()
                        != expected_ok
                    {
                        return Err(ClockContractViolation::BoundaryExtremeViolated {
                            checked_form: accepted_form,
                        });
                    }
                }
                increment_counter(&mut self.boundary_case_count)?;
                let max_attempt_index = bounds.max_attempts().saturating_sub(1_u32);
                let max_wait = bounds
                    .compute_backoff_delay(RetryBackoffDelayParams {
                        attempt_index: max_attempt_index,
                        jitter_millis: bounds.max_ceiling_millis(),
                    })
                    .map_err(|_| ClockContractViolation::BoundaryExtremeViolated {
                        checked_form: accepted_form,
                    })?;
                for (attempt_index, jitter_millis, computed_wait_millis) in [
                    (0_u32, 0_u64, bounds.base_delay_millis()),
                    (max_attempt_index, bounds.max_ceiling_millis(), max_wait),
                ] {
                    self.verify_boundary_accepted(
                        accepted_form,
                        44_usize,
                        ClockRequestView::RetryBackoffWait {
                            attempt_index,
                            jitter_millis,
                            computed_wait_millis,
                        },
                    )
                    .await?;
                }
                let over_jitter = bounds.max_ceiling_millis().saturating_add(1_u64);
                if ClockRequestProduct::encode(EncodeClockRequestParams {
                    form: accepted_form,
                    view: ClockRequestView::RetryBackoffWait {
                        attempt_index: bounds.max_attempts(),
                        jitter_millis: 0_u64,
                        computed_wait_millis: bounds.base_delay_millis(),
                    },
                })
                .is_ok()
                    || ClockRequestProduct::encode(EncodeClockRequestParams {
                        form: accepted_form,
                        view: ClockRequestView::RetryBackoffWait {
                            attempt_index: 0_u32,
                            jitter_millis: over_jitter,
                            computed_wait_millis: bounds.max_ceiling_millis(),
                        },
                    })
                    .is_ok()
                {
                    return Err(ClockContractViolation::BoundaryExtremeViolated {
                        checked_form: accepted_form,
                    });
                }
                let mut truncated =
                    build_raw_retry_request(bounds, 0_u32, 0_u64, bounds.base_delay_millis());
                truncated.pop();
                let mut oversized =
                    build_raw_retry_request(bounds, 0_u32, 0_u64, bounds.base_delay_millis());
                oversized.push(0_u8);
                for raw in [
                    build_raw_retry_request(
                        bounds,
                        bounds.max_attempts(),
                        0_u64,
                        bounds.base_delay_millis(),
                    ),
                    build_raw_retry_request(
                        bounds,
                        0_u32,
                        over_jitter,
                        bounds.max_ceiling_millis(),
                    ),
                    truncated,
                    oversized,
                ] {
                    self.verify_boundary_raw_refused(accepted_form, raw).await?;
                }
            }
        }
        Ok(())
    }
}
