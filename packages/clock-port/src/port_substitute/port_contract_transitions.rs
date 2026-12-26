//! Monotonic non-regression, `XA-06` freshness transition, `XA-10` retry-wait, and outer-edge fault-port probes for [`super::run_clock_port_contract`].

use crate::declaration::{
    ClockRequestForm, ClockRequestView, ClockStagePlanParams, ClockTimestampView,
    EvaluateFreshnessParams, FreshnessWindowBounds, MAX_REPRESENTABLE_CLOCK_MILLIS,
    MIN_WALL_CLOCK_UNIX_MILLIS, RetryBackoffBounds, RetryBackoffDelayParams,
};
use crate::error::ClockDisposition;
use crate::port::{ClockInvocationEnvelope, ClockPortParams, ClockPortPayload, IClockPort};

use super::interface::{
    ClockPortContractViolation, ContractMillisReturn, ContractStepReturn,
    ContractTimestampViewReturn,
};
use super::port_contract_probes::PortContractContext;
use super::port_contract_synthesis::{
    default_valid_request, encode_probe_request, narrowest_scope_for_form,
};

struct FreshnessDomainSpec {
    sampled_millis: u64,
    require_nonzero_unix_anchor: bool,
    anchor_floor: u64,
}

struct RetryProbeSpec {
    attempt_index: u32,
    jitter_millis: u64,
}

impl PortContractContext<'_> {
    async fn sample_monotonic_via_call(&mut self) -> ContractMillisReturn {
        let request = encode_probe_request(
            ClockRequestForm::MonotonicSample,
            ClockRequestView::MonotonicSample,
        )?;
        let decoded = self
            .call_and_decode(ClockRequestForm::MonotonicSample, request)
            .await?;
        match decoded {
            ClockTimestampView::Monotonic { monotonic_millis } => Ok(monotonic_millis),
            ClockTimestampView::WallClock { .. }
            | ClockTimestampView::FreshnessEvaluated { .. }
            | ClockTimestampView::RetryWindowCompleted { .. } => {
                Err(ClockPortContractViolation::ReceiptRefusalViolated {
                    attempted_form: ClockRequestForm::MonotonicSample,
                })
            }
        }
    }

    async fn verify_single_freshness_probe(
        &mut self,
        bounds: FreshnessWindowBounds,
        requested_anchor: u64,
        require_nonzero_unix_anchor: bool,
        skip_when_at_max_reading: bool,
    ) -> ContractTimestampViewReturn {
        let form = ClockRequestForm::FreshnessWindowCheck(bounds);
        let request = encode_probe_request(
            form,
            ClockRequestView::FreshnessWindowCheck {
                anchor_millis: requested_anchor,
                require_nonzero_unix_anchor,
            },
        )?;
        let decoded = self.call_and_decode(form, request).await?;
        let ClockTimestampView::FreshnessEvaluated {
            anchor_millis: echoed_anchor,
            evaluated_unix_millis,
            evaluated_monotonic_millis,
            require_nonzero_unix_anchor: echoed_flag,
            evaluation,
        } = decoded
        else {
            return Err(ClockPortContractViolation::ReceiptRefusalViolated {
                attempted_form: form,
            });
        };
        let decoded_reading = if require_nonzero_unix_anchor {
            evaluated_unix_millis
        } else {
            evaluated_monotonic_millis
        };
        if skip_when_at_max_reading && decoded_reading >= MAX_REPRESENTABLE_CLOCK_MILLIS {
            return Ok(decoded);
        }
        let expected = bounds
            .evaluate_freshness(EvaluateFreshnessParams {
                anchor_millis: requested_anchor,
                evaluated_millis: decoded_reading,
                require_nonzero_unix_anchor,
            })
            .map_err(|source| ClockPortContractViolation::ClockDeclaration { source })?;
        if echoed_anchor != requested_anchor
            || echoed_flag != require_nonzero_unix_anchor
            || evaluation.verdict != expected.verdict
        {
            return Err(ClockPortContractViolation::FreshnessTransitionViolated {
                bounds,
                expected_verdict: expected.verdict,
                observed_verdict: evaluation.verdict,
            });
        }
        self.state_transition_check_count =
            self.state_transition_check_count.saturating_add(1_usize);
        Ok(decoded)
    }

    async fn verify_freshness_transitions_for_bounds(
        &mut self,
        bounds: FreshnessWindowBounds,
    ) -> ContractStepReturn {
        let baseline_view = self
            .verify_single_freshness_probe(bounds, MIN_WALL_CLOCK_UNIX_MILLIS, true, false)
            .await?;
        let ClockTimestampView::FreshnessEvaluated {
            evaluated_unix_millis: sampled_unix_millis,
            evaluated_monotonic_millis: sampled_monotonic_millis,
            ..
        } = baseline_view
        else {
            return Err(ClockPortContractViolation::ReceiptRefusalViolated {
                attempted_form: ClockRequestForm::FreshnessWindowCheck(bounds),
            });
        };
        let domains = [
            FreshnessDomainSpec {
                sampled_millis: sampled_unix_millis,
                require_nonzero_unix_anchor: true,
                anchor_floor: MIN_WALL_CLOCK_UNIX_MILLIS,
            },
            FreshnessDomainSpec {
                sampled_millis: sampled_monotonic_millis,
                require_nonzero_unix_anchor: false,
                anchor_floor: 0_u64,
            },
        ];
        for domain in domains {
            let _ = self
                .verify_single_freshness_probe(
                    bounds,
                    domain.sampled_millis,
                    domain.require_nonzero_unix_anchor,
                    false,
                )
                .await?;
            if let Some(stale_anchor) = domain
                .sampled_millis
                .checked_sub(bounds.effective_window_millis())
                .and_then(|v| v.checked_sub(1_u64))
                && stale_anchor >= domain.anchor_floor
            {
                let _ = self
                    .verify_single_freshness_probe(
                        bounds,
                        stale_anchor,
                        domain.require_nonzero_unix_anchor,
                        false,
                    )
                    .await?;
            }
            if domain.sampled_millis < MAX_REPRESENTABLE_CLOCK_MILLIS {
                let _ = self
                    .verify_single_freshness_probe(
                        bounds,
                        MAX_REPRESENTABLE_CLOCK_MILLIS,
                        domain.require_nonzero_unix_anchor,
                        true,
                    )
                    .await?;
            }
        }
        Ok(())
    }

    async fn verify_retry_transitions_for_bounds(
        &mut self,
        bounds: RetryBackoffBounds,
        supports_monotonic_sample: bool,
    ) -> ContractStepReturn {
        let form = ClockRequestForm::RetryBackoffWait(bounds);
        let mut probes = vec![RetryProbeSpec {
            attempt_index: 0_u32,
            jitter_millis: 0_u64,
        }];
        if bounds.max_attempts() >= 2_u32
            || bounds.max_ceiling_millis() > bounds.base_delay_millis()
        {
            probes.push(RetryProbeSpec {
                attempt_index: if bounds.max_attempts() >= 2_u32 {
                    1_u32
                } else {
                    0_u32
                },
                jitter_millis: if bounds.max_ceiling_millis() > bounds.base_delay_millis() {
                    1_u64
                } else {
                    0_u64
                },
            });
        }
        for probe in probes {
            let expected_wait_millis = bounds
                .compute_backoff_delay(RetryBackoffDelayParams {
                    attempt_index: probe.attempt_index,
                    jitter_millis: probe.jitter_millis,
                })
                .map_err(|source| ClockPortContractViolation::ClockDeclaration { source })?;
            let pre_wait_millis = if supports_monotonic_sample {
                Some(self.sample_monotonic_via_call().await?)
            } else {
                None
            };
            let request = encode_probe_request(
                form,
                ClockRequestView::RetryBackoffWait {
                    attempt_index: probe.attempt_index,
                    jitter_millis: probe.jitter_millis,
                    computed_wait_millis: expected_wait_millis,
                },
            )?;
            let decoded = self.call_and_decode(form, request).await?;
            let ClockTimestampView::RetryWindowCompleted {
                started_monotonic_millis,
                completed_monotonic_millis,
                waited_millis,
            } = decoded
            else {
                return Err(ClockPortContractViolation::ReceiptRefusalViolated {
                    attempted_form: form,
                });
            };
            if waited_millis != expected_wait_millis {
                return Err(ClockPortContractViolation::RetryWaitAccountingViolated {
                    bounds,
                    expected_wait_millis,
                    observed_wait_millis: waited_millis,
                });
            }
            if let Some(before_millis) = pre_wait_millis {
                if started_monotonic_millis < before_millis {
                    return Err(ClockPortContractViolation::MonotonicRegressionObserved {
                        previous_millis: before_millis,
                        observed_millis: started_monotonic_millis,
                    });
                }
                let post_wait_millis = self.sample_monotonic_via_call().await?;
                if post_wait_millis < completed_monotonic_millis {
                    return Err(ClockPortContractViolation::MonotonicRegressionObserved {
                        previous_millis: completed_monotonic_millis,
                        observed_millis: post_wait_millis,
                    });
                }
            }
            self.state_transition_check_count =
                self.state_transition_check_count.saturating_add(1_usize);
        }
        Ok(())
    }

    pub(super) async fn verify_state_transitions(&mut self) -> ContractStepReturn {
        let supports_monotonic = self
            .wired_member
            .declaration
            .accepts_request_form(ClockRequestForm::MonotonicSample);
        if supports_monotonic {
            let first = self.sample_monotonic_via_call().await?;
            let second = self.sample_monotonic_via_call().await?;
            if second < first {
                return Err(ClockPortContractViolation::MonotonicRegressionObserved {
                    previous_millis: first,
                    observed_millis: second,
                });
            }
            self.state_transition_check_count =
                self.state_transition_check_count.saturating_add(1_usize);
        }
        let declared_forms: Vec<ClockRequestForm> = self
            .wired_member
            .declaration
            .accepted_request_forms()
            .iter()
            .copied()
            .collect();
        for accepted_form in declared_forms {
            match accepted_form {
                ClockRequestForm::WallClockSample | ClockRequestForm::MonotonicSample => {}
                ClockRequestForm::FreshnessWindowCheck(bounds) => {
                    self.verify_freshness_transitions_for_bounds(bounds).await?;
                }
                ClockRequestForm::RetryBackoffWait(bounds) => {
                    self.verify_retry_transitions_for_bounds(bounds, supports_monotonic)
                        .await?;
                }
            }
        }
        Ok(())
    }

    pub(super) async fn verify_outer_edge_fault_port(
        &mut self,
        fault_port: &dyn IClockPort,
    ) -> ContractStepReturn {
        let declared_forms: Vec<ClockRequestForm> = self
            .wired_member
            .declaration
            .accepted_request_forms()
            .iter()
            .copied()
            .collect();
        for accepted_form in declared_forms {
            let valid_request = default_valid_request(accepted_form)?;
            let plan_params = ClockStagePlanParams {
                required_authority_scope: narrowest_scope_for_form(accepted_form),
                requested_form: accepted_form,
            };
            let key = self.next_key()?;
            let port_params = ClockPortParams { plan_params };
            let port_payload = ClockPortPayload {
                idempotency_key: key,
                envelope: ClockInvocationEnvelope::Fresh(valid_request),
            };
            let outcome = if accepted_form.is_read() {
                fault_port.read(port_params, port_payload)
            } else {
                fault_port.wait_retry(port_params, port_payload).await
            };
            match outcome {
                Ok(_) => {
                    return Err(ClockPortContractViolation::OuterEdgeFaultMisclassified {
                        form: accepted_form,
                        observed_disposition: None,
                    });
                }
                Err(error)
                    if error.disposition() != ClockDisposition::PreEffectFailure
                        || error.refusal_detail().is_some()
                        || error.member_source().is_none() =>
                {
                    return Err(ClockPortContractViolation::OuterEdgeFaultMisclassified {
                        form: accepted_form,
                        observed_disposition: Some(error.disposition()),
                    });
                }
                Err(_) => {
                    self.fault_probe_check_count =
                        self.fault_probe_check_count.saturating_add(1_usize);
                }
            }
        }
        Ok(())
    }
}
