//! `test-support` `ClockContractViolation` trait implementations, deterministic sample synthesis, and four-slot [`run_clock_producer_contract`] runner for [`super`].

use std::error::Error;
use std::fmt;
use std::num::NonZeroUsize;

use boundary_wrappers::idempotency_primitives::{
    ChildIdempotencyKeyParams, IdempotencyScopeKind, StageIdempotencyKey,
};

use crate::acceptance::{
    AcceptClockFormsDeps, AcceptClockFormsParams, AcceptClockFormsPayload, accept_clock_forms,
};
use crate::declaration::{
    ClockAuthorityScope, ClockRequestForm, ClockRequestProduct, ClockRequestView,
    ClockStagePlanParams, EncodeClockRequestParams, MAX_REPRESENTABLE_CLOCK_MILLIS,
    MIN_WALL_CLOCK_UNIX_MILLIS, RetryBackoffDelayParams, generate_valid_clock_request_products,
};
use crate::port::ClockInvocationEnvelope;

use super::interface::{
    CallClockParams, CallClockPayload, ClockContractViolation, ClockProducerContractDeps,
    ClockProducerContractFuture, ClockProducerContractParams, ClockProducerContractPayload,
    ClockProducerContractReport,
};
use super::{
    format_request_form_descriptor, format_timestamp_form_descriptor, read_clock, wait_clock_retry,
};

impl fmt::Display for ClockContractViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnwiredTargetIdentifier { identifier } => write!(
                f,
                "clock contract violation: target member {} is not wired in CallClockDeps",
                identifier.name()
            ),
            Self::AcceptanceRejectedDeclaredForm { refusal } => write!(
                f,
                "clock contract violation: accept_clock_forms rejected declared form: {refusal}"
            ),
            Self::ProducerInvocationErrored { form, error } => write!(
                f,
                "clock contract violation: valid invocation for {} failed: {error}",
                format_request_form_descriptor(*form)
            ),
            Self::EmittedReceiptDecodeFailed {
                expected_form,
                decode_error,
            } => write!(
                f,
                "clock contract violation: emitted receipt failed decode_receipt for {}: {decode_error}",
                format_timestamp_form_descriptor(*expected_form)
            ),
            Self::UnacceptedDescriptorPermitted { attempted_form } => write!(
                f,
                "clock contract violation: unaccepted or diverging descriptor {} was not refused fail-closed",
                format_request_form_descriptor(*attempted_form)
            ),
            Self::AuthorityWideningAllowed { requested_scope } => write!(
                f,
                "clock contract violation: widened authority scope {} was not refused fail-closed",
                requested_scope.name()
            ),
            Self::ResumeEnvelopeNotRejected => write!(
                f,
                "clock contract violation: resume_by_key invocation envelope was not refused fail-closed on clock_request"
            ),
            Self::BoundaryExtremeViolated { checked_form } => write!(
                f,
                "clock contract violation: declared boundary check failed for {}",
                format_request_form_descriptor(*checked_form)
            ),
            Self::MalformedPayloadMisclassified {
                accepted_form,
                actual_outcome_disposition,
            } => match actual_outcome_disposition {
                Some(disposition) => write!(
                    f,
                    "clock contract violation: malformed payload under {} misclassified with disposition {}",
                    format_request_form_descriptor(*accepted_form),
                    disposition.name()
                ),
                None => write!(
                    f,
                    "clock contract violation: malformed payload under {} succeeded instead of refusing",
                    format_request_form_descriptor(*accepted_form)
                ),
            },
            Self::IdempotencyPrimitives { key_error } => write!(
                f,
                "clock contract violation: child idempotency key derivation failed: {key_error}"
            ),
            Self::SampleCounterOverflow => write!(
                f,
                "clock contract violation: verified sample counter overflowed usize::MAX"
            ),
        }
    }
}

impl Error for ClockContractViolation {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::AcceptanceRejectedDeclaredForm { refusal } => Some(refusal),
            Self::ProducerInvocationErrored { error, .. } => Some(error),
            Self::EmittedReceiptDecodeFailed { decode_error, .. } => Some(decode_error),
            Self::IdempotencyPrimitives { key_error } => Some(key_error),
            Self::UnwiredTargetIdentifier { .. }
            | Self::UnacceptedDescriptorPermitted { .. }
            | Self::AuthorityWideningAllowed { .. }
            | Self::ResumeEnvelopeNotRejected
            | Self::BoundaryExtremeViolated { .. }
            | Self::MalformedPayloadMisclassified { .. }
            | Self::SampleCounterOverflow => None,
        }
    }
}

pub(super) const fn narrowest_authority_scope_for_form(
    form: ClockRequestForm,
) -> ClockAuthorityScope {
    match form {
        ClockRequestForm::WallClockSample => ClockAuthorityScope::WallClockReadOnly,
        ClockRequestForm::MonotonicSample => ClockAuthorityScope::MonotonicReadOnly,
        ClockRequestForm::FreshnessWindowCheck(_) => ClockAuthorityScope::WallAndMonotonicReadOnly,
        ClockRequestForm::RetryBackoffWait(_) => ClockAuthorityScope::MonotonicReadAndWait,
    }
}

pub(super) fn derive_contract_sample_key(
    base_key: &StageIdempotencyKey,
    domain: &str,
    step_counter: &mut usize,
) -> Result<StageIdempotencyKey, ClockContractViolation> {
    let next_step = step_counter
        .checked_add(1_usize)
        .ok_or(ClockContractViolation::SampleCounterOverflow)?;
    *step_counter = next_step;
    let label = format!("{domain}-{next_step}");
    base_key
        .derive_child(ChildIdempotencyKeyParams {
            child_scope_kind: IdempotencyScopeKind::InnerFamilyCall,
            child_identity_label: label.as_bytes(),
            issued_at_unix_millis: base_key.issued_at_unix_millis(),
        })
        .map_err(|key_error| ClockContractViolation::IdempotencyPrimitives { key_error })
}

const fn mix_seed_u64(seed: u64, form_idx: u64, sample_idx: u64) -> u64 {
    let mut z = seed
        .wrapping_add(form_idx.wrapping_mul(0x9E37_79B9_7F4A_7C15_u64))
        .wrapping_add(sample_idx.wrapping_mul(0xBF58_476D_1CE4_E5B9_u64));
    z = (z ^ (z >> 30_u32)).wrapping_mul(0xBF58_476D_1CE4_E5B9_u64);
    z = (z ^ (z >> 27_u32)).wrapping_mul(0x94D0_49BB_1331_11EB_u64);
    z ^ (z >> 31_u32)
}

fn encode_checked_request(
    form: ClockRequestForm,
    view: ClockRequestView,
) -> Result<ClockRequestProduct, ClockContractViolation> {
    ClockRequestProduct::encode(EncodeClockRequestParams { form, view })
        .map_err(|_| ClockContractViolation::BoundaryExtremeViolated { checked_form: form })
}

pub(super) fn synthesize_valid_requests_for_form(
    accepted_form: ClockRequestForm,
    sample_count: NonZeroUsize,
    seed: u64,
    form_index: usize,
    base_valid_products: &[ClockRequestProduct],
    samples: &mut Vec<ClockRequestProduct>,
) -> Result<(), ClockContractViolation> {
    for candidate in base_valid_products {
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
                        samples.push(encode_checked_request(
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
                            .map_err(|_| ClockContractViolation::BoundaryExtremeViolated {
                                checked_form: accepted_form,
                            })?;
                        samples.push(encode_checked_request(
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

    match accepted_form {
        ClockRequestForm::WallClockSample => {
            samples.push(encode_checked_request(
                accepted_form,
                ClockRequestView::WallClockSample,
            )?);
        }
        ClockRequestForm::MonotonicSample => {
            samples.push(encode_checked_request(
                accepted_form,
                ClockRequestView::MonotonicSample,
            )?);
        }
        ClockRequestForm::FreshnessWindowCheck(_) => {
            for (anchor_millis, require_nonzero_unix_anchor) in [
                (0_u64, false),
                (MIN_WALL_CLOCK_UNIX_MILLIS, true),
                (MAX_REPRESENTABLE_CLOCK_MILLIS, true),
                (MAX_REPRESENTABLE_CLOCK_MILLIS, false),
            ] {
                samples.push(encode_checked_request(
                    accepted_form,
                    ClockRequestView::FreshnessWindowCheck {
                        anchor_millis,
                        require_nonzero_unix_anchor,
                    },
                )?);
            }
        }
        ClockRequestForm::RetryBackoffWait(bounds) => {
            let max_attempt_index = bounds.max_attempts().saturating_sub(1_u32);
            for (attempt_index, jitter_millis) in [
                (0_u32, 0_u64),
                (max_attempt_index, bounds.max_ceiling_millis()),
                (max_attempt_index, 0_u64),
            ] {
                let computed_wait_millis = bounds
                    .compute_backoff_delay(RetryBackoffDelayParams {
                        attempt_index,
                        jitter_millis,
                    })
                    .map_err(|_| ClockContractViolation::BoundaryExtremeViolated {
                        checked_form: accepted_form,
                    })?;
                samples.push(encode_checked_request(
                    accepted_form,
                    ClockRequestView::RetryBackoffWait {
                        attempt_index,
                        jitter_millis,
                        computed_wait_millis,
                    },
                )?);
            }
        }
    }

    let form_idx_u64 = u64::try_from(form_index).unwrap_or(u64::MAX);
    for sample_idx in 0_usize..sample_count.get() {
        let sample_idx_u64 = u64::try_from(sample_idx).unwrap_or(u64::MAX);
        let mixed = mix_seed_u64(seed, form_idx_u64, sample_idx_u64);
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
                    .map_err(|_| ClockContractViolation::BoundaryExtremeViolated {
                        checked_form: accepted_form,
                    })?;
                ClockRequestView::RetryBackoffWait {
                    attempt_index,
                    jitter_millis,
                    computed_wait_millis,
                }
            }
        };
        samples.push(encode_checked_request(accepted_form, view)?);
    }

    Ok(())
}

/// Executes the reusable four-slot `clock-port` producer-contract runner over every accepted [`ClockRequestForm`] of `params.identifier`.
///
/// # Examples
///
/// ```
/// // Covers: XA-06@v3, XA-10@v3
/// // Contract: run_clock_producer_contract verifies that a wired WallClockReadOnly member emits conforming WallClock timestamp receipts across generated request samples.
/// // Arrange: a WallClockReadOnly OsClock member wired via build_wired_clock_member, build_call_clock_deps, and build_clock_producer_contract_deps alongside default producer contract params and payload.
/// // Act: invoke run_clock_producer_contract(&deps, params, payload) and poll the returned ClockProducerContractFuture with Waker::noop().
/// // Assert: report verified_member equals ClockIdentifier::OsClock, verified_form_count equals 1, and verified_sample_count exceeds DEFAULT_CLOCK_CONTRACT_SAMPLES_PER_FORM.get().
/// use std::collections::BTreeMap;
/// use std::future::ready;
/// use std::task::{Context, Poll, Waker};
/// use clock_port::call::{
///     CallClockDepsOverrides, ClockProducerContractDepsOverrides,
///     ClockProducerContractParamsOverrides, ClockProducerContractPayloadOverrides,
///     DEFAULT_CLOCK_CONTRACT_SAMPLES_PER_FORM, WiredClockMemberOverrides, build_call_clock_deps,
///     build_clock_producer_contract_deps, build_clock_producer_contract_params,
///     build_clock_producer_contract_payload, build_wired_clock_member,
///     run_clock_producer_contract,
/// };
/// use clock_port::declaration::{
///     ClockAuthorityScope, ClockDeclarationOverrides, ClockIdentifier, ClockRequestForm,
///     ClockTimestampProductOverrides, build_clock_declaration, build_clock_timestamp_product,
/// };
/// use clock_port::error::{ClockErrorConstructorParamsOverrides, build_clock_error};
/// use clock_port::port::{
///     ClockCallFuture, ClockPortParams, ClockPortPayload, ClockPortReturn, IClockPort,
/// };
///
/// struct WallClockProducerPort;
///
/// impl IClockPort for WallClockProducerPort {
///     fn read(&self, _params: ClockPortParams, _payload: ClockPortPayload) -> ClockPortReturn {
///         Ok(build_clock_timestamp_product(
///             ClockTimestampProductOverrides::default(),
///         ))
///     }
///
///     fn wait_retry<'a>(
///         &'a self,
///         _params: ClockPortParams,
///         _payload: ClockPortPayload,
///     ) -> ClockCallFuture<'a> {
///         Box::pin(ready(Err(build_clock_error(
///             ClockErrorConstructorParamsOverrides::default(),
///         ))))
///     }
/// }
///
/// // Arrange
/// let declaration = build_clock_declaration(ClockDeclarationOverrides {
///     identifier: Some(ClockIdentifier::OsClock),
///     granted_authority_scope: Some(ClockAuthorityScope::WallClockReadOnly),
///     accepted_request_forms: Some(std::collections::BTreeSet::from([
///         ClockRequestForm::WallClockSample,
///     ])),
///     can_raise_post_admission_refusal_or_failure: Some(true),
/// });
/// let deps = build_clock_producer_contract_deps(
///     build_call_clock_deps(
///         BTreeMap::from([(
///             ClockIdentifier::OsClock,
///             build_wired_clock_member(
///                 Box::new(WallClockProducerPort),
///                 WiredClockMemberOverrides {
///                     declaration: Some(declaration),
///                 },
///             ),
///         )]),
///         CallClockDepsOverrides::default(),
///     ),
///     ClockProducerContractDepsOverrides::default(),
/// );
/// let params =
///     build_clock_producer_contract_params(ClockProducerContractParamsOverrides::default());
/// let payload =
///     build_clock_producer_contract_payload(ClockProducerContractPayloadOverrides::default());
/// let mut context = Context::from_waker(Waker::noop());
///
/// // Act
/// let mut future = run_clock_producer_contract(&deps, params, payload);
/// let report = match future.as_mut().poll(&mut context) {
///     Poll::Ready(Ok(report)) => report,
///     Poll::Ready(Err(violation)) => panic!("unexpected violation: {violation}"),
///     Poll::Pending => panic!("expected synchronous completion"),
/// };
///
/// // Assert
/// assert_eq!(report.verified_member, ClockIdentifier::OsClock);
/// assert_eq!(report.verified_form_count, 1_usize);
/// assert!(report.verified_sample_count > DEFAULT_CLOCK_CONTRACT_SAMPLES_PER_FORM.get());
/// ```
pub fn run_clock_producer_contract<'a>(
    deps: &'a ClockProducerContractDeps,
    params: ClockProducerContractParams,
    payload: ClockProducerContractPayload,
) -> ClockProducerContractFuture<'a> {
    Box::pin(async move {
        let Some(wired_member) = deps.call_deps.members.get(&params.identifier) else {
            return Err(ClockContractViolation::UnwiredTargetIdentifier {
                identifier: params.identifier,
            });
        };

        let base_valid_products = generate_valid_clock_request_products(params.deterministic_seed);
        let accept_deps = AcceptClockFormsDeps {};
        let mut verified_form_count: usize = 0;
        let mut verified_sample_count: usize = 0;
        let mut key_step: usize = 0;

        for (form_index, &accepted_form) in wired_member
            .declaration
            .accepted_request_forms()
            .iter()
            .enumerate()
        {
            let plan_params = ClockStagePlanParams {
                required_authority_scope: narrowest_authority_scope_for_form(accepted_form),
                requested_form: accepted_form,
            };
            let accepted_forms = accept_clock_forms(
                &accept_deps,
                AcceptClockFormsParams {
                    declaration: wired_member.declaration.clone(),
                    plan_params,
                },
                AcceptClockFormsPayload {
                    request_form: accepted_form,
                },
            )
            .map_err(|refusal| {
                ClockContractViolation::AcceptanceRejectedDeclaredForm { refusal }
            })?;

            let mut samples = Vec::new();
            synthesize_valid_requests_for_form(
                accepted_form,
                params.sample_count_per_form,
                params.deterministic_seed,
                form_index,
                &base_valid_products,
                &mut samples,
            )?;

            for request_product in samples {
                let child_key = derive_contract_sample_key(
                    &payload.base_idempotency_key,
                    "clock-producer",
                    &mut key_step,
                )?;
                let call_params = CallClockParams {
                    identifier: params.identifier,
                    plan_params,
                };
                let call_payload = CallClockPayload {
                    idempotency_key: child_key,
                    envelope: ClockInvocationEnvelope::Fresh(request_product),
                };
                let call_result = if accepted_form.is_read() {
                    read_clock(&deps.call_deps, call_params, call_payload)
                } else {
                    wait_clock_retry(&deps.call_deps, call_params, call_payload).await
                };
                let timestamp_product = call_result.map_err(|error| {
                    ClockContractViolation::ProducerInvocationErrored {
                        form: accepted_form,
                        error,
                    }
                })?;

                if timestamp_product.form() != accepted_forms.emitted_timestamp_form {
                    return Err(ClockContractViolation::EmittedReceiptDecodeFailed {
                        expected_form: accepted_forms.emitted_timestamp_form,
                        decode_error: crate::declaration::ClockDeclarationError::TimestampFormDescriptorMismatch {
                            expected: accepted_forms.emitted_timestamp_form,
                            actual: timestamp_product.form(),
                        },
                    });
                }

                timestamp_product
                    .decode_receipt(accepted_forms.emitted_timestamp_form)
                    .map_err(
                        |decode_error| ClockContractViolation::EmittedReceiptDecodeFailed {
                            expected_form: accepted_forms.emitted_timestamp_form,
                            decode_error,
                        },
                    )?;

                verified_sample_count = verified_sample_count
                    .checked_add(1_usize)
                    .ok_or(ClockContractViolation::SampleCounterOverflow)?;
            }

            verified_form_count = verified_form_count
                .checked_add(1_usize)
                .ok_or(ClockContractViolation::SampleCounterOverflow)?;
        }

        Ok(ClockProducerContractReport {
            verified_member: params.identifier,
            verified_form_count,
            verified_sample_count,
        })
    })
}
