//! `test-support` four-slot [`run_clock_consumer_contract`] runner verifying accepted forms, unaccepted descriptors, authority widening, `ResumeByKey`, declared boundary extremes, and malformed-encoding value refusals.

use crate::acceptance::{
    AcceptClockFormsDeps, AcceptClockFormsParams, AcceptClockFormsPayload, accept_clock_forms,
};
use crate::declaration::{
    CLOCK_REQUEST_DOMAIN_MAGIC, CLOCK_TIMESTAMP_DOMAIN_MAGIC, ClockAuthorityScope,
    ClockDeclaration, ClockEncodingVersion, ClockOperationKind, ClockRequestForm,
    ClockRequestProduct, ClockRequestProductOverrides, ClockStagePlanParams, FreshnessWindowBounds,
    FreshnessWindowBoundsParams, MAX_CLOCK_PRODUCT_ENCODING_BYTE_LENGTH, MIN_RETRY_DELAY_MILLIS,
    RetryBackoffBounds, RetryBackoffBoundsParams, build_clock_request_product,
    generate_malformed_clock_request_products, generate_valid_clock_request_products,
    wrap_raw_clock_request_encoding_for_test,
};
use crate::port::ClockInvocationEnvelope;

use super::consumer_contract_cases::{
    ConsumerVerificationContext, build_raw_freshness_request, build_raw_retry_request,
    increment_counter,
};
use super::interface::{
    ClockConsumerContractDeps, ClockConsumerContractFuture, ClockConsumerContractParams,
    ClockConsumerContractPayload, ClockConsumerContractReport, ClockContractViolation,
};
use super::producer_contract::{
    narrowest_authority_scope_for_form, synthesize_valid_requests_for_form,
};

fn collect_unaccepted_candidate_forms(
    declaration: &ClockDeclaration,
    out: &mut Vec<ClockRequestForm>,
) {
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
}

fn collect_header_malformed_requests_for_form(
    accepted_form: ClockRequestForm,
    out: &mut Vec<ClockRequestProduct>,
) {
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
    for frame in [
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
    match accepted_form {
        ClockRequestForm::WallClockSample | ClockRequestForm::MonotonicSample => {}
        ClockRequestForm::FreshnessWindowCheck(bounds) => {
            let cap_flag = u8::from(bounds.stricter_local_cap_millis().is_some());
            let cap_val = bounds.stricter_local_cap_millis().unwrap_or(0_u64);
            out.push(wrap_raw_clock_request_encoding_for_test(
                accepted_form,
                build_raw_freshness_request(bounds, 2_u8, cap_val, 1_000_u64, 1_u8),
            ));
            out.push(wrap_raw_clock_request_encoding_for_test(
                accepted_form,
                build_raw_freshness_request(bounds, cap_flag, cap_val, 1_000_u64, 2_u8),
            ));
            if bounds.stricter_local_cap_millis().is_none() {
                out.push(wrap_raw_clock_request_encoding_for_test(
                    accepted_form,
                    build_raw_freshness_request(bounds, 0_u8, 7_u64, 1_000_u64, 1_u8),
                ));
            }
        }
        ClockRequestForm::RetryBackoffWait(bounds) => {
            out.push(wrap_raw_clock_request_encoding_for_test(
                accepted_form,
                build_raw_retry_request(
                    bounds,
                    0_u32,
                    0_u64,
                    bounds.base_delay_millis().saturating_add(1_u64),
                ),
            ));
        }
    }
}

fn collect_remaining_malformed_requests_for_form(
    accepted_form: ClockRequestForm,
    base_malformed: &[ClockRequestProduct],
    out: &mut Vec<ClockRequestProduct>,
) {
    let v1 = ClockEncodingVersion::V1.tag();
    let cr0 = CLOCK_REQUEST_DOMAIN_MAGIC[0];
    let cr1 = CLOCK_REQUEST_DOMAIN_MAGIC[1];
    for frame in [Vec::new(), vec![cr0, cr1, v1]] {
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
}

/// Executes the reusable four-slot `clock-port` consumer-contract runner across `accept_clock_forms`, `read_clock`/`wait_clock_retry`, and direct `IClockPort::read`/`IClockPort::wait_retry`.
///
/// # Examples
///
/// ```
/// // Covers: XA-06@v3, XA-10@v3
/// // Contract: run_clock_consumer_contract verifies accepted samples, unaccepted descriptors, cross-method refusals, authority widening, ResumeByKey, boundary extremes, and malformed ValueRefusal outcomes on a wired WallClockReadOnly member.
/// // Arrange: a cohesive WallClockReadOnly OsClock member wired via build_wired_clock_member, build_call_clock_deps, and build_clock_consumer_contract_deps alongside default consumer contract params and payload.
/// // Act: invoke run_clock_consumer_contract(&deps, params, payload) and poll the returned ClockConsumerContractFuture with Waker::noop().
/// // Assert: report verified_member equals ClockIdentifier::OsClock, and accepted_sample_count, refused_descriptor_count, boundary_case_count, and malformed_refusal_count are all strictly positive.
/// use std::collections::BTreeMap;
/// use std::future::ready;
/// use std::task::{Context, Poll, Waker};
/// use clock_port::call::{
///     CallClockDepsOverrides, ClockConsumerContractDepsOverrides,
///     ClockConsumerContractParamsOverrides, ClockConsumerContractPayloadOverrides,
///     WiredClockMemberOverrides, build_call_clock_deps, build_clock_consumer_contract_deps,
///     build_clock_consumer_contract_params, build_clock_consumer_contract_payload,
///     build_wired_clock_member, run_clock_consumer_contract,
/// };
/// use clock_port::declaration::{
///     ClockAuthorityScope, ClockDeclaration, ClockDeclarationOverrides, ClockIdentifier,
///     ClockRequestForm, ClockTimestampProductOverrides, build_clock_declaration,
///     build_clock_timestamp_product,
/// };
/// use clock_port::error::{
///     ClockDisposition, ClockErrorCause, ClockErrorConstructorParamsOverrides, ClockProductSlot,
///     ClockRefusalDetail, build_clock_error,
/// };
/// use clock_port::port::{
///     ClockCallFuture, ClockInvocationEnvelope, ClockPortParams, ClockPortPayload,
///     ClockPortReturn, IClockPort,
/// };
///
/// struct WallOnlyConsumerPort {
///     declaration: ClockDeclaration,
/// }
///
/// impl IClockPort for WallOnlyConsumerPort {
///     fn read(&self, params: ClockPortParams, payload: ClockPortPayload) -> ClockPortReturn {
///         let refusal = || {
///             build_clock_error(ClockErrorConstructorParamsOverrides {
///                 disposition: Some(ClockDisposition::ValueRefusal),
///                 cause: Some(ClockErrorCause::RefusalDetail(
///                     ClockRefusalDetail::ReceiptFormRefusal {
///                         expected_slot: ClockProductSlot::RequestInput,
///                     },
///                 )),
///             })
///         };
///         let requested = params.plan_params.requested_form;
///         if !requested.is_read()
///             || !params
///                 .plan_params
///                 .required_authority_scope
///                 .permits_operation(requested.operation_kind())
///             || !self
///                 .declaration
///                 .granted_authority_scope()
///                 .permits_scope(params.plan_params.required_authority_scope)
///             || !self.declaration.accepts_request_form(requested)
///         {
///             return Err(refusal());
///         }
///         let ClockInvocationEnvelope::Fresh(request) = payload.envelope else {
///             return Err(refusal());
///         };
///         if !self.declaration.accepts_request_form(request.form()) || request.form() != requested
///         {
///             return Err(refusal());
///         }
///         if let Err(decode_err) = request.decode_receipt(requested) {
///             return Err(build_clock_error(ClockErrorConstructorParamsOverrides {
///                 disposition: Some(ClockDisposition::ValueRefusal),
///                 cause: Some(ClockErrorCause::from_member_error(decode_err)),
///             }));
///         }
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
///             ClockErrorConstructorParamsOverrides {
///                 disposition: Some(ClockDisposition::ValueRefusal),
///                 cause: Some(ClockErrorCause::RefusalDetail(
///                     ClockRefusalDetail::ReceiptFormRefusal {
///                         expected_slot: ClockProductSlot::RequestInput,
///                     },
///                 )),
///             },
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
/// let deps = build_clock_consumer_contract_deps(
///     build_call_clock_deps(
///         BTreeMap::from([(
///             ClockIdentifier::OsClock,
///             build_wired_clock_member(
///                 Box::new(WallOnlyConsumerPort {
///                     declaration: declaration.clone(),
///                 }),
///                 WiredClockMemberOverrides {
///                     declaration: Some(declaration),
///                 },
///             ),
///         )]),
///         CallClockDepsOverrides::default(),
///     ),
///     ClockConsumerContractDepsOverrides::default(),
/// );
/// let params =
///     build_clock_consumer_contract_params(ClockConsumerContractParamsOverrides::default());
/// let payload =
///     build_clock_consumer_contract_payload(ClockConsumerContractPayloadOverrides::default());
/// let mut context = Context::from_waker(Waker::noop());
///
/// // Act
/// let mut future = run_clock_consumer_contract(&deps, params, payload);
/// let report = match future.as_mut().poll(&mut context) {
///     Poll::Ready(Ok(report)) => report,
///     Poll::Ready(Err(violation)) => panic!("unexpected violation: {violation}"),
///     Poll::Pending => panic!("expected synchronous completion"),
/// };
///
/// // Assert
/// assert_eq!(report.verified_member, ClockIdentifier::OsClock);
/// assert!(report.accepted_sample_count > 0_usize);
/// assert!(report.refused_descriptor_count > 0_usize);
/// assert!(report.boundary_case_count > 0_usize);
/// assert!(report.malformed_refusal_count > 0_usize);
/// ```
pub fn run_clock_consumer_contract<'a>(
    deps: &'a ClockConsumerContractDeps,
    params: ClockConsumerContractParams,
    payload: ClockConsumerContractPayload,
) -> ClockConsumerContractFuture<'a> {
    Box::pin(async move {
        let Some(wired_member) = deps.call_deps.members.get(&params.identifier) else {
            return Err(ClockContractViolation::UnwiredTargetIdentifier {
                identifier: params.identifier,
            });
        };

        let mut ctx = ConsumerVerificationContext {
            call_deps: &deps.call_deps,
            wired_member,
            identifier: params.identifier,
            base_key: payload.base_idempotency_key,
            key_step: 0_usize,
            accepted_sample_count: 0_usize,
            refused_descriptor_count: 0_usize,
            boundary_case_count: 0_usize,
            malformed_refusal_count: 0_usize,
        };
        let accept_deps = AcceptClockFormsDeps {};
        let base_valid = generate_valid_clock_request_products(params.deterministic_seed);
        let base_malformed = generate_malformed_clock_request_products(params.deterministic_seed);
        let accepted_slice = wired_member.declaration.accepted_request_forms();

        let mut unaccepted_forms = Vec::new();
        collect_unaccepted_candidate_forms(&wired_member.declaration, &mut unaccepted_forms);
        for attempted_form in unaccepted_forms {
            let attempted_plan = ClockStagePlanParams {
                required_authority_scope: narrowest_authority_scope_for_form(attempted_form),
                requested_form: attempted_form,
            };
            if accept_clock_forms(
                &accept_deps,
                AcceptClockFormsParams {
                    declaration: wired_member.declaration.clone(),
                    plan_params: attempted_plan,
                },
                AcceptClockFormsPayload {
                    request_form: attempted_form,
                },
            )
            .is_ok()
            {
                return Err(ClockContractViolation::UnacceptedDescriptorPermitted {
                    attempted_form,
                });
            }
            let raw_undecodable =
                wrap_raw_clock_request_encoding_for_test(attempted_form, vec![0xFF_u8]);
            if !ctx
                .verify_receipt_refusal_on_both(
                    attempted_plan,
                    ClockInvocationEnvelope::Fresh(raw_undecodable),
                )
                .await?
            {
                return Err(ClockContractViolation::UnacceptedDescriptorPermitted {
                    attempted_form,
                });
            }
            increment_counter(&mut ctx.refused_descriptor_count)?;
        }

        let mut accepted_iter = accepted_slice.iter().copied();
        if let (Some(first_accepted), Some(second_accepted)) =
            (accepted_iter.next(), accepted_iter.next())
        {
            let planned_params = ClockStagePlanParams {
                required_authority_scope: narrowest_authority_scope_for_form(first_accepted),
                requested_form: first_accepted,
            };
            if accept_clock_forms(
                &accept_deps,
                AcceptClockFormsParams {
                    declaration: wired_member.declaration.clone(),
                    plan_params: planned_params,
                },
                AcceptClockFormsPayload {
                    request_form: second_accepted,
                },
            )
            .is_ok()
            {
                return Err(ClockContractViolation::UnacceptedDescriptorPermitted {
                    attempted_form: second_accepted,
                });
            }
            let diverging_raw =
                wrap_raw_clock_request_encoding_for_test(second_accepted, vec![0xFF_u8]);
            if !ctx
                .verify_receipt_refusal_on_both(
                    planned_params,
                    ClockInvocationEnvelope::Fresh(diverging_raw),
                )
                .await?
            {
                return Err(ClockContractViolation::UnacceptedDescriptorPermitted {
                    attempted_form: second_accepted,
                });
            }
            increment_counter(&mut ctx.refused_descriptor_count)?;
        }

        let granted_scope = wired_member.declaration.granted_authority_scope();
        for requested_scope in ClockAuthorityScope::ALL {
            if !granted_scope.permits_scope(requested_scope) {
                let target_form = accepted_slice
                    .iter()
                    .copied()
                    .find(|form| requested_scope.permits_operation(form.operation_kind()))
                    .unwrap_or(match requested_scope {
                        ClockAuthorityScope::WallClockReadOnly
                        | ClockAuthorityScope::WallAndMonotonicReadOnly
                        | ClockAuthorityScope::WallAndMonotonicReadAndWait => {
                            ClockRequestForm::WallClockSample
                        }
                        ClockAuthorityScope::MonotonicReadOnly
                        | ClockAuthorityScope::MonotonicReadAndWait => {
                            ClockRequestForm::MonotonicSample
                        }
                    });
                let widened_plan = ClockStagePlanParams {
                    required_authority_scope: requested_scope,
                    requested_form: target_form,
                };
                if accept_clock_forms(
                    &accept_deps,
                    AcceptClockFormsParams {
                        declaration: wired_member.declaration.clone(),
                        plan_params: widened_plan,
                    },
                    AcceptClockFormsPayload {
                        request_form: target_form,
                    },
                )
                .is_ok()
                {
                    return Err(ClockContractViolation::AuthorityWideningAllowed {
                        requested_scope,
                    });
                }
                let valid_req = build_clock_request_product(ClockRequestProductOverrides {
                    form: Some(target_form),
                    view: None,
                });
                if !ctx
                    .verify_receipt_refusal_on_both(
                        widened_plan,
                        ClockInvocationEnvelope::Fresh(valid_req),
                    )
                    .await?
                {
                    return Err(ClockContractViolation::AuthorityWideningAllowed {
                        requested_scope,
                    });
                }
                increment_counter(&mut ctx.refused_descriptor_count)?;
            }
        }

        for (form_index, &accepted_form) in accepted_slice.iter().enumerate() {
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

            if !ctx
                .verify_receipt_refusal_on_both(plan_params, ClockInvocationEnvelope::ResumeByKey)
                .await?
            {
                return Err(ClockContractViolation::ResumeEnvelopeNotRejected);
            }
            increment_counter(&mut ctx.refused_descriptor_count)?;

            let cross_method_req = build_clock_request_product(ClockRequestProductOverrides {
                form: Some(accepted_form),
                view: None,
            });
            if !ctx
                .verify_cross_method_refusal_on_both(
                    plan_params,
                    ClockInvocationEnvelope::Fresh(cross_method_req),
                )
                .await?
            {
                return Err(ClockContractViolation::UnacceptedDescriptorPermitted {
                    attempted_form: accepted_form,
                });
            }
            increment_counter(&mut ctx.refused_descriptor_count)?;

            let mut header_malformed = Vec::new();
            collect_header_malformed_requests_for_form(accepted_form, &mut header_malformed);
            for corrupt_product in header_malformed {
                ctx.verify_malformed_refusal_on_both(accepted_form, plan_params, corrupt_product)
                    .await?;
            }

            ctx.verify_bounds_for_accepted_form(accepted_form).await?;

            let mut remaining_malformed = Vec::new();
            collect_remaining_malformed_requests_for_form(
                accepted_form,
                &base_malformed,
                &mut remaining_malformed,
            );
            for corrupt_product in remaining_malformed {
                ctx.verify_malformed_refusal_on_both(accepted_form, plan_params, corrupt_product)
                    .await?;
            }

            let mut valid_samples = Vec::new();
            synthesize_valid_requests_for_form(
                accepted_form,
                params.sample_count_per_form,
                params.deterministic_seed,
                form_index,
                &base_valid,
                &mut valid_samples,
            )?;
            for sample in valid_samples {
                ctx.verify_valid_invocation(
                    plan_params,
                    accepted_forms.emitted_timestamp_form,
                    sample,
                )
                .await?;
                increment_counter(&mut ctx.accepted_sample_count)?;
            }
        }

        Ok(ClockConsumerContractReport {
            verified_member: params.identifier,
            accepted_sample_count: ctx.accepted_sample_count,
            refused_descriptor_count: ctx.refused_descriptor_count,
            boundary_case_count: ctx.boundary_case_count,
            malformed_refusal_count: ctx.malformed_refusal_count,
        })
    })
}
