//! Positive invocation, receipt-refusal, and malformed-input verification context backing [`super::run_clock_port_contract`].

use boundary_wrappers::idempotency_primitives::{
    ChildIdempotencyKeyParams, IdempotencyScopeKind, StageIdempotencyKey,
};

use crate::acceptance::{
    AcceptClockFormsDeps, AcceptClockFormsParams, AcceptClockFormsPayload, accept_clock_forms,
};
use crate::call::{CallClockDeps, CallClockParams, CallClockPayload, WiredClockMember, call_clock};
use crate::declaration::{
    CLOCK_REQUEST_INPUT_SLOT, ClockAuthorityScope, ClockIdentifier, ClockRequestForm,
    ClockRequestProduct, ClockStagePlanParams,
};
use crate::error::{ClockDisposition, ClockError, ClockProductSlot, ClockRefusalDetail};
use crate::port::{ClockInvocationEnvelope, ClockPortParams, ClockPortPayload};

use super::interface::{
    ClockPortContractViolation, ContractKeyReturn, ContractStepReturn, ContractTimestampViewReturn,
};
use super::port_contract_synthesis::{
    ALL_AUTHORITY_SCOPES, collect_undeclared_forms, default_valid_request,
    denying_scope_for_operation, narrowest_scope_for_form, synthesize_malformed_requests,
};

fn is_request_input_receipt_refusal(error: &ClockError) -> bool {
    error.disposition() == ClockDisposition::ValueRefusal
        && error.refusal_detail()
            == Some(&ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot: ClockProductSlot::RequestInput,
            })
        && error.member_source().is_none()
}

pub(super) struct PortContractContext<'a> {
    pub(super) call_deps: &'a CallClockDeps,
    pub(super) wired_member: &'a WiredClockMember,
    pub(super) identifier: ClockIdentifier,
    pub(super) base_key: StageIdempotencyKey,
    pub(super) sample_key_issued_at_unix_millis: u64,
    pub(super) key_step: usize,
    pub(super) positive_sample_count: usize,
    pub(super) refusal_check_count: usize,
    pub(super) state_transition_check_count: usize,
    pub(super) fault_probe_check_count: usize,
}

impl PortContractContext<'_> {
    pub(super) fn next_key(&mut self) -> ContractKeyReturn {
        self.key_step = self.key_step.saturating_add(1_usize);
        let label = format!("clock-port-contract-{}", self.key_step);
        self.base_key
            .derive_child(ChildIdempotencyKeyParams {
                child_scope_kind: IdempotencyScopeKind::InnerFamilyCall,
                child_identity_label: label.as_bytes(),
                issued_at_unix_millis: self.sample_key_issued_at_unix_millis,
            })
            .map_err(|source| ClockPortContractViolation::IdempotencyPrimitives { source })
    }

    pub(super) async fn call_and_decode(
        &mut self,
        accepted_form: ClockRequestForm,
        request_product: ClockRequestProduct,
    ) -> ContractTimestampViewReturn {
        let plan_params = ClockStagePlanParams {
            required_authority_scope: narrowest_scope_for_form(accepted_form),
            requested_form: accepted_form,
        };
        let expected_output = accepted_form.expected_output_form();
        let key = self.next_key()?;
        let product = call_clock(
            self.call_deps,
            CallClockParams {
                identifier: self.identifier,
                plan_params,
            },
            CallClockPayload {
                idempotency_key: key,
                envelope: ClockInvocationEnvelope::Fresh(request_product),
            },
        )
        .await
        .map_err(
            |error| ClockPortContractViolation::PositiveInvocationFailed {
                form: accepted_form,
                error,
            },
        )?;
        product
            .decode_receipt(expected_output)
            .map_err(|source| ClockPortContractViolation::ClockDeclaration { source })
    }

    pub(super) async fn verify_positive_form(
        &mut self,
        accepted_form: ClockRequestForm,
        samples: &[ClockRequestProduct],
    ) -> ContractStepReturn {
        let plan_params = ClockStagePlanParams {
            required_authority_scope: narrowest_scope_for_form(accepted_form),
            requested_form: accepted_form,
        };
        let expected_output = accepted_form.expected_output_form();
        for request_product in samples {
            let _ = self
                .call_and_decode(accepted_form, request_product.clone())
                .await?;
            self.positive_sample_count = self.positive_sample_count.saturating_add(1_usize);
            let direct_key = self.next_key()?;
            let direct_product = self
                .wired_member
                .port
                .invoke(
                    ClockPortParams { plan_params },
                    ClockPortPayload {
                        idempotency_key: direct_key,
                        envelope: ClockInvocationEnvelope::Fresh(request_product.clone()),
                    },
                )
                .await
                .map_err(
                    |error| ClockPortContractViolation::PositiveInvocationFailed {
                        form: accepted_form,
                        error,
                    },
                )?;
            let _ = direct_product
                .decode_receipt(expected_output)
                .map_err(|source| ClockPortContractViolation::ClockDeclaration { source })?;
            self.positive_sample_count = self.positive_sample_count.saturating_add(1_usize);
        }
        Ok(())
    }

    async fn verify_descriptor_refusal_probe(
        &mut self,
        plan_params: ClockStagePlanParams,
        request_product: ClockRequestProduct,
        attempted_form: ClockRequestForm,
    ) -> ContractStepReturn {
        let accept_deps = AcceptClockFormsDeps {};
        let accept_outcome = accept_clock_forms(
            &accept_deps,
            AcceptClockFormsParams {
                declaration: self.wired_member.declaration.clone(),
                plan_params,
            },
            AcceptClockFormsPayload {
                request_form: request_product.form(),
            },
        );
        if !matches!(accept_outcome, Err(ref refusal) if refusal.refused_slot() == CLOCK_REQUEST_INPUT_SLOT)
        {
            return Err(ClockPortContractViolation::ReceiptRefusalViolated { attempted_form });
        }
        let call_key = self.next_key()?;
        let call_outcome = call_clock(
            self.call_deps,
            CallClockParams {
                identifier: self.identifier,
                plan_params,
            },
            CallClockPayload {
                idempotency_key: call_key,
                envelope: ClockInvocationEnvelope::Fresh(request_product.clone()),
            },
        )
        .await;
        let direct_key = self.next_key()?;
        let direct_outcome = self
            .wired_member
            .port
            .invoke(
                ClockPortParams { plan_params },
                ClockPortPayload {
                    idempotency_key: direct_key,
                    envelope: ClockInvocationEnvelope::Fresh(request_product),
                },
            )
            .await;
        if !matches!(call_outcome, Err(ref err) if is_request_input_receipt_refusal(err))
            || !matches!(direct_outcome, Err(ref err) if is_request_input_receipt_refusal(err))
        {
            return Err(ClockPortContractViolation::ReceiptRefusalViolated { attempted_form });
        }
        self.refusal_check_count = self.refusal_check_count.saturating_add(1_usize);
        Ok(())
    }

    pub(super) async fn verify_descriptor_and_envelope_refusals(&mut self) -> ContractStepReturn {
        let undeclared_forms = collect_undeclared_forms(&self.wired_member.declaration);
        let declared_forms: Vec<ClockRequestForm> = self
            .wired_member
            .declaration
            .accepted_request_forms()
            .iter()
            .copied()
            .collect();
        let granted_scope = self.wired_member.declaration.granted_authority_scope();

        for &accepted_form in &declared_forms {
            let valid_request = default_valid_request(accepted_form)?;
            let denying_plan = ClockStagePlanParams {
                required_authority_scope: denying_scope_for_operation(
                    accepted_form.operation_kind(),
                ),
                requested_form: accepted_form,
            };
            self.verify_descriptor_refusal_probe(
                denying_plan,
                valid_request.clone(),
                accepted_form,
            )
            .await?;

            if granted_scope != ClockAuthorityScope::WallAndMonotonicReadAndWait {
                for candidate_scope in ALL_AUTHORITY_SCOPES {
                    if candidate_scope.permits_operation(accepted_form.operation_kind())
                        && !granted_scope.permits_scope(candidate_scope)
                    {
                        let widened_plan = ClockStagePlanParams {
                            required_authority_scope: candidate_scope,
                            requested_form: accepted_form,
                        };
                        self.verify_descriptor_refusal_probe(
                            widened_plan,
                            valid_request.clone(),
                            accepted_form,
                        )
                        .await?;
                    }
                }
            }

            let admitted_plan = ClockStagePlanParams {
                required_authority_scope: narrowest_scope_for_form(accepted_form),
                requested_form: accepted_form,
            };
            for &other_declared in &declared_forms {
                if other_declared != accepted_form {
                    let diverging_request = default_valid_request(other_declared)?;
                    self.verify_descriptor_refusal_probe(
                        admitted_plan,
                        diverging_request,
                        other_declared,
                    )
                    .await?;
                }
            }
            for &undeclared_form in &undeclared_forms {
                let undeclared_request = default_valid_request(undeclared_form)?;
                self.verify_descriptor_refusal_probe(
                    admitted_plan,
                    undeclared_request,
                    undeclared_form,
                )
                .await?;
            }

            let call_resume_key = self.next_key()?;
            let call_resume = call_clock(
                self.call_deps,
                CallClockParams {
                    identifier: self.identifier,
                    plan_params: admitted_plan,
                },
                CallClockPayload {
                    idempotency_key: call_resume_key,
                    envelope: ClockInvocationEnvelope::ResumeByKey,
                },
            )
            .await;
            let direct_resume_key = self.next_key()?;
            let direct_resume = self
                .wired_member
                .port
                .invoke(
                    ClockPortParams {
                        plan_params: admitted_plan,
                    },
                    ClockPortPayload {
                        idempotency_key: direct_resume_key,
                        envelope: ClockInvocationEnvelope::ResumeByKey,
                    },
                )
                .await;
            if !matches!(call_resume, Err(ref err) if is_request_input_receipt_refusal(err))
                || !matches!(direct_resume, Err(ref err) if is_request_input_receipt_refusal(err))
            {
                return Err(ClockPortContractViolation::ReceiptRefusalViolated {
                    attempted_form: accepted_form,
                });
            }
            self.refusal_check_count = self.refusal_check_count.saturating_add(1_usize);
        }

        for undeclared_form in undeclared_forms {
            let undeclared_request = default_valid_request(undeclared_form)?;
            let undeclared_plan = ClockStagePlanParams {
                required_authority_scope: narrowest_scope_for_form(undeclared_form),
                requested_form: undeclared_form,
            };
            self.verify_descriptor_refusal_probe(
                undeclared_plan,
                undeclared_request,
                undeclared_form,
            )
            .await?;
        }
        Ok(())
    }

    pub(super) async fn verify_malformed_inputs(
        &mut self,
        base_malformed: &[ClockRequestProduct],
    ) -> ContractStepReturn {
        let declared_forms: Vec<ClockRequestForm> = self
            .wired_member
            .declaration
            .accepted_request_forms()
            .iter()
            .copied()
            .collect();
        for accepted_form in declared_forms {
            let plan_params = ClockStagePlanParams {
                required_authority_scope: narrowest_scope_for_form(accepted_form),
                requested_form: accepted_form,
            };
            for corrupt_product in synthesize_malformed_requests(accepted_form, base_malformed) {
                let call_key = self.next_key()?;
                let call_outcome = call_clock(
                    self.call_deps,
                    CallClockParams {
                        identifier: self.identifier,
                        plan_params,
                    },
                    CallClockPayload {
                        idempotency_key: call_key,
                        envelope: ClockInvocationEnvelope::Fresh(corrupt_product.clone()),
                    },
                )
                .await;
                let direct_key = self.next_key()?;
                let direct_outcome = self
                    .wired_member
                    .port
                    .invoke(
                        ClockPortParams { plan_params },
                        ClockPortPayload {
                            idempotency_key: direct_key,
                            envelope: ClockInvocationEnvelope::Fresh(corrupt_product),
                        },
                    )
                    .await;
                for outcome in [call_outcome, direct_outcome] {
                    match outcome {
                        Ok(_) => {
                            return Err(ClockPortContractViolation::MalformedInputMisclassified {
                                accepted_form,
                                observed_disposition: None,
                            });
                        }
                        Err(err)
                            if err.disposition() != ClockDisposition::ValueRefusal
                                || err.refusal_detail().is_some()
                                || err.member_source().is_none() =>
                        {
                            return Err(ClockPortContractViolation::MalformedInputMisclassified {
                                accepted_form,
                                observed_disposition: Some(err.disposition()),
                            });
                        }
                        Err(_) => {}
                    }
                }
                self.refusal_check_count = self.refusal_check_count.saturating_add(1_usize);
            }
        }
        Ok(())
    }
}
