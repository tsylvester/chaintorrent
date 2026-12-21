//! Synchronous single-mutex [`ICasPort::invoke`] execution engine for [`super::CasPortSubstitute`].

use crate::acceptance::{
    CasAcceptanceDeps, CasAcceptanceParams, CasAcceptancePayload, accept_cas_forms,
};
use crate::declaration::{CasEvictionFormDescriptor, CasInputSlotName, CasQuotaFormDescriptor};
use crate::error::{
    CasError, CasPreEffectDisposition, CasPreEffectMemberErrorParams,
    CasPreEffectRefusalErrorParams, CasReadOnlyResumeRefusalErrorParams,
    CasTicketEligibleRefusalDetail,
};
use crate::port::{
    CasCallFuture, CasCallPayload, CasCommitVisibility, CasInspectCachePolicyOutput,
    CasInvocationEnvelope, CasOperationInput, CasOutput, CasPortParams, CasPreEffectContextRefusal,
    CasServeHitOutput, CasValidateExecutionContextParams, CasVerifyPreDecodeReceiptParams,
    ICasPort,
};

use super::identifiers_and_errors::lock_state;
use super::interface::{CasPortSubstitute, CasSubstituteMemberError, CasSubstituteState};
use super::interface_substitute::CasSubstituteInnerState;
use super::invoke_intake::{
    decode_target_root_receipt, emit_setting_event, emit_substitute_outcome_event,
    make_substitute_invoke_span, map_composition_refusal, synthesize_resume_baseline_input_forms,
    validate_fresh_input_receipts_and_fingerprint,
};
use super::invoke_mutating::execute_mutating;
use super::invoke_precheck::{commit_ticket_to_durable_custody, irreversible_target};
use super::invoke_storage::{
    build_cache_policy_report, build_served_tarball_for_codec, compute_finalized_totals,
};

impl CasPortSubstitute {
    fn invoke_locked(
        &self,
        params: CasPortParams,
        payload: CasCallPayload,
    ) -> Result<CasOutput, Box<CasError>> {
        let mut guard = lock_state(&self.shared_state);
        let active_state = guard.active_state;
        let member = self.declaration.identifier();
        let span = make_substitute_invoke_span(member, params, &payload, active_state);
        let _entered = span.enter();

        let outcome = self.invoke_under_span(&mut guard, params, payload);
        emit_substitute_outcome_event(outcome.as_ref().map_err(Box::as_ref));
        outcome
    }

    fn invoke_under_span(
        &self,
        state: &mut CasSubstituteInnerState,
        params: CasPortParams,
        payload: CasCallPayload,
    ) -> Result<CasOutput, Box<CasError>> {
        let member = self.declaration.identifier();
        let operation = params.plan_params.operation;

        match state.active_state {
            CasSubstituteState::PreCustodyBackendOffline => {
                return Err(Box::new(CasError::from_pre_effect_member(
                    CasPreEffectMemberErrorParams {
                        disposition: CasPreEffectDisposition::PreEffectFailure,
                        operation,
                        member,
                        source: Box::new(CasSubstituteMemberError::StorageBackendOffline {
                            operation,
                        }),
                        unconsumed_single_use_ticket: payload.into_unconsumed_single_use_ticket(),
                    },
                )));
            }
            CasSubstituteState::PreCustodyPolicyDenied => {
                return Err(Box::new(CasError::from_pre_effect_member(
                    CasPreEffectMemberErrorParams {
                        disposition: CasPreEffectDisposition::ValueRefusal,
                        operation,
                        member,
                        source: Box::new(CasSubstituteMemberError::AdapterPolicyRejected {
                            operation,
                        }),
                        unconsumed_single_use_ticket: payload.into_unconsumed_single_use_ticket(),
                    },
                )));
            }
            CasSubstituteState::Healthy
            | CasSubstituteState::CorruptStagedTarballRoot
            | CasSubstituteState::SymlinkEntryDetected
            | CasSubstituteState::LiveProjectPinLocked
            | CasSubstituteState::AmbiguousAfterCustodyCommit
            | CasSubstituteState::PostCommitResponseDropped
            | CasSubstituteState::SettledPostEffectFault => {}
        }

        let op_decl = self.declaration.operation_declaration(operation);
        let exec_key = match payload.validate_execution_context(CasValidateExecutionContextParams {
            operation_declaration: op_decl,
        }) {
            Ok(key) => key,
            Err(context_refusal) => match *context_refusal {
                CasPreEffectContextRefusal::ReadOnlyResume {
                    operation: read_only_op,
                } => {
                    return Err(Box::new(CasError::from_read_only_resume_refusal(
                        CasReadOnlyResumeRefusalErrorParams {
                            disposition: CasPreEffectDisposition::ValueRefusal,
                            operation: read_only_op,
                            member: Some(member),
                        },
                    )));
                }
                CasPreEffectContextRefusal::TicketEligible(detail) => {
                    return Err(Box::new(CasError::from_pre_effect_refusal(
                        CasPreEffectRefusalErrorParams {
                            disposition: CasPreEffectDisposition::ValueRefusal,
                            operation,
                            member: Some(member),
                            detail,
                            unconsumed_single_use_ticket: payload
                                .into_unconsumed_single_use_ticket(),
                        },
                    )));
                }
            },
        };

        let input_forms = match payload.envelope.as_fresh() {
            Some(fresh_input) => {
                match fresh_input.verify_pre_decode_receipt(CasVerifyPreDecodeReceiptParams {
                    expected_operation: operation,
                }) {
                    Ok(forms) => forms,
                    Err(detail) => {
                        if matches!(
                            *detail,
                            CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                                expected_slot: CasInputSlotName::TarballVerifiedSlice
                            }
                        ) {
                            emit_setting_event(
                                "MAX_CAS_COMMIT_SLICE_COUNT",
                                "pre_decode_slice_bounds",
                            );
                        }
                        return Err(Box::new(CasError::from_pre_effect_refusal(
                            CasPreEffectRefusalErrorParams {
                                disposition: CasPreEffectDisposition::ValueRefusal,
                                operation,
                                member: Some(member),
                                detail: *detail,
                                unconsumed_single_use_ticket: payload
                                    .into_unconsumed_single_use_ticket(),
                            },
                        )));
                    }
                }
            }
            None => synthesize_resume_baseline_input_forms(&self.declaration, operation),
        };

        if let Err(comp_refusal) = accept_cas_forms(
            &CasAcceptanceDeps {},
            CasAcceptanceParams {
                declaration: self.declaration.clone(),
                plan_params: params.plan_params,
            },
            CasAcceptancePayload {
                input_forms,
                requested_execution_scope: Some(exec_key.scope_kind()),
            },
        ) {
            let detail = map_composition_refusal(params.plan_params, comp_refusal);
            return Err(Box::new(CasError::from_pre_effect_refusal(
                CasPreEffectRefusalErrorParams {
                    disposition: CasPreEffectDisposition::ValueRefusal,
                    operation,
                    member: Some(member),
                    detail,
                    unconsumed_single_use_ticket: payload.into_unconsumed_single_use_ticket(),
                },
            )));
        }

        let fresh_fingerprint = match payload.envelope.as_fresh() {
            Some(fresh_input) => match validate_fresh_input_receipts_and_fingerprint(
                fresh_input,
                &params.plan_params,
                &self.fingerprint_key,
            ) {
                Ok(fp) => Some(fp),
                Err(detail) => {
                    return Err(Box::new(CasError::from_pre_effect_refusal(
                        CasPreEffectRefusalErrorParams {
                            disposition: CasPreEffectDisposition::ValueRefusal,
                            operation,
                            member: Some(member),
                            detail: *detail,
                            unconsumed_single_use_ticket: payload
                                .into_unconsumed_single_use_ticket(),
                        },
                    )));
                }
            },
            None => None,
        };

        let Some(target_op) = irreversible_target(operation) else {
            return self.execute_read_only(state, params, payload);
        };

        execute_mutating(
            self,
            state,
            params,
            payload,
            exec_key,
            target_op,
            fresh_fingerprint,
        )
    }

    fn execute_read_only(
        &self,
        state: &mut CasSubstituteInnerState,
        params: CasPortParams,
        payload: CasCallPayload,
    ) -> Result<CasOutput, Box<CasError>> {
        let member = self.declaration.identifier();
        let operation = params.plan_params.operation;
        let CasInvocationEnvelope::Fresh(fresh_box) = payload.envelope else {
            return Err(Box::new(CasError::from_pre_effect_member(
                CasPreEffectMemberErrorParams {
                    disposition: CasPreEffectDisposition::ValueRefusal,
                    operation,
                    member,
                    source: Box::new(CasSubstituteMemberError::AdapterPolicyRejected { operation }),
                    unconsumed_single_use_ticket: None,
                },
            )));
        };
        let fresh_input = *fresh_box;
        match fresh_input.operation_input {
            CasOperationInput::ServeHit(serve) => {
                let decoded = match decode_target_root_receipt(&serve.target_root) {
                    Ok(d) => d,
                    Err(detail) => {
                        return Err(Box::new(CasError::from_pre_effect_refusal(
                            CasPreEffectRefusalErrorParams {
                                disposition: CasPreEffectDisposition::ValueRefusal,
                                operation,
                                member: Some(member),
                                detail: *detail,
                                unconsumed_single_use_ticket: fresh_input.single_use_ticket,
                            },
                        )));
                    }
                };
                let can_serve = state
                    .artifacts
                    .get(&decoded.verified_root)
                    .is_some_and(|e| e.visibility == CasCommitVisibility::ServeableFinalized);
                if !can_serve {
                    state.miss_count = state.miss_count.saturating_add(1_u64);
                    return Err(Box::new(CasError::from_pre_effect_refusal(
                        CasPreEffectRefusalErrorParams {
                            disposition: CasPreEffectDisposition::ValueRefusal,
                            operation,
                            member: Some(member),
                            detail: CasTicketEligibleRefusalDetail::ArtifactNotFound {
                                target_root: decoded.verified_root,
                            },
                            unconsumed_single_use_ticket: fresh_input.single_use_ticket,
                        },
                    )));
                }
                state.hit_count = state.hit_count.saturating_add(1_u64);
                state.last_used_sequence = state.last_used_sequence.saturating_add(1_u64);
                let seq = state.last_used_sequence;
                let Some(entry) = state.artifacts.get_mut(&decoded.verified_root) else {
                    return Err(Box::new(CasError::from_pre_effect_refusal(
                        CasPreEffectRefusalErrorParams {
                            disposition: CasPreEffectDisposition::ValueRefusal,
                            operation,
                            member: Some(member),
                            detail: CasTicketEligibleRefusalDetail::ArtifactNotFound {
                                target_root: decoded.verified_root,
                            },
                            unconsumed_single_use_ticket: fresh_input.single_use_ticket,
                        },
                    )));
                };
                entry.last_used_sequence = seq;
                let served_tarball = match build_served_tarball_for_codec(entry, decoded.root_form)
                {
                    Ok(tb) => tb,
                    Err(detail) => {
                        return Err(Box::new(CasError::from_pre_effect_refusal(
                            CasPreEffectRefusalErrorParams {
                                disposition: CasPreEffectDisposition::ValueRefusal,
                                operation,
                                member: Some(member),
                                detail: *detail,
                                unconsumed_single_use_ticket: fresh_input.single_use_ticket,
                            },
                        )));
                    }
                };
                commit_ticket_to_durable_custody(fresh_input.single_use_ticket);
                Ok(CasOutput::ServeHit(CasServeHitOutput { served_tarball }))
            }
            CasOperationInput::InspectCachePolicy(_) => {
                if let CasQuotaFormDescriptor::BoundedBytes { max_retained_bytes } =
                    params.plan_params.quota_form
                {
                    let totals = match compute_finalized_totals(state, operation) {
                        Ok(t) => t,
                        Err(member_err) => {
                            return Err(Box::new(CasError::from_pre_effect_member(
                                CasPreEffectMemberErrorParams {
                                    disposition: CasPreEffectDisposition::PreEffectFailure,
                                    operation,
                                    member,
                                    source: Box::new(member_err),
                                    unconsumed_single_use_ticket: fresh_input.single_use_ticket,
                                },
                            )));
                        }
                    };
                    if totals.retained_plaintext_bytes > max_retained_bytes.get() {
                        emit_setting_event("plan_params.quota_form", "inspect_quota_exceeded");
                        return Err(Box::new(CasError::from_pre_effect_refusal(
                            CasPreEffectRefusalErrorParams {
                                disposition: CasPreEffectDisposition::ValueRefusal,
                                operation,
                                member: Some(member),
                                detail: CasTicketEligibleRefusalDetail::QuotaExceeded {
                                    quota_ceiling: max_retained_bytes,
                                    pinned_bytes: totals.pinned_plaintext_bytes,
                                    required_bytes: totals.retained_plaintext_bytes,
                                    available_evictable_bytes: totals.unpinned_evictable_bytes,
                                },
                                unconsumed_single_use_ticket: fresh_input.single_use_ticket,
                            },
                        )));
                    }
                }
                let exposes_eviction_warnings = matches!(
                    params.plan_params.eviction_form,
                    CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning
                );
                let report = match build_cache_policy_report(
                    state,
                    operation,
                    params.plan_params.quota_form,
                    params.plan_params.eviction_form,
                    exposes_eviction_warnings,
                ) {
                    Ok(r) => r,
                    Err(member_err) => {
                        return Err(Box::new(CasError::from_pre_effect_member(
                            CasPreEffectMemberErrorParams {
                                disposition: CasPreEffectDisposition::PreEffectFailure,
                                operation,
                                member,
                                source: Box::new(member_err),
                                unconsumed_single_use_ticket: fresh_input.single_use_ticket,
                            },
                        )));
                    }
                };
                commit_ticket_to_durable_custody(fresh_input.single_use_ticket);
                Ok(CasOutput::InspectCachePolicy(CasInspectCachePolicyOutput {
                    cache_policy_report: report,
                }))
            }
            CasOperationInput::CommitArtifact(_)
            | CasOperationInput::FinalizeCommit(_)
            | CasOperationInput::CompensateCommit(_)
            | CasOperationInput::PinProject(_)
            | CasOperationInput::UnpinProject(_)
            | CasOperationInput::EnforceQuotaEviction(_) => Err(Box::new(
                CasError::from_pre_effect_member(CasPreEffectMemberErrorParams {
                    disposition: CasPreEffectDisposition::ValueRefusal,
                    operation,
                    member,
                    source: Box::new(CasSubstituteMemberError::AdapterPolicyRejected { operation }),
                    unconsumed_single_use_ticket: fresh_input.single_use_ticket,
                }),
            )),
        }
    }
}

impl ICasPort for CasPortSubstitute {
    fn invoke<'a>(&'a self, params: CasPortParams, payload: CasCallPayload) -> CasCallFuture<'a> {
        let outcome = self.invoke_locked(params, payload).map_err(|boxed| *boxed);
        Box::pin(std::future::ready(outcome))
    }
}
