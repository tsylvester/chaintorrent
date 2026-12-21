//! [`IPlatformPathsPort::discover`] implementation and exhaustive pre-decode refusal classification for [`super::PlatformPathsPortSubstitute`].

use std::collections::BTreeMap;
use std::future::ready;
use std::num::NonZeroU8;

use crate::acceptance::{
    PlatformPathsAcceptanceDeps, PlatformPathsAcceptanceParams, PlatformPathsAcceptancePayload,
    PlatformPathsCompositionRefusal, accept_platform_paths,
};
use crate::declaration::PlatformPathsOutputForms;
use crate::error::{
    NonReplayPlatformPathsRefusalDetail, PlatformPathsError, PlatformPathsFailedCapability,
    PlatformPathsFailureContext, PlatformPathsRecoveryAction, PreEffectMemberSourceRecoveryParams,
    PreEffectPlatformPathsDisposition, PreEffectRefusalRecoveryParams,
};
use crate::port::{
    DiscoveredPlatformPaths, DiscoveredPlatformPathsConstructorParams,
    DiscoveredPlatformPathsTryNewReturn, IPlatformPathsPort, PlatformPathsCallFuture,
    PlatformPathsDiscoveryInput, PlatformPathsDiscoveryInputReceiptParams, PlatformPathsPortParams,
    PlatformPathsPortPayload, ProductErrorToFamilyErrorParams, StoreRootDirectoryProduct,
    StoreRootDirectoryProductConstructorParams, StoreRootDirectoryView,
};

use super::interface_identifiers::{
    MAX_SUBSTITUTE_RECORDED_CALLS, PlatformPathsSubstituteMemberError,
    PlatformPathsSubstituteServiceState,
};
use super::interface_substitute::{
    ClassifiedCompositionRefusal, PlatformPathsPortSubstitute, PlatformPathsSubstituteCallRecord,
    SubstituteMutableState, SynthesizedSixRootPaths,
};
use super::substitute_paths::synthesize_six_root_paths;

const fn classify_composition_refusal(
    refusal: PlatformPathsCompositionRefusal,
) -> ClassifiedCompositionRefusal {
    match refusal {
        PlatformPathsCompositionRefusal::UnadmittedExecutionScope { .. } => {
            ClassifiedCompositionRefusal {
                failed_capability: PlatformPathsFailedCapability::ExecutionIdempotencyGuard,
                recovery_action: PlatformPathsRecoveryAction::InspectExecutionStateWithFreshKey,
            }
        }
        PlatformPathsCompositionRefusal::UnsupportedHolderPrincipalForm { .. }
        | PlatformPathsCompositionRefusal::UnsupportedPlanPermissionScope { .. }
        | PlatformPathsCompositionRefusal::UnsupportedHostTargetPermissionScope { .. }
        | PlatformPathsCompositionRefusal::HostTargetPermissionScopeMismatch { .. } => {
            ClassifiedCompositionRefusal {
                failed_capability: PlatformPathsFailedCapability::HolderPrincipalScope,
                recovery_action: PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions,
            }
        }
        PlatformPathsCompositionRefusal::PlanPathSyntaxMismatch { .. }
        | PlatformPathsCompositionRefusal::HostTargetPathSyntaxMismatch { .. }
        | PlatformPathsCompositionRefusal::UnsupportedPlanArchitecture { .. }
        | PlatformPathsCompositionRefusal::UnsupportedHostTargetArchitecture { .. }
        | PlatformPathsCompositionRefusal::HostTargetArchitectureMismatch { .. } => {
            ClassifiedCompositionRefusal {
                failed_capability: PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
                recovery_action: PlatformPathsRecoveryAction::SelectSupportedPlatformMember,
            }
        }
        PlatformPathsCompositionRefusal::PathByteLimitExceedsMemberMaximum { .. } => {
            ClassifiedCompositionRefusal {
                failed_capability: PlatformPathsFailedCapability::StoreRootDirectoryLayout,
                recovery_action: PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
            }
        }
    }
}

fn push_bounded_call_record(
    state: &mut SubstituteMutableState,
    record: PlatformPathsSubstituteCallRecord,
) {
    if state.recorded_calls.len() >= MAX_SUBSTITUTE_RECORDED_CALLS {
        let _ = state.recorded_calls.pop_front();
    }
    state.recorded_calls.push_back(record);
}

fn build_discovered_bundle(
    expected_output_forms: PlatformPathsOutputForms,
    synthesized_paths: SynthesizedSixRootPaths,
) -> DiscoveredPlatformPathsTryNewReturn {
    let slot_spec = expected_output_forms.slot_spec();
    let holder_principal_form = expected_output_forms.holder_principal();
    let mut store_roots = BTreeMap::new();
    for entry in synthesized_paths {
        let kind = entry.store_root;
        let view = StoreRootDirectoryView {
            store_root_kind: kind,
            holder_principal_form,
            path_syntax: slot_spec.path_syntax(),
            permission_scope: slot_spec.permission_scope(),
            path_byte_limit: slot_spec.path_byte_limit(),
            directory_path: entry.directory_path,
        };
        let product =
            StoreRootDirectoryProduct::try_new(StoreRootDirectoryProductConstructorParams {
                form_descriptor: expected_output_forms.store_root(kind),
                view,
            })?;
        store_roots.insert(kind, product);
    }
    DiscoveredPlatformPaths::try_new(DiscoveredPlatformPathsConstructorParams {
        output_forms: expected_output_forms,
        store_roots,
    })
}

impl IPlatformPathsPort for PlatformPathsPortSubstitute {
    fn discover<'a>(
        &'a self,
        params: PlatformPathsPortParams,
        payload: PlatformPathsPortPayload,
    ) -> PlatformPathsCallFuture<'a> {
        let member = self.declaration.member();
        let execution_key = payload.execution_key;
        let input_forms = payload.input_forms();
        let holder_principal_form = input_forms.holder_principal;
        let plan_parameters = params.plan_parameters;

        let expected_output_forms = match accept_platform_paths(
            &PlatformPathsAcceptanceDeps {},
            PlatformPathsAcceptanceParams {
                declaration: self.declaration.clone(),
                plan_parameters,
            },
            PlatformPathsAcceptancePayload {
                execution_scope: payload.execution_scope_kind(),
                input_forms,
            },
        ) {
            Ok(forms) => forms,
            Err(composition_refusal) => {
                {
                    let mut state = self.lock_state();
                    state.total_discover_invocations =
                        state.total_discover_invocations.saturating_add(1_u64);
                    push_bounded_call_record(
                        &mut state,
                        PlatformPathsSubstituteCallRecord {
                            execution_key,
                            input_forms,
                            plan_parameters,
                            host_lookup_attempts: 0_u8,
                            emitted_paths: None,
                        },
                    );
                }
                let classified = classify_composition_refusal(composition_refusal);
                let context = PlatformPathsFailureContext {
                    execution_key: Some(execution_key),
                    member: Some(member),
                    principal_form: Some(holder_principal_form),
                    store_root: None,
                    failed_capability: classified.failed_capability,
                    recovery_action: classified.recovery_action,
                };
                return match composition_refusal.failed_slot() {
                    Some(expected_slot) => Box::pin(ready(Err(
                        PlatformPathsError::from_pre_effect_refusal_with_recovery(
                            PreEffectRefusalRecoveryParams {
                                disposition: PreEffectPlatformPathsDisposition::ValueRefusal,
                                context,
                                detail: NonReplayPlatformPathsRefusalDetail::ReceiptFormRefusal {
                                    expected_slot,
                                },
                                unconsumed_single_use_inputs:
                                    PlatformPathsDiscoveryInput::empty_single_use_recovery(),
                            },
                        ),
                    ))),
                    None => Box::pin(ready(Err(
                        PlatformPathsError::from_pre_effect_member_source_with_recovery(
                            PreEffectMemberSourceRecoveryParams {
                                disposition: PreEffectPlatformPathsDisposition::ValueRefusal,
                                context,
                                source: Box::new(composition_refusal),
                                unconsumed_single_use_inputs:
                                    PlatformPathsDiscoveryInput::empty_single_use_recovery(),
                            },
                        ),
                    ))),
                };
            }
        };

        let decoded_input =
            match payload
                .input()
                .decode_receipt(PlatformPathsDiscoveryInputReceiptParams {
                    accepted_forms: input_forms,
                }) {
                Ok(view) => view,
                Err(product_error) => {
                    {
                        let mut state = self.lock_state();
                        state.total_discover_invocations =
                            state.total_discover_invocations.saturating_add(1_u64);
                        push_bounded_call_record(
                            &mut state,
                            PlatformPathsSubstituteCallRecord {
                                execution_key,
                                input_forms,
                                plan_parameters,
                                host_lookup_attempts: 0_u8,
                                emitted_paths: None,
                            },
                        );
                    }
                    return Box::pin(ready(Err(product_error.into_platform_paths_error(
                        ProductErrorToFamilyErrorParams {
                            execution_key: Some(execution_key),
                            member: Some(member),
                            principal_form: Some(holder_principal_form),
                        },
                    ))));
                }
            };

        let mut state = self.lock_state();
        let outer_refusal = match state.service_state {
            PlatformPathsSubstituteServiceState::HostPlatformUnsupported => Some((
                PreEffectPlatformPathsDisposition::ValueRefusal,
                PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
                PlatformPathsRecoveryAction::SelectSupportedPlatformMember,
                None,
                PlatformPathsSubstituteMemberError::HostPlatformUnsupported { member },
            )),
            PlatformPathsSubstituteServiceState::PrincipalProfileInaccessible => Some((
                PreEffectPlatformPathsDisposition::ValueRefusal,
                PlatformPathsFailedCapability::HolderPrincipalScope,
                PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions,
                None,
                PlatformPathsSubstituteMemberError::PrincipalProfileInaccessible {
                    member,
                    permission_scope: decoded_input.host_target.permission_scope,
                },
            )),
            PlatformPathsSubstituteServiceState::HostEnvironmentRootInvalid { store_root } => {
                Some((
                    PreEffectPlatformPathsDisposition::ValueRefusal,
                    PlatformPathsFailedCapability::StoreRootDirectoryLayout,
                    PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
                    Some(store_root),
                    PlatformPathsSubstituteMemberError::HostEnvironmentRootInvalid {
                        member,
                        store_root,
                    },
                ))
            }
            PlatformPathsSubstituteServiceState::DiscoveryDeadlineElapsed => Some((
                PreEffectPlatformPathsDisposition::PreEffectFailure,
                PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary,
                PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair,
                None,
                PlatformPathsSubstituteMemberError::DiscoveryDeadlineElapsed {
                    member,
                    deadline_millis: self.call_bounds.deadline_millis(),
                },
            )),
            PlatformPathsSubstituteServiceState::OsDirectoryApiUnavailable => Some((
                PreEffectPlatformPathsDisposition::PreEffectFailure,
                PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary,
                PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair,
                None,
                PlatformPathsSubstituteMemberError::OsDirectoryApiUnavailable { member },
            )),
            PlatformPathsSubstituteServiceState::Healthy
            | PlatformPathsSubstituteServiceState::TransientFailures { .. } => None,
        };
        if let Some((disposition, failed_capability, recovery_action, store_root, member_err)) =
            outer_refusal
        {
            state.total_discover_invocations =
                state.total_discover_invocations.saturating_add(1_u64);
            state.total_host_lookup_attempts =
                state.total_host_lookup_attempts.saturating_add(1_u64);
            push_bounded_call_record(
                &mut state,
                PlatformPathsSubstituteCallRecord {
                    execution_key,
                    input_forms,
                    plan_parameters,
                    host_lookup_attempts: 1_u8,
                    emitted_paths: None,
                },
            );
            drop(state);
            return Box::pin(ready(Err(
                PlatformPathsError::from_pre_effect_member_source_with_recovery(
                    PreEffectMemberSourceRecoveryParams {
                        disposition,
                        context: PlatformPathsFailureContext {
                            execution_key: Some(execution_key),
                            member: Some(member),
                            principal_form: Some(holder_principal_form),
                            store_root,
                            failed_capability,
                            recovery_action,
                        },
                        source: Box::new(member_err),
                        unconsumed_single_use_inputs:
                            PlatformPathsDiscoveryInput::empty_single_use_recovery(),
                    },
                ),
            )));
        }

        let attempts_made = match state.service_state {
            PlatformPathsSubstituteServiceState::Healthy => 1_u8,
            PlatformPathsSubstituteServiceState::TransientFailures { failure_class, .. } => {
                let retry_permitted = self
                    .declaration
                    .retryable_transient_failures()
                    .contains(&failure_class)
                    && self
                        .call_bounds
                        .retryable_transient_failures()
                        .contains(&failure_class);
                let permitted_attempts = if retry_permitted {
                    1_u8.saturating_add(self.call_bounds.max_retry_attempts())
                } else {
                    1_u8
                };
                let mut attempts = 0_u8;
                let mut reached_healthy = false;
                while attempts < permitted_attempts {
                    attempts = attempts.saturating_add(1_u8);
                    match state.service_state {
                        PlatformPathsSubstituteServiceState::TransientFailures {
                            failure_class: active_class,
                            remaining_failures,
                        } => {
                            let decremented = remaining_failures.get().checked_sub(1_u8);
                            state.service_state = match decremented.and_then(NonZeroU8::new) {
                                Some(next_remaining) => {
                                    PlatformPathsSubstituteServiceState::TransientFailures {
                                        failure_class: active_class,
                                        remaining_failures: next_remaining,
                                    }
                                }
                                None => PlatformPathsSubstituteServiceState::Healthy,
                            };
                        }
                        PlatformPathsSubstituteServiceState::Healthy => {
                            reached_healthy = true;
                            break;
                        }
                        PlatformPathsSubstituteServiceState::HostPlatformUnsupported
                        | PlatformPathsSubstituteServiceState::PrincipalProfileInaccessible
                        | PlatformPathsSubstituteServiceState::HostEnvironmentRootInvalid {
                            ..
                        }
                        | PlatformPathsSubstituteServiceState::DiscoveryDeadlineElapsed
                        | PlatformPathsSubstituteServiceState::OsDirectoryApiUnavailable => {
                            break;
                        }
                    }
                }
                if !reached_healthy {
                    state.total_discover_invocations =
                        state.total_discover_invocations.saturating_add(1_u64);
                    state.total_host_lookup_attempts = state
                        .total_host_lookup_attempts
                        .saturating_add(u64::from(attempts));
                    push_bounded_call_record(
                        &mut state,
                        PlatformPathsSubstituteCallRecord {
                            execution_key,
                            input_forms,
                            plan_parameters,
                            host_lookup_attempts: attempts,
                            emitted_paths: None,
                        },
                    );
                    drop(state);
                    return Box::pin(ready(Err(
                        PlatformPathsError::from_pre_effect_member_source_with_recovery(
                            PreEffectMemberSourceRecoveryParams {
                                disposition: PreEffectPlatformPathsDisposition::PreEffectFailure,
                                context: PlatformPathsFailureContext {
                                    execution_key: Some(execution_key),
                                    member: Some(member),
                                    principal_form: Some(holder_principal_form),
                                    store_root: None,
                                    failed_capability:
                                        PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary,
                                    recovery_action:
                                        PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair,
                                },
                                source: Box::new(
                                    PlatformPathsSubstituteMemberError::TransientDiscoveryExhausted {
                                        member,
                                        failure_class,
                                        attempts_made: attempts,
                                    },
                                ),
                                unconsumed_single_use_inputs:
                                    PlatformPathsDiscoveryInput::empty_single_use_recovery(),
                            },
                        ),
                    )));
                }
                attempts
            }
            PlatformPathsSubstituteServiceState::HostPlatformUnsupported
            | PlatformPathsSubstituteServiceState::PrincipalProfileInaccessible
            | PlatformPathsSubstituteServiceState::HostEnvironmentRootInvalid { .. }
            | PlatformPathsSubstituteServiceState::DiscoveryDeadlineElapsed
            | PlatformPathsSubstituteServiceState::OsDirectoryApiUnavailable => 1_u8,
        };

        let synthesized = synthesize_six_root_paths(
            self.layout_profile,
            decoded_input.host_target.permission_scope,
            &decoded_input.holder_principal,
            plan_parameters.max_path_bytes(),
            &state.repointed_store_roots,
        );
        let outcome =
            build_discovered_bundle(expected_output_forms, synthesized).map_err(|product_err| {
                product_err.into_platform_paths_error(ProductErrorToFamilyErrorParams {
                    execution_key: Some(execution_key),
                    member: Some(member),
                    principal_form: Some(holder_principal_form),
                })
            });
        state.total_discover_invocations = state.total_discover_invocations.saturating_add(1_u64);
        state.total_host_lookup_attempts = state
            .total_host_lookup_attempts
            .saturating_add(u64::from(attempts_made));
        push_bounded_call_record(
            &mut state,
            PlatformPathsSubstituteCallRecord {
                execution_key,
                input_forms,
                plan_parameters,
                host_lookup_attempts: attempts_made,
                emitted_paths: outcome.as_ref().ok().cloned(),
            },
        );
        drop(state);
        Box::pin(ready(outcome))
    }
}
