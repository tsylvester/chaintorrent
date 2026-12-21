//! Test-local [`ILifecyclePort`] harness simulating normal lifecycle execution and targeted fault modes for unit tests in [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ObservedSettlementOutcomeConstructorParamsOverrides,
    build_observed_settlement_outcome,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalView, build_principal_id,
};

use crate::acceptance::{
    LifecycleAcceptanceDeps, LifecycleAcceptanceParams, LifecycleAcceptancePayload,
    LifecycleCompositionRefusal, accept_lifecycle,
};
use crate::declaration::{
    LifecycleAuthorizationReceiptParams, LifecycleAuthorizationSlotForm,
    LifecycleCommandProductReceiptParams, LifecycleCommandView, LifecycleExpectedCommandRelation,
    LifecycleFamilyInput, LifecycleFamilyOutput, LifecycleInvocationEnvelope,
    LifecycleLockOutcomeView, LifecycleLockOutcomeViewOverrides, LifecycleLockStatus,
    LifecycleMemberDeclaration, LifecycleOperationKind, LifecycleOutcomeFormDescriptor,
    LifecycleOutcomeProduct, LifecycleOutcomeProductConstructorParams, LifecycleOutcomeView,
    LifecycleServiceOutcomeView, LifecycleServiceOutcomeViewOverrides,
    LifecycleServiceRegistrationState, LifecycleServiceRuntimeState, LifecycleStagePlanParams,
    SingleUseLifecycleAuthorizationProduct, build_lifecycle_lock_outcome_view,
    build_lifecycle_service_outcome_view, wrap_untrusted_lifecycle_outcome_bytes,
};
use crate::error::{
    LifecycleDisposition, LifecycleError, LifecycleErrorSpec, LifecycleErrorVerifiedParams,
    LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition, LifecycleReceiptSlot,
    LifecycleVerifiedPreCustodyRefusalDetail, SampleLifecycleMemberError,
    SampleLifecycleMemberErrorOverrides, build_sample_lifecycle_member_error,
};
use crate::port::{ILifecyclePort, LifecycleCallFuture, LifecyclePayload, LifecyclePortParams};

use super::{
    LifecycleCallDeps, LifecycleCallDepsOverrides, LifecycleRegisteredMemberOverrides,
    build_lifecycle_call_deps, build_lifecycle_registered_member,
};

pub(super) const TEST_OBSERVED_AT_UNIX_MILLIS: u64 = 1_700_000_010_000;

pub(super) fn poll_ready<T, F>(mut future: std::pin::Pin<Box<F>>) -> Result<T, &'static str>
where
    F: Future<Output = T> + ?Sized,
{
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(result) => Ok(result),
        Poll::Pending => Err("in-memory lifecycle future unexpectedly pending"),
    }
}

#[derive(Clone, Copy)]
pub(super) enum HarnessPortFault {
    PreEffectMember(SampleLifecycleMemberError),
    SettledPostEffectMember(SampleLifecycleMemberError),
    AmbiguousInFlightLiveLease,
    ReplayedFailure,
    KeyPayloadMismatch,
    AlreadyClaimedSingleUseOutput,
}

#[derive(Clone, Copy)]
pub(super) enum HarnessMode {
    Normal,
    FixedError(HarnessPortFault),
    EmitMalformedOutcome,
    EmitWrongOutcomeForm,
    FailOperation(LifecycleOperationKind),
    AcceptUnacceptedDescriptor,
    AcceptMalformedInput,
    DropAuthorizationOnRefusal,
    AcceptRelationalMismatch,
    AcceptWrongScopeOrResumeInspection,
}

pub(super) struct HarnessLifecyclePort {
    declaration: LifecycleMemberDeclaration,
    mode: HarnessMode,
    invoke_count: Arc<AtomicUsize>,
}

impl HarnessLifecyclePort {
    pub(super) fn new(declaration: LifecycleMemberDeclaration, mode: HarnessMode) -> Self {
        Self::with_counter(declaration, mode, Arc::new(AtomicUsize::new(0)))
    }

    pub(super) fn with_counter(
        declaration: LifecycleMemberDeclaration,
        mode: HarnessMode,
        invoke_count: Arc<AtomicUsize>,
    ) -> Self {
        Self {
            declaration,
            mode,
            invoke_count,
        }
    }
}

pub(super) fn build_single_member_deps(
    declaration: LifecycleMemberDeclaration,
    mode: HarnessMode,
) -> LifecycleCallDeps {
    let identifier = declaration.identifier();
    let port: Box<dyn ILifecyclePort> =
        Box::new(HarnessLifecyclePort::new(declaration.clone(), mode));
    build_lifecycle_call_deps(LifecycleCallDepsOverrides {
        members: Some(BTreeMap::from([(
            identifier,
            build_lifecycle_registered_member(
                port,
                LifecycleRegisteredMemberOverrides {
                    declaration: Some(declaration),
                },
            ),
        )])),
    })
}

pub(super) fn pre_custody_refusal(
    expected_slot: LifecycleReceiptSlot,
    unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
) -> LifecycleError {
    LifecycleError::new(LifecycleErrorVerifiedParams {
        spec: LifecycleErrorSpec::PreCustodyRefusal {
            disposition: LifecyclePreCustodyDisposition::ValueRefusal,
            detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal { expected_slot },
            unconsumed_authorization,
        },
    })
}

fn refusal_slot_from_composition(refusal: LifecycleCompositionRefusal) -> LifecycleReceiptSlot {
    super::telemetry::map_composition_refusal_slot(refusal)
}

fn scope_matches_operation(
    operation: LifecycleOperationKind,
    scope: ExecutionIdempotencyScopeKind,
) -> bool {
    match operation {
        LifecycleOperationKind::FinalizeService => {
            scope == ExecutionIdempotencyScopeKind::SagaFinalizer
        }
        LifecycleOperationKind::CompensateService => {
            scope == ExecutionIdempotencyScopeKind::SagaCompensation
        }
        LifecycleOperationKind::AcquireLock
        | LifecycleOperationKind::ReleaseLock
        | LifecycleOperationKind::InspectLock
        | LifecycleOperationKind::InstallService
        | LifecycleOperationKind::StartService
        | LifecycleOperationKind::StopService
        | LifecycleOperationKind::RestartService
        | LifecycleOperationKind::EnableService
        | LifecycleOperationKind::InspectService
        | LifecycleOperationKind::RemoveService => matches!(
            scope,
            ExecutionIdempotencyScopeKind::StageExecution
                | ExecutionIdempotencyScopeKind::InnerFamilyCall
        ),
    }
}

fn default_principal_for_form(form: PrincipalIdFormDescriptor) -> PrincipalId {
    build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: Some(match form {
            PrincipalIdFormDescriptor::EvmBytes20 => {
                PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                    bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
                })
            }
            PrincipalIdFormDescriptor::ProtocolBytes64 => {
                PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                    bytes: [0x22_u8; BYTES64_IDENTIFIER_BYTES],
                })
            }
        }),
    })
}

fn build_outcome_for_command(
    plan_params: LifecycleStagePlanParams,
    command_view: Option<&LifecycleCommandView>,
) -> LifecycleOutcomeProduct {
    let outcome_form = plan_params.computed_outcome_form();
    let provisional = outcome_form.is_provisional();
    let view = match (outcome_form, command_view) {
        (
            LifecycleOutcomeFormDescriptor::LockOutcome { .. },
            Some(LifecycleCommandView::SingleInstanceLock(cmd)),
        ) => {
            let lock_status = match plan_params.operation() {
                LifecycleOperationKind::ReleaseLock => LifecycleLockStatus::Unlocked,
                LifecycleOperationKind::AcquireLock
                | LifecycleOperationKind::InspectLock
                | LifecycleOperationKind::InstallService
                | LifecycleOperationKind::StartService
                | LifecycleOperationKind::StopService
                | LifecycleOperationKind::RestartService
                | LifecycleOperationKind::EnableService
                | LifecycleOperationKind::InspectService
                | LifecycleOperationKind::RemoveService
                | LifecycleOperationKind::FinalizeService
                | LifecycleOperationKind::CompensateService => LifecycleLockStatus::HeldByCaller,
            };
            LifecycleOutcomeView::LockOutcome(LifecycleLockOutcomeView {
                host_platform: cmd.host_platform,
                privilege_scope: cmd.privilege_scope,
                lock_scope: cmd.lock_scope,
                provisional,
                owner_principal: cmd.owner_principal.clone(),
                service_unit_id: cmd.service_unit_id.clone(),
                lock_status,
                fencing_token: cmd.fencing_token,
                observed_at_unix_millis: TEST_OBSERVED_AT_UNIX_MILLIS,
            })
        }
        (
            LifecycleOutcomeFormDescriptor::ServiceOutcome {
                binary_root_codec, ..
            },
            Some(LifecycleCommandView::DaemonService(cmd)),
        ) => {
            let (registration_state, runtime_state, active_binary_commitment) =
                match plan_params.operation() {
                    LifecycleOperationKind::InstallService if provisional => (
                        LifecycleServiceRegistrationState::ProvisionalPendingFinalize,
                        LifecycleServiceRuntimeState::Stopped,
                        Some(cmd.binary_commitment.clone()),
                    ),
                    LifecycleOperationKind::CompensateService
                    | LifecycleOperationKind::RemoveService => (
                        LifecycleServiceRegistrationState::NotInstalled,
                        LifecycleServiceRuntimeState::Stopped,
                        None,
                    ),
                    LifecycleOperationKind::StopService => (
                        LifecycleServiceRegistrationState::InstalledEnabled,
                        LifecycleServiceRuntimeState::Stopped,
                        Some(cmd.binary_commitment.clone()),
                    ),
                    LifecycleOperationKind::InstallService
                    | LifecycleOperationKind::EnableService
                    | LifecycleOperationKind::StartService
                    | LifecycleOperationKind::RestartService
                    | LifecycleOperationKind::InspectService
                    | LifecycleOperationKind::FinalizeService
                    | LifecycleOperationKind::AcquireLock
                    | LifecycleOperationKind::ReleaseLock
                    | LifecycleOperationKind::InspectLock => (
                        LifecycleServiceRegistrationState::InstalledEnabled,
                        LifecycleServiceRuntimeState::Running,
                        Some(cmd.binary_commitment.clone()),
                    ),
                };
            LifecycleOutcomeView::ServiceOutcome(LifecycleServiceOutcomeView {
                host_platform: cmd.host_platform,
                privilege_scope: cmd.privilege_scope,
                lock_scope: cmd.lock_scope,
                provisional,
                owner_principal: cmd.owner_principal.clone(),
                service_unit_id: cmd.service_unit_id.clone(),
                compatibility_suite_id: cmd.compatibility_suite_id.clone(),
                binary_root_codec,
                registration_state,
                runtime_state,
                restart_policy: cmd.restart_policy,
                active_binary_commitment,
                fencing_token: cmd.fencing_token,
                observed_at_unix_millis: TEST_OBSERVED_AT_UNIX_MILLIS,
            })
        }
        (
            LifecycleOutcomeFormDescriptor::LockOutcome {
                host_platform,
                privilege_scope,
                lock_scope,
                principal_id_form,
                provisional,
            },
            _,
        ) => LifecycleOutcomeView::LockOutcome(build_lifecycle_lock_outcome_view(
            LifecycleLockOutcomeViewOverrides {
                host_platform: Some(host_platform),
                privilege_scope: Some(privilege_scope),
                lock_scope: Some(lock_scope),
                provisional: Some(provisional),
                owner_principal: Some(default_principal_for_form(principal_id_form)),
                observed_at_unix_millis: Some(TEST_OBSERVED_AT_UNIX_MILLIS),
                ..Default::default()
            },
        )),
        (
            LifecycleOutcomeFormDescriptor::ServiceOutcome {
                host_platform,
                privilege_scope,
                lock_scope,
                principal_id_form,
                binary_root_codec,
                provisional,
                ..
            },
            _,
        ) => LifecycleOutcomeView::ServiceOutcome(build_lifecycle_service_outcome_view(
            LifecycleServiceOutcomeViewOverrides {
                host_platform: Some(host_platform),
                privilege_scope: Some(privilege_scope),
                lock_scope: Some(lock_scope),
                provisional: Some(provisional),
                owner_principal: Some(default_principal_for_form(principal_id_form)),
                binary_root_codec: Some(binary_root_codec),
                observed_at_unix_millis: Some(TEST_OBSERVED_AT_UNIX_MILLIS),
                ..Default::default()
            },
        )),
    };
    LifecycleOutcomeProduct::try_new(LifecycleOutcomeProductConstructorParams {
        form_descriptor: outcome_form,
        view,
    })
    .expect("harness outcome must encode")
}

fn fixed_fault_error(
    fault: HarnessPortFault,
    unconsumed: Option<SingleUseLifecycleAuthorizationProduct>,
) -> LifecycleError {
    let spec = match fault {
        HarnessPortFault::PreEffectMember(member_err) => {
            LifecycleErrorSpec::PreCustodyMemberSource {
                disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
                member_source: Box::new(member_err),
                unconsumed_authorization: unconsumed,
            }
        }
        HarnessPortFault::SettledPostEffectMember(member_err) => {
            LifecycleErrorSpec::PostCustodyMemberSource {
                disposition: LifecyclePostCustodyDisposition::SettledPostEffect,
                member_source: Box::new(member_err),
            }
        }
        HarnessPortFault::AmbiguousInFlightLiveLease => LifecycleErrorSpec::PostCustodyRefusal {
            disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
            detail: LifecycleVerifiedPreCustodyRefusalDetail::LiveLeaseConflict,
        },
        HarnessPortFault::ReplayedFailure => LifecycleErrorSpec::ReplayedFailure {
            disposition: LifecycleDisposition::SettledPostEffectFailure,
            outcome: build_observed_settlement_outcome(
                ObservedSettlementOutcomeConstructorParamsOverrides::default(),
            ),
        },
        HarnessPortFault::KeyPayloadMismatch => LifecycleErrorSpec::PreCustodyRefusal {
            disposition: LifecyclePreCustodyDisposition::ValueRefusal,
            detail: LifecycleVerifiedPreCustodyRefusalDetail::KeyPayloadMismatch,
            unconsumed_authorization: unconsumed,
        },
        HarnessPortFault::AlreadyClaimedSingleUseOutput => LifecycleErrorSpec::PreCustodyRefusal {
            disposition: LifecyclePreCustodyDisposition::ValueRefusal,
            detail: LifecycleVerifiedPreCustodyRefusalDetail::AlreadyClaimedSingleUseOutput,
            unconsumed_authorization: unconsumed,
        },
    };
    LifecycleError::new(LifecycleErrorVerifiedParams { spec })
}

fn maybe_keep_auth(
    keep_auth: bool,
    envelope: LifecycleInvocationEnvelope,
) -> Option<SingleUseLifecycleAuthorizationProduct> {
    match envelope {
        LifecycleInvocationEnvelope::Fresh(input) if keep_auth => input.authorization,
        LifecycleInvocationEnvelope::Fresh(_) | LifecycleInvocationEnvelope::ResumeByKey => None,
    }
}

impl ILifecyclePort for HarnessLifecyclePort {
    fn invoke<'a>(
        &'a self,
        params: LifecyclePortParams,
        payload: LifecyclePayload,
    ) -> LifecycleCallFuture<'a> {
        Box::pin(async move {
            let _ = self.invoke_count.fetch_add(1, Ordering::SeqCst);
            let LifecyclePayload {
                idempotency_key,
                envelope,
            } = payload;

            if let HarnessMode::FixedError(fault) = self.mode {
                return Err(fixed_fault_error(fault, maybe_keep_auth(true, envelope)));
            }

            if let HarnessMode::FailOperation(target_op) = self.mode
                && params.plan_params.operation() == target_op
            {
                return Err(LifecycleError::new(LifecycleErrorVerifiedParams {
                    spec: LifecycleErrorSpec::PreCustodyMemberSource {
                        disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
                        member_source: Box::new(build_sample_lifecycle_member_error(
                            SampleLifecycleMemberErrorOverrides {
                                adapter: Some(self.declaration.identifier()),
                                operation: Some(target_op),
                            },
                        )),
                        unconsumed_authorization: maybe_keep_auth(true, envelope),
                    },
                }));
            }

            let keep_auth = !matches!(self.mode, HarnessMode::DropAuthorizationOnRefusal);
            if !matches!(self.mode, HarnessMode::AcceptUnacceptedDescriptor) {
                let (input_forms, received_single_use_form) = match &envelope {
                    LifecycleInvocationEnvelope::Fresh(input) => (
                        input.input_forms(),
                        input.authorization.as_ref().map(
                            SingleUseLifecycleAuthorizationProduct::single_use_form_descriptor,
                        ),
                    ),
                    LifecycleInvocationEnvelope::ResumeByKey => (
                        params.plan_params.expected_input_forms(),
                        match params.plan_params.authorization_slot() {
                            LifecycleAuthorizationSlotForm::Absent => None,
                            LifecycleAuthorizationSlotForm::Required(auth_form) => {
                                Some(auth_form.single_use_form_descriptor())
                            }
                        },
                    ),
                };
                if let Err(refusal) = accept_lifecycle(
                    &LifecycleAcceptanceDeps,
                    LifecycleAcceptanceParams {
                        declaration: self.declaration.clone(),
                        plan_params: params.plan_params,
                    },
                    LifecycleAcceptancePayload {
                        input_forms,
                        received_single_use_form,
                    },
                ) {
                    return Err(pre_custody_refusal(
                        refusal_slot_from_composition(refusal),
                        maybe_keep_auth(keep_auth, envelope),
                    ));
                }
            }

            let skip_scope_or_resume =
                matches!(self.mode, HarnessMode::AcceptWrongScopeOrResumeInspection);
            if !skip_scope_or_resume
                && !scope_matches_operation(
                    params.plan_params.operation(),
                    idempotency_key.execution_scope_kind(),
                )
            {
                return Err(pre_custody_refusal(
                    LifecycleReceiptSlot::Command,
                    maybe_keep_auth(keep_auth, envelope),
                ));
            }

            let decoded_command = match envelope {
                LifecycleInvocationEnvelope::ResumeByKey => {
                    if !skip_scope_or_resume && !params.plan_params.is_irreversible_effect() {
                        return Err(pre_custody_refusal(LifecycleReceiptSlot::Command, None));
                    }
                    None
                }
                LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                    command,
                    authorization,
                }) => {
                    let skip_malformed = matches!(self.mode, HarnessMode::AcceptMalformedInput);
                    let decoded_cmd =
                        match command.decode_receipt(LifecycleCommandProductReceiptParams {
                            accepted_form: params.plan_params.expected_command_form(),
                        }) {
                            Ok(view) => Some(view),
                            Err(_) if skip_malformed => None,
                            Err(_) => {
                                return Err(pre_custody_refusal(
                                    LifecycleReceiptSlot::Command,
                                    if keep_auth { authorization } else { None },
                                ));
                            }
                        };
                    if let Some(ref view) = decoded_cmd
                        && view.operation() != params.plan_params.operation()
                        && !skip_malformed
                    {
                        return Err(pre_custody_refusal(
                            LifecycleReceiptSlot::Command,
                            if keep_auth { authorization } else { None },
                        ));
                    }

                    if let (
                        LifecycleAuthorizationSlotForm::Required(auth_form),
                        Some(auth_product),
                    ) = (params.plan_params.authorization_slot(), authorization)
                    {
                        let expected_command =
                            if matches!(self.mode, HarnessMode::AcceptRelationalMismatch)
                                || skip_malformed
                            {
                                None
                            } else {
                                Some(LifecycleExpectedCommandRelation {
                                    command: &command,
                                    accepted_command_form: params
                                        .plan_params
                                        .expected_command_form(),
                                })
                            };
                        let decode_res =
                            auth_product.decode_receipt(LifecycleAuthorizationReceiptParams {
                                accepted_form: auth_form,
                                expected_command,
                            });
                        if decode_res.is_err() && !skip_malformed {
                            return Err(pre_custody_refusal(
                                LifecycleReceiptSlot::Authorization,
                                if keep_auth { Some(auth_product) } else { None },
                            ));
                        }
                        if !skip_malformed {
                            match auth_product.commit(SingleUseCommitParams {
                                mode: SingleUseCommitMode::DurableStoreCustody,
                            }) {
                                Ok(_) => {}
                                Err(commit_err) => {
                                    return Err(pre_custody_refusal(
                                        LifecycleReceiptSlot::Authorization,
                                        if keep_auth {
                                            Some(commit_err.into_unconsumed())
                                        } else {
                                            None
                                        },
                                    ));
                                }
                            }
                        }
                    }
                    decoded_cmd
                }
            };

            let outcome = match self.mode {
                HarnessMode::EmitMalformedOutcome => wrap_untrusted_lifecycle_outcome_bytes(
                    params.plan_params.computed_outcome_form(),
                    vec![0_u8; 4],
                ),
                HarnessMode::EmitWrongOutcomeForm => {
                    let wrong_provisional =
                        !params.plan_params.computed_outcome_form().is_provisional();
                    let wrong_view = LifecycleOutcomeView::LockOutcome(
                        build_lifecycle_lock_outcome_view(LifecycleLockOutcomeViewOverrides {
                            host_platform: Some(params.plan_params.host_platform()),
                            privilege_scope: Some(params.plan_params.privilege_scope()),
                            lock_scope: Some(params.plan_params.lock_scope()),
                            provisional: Some(wrong_provisional),
                            observed_at_unix_millis: Some(TEST_OBSERVED_AT_UNIX_MILLIS),
                            ..Default::default()
                        }),
                    );
                    let wrong_form = wrong_view.form_descriptor();
                    LifecycleOutcomeProduct::try_new(LifecycleOutcomeProductConstructorParams {
                        form_descriptor: wrong_form,
                        view: wrong_view,
                    })
                    .expect("wrong-form harness outcome must encode")
                }
                HarnessMode::Normal
                | HarnessMode::FixedError(_)
                | HarnessMode::FailOperation(_)
                | HarnessMode::AcceptUnacceptedDescriptor
                | HarnessMode::AcceptMalformedInput
                | HarnessMode::DropAuthorizationOnRefusal
                | HarnessMode::AcceptRelationalMismatch
                | HarnessMode::AcceptWrongScopeOrResumeInspection => {
                    build_outcome_for_command(params.plan_params, decoded_command.as_ref())
                }
            };

            Ok(LifecycleFamilyOutput { outcome })
        })
    }
}
